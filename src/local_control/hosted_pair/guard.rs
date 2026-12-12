//! Protect the verified startup paths and check for references to the original tree.
use super::{
    Identity, TrustedExecutable, TrustedExecutableSet, fixed_command, read_bounded, same_object,
};
use crate::local_control::{
    AcquisitionError, MAX_FILE_DESCRIPTORS_PER_PROCESS, MAX_PROCESSES, MAX_TOTAL_FILE_DESCRIPTORS,
    ProcessScan, acquisition_io, numeric_process_entries,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod protection;
use protection::Protection;

type Directory = (u64, u64, u32, u32, u32);

pub(in crate::local_control) struct Guard {
    path: String,
    parent: File,
    original: File,
    expected: Directory,
    original_mount: u64,
    startup: StartupTree,
    owned: Option<Mount>,
    protection: Option<Protection>,
}

struct Mount {
    file: File,
    id: u64,
    parent_flags: String,
    read_only: bool,
}

impl Guard {
    pub(super) fn install(
        tools: &TrustedExecutableSet,
        path: &Path,
        expected: &Identity,
    ) -> Result<Self, ()> {
        let path = path.to_str().ok_or(())?;
        let child = path.strip_prefix("/opt/").ok_or(())?;
        if matches!(child, "" | "." | "..")
            || !child
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
            || expected.file.is_some()
            || expected.uid == 0
        {
            return Err(());
        }
        let original = pin(path)?;
        let mut guard = Self {
            path: path.to_owned(),
            parent: pin("/opt")?,
            original_mount: mount_id(&original)?,
            startup: startup_tree(&original, Path::new(path))?,
            original,
            expected: (
                expected.device,
                expected.inode,
                expected.uid,
                expected.gid,
                expected.mode,
            ),
            owned: None,
            protection: None,
        };
        let baseline = guard.visible(false)?;
        let options = remount_options(&baseline.parent_flags)?;
        // Neither operand is resolved through the shared directory by the helper.
        let anchor = format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            guard.original.as_raw_fd()
        );
        let outcome = fixed_command(
            tools,
            TrustedExecutable::Mount,
            &["--no-canonicalize", "--bind", "--", &anchor, &anchor],
        );
        let bound = guard.visible(true)?;
        let target = format!("/proc/{}/fd/{}", std::process::id(), bound.file.as_raw_fd());
        let unchanged =
            bound.parent_flags == baseline.parent_flags && bound.read_only == baseline.read_only;
        guard.owned = Some(bound);
        if !outcome.is_ok_and(|out| out.status.success() && out.stderr.is_empty())
            || !unchanged
            // Remount only the new, pinned bind. The original descriptor
            // still points at the underlying mount and must never be the target.
            || (!baseline.read_only
                && !fixed_command(
                    tools,
                    TrustedExecutable::Mount,
                    &["--no-canonicalize", "--internal-only", "-o", &options, "--", &anchor, &target],
                ).is_ok_and(|out| out.status.success() && out.stderr.is_empty()))
            || !guard.verify()
            || crate::lockdown::verify_runner_read_only(
                tools,
                &guard.startup.keys().map(|p| p.as_os_str()).collect::<Vec<_>>(),
                Instant::now() + Duration::from_secs(2),
            ).is_err()
            || !guard.verify()
        {
            // Either helper can fail after changing the mount. The exact
            // original flags are acceptable only during this unwind.
            let _ = guard.unmount(tools, false);
            return Err(());
        }
        Ok(guard)
    }

    fn visible(&self, mounted: bool) -> Result<Mount, ()> {
        let host = fs::metadata("/proc/1/ns/mnt").map_err(|_| ())?;
        let current = fs::metadata("/proc/self/ns/mnt").map_err(|_| ())?;
        if (host.dev(), host.ino()) != (current.dev(), current.ino()) {
            return Err(());
        }
        let parent = pin("/opt")?;
        let visible = pin(&self.path)?;
        let host = pin(format!("/proc/1/root{}", self.path))?;
        let id = mount_id(&visible)?;
        let parent_key = directory(&parent)?;
        if (parent_key.2, parent_key.3) != (0, 0)
            || parent_key != directory(&self.parent)?
            || mount_id(&parent)? != self.original_mount
            || mount_id(&self.parent)? != self.original_mount
            || mount_id(&self.original)? != self.original_mount
            || mount_id(&host)? != id
            || (id != self.original_mount) != mounted
        {
            return Err(());
        }
        for file in [&self.original, &visible, &host] {
            if directory(file)? != self.expected {
                return Err(());
            }
        }
        let info = read_bounded(Path::new("/proc/self/mountinfo"), 1024 * 1024).map_err(|_| ())?;
        let (flags, read_only) = check_mounts(
            std::str::from_utf8(&info).map_err(|_| ())?,
            &self.path,
            self.original_mount,
            id,
        )?;
        Ok(Mount {
            file: visible,
            id,
            parent_flags: flags.to_owned(),
            read_only,
        })
    }

    pub(super) fn protects_file(&self, path: &Path) -> bool {
        self.startup.get(path).is_some_and(|id| {
            id.mode & libc::S_IFMT == libc::S_IFREG
                && self.protection.as_ref().is_some_and(|p| p.sealed(id))
        })
    }

    fn mounted_tree(&self) -> Result<StartupTree, ()> {
        if !self.matches(true) {
            return Err(());
        }
        startup_tree(&self.owned.as_ref().ok_or(())?.file, Path::new(&self.path))
    }

    pub(in crate::local_control) fn verify(&mut self) -> bool {
        let Ok(tree) = self.mounted_tree() else {
            return false;
        };
        if self.startup != tree {
            let Some(protection) = &mut self.protection else {
                return false;
            };
            if !protection.check_growth(&self.startup, &tree) {
                return false;
            }
            self.startup = tree;
        }
        true
    }

    fn matches(&self, require_read_only: bool) -> bool {
        self.owned.as_ref().is_some_and(|held| {
            mount_id(&held.file) == Ok(held.id)
                && directory(&held.file) == Ok(self.expected)
                && self.visible(true).is_ok_and(|current| {
                    current.id == held.id
                        && current.parent_flags == held.parent_flags
                        && (current.read_only || !require_read_only)
                })
        })
    }

    pub(in crate::local_control) fn rollback(
        &mut self,
        tools: &TrustedExecutableSet,
    ) -> Result<(), ()> {
        if !self.matches(true) {
            return Err(());
        }
        if let Some(protection) = &self.protection {
            protection.restore(tools)?;
        }
        self.unmount(tools, true)
    }

    fn unmount(&mut self, tools: &TrustedExecutableSet, require_read_only: bool) -> Result<(), ()> {
        if !self.matches(require_read_only) {
            return Err(());
        }
        // A normal unmount requires releasing the visible pin. Never detach or force it.
        self.owned.take();
        let _ = fixed_command(
            tools,
            TrustedExecutable::Umount,
            &["--no-canonicalize", "--internal-only", "--", &self.path],
        );
        self.visible(false).map(|_| ())
    }
}

// Keep the entire small startup tree on the same mount. A hard link
// outside a read-only bind would leave the underlying file writable.
type StartupTree = BTreeMap<PathBuf, Identity>;
const MAX_ENTRIES: usize = 256;

// A read-only bind does not revoke an older handle. Inspect the original
// objects by identity, including directories and read-only descriptors that
// could be reopened. This is a startup check on a trusted, fresh runner. A
// snapshot cannot defend against malicious code already running at launch.
type Key = (u64, u64);
type Objects = BTreeSet<Key>;

#[derive(Default)]
pub(super) struct Scope {
    parents: Objects,
    required: Objects,
    programs: BTreeMap<Key, Key>,
    outputs: BTreeMap<Key, Key>,
    pub(super) writers: BTreeMap<Key, Key>,
    directories: Objects,
}

impl Scope {
    fn collect(&mut self, tree: &StartupTree, runner: u32) {
        for (path, id) in tree {
            if id.mode & libc::S_IFMT == libc::S_IFDIR {
                self.parents.insert((id.device, id.inode));
            }
            let Some(parent) = path.parent().and_then(|p| tree.get(p)) else {
                continue;
            };
            let directory = (parent.device, parent.inode);
            let key = (id.device, id.inode);
            if id.mode & libc::S_IFMT == libc::S_IFREG
                && id.mode & 0o111 != 0
                && !self.required.contains(&key)
            {
                self.programs.insert(key, directory);
            }
            if id.uid != runner
                || id.mode & libc::S_IFMT != libc::S_IFDIR
                || !matches!(
                    path.file_name().and_then(|s| s.to_str()),
                    Some("logs" | "log" | "_diag")
                )
            {
                continue;
            }
            // A mixed directory, executable or service input poisons the entire group.
            let leaves = tree.iter().filter(|(p, _)| p.parent() == Some(path));
            if leaves.clone().all(|(p, item)| {
                item.uid == runner
                    && item.mode & (libc::S_IFMT | 0o111) == libc::S_IFREG
                    && p.extension().is_some_and(|ext| ext == "log")
                    && !self.required.contains(&(item.device, item.inode))
            }) {
                self.outputs
                    .extend(leaves.map(|(_, item)| ((item.device, item.inode), directory)));
                self.directories.insert(key);
            }
        }
    }

    fn writer(&self, program: Key, output: Key) -> bool {
        self.programs
            .get(&program)
            .is_some_and(|parent| self.outputs.get(&output) == Some(parent))
    }

    fn excluded(&self) -> Objects {
        self.programs
            .keys()
            .chain(self.outputs.keys())
            .chain(&self.directories)
            .copied()
            .collect()
    }

    fn services_disjoint(&self, pair: &super::HostedPair) -> Result<(), ()> {
        // Reject additional service processes or nested groups. Check every
        // thread, including those with a private descriptor table.
        let forbidden = self.excluded();
        let mut budget = MAX_TOTAL_FILE_DESCRIPTORS;
        for (service, unit) in pair.0.iter().zip(super::UNITS) {
            let group = PathBuf::from(format!("/sys/fs/cgroup/system.slice/{unit}"));
            let pid = service.process.pid;
            if read_bounded(&group.join("cgroup.procs"), 128).map_err(|_| ())?
                != format!("{pid}\n").as_bytes()
                || !read_bounded(&group.join("cgroup.stat"), 4096)
                    .map_err(|_| ())?
                    .split(|b| *b == b'\n')
                    .filter_map(|line| line.strip_prefix(b"nr_descendants "))
                    .eq([b"0".as_slice()])
            {
                return Err(());
            }
            let root = PathBuf::from(format!("/proc/{pid}"));
            check_maps(
                &read_bounded(&root.join("maps"), 4 * 1024 * 1024).map_err(|_| ())?,
                &forbidden,
                None,
            )?;
            let mut count = 0;
            for entry in fs::read_dir(root.join("task")).map_err(|_| ())? {
                count += 1;
                if count > MAX_PROCESSES {
                    return Err(());
                }
                let task = entry.map_err(|_| ())?.path();
                let cwd = fs::metadata(task.join("cwd")).map_err(|_| ())?;
                if forbidden.contains(&(cwd.dev(), cwd.ino())) {
                    return Err(());
                }
                for (i, entry) in fs::read_dir(task.join("fd")).map_err(|_| ())?.enumerate() {
                    budget = budget.checked_sub(1).ok_or(())?;
                    if i >= MAX_FILE_DESCRIPTORS_PER_PROCESS {
                        return Err(());
                    }
                    let m = fs::metadata(entry.map_err(|_| ())?.path()).map_err(|_| ())?;
                    if forbidden.contains(&(m.dev(), m.ino())) {
                        return Err(());
                    }
                }
            }
            if count == 0 {
                return Err(());
            }
        }
        Ok(())
    }
}

fn write_only(info: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(info) else {
        return false;
    };
    let mut flags = text
        .lines()
        .filter_map(|line| line.strip_prefix("flags:\t"));
    let Some(value) = flags.next().and_then(|v| i32::from_str_radix(v, 8).ok()) else {
        return false;
    };
    value & (libc::O_PATH | libc::O_ACCMODE) == libc::O_WRONLY && flags.next().is_none()
}

fn output_handle(root: &Path, fd: &Path, key: Key, scope: &Scope) -> Option<Key> {
    if !scope.outputs.contains_key(&key) {
        return None;
    }
    let name = fd.file_name()?;
    let exe = fs::metadata(root.join("exe")).ok()?;
    let program = (exe.dev(), exe.ino());
    (scope.writer(program, key)
        && read_bounded(&root.join("fdinfo").join(name), 8192).is_ok_and(|info| write_only(&info))
        && fs::metadata(fd).is_ok_and(|m| (m.dev(), m.ino()) == key))
    .then_some(program)
}

pub(super) fn check_prior_references(
    guards: &[Guard],
    runner: u32,
    pair: &super::HostedPair,
) -> Result<Scope, ()> {
    let objects: Objects = guards
        .iter()
        .flat_map(|guard| guard.startup.values().map(|id| (id.device, id.inode)))
        .collect();
    if objects.is_empty() || runner == 0 {
        return Err(());
    }
    let mut required = Objects::new();
    for service in &pair.0 {
        let executable = service.executable.last().ok_or(())?;
        required.insert((executable.device, executable.inode));
        for path in &service.startup_files {
            let id = guards.iter().find_map(|g| g.startup.get(path)).ok_or(())?;
            required.insert((id.device, id.inode));
        }
    }
    if !required.is_subset(&objects) {
        return Err(());
    }
    let end = Instant::now() + Duration::from_secs(2);
    let mut scope = Scope {
        required,
        ..Scope::default()
    };
    for g in guards {
        scope.collect(&g.startup, runner);
    }
    scope.services_disjoint(pair)?;
    let mut scan = ProcessScan::default();
    let processes = numeric_process_entries(Path::new("/proc"), &mut scan).ok_or(())?;
    if !scan.bounds_exceeded.is_empty() || !scan.unavailable_inputs.is_empty() {
        return Err(());
    }
    let mut remaining = MAX_PROCESSES;
    // Threads can have independent working directories and descriptor tables.
    // Allow repeated views of the same table within one bounded scan.
    let mut descriptors = MAX_TOTAL_FILE_DESCRIPTORS * 8;
    for (_, process) in processes {
        let Ok(process_pin) = pin(&process) else {
            if matches!(process.try_exists(), Ok(false)) {
                continue;
            }
            return Err(());
        };
        let tasks = PathBuf::from(format!("/proc/self/fd/{}/task", process_pin.as_raw_fd()));
        let mut entries = match fs::read_dir(tasks) {
            Ok(entries) => entries.peekable(),
            Err(e)
                if e.kind() == ErrorKind::NotFound && matches!(process.try_exists(), Ok(false)) =>
            {
                continue;
            }
            Err(_) => return Err(()),
        };
        if entries.peek().is_none() && !matches!(process.try_exists(), Ok(false)) {
            return Err(());
        }
        let mut mapped = false;
        for entry in entries {
            remaining = remaining.checked_sub(1).ok_or(())?;
            if Instant::now() >= end {
                return Err(());
            }
            let task = entry.map_err(|_| ())?.path();
            let Ok(pin) = pin(&task) else {
                if !matches!(task.try_exists(), Ok(false)) {
                    return Err(());
                }
                continue;
            };
            let root = PathBuf::from(format!("/proc/self/fd/{}", pin.as_raw_fd()));
            match check_task(
                &root,
                runner,
                &objects,
                &mut scope,
                &mut mapped,
                &mut descriptors,
            ) {
                Ok(()) => (),
                Err(AcquisitionError::Missing) if matches!(task.try_exists(), Ok(false)) => (),
                Err(_) => return Err(()),
            }
        }
    }
    scope.services_disjoint(pair)?;
    (Instant::now() < end).then_some(scope).ok_or(())
}

fn check_task(
    root: &Path,
    runner: u32,
    objects: &Objects,
    scope: &mut Scope,
    mapped: &mut bool,
    descriptors: &mut usize,
) -> Result<(), AcquisitionError> {
    use AcquisitionError::{Malformed, TooLarge, Unavailable};
    let status = read_bounded(&root.join("status"), 16384)?;
    let mut rows = status
        .split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"Uid:"));
    let ids = std::str::from_utf8(rows.next().ok_or(Malformed)?)
        .map_err(|_| Malformed)?
        .split_ascii_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Malformed)?;
    if ids.len() != 4 || rows.next().is_some() {
        return Err(Malformed);
    }
    if ids.iter().all(|id| *id == 0) {
        return Ok(());
    }
    if ids.contains(&runner)
        && (!same_object(&root.join("ns/mnt"), Path::new("/proc/self/ns/mnt"))
            .map_err(|_| Unavailable)?
            || !same_object(&root.join("root"), Path::new("/")).map_err(|_| Unavailable)?)
    {
        return Err(Unavailable);
    }
    for name in ["root", "cwd"] {
        let m = fs::metadata(root.join(name)).map_err(acquisition_io)?;
        if objects.contains(&(m.dev(), m.ino())) {
            // A working directory refers to the original mount. Only the
            // pinned directories sealed by Guard::protect qualify, regardless
            // of which account holds them. A different root never qualifies.
            if name == "cwd" && m.is_dir() && scope.parents.contains(&(m.dev(), m.ino())) {
                continue;
            }
            return Err(Unavailable);
        }
    }
    // A vanished task must not leave a partially verified writer behind.
    let mut writers = BTreeMap::new();
    for (index, entry) in fs::read_dir(root.join("fd"))
        .map_err(acquisition_io)?
        .enumerate()
    {
        if index >= MAX_FILE_DESCRIPTORS_PER_PROCESS {
            return Err(TooLarge);
        }
        *descriptors = descriptors.checked_sub(1).ok_or(TooLarge)?;
        let fd = entry.map_err(acquisition_io)?.path();
        match fs::metadata(&fd) {
            Ok(m) if !objects.contains(&(m.dev(), m.ino())) => (),
            Ok(m) if ids.iter().all(|uid| *uid == runner) => {
                let key = (m.dev(), m.ino());
                let program = output_handle(root, &fd, key, scope).ok_or(Unavailable)?;
                if scope
                    .writers
                    .get(&key)
                    .or_else(|| writers.get(&key))
                    .is_some_and(|prior| *prior != program)
                {
                    return Err(Unavailable);
                }
                writers.insert(key, program);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            _ => {
                return Err(Unavailable);
            }
        }
    }
    // Threads share memory. A mapping can survive closing its descriptor.
    if !*mapped {
        let maps = read_bounded(&root.join("maps"), 4 * 1024 * 1024)?;
        // A separate runner program can privately map its own executable.
        // This never allows a mapping of either service or any startup input.
        let program = if ids.iter().all(|uid| *uid == runner) {
            let exe = fs::metadata(root.join("exe")).map_err(acquisition_io)?;
            let key = (exe.dev(), exe.ino());
            (exe.is_file() && scope.programs.contains_key(&key)).then_some(key)
        } else {
            None
        };
        check_maps(&maps, objects, program).map_err(|_| Malformed)?;
        *mapped = true;
    }
    scope.writers.extend(writers);
    Ok(())
}

fn check_maps(maps: &[u8], objects: &Objects, program: Option<Key>) -> Result<(), ()> {
    for line in maps.strip_suffix(b"\n").ok_or(())?.split(|b| *b == b'\n') {
        let mut fields = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let mode = fields.nth(1).ok_or(())?;
        let dev = std::str::from_utf8(fields.nth(1).ok_or(())?).map_err(|_| ())?;
        let (major, minor) = dev.split_once(':').ok_or(())?;
        let device = libc::makedev(
            u32::from_str_radix(major, 16).map_err(|_| ())?,
            u32::from_str_radix(minor, 16).map_err(|_| ())?,
        );
        let inode = std::str::from_utf8(fields.next().ok_or(())?)
            .map_err(|_| ())?
            .parse::<u64>()
            .map_err(|_| ())?;
        let key = (device, inode);
        let private = matches!(mode, [b'r' | b'-', b'w' | b'-', b'x' | b'-', b'p']);
        if objects.contains(&key) && !(private && Some(key) == program) {
            return Err(());
        }
    }
    Ok(())
}

fn startup_tree(root: &File, path: &Path) -> Result<StartupTree, ()> {
    fn visit(file: &File, path: &Path, mount: u64, tree: &mut StartupTree) -> Result<(), ()> {
        if tree.len() >= MAX_ENTRIES
            || path.components().count() > 24
            || path.as_os_str().len() >= libc::PATH_MAX as usize
            || mount_id(file)? != mount
        {
            return Err(());
        }
        let m = file.metadata().map_err(|_| ())?;
        if !(m.is_dir() || (m.is_file() && m.nlink() == 1 && m.mode() & 0o6000 == 0)) {
            return Err(());
        }
        let id = Identity {
            device: m.dev(),
            inode: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            file: Some((m.ctime(), m.ctime_nsec(), m.len())),
        };
        if tree.insert(path.to_owned(), id).is_some() {
            return Err(());
        }
        if m.is_dir() {
            let parent = format!("/proc/self/fd/{}", file.as_raw_fd());
            for entry in fs::read_dir(parent).map_err(|_| ())? {
                let entry = entry.map_err(|_| ())?;
                let child = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(entry.path())
                    .map_err(|_| ())?;
                visit(&child, &path.join(entry.file_name()), mount, tree)?;
            }
        }
        Ok(())
    }
    let mut tree = BTreeMap::new();
    visit(root, path, mount_id(root)?, &mut tree)?;
    Ok(tree)
}

fn pin(path: impl AsRef<Path>) -> Result<File, ()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())
}

fn directory(file: &File) -> Result<Directory, ()> {
    let m = file.metadata().map_err(|_| ())?;
    if !m.is_dir() || m.nlink() == 0 || m.ino() == 0 {
        return Err(());
    }
    Ok((m.dev(), m.ino(), m.uid(), m.gid(), m.mode()))
}

fn mount_id(file: &File) -> Result<u64, ()> {
    let path = format!("/proc/self/fdinfo/{}", file.as_raw_fd());
    let data = read_bounded(Path::new(&path), 8192).map_err(|_| ())?;
    let mut ids = std::str::from_utf8(&data)
        .map_err(|_| ())?
        .lines()
        .filter_map(|line| line.strip_prefix("mnt_id:\t"));
    let id = ids.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
    (id != 0 && ids.next().is_none()).then_some(id).ok_or(())
}

// A bind remount may clear omitted restrictions. Forward only reviewed VFS
// flags, never arbitrary fields from mountinfo or filesystem-specific options.
fn remount_options(flags: &str) -> Result<String, ()> {
    let mut parts = flags.split(',');
    if !matches!(parts.next(), Some("rw" | "ro")) {
        return Err(());
    }
    let mut options = String::from("remount,bind,ro");
    for part in parts {
        if !matches!(
            part,
            "nosuid" | "nodev" | "noexec" | "noatime" | "nodiratime" | "relatime" | "nosymfollow"
        ) {
            return Err(());
        }
        options.push(',');
        options.push_str(part);
    }
    Ok(options)
}

// A running container may pin its network namespace as a mount. Linux
// reports a namespace identifier instead of an absolute filesystem root.
fn network_namespace(device: &str, root: &str, source: &str) -> bool {
    let number = |s: &str| {
        s.as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'1'..=b'9'))
            && s.parse::<u32>().is_ok()
    };
    source.split_ascii_whitespace().next() == Some("nsfs")
        && device.strip_prefix("0:").is_some_and(number)
        && root
            .strip_prefix("net:[")
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(number)
}

fn check_mounts<'a>(
    info: &'a str,
    path: &str,
    original: u64,
    visible: u64,
) -> Result<(&'a str, bool), ()> {
    let mut parent = None;
    let mut bind = None;
    for line in info.lines() {
        let (prefix, source) = line.split_once(" - ").ok_or(())?;
        if source.split_ascii_whitespace().count() < 3 {
            return Err(());
        }
        let mut fields = prefix.split_ascii_whitespace();
        let id = fields.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        let above = fields.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        let device = fields.next().ok_or(())?;
        let root = fields.next().ok_or(())?;
        let target = fields.next().ok_or(())?;
        let flags = fields.next().ok_or(())?;
        if id == 0
            || above == 0
            || (!root.starts_with('/')
                && (id == original
                    || id == visible
                    || Path::new(path).starts_with(target)
                    || !network_namespace(device, root, source)))
            || !target.starts_with('/')
            || (visible != original && above == visible)
            || target
                .strip_prefix(path)
                .is_some_and(|tail| tail.starts_with('/'))
        {
            return Err(());
        }
        if id == original {
            let relative = Path::new(path).strip_prefix(target).map_err(|_| ())?;
            if parent
                .replace((device, Path::new(root).join(relative), flags))
                .is_some()
            {
                return Err(());
            }
        }
        if (target == path || (id == visible && visible != original))
            && (visible == original
                || id != visible
                || above != original
                || target != path
                || bind
                    .replace((device, Path::new(root).to_owned(), flags))
                    .is_some())
        {
            return Err(());
        }
    }
    let (device, root, flags) = parent.ok_or(())?;
    // Another bind of the same tree (including an ancestor or descendant)
    // would leave a second path outside the guard. The source mount need
    // not be the first record, so check aliases after resolving its root.
    for line in info.lines() {
        let mut fields = line.split_ascii_whitespace();
        let id = fields.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        if id != original && id != visible && fields.nth(1) == Some(device) {
            let other = Path::new(fields.next().ok_or(())?);
            if !other.is_absolute() || root.starts_with(other) || other.starts_with(&root) {
                return Err(());
            }
        }
    }
    let bound_flags = if visible == original {
        flags
    } else {
        let (bound_device, bound_root, bound_flags) = bind.ok_or(())?;
        if bound_device != device || bound_root != root {
            return Err(());
        }
        bound_flags
    };
    let read_only = bound_flags.split(',').next() == Some("ro");
    if bound_flags != flags
        && !(read_only && flags.strip_prefix("rw") == bound_flags.strip_prefix("ro"))
    {
        return Err(());
    }
    Ok((flags, read_only))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_mappings_of_guarded_objects_even_without_a_live_descriptor() {
        let objects = Objects::from([(libc::makedev(8, 513), 13)]);
        let check = |line: &[u8]| check_maps(line, &objects, None);
        assert!(check(b"0-1 rw-s 0 08:201 13\n").is_err());
        assert!(check(b"0-1 r--p 0 08:201 13 /other\n").is_err());
        assert!(check(b"0-1 rw-s 0 08:202 13\n0-1 r--p 0 08:201 14 /\xff\n").is_ok());
        for row in [
            "",
            "0-1 r--p 0 08:201 14",
            "0-1 r--p 0 08:201\n",
            "0-1 r--p 0 ? 13\n",
        ] {
            assert!(check(row.as_bytes()).is_err());
        }
    }

    #[test]
    fn require_positive_write_only_evidence_for_an_independent_output() {
        assert!(write_only(b"flags:\t0100001\n"));
        for info in [
            b"flags:\t0100000\n".as_slice(),
            b"flags:\t0100002\n",
            b"flags:\t1\nflags:\t1\n",
            b"flags:\t?\n",
            b"",
        ] {
            assert!(!write_only(info));
        }
        let make = |inode, mode| Identity {
            device: 1,
            inode,
            uid: 1,
            gid: 1,
            mode,
            file: None,
        };
        let dir = PathBuf::from("tree/logs");
        let log = dir.join("sample.log");
        let mut tree = StartupTree::from([
            (PathBuf::from("tree"), make(4, libc::S_IFDIR | 0o755)),
            (dir.clone(), make(1, libc::S_IFDIR | 0o700)),
            (log.clone(), make(2, libc::S_IFREG | 0o600)),
        ]);
        let check = |tree: &StartupTree, required: Objects| {
            let mut scope = Scope {
                required,
                ..Scope::default()
            };
            scope.collect(tree, 1);
            scope.outputs.contains_key(&(1, 2))
        };
        assert!(check(&tree, Objects::new()));
        assert!(!check(&tree, Objects::from([(1, 2)])));
        tree.insert(dir.join("input.log"), make(5, libc::S_IFREG | 0o600));
        assert!(!check(&tree, Objects::from([(1, 5)])));
        tree.get_mut(&log).unwrap().mode |= 0o100;
        assert!(!check(&tree, Objects::new()));
        tree.get_mut(&log).unwrap().mode &= !0o100;
        tree.insert(dir.join("input"), make(3, libc::S_IFREG | 0o600));
        assert!(!check(&tree, Objects::new()));
    }

    #[test]
    fn separate_installations_do_not_share_output_permissions() {
        let mut scope = Scope::default();
        scope.programs.insert((1, 2), (1, 1));
        scope.outputs.insert((1, 3), (1, 1));
        scope.programs.insert((1, 5), (1, 4));
        assert!(scope.writer((1, 2), (1, 3)));
        assert!(!scope.writer((1, 5), (1, 3)));
        assert!(!scope.writer((1, 7), (1, 8)));
    }

    #[test]
    fn only_private_regions_of_the_other_program_qualify() {
        let key = (libc::makedev(8, 513), 13);
        let objects = Objects::from([key, (key.0, 14)]);
        let check = |rows: &[u8]| check_maps(rows, &objects, Some(key));
        let text = b"0-1 r-xp 0 08:201 13\n1-2 rw-p 0 08:201 13\n";
        assert!(check(text).is_ok());
        assert!(check_maps(text, &objects, None).is_err());
        for extra in [
            "2-3 r--s 0 08:201 13\n",
            "2-3 rw-s 0 08:201 13\n",
            "2-3 xxxp 0 08:201 13\n",
            "2-3 rw-p 0 08:201 14\n",
        ] {
            assert!(check(&[text.as_slice(), extra.as_bytes()].concat()).is_err());
        }
    }

    #[test]
    fn only_a_guarded_working_directory_may_retain_the_original_reference() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("fence-startup-ref-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let file = root.join("startup");
        let dir = root.join("tree");
        let fd = root.join("fd");
        fs::create_dir(&fd).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(&file, b"data").unwrap();
        fs::write(root.join("status"), b"Uid:\t1\t1\t1\t1\n").unwrap();
        fs::write(root.join("maps"), b"0-1 r--p 0 00:00 0\n").unwrap();
        symlink("/", root.join("root")).unwrap();
        symlink("/", root.join("cwd")).unwrap();
        let objects = Objects::from([&file, &dir].map(|path| {
            let m = fs::metadata(path).unwrap();
            (m.dev(), m.ino())
        }));
        let check = |runner, mut limit| {
            check_task(
                &root,
                runner,
                &objects,
                &mut Scope::default(),
                &mut false,
                &mut limit,
            )
        };
        assert!(check(2, 1).is_ok());
        assert!(check(1, 1).is_err()); // runner namespace unknown
        for path in [&file, &dir] {
            symlink(path, fd.join("1")).unwrap();
            assert!(check(2, 1).is_err());
            fs::remove_file(fd.join("1")).unwrap();
        }
        symlink("/", fd.join("1")).unwrap();
        assert!(check(2, 1).is_ok());
        assert!(check(2, 0).is_err());
        fs::remove_file(fd.join("1")).unwrap();
        fs::remove_file(root.join("cwd")).unwrap();
        symlink(&dir, root.join("cwd")).unwrap();
        assert!(check(2, 1).is_err());
        let mut scope = Scope::default();
        let m = fs::metadata(&dir).unwrap();
        scope.parents.insert((m.dev(), m.ino()));
        let guarded = |scope: &mut Scope| check_task(&root, 2, &objects, scope, &mut false, &mut 1);
        assert!(guarded(&mut scope).is_ok());
        symlink(&file, fd.join("1")).unwrap();
        assert!(guarded(&mut scope).is_err());
        fs::remove_file(fd.join("1")).unwrap();
        fs::remove_file(root.join("root")).unwrap();
        symlink(&dir, root.join("root")).unwrap();
        assert!(guarded(&mut scope).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reject_a_runner_writer_to_a_sibling_even_when_the_path_is_read_only() {
        use std::io::Write;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = std::env::temp_dir().join(format!("fence-sibling-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let tree = root.join("tree");
        fs::create_dir(&tree).unwrap();
        fs::write(tree.join("startup"), b"input").unwrap();
        let sibling = tree.join("sibling");
        let mut writer = File::create_new(&sibling).unwrap();
        fs::set_permissions(&sibling, fs::Permissions::from_mode(0o400)).unwrap();
        let dir = pin(&tree).unwrap();
        let baseline = startup_tree(&dir, &tree).unwrap();
        let objects = baseline.values().map(|id| (id.device, id.inode)).collect();

        fs::write(root.join("status"), b"Uid:\t1\t1\t1\t1\n").unwrap();
        fs::write(root.join("maps"), b"0-1 r--p 0 00:00 0\n").unwrap();
        fs::create_dir(root.join("ns")).unwrap();
        symlink("/proc/self/ns/mnt", root.join("ns/mnt")).unwrap();
        symlink("/", root.join("root")).unwrap();
        symlink("/", root.join("cwd")).unwrap();
        fs::create_dir(root.join("fd")).unwrap();
        symlink("/proc/self/exe", root.join("exe")).unwrap();
        let mut scope = Scope::default();
        let scan = |scope: &mut Scope| check_task(&root, 1, &objects, scope, &mut false, &mut 1);
        assert!(scan(&mut scope).is_ok());
        symlink(
            format!("/proc/self/fd/{}", writer.as_raw_fd()),
            root.join("fd/1"),
        )
        .unwrap();
        assert!(scan(&mut scope).is_err());
        fs::create_dir(root.join("fdinfo")).unwrap();
        let info = root.join("fdinfo/1");
        fs::write(&info, b"flags:\t0100001\n").unwrap();
        let exe = fs::metadata(root.join("exe")).unwrap();
        let program = (exe.dev(), exe.ino());
        let output = &baseline[&sibling];
        let key = (output.device, output.inode);
        scope.outputs.insert(key, (1, 1));
        scope.outputs.insert((1, 2), (1, 1)); // eligible but unopened
        assert!(scan(&mut scope).is_err()); // unrelated program
        scope.programs.insert(program, (1, 3));
        assert!(scan(&mut scope).is_err()); // different installation
        scope.programs.insert(program, (1, 1));
        fs::write(&info, b"flags:\t0100002\n").unwrap();
        assert!(scan(&mut scope).is_err());
        assert!(scope.writers.is_empty());
        fs::write(&info, b"flags:\t0100001\n").unwrap();
        fs::remove_file(root.join("maps")).unwrap();
        assert!(scan(&mut scope).is_err());
        assert!(scope.writers.is_empty());
        fs::write(root.join("maps"), b"0-1 r--p 0 00:00 0\n").unwrap();
        scan(&mut scope).unwrap();
        scan(&mut scope).unwrap();
        assert_eq!(scope.writers, BTreeMap::from([(key, program)]));
        scope.writers.insert(key, (1, 4));
        assert!(scan(&mut scope).is_err()); // conflicting program
        assert_eq!(scope.writers[&key], (1, 4));
        writer.write_all(b"changed").unwrap();
        assert!(startup_tree(&dir, &tree).unwrap() != baseline);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn startup_tree_refuses_aliases_and_rechecks_all_siblings() {
        let root = std::env::temp_dir().join(format!("fence-startup-tree-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let dir = pin(&root).unwrap();
        let path = root.join("startup");
        fs::write(&path, b"data").unwrap();
        let baseline = startup_tree(&dir, &root).unwrap();
        fs::write(&path, b"changed").unwrap();
        assert!(startup_tree(&dir, &root).unwrap() != baseline);
        let other = root.join("alias");
        fs::hard_link(&path, &other).unwrap();
        assert!(startup_tree(&dir, &root).is_err());
        fs::remove_file(&other).unwrap();
        std::os::unix::fs::symlink(&path, &other).unwrap();
        assert!(startup_tree(&dir, &root).is_err());
        fs::remove_file(other).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn remount_keeps_restrictions_and_refuses_unknown_options() {
        assert_eq!(
            remount_options("rw,nosuid,nodev,noexec,relatime,nosymfollow").unwrap(),
            "remount,bind,ro,nosuid,nodev,noexec,relatime,nosymfollow"
        );
        for flags in [
            "",
            "ro,rw",
            "rw,",
            "rw,noexec,exec",
            "rw,move",
            "rw,unknown",
        ] {
            assert!(remount_options(flags).is_err());
        }
    }

    #[test]
    fn only_the_read_only_transition_can_change_the_bind_flags() {
        let parent = "7 1 8:1 / / rw,nosuid,nodev,noexec,relatime - ext4 example rw\n";
        let bind =
            "8 7 8:1 /opt/example /opt/example ro,nosuid,nodev,noexec,relatime - ext4 example rw\n";
        let verify = |line: &str| {
            check_mounts(&format!("{parent}{line}"), "/opt/example", 7, 8).map(|(_, ro)| ro)
        };
        assert_eq!(verify(bind), Ok(true));
        // The intermediate writable bind is identifiable for rollback only.
        assert_eq!(verify(&bind.replace("ro,", "rw,")), Ok(false));
        for flag in ["nosuid,", "nodev,", "noexec,", ",relatime"] {
            assert!(verify(&bind.replace(flag, "")).is_err());
        }
        assert!(verify(&bind.replace("ro,", "ro,rw,")).is_err());
    }

    #[test]
    fn only_unrelated_network_namespace_mounts_can_have_non_path_roots() {
        let parent = "7 1 8:1 / / rw - ext4 example rw\n";
        let bind = "8 7 8:1 /opt/example /opt/example ro - ext4 example rw\n";
        let ns = "9 7 0:4 net:[123] /run/example rw - nsfs nsfs rw\n";
        for (visible, mounts) in [(7, parent.to_owned()), (8, format!("{parent}{bind}"))] {
            let verify = |extra: &str| {
                check_mounts(&format!("{extra}{mounts}"), "/opt/example", 7, visible).is_ok()
            };
            assert!(verify(ns));
            assert!(check_mounts(&format!("{mounts}{ns}"), "/opt/example", 7, visible).is_ok());
            for (from, to) in [
                ("net:[123]", "relative"),
                ("net:[123]", "net:[0]"),
                ("net:[123]", "net:[+1]"),
                ("net:[123]", "net:[12x]"),
                ("net:[123]", "net:[123]/child"),
                ("nsfs nsfs", "ext4 nsfs"),
                ("0:4", "8:1"),
                ("0:4", "0:x"),
                ("9 7", "7 7"),
                ("/run/example", "/opt"),
                ("/run/example", "/opt/example"),
                ("/run/example", "/opt/example/child"),
            ] {
                assert!(!verify(&ns.replace(from, to)));
            }
            assert!(!verify(&format!(
                "{ns}10 7 8:1 /opt /elsewhere rw - ext4 example rw\n"
            )));
            assert!(
                check_mounts(
                    &format!("{ns}{mounts}").replace("8:1", "0:4"),
                    "/opt/example",
                    7,
                    visible
                )
                .is_err()
            );
        }
        for row in [ns.replace("9 7", "9 8"), ns.replace("9 7", "8 7")] {
            assert!(check_mounts(&format!("{parent}{bind}{row}"), "/opt/example", 7, 8).is_err());
        }
    }

    #[test]
    fn reject_overlapping_aliases_before_setup_and_while_guarded() {
        let parent = "7 1 8:1 / / rw - ext4 example rw\n";
        let bind = "8 7 8:1 /opt/example /opt/example ro - ext4 example rw\n";
        for root in ["/", "/opt", "/opt/example", "/opt/example/files"] {
            let alias = format!("9 7 8:1 {root} /elsewhere rw - ext4 example rw\n");
            assert!(check_mounts(&format!("{alias}{parent}"), "/opt/example", 7, 7).is_err());
            assert!(check_mounts(&format!("{parent}{bind}{alias}"), "/opt/example", 7, 8).is_err());
        }
    }

    #[test]
    fn require_one_exact_bind_without_nested_mounts_or_changed_permissions() {
        let parent = "7 1 8:1 / / rw,nodev - ext4 example rw\n";
        let bind = "8 7 8:1 /opt/example /opt/example rw,nodev - ext4 example rw\n";
        let verify = |info: &str, id| check_mounts(info, "/opt/example", 7, id).map(|(_, ro)| ro);
        let mounted = format!("{parent}{bind}");
        assert!(verify(parent, 7).is_ok());
        assert!(verify(&mounted, 8).is_ok());
        assert!(verify(&mounted, 7).is_err());
        assert!(verify(parent, 8).is_err());
        assert!(verify(bind, 8).is_err());
        let sibling = "9 7 8:1 /other /opt/example-other rw - ext4 example rw\n";
        assert!(verify(&format!("{mounted}{sibling}"), 8).is_ok());
        let nested = "9 8 8:1 /other /opt/example/sub rw - ext4 example rw\n";
        assert!(verify(&format!("{parent}{nested}"), 7).is_err());
        assert!(verify(&format!("{mounted}{nested}"), 8).is_err());
        for extra in [
            parent,
            bind,
            "broken",
            "9 7 8:1 /other /opt/example-other rw",
            &sibling.replace("9 7", "8 7"),
            &sibling.replace("9 7", "9 8"),
        ] {
            assert!(verify(&format!("{mounted}{extra}"), 8).is_err());
        }
        for (old, new) in [
            ("8 7", "8 6"),
            ("8 7", "9 7"),
            ("8:1", "8:2"),
            ("rw,nodev", "rw"),
            ("/opt/example /", "/other /"),
            (" /opt/example rw", " /other rw"),
        ] {
            assert!(verify(&format!("{parent}{}", bind.replace(old, new)), 8).is_err());
        }
    }
}
