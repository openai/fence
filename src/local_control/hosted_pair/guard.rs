//! Make the service directory read-only at its verified host path. A bind does
//! not revoke descriptors opened before setup or establish code provenance.
use super::{Identity, TrustedExecutable, TrustedExecutableSet, fixed_command, read_bounded};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type Directory = (u64, u64, u32, u32, u32);

pub(in crate::local_control) struct Guard {
    path: String,
    parent: File,
    original: File,
    expected: Directory,
    original_mount: u64,
    startup: StartupTree,
    owned: Option<Mount>,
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
        self.startup
            .get(path)
            .is_some_and(|id| id.mode & libc::S_IFMT == libc::S_IFREG)
    }

    pub(in crate::local_control) fn verify(&self) -> bool {
        self.matches(true)
            && self.owned.as_ref().is_some_and(|held| {
                startup_tree(&held.file, Path::new(&self.path))
                    .is_ok_and(|tree| tree == self.startup)
            })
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
            || !root.starts_with('/')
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
            if root.starts_with(other) || other.starts_with(&root) {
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
