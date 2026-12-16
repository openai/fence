//! Private continuity checks for the hosted service pair.
//! Matching an existing process does not establish the provenance of its code.
use super::{
    MAX_PROCESS_FILE_BYTES, OwnershipDetail, ProcessPin, TrustedExecutableSet, domain_hash,
    observe_process, read_bounded,
};
use crate::{
    lockdown::{fixed_command, fixed_command_with_timeout},
    trusted_executable::TrustedExecutable,
};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

mod guard;
mod relay;
pub(super) use guard::Guard;
pub(super) use relay::Relay;

const UNITS: [&str; 2] = [
    "egress-outbound-proxy.service",
    "egress-dns-resolver.service",
];
const PROPERTIES: &str = "--property=Id,LoadState,ActiveState,SubState,MainPID,ControlGroup,FragmentPath,DropInPaths,InvocationID,ExecStart,NeedDaemonReload,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecStop,ExecStopPost,EnvironmentFiles,Environment,PassEnvironment,RootDirectory,RootImage,WorkingDirectory";

#[derive(Eq, PartialEq)]
pub(crate) struct HostedPair([Service; 2]);

#[derive(Eq, PartialEq)]
struct Service {
    process: ProcessPin,
    invocation: String,
    path_fingerprint: String,
    command: String,
    arguments: String,
    startup_files: Vec<PathBuf>,
    directory_acls: Option<String>,
    fragment: Vec<Identity>,
    executable: Vec<Identity>,
    anchor: Option<PathBuf>,
}

#[derive(Clone, Eq, PartialEq)]
struct Identity {
    device: u64,
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    // Directory contents change during ordinary jobs. Pin directory identity
    // and permissions, and include change time and length for each file.
    file: Option<(i64, i64, u64)>,
}

// A diagnostic recheck must not give each command a fresh observation budget.
fn read_command(
    tools: &TrustedExecutableSet,
    executable: TrustedExecutable,
    args: &[&str],
    deadline: Option<Instant>,
) -> Result<std::process::Output, ()> {
    match deadline {
        Some(end) => {
            let remaining = end.checked_duration_since(Instant::now()).ok_or(())?;
            fixed_command_with_timeout(tools, executable, args, remaining)
        }
        None => fixed_command(tools, executable, args),
    }
    .map_err(|_| ())
}

impl HostedPair {
    pub(super) fn capture(
        tools: &TrustedExecutableSet,
        deadline: Option<Instant>,
    ) -> Result<Option<Self>, ()> {
        if !tools.supports_hosted_egress() {
            return Err(());
        }
        let [proxy, resolver] = UNITS.map(|name| {
            let output = read_command(
                tools,
                TrustedExecutable::Systemctl,
                &["show", "--no-pager", "--all", PROPERTIES, "--", name],
                deadline,
            )?;
            if !output.status.success() || !output.stderr.is_empty() {
                return Err(());
            }
            let text = std::str::from_utf8(&output.stdout).map_err(|_| ())?;
            parse(name, text)?
                .map(|unit| unit.pin(tools, deadline))
                .transpose()
        });
        Self::pair(proxy?, resolver?)
    }

    fn pair(proxy: Option<Service>, resolver: Option<Service>) -> Result<Option<Self>, ()> {
        match (proxy, resolver) {
            (None, None) => Ok(None),
            (Some(a), Some(b))
                if a.process.pid != b.process.pid && a.invocation != b.invocation =>
            {
                Ok(Some(Self([a, b])))
            }
            _ => Err(()),
        }
    }

    pub(super) fn install_guards(
        &self,
        tools: &TrustedExecutableSet,
        guards: &mut Vec<Guard>,
    ) -> Result<(), ()> {
        let mut anchors = BTreeMap::new();
        for service in &self.0 {
            if let Some(path) = &service.anchor {
                let expected = service.executable.get(2).ok_or(())?;
                if anchors
                    .insert(path, expected)
                    .is_some_and(|prior| prior != expected)
                {
                    return Err(());
                }
            }
        }
        for (path, expected) in anchors {
            guards.push(Guard::install(tools, path, expected)?);
        }
        let runner = tools.reviewed_runner().map_err(|_| ())?.0;
        let scope = guard::check_prior_references(guards, runner, self)?;
        for guard in guards.iter_mut() {
            guard.protect(tools, &scope)?;
        }
        let after = guard::check_prior_references(guards, runner, self)?;
        (scope.writers == after.writers).then_some(()).ok_or(())
    }

    pub(super) fn guards_match(&self, guards: &mut [Guard]) -> bool {
        let [a, b] = &self.0;
        let count = usize::from(a.anchor.is_some())
            + usize::from(b.anchor.is_some() && a.anchor != b.anchor);
        guards.len() == count
            && guards.iter_mut().all(Guard::verify)
            && self.0.iter().all(|service| {
                service
                    .startup_files
                    .iter()
                    .all(|path| guards.iter().any(|guard| guard.protects_file(path)))
            })
    }

    pub(super) fn recheck_absence(
        current: Result<Option<Self>, ()>,
    ) -> Result<(), OwnershipDetail> {
        match current {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(OwnershipDetail::HostedPairAppeared),
            Err(()) => Err(OwnershipDetail::HostedAbsenceUnverified),
        }
    }

    pub(super) fn recheck(
        &self,
        guards: &mut [Guard],
        capture: impl FnOnce() -> Result<Option<Self>, ()>,
    ) -> Result<(), OwnershipDetail> {
        if !self.guards_match(guards) {
            return Err(OwnershipDetail::HostedDirectoryGuardUnverified);
        }
        let current = capture().map(|value| {
            value.map(|mut pair| {
                // Setting inode flags changes ctime. The guard first verifies the
                // exact post-seal identity. Compare only that transition to the
                // original pin, retaining every other service identity check.
                for service in &mut pair.0 {
                    if let Some(exe) = service.executable.last_mut() {
                        for guard in guards.iter() {
                            guard.compare_original(exe);
                        }
                    }
                }
                pair
            })
        });
        match current {
            Ok(Some(current)) if self == &current => Ok(()),
            Ok(Some(_)) => Err(OwnershipDetail::HostedServiceChanged),
            Ok(None) => Err(OwnershipDetail::HostedPairMissing),
            Err(()) => Err(OwnershipDetail::HostedPairUnverified),
        }
    }

    pub(super) fn role(
        &self,
        process: &ProcessPin,
        cgroup: &str,
        path_fingerprint: &str,
    ) -> Option<usize> {
        let unit = cgroup.strip_prefix("/system.slice/")?;
        self.0.iter().zip(UNITS).position(|(service, name)| {
            unit == name
                && &service.process == process
                && service.path_fingerprint == path_fingerprint
        })
    }
}

struct Unit<'a> {
    pid: u32,
    invocation: &'a str,
    cgroup: &'a str,
    fragment: &'a str,
    executable: &'a str,
    command: &'a str,
    argv: &'a str,
    environment: Option<&'a str>,
}

fn parse<'a>(name: &str, text: &'a str) -> Result<Option<Unit<'a>>, ()> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=').ok_or(())?;
        if fields.insert(key, value).is_some() {
            return Err(());
        }
    }
    let get = |key: &str| fields.get(key).copied().ok_or(());
    if get("Id")? != name || !get("DropInPaths")?.is_empty() {
        return Err(());
    }
    let fragment = get("FragmentPath")?;
    let pid = get("MainPID")?.parse::<u32>().map_err(|_| ())?;
    if get("LoadState")? == "not-found"
        && get("ActiveState")? == "inactive"
        && pid == 0
        && fragment.is_empty()
        // systemctl can omit the empty array of commands for a missing unit.
        && fields.get("ExecStart").is_none_or(|v| v.is_empty())
        && fields.get("ControlGroup").is_none_or(|v| v.is_empty())
    {
        return Ok(None);
    }
    let invocation = get("InvocationID")?;
    let cgroup = get("ControlGroup")?;
    if get("LoadState")? != "loaded"
        || get("ActiveState")? != "active"
        || get("SubState")? != "running"
        || get("NeedDaemonReload")? != "no"
        || pid <= 1
        || invocation.len() != 32
        || !invocation.bytes().all(|c| c.is_ascii_hexdigit())
        || invocation.bytes().all(|c| c == b'0')
        || cgroup.strip_prefix("/system.slice/") != Some(name)
        || !["/etc/systemd/system/", "/usr/lib/systemd/system/"]
            .iter()
            .any(|prefix| fragment.strip_prefix(prefix) == Some(name))
    {
        return Err(());
    }
    // systemctl omits empty command arrays even with --all. Refuse any
    // additional commands, alternate roots or external startup inputs.
    for key in [
        "ExecCondition",
        "ExecStartPre",
        "ExecStartPost",
        "ExecReload",
        "ExecStop",
        "ExecStopPost",
        "Environment",
        "PassEnvironment",
        "RootDirectory",
        "RootImage",
        "WorkingDirectory",
    ] {
        if fields.get(key).is_some_and(|value| !value.is_empty()) {
            return Err(());
        }
    }
    let environment = fields
        .get("EnvironmentFiles")
        .copied()
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_suffix(" (ignore_errors=no)").ok_or(()))
        .transpose()?;
    let command = get("ExecStart")?;
    let (executable, args) = command
        .strip_prefix("{ path=")
        .and_then(|s| s.strip_suffix(" }"))
        .and_then(|s| s.split_once(" ; argv[]="))
        .ok_or(())?;
    let (argv, metadata) = args.split_once(" ; ").ok_or(())?;
    if !executable.starts_with("/opt/")
        || argv.split(' ').next() != Some(executable)
        || metadata.contains(['{', '}'])
        || (argv != executable && environment.is_none())
    {
        return Err(());
    }
    Ok(Some(Unit {
        pid,
        invocation,
        cgroup,
        fragment,
        executable,
        command,
        argv,
        environment,
    }))
}

// Only a direct child of the protected tree or one of its descendants
// can be a startup input. Membership and type are checked on the pinned tree.
fn input_path(value: &str, anchor: &Path) -> Result<PathBuf, ()> {
    let path = Path::new(value);
    if path == anchor
        || !path.starts_with(anchor)
        || !value.split('/').skip(1).all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        })
    {
        return Err(());
    }
    Ok(path.to_owned())
}

fn variable(s: &str) -> bool {
    let Some(var) = s.strip_prefix('$') else {
        return false;
    };
    let name = var
        .strip_prefix('{')
        .and_then(|v| v.strip_suffix('}'))
        .unwrap_or(var);
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl Unit<'_> {
    // Compare argument boundaries against the live process. Refuse shell
    // syntax, extra words and unguarded paths. Never retain argument values
    // in evidence or evaluate the environment file.
    fn startup_files(&self, anchor: &Path, live: &[u8]) -> Result<Vec<PathBuf>, ()> {
        let mut files = Vec::new();
        if let Some(path) = self.environment {
            files.push(input_path(path, anchor)?);
        }
        let argv = std::str::from_utf8(live)
            .map_err(|_| ())?
            .strip_suffix('\0')
            .ok_or(())?;
        let mut actual = argv.split('\0');
        if actual.next() != Some(self.executable) {
            return Err(());
        }
        for arg in self.argv.split(' ').skip(1) {
            let word = actual.next().ok_or(())?;
            let (flag, value) = arg.split_once('=').unwrap_or(("", arg));
            if arg.starts_with('=') {
                return Err(());
            }
            if !flag.is_empty()
                && (!flag.starts_with('-')
                    || !flag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
            {
                return Err(());
            }
            let expanded = if flag.is_empty() {
                word
            } else {
                word.strip_prefix(flag)
                    .and_then(|s| s.strip_prefix('='))
                    .ok_or(())?
            };
            if variable(value) {
                if expanded.starts_with('/') {
                    files.push(input_path(expanded, anchor)?);
                } else if expanded.is_empty()
                    || expanded.contains("..")
                    || !expanded
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
                {
                    return Err(());
                }
            } else if arg != word {
                return Err(());
            } else if value.starts_with('/') {
                files.push(input_path(value, anchor)?);
            } else if !value.starts_with('-')
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return Err(());
            }
        }
        if actual.next().is_some() {
            return Err(());
        }
        Ok(files)
    }

    fn pin(&self, tools: &TrustedExecutableSet, deadline: Option<Instant>) -> Result<Service, ()> {
        let root = Path::new("/proc").join(self.pid.to_string());
        let observe = || {
            observe_process(&root, tools.uses_ubuntu26_layout(), self.pid)
                .map(|p| p.0)
                .map_err(|_| ())
        };
        let process = observe()?;
        let read =
            |name: &str| read_bounded(&root.join(name), MAX_PROCESS_FILE_BYTES).map_err(|_| ());
        if process.uid != 0
            || !root_uids(&read("status")?)
            || !shares_host_view(&root)?
            || read("cgroup")? != format!("0::{}\n", self.cgroup).as_bytes()
            || fs::read_link(root.join("exe")).map_err(|_| ())?.as_os_str() != self.executable
        {
            return Err(());
        }
        let runner = tools.reviewed_runner().map_err(|_| ())?;
        let mut writable = Vec::new();
        let fragment = chain(self.fragment, (0, 0), &mut writable)?;
        let executable = chain(self.executable, runner, &mut writable)?;
        let anchor = guard_path(Path::new(self.executable), &executable, runner.0)?;
        // Every accepted service needs a protected startup tree, including
        // siblings of the live executable that it may read on restart.
        let live = read("cmdline")?;
        let startup_files = self.startup_files(anchor.as_deref().ok_or(())?, &live)?;
        let directory_acls = access_acls(tools, &writable, runner, deadline)?;
        let file = executable.last().ok_or(())?;
        if file.device != process.executable_device
            || file.inode != process.executable_inode
            || process != observe()?
        {
            return Err(());
        }
        Ok(Service {
            process: process.pin(self.pid),
            invocation: self.invocation.to_owned(),
            path_fingerprint: process.executable_path_fingerprint,
            command: domain_hash(b"fence-hosted-command-v1\0", self.command.as_bytes()),
            arguments: domain_hash(b"fence-hosted-arguments-v1\0", &live),
            startup_files,
            directory_acls,
            fragment,
            executable,
            anchor,
        })
    }
}

// The guarded mounts and both firewall hooks must govern the live services.
pub(super) fn shares_host_view(root: &Path) -> Result<bool, ()> {
    Ok(
        same_object(&root.join("ns/mnt"), Path::new("/proc/self/ns/mnt"))?
            && same_object(&root.join("ns/net"), Path::new("/proc/self/ns/net"))?
            && same_object(&root.join("root"), Path::new("/"))?,
    )
}

fn same_object(a: &Path, b: &Path) -> Result<bool, ()> {
    let key = |p| fs::metadata(p).map(|m| (m.dev(), m.ino())).map_err(|_| ());
    Ok(key(a)? == key(b)?)
}

pub(super) fn root_uids(status: &[u8]) -> bool {
    let mut rows = status
        .split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"Uid:"));
    rows.next().is_some_and(|row| {
        row.split(u8::is_ascii_whitespace)
            .filter(|s| !s.is_empty())
            .eq([b"0".as_slice(); 4])
    }) && rows.next().is_none()
}

// Resolve each component relative to the already opened parent, never via a
// symlink. A writable parent can change between scans, so re-walk on every check.
fn chain(
    path: &str,
    allowed: (u32, u32),
    writable: &mut Vec<(File, bool)>,
) -> Result<Vec<Identity>, ()> {
    let open = |p: &str| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(p)
            .map_err(|_| ())
    };
    let mut parent = open("/")?;
    let mut result = vec![identity(&parent, true, (0, 0), false)?];
    let mut parts = path.strip_prefix('/').ok_or(())?.split('/').peekable();
    while let Some(part) = parts.next() {
        if result.len() >= 24
            || matches!(part, "" | "." | "..")
            || !part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
        {
            return Err(());
        }
        parent = open(&format!("/proc/self/fd/{}/{part}", parent.as_raw_fd()))?;
        let shared_parent = result.len() == 1 && part == "opt" && allowed.0 != 0;
        let item = identity(&parent, parts.peek().is_some(), allowed, shared_parent)?;
        if item.mode & 0o020 != 0 {
            writable.push((parent.try_clone().map_err(|_| ())?, item.mode & 0o002 != 0));
        }
        result.push(item);
    }
    Ok(result)
}

// Only this one ancestor can require an anchor. Never extend the exception
// to a unit, a leaf, or a directory below the mount.
fn guard_path(path: &Path, chain: &[Identity], runner: u32) -> Result<Option<PathBuf>, ()> {
    chain.get(1).ok_or(())?;
    if chain
        .iter()
        .all(|item| item.uid == 0 && item.mode & 0o022 == 0)
    {
        return Ok(None);
    }
    let child = chain.get(2).ok_or(())?;
    if !path.starts_with("/opt") || child.file.is_some() || child.uid != runner || runner == 0 {
        return Err(());
    }
    Ok(Some(path.components().take(3).collect()))
}

fn identity(
    file: &File,
    directory: bool,
    allowed: (u32, u32),
    shared_parent: bool,
) -> Result<Identity, ()> {
    let m = file.metadata().map_err(|_| ())?;
    if !reviewed_mode(
        m.uid(),
        m.gid(),
        m.mode(),
        directory,
        allowed,
        shared_parent,
    ) || (directory && !m.is_dir())
        || (!directory && (!m.is_file() || m.nlink() != 1 || m.mode() & 0o6000 != 0))
        || (!directory && allowed.0 != 0 && m.mode() & 0o111 == 0)
    {
        return Err(());
    }
    Ok(Identity {
        device: m.dev(),
        inode: m.ino(),
        mode: m.mode(),
        uid: m.uid(),
        gid: m.gid(),
        file: (!directory).then(|| (m.ctime(), m.ctime_nsec(), m.len())),
    })
}

fn reviewed_mode(
    uid: u32,
    gid: u32,
    mode: u32,
    directory: bool,
    allowed: (u32, u32),
    shared_parent: bool,
) -> bool {
    allowed_metadata(uid, gid, mode, directory, allowed)
        || (shared_parent
            && allowed.0 != 0
            && directory
            && uid == 0
            && gid == 0
            && mode & 0o7777 == 0o777)
}

fn allowed_metadata(uid: u32, gid: u32, mode: u32, directory: bool, allowed: (u32, u32)) -> bool {
    (uid == 0 || uid == allowed.0)
        && (gid == 0 || gid == allowed.1)
        && mode & 0o002 == 0
        && (mode & 0o020 == 0 || (directory && allowed.1 != 0))
}

// The group mode bits may describe the ACL mask. Inspect every named writer,
// using one bounded command over the original directory descriptors.
fn access_acls(
    tools: &TrustedExecutableSet,
    files: &[(File, bool)],
    runner: (u32, u32),
    deadline: Option<Instant>,
) -> Result<Option<String>, ()> {
    if files.is_empty() {
        return Ok(None);
    }
    let paths: Vec<_> = files
        .iter()
        .map(|(file, _)| format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()))
        .collect();
    let mut args = vec![
        "--absolute-names",
        "--omit-header",
        "--numeric",
        "--access",
        "--no-effective",
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    let output = read_command(tools, TrustedExecutable::Getfacl, &args, deadline)?;
    let text = std::str::from_utf8(&output.stdout).map_err(|_| ())?;
    let mut blocks = text.trim_end_matches('\n').split("\n\n");
    if !output.status.success()
        || !output.stderr.is_empty()
        || !files.iter().all(|(_, shared)| {
            blocks
                .next()
                .is_some_and(|acl| directory_acl(acl, runner, *shared))
        })
        || blocks.next().is_some()
    {
        return Err(());
    }
    Ok(Some(domain_hash(b"fence-hosted-acls-v1\0", &output.stdout)))
}

fn directory_acl(text: &str, runner: (u32, u32), shared: bool) -> bool {
    if shared {
        text == "user::rwx\ngroup::rwx\nother::rwx"
    } else {
        reviewed_acl(text, runner)
    }
}

fn reviewed_acl(text: &str, runner: (u32, u32)) -> bool {
    let mut entries = BTreeMap::new();
    let mut named = false;
    for line in text.lines() {
        let Some((class, rest)) = line.split_once(':') else {
            return false;
        };
        let Some((id, rights)) = rest.split_once(':') else {
            return false;
        };
        if !matches!(rights.as_bytes(), [b'r' | b'-', b'w' | b'-', b'x' | b'-'])
            || entries.insert((class, id), rights.contains('w')).is_some()
        {
            return false;
        }
        match (class, id) {
            ("user" | "group" | "mask" | "other", "") => (),
            ("user" | "group", id) => {
                named = true;
                let Ok(number) = id.parse::<u32>() else {
                    return false;
                };
                let allowed = if class == "user" { runner.0 } else { runner.1 };
                if rights.contains('w') && number != 0 && number != allowed {
                    return false;
                }
            }
            _ => return false,
        }
    }
    let mask = entries.get(&("mask", ""));
    entries.contains_key(&("user", ""))
        && entries.contains_key(&("group", ""))
        && entries.get(&("other", "")) == Some(&false)
        && (!named || mask.is_some())
        && mask.or_else(|| entries.get(&("group", ""))) == Some(&true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE: &str = "Id=sample.service\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=51\nControlGroup=/system.slice/sample.service\nFragmentPath=/etc/systemd/system/sample.service\nDropInPaths=\nInvocationID=0123456789abcdef0123456789abcdef\nExecStart={ path=/opt/example ; argv[]=/opt/example ; ignore_errors=no ; pid=51 }\nNeedDaemonReload=no\n";

    #[test]
    fn both_namespaces_and_the_host_root_are_required() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("fence-service-view-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("ns")).unwrap();
        symlink("/", dir.join("root")).unwrap();
        symlink("/proc/self/ns/mnt", dir.join("ns/mnt")).unwrap();
        assert!(shares_host_view(&dir).is_err());
        symlink("/proc/self/ns/mnt", dir.join("ns/net")).unwrap();
        assert_eq!(shares_host_view(&dir), Ok(false));
        fs::remove_file(dir.join("ns/net")).unwrap();
        symlink("/proc/self/ns/net", dir.join("ns/net")).unwrap();
        assert_eq!(shares_host_view(&dir), Ok(true));
        fs::remove_file(dir.join("root")).unwrap();
        symlink(&dir, dir.join("root")).unwrap();
        assert_eq!(shares_host_view(&dir), Ok(false));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn require_one_running_unit_with_a_direct_command() {
        let unit = parse("sample.service", ACTIVE).unwrap().unwrap();
        assert_eq!(unit.executable, "/opt/example");
        for (old, new) in [
            ("Id=sample", "Id=other"),
            ("LoadState=loaded", "LoadState=masked"),
            ("ActiveState=active", "ActiveState=inactive"),
            ("SubState=running", "SubState=exited"),
            ("MainPID=51", "MainPID=1"),
            ("MainPID=51", "MainPID=51\nMainPID=52"),
            ("/system.slice/", "/other.slice/"),
            ("/etc/systemd/system/", "/tmp/"),
            ("DropInPaths=", "DropInPaths=/extra"),
            ("0123456789abcdef", "xyz"),
            ("/opt/example", "/other/example"),
            ("argv[]=/opt/example", "argv[]=/opt/other"),
            (
                "argv[]=/opt/example",
                "argv[]=/opt/example --config /tmp/input",
            ),
            ("DropInPaths=", "DropInPaths=\nEnvironmentFiles=/tmp/input"),
            ("DropInPaths=", "DropInPaths=\nExecStartPre=other"),
            ("DropInPaths=", "DropInPaths=\nEnvironment=INPUT=other"),
            ("DropInPaths=", "DropInPaths=\nRootDirectory=/other"),
            ("pid=51 }", "pid=51 } { path=/opt/other }"),
            ("NeedDaemonReload=no", "NeedDaemonReload=yes"),
        ] {
            assert!(parse("sample.service", &ACTIVE.replace(old, new)).is_err());
        }
        let absent = "Id=sample.service\nLoadState=not-found\nActiveState=inactive\nMainPID=0\nFragmentPath=\nDropInPaths=\n";
        assert!(matches!(parse("sample.service", absent), Ok(None)));
        for suffix in ["MainPID=0", "ExecStart=other", "ControlGroup=other"] {
            assert!(parse("sample.service", &format!("{absent}{suffix}")).is_err());
        }
        assert!(root_uids(b"Uid:\t0\t0\t0\t0\n"));
        for status in ["", "Uid: 0 1 0 0", "Uid: 0 0", "Uid: 0 0 0 0\nUid: 0 0 0 0"] {
            assert!(!root_uids(status.as_bytes()));
        }
    }

    #[test]
    fn startup_files_require_one_guarded_tree_and_matching_arguments() {
        let text = ACTIVE
            .replace("/opt/example", "/opt/example/tool")
            .replace(
                " ; ignore_errors=",
                " --input /opt/example/config --port=$PORT ; ignore_errors=",
            )
            .replace(
                "DropInPaths=",
                "DropInPaths=\nEnvironmentFiles=/opt/example/env (ignore_errors=no)",
            );
        let anchor = Path::new("/opt/example");
        let live = b"/opt/example/tool\0--input\0/opt/example/config\0--port=42\0";
        let unit = parse("sample.service", &text).unwrap().unwrap();
        assert_eq!(
            unit.startup_files(anchor, live).unwrap(),
            [
                PathBuf::from("/opt/example/env"),
                PathBuf::from("/opt/example/config")
            ]
        );
        for bad in [
            "/opt/example2/env",
            "/opt/example/../env",
            "/opt/example/./env",
            "/opt/example/*",
            "/opt/example//env",
            "relative",
        ] {
            assert!(input_path(bad, anchor).is_err());
        }
        for bad in ["42\\x", "42\0extra", "/other/config", "../config", ""] {
            let changed =
                format!("/opt/example/tool\0--input\0/opt/example/config\0--port={bad}\0");
            assert!(unit.startup_files(anchor, changed.as_bytes()).is_err());
        }
        for changed in [
            text.replace("ignore_errors=no)", "ignore_errors=yes)"),
            text.replace(
                "DropInPaths=",
                "DropInPaths=\nEnvironmentFiles=/extra (ignore_errors=no)",
            ),
        ] {
            assert!(parse("sample.service", &changed).is_err());
        }
        assert!(unit.startup_files(anchor, &live[..live.len() - 1]).is_err());
    }

    fn fixture(pid: u32) -> Service {
        Service {
            process: ProcessPin {
                pid,
                start_time_ticks: 50,
                executable_device: 8,
                executable_inode: 42,
            },
            invocation: pid.to_string(),
            command: "command".into(),
            arguments: "args".into(),
            startup_files: Vec::new(),
            directory_acls: None,
            path_fingerprint: "expected".into(),
            fragment: vec![],
            executable: vec![],
            anchor: None,
        }
    }

    #[test]
    fn hosted_rechecks_distinguish_inconclusive_reads_from_confirmed_changes() {
        use OwnershipDetail::*;
        let pair = || HostedPair([fixture(2), fixture(3)]);
        let mut baseline = pair();
        assert_eq!(HostedPair::recheck_absence(Ok(None)), Ok(()));
        assert_eq!(
            HostedPair::recheck_absence(Err(())),
            Err(HostedAbsenceUnverified)
        );
        assert_eq!(
            HostedPair::recheck_absence(Ok(Some(pair()))),
            Err(HostedPairAppeared)
        );
        assert_eq!(baseline.recheck(&mut [], || Ok(Some(pair()))), Ok(()));
        assert_eq!(
            baseline.recheck(&mut [], || Err(())),
            Err(HostedPairUnverified)
        );
        assert_eq!(
            baseline.recheck(&mut [], || Ok(None)),
            Err(HostedPairMissing)
        );
        for index in 0..2 {
            let mut changed = pair();
            changed.0[index].invocation = "private_fixture".into();
            assert_eq!(
                baseline.recheck(&mut [], || Ok(Some(changed))),
                Err(HostedServiceChanged)
            );
        }
        baseline.0[0].anchor = Some("/opt/example".into());
        assert_eq!(
            baseline.recheck(&mut [], || panic!("guard must fail first")),
            Err(HostedDirectoryGuardUnverified)
        );
    }

    #[test]
    fn refuse_partial_pairs_and_cross_role_substitution() {
        assert!(matches!(HostedPair::pair(None, None), Ok(None)));
        assert!(HostedPair::pair(Some(fixture(2)), None).is_err());
        assert!(HostedPair::pair(None, Some(fixture(3))).is_err());
        assert!(HostedPair::pair(Some(fixture(2)), Some(fixture(2))).is_err());
        let pair = HostedPair::pair(Some(fixture(2)), Some(fixture(3)))
            .unwrap()
            .unwrap();
        for (index, unit) in UNITS.iter().enumerate() {
            let group = format!("/system.slice/{unit}");
            let mut process = pair.0[index].process.clone();
            assert_eq!(pair.role(&process, &group, "expected"), Some(index));
            assert_eq!(pair.role(&process, &group, "changed"), None);
            assert_eq!(
                pair.role(&pair.0[1 - index].process, &group, "expected"),
                None
            );
            process.start_time_ticks += 1;
            assert_eq!(pair.role(&process, &group, "expected"), None);
        }
    }

    #[test]
    fn only_executable_directories_allow_the_reviewed_writer_group() {
        let runner = (1001, 1002);
        for group in [0, runner.1] {
            assert!(allowed_metadata(runner.0, group, 0o775, true, runner));
            assert!(!allowed_metadata(runner.0, group, 0o775, false, runner));
            assert!(!allowed_metadata(runner.0, group, 0o777, true, runner));
        }
        assert!(!allowed_metadata(0, 0, 0o775, true, (0, 0)));
        assert!(!allowed_metadata(0, 1003, 0o775, true, runner));
        assert!(!allowed_metadata(1003, 0, 0o755, true, runner));
        assert!(reviewed_acl("user::rwx\ngroup::rwx\nother::r-x", runner));
        let acl = "user::rwx\nuser:1001:rwx\ngroup::r-x\ngroup:1002:rwx\nmask::rwx\nother::r-x";
        assert!(reviewed_acl(acl, runner));
        for (old, new) in [
            ("user:1001", "user:1002"),
            ("group:1002", "group:1001"),
            ("mask::rwx", "mask::r-x"),
            ("mask::rwx\n", ""),
            ("other::r-x", "other::rwx"),
            ("group::r-x", "group::bad"),
            ("group::r-x", "group::r-x\ngroup::r-x"),
        ] {
            assert!(!reviewed_acl(&acl.replace(old, new), runner));
        }
    }

    #[test]
    fn shared_parent_requires_an_exact_mode_acl_and_pinned_child() {
        let runner = (1001, 1002);
        assert!(reviewed_mode(0, 0, 0o777, true, runner, true));
        assert!(!reviewed_mode(0, 0, 0o777, true, runner, false));
        assert!(!reviewed_mode(0, 0, 0o777, false, runner, true));
        assert!(!reviewed_mode(0, 0, 0o777, true, (0, 0), true));
        for (uid, gid, mode) in [(0, 0, 0o1777), (0, 0, 0o707), (1, 0, 0o777), (0, 1, 0o777)] {
            assert!(!reviewed_mode(uid, gid, mode, true, runner, true));
        }
        let acl = "user::rwx\ngroup::rwx\nother::rwx";
        assert!(directory_acl(acl, runner, true));
        assert!(!directory_acl(acl, runner, false));
        assert!(!directory_acl(&format!("{acl}\nuser:2:rwx"), runner, true));

        let dir = |uid, mode| Identity {
            device: 1,
            inode: 2,
            mode,
            uid,
            gid: 0,
            file: None,
        };
        let path = Path::new("/opt/example/bin/tool");
        let mut chain = vec![dir(0, 0o755), dir(0, 0o777)];
        assert!(guard_path(path, &chain, runner.0).is_err());
        chain.push(dir(0, 0o755));
        assert!(guard_path(path, &chain, runner.0).is_err());
        chain[2].uid = runner.0;
        let anchor = guard_path(path, &chain, runner.0).unwrap();
        assert_eq!(anchor.as_deref(), Some(Path::new("/opt/example")));
        let mut pair = HostedPair([fixture(2), fixture(3)]);
        assert!(pair.guards_match(&mut []));
        pair.0[0].anchor = anchor;
        assert!(!pair.guards_match(&mut []));
        chain[2].file = Some((0, 0, 0));
        assert!(guard_path(path, &chain, runner.0).is_err());
        chain[1].mode = 0o755;
        assert!(guard_path(path, &chain, runner.0).is_err());
        chain[2].file = None;
        assert_eq!(
            guard_path(path, &chain, runner.0).unwrap().as_deref(),
            Some(Path::new("/opt/example"))
        );
        chain[2].uid = 0;
        assert_eq!(guard_path(path, &chain, runner.0), Ok(None));
        chain.push(dir(runner.0, 0o755));
        assert!(guard_path(path, &chain, runner.0).is_err());
    }

    #[test]
    fn direct_paths_reject_aliases_and_unprotected_ancestors() {
        for path in [
            "/",
            "relative",
            "//etc/passwd",
            "/./etc/passwd",
            "/etc/../etc/passwd",
            "/proc/self/exe",
            "/tmp/untrusted",
        ] {
            assert!(chain(path, (0, 0), &mut Vec::new()).is_err());
        }
    }
}
