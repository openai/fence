//! Private continuity checks for the reduced-assurance hosted profile.
//! Matching an existing process does not establish the provenance of its code.
use super::{
    MAX_PROCESS_FILE_BYTES, ProcessPin, TrustedExecutableSet, domain_hash, observe_process,
    read_bounded,
};
use crate::{lockdown::fixed_command, trusted_executable::TrustedExecutable};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const UNITS: [&str; 2] = [
    "egress-outbound-proxy.service",
    "egress-dns-resolver.service",
];
const PROPERTIES: &str = "--property=Id,LoadState,ActiveState,SubState,MainPID,ControlGroup,FragmentPath,DropInPaths,InvocationID,ExecStart,NeedDaemonReload";

#[derive(Eq, PartialEq)]
pub(crate) struct HostedPair([Service; 2]);

#[derive(Eq, PartialEq)]
struct Service {
    process: ProcessPin,
    invocation: String,
    path_fingerprint: String,
    command: String,
    directory_acls: Option<String>,
    fragment: Vec<Identity>,
    executable: Vec<Identity>,
}

#[derive(Eq, PartialEq)]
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

impl HostedPair {
    pub(super) fn capture(tools: &TrustedExecutableSet) -> Result<Option<Self>, ()> {
        if !tools.uses_ubuntu26_layout() {
            return Err(());
        }
        let [proxy, resolver] = UNITS.map(|name| {
            let output = fixed_command(
                tools,
                TrustedExecutable::Systemctl,
                &["show", "--no-pager", "--all", PROPERTIES, "--", name],
            )
            .map_err(|_| ())?;
            if !output.status.success() || !output.stderr.is_empty() {
                return Err(());
            }
            let text = std::str::from_utf8(&output.stdout).map_err(|_| ())?;
            parse(name, text)?.map(|unit| unit.pin(tools)).transpose()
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

    pub(super) fn verify(&self, tools: &TrustedExecutableSet) -> bool {
        matches!(Self::capture(tools), Ok(Some(current)) if self == &current)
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
    let command = get("ExecStart")?;
    let (executable, args) = command
        .strip_prefix("{ path=")
        .and_then(|s| s.strip_suffix(" }"))
        .and_then(|s| s.split_once(" ; argv[]="))
        .ok_or(())?;
    if !executable.starts_with("/opt/")
        || args.split_ascii_whitespace().next() != Some(executable)
        || args.contains(['{', '}'])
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
    }))
}

impl Unit<'_> {
    fn pin(&self, tools: &TrustedExecutableSet) -> Result<Service, ()> {
        let root = Path::new("/proc").join(self.pid.to_string());
        let observe = || {
            observe_process(&root, true, self.pid)
                .map(|p| p.0)
                .map_err(|_| ())
        };
        let process = observe()?;
        let read =
            |name: &str| read_bounded(&root.join(name), MAX_PROCESS_FILE_BYTES).map_err(|_| ());
        if process.uid != 0
            || !root_uids(&read("status")?)
            || read("cgroup")? != format!("0::{}\n", self.cgroup).as_bytes()
            || fs::read_link(root.join("exe")).map_err(|_| ())?.as_os_str() != self.executable
        {
            return Err(());
        }
        let runner = tools.reviewed_runner().map_err(|_| ())?;
        let mut writable = Vec::new();
        let fragment = chain(self.fragment, (0, 0), &mut writable)?;
        let executable = chain(self.executable, runner, &mut writable)?;
        let directory_acls = access_acls(tools, &writable, runner)?;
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
            directory_acls,
            fragment,
            executable,
        })
    }
}

fn root_uids(status: &[u8]) -> bool {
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
fn chain(path: &str, allowed: (u32, u32), writable: &mut Vec<File>) -> Result<Vec<Identity>, ()> {
    let open = |p: &str| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(p)
            .map_err(|_| ())
    };
    let mut parent = open("/")?;
    let mut result = vec![identity(&parent, true, (0, 0))?];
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
        let item = identity(&parent, parts.peek().is_some(), allowed)?;
        if item.mode & 0o020 != 0 {
            writable.push(parent.try_clone().map_err(|_| ())?);
        }
        result.push(item);
    }
    Ok(result)
}

fn identity(file: &File, directory: bool, allowed: (u32, u32)) -> Result<Identity, ()> {
    let m = file.metadata().map_err(|_| ())?;
    if !allowed_metadata(m.uid(), m.gid(), m.mode(), directory, allowed)
        || (directory && !m.is_dir())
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
    files: &[File],
    runner: (u32, u32),
) -> Result<Option<String>, ()> {
    if files.is_empty() {
        return Ok(None);
    }
    let paths: Vec<_> = files
        .iter()
        .map(|file| format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()))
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
    let output = fixed_command(tools, TrustedExecutable::Getfacl, &args).map_err(|_| ())?;
    let text = std::str::from_utf8(&output.stdout).map_err(|_| ())?;
    let mut blocks = text.trim_end_matches('\n').split("\n\n");
    if !output.status.success()
        || !output.stderr.is_empty()
        || !files
            .iter()
            .all(|_| blocks.next().is_some_and(|acl| reviewed_acl(acl, runner)))
        || blocks.next().is_some()
    {
        return Err(());
    }
    Ok(Some(domain_hash(b"fence-hosted-acls-v1\0", &output.stdout)))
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
            directory_acls: None,
            path_fingerprint: "expected".into(),
            fragment: vec![],
            executable: vec![],
        }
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
