//! Keep additional, fully measured system services separate from reviewed owners.
//! Private identities are never serialized. A guard can be established only once.

use super::{
    Binding, MANAGER_PINS, ParsedUnixListener, PrivateOwner, PrivateUnixListener, ProcessPin,
    SOCKET_PROBE_TIMEOUT, StartupCheck, TrustedExecutableSet, UNREVIEWED_EXECUTABLE_PATH,
    UnixNameKind, UnixSocketType, domain_hash, hosted_pair, kernel_bindings, listener_files_from,
    observe_cgroup, observe_process, packaged_service_identity, read_bounded, reviewed_cgroup,
};
use crate::hosted_runner::unix_exposure::{MAX_ADDITIONAL, independent_path, independent_service};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Clone, Eq, PartialEq)]
struct Candidate {
    path: String,
    socket: u64,
    process: ProcessPin,
    executable: String,
    unit: String,
    cgroup: String,
}

#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct Candidates(BTreeMap<String, (Candidate, bool)>);

impl std::fmt::Debug for Candidates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Candidates")
    }
}

impl Candidates {
    // Called only for a unique name after complete descriptor enumeration and
    // a successful, identity-checked access probe. Keep the ordinary row too.
    pub(super) fn consider(
        &mut self,
        row: &ParsedUnixListener,
        owners: &[PrivateOwner],
        reachable: bool,
    ) {
        let [owner] = owners else { return };
        let Some(process) = owner.process_pins.first() else {
            return;
        };
        let key = &owner.key;
        let Some(cgroup) = &key.cgroup_fingerprint else {
            return;
        };
        if owner.process_pins.len() != 1
            || process.pid <= 1
            || process.start_time_ticks == 0
            || process.executable_inode == 0
            || process.executable_device == 0
            || key.uid != 0
            || key.canonical_executable != UNREVIEWED_EXECUTABLE_PATH
            || row.inode == 0
            || !reviewed_cgroup(&key.unified_cgroup)
            || row.socket_type != UnixSocketType::Stream
            || row.name_kind != UnixNameKind::Filesystem
        {
            return;
        }
        let Some(path) = row.raw_name.to_str() else {
            return;
        };
        if !independent_path(path, &row.name_sha256) {
            return;
        }
        let candidate = Candidate {
            path: path.to_owned(),
            socket: row.inode,
            process: process.clone(),
            executable: key.executable_path_fingerprint.clone(),
            unit: key.unified_cgroup.clone(),
            cgroup: cgroup.clone(),
        };
        self.0
            .insert(row.name_sha256.clone(), (candidate, reachable));
    }

    fn project(&self, rows: &mut Vec<PrivateUnixListener>) {
        rows.retain(|row| {
            self.0
                .get(&row.name_sha256)
                .is_none_or(|(candidate, _)| candidate.socket != row.socket_inode)
        });
    }
}

#[derive(Eq, PartialEq)]
struct Identity {
    binding: Binding,
    unit: (u64, u64),
    executable_change: (i64, i64),
}

impl Candidate {
    fn measure(&self) -> Option<Identity> {
        let pid = self.process.pid;
        let root = std::path::PathBuf::from(format!("/proc/{pid}"));
        let status = read_bounded(&root.join("status"), 16 * 1024).ok()?;
        let executable = fs::read_link(root.join("exe")).ok()?;
        let service = observe_cgroup(&root);
        let (process, _) = observe_process(&root, false, pid).ok()?;
        if process.pin(pid) != self.process
            || process.uid != 0
            || !hosted_pair::root_uids(&status)
            || !status
                .split(|b| *b == b'\n')
                .any(|line| line == b"PPid:\t1")
            || !hosted_pair::shares_host_view(&root).ok()?
            || !service.reviewed
            || service.unified_cgroup != self.unit
            || service.fingerprint.as_ref() != Some(&self.cgroup)
            || !independent_service(executable.to_str()?, &self.unit)
            || domain_hash(
                b"fence-executable-path-v1\0",
                executable.as_os_str().as_bytes(),
            ) != self.executable
            || packaged_service_identity(&executable).ok()?
                != (
                    self.process.executable_device,
                    self.process.executable_inode,
                )
        {
            return None;
        }
        let file = fs::symlink_metadata(&executable).ok()?;
        let unit = fs::symlink_metadata(format!("/sys/fs/cgroup{}", self.unit)).ok()?;
        if !unit.is_dir()
            || unit.uid() != 0
            || unit.gid() != 0
            || unit.mode() & 0o022 != 0
            || file.nlink() != 1
            || (file.dev(), file.ino())
                != (
                    self.process.executable_device,
                    self.process.executable_inode,
                )
        {
            return None;
        }
        let binding =
            kernel_bindings(&self.path, &BTreeSet::from([self.socket]))?.remove(&self.socket)?;
        if matches!(binding.cookie, 0 | u64::MAX) {
            return None;
        }
        Some(Identity {
            binding,
            unit: (unit.dev(), unit.ino()),
            executable_change: (file.ctime(), file.ctime_nsec()),
        })
    }

    fn pin(&self, tools: &TrustedExecutableSet, deadline: Instant) -> Option<Pinned> {
        let original = self.measure()?;
        // The owner travels over the same private channel as the descriptor.
        let mut cmd = tools.hosted_file_command().ok()?;
        cmd.args(["-e", "my $owner;", "-e", MANAGER_PINS]);
        let file = listener_files_from(
            &mut cmd,
            self.process.pid,
            &BTreeSet::from([self.socket]),
            deadline.min(Instant::now() + SOCKET_PROBE_TIMEOUT),
        )
        .ok()?
        .remove(&self.socket)?;
        let pin = Pinned {
            candidate: self.clone(),
            original,
            file,
        };
        pin.matches(self).then_some(pin)
    }
}

struct Pinned {
    candidate: Candidate,
    original: Identity,
    file: File,
}

impl Pinned {
    fn matches(&self, row: &Candidate) -> bool {
        let check = || {
            if row != &self.candidate || row.measure()? != self.original {
                return None;
            }
            let binding = self.original.binding;
            let identity = (binding.device, u64::from(binding.inode));
            for meta in [
                self.file.metadata().ok()?,
                fs::symlink_metadata(&row.path).ok()?,
            ] {
                if !meta.file_type().is_socket()
                    || meta.uid() != 0
                    || meta.gid() != 0
                    || meta.nlink() != 1
                    || (meta.dev(), meta.ino()) != identity
                {
                    return None;
                }
            }
            Some(())
        };
        check().is_some()
    }
}

#[derive(Default)]
pub(crate) struct AdditionalSockets {
    initial: OnceLock<BTreeMap<String, Pinned>>,
    restricted: OnceLock<()>,
}

impl std::fmt::Debug for AdditionalSockets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdditionalSockets")
    }
}

impl AdditionalSockets {
    pub(crate) fn tracks(&self, name: &str) -> bool {
        self.initial
            .get()
            .is_some_and(|pins| pins.contains_key(name))
    }

    pub(crate) fn files(&self) -> impl Iterator<Item = (&str, &File)> {
        self.initial
            .get()
            .into_iter()
            .flat_map(|pins| pins.values())
            .map(|pin| (pin.candidate.path.as_str(), &pin.file))
    }

    pub(crate) fn mark_restricted(&self) -> bool {
        self.initial.get().is_some() && self.restricted.set(()).is_ok()
    }

    // Keep all original rows in the limits and stability checks. Only remove
    // the exact listener after its separate proof succeeds.
    pub(super) fn check_pair(
        &self,
        tools: &TrustedExecutableSet,
        check: Option<StartupCheck>,
        deadline: Instant,
        first: &mut super::PrivateSnapshot,
        second: &mut super::PrivateSnapshot,
        stable: bool,
    ) -> Result<(), ()> {
        for sample in [&*first, &*second] {
            if !sample.bounds_exceeded.is_empty()
                || !sample.unavailable_inputs.is_empty()
                || sample.malformed_row_count != 0
                || sample.unresolved_unix_listener_count != 0
            {
                // Keep the original acquisition error and retry policy.
                return Ok(());
            }
        }
        if first.additional != second.additional || !self.matches_inventory(&second.additional) {
            return Err(());
        }
        if !stable {
            return Ok(());
        }
        self.verify(check, &second.additional, deadline, |row| {
            row.pin(tools, deadline)
        })?;
        first.additional.project(&mut first.unix_listeners);
        second.additional.project(&mut second.unix_listeners);
        Ok(())
    }

    fn matches_inventory(&self, rows: &Candidates) -> bool {
        rows.0.len() <= MAX_ADDITIONAL
            && rows
                .0
                .values()
                .all(|(_, accessible)| *accessible != self.restricted.get().is_some())
            && self.initial.get().is_none_or(|pins| {
                pins.len() == rows.0.len()
                    && rows.0.iter().all(|(name, (row, _))| {
                        pins.get(name).is_some_and(|pin| pin.candidate == *row)
                    })
            })
    }

    fn verify(
        &self,
        check: Option<StartupCheck>,
        rows: &Candidates,
        deadline: Instant,
        mut capture: impl FnMut(&Candidate) -> Option<Pinned>,
    ) -> Result<(), ()> {
        if let Some(pins) = self.initial.get() {
            for (name, (row, _)) in &rows.0 {
                if !pins.get(name).is_some_and(|pin| pin.matches(row)) || Instant::now() >= deadline
                {
                    return Err(());
                }
            }
            return Ok(());
        }
        if !matches!(
            check,
            Some(StartupCheck::InitialHost | StartupCheck::InitialInventory)
        ) {
            return Err(());
        }
        let mut pins = BTreeMap::new();
        let mut cookies = BTreeSet::new();
        let mut files = BTreeSet::new();
        for (name, (row, _)) in &rows.0 {
            let pin = capture(row).ok_or(())?;
            let binding = pin.original.binding;
            if !cookies.insert(binding.cookie)
                || !files.insert((binding.device, binding.inode))
                || Instant::now() >= deadline
            {
                return Err(());
            }
            pins.insert(name.clone(), pin);
        }
        self.initial.set(pins).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{tests::private_owner, unix_name_sha256};
    use super::*;

    fn listener(id: u64) -> ParsedUnixListener {
        let path = format!("/run/example-{id}.socket");
        ParsedUnixListener {
            inode: id,
            socket_type: UnixSocketType::Stream,
            name_kind: UnixNameKind::Filesystem,
            name_sha256: unix_name_sha256(path.as_bytes()),
            raw_name: path.into(),
        }
    }

    fn owner() -> PrivateOwner {
        let mut owner = private_owner(0, false, &[42]);
        owner.key.executable_basename = "example".into();
        owner.key.unified_cgroup = "/system.slice/example.service".into();
        owner
    }

    fn sample(count: usize) -> Candidates {
        let mut rows = Candidates::default();
        for id in 1..=count {
            rows.consider(&listener(id as u64), &[owner()], true);
        }
        rows
    }

    fn pin(row: &Candidate) -> Pinned {
        Pinned {
            candidate: row.clone(),
            file: File::open("/dev/null").unwrap(),
            original: Identity {
                unit: (1, 2),
                binding: Binding {
                    device: 1,
                    inode: row.socket as u32,
                    cookie: row.socket,
                },
                executable_change: (1, 2),
            },
        }
    }

    #[test]
    fn unmeasured_and_shared_owners_never_qualify() {
        let mut rows = Candidates::default();
        let mut incomplete = owner();
        incomplete.key.cgroup_fingerprint = None;
        let mut multiple = owner();
        multiple.process_pins = private_owner(0, false, &[40, 41]).process_pins;
        let mut user = owner();
        user.key.uid = 1000;
        for owners in [
            vec![],
            vec![incomplete],
            vec![owner(), owner()],
            vec![multiple],
            vec![user],
            vec![private_owner(0, true, &[1])],
        ] {
            rows.consider(&listener(1), &owners, true);
        }
        for row in [
            ParsedUnixListener {
                name_kind: UnixNameKind::Abstract,
                ..listener(1)
            },
            ParsedUnixListener {
                socket_type: UnixSocketType::Seqpacket,
                ..listener(1)
            },
            ParsedUnixListener {
                name_sha256: super::super::SERVICES.sockets.acpid.into(),
                ..listener(1)
            },
        ] {
            rows.consider(&row, &[owner()], true);
        }
        assert!(rows.0.is_empty());
        rows.consider(&listener(1), &[owner()], true);
        assert_eq!(rows.0.len(), 1);
        assert_eq!(format!("{rows:?}"), "Candidates");
    }

    #[test]
    fn no_new_or_rebased_sockets_even_when_two_later_scans_agree() {
        for count in [0, 1, MAX_ADDITIONAL] {
            let guard = AdditionalSockets::default();
            let rows = sample(count);
            let deadline = Instant::now() + SOCKET_PROBE_TIMEOUT;
            assert!(!guard.mark_restricted());
            for phase in [None, Some(StartupCheck::FinalReadiness)] {
                assert!(
                    guard
                        .verify(phase, &rows, deadline, |_| unreachable!())
                        .is_err()
                );
            }
            guard
                .verify(
                    Some(StartupCheck::InitialInventory),
                    &rows,
                    deadline,
                    |row| Some(pin(row)),
                )
                .unwrap();
            assert!(guard.matches_inventory(&rows));
            assert!(!guard.matches_inventory(&sample(count + 1)));
            if count == 0 {
                continue;
            }
            assert!(!guard.matches_inventory(&sample(count - 1)));
            for change in 0..5 {
                let mut changed = rows.clone();
                let (row, reachable) = changed.0.values_mut().next().unwrap();
                match change {
                    0 => row.socket += 1,
                    1 => row.process.start_time_ticks += 1,
                    2 => row.unit.push('x'),
                    3 => row.executable.push('x'),
                    _ => *reachable = false,
                }
                assert!(!guard.matches_inventory(&changed));
            }
            assert!(guard.mark_restricted());
            assert!(!guard.mark_restricted());
            assert!(!guard.matches_inventory(&rows));
            let mut sealed = rows.clone();
            for (_, reachable) in sealed.0.values_mut() {
                *reachable = false;
            }
            assert!(guard.matches_inventory(&sealed));
        }
        assert!(!AdditionalSockets::default().matches_inventory(&sample(MAX_ADDITIONAL + 1)));
    }

    #[test]
    fn partial_pins_duplicate_bindings_and_expired_proofs_do_not_commit() {
        let rows = sample(2);
        for case in 0..4 {
            let guard = AdditionalSockets::default();
            let mut first = true;
            let deadline = if case == 3 {
                Instant::now()
            } else {
                Instant::now() + SOCKET_PROBE_TIMEOUT
            };
            let result = guard.verify(Some(StartupCheck::InitialHost), &rows, deadline, |row| {
                let mut pin = pin(row);
                match case {
                    0 if !first => return None,
                    1 => pin.original.binding.cookie = 10,
                    2 => pin.original.binding.inode = 10,
                    _ => (),
                }
                first = false;
                Some(pin)
            });
            assert!(result.is_err());
            assert!(guard.initial.get().is_none());
        }
    }
}
