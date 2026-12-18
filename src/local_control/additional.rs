//! Keep additional, fully measured system services separate from reviewed owners.
//! Private identities are never serialized. A guard can be established only once.

use super::{
    Binding, HelperFailure, MANAGER_PINS, ParsedUnixListener, PrivateOwner, PrivateSnapshot,
    PrivateUnixListener, ProcessPin, SOCKET_PROBE_TIMEOUT, StartupCheck, TrustedExecutableSet,
    UNREVIEWED_EXECUTABLE_PATH, UnixNameKind, UnixSocketType, domain_hash, hosted_pair,
    kernel_bindings, listener_files_from, observe_cgroup, observe_process,
    packaged_service_identity, read_bounded, reviewed_cgroup, tcp_mismatch, unix_name_sha256,
};
use crate::hosted_runner::unix_exposure::{MAX_ADDITIONAL, independent_path, independent_service};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Subject {
    Fixture,
    Other,
    Unknown,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Check {
    Eligibility,
    Inventory,
    Process,
    Privileges,
    HostView,
    Service,
    Executable,
    Binding,
    BackingFile,
    Recheck,
    DuplicateBinding,
    Deadline,
    Unknown,
    #[serde(untagged)]
    Helper(HelperFailure),
}

impl Check {
    fn helper(reason: HelperFailure, scan_deadline: Instant, helper_deadline: Instant) -> Self {
        if reason == HelperFailure::Timeout && scan_deadline <= helper_deadline {
            Self::Deadline
        } else {
            Self::Helper(reason)
        }
    }
}

// The private key is only for joining a failed proof to its own retained row.
// Only the two closed labels in Diagnostic can leave the collector.
pub(super) struct Failure(Option<u64>, Check);

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub(super) struct Diagnostic(Subject, Check);

// Match both fixture markers. This is a diagnostic hint, never an identity check.
fn subject(row: &PrivateUnixListener, rejection: tcp_mismatch::Rejection) -> Subject {
    let [owner] = &row.owners[..] else {
        return Subject::Unknown;
    };
    if owner.process_pins.len() != 1
        || owner.key.uid != 0
        || owner.key.cgroup_fingerprint.is_none()
        || !reviewed_cgroup(&owner.key.unified_cgroup)
    {
        return Subject::Unknown;
    }
    let fixture_role = (
        tcp_mismatch::Role::Other,
        tcp_mismatch::Reason::UnreviewedExecutable,
    );
    match (
        row.name_sha256 == unix_name_sha256(b"/run/example-isolation-fixture/listener"),
        owner.key.unified_cgroup == "/system.slice/example-isolation-fixture.service",
    ) {
        (true, true) if rejection == fixture_role => Subject::Fixture,
        (false, false) => Subject::Other,
        _ => Subject::Unknown,
    }
}

pub(super) fn rejection(
    first: &PrivateSnapshot,
    second: &PrivateSnapshot,
    failure: Option<Failure>,
) -> Option<(tcp_mismatch::Rejection, Diagnostic)> {
    // Successful proofs have already removed their rows. On a failed proof,
    // other candidates may still be present, including some that passed.
    let target = failure.as_ref().and_then(|f| f.0);
    let mut rejected = second.unix_listeners.iter().filter_map(|row| {
        let id = row.socket_inode;
        if target.is_some_and(|socket| socket != id) {
            return None;
        }
        let a = first.unix_rejections.get(&id);
        let b = second.unix_rejections.get(&id);
        let owner = if a == b { *b? } else { tcp_mismatch::UNKNOWN };
        Some((owner, row))
    });
    let (mut owner, row) = rejected.next()?;
    let mut unique = true;
    for (other, _) in rejected {
        unique = false;
        if owner != other {
            owner = tcp_mismatch::UNKNOWN;
        }
    }
    let unknown = Diagnostic(Subject::Unknown, Check::Unknown);
    let detail = match failure {
        Some(Failure(None, check)) => Diagnostic(Subject::Unknown, check),
        // Acquisition failures skip the entire proof, including projection.
        _ if !first.unavailable_inputs.is_empty() || !unique || owner == tcp_mismatch::UNKNOWN => {
            unknown
        }
        _ => match subject(row, owner) {
            Subject::Unknown => unknown,
            source => Diagnostic(source, failure.map_or(Check::Eligibility, |f| f.1)),
        },
    };
    Some((owner, detail))
}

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
    fn measure(&self) -> Result<Identity, Check> {
        let pid = self.process.pid;
        let root = std::path::PathBuf::from(format!("/proc/{pid}"));
        let status = read_bounded(&root.join("status"), 16 * 1024).map_err(|_| Check::Process)?;
        let executable = fs::read_link(root.join("exe")).map_err(|_| Check::Executable)?;
        let service = observe_cgroup(&root);
        let (process, _) = observe_process(&root, false, pid).map_err(|_| Check::Process)?;
        if process.pin(pid) != self.process {
            return Err(Check::Process);
        }
        if process.uid != 0
            || !hosted_pair::root_uids(&status)
            || !status
                .split(|b| *b == b'\n')
                .any(|line| line == b"PPid:\t1")
        {
            return Err(Check::Privileges);
        }
        if !hosted_pair::shares_host_view(&root).map_err(|_| Check::HostView)? {
            return Err(Check::HostView);
        }
        if !service.reviewed
            || service.unified_cgroup != self.unit
            || service.fingerprint.as_ref() != Some(&self.cgroup)
            || !independent_service(executable.to_str().ok_or(Check::Executable)?, &self.unit)
        {
            return Err(Check::Service);
        }
        if domain_hash(
            b"fence-executable-path-v1\0",
            executable.as_os_str().as_bytes(),
        ) != self.executable
            || packaged_service_identity(&executable).map_err(|_| Check::Executable)?
                != (
                    self.process.executable_device,
                    self.process.executable_inode,
                )
        {
            return Err(Check::Executable);
        }
        let file = fs::symlink_metadata(&executable).map_err(|_| Check::Executable)?;
        let unit = fs::symlink_metadata(format!("/sys/fs/cgroup{}", self.unit))
            .map_err(|_| Check::Service)?;
        if !unit.is_dir() || unit.uid() != 0 || unit.gid() != 0 || unit.mode() & 0o022 != 0 {
            return Err(Check::Service);
        }
        if file.nlink() != 1
            || (file.dev(), file.ino())
                != (
                    self.process.executable_device,
                    self.process.executable_inode,
                )
        {
            return Err(Check::Executable);
        }
        let binding = kernel_bindings(&self.path, &BTreeSet::from([self.socket]))
            .and_then(|mut bindings| bindings.remove(&self.socket))
            .ok_or(Check::Binding)?;
        if matches!(binding.cookie, 0 | u64::MAX) {
            return Err(Check::Binding);
        }
        Ok(Identity {
            binding,
            unit: (unit.dev(), unit.ino()),
            executable_change: (file.ctime(), file.ctime_nsec()),
        })
    }

    fn pin(&self, tools: &TrustedExecutableSet, deadline: Instant) -> Result<Pinned, Check> {
        let original = self.measure()?;
        // The owner travels over the same private channel as the descriptor.
        let mut cmd = tools
            .hosted_file_command()
            .map_err(|_| Check::Helper(HelperFailure::ExecutableUnverified))?;
        cmd.args(["-e", "my $owner;", "-e", MANAGER_PINS]);
        let helper_deadline = Instant::now() + SOCKET_PROBE_TIMEOUT;
        let file = listener_files_from(
            &mut cmd,
            self.process.pid,
            &BTreeSet::from([self.socket]),
            deadline.min(helper_deadline),
        )
        .map_err(|reason| Check::helper(reason, deadline, helper_deadline))?
        .remove(&self.socket)
        .ok_or(Check::Helper(HelperFailure::ProtocolError))?;
        let pin = Pinned {
            candidate: self.clone(),
            original,
            file,
        };
        pin.verify(self)?;
        Ok(pin)
    }
}

struct Pinned {
    candidate: Candidate,
    original: Identity,
    file: File,
}

impl Pinned {
    fn verify(&self, row: &Candidate) -> Result<(), Check> {
        if row != &self.candidate || row.measure()? != self.original {
            return Err(Check::Recheck);
        }
        let binding = self.original.binding;
        let identity = (binding.device, u64::from(binding.inode));
        for meta in [
            self.file.metadata().map_err(|_| Check::BackingFile)?,
            fs::symlink_metadata(&row.path).map_err(|_| Check::BackingFile)?,
        ] {
            if !meta.file_type().is_socket()
                || meta.uid() != 0
                || meta.gid() != 0
                || meta.nlink() != 1
                || (meta.dev(), meta.ino()) != identity
            {
                return Err(Check::BackingFile);
            }
        }
        Ok(())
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
    ) -> Result<(), Failure> {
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
            return Err(Failure(None, Check::Inventory));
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
        mut capture: impl FnMut(&Candidate) -> Result<Pinned, Check>,
    ) -> Result<(), Failure> {
        if let Some(pins) = self.initial.get() {
            for (name, (row, _)) in &rows.0 {
                pins.get(name)
                    .ok_or(Failure(None, Check::Inventory))?
                    .verify(row)
                    .map_err(|check| Failure(Some(row.socket), check))?;
                if Instant::now() >= deadline {
                    return Err(Failure(Some(row.socket), Check::Deadline));
                }
            }
            return Ok(());
        }
        if !matches!(
            check,
            Some(StartupCheck::InitialHost | StartupCheck::InitialInventory)
        ) {
            return Err(Failure(None, Check::Inventory));
        }
        let mut pins = BTreeMap::new();
        let mut cookies = BTreeSet::new();
        let mut files = BTreeSet::new();
        for (name, (row, _)) in &rows.0 {
            let pin = capture(row).map_err(|check| Failure(Some(row.socket), check))?;
            let binding = pin.original.binding;
            if !cookies.insert(binding.cookie) || !files.insert((binding.device, binding.inode)) {
                return Err(Failure(None, Check::DuplicateBinding));
            }
            if Instant::now() >= deadline {
                return Err(Failure(Some(row.socket), Check::Deadline));
            }
            pins.insert(name.clone(), pin);
        }
        self.initial
            .set(pins)
            .map_err(|_| Failure(None, Check::Inventory))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{empty_private, private_owner};
    use super::*;
    use serde_json::json;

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

    // Two distinct listeners with identical public executable labels.
    fn candidates() -> PrivateSnapshot {
        let mut sample = empty_private();
        for id in [1, 2] {
            let mut row = listener(id);
            let mut holder = owner();
            if id == 1 {
                row.raw_name = "/run/example-isolation-fixture/listener".into();
                row.name_sha256 = unix_name_sha256(row.raw_name.as_bytes());
                holder.key.unified_cgroup =
                    "/system.slice/example-isolation-fixture.service".into();
            }
            sample
                .additional
                .consider(&row, std::slice::from_ref(&holder), true);
            sample.unix_rejections.insert(
                id,
                (
                    tcp_mismatch::Role::Other,
                    tcp_mismatch::Reason::UnreviewedExecutable,
                ),
            );
            sample.unix_listeners.push(PrivateUnixListener {
                socket_inode: id,
                name_sha256: row.name_sha256,
                name_kind: row.name_kind,
                socket_type: row.socket_type,
                owners: vec![holder],
                ownership_complete: false,
            });
        }
        sample
    }

    #[test]
    fn helper_timeouts_report_the_limiting_deadline_only() {
        let early = Instant::now();
        let late = early + SOCKET_PROBE_TIMEOUT;
        assert_eq!(
            Check::helper(HelperFailure::Timeout, early, late),
            Check::Deadline
        );
        assert_eq!(
            Check::helper(HelperFailure::Timeout, late, early),
            Check::Helper(HelperFailure::Timeout)
        );
        assert_eq!(
            Check::helper(HelperFailure::DescriptorChanged, early, late),
            Check::Helper(HelperFailure::DescriptorChanged)
        );
    }

    #[test]
    fn failed_proof_names_only_its_own_listener_and_first_check() {
        let rows = candidates();
        for (id, subject) in [(1, "fixture"), (2, "other")] {
            let guard = AdditionalSockets::default();
            let failure = guard
                .verify(
                    Some(StartupCheck::InitialInventory),
                    &rows.additional,
                    Instant::now() + SOCKET_PROBE_TIMEOUT,
                    |row| {
                        if row.socket == id {
                            Err(Check::Helper(HelperFailure::Timeout))
                        } else {
                            Ok(pin(row))
                        }
                    },
                )
                .unwrap_err();
            let labels = rejection(&rows, &rows, Some(failure)).unwrap();
            assert_eq!(
                json!(labels),
                json!([["other", "unreviewed_executable"], [subject, "timeout"]])
            );
            assert!(guard.initial.get().is_none());
        }
        let inventory = rejection(&rows, &rows, Some(Failure(None, Check::Inventory))).unwrap();
        assert_eq!(json!(inventory.1), json!(["unknown", "inventory"]));
    }

    #[test]
    fn verified_fixture_cannot_mask_an_unrelated_rejection() {
        let mut rows = candidates();
        let ambiguous = rejection(&rows, &rows, None).unwrap();
        assert_eq!(json!(ambiguous.1), json!(["unknown", "unknown"]));
        rows.additional.0.retain(|_, (row, _)| row.socket == 1);
        rows.additional.project(&mut rows.unix_listeners);
        let other = rejection(&rows, &rows, None).unwrap();
        assert_eq!(json!(other.1), json!(["other", "eligibility"]));
        assert!(rejection(&rows, &rows, Some(Failure(Some(1), Check::Process))).is_none());
        rows.unix_listeners.clear();
        assert!(rejection(&rows, &rows, None).is_none());
    }

    #[test]
    fn conflicting_fixture_markers_and_owner_evidence_stay_unknown() {
        let mut rows = candidates();
        rows.unix_listeners.truncate(1);
        let diagnostic =
            |a: &PrivateSnapshot, b: &PrivateSnapshot| json!(rejection(a, b, None).unwrap().1);
        assert_eq!(diagnostic(&rows, &rows), json!(["fixture", "eligibility"]));
        let mut other = rows.clone();
        other.unix_rejections.clear();
        assert!(rows.security_relevant_stability_key() == other.security_relevant_stability_key());
        assert_eq!(diagnostic(&rows, &other), json!(["unknown", "unknown"]));
        for change in 0..4 {
            let mut changed = rows.clone();
            let row = &mut changed.unix_listeners[0];
            match change {
                0 => row.name_sha256 = listener(3).name_sha256,
                1 => row.owners[0].key.unified_cgroup = owner().key.unified_cgroup,
                2 => {
                    changed
                        .unavailable_inputs
                        .insert(super::super::UnavailableReason::SocketOwnership);
                }
                _ => row.owners.push(owner()),
            }
            assert_eq!(
                diagnostic(&changed, &changed),
                json!(["unknown", "unknown"])
            );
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
                    |row| Ok(pin(row)),
                )
                .map_err(|failure| failure.1)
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
                    0 if !first => return Err(Check::Helper(HelperFailure::Timeout)),
                    1 => pin.original.binding.cookie = 10,
                    2 => pin.original.binding.inode = 10,
                    _ => (),
                }
                first = false;
                Ok(pin)
            });
            let expected = [
                Check::Helper(HelperFailure::Timeout),
                Check::DuplicateBinding,
                Check::DuplicateBinding,
                Check::Deadline,
            ];
            assert_eq!(result.map_err(|failure| failure.1), Err(expected[case]));
            assert!(guard.initial.get().is_none());
        }
    }
}
