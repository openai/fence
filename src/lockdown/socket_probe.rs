//! Prove runner access once per snapshot, with no cached or inferred verdicts.

use super::{
    FingerprintFailure, LockdownError, TrustedExecutable, TrustedExecutableSet, quiet_test,
    unsupported_fingerprint,
};
use crate::local_control::{
    FilesystemSocketAccess as Access, FilesystemSocketIdentity as Identity, MAX_FILESYSTEM_PROBES,
    MAX_UNIX_LISTENERS, OBSERVATION_TIMEOUT, SocketProbeFailure as Failure, UnixSocketAccess,
};
use std::cell::Cell;
use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) const ACCESS_TIMEOUT: Duration = Duration::from_secs(2);
type Predicate<'a> = (&'a OsStr, bool);

pub(crate) struct SystemUnixSocketAccess<'a> {
    tools: &'a TrustedExecutableSet,
    deadline: Instant,
    failure: Cell<Option<Failure>>,
}

impl<'a> SystemUnixSocketAccess<'a> {
    pub(crate) fn new(tools: &'a TrustedExecutableSet) -> Self {
        Self {
            tools,
            deadline: Instant::now() + OBSERVATION_TIMEOUT,
            failure: Cell::new(None),
        }
    }
}

impl UnixSocketAccess for SystemUnixSocketAccess<'_> {
    fn tracks_additional(&self, name: &str) -> bool {
        self.tools
            .additional
            .as_ref()
            .is_some_and(|guard| guard.tracks(name))
    }

    fn reset_probe_failure(&self) {
        self.failure.set(None);
    }

    fn first_probe_failure(&self) -> Option<Failure> {
        self.failure.get()
    }

    fn identity(&self, path: &OsStr) -> Identity {
        identity(path)
    }

    fn inspect_batch(&self, paths: &[(&OsStr, Identity)]) -> Vec<Access> {
        inspect(paths, self.deadline, |checks, until| {
            run_predicates(self.tools, checks, until)
        })
        .unwrap_or_else(|reason| {
            if self.failure.get().is_none() {
                self.failure.set(Some(reason));
            }
            vec![Access::Unavailable; paths.len()]
        })
    }
}

fn identity(path: &OsStr) -> Identity {
    if !Path::new(path).is_absolute() {
        return Identity::Unavailable;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => Identity::Present {
            owner_uid: meta.uid(),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Identity::Absent,
        _ => Identity::Unavailable,
    }
}

struct Pin {
    _file: File,
    before: Metadata,
}

impl Pin {
    fn capture(path: &OsStr, owner_uid: u32) -> Result<Self, Failure> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| Failure::IdentityUnavailable)?;
        let before = file.metadata().map_err(|_| Failure::IdentityUnavailable)?;
        if !before.file_type().is_socket() || before.uid() != owner_uid {
            return Err(Failure::IdentityChanged);
        }
        Ok(Self {
            _file: file,
            before,
        })
    }

    fn verify(&self, path: &OsStr) -> Result<(), Failure> {
        let after = fs::symlink_metadata(path).map_err(|_| Failure::IdentityChanged)?;
        let key = |m: &Metadata| {
            (
                m.dev(),
                m.ino(),
                m.mode(),
                m.uid(),
                m.gid(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        if key(&self.before) != key(&after) {
            return Err(Failure::IdentityChanged);
        }
        Ok(())
    }
}

fn inspect(
    paths: &[(&OsStr, Identity)],
    scan_deadline: Instant,
    mut run: impl FnMut(&[Predicate<'_>], Instant) -> Result<bool, LockdownError>,
) -> Result<Vec<Access>, Failure> {
    if paths.len() > MAX_FILESYSTEM_PROBES {
        return Err(Failure::InvalidResult);
    }
    let deadline = scan_deadline.min(Instant::now() + ACCESS_TIMEOUT);
    let timeout = if deadline == scan_deadline {
        Failure::ScanDeadline
    } else {
        Failure::ProbeTimeout
    };
    let check_time = || {
        if Instant::now() < deadline {
            Ok(())
        } else {
            Err(timeout)
        }
    };
    check_time()?;
    let mut pins = Vec::new();
    let mut checks = Vec::new();
    let mut results = vec![Access::Absent; paths.len()];
    for (index, &(path, expected)) in paths.iter().enumerate() {
        if !Path::new(path).is_absolute() {
            return Err(Failure::IdentityUnavailable);
        }
        match expected {
            Identity::Present { owner_uid } => {
                let pin = Pin::capture(path, owner_uid)?;
                // Other-write predicts a likely answer. Only a successful runner
                // predicate proves it, including when ACLs or groups disagree.
                checks.push((path, pin.before.mode() & 0o002 != 0));
                pins.push((index, pin));
            }
            Identity::Absent => (),
            Identity::Unavailable => return Err(Failure::IdentityUnavailable),
        }
    }
    let mut probe = |batch: &[Predicate<'_>]| {
        check_time()?;
        let result = run(batch, deadline).map_err(|error| {
            if error.code == "lockdown_command_timeout" {
                timeout
            } else if error.fingerprint == Some(FingerprintFailure::AccessProbe) {
                Failure::Launch
            } else {
                Failure::InvalidResult
            }
        })?;
        check_time()?;
        Ok(result)
    };
    // Keep every pin until the final batch has run under the same deadline.
    for batch in checks.chunks_mut(MAX_UNIX_LISTENERS) {
        prove(batch, &mut probe)?;
    }
    for ((index, pin), (path, writable)) in pins.into_iter().zip(checks) {
        pin.verify(path)?;
        let owner_uid = pin.before.uid();
        results[index] = if writable {
            Access::Reachable { owner_uid }
        } else {
            Access::Unreachable { owner_uid }
        };
    }
    for &(path, expected) in paths {
        if expected == Identity::Absent && identity(path) != Identity::Absent {
            return Err(Failure::IdentityChanged);
        }
    }
    check_time()?;
    Ok(results)
}

// A clean false proves nothing about any member. Split only that case, and
// require a clean true for every final predicate under the original deadline.
fn prove(
    checks: &mut [Predicate<'_>],
    run: &mut impl FnMut(&[Predicate<'_>]) -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    if checks.is_empty() || run(checks)? {
        return Ok(false);
    }
    if checks.len() == 1 {
        checks[0].1 = !checks[0].1;
        if run(checks)? {
            return Ok(true);
        }
    } else {
        let (left, right) = checks.split_at_mut(checks.len() / 2);
        let changed_left = prove(left, run)?;
        let changed_right = prove(right, run)?;
        if changed_left || changed_right {
            return Ok(true);
        }
    }
    // The failed conjunction and two unchanged successful halves disagree.
    Err(Failure::InvalidResult)
}

pub(super) fn run_predicates(
    tools: &TrustedExecutableSet,
    checks: &[Predicate<'_>],
    deadline: Instant,
) -> Result<bool, LockdownError> {
    if !(1..=MAX_UNIX_LISTENERS).contains(&checks.len())
        || checks
            .iter()
            .any(|(path, _)| !Path::new(path).is_absolute())
    {
        return Err(unsupported_fingerprint());
    }
    let mut command = tools
        .runner_command(TrustedExecutable::Test, &[])
        .map_err(|_| unsupported_fingerprint().at_check(FingerprintFailure::AccessProbe))?;
    append_predicates(&mut command, checks);
    quiet_test::run(command, deadline)
}

fn append_predicates(command: &mut std::process::Command, checks: &[Predicate<'_>]) {
    for (i, &(path, writable)) in checks.iter().enumerate() {
        if i != 0 {
            command.arg("-a");
        }
        if !writable {
            command.arg("!");
        }
        command.arg("-w").arg(path);
    }
}

pub(super) fn verify_controls(tools: &TrustedExecutableSet) -> Result<(), LockdownError> {
    let deadline = Instant::now() + ACCESS_TIMEOUT;
    let yes = OsStr::new("/dev/null");
    let no = OsStr::new("/");
    for (checks, expected) in [
        ([(yes, true), (no, false)], true),
        ([(no, true), (no, false)], false),
        ([(yes, true), (yes, false)], false),
    ] {
        if run_predicates(tools, &checks, deadline)? != expected {
            return Err(unsupported_fingerprint().at_check(FingerprintFailure::AccessControl));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "fence-probe-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn deadline() -> Instant {
        Instant::now() + OBSERVATION_TIMEOUT
    }

    fn gnu_test(checks: &[Predicate<'_>], until: Instant) -> Result<bool, LockdownError> {
        let mut command = Command::new(if Path::new("/usr/bin/gnutest").exists() {
            "/usr/bin/gnutest"
        } else {
            "/usr/bin/test"
        });
        append_predicates(&mut command, checks);
        quiet_test::run(command, until)
    }

    #[test]
    fn two_full_snapshots_prove_every_writable_socket_in_two_launches() {
        let root = Fixture::new();
        let paths: Vec<_> = (0..MAX_UNIX_LISTENERS)
            .map(|i| root.0.join(i.to_string()))
            .collect();
        let _listeners: Vec<_> = paths
            .iter()
            .map(|path| {
                let listener = UnixListener::bind(path).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap();
                listener
            })
            .collect();
        let cutoff = deadline();
        let mut launches = 0;
        for _ in 0..2 {
            let rows: Vec<_> = paths
                .iter()
                .map(|p| (p.as_os_str(), identity(p.as_os_str())))
                .collect();
            let access = inspect(&rows, cutoff, |checks, until| {
                launches += 1;
                assert!(
                    checks
                        .iter()
                        .copied()
                        .eq(paths.iter().map(|p| (p.as_os_str(), true)))
                );
                gnu_test(checks, until)
            })
            .unwrap();
            assert_eq!(access.len(), MAX_UNIX_LISTENERS);
            assert!(access.iter().all(|a| matches!(a, Access::Reachable { .. })));
        }
        assert_eq!(launches, 2);
    }

    #[test]
    fn probes_keep_one_deadline_and_recheck_earlier_pins_across_batches() {
        let root = Fixture::new();
        let first = root.0.join("first");
        let rest = root.0.join("rest");
        let _first = UnixListener::bind(&first).unwrap();
        let _rest = UnixListener::bind(&rest).unwrap();
        for path in [&first, &rest] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut rows = [(rest.as_os_str(), identity(rest.as_os_str())); MAX_UNIX_LISTENERS + 1];
        rows[0] = (first.as_os_str(), identity(first.as_os_str()));
        for change in [false, true] {
            let mut batches = Vec::new();
            let result = inspect(&rows, deadline(), |batch, until| {
                assert!(batch.iter().all(|(_, writable)| !writable));
                if change && !batches.is_empty() {
                    fs::set_permissions(&first, fs::Permissions::from_mode(0o666)).unwrap();
                }
                batches.push((batch.len(), until));
                Ok(true)
            });
            assert_eq!(
                batches,
                [(MAX_UNIX_LISTENERS, batches[0].1), (1, batches[0].1)]
            );
            if change {
                assert_eq!(result, Err(Failure::IdentityChanged));
            } else {
                let access = result.unwrap();
                assert_eq!(access.len(), rows.len());
                assert!(
                    access
                        .iter()
                        .all(|a| matches!(a, Access::Unreachable { .. }))
                );
            }
        }
    }

    #[test]
    fn mixed_gnu_predicates_require_every_operand_even_at_the_bound() {
        let root = Fixture::new();
        let absent = root.0.join("absent -a ! -w");
        let mut checks: Vec<_> = (0..MAX_UNIX_LISTENERS)
            .map(|i| {
                if i % 2 == 0 {
                    (OsStr::new("/dev/null"), true)
                } else {
                    (absent.as_os_str(), false)
                }
            })
            .collect();
        let run = |checks: &[Predicate<'_>]| gnu_test(checks, deadline()).unwrap();
        assert!(run(&checks));
        for i in [0, 1, MAX_UNIX_LISTENERS / 2, MAX_UNIX_LISTENERS - 1] {
            checks[i].1 = !checks[i].1;
            assert!(!run(&checks));
            checks[i].1 = !checks[i].1;
        }
    }

    #[test]
    fn batches_preserve_duplicates_and_require_a_fresh_proof_for_each_sample() {
        let root = Fixture::new();
        let path = root.0.join("socket");
        let _listener = UnixListener::bind(&path).unwrap();
        let path = path.as_os_str();
        let owner_uid = fs::symlink_metadata(path).unwrap().uid();
        let missing = root.0.join("missing");
        let row = (path, identity(path));
        let rows = [row, (missing.as_os_str(), Identity::Absent), row];
        let mut calls = 0;
        for writable in [true, false] {
            fs::set_permissions(
                path,
                fs::Permissions::from_mode(if writable { 0o666 } else { 0o600 }),
            )
            .unwrap();
            let result = inspect(&rows, deadline(), |checks, _| {
                calls += 1;
                assert_eq!(checks, &[(path, writable), (path, writable)]);
                Ok(true)
            })
            .unwrap();
            let expected = if writable {
                Access::Reachable { owner_uid }
            } else {
                Access::Unreachable { owner_uid }
            };
            assert_eq!(result, [expected, Access::Absent, expected]);
        }
        assert_eq!(calls, 2);
    }

    #[test]
    fn a_mode_hint_cannot_override_effective_access_or_reset_the_deadline() {
        let root = Fixture::new();
        let a = root.0.join("a");
        let b = root.0.join("b");
        let _listeners = [
            UnixListener::bind(&a).unwrap(),
            UnixListener::bind(&b).unwrap(),
        ];
        let (a, b) = (a.as_os_str(), b.as_os_str());
        for path in [a, b] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let owner_uid = fs::symlink_metadata(a).unwrap().uid();
        let mut cutoff = None;
        let mut calls = 0;
        let result = inspect(
            &[(a, identity(a)), (b, identity(b))],
            deadline(),
            |checks, until| {
                assert_eq!(*cutoff.get_or_insert(until), until);
                calls += 1;
                Ok(checks
                    .iter()
                    .all(|&(path, writable)| writable == (path == b)))
            },
        )
        .unwrap();
        assert_eq!(calls, 4);
        assert_eq!(
            result,
            [
                Access::Unreachable { owner_uid },
                Access::Reachable { owner_uid }
            ]
        );
    }

    #[test]
    fn false_is_never_a_verdict_and_contradictory_subgroups_fail() {
        let check = (OsStr::new("/dev/null"), true);
        assert_eq!(
            prove(&mut [check], &mut |_| Ok(false)),
            Err(Failure::InvalidResult)
        );
        assert_eq!(
            prove(&mut [check; 2], &mut |batch| Ok(batch.len() == 1)),
            Err(Failure::InvalidResult)
        );
        let mut calls = 0;
        assert_eq!(
            prove(&mut [check; 4], &mut |_| {
                calls += 1;
                if calls == 1 {
                    Ok(false)
                } else {
                    Err(Failure::Launch)
                }
            }),
            Err(Failure::Launch)
        );
        assert_eq!(calls, 2);
    }

    #[test]
    fn probe_errors_never_trigger_a_split_or_approve_access() {
        let root = Fixture::new();
        let path = root.0.join("listener");
        let _listener = UnixListener::bind(&path).unwrap();
        let path = path.as_os_str();
        let rows = [(path, identity(path)); 2];
        for (error, expected) in [
            (
                LockdownError::new("lockdown_command_timeout", "timeout"),
                Failure::ProbeTimeout,
            ),
            (
                unsupported_fingerprint().at_check(FingerprintFailure::AccessProbe),
                Failure::Launch,
            ),
            (unsupported_fingerprint(), Failure::InvalidResult),
        ] {
            let mut calls = 0;
            assert_eq!(
                inspect(&rows, deadline(), |_, _| {
                    calls += 1;
                    Err(error.clone())
                }),
                Err(expected)
            );
            assert_eq!(calls, 1);
        }
        assert_eq!(
            inspect(&rows, Instant::now(), |_, _| panic!()),
            Err(Failure::ScanDeadline)
        );
        let end = Instant::now() + Duration::from_millis(50);
        assert_eq!(
            inspect(&rows, end, |_, until| {
                assert_eq!(until, end);
                std::thread::sleep(end.saturating_duration_since(Instant::now()));
                Ok(true)
            }),
            Err(Failure::ScanDeadline)
        );
    }

    #[test]
    fn relative_missing_and_replaced_paths_fail_closed() {
        let root = Fixture::new();
        let path = root.0.join("socket");
        let link = root.0.join("link");
        let _listener = UnixListener::bind(&path).unwrap();
        symlink(&path, &link).unwrap();
        for invalid in [OsStr::new("relative"), link.as_os_str(), root.0.as_os_str()] {
            assert_eq!(identity(invalid), Identity::Unavailable);
            assert_eq!(
                inspect(&[(invalid, identity(invalid))], deadline(), |_, _| panic!()),
                Err(Failure::IdentityUnavailable)
            );
        }
        let row = (path.as_os_str(), identity(path.as_os_str()));
        assert_eq!(
            inspect(
                &[row; MAX_FILESYSTEM_PROBES + 1],
                deadline(),
                |_, _| panic!()
            ),
            Err(Failure::InvalidResult)
        );
        assert_eq!(
            inspect(&[row], deadline(), |_, _| {
                fs::remove_file(&path).unwrap();
                let _new = UnixListener::bind(&path).unwrap();
                Ok(true)
            }),
            Err(Failure::IdentityChanged)
        );
        assert_eq!(
            inspect(&[(row.0, Identity::Absent)], deadline(), |_, _| panic!()),
            Err(Failure::IdentityChanged)
        );
        fs::remove_file(&path).unwrap();
        assert_eq!(
            inspect(&[row], deadline(), |_, _| panic!()),
            Err(Failure::IdentityUnavailable)
        );
    }
}
