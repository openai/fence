//! A runner access predicate must finish silently before its original deadline.

use super::{
    CommandPrincipal, FingerprintFailure, LockdownError, TrustedExecutable,
    unsupported_fingerprint, wait_for_probe_cleanup,
};
use std::io::{ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) fn run(mut command: Command, deadline: Instant) -> Result<bool, LockdownError> {
    let launch = |_| unsupported_fingerprint().at_check(FingerprintFailure::AccessProbe);
    // Neither stream may contain even one byte. A shared writer wakes the reader
    // immediately on either output or EOF, including if a descendant holds it.
    let (reader, writer) = UnixStream::pair().map_err(launch)?;
    command
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdout(Stdio::from(OwnedFd::from(
            writer.try_clone().map_err(launch)?,
        )))
        .stderr(Stdio::from(OwnedFd::from(writer)));
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        return Err(timeout(budget));
    }
    let mut child = command.spawn().map_err(launch)?;
    drop(command);
    wait(&mut child, reader, deadline, budget).inspect_err(|_| {
        let _ = child.kill();
        let _ = wait_for_probe_cleanup(&mut child);
    })
}

fn wait(
    child: &mut Child,
    mut reader: UnixStream,
    deadline: Instant,
    budget: Duration,
) -> Result<bool, LockdownError> {
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| timeout(budget))
    };
    loop {
        reader
            .set_read_timeout(Some(remaining()?))
            .map_err(|_| unsupported_fingerprint())?;
        match reader.read(&mut [0]) {
            Ok(0) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(timeout(budget));
            }
            _ => return Err(unsupported_fingerprint()),
        }
    }
    // Closing both streams before exit is not a verdict. Never block in wait().
    loop {
        let status = child.try_wait().map_err(|_| unsupported_fingerprint())?;
        let left = remaining()?;
        if let Some(status) = status {
            return match status.code() {
                Some(0) => Ok(true),
                Some(1) => Ok(false),
                _ => Err(unsupported_fingerprint().at_check(FingerprintFailure::AccessExit)),
            };
        }
        std::thread::sleep(left.min(Duration::from_millis(1)));
    }
}

fn timeout(budget: Duration) -> LockdownError {
    let error = LockdownError::new(
        "lockdown_command_timeout",
        "fixed lockdown command exceeded its deadline",
    );
    eprintln!(
        "{}",
        serde_json::json!({"fence_lockdown_command": {
            "executable": TrustedExecutable::Test,
            "principal": CommandPrincipal::Runner,
            "code": error.code,
            "timeout_ms": budget.as_millis(),
        }})
    );
    error
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str, budget: Duration) -> Result<bool, LockdownError> {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        run(command, Instant::now() + budget)
    }

    #[test]
    fn only_silent_predicate_exits_are_valid() {
        let budget = Duration::from_secs(5);
        assert!(shell("exit 0", budget).unwrap());
        assert!(!shell("exit 1", budget).unwrap());
        for script in [
            "exit 2",
            "kill -TERM $$",
            "printf private; exit 0",
            "printf private >&2; exit 1",
            "printf '%65536s' private",
        ] {
            let error = shell(script, budget).unwrap_err();
            assert_eq!(error.code, "unsupported_host_fingerprint");
            assert!(!error.message.contains("private"));
        }
    }

    #[test]
    fn launch_failure_is_distinct_from_an_expired_budget() {
        // Force spawn itself to fail. An emulator can turn a missing path into
        // a started process with a nonzero exit instead.
        let invalid = || Command::new("invalid\0command");
        let error = run(invalid(), Instant::now() + Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.fingerprint, Some(FingerprintFailure::AccessProbe));
        let error = run(invalid(), Instant::now()).unwrap_err();
        assert_eq!(error.code, "lockdown_command_timeout");
    }

    #[test]
    fn the_same_deadline_bounds_exit_and_stream_closure_in_either_order() {
        for script in [
            "exec /bin/sleep 2",
            "exec 1>&- 2>&-; exec /bin/sleep 2",
            "/bin/sleep 2 & exit 0",
        ] {
            let error = shell(script, Duration::from_millis(100)).unwrap_err();
            assert_eq!(error.code, "lockdown_command_timeout");
        }
    }
}
