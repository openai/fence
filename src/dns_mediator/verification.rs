//! Periodic host proofs. The firewall owner must never wait for a command
//! which can itself need a reply from the host DNS listener.
use super::*;
use crate::local_control::DockerBindings;

pub(super) const WORKER: &str = "host_checks";
// Matches the maximum age accepted by the Action. A late result cannot
// refresh an expired proof, even if the owner was also delayed.
const MAX_AGE: Duration = Duration::from_secs(20);

pub(super) struct HostChecks {
    lockdown: SystemLockdownControl,
    baseline: LocalControlSnapshot,
    posture: LockdownPosture,
    owner: PinnedCurrentFenceOwner,
    executables: Arc<TrustedExecutableSet>,
    docker_dns: DockerDns,
    publications: Option<DockerPublications>,
}

pub(super) enum Failure {
    Routing,
    Sudo,
    Containers,
    Sockets,
    Scan(&'static str, &'static str, LocalControlScanDiagnostic),
    Expired,
    Disconnected,
}

impl HostChecks {
    pub(super) fn verify(&mut self, failed: &mut dyn FnMut(Failure)) {
        // Even a negative Docker check can run a command as the runner.
        if DnsRouting::verify_docker_absence(self.docker_dns, &self.executables).is_err() {
            failed(Failure::Routing);
        }
        let audit = self.posture == LockdownPosture::Audit;
        let sudo = if audit {
            self.lockdown.verify_sudo_available()
        } else {
            self.lockdown.verify_sudo_disabled()
        };
        if sudo.is_err() {
            failed(Failure::Sudo);
        }
        let containers = match self.posture {
            LockdownPosture::StandardBlock => self.lockdown.verify_containers_disabled(),
            LockdownPosture::Audit if self.docker_dns != DockerDns::Mediated => Ok(()),
            LockdownPosture::Audit | LockdownPosture::UnsafePreserve => {
                self.lockdown.verify_containers_available()
            }
        };
        if let Err(error) = containers {
            failed(Failure::Containers);
            let mut scan = None;
            if let Some((code, message)) = error.retain_failed_scan(&mut scan)
                && let Some(scan) = scan
            {
                failed(Failure::Scan(code, message, scan));
            }
        }
        let observed = observe_local_control(
            &self.executables,
            &self.owner,
            MissingOwnerRetry::Never,
            None,
            self.publications.as_ref(),
        );
        if audit && self.lockdown.verify_unmodified_sockets().is_err() {
            failed(Failure::Sockets);
        }
        let mut scan = None;
        if let Err(error) = observed.verify_resident_baseline(&mut self.baseline, &mut scan) {
            failed(Failure::Scan(
                error.code,
                error.message,
                scan.expect("failed scan captured"),
            ));
        }
    }
}

fn publication_bindings(dns: DockerDns, posture: LockdownPosture) -> Option<DockerBindings> {
    match (dns, posture) {
        (DockerDns::Mediated, LockdownPosture::UnsafePreserve) => {
            Some(DockerBindings::LoopbackOnly)
        }
        (DockerDns::Mediated, LockdownPosture::Audit) => Some(DockerBindings::LoopbackOrWildcard),
        _ => None,
    }
}

impl DnsMediationSession {
    // Capture once before readiness. Only the resident verifier can use these pins.
    pub(super) fn pin_publications(
        &self,
        baseline: &LocalControlSnapshot,
        posture: LockdownPosture,
    ) -> Option<DockerPublications> {
        let bindings = publication_bindings(self.routing.docker_dns, posture)?;
        DockerPublications::capture(baseline, bindings)
    }

    pub(super) fn arm_verifier(
        &mut self,
        lockdown: SystemLockdownControl,
        baseline: LocalControlSnapshot,
        posture: LockdownPosture,
        publications: Option<DockerPublications>,
    ) {
        self.verifier.arm(
            HostChecks {
                lockdown,
                baseline,
                posture,
                owner: self.fence_owner.clone(),
                executables: Arc::clone(&self.routing.executables),
                docker_dns: self.routing.docker_dns,
                publications,
            },
            Instant::now(),
        );
    }
}

// Ownership of the one set of live pins is the ticket for a round.
// No timer can queue a second scan or mistake a late reply for a newer one.
enum Event<T> {
    Failed(Failure),
    Finished(Box<T>),
}

pub(super) struct Verifier<T> {
    start: SyncSender<Box<T>>,
    events: Receiver<Event<T>>,
    idle: Option<Box<T>>,
    next: Instant,
    expires: Option<Instant>,
    disconnected: bool,
}

#[derive(Default)]
pub(super) struct Tick {
    pub(super) failures: Vec<Failure>,
    pub(super) due: bool,
    pub(super) finished: bool,
}

impl<T: Send + 'static> Verifier<T> {
    pub(super) fn start(
        stop: Arc<AtomicBool>,
        supervisor: SyncSender<ResidentWorkerEvent>,
        mut verify: impl FnMut(&mut T, &mut dyn FnMut(Failure)) + Send + 'static,
    ) -> Result<(Self, JoinHandle<()>), DnsMediationError> {
        let (start, work) = mpsc::sync_channel::<Box<T>>(1);
        // A single round can report routing, sudo, containers, two scans,
        // and socket metadata. Deliver failures before any later slow check.
        let (send, events) = mpsc::sync_channel(8);
        let thread = spawn_supervised_worker(WORKER, stop, supervisor, move |stop| {
            while !stop.load(Ordering::Relaxed) {
                let mut state = match work.recv_timeout(RESIDENT_IDLE_INTERVAL) {
                    Ok(state) => state,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                let mut lost = false;
                verify(&mut state, &mut |failure| {
                    lost |= send.try_send(Event::Failed(failure)).is_err();
                });
                if lost || send.try_send(Event::Finished(state)).is_err() {
                    break;
                }
            }
            Ok(())
        })?;
        let now = Instant::now();
        Ok((
            Self {
                start,
                events,
                idle: None,
                next: now,
                expires: None,
                disconnected: false,
            },
            thread,
        ))
    }

    pub(super) fn arm(&mut self, state: T, now: Instant) {
        self.idle = Some(Box::new(state));
        self.next = now + RESIDENT_VERIFICATION_INTERVAL;
        self.expires = Some(now + MAX_AGE);
    }

    // Check the deadline again after the owner has verified the active rules.
    pub(super) fn confirm(&mut self, now: Instant) -> bool {
        if self.disconnected || self.idle.is_none() || self.expires.is_none_or(|end| now >= end) {
            self.expires = None;
            return false;
        }
        self.expires = Some(now + MAX_AGE);
        true
    }

    pub(super) fn poll(&mut self, now: Instant) -> Tick {
        let mut tick = Tick::default();
        if !self.disconnected {
            loop {
                match self.events.try_recv() {
                    Ok(Event::Failed(failure)) => tick.failures.push(failure),
                    Ok(Event::Finished(state)) => {
                        self.idle = Some(state);
                        tick.finished = true;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.disconnected = true;
                        tick.failures.push(Failure::Disconnected);
                        break;
                    }
                }
            }
        }
        if !tick.finished && now >= self.next {
            tick.due = true;
            self.next = now + RESIDENT_VERIFICATION_INTERVAL;
            if !self.disconnected
                && let Some(state) = self.idle.take()
                && self.start.try_send(state).is_err()
            {
                self.disconnected = true;
                tick.failures.push(Failure::Disconnected);
            }
        }
        if self.expires.is_some_and(|end| now >= end) {
            tick.failures.push(Failure::Expired);
        }
        // A failed proof is permanent. Keep checking without publishing a
        // newer heartbeat, or blaming subsequent rounds for the same timeout.
        if !tick.failures.is_empty() {
            self.expires = None;
        }
        tick
    }
}

impl Failure {
    pub(super) fn record(
        self,
        posture: LockdownPosture,
        sudo: &mut &'static str,
        containers: &mut &'static str,
        first_scan: &mut Option<LocalControlScanDiagnostic>,
    ) -> (&'static str, &'static str) {
        match self {
            Self::Sudo => {
                *sudo = "critical_drift";
                if posture == LockdownPosture::Audit {
                    (
                        "dns_audit_sudo_drift",
                        "measured passwordless sudo availability drifted after observation readiness",
                    )
                } else {
                    (
                        "dns_block_sudo_drift",
                        "measured passwordless sudo state drifted after readiness",
                    )
                }
            }
            Self::Containers => {
                *containers = "critical_drift";
                match posture {
                    LockdownPosture::Audit => (
                        "dns_audit_container_drift",
                        "measured container availability drifted after observation readiness",
                    ),
                    LockdownPosture::StandardBlock => (
                        "dns_block_container_drift",
                        "measured container control state drifted after readiness",
                    ),
                    LockdownPosture::UnsafePreserve => (
                        "dns_block_container_drift",
                        "preserved container control path drifted after readiness",
                    ),
                }
            }
            Self::Routing if posture == LockdownPosture::Audit => (
                "dns_audit_routing_drift",
                "DNS-mediated audit routing drifted after observation readiness",
            ),
            Self::Routing => (
                "dns_block_routing_drift",
                "DNS-mediated direct-query routing drifted after readiness",
            ),
            Self::Sockets => (
                "local_control_inventory_drift",
                "host control socket metadata drifted after observation readiness",
            ),
            Self::Scan(code, message, scan) => {
                first_scan.get_or_insert(scan);
                (code, message)
            }
            Self::Expired => (
                "resident_verification_timeout",
                "host verification missed the resident health deadline",
            ),
            Self::Disconnected => (
                "resident_worker_channel_disconnected",
                "host verification worker disconnected",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_ports_require_mediated_docker_and_explicit_access() {
        use LockdownPosture::{Audit, StandardBlock, UnsafePreserve};

        for posture in [StandardBlock, UnsafePreserve, Audit] {
            assert_eq!(
                publication_bindings(DockerDns::DisabledByPolicy, posture),
                None
            );
            assert_eq!(publication_bindings(DockerDns::Unavailable, posture), None);
        }
        assert_eq!(
            publication_bindings(DockerDns::Mediated, StandardBlock),
            None
        );
        assert_eq!(
            publication_bindings(DockerDns::Mediated, UnsafePreserve),
            Some(DockerBindings::LoopbackOnly)
        );
        assert_eq!(
            publication_bindings(DockerDns::Mediated, Audit),
            Some(DockerBindings::LoopbackOrWildcard)
        );
    }

    #[test]
    fn only_one_live_round_can_refresh_the_heartbeat() {
        for outcome in ["clean", "delayed", "expired", "failed", "disconnected"] {
            let now = Instant::now();
            let (start, work) = mpsc::sync_channel(1);
            let (send, events) = mpsc::sync_channel(2);
            let mut verifier = Verifier {
                start,
                events,
                idle: None,
                next: now,
                expires: None,
                disconnected: false,
            };
            verifier.arm(0, now);
            assert!(!verifier.poll(now).due);
            assert!(verifier.poll(now + RESIDENT_VERIFICATION_INTERVAL).due);
            let mut pins = work.try_recv().unwrap();
            *pins += 1;
            let pending = verifier.poll(now + RESIDENT_VERIFICATION_INTERVAL * 2);
            assert!(pending.due && !pending.finished && pending.failures.is_empty());
            assert!(matches!(work.try_recv(), Err(TryRecvError::Empty)));

            let deadline = now + MAX_AGE;
            let mut finish = deadline - Duration::from_millis(1);
            match outcome {
                "disconnected" => {
                    drop(send);
                    assert!(matches!(
                        verifier.poll(finish).failures.as_slice(),
                        [Failure::Disconnected]
                    ));
                    assert!(!verifier.confirm(finish));
                    continue;
                }
                "failed" => {
                    send.send(Event::Failed(Failure::Sudo)).unwrap();
                    let tick = verifier.poll(finish);
                    assert!(!tick.finished);
                    assert!(matches!(tick.failures.as_slice(), [Failure::Sudo]));
                }
                "expired" => {
                    finish = deadline;
                    assert!(matches!(
                        verifier.poll(finish).failures.as_slice(),
                        [Failure::Expired]
                    ));
                }
                _ => {}
            }
            send.send(Event::Finished(pins)).unwrap();
            let tick = verifier.poll(finish);
            assert!(tick.finished && tick.failures.is_empty());
            let confirmed = if outcome == "delayed" {
                deadline
            } else {
                finish
            };
            assert_eq!(verifier.confirm(confirmed), outcome == "clean");
            // The next scan continues with the updated pins, even after failure.
            verifier.poll(confirmed + RESIDENT_VERIFICATION_INTERVAL);
            assert_eq!(*work.try_recv().unwrap(), 1);
        }
    }

    #[test]
    fn host_failures_keep_the_mode_and_status() {
        for (posture, expected) in [
            (LockdownPosture::Audit, "dns_audit_container_drift"),
            (LockdownPosture::StandardBlock, "dns_block_container_drift"),
            (LockdownPosture::UnsafePreserve, "dns_block_container_drift"),
        ] {
            let (mut sudo, mut containers, mut scan) = ("verified", "verified", None);
            let (code, _) =
                Failure::Containers.record(posture, &mut sudo, &mut containers, &mut scan);
            assert_eq!(code, expected);
            assert_eq!(containers, "critical_drift");
            assert_eq!(sudo, "verified");
            Failure::Sudo.record(posture, &mut sudo, &mut containers, &mut scan);
            assert_eq!(sudo, "critical_drift");
        }
    }
}
