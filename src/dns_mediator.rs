use crate::attribution::{
    ATTRIBUTION_WORKER_NAME, AttributionCoordinator, AttributionSubmission, DnsCallerProvenance,
    DnsClientSocket, SocketProtocol, TrustedRunnerWorker, attribution_channel,
};
use crate::cloud::Cloud;
use crate::config::{
    ContainerPolicy, DestinationType, MAX_EXPANDED_RULES, MAX_REPORT_BYTES,
    MAX_USER_WILDCARD_AUTHORIZATIONS, Mode, Protocol, parse_and_normalize,
};
use crate::error::ErrorDetail;
use crate::findings::{
    ConnectionEvent, ConnectionEventDrain, ConnectionFinding, FindingCollection,
    bounded_timestamp_now, drain_connection_events,
};
use crate::hostname_policy::{
    ExactHostnamePolicy, HostnamePolicyOrigin, HostnameTransport, RuntimeHostnamePolicy,
};
use crate::lifecycle::{
    CriticalFinding, RESIDENT_VERIFICATION_INTERVAL, require_production_root_process,
    validate_production_service_context, validate_test_service_context,
};
use crate::local_control::{
    CurrentFenceOwner, DockerPublications, LocalControlObservation, LocalControlScanDiagnostic,
    LocalControlSnapshot, MissingOwnerRetry, NoCurrentFenceOwner, PinnedCurrentFenceOwner,
    SOCKET_PROBE_TIMEOUT, SocketFailure, StartupCheck, accepted_local_control_snapshot,
    observe_local_control_inventory, verify_local_control_observation,
    verify_no_additive_local_control_since, verify_reviewed_local_control_snapshot,
};
use crate::lockdown::{
    DockerCheck, LockdownControl, LockdownPosture, SystemLockdownControl, SystemUnixSocketAccess,
    fixed_command as lockdown_fixed_command, runner_docker_available, runner_path_writable,
};
use crate::nflog::NflogReader;
use crate::nft::{
    DNS_MEDIATOR_UPSTREAM_ADDRESS, DNS_MEDIATOR_UPSTREAM_PORT, NetworkEvidenceCounters,
    OwnedNftState, expected_dns_mediated_owned_state_for_cloud,
    render_dns_mediated_replacement_ruleset_for_cloud, render_dns_mediated_ruleset_for_cloud,
};
use crate::nft_backend::{NativeNftBackend, SystemNftExecutor};
use crate::plan::{AssuranceStatus, EffectiveAllowance, PlanData, build_activation_plan_for_cloud};
use crate::platform_profile::{
    AZURE_INSTANCE_METADATA_ADDRESS, AZURE_INSTANCE_METADATA_TCP_PORT, AZURE_WIRESERVER_ADDRESS,
    AZURE_WIRESERVER_TCP_PORTS, GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_ACTIONS_SUFFIX_PATTERN,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_EXACT_COMPATIBILITY_HOSTNAMES,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_GITHUBAPP_SUFFIX_PATTERN,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_HTTPS_REFRESH_OVERLAP_SECONDS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DERIVED_CNAME_AUTHORIZATIONS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DERIVED_CNAME_DEPTH,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_ACTIONS_SUFFIX_AUTHORIZATIONS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_ACTIONS_SUFFIX_PREFIX_LABELS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_GITHUBAPP_SUFFIX_AUTHORIZATIONS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_GITHUBAPP_SUFFIX_PREFIX_LABELS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_TTL_SECONDS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_RESULTS_STORAGE_AUTHORIZATIONS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_REFRESH_INTERVAL_SECONDS,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_RESULTS_STORAGE_PATTERN,
    is_optional_github_hosted_workflow_bootstrap_hostname, is_trusted_results_storage_hostname,
    matches_results_storage_hostname,
    reviewed_github_hosted_workflow_bootstrap_dns_mediation_plan_for_cloud,
};
use crate::runtime::{
    ProductionRuntimeStore, RuntimeDocumentStore, RuntimeError, TestRuntimeStore,
    atomic_replace_report,
};
use crate::trusted_executable::{TrustedExecutable, TrustedExecutableSet};
use cloud_pin::CloudPin;
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod verification;

pub const DNS_MEDIATED_PROFILE_REALIZATION_ID: &str =
    "github_hosted_workflow_bootstrap_dns_provenance_v5";
pub const RUNTIME_EVIDENCE_SCHEMA_VERSION: u32 = 5;
pub const SELECTED_PROFILE_RUNTIME_EVIDENCE_STATUS: &str = "selected_profile_runtime_test_only";
pub const SELECTED_PROFILE_RUNTIME_READY_STATUS: &str =
    "selected_profile_runtime_ready_no_public_activation";
pub const PROTECTED_BLOCK_STATUS: &str = "protected_host_block";
pub const PROTECTED_BLOCK_READY_STATUS: &str = "ready";
pub const PROTECTED_DEGRADED_BLOCK_STATUS: &str = "protected_host_block_degraded";
pub const PROTECTED_DEGRADED_BLOCK_READY_STATUS: &str = "ready_degraded";
pub const PROTECTED_AUDIT_STATUS: &str = "protected_host_audit_observation";
pub const PROTECTED_AUDIT_READY_STATUS: &str = "ready_observation_only";
pub const DNS_MEDIATED_COMPATIBILITY_PATTERNS: [&str; 4] = [
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_ACTIONS_SUFFIX_PATTERN,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_GITHUBAPP_SUFFIX_PATTERN,
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_EXACT_COMPATIBILITY_HOSTNAMES[0],
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_RESULTS_STORAGE_PATTERN,
];

fn authorized_domain_patterns(hostname_policy: &RuntimeHostnamePolicy) -> Vec<&'static str> {
    if hostname_policy.allow_dynamic_githubapp_suffix {
        DNS_MEDIATED_COMPATIBILITY_PATTERNS.to_vec()
    } else {
        vec![
            GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_ACTIONS_SUFFIX_PATTERN,
            GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_EXACT_COMPATIBILITY_HOSTNAMES[0],
            GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_RESULTS_STORAGE_PATTERN,
        ]
    }
}
const MAX_RETAINED_DNS_OBSERVATIONS: usize = 256;
const MAX_RETAINED_ADDRESSES_PER_OBSERVATION: usize = 32;
const MAX_MATERIALIZATIONS_PER_UPDATE: usize = 128;
const MAX_ACTIVE_MATERIALIZATIONS: usize = MAX_EXPANDED_RULES;
const AUDIT_HOSTNAME_POLICY_MATCH: &str = "matches_recent_hostname_policy";
const MAX_DYNAMIC_ACTIONS_SUFFIX_AUTHORIZATIONS: usize =
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_ACTIONS_SUFFIX_AUTHORIZATIONS;
const MAX_DYNAMIC_ACTIONS_SUFFIX_PREFIX_LABELS: usize =
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_ACTIONS_SUFFIX_PREFIX_LABELS;
const MAX_DYNAMIC_GITHUBAPP_SUFFIX_AUTHORIZATIONS: usize =
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_GITHUBAPP_SUFFIX_AUTHORIZATIONS;
const MAX_DYNAMIC_GITHUBAPP_SUFFIX_PREFIX_LABELS: usize =
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_GITHUBAPP_SUFFIX_PREFIX_LABELS;
const MAX_RESULTS_STORAGE_AUTHORIZATIONS: usize =
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_RESULTS_STORAGE_AUTHORIZATIONS;
const MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS: usize = MAX_USER_WILDCARD_AUTHORIZATIONS;
const MAX_DERIVED_CNAME_AUTHORIZATIONS: usize =
    GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DERIVED_CNAME_AUTHORIZATIONS;
const MAX_DERIVED_CNAME_DEPTH: u8 = GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DERIVED_CNAME_DEPTH;
const MAX_DYNAMIC_TTL_SECONDS: u32 = GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_MAX_DYNAMIC_TTL_SECONDS;
const DNS_PROFILE_REFRESH_INTERVAL: Duration =
    Duration::from_secs(GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_REFRESH_INTERVAL_SECONDS);
const MAX_USER_HOSTNAME_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const DNS_MATERIALIZATION_REFRESH_OVERLAP: Duration =
    Duration::from_secs(GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_HTTPS_REFRESH_OVERLAP_SECONDS);
const MATERIALIZATION_REQUEST_QUEUE_CAPACITY: usize = 32;
const RESIDENT_EVENT_CHANNEL_CAPACITY: usize = 32;
const RESIDENT_WORKER_START_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CRITICAL_FINDINGS: usize = 64;
const MAX_DNS_PACKET_BYTES: usize = 4096;
const MAX_DNS_TCP_CLIENTS: usize = 4;
const MAX_DNS_TCP_FRAMES_PER_CLIENT: usize = 16;
const DNS_TCP_POLL_INTERVAL: Duration = Duration::from_millis(25);
const HOST_DNS_BIND: &str = "127.0.0.1:53";
const DOCKER_DNS_BIND: &str = "172.17.0.1:53";
const HOST_UDP_BIND_TIMEOUT: Duration = Duration::from_secs(2);
const HOST_UDP_BIND_RETRY_INTERVAL: Duration = Duration::from_millis(100);
const HOST_RESOLVER_PATH: &str = "/etc/resolv.conf";
const RESOLVER_SOURCE_FILE_NAME: &str = "resolv.conf";
const DNS_ROUTING_MARKER: &str = "dns-routing-owned";
const RESOLVER_SOURCE_CONTENTS: &[u8] = b"nameserver 127.0.0.1\noptions attempts:1 timeout:2\n";
const SYSTEMD_RESOLVER_TARGETS: [&str; 2] = [
    "/run/systemd/resolve/stub-resolv.conf",
    "/run/systemd/resolve/resolv.conf",
];
const DOCKER_DAEMON_PATH: &str = "/etc/docker/daemon.json";
const DNS_FORWARD_TIMEOUT: Duration = Duration::from_secs(2);
const STARTUP_PREHYDRATION_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_PREHYDRATION_MAX_ATTEMPTS: usize = 3;
const MAX_STARTUP_PREHYDRATION_WORKERS: usize = 32;
const STARTUP_PREHYDRATION_CANCELLATION_INTERVAL: Duration = Duration::from_millis(50);
const DNS_ROUTING_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DOCKER_DAEMON_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_MOUNTINFO_BYTES: u64 = 1024 * 1024;
const RESIDENT_IDLE_INTERVAL: Duration = Duration::from_millis(100);
const MAX_QUEUED_HOST_QUERIES: usize = 32;
const UDP_FORWARDERS: [&str; 2] = ["host_udp_forward_1", "host_udp_forward_2"];
const HOSTNAME_REFRESH_WORKER: &str = "hostname_refresh";
const REQUIRED_RESIDENT_WORKERS: [&str; 9] = [
    "docker_tcp_dns",
    "docker_udp_dns",
    verification::WORKER,
    "host_tcp_dns",
    "host_udp_dns",
    UDP_FORWARDERS[0],
    UDP_FORWARDERS[1],
    HOSTNAME_REFRESH_WORKER,
    ATTRIBUTION_WORKER_NAME,
];

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct ResidentWorkerHealth {
    pub name: &'static str,
    pub status: &'static str,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct ResidentHealth {
    pub status: &'static str,
    pub resident_pid: u32,
    pub verification_sequence: u64,
    pub last_successful_verification_unix_milliseconds: u64,
    pub verification_interval_seconds: u64,
    pub workers: Vec<ResidentWorkerHealth>,
}

#[derive(Debug)]
enum ResidentWorkerEvent {
    Started(&'static str),
    Fatal {
        worker: &'static str,
        code: &'static str,
        message: &'static str,
    },
}

#[derive(Debug)]
struct ResidentWorkerFailure {
    worker: &'static str,
    code: &'static str,
    message: &'static str,
}

struct ResidentWorkerSupervisor {
    events: Receiver<ResidentWorkerEvent>,
    statuses: BTreeMap<&'static str, &'static str>,
    disconnected_reported: bool,
}

fn required_resident_workers(
    mode: Mode,
    docker_available: bool,
) -> impl Iterator<Item = &'static str> {
    REQUIRED_RESIDENT_WORKERS.into_iter().filter(move |&name| {
        (docker_available || !name.starts_with("docker_"))
            && (mode == Mode::Block || name != HOSTNAME_REFRESH_WORKER)
    })
}

fn initial_resident_health(mode: Mode, docker_available: bool) -> ResidentHealth {
    ResidentHealth {
        status: "starting",
        resident_pid: std::process::id(),
        verification_sequence: 0,
        last_successful_verification_unix_milliseconds: 0,
        verification_interval_seconds: RESIDENT_VERIFICATION_INTERVAL.as_secs(),
        workers: required_resident_workers(mode, docker_available)
            .map(|name| ResidentWorkerHealth {
                name,
                status: "starting",
            })
            .collect(),
    }
}

fn unix_time_milliseconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn advance_resident_health(
    health: &mut ResidentHealth,
    workers: Vec<ResidentWorkerHealth>,
    now_milliseconds: u64,
) {
    health.status = "healthy";
    health.workers = workers;
    health.verification_sequence = health.verification_sequence.saturating_add(1);
    health.last_successful_verification_unix_milliseconds = now_milliseconds;
}

impl ResidentWorkerSupervisor {
    fn new(events: Receiver<ResidentWorkerEvent>, mode: Mode, docker_available: bool) -> Self {
        Self {
            events,
            statuses: required_resident_workers(mode, docker_available)
                .map(|worker| (worker, "starting"))
                .collect(),
            disconnected_reported: false,
        }
    }

    fn wait_for_startup(&mut self) -> Result<(), DnsMediationError> {
        let deadline = Instant::now() + RESIDENT_WORKER_START_TIMEOUT;
        while self.statuses.values().any(|status| *status == "starting") {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DnsMediationError::new(
                    "resident_worker_start_timeout",
                    "required resident workers did not all report startup",
                ));
            }
            match self.events.recv_timeout(remaining) {
                Ok(event) => {
                    if let Some(failure) = self.apply_event(event) {
                        return Err(DnsMediationError::new(failure.code, failure.message));
                    }
                }
                Err(_) => {
                    return Err(DnsMediationError::new(
                        "resident_worker_start_failed",
                        "resident worker supervision disconnected before readiness",
                    ));
                }
            }
        }
        Ok(())
    }

    fn drain_failures(&mut self) -> Vec<ResidentWorkerFailure> {
        let mut failures = Vec::new();
        loop {
            match self.events.try_recv() {
                Ok(event) => {
                    if let Some(failure) = self.apply_event(event) {
                        failures.push(failure);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if !self.disconnected_reported {
                        self.disconnected_reported = true;
                        failures.push(ResidentWorkerFailure {
                            worker: "resident_event_channel",
                            code: "resident_worker_channel_disconnected",
                            message: "resident worker supervision channel disconnected",
                        });
                    }
                    break;
                }
            }
        }
        failures
    }

    fn apply_event(&mut self, event: ResidentWorkerEvent) -> Option<ResidentWorkerFailure> {
        match event {
            ResidentWorkerEvent::Started(worker) => {
                if let Some(status) = self.statuses.get_mut(worker) {
                    *status = "running";
                }
                None
            }
            ResidentWorkerEvent::Fatal {
                worker,
                code,
                message,
            } => {
                if let Some(status) = self.statuses.get_mut(worker) {
                    *status = "failed";
                }
                Some(ResidentWorkerFailure {
                    worker,
                    code,
                    message,
                })
            }
        }
    }

    fn all_healthy(&self) -> bool {
        self.statuses.values().all(|status| *status == "running")
    }

    fn worker_health(&self) -> Vec<ResidentWorkerHealth> {
        self.statuses
            .iter()
            .map(|(name, status)| ResidentWorkerHealth { name, status })
            .collect()
    }
}

#[cfg(test)]
fn test_hostname_policy(disable_broad_github_domains: bool) -> RuntimeHostnamePolicy {
    let config = format!(
        r#"{{"schema_version":1,"mode":"block","invocation_id":"test-policy","disable_broad_github_domains":{disable_broad_github_domains},"allowlist":[]}}"#
    );
    let normalized = parse_and_normalize(config.as_bytes()).expect("test policy must parse");
    crate::hostname_policy::build_runtime_hostname_policy(&normalized)
}

#[cfg(test)]
fn test_user_wildcard_hostname_policy() -> RuntimeHostnamePolicy {
    let normalized = parse_and_normalize(
        br#"{"schema_version":1,"mode":"block","invocation_id":"test-wildcard-policy","allowlist":[{"destination_type":"hostname","destination":"*.docker.io","protocol":"tcp","port":443},{"destination_type":"hostname","destination":"*.docker.io","protocol":"tcp","port":8443},{"destination_type":"hostname","destination":"*.*.docker.io","protocol":"udp","port":53}]}"#,
    )
    .expect("test wildcard policy must parse");
    crate::hostname_policy::build_runtime_hostname_policy(&normalized)
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum DnsEvidenceScope {
    ProtectedHostAudit,
    SelectedProfileRuntimeTest,
    ProtectedHostBlock,
    ProtectedHostBlockDegraded,
}

struct DnsReportScope {
    scope: DnsEvidenceScope,
    hosted_egress_active: bool,
}

impl DnsEvidenceScope {
    fn report(self, hosted_egress_active: bool) -> DnsReportScope {
        DnsReportScope {
            scope: self,
            hosted_egress_active,
        }
    }

    fn protection_available(self) -> bool {
        self == Self::ProtectedHostBlock
    }

    fn lockdown_posture(self) -> LockdownPosture {
        match self {
            Self::ProtectedHostAudit => LockdownPosture::Audit,
            Self::SelectedProfileRuntimeTest | Self::ProtectedHostBlock => {
                LockdownPosture::StandardBlock
            }
            Self::ProtectedHostBlockDegraded => LockdownPosture::UnsafePreserve,
        }
    }

    fn mode(self) -> Mode {
        match self.lockdown_posture() {
            LockdownPosture::Audit => Mode::Audit,
            LockdownPosture::StandardBlock | LockdownPosture::UnsafePreserve => Mode::Block,
        }
    }

    fn is_block(self) -> bool {
        self.mode() == Mode::Block
    }

    #[cfg(test)]
    fn forward_query(self, hostname: &str, query_type: u16) -> bool {
        match self {
            Self::ProtectedHostAudit => true,
            Self::SelectedProfileRuntimeTest
            | Self::ProtectedHostBlock
            | Self::ProtectedHostBlockDegraded => {
                matches_supported_block_query_type(query_type)
                    && authorized_hostname(
                        hostname,
                        &mut CnameAuthorizationState::default(),
                        Instant::now(),
                        &test_hostname_policy(false),
                        DnsQueryProvenance::Untrusted,
                    )
            }
        }
    }

    fn status(self) -> &'static str {
        match self {
            Self::ProtectedHostAudit => PROTECTED_AUDIT_STATUS,
            Self::SelectedProfileRuntimeTest => SELECTED_PROFILE_RUNTIME_EVIDENCE_STATUS,
            Self::ProtectedHostBlock => PROTECTED_BLOCK_STATUS,
            Self::ProtectedHostBlockDegraded => PROTECTED_DEGRADED_BLOCK_STATUS,
        }
    }

    fn profile_realization_id(self) -> &'static str {
        let _ = self;
        DNS_MEDIATED_PROFILE_REALIZATION_ID
    }

    fn active_routing_status(self) -> &'static str {
        match self {
            Self::SelectedProfileRuntimeTest => "active_test_only",
            Self::ProtectedHostAudit
            | Self::ProtectedHostBlock
            | Self::ProtectedHostBlockDegraded => "active",
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum DnsBlockRuntimeScope {
    TestEvidence,
    ProductionStandardBlock,
    ProductionUnsafePreserve,
}

impl DnsBlockRuntimeScope {
    fn evidence_status(self) -> &'static str {
        match self {
            Self::TestEvidence => SELECTED_PROFILE_RUNTIME_EVIDENCE_STATUS,
            Self::ProductionStandardBlock => PROTECTED_BLOCK_STATUS,
            Self::ProductionUnsafePreserve => PROTECTED_DEGRADED_BLOCK_STATUS,
        }
    }

    fn ready_status(self) -> &'static str {
        match self {
            Self::TestEvidence => SELECTED_PROFILE_RUNTIME_READY_STATUS,
            Self::ProductionStandardBlock => PROTECTED_BLOCK_READY_STATUS,
            Self::ProductionUnsafePreserve => PROTECTED_DEGRADED_BLOCK_READY_STATUS,
        }
    }

    fn resident_status(self) -> &'static str {
        match self {
            Self::TestEvidence => "resident_selected_profile_runtime_test_only",
            Self::ProductionStandardBlock => "resident_protected",
            Self::ProductionUnsafePreserve => "resident_degraded",
        }
    }

    fn dns_scope(self) -> DnsEvidenceScope {
        match self {
            Self::TestEvidence => DnsEvidenceScope::SelectedProfileRuntimeTest,
            Self::ProductionStandardBlock => DnsEvidenceScope::ProtectedHostBlock,
            Self::ProductionUnsafePreserve => DnsEvidenceScope::ProtectedHostBlockDegraded,
        }
    }

    fn limitations(
        self,
        cloud: Cloud,
        allow_dynamic_githubapp_suffix: bool,
        has_user_wildcards: bool,
        allow_github_artifacts: bool,
    ) -> Vec<&'static str> {
        let mut limitations = match self {
            Self::TestEvidence => dns_block_test_limitations(allow_dynamic_githubapp_suffix),
            Self::ProductionStandardBlock => {
                protected_block_limitations(allow_dynamic_githubapp_suffix)
            }
            Self::ProductionUnsafePreserve => {
                protected_degraded_block_limitations(allow_dynamic_githubapp_suffix)
            }
        };
        if cloud == Cloud::Azure {
            limitations.push("azure_instance_metadata_tcp_80_remains_an_egress_channel");
        }
        limitations.extend(user_wildcard_limitations(has_user_wildcards));
        limitations.extend(github_artifact_compatibility_limitations(
            allow_github_artifacts,
        ));
        limitations
    }

    fn lockdown_posture(self) -> LockdownPosture {
        self.dns_scope().lockdown_posture()
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DnsMediationError {
    pub code: &'static str,
    pub message: String,
    resolver_layout_failure: Option<ResolverLayoutFailure>,
}

impl DnsMediationError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            resolver_layout_failure: None,
        }
    }

    fn report_resolver_startup_failure(&self) {
        self.write_resolver_startup_diagnostic(&mut std::io::stderr().lock());
    }

    fn write_resolver_startup_diagnostic(&self, journal: &mut impl Write) {
        if let Some(reason) = self.resolver_layout_failure {
            // Only the failed check, never the observed path, owner, mode, PID or system error.
            let _ = writeln!(
                journal,
                "{}",
                serde_json::json!({"fence_resolver_layout": {"reason": reason}})
            );
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DnsObservation {
    pub hostname: String,
    pub query_type: String,
    pub policy_classification: &'static str,
    pub occurrences: u64,
    pub resolved_addresses: Vec<String>,
    pub minimum_observed_ttl_seconds: Option<u32>,
    pub addresses_truncated: bool,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DnsMediationEvidence {
    pub cloud: Cloud,
    pub runtime_evidence_schema_version: u32,
    pub status: &'static str,
    pub profile_realization_id: &'static str,
    pub platform_profile_id: &'static str,
    pub authorized_domain_patterns: Vec<&'static str>,
    pub bootstrap_hostnames: Vec<String>,
    pub hostname_policy: RuntimeHostnamePolicy,
    pub mode: Mode,
    pub allow_github_artifacts: bool,
    pub hosted_egress_active: bool,
    pub protection_available: bool,
    pub resident_health: ResidentHealth,
    pub routing_status: &'static str,
    pub host_dns_routing: &'static str,
    pub docker_dns_routing: &'static str,
    pub answer_attribution_status: &'static str,
    pub proxy_policy_status: &'static str,
    pub observations: Vec<DnsObservation>,
    pub observations_truncated: bool,
    pub bounded_actions_suffix_authorizations: Vec<String>,
    pub bounded_actions_suffix_authorizations_truncated: bool,
    pub bounded_githubapp_suffix_authorizations: Vec<String>,
    pub bounded_githubapp_suffix_authorizations_truncated: bool,
    pub bounded_user_wildcard_authorizations: Vec<String>,
    pub bounded_user_wildcard_authorizations_truncated: bool,
    pub user_wildcard_request_rejections: u64,
    pub runner_authorized_results_storage: Vec<DnsResultsStorageAuthorization>,
    pub runner_authorized_results_storage_truncated: bool,
    pub results_storage_authorization_count: u64,
    pub results_storage_attribution_failures: u64,
    pub results_storage_request_rejections: u64,
    pub derived_cname_authorizations: Vec<DnsDerivedCnameAuthorization>,
    pub derived_cname_authorizations_truncated: bool,
    pub excluded_unretained_query_count: u64,
    pub blocked_non_profile_query_count: u64,
    pub materialization_batch_count: u64,
    pub materialization_request_rejections: u64,
    pub materialization_rejection_reasons: MaterializationRejectionReasons,
    pub materialization_update_max_milliseconds: u64,
    pub hostname_refresh_warnings: u64,
    pub upstream_request_failures: u64,
    pub limitations: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize)]
pub struct MaterializationRejectionReasons {
    pub invalid_response: u64,
    pub authorization_changed: u64,
    pub capacity: u64,
    pub queue_unavailable: u64,
    pub firewall_update_failed: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum MaterializationRejectionReason {
    InvalidResponse,
    AuthorizationChanged,
    Capacity,
    QueueUnavailable,
    FirewallUpdateFailed,
}

impl MaterializationRejectionReasons {
    fn record(&mut self, reason: MaterializationRejectionReason) {
        let counter = match reason {
            MaterializationRejectionReason::InvalidResponse => &mut self.invalid_response,
            MaterializationRejectionReason::AuthorizationChanged => &mut self.authorization_changed,
            MaterializationRejectionReason::Capacity => &mut self.capacity,
            MaterializationRejectionReason::QueueUnavailable => &mut self.queue_unavailable,
            MaterializationRejectionReason::FirewallUpdateFailed => {
                &mut self.firewall_update_failed
            }
        };
        *counter = counter.saturating_add(1);
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DnsDerivedCnameAuthorization {
    pub hostname: String,
    pub source_hostname: String,
    pub observed_ttl_seconds: u32,
    pub depth: u8,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DnsResultsStorageAuthorization {
    pub hostname: String,
    pub authorization_origin: &'static str,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DnsMaterializedAllowance {
    pub source_hostname: String,
    pub hostname: String,
    pub address: String,
    pub protocol: Protocol,
    pub port: u16,
    pub origins: Vec<HostnamePolicyOrigin>,
    pub observed_ttl_seconds: u32,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DnsMediatedBlockEvidence {
    pub cloud: Cloud,
    pub runtime_evidence_schema_version: u32,
    pub status: &'static str,
    pub mode: Mode,
    pub allow_github_artifacts: bool,
    pub hosted_egress_active: bool,
    pub additional_unix_sockets: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hosted_listener_retried: bool,
    pub profile_realization_id: &'static str,
    pub platform_profile_id: &'static str,
    pub policy_hash_schema_version: u32,
    pub policy_hash: String,
    pub base_ruleset_hash: String,
    pub bootstrap_hostnames: Vec<String>,
    pub hostname_policy: RuntimeHostnamePolicy,
    pub setup_status: &'static str,
    pub network_application_status: &'static str,
    pub network_verification_status: &'static str,
    pub sudo_status: &'static str,
    pub container_status: &'static str,
    pub readiness_status: &'static str,
    pub rollback_status: &'static str,
    pub ruleset_hash: String,
    pub dns_upstream_policy: &'static str,
    pub materialization_status: &'static str,
    pub materialized_allowances: Vec<DnsMaterializedAllowance>,
    pub materializations_truncated: bool,
    pub expired_materializations: u64,
    pub hostname_refresh_warnings: u64,
    pub counters: NetworkEvidenceCounters,
    pub findings: Vec<ConnectionFinding>,
    pub findings_truncated: bool,
    pub critical_findings: Vec<CriticalFinding>,
    pub critical_findings_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_failed_local_control_scan: Option<LocalControlScanDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_socket_failure: Option<SocketFailure>,
    pub resident_health: ResidentHealth,
    pub protection_available: bool,
    pub limitations: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct DnsMediatedBlockState<'a> {
    cloud: Cloud,
    runtime_evidence_schema_version: u32,
    status: &'static str,
    mode: Mode,
    allow_github_artifacts: bool,
    hosted_egress_active: bool,
    additional_unix_sockets: bool,
    profile_realization_id: &'static str,
    platform_profile_id: &'static str,
    policy_hash_schema_version: u32,
    policy_hash: &'a str,
    base_ruleset_hash: &'a str,
    ruleset_hash: &'a str,
    planned_owned_state: &'a OwnedNftState,
    readiness_status: &'static str,
    resident_health: &'a ResidentHealth,
}

#[derive(Debug, Serialize)]
struct DnsMediatedBlockReady<'a> {
    cloud: Cloud,
    runtime_evidence_schema_version: u32,
    status: &'static str,
    mode: Mode,
    allow_github_artifacts: bool,
    hosted_egress_active: bool,
    additional_unix_sockets: bool,
    profile_realization_id: &'static str,
    platform_profile_id: &'static str,
    policy_hash_schema_version: u32,
    policy_hash: &'a str,
    base_ruleset_hash: &'a str,
    ruleset_hash: &'a str,
    resident_health: &'a ResidentHealth,
    protection_available: bool,
    limitations: &'a [&'static str],
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DnsMediatedAuditEvidence {
    pub cloud: Cloud,
    pub runtime_evidence_schema_version: u32,
    pub status: &'static str,
    pub mode: Mode,
    pub allow_github_artifacts: bool,
    pub hosted_egress_active: bool,
    pub additional_unix_sockets: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hosted_listener_retried: bool,
    pub profile_realization_id: &'static str,
    pub platform_profile_id: &'static str,
    pub policy_hash_schema_version: u32,
    pub policy_hash: String,
    pub base_ruleset_hash: String,
    pub ruleset_hash: String,
    pub setup_status: &'static str,
    pub network_application_status: &'static str,
    pub network_verification_status: &'static str,
    pub sudo_status: &'static str,
    pub container_status: &'static str,
    pub readiness_status: &'static str,
    pub rollback_status: &'static str,
    pub counters: NetworkEvidenceCounters,
    pub findings: Vec<ConnectionFinding>,
    pub findings_truncated: bool,
    pub critical_findings: Vec<CriticalFinding>,
    pub critical_findings_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_failed_local_control_scan: Option<LocalControlScanDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_socket_failure: Option<SocketFailure>,
    pub resident_health: ResidentHealth,
    pub protection_available: bool,
    pub limitations: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct DnsMediatedAuditState<'a> {
    cloud: Cloud,
    runtime_evidence_schema_version: u32,
    status: &'static str,
    mode: Mode,
    allow_github_artifacts: bool,
    hosted_egress_active: bool,
    additional_unix_sockets: bool,
    profile_realization_id: &'static str,
    platform_profile_id: &'static str,
    policy_hash_schema_version: u32,
    policy_hash: &'a str,
    base_ruleset_hash: &'a str,
    ruleset_hash: &'a str,
    planned_owned_state: &'a OwnedNftState,
    readiness_status: &'static str,
    resident_health: &'a ResidentHealth,
}

#[derive(Debug, Serialize)]
struct DnsMediatedAuditReady<'a> {
    cloud: Cloud,
    runtime_evidence_schema_version: u32,
    status: &'static str,
    mode: Mode,
    allow_github_artifacts: bool,
    hosted_egress_active: bool,
    additional_unix_sockets: bool,
    profile_realization_id: &'static str,
    platform_profile_id: &'static str,
    policy_hash_schema_version: u32,
    policy_hash: &'a str,
    base_ruleset_hash: &'a str,
    ruleset_hash: &'a str,
    resident_health: &'a ResidentHealth,
    protection_available: bool,
    limitations: &'a [&'static str],
}

#[derive(Debug, Default)]
struct ObservationState {
    retained: BTreeMap<(String, u16, &'static str), RetainedObservation>,
    truncated: bool,
    excluded_unretained_query_count: u64,
    blocked_non_profile_query_count: u64,
    materialization_batch_count: u64,
    materialization_request_rejections: u64,
    materialization_rejection_reasons: MaterializationRejectionReasons,
    materialization_update_max_milliseconds: u64,
    hostname_refresh_warnings: u64,
    upstream_request_failures: u64,
    results_storage_authorization_count: u64,
    results_storage_attribution_failures: u64,
    results_storage_request_rejections: u64,
    user_wildcard_request_rejections: u64,
}

#[derive(Debug, Default)]
struct RetainedObservation {
    occurrences: u64,
    resolved_addresses: BTreeSet<IpAddr>,
    minimum_observed_ttl_seconds: Option<u32>,
    addresses_truncated: bool,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct DnsAddressAnswer {
    hostname: String,
    address: IpAddr,
    ttl_seconds: u32,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct DnsCnameAnswer {
    owner: String,
    target: String,
    ttl_seconds: u32,
}

#[derive(Debug, Clone, Default, Eq, PartialEq)]
struct DnsAnswerRecords {
    addresses: Vec<DnsAddressAnswer>,
    aliases: Vec<DnsCnameAnswer>,
}

impl DnsAnswerRecords {
    fn references(&self, local_name: &str) -> bool {
        self.aliases
            .iter()
            .any(|alias| alias.target == local_name || alias.owner == local_name)
            || self
                .addresses
                .iter()
                .any(|record| record.hostname == local_name)
    }
}

type AuthorizedHostnamePolicy = (Vec<HostnamePolicyOrigin>, Vec<HostnameTransport>);

#[derive(Debug, Clone)]
struct ValidatedDnsResponse {
    authorizations: Vec<(String, ActiveCnameAuthorization)>,
    materializations: Vec<PendingMaterialization>,
    policy: AuthorizedHostnamePolicy,
    requires_runner_provenance: bool,
    root_authorization: Option<ActiveCnameAuthorization>,
    valid_until: Option<Instant>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum DnsResponseValidationError {
    Invalid,
    AuthorizationChanged,
    Capacity,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
struct PendingMaterialization {
    source_hostname: String,
    hostname: String,
    address: IpAddr,
    protocol: Protocol,
    port: u16,
    origins: Vec<HostnamePolicyOrigin>,
    ttl_seconds: u32,
    expires_at: Instant,
}

impl PendingMaterialization {
    fn active_key(&self) -> ActiveMaterializationKey {
        (
            self.source_hostname.clone(),
            self.hostname.clone(),
            self.address,
            self.protocol,
            self.port,
        )
    }
}

type PendingMaterializationIdentity = (
    String,
    String,
    IpAddr,
    Protocol,
    u16,
    Vec<HostnamePolicyOrigin>,
);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum MaterializationCompletion {
    AppliedVerifiedAndCommitted(VerifiedAnswerLifetime),
    Failed,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct VerifiedAnswerLifetime {
    cache_until: Instant,
    covered_until: Instant,
}

#[derive(Debug)]
struct MaterializationRequest {
    queried_hostname: String,
    response: ValidatedDnsResponse,
    completion: SyncSender<MaterializationCompletion>,
}

type RejectedMaterializationRequest = (MaterializationRequest, MaterializationRejectionReason);

#[derive(Debug, Clone)]
struct MaterializationSubmitter {
    requests: SyncSender<MaterializationRequest>,
}

#[derive(Debug, Eq, PartialEq)]
enum DnsResponseDisposition {
    ForwardOriginal,
    LimitAnswerTtls {
        lifetime: VerifiedAnswerLifetime,
        ttl_offsets: Vec<usize>,
    },
    RetryableFailure,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum DnsQueryAuthorization {
    RetryOverTcp,
    Forward(Option<&'static str>),
    Refused(Option<&'static str>),
    RetryableFailure(Option<&'static str>),
}

#[derive(Debug, Eq, PartialEq)]
enum DnsQueryDispatch {
    Local(Option<Vec<u8>>),
    Forward(Vec<u8>, Option<&'static str>),
    Refused(Option<&'static str>),
    RetryableFailure(Option<&'static str>),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DnsListenerKind {
    Host,
    Docker,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DnsStartupOperation {
    Bind,
    Configure,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct DnsQueryClient {
    listener_kind: DnsListenerKind,
    socket: DnsClientSocket,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum DnsQueryProvenance {
    TrustedRunnerWorker,
    OptInGithubArtifact,
    Untrusted,
    AttributionFailed,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct MaterializationMerge {
    rules_changed: bool,
    metadata_changed: bool,
    expired: u64,
}

struct MaterializationCandidate {
    active: BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    allowances: Vec<EffectiveAllowance>,
    merge: MaterializationMerge,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ActiveMaterialization {
    source_hostname: String,
    hostname: String,
    address: IpAddr,
    protocol: Protocol,
    port: u16,
    origins: Vec<HostnamePolicyOrigin>,
    observed_ttl_seconds: u32,
    expires_at: Instant,
}

type ActiveMaterializationKey = (String, String, IpAddr, Protocol, u16);

#[derive(Debug, Clone, Default, Eq, PartialEq)]
struct CnameAuthorizationState {
    bounded_actions_suffix: BTreeSet<String>,
    bounded_actions_suffix_truncated: bool,
    bounded_githubapp_suffix: BTreeSet<String>,
    bounded_githubapp_suffix_truncated: bool,
    bounded_user_wildcard: BTreeSet<String>,
    bounded_user_wildcard_truncated: bool,
    runner_authorized_results_storage: BTreeSet<String>,
    artifact_authorized_results_storage: BTreeSet<String>,
    runner_authorized_results_storage_truncated: bool,
    active: BTreeMap<String, ActiveCnameAuthorization>,
    truncated: bool,
    // Advisory only: these are transports block mode could materialize, not firewall grants.
    audit_hostname_policy: BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ActiveCnameAuthorization {
    source_hostname: String,
    origins: Vec<HostnamePolicyOrigin>,
    transports: Vec<HostnameTransport>,
    requires_runner_provenance: bool,
    observed_ttl_seconds: u32,
    depth: u8,
    expires_at: Instant,
}

#[derive(Clone)]
struct ObservationRecorder {
    cloud: Cloud,
    hosted_egress_active: bool,
    local_name: String,
    state: Arc<Mutex<ObservationState>>,
    cname_authorizations: Arc<Mutex<CnameAuthorizationState>>,
    report_write_failed: Arc<AtomicBool>,
    resident_health: Arc<Mutex<ResidentHealth>>,
    shutdown: Arc<AtomicBool>,
    report_path: PathBuf,
    scope: DnsEvidenceScope,
    hostname_policy: RuntimeHostnamePolicy,
    materializations: Option<MaterializationSubmitter>,
    trusted_runner_worker: Option<Arc<TrustedRunnerWorker>>,
}

impl ObservationRecorder {
    fn forward_query(
        &self,
        hostname: &str,
        query_type: u16,
        client: Option<DnsQueryClient>,
    ) -> Result<DnsQueryAuthorization, DnsMediationError> {
        match self.scope {
            DnsEvidenceScope::ProtectedHostAudit => {
                if !matches_supported_block_query_type(query_type) {
                    return Ok(DnsQueryAuthorization::Forward(Some("outside_policy")));
                }
                let requires_runner_provenance = {
                    let mut authorizations = self
                        .cname_authorizations
                        .lock()
                        .expect("DNS CNAME authorization lock poisoned");
                    remove_expired_cname_authorizations(&mut authorizations, Instant::now());
                    requires_runner_results_storage_provenance(
                        hostname,
                        &authorizations,
                        &self.hostname_policy,
                    )
                };
                let provenance = if requires_runner_provenance {
                    self.results_storage_provenance(client)?
                } else {
                    DnsQueryProvenance::Untrusted
                };
                let mut authorizations = self
                    .cname_authorizations
                    .lock()
                    .expect("DNS CNAME authorization lock poisoned");
                let wildcard_capacity_rejected = user_wildcard_capacity_rejected(
                    hostname,
                    &authorizations,
                    &self.hostname_policy,
                );
                let previous_results_storage_count =
                    authorizations.runner_authorized_results_storage.len();
                let authorized = authorized_hostname(
                    hostname,
                    &mut authorizations,
                    Instant::now(),
                    &self.hostname_policy,
                    provenance,
                );
                let authorization_added = authorizations.runner_authorized_results_storage.len()
                    > previous_results_storage_count;
                drop(authorizations);
                if requires_runner_provenance {
                    self.record_results_storage_observation(authorization_added, provenance);
                }
                if wildcard_capacity_rejected {
                    self.record_user_wildcard_rejection();
                }
                Ok(DnsQueryAuthorization::Forward(
                    (!authorized).then_some("outside_policy"),
                ))
            }
            DnsEvidenceScope::SelectedProfileRuntimeTest
            | DnsEvidenceScope::ProtectedHostBlock
            | DnsEvidenceScope::ProtectedHostBlockDegraded => {
                if !matches_supported_block_query_type(query_type) {
                    return Ok(DnsQueryAuthorization::Refused(None));
                }
                let requires_runner_provenance = {
                    let mut authorizations = self
                        .cname_authorizations
                        .lock()
                        .expect("DNS CNAME authorization lock poisoned");
                    remove_expired_cname_authorizations(&mut authorizations, Instant::now());
                    requires_runner_results_storage_provenance(
                        hostname,
                        &authorizations,
                        &self.hostname_policy,
                    )
                };
                // Ask the host resolver to retry before attributing or spending an account slot.
                if requires_runner_provenance
                    && client.is_some_and(|client| {
                        client.listener_kind == DnsListenerKind::Host
                            && client.socket.protocol == SocketProtocol::Udp
                    })
                {
                    return Ok(DnsQueryAuthorization::RetryOverTcp);
                }
                let provenance = if requires_runner_provenance {
                    self.results_storage_provenance(client)?
                } else {
                    DnsQueryProvenance::Untrusted
                };
                let mut authorizations = self
                    .cname_authorizations
                    .lock()
                    .expect("DNS CNAME authorization lock poisoned");
                let wildcard_capacity_rejected = user_wildcard_capacity_rejected(
                    hostname,
                    &authorizations,
                    &self.hostname_policy,
                );
                let previous_results_storage_count =
                    authorizations.runner_authorized_results_storage.len();
                let authorized = authorized_hostname(
                    hostname,
                    &mut authorizations,
                    Instant::now(),
                    &self.hostname_policy,
                    provenance,
                );
                let authorization_added = authorizations.runner_authorized_results_storage.len()
                    > previous_results_storage_count;
                drop(authorizations);
                if requires_runner_provenance {
                    self.record_results_storage_decision(
                        authorized,
                        authorization_added,
                        provenance,
                    );
                }
                if wildcard_capacity_rejected {
                    self.record_user_wildcard_rejection();
                }
                Ok(query_authorization(
                    authorized,
                    requires_runner_provenance,
                    provenance,
                ))
            }
        }
    }

    fn results_storage_provenance(
        &self,
        client: Option<DnsQueryClient>,
    ) -> Result<DnsQueryProvenance, DnsMediationError> {
        let Some(client) = client else {
            return Ok(DnsQueryProvenance::AttributionFailed);
        };
        if client.listener_kind != DnsListenerKind::Host
            || client.socket.protocol != SocketProtocol::Tcp
        {
            return Ok(DnsQueryProvenance::Untrusted);
        }
        let Some(worker) = &self.trusted_runner_worker else {
            return Ok(DnsQueryProvenance::AttributionFailed);
        };
        match worker.classify_dns_client(client.socket) {
            Ok(provenance) => Ok(match provenance {
                DnsCallerProvenance::TrustedRunnerWorker => DnsQueryProvenance::TrustedRunnerWorker,
                DnsCallerProvenance::RunnerOwnedWorkflow
                    if self.hostname_policy.allow_github_artifacts && self.scope.is_block() =>
                {
                    DnsQueryProvenance::OptInGithubArtifact
                }
                DnsCallerProvenance::RunnerOwnedWorkflow => DnsQueryProvenance::Untrusted,
                DnsCallerProvenance::Untrusted => DnsQueryProvenance::Untrusted,
                DnsCallerProvenance::AttributionFailed => DnsQueryProvenance::AttributionFailed,
            }),
            Err(error) => {
                self.record_results_storage_identity_failure();
                Err(DnsMediationError::new(error.code, error.message))
            }
        }
    }

    fn record_results_storage_observation(
        &self,
        authorization_added: bool,
        provenance: DnsQueryProvenance,
    ) {
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        if authorization_added {
            state.results_storage_authorization_count =
                state.results_storage_authorization_count.saturating_add(1);
        }
        if provenance == DnsQueryProvenance::AttributionFailed {
            state.results_storage_attribution_failures =
                state.results_storage_attribution_failures.saturating_add(1);
        }
    }

    fn record_results_storage_identity_failure(&self) {
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        state.results_storage_attribution_failures =
            state.results_storage_attribution_failures.saturating_add(1);
        if self.scope.is_block() {
            state.results_storage_request_rejections =
                state.results_storage_request_rejections.saturating_add(1);
        }
    }

    fn record_user_wildcard_rejection(&self) {
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        state.user_wildcard_request_rejections =
            state.user_wildcard_request_rejections.saturating_add(1);
    }

    fn record_results_storage_decision(
        &self,
        authorized: bool,
        authorization_added: bool,
        provenance: DnsQueryProvenance,
    ) {
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        if authorization_added {
            state.results_storage_authorization_count =
                state.results_storage_authorization_count.saturating_add(1);
        }
        if provenance == DnsQueryProvenance::AttributionFailed {
            state.results_storage_attribution_failures =
                state.results_storage_attribution_failures.saturating_add(1);
        }
        if !authorized {
            state.results_storage_request_rejections =
                state.results_storage_request_rejections.saturating_add(1);
        }
    }

    fn policy_classification(&self, hostname: &str) -> &'static str {
        let mut authorizations = self
            .cname_authorizations
            .lock()
            .expect("DNS CNAME authorization lock poisoned");
        remove_expired_cname_authorizations(&mut authorizations, Instant::now());
        policy_classification(hostname, &authorizations, &self.hostname_policy)
    }

    fn evidence_from_state(
        &self,
        state: &ObservationState,
        routing_status: &'static str,
    ) -> DnsMediationEvidence {
        let mut authorizations = self
            .cname_authorizations
            .lock()
            .expect("DNS CNAME authorization lock poisoned");
        remove_expired_cname_authorizations(&mut authorizations, Instant::now());
        evidence_from_state_and_authorizations(
            self.cloud,
            state,
            routing_status,
            self.scope.report(self.hosted_egress_active),
            &authorizations,
            &self.hostname_policy,
            &self
                .resident_health
                .lock()
                .expect("resident health lock poisoned"),
        )
    }

    fn record_query(
        &self,
        hostname: &str,
        query_type: u16,
        forwarded: bool,
        classification_override: Option<&'static str>,
    ) {
        if hostname.eq_ignore_ascii_case(&self.local_name) {
            return;
        }
        // A DNS question can look like an IPv4 address (including forms such as 127.1).
        // Count it without retaining a name the Action cannot report as a hostname.
        let normalized = crate::config::normalize_hostname(hostname);
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        if let Some(hostname) = normalized {
            let classification =
                classification_override.unwrap_or_else(|| self.policy_classification(&hostname));
            let key = (hostname, query_type, classification);
            if let Some(observation) = state.retained.get_mut(&key) {
                observation.occurrences = observation.occurrences.saturating_add(1);
            } else if state.retained.len() < MAX_RETAINED_DNS_OBSERVATIONS {
                state.retained.insert(
                    key,
                    RetainedObservation {
                        occurrences: 1,
                        ..RetainedObservation::default()
                    },
                );
            } else {
                state.truncated = true;
            }
        } else {
            state.excluded_unretained_query_count =
                state.excluded_unretained_query_count.saturating_add(1);
        }
        if self.scope.is_block() && !forwarded {
            state.blocked_non_profile_query_count =
                state.blocked_non_profile_query_count.saturating_add(1);
        }
        let evidence = self.evidence_from_state(&state, self.scope.active_routing_status());
        let write_result = write_report(&self.report_path, &evidence);
        drop(state);
        if write_result.is_err() {
            self.report_write_failed.store(true, Ordering::Relaxed);
        }
    }

    fn record_response(
        &self,
        hostname: &str,
        query_type: u16,
        packet: &[u8],
        classification_override: Option<&'static str>,
    ) -> DnsResponseDisposition {
        let Some(hostname) = normalize_hostname(hostname) else {
            return if self.scope.is_block() {
                DnsResponseDisposition::RetryableFailure
            } else {
                DnsResponseDisposition::ForwardOriginal
            };
        };
        let forwardable_block_response = self.scope.is_block();
        let records = parse_dns_answer_records(packet, &hostname, query_type);
        if hostname == self.local_name
            || records
                .as_ref()
                .is_some_and(|(records, _)| records.references(&self.local_name))
        {
            return DnsResponseDisposition::RetryableFailure;
        }
        let mut observed_answers = if forwardable_block_response {
            Vec::new()
        } else {
            records
                .as_ref()
                .map(|(records, _)| records.addresses.clone())
                .unwrap_or_default()
        };
        let mut block_validation = None;
        let mut rejection_reason = MaterializationRejectionReason::InvalidResponse;
        if let Some((records, ttl_offsets)) = records {
            let now = Instant::now();
            let mut authorizations = self
                .cname_authorizations
                .lock()
                .expect("DNS CNAME authorization lock poisoned");
            remove_expired_cname_authorizations(&mut authorizations, now);
            match validate_dns_response_lineage(
                &hostname,
                &records,
                &authorizations,
                now,
                &self.hostname_policy,
            ) {
                Ok(response)
                    if !cloud_materializations_allowed(self.cloud, &response.materializations) => {}
                Ok(mut response) => {
                    if forwardable_block_response {
                        observed_answers = records.addresses;
                        block_validation = Some((response, ttl_offsets));
                    } else {
                        let transports = std::mem::take(&mut response.materializations);
                        if commit_dns_response_authorizations(&mut authorizations, response)
                            && classification_override.is_none()
                            && !transports.is_empty()
                        {
                            let policy = &mut authorizations.audit_hostname_policy;
                            merge_materializations(policy, transports, now);
                            if policy.len() > MAX_ACTIVE_MATERIALIZATIONS {
                                // Keep the IP suggestion rather than rely on incomplete coverage.
                                policy.clear();
                            }
                        }
                    }
                }
                Err(DnsResponseValidationError::Capacity) => {
                    authorizations.truncated = true;
                    rejection_reason = MaterializationRejectionReason::Capacity;
                }
                Err(DnsResponseValidationError::AuthorizationChanged) => {
                    rejection_reason = MaterializationRejectionReason::AuthorizationChanged;
                }
                Err(DnsResponseValidationError::Invalid) => {}
            }
        }
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        let classification =
            classification_override.unwrap_or_else(|| self.policy_classification(&hostname));
        let key = (hostname.clone(), query_type, classification);
        if let Some(observation) = state.retained.get_mut(&key) {
            retain_address_answers(observation, observed_answers);
        }
        drop(state);

        let disposition = if !forwardable_block_response {
            DnsResponseDisposition::ForwardOriginal
        } else if block_validation.is_none() {
            self.record_materialization_rejection(rejection_reason);
            DnsResponseDisposition::RetryableFailure
        } else if block_validation
            .as_ref()
            .is_some_and(|(response, _)| response.materializations.is_empty())
        {
            DnsResponseDisposition::ForwardOriginal
        } else if let Some(submitter) = &self.materializations {
            let (response, ttl_offsets) = block_validation.expect("block validation checked above");
            match submit_materialization_request(
                submitter,
                hostname.clone(),
                response,
                &self.shutdown,
            ) {
                Ok(MaterializationCompletion::AppliedVerifiedAndCommitted(lifetime)) => {
                    DnsResponseDisposition::LimitAnswerTtls {
                        lifetime,
                        ttl_offsets,
                    }
                }
                Ok(MaterializationCompletion::Failed) => DnsResponseDisposition::RetryableFailure,
                Err(reason) => {
                    self.record_materialization_rejection(reason);
                    DnsResponseDisposition::RetryableFailure
                }
            }
        } else {
            self.record_materialization_rejection(MaterializationRejectionReason::QueueUnavailable);
            DnsResponseDisposition::RetryableFailure
        };

        let state = self.state.lock().expect("DNS observation lock poisoned");
        let evidence = self.evidence_from_state(&state, self.scope.active_routing_status());
        let write_result = write_report(&self.report_path, &evidence);
        drop(state);
        if write_result.is_err() {
            self.report_write_failed.store(true, Ordering::Relaxed);
        }
        disposition
    }

    fn annotate_audit_hostname_match(&self, finding: &mut ConnectionFinding, now: Instant) {
        let (Some(address), Some(port)) = (finding.remote_address.as_deref(), finding.remote_port)
        else {
            return;
        };
        let protocol = match finding.protocol.as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return,
        };
        // Platform permissions have their own scope (including root-only WireServer access).
        // A DNS answer pointing there is not a reason to hide a policy violation.
        let platform_service = self.cloud == Cloud::Azure
            && match (address, protocol) {
                (AZURE_WIRESERVER_ADDRESS, Protocol::Tcp) => {
                    AZURE_WIRESERVER_TCP_PORTS.contains(&port)
                }
                (DNS_MEDIATOR_UPSTREAM_ADDRESS, Protocol::Udp) => {
                    port == DNS_MEDIATOR_UPSTREAM_PORT
                }
                (AZURE_INSTANCE_METADATA_ADDRESS, Protocol::Tcp) => {
                    port == AZURE_INSTANCE_METADATA_TCP_PORT
                }
                _ => false,
            };
        if platform_service {
            return;
        }
        let Ok(address) = address.parse::<IpAddr>() else {
            return;
        };
        if self.cloud == Cloud::Aws && crate::nft::is_aws_reserved_address(address) {
            return;
        }
        let state = self
            .cname_authorizations
            .lock()
            .expect("DNS CNAME authorization lock poisoned");
        if state.audit_hostname_policy.values().any(|grant| {
            grant.expires_at > now
                && (grant.address, grant.protocol, grant.port) == (address, protocol, port)
        }) {
            // Match at NFLOG dequeue, not packet time. The policy lifetime includes block's refresh overlap.
            // This guides IP suggestions; it doesn't identify a hostname or change the would-block observation.
            finding.rule_class = AUDIT_HOSTNAME_POLICY_MATCH.to_owned();
        }
    }

    fn record_materialization_rejection(&self, reason: MaterializationRejectionReason) {
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        state.materialization_request_rejections =
            state.materialization_request_rejections.saturating_add(1);
        state.materialization_rejection_reasons.record(reason);
    }

    fn record_materialization_batch(&self, elapsed: Duration) {
        let elapsed_milliseconds = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        state.materialization_batch_count = state.materialization_batch_count.saturating_add(1);
        state.materialization_update_max_milliseconds = state
            .materialization_update_max_milliseconds
            .max(elapsed_milliseconds);
        let evidence = self.evidence_from_state(&state, self.scope.active_routing_status());
        let write_result = write_report(&self.report_path, &evidence);
        drop(state);
        if write_result.is_err() {
            self.report_write_failed.store(true, Ordering::Relaxed);
        }
    }

    fn record_hostname_refresh_warning(&self) {
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        state.hostname_refresh_warnings = state.hostname_refresh_warnings.saturating_add(1);
        let evidence = self.evidence_from_state(&state, self.scope.active_routing_status());
        let write_result = write_report(&self.report_path, &evidence);
        drop(state);
        if write_result.is_err() {
            self.report_write_failed.store(true, Ordering::Relaxed);
        }
    }

    fn record_upstream_request_failure(&self) {
        let mut state = self.state.lock().expect("DNS observation lock poisoned");
        state.upstream_request_failures = state.upstream_request_failures.saturating_add(1);
        let evidence = self.evidence_from_state(&state, self.scope.active_routing_status());
        let write_result = write_report(&self.report_path, &evidence);
        drop(state);
        if write_result.is_err() {
            self.report_write_failed.store(true, Ordering::Relaxed);
        }
    }

    fn reset_after_activation(&self) -> Result<(), DnsMediationError> {
        let mut state = self.state.lock().map_err(|_| {
            DnsMediationError::new(
                "dns_observation_state_failed",
                "DNS observation state could not be reset after setup",
            )
        })?;
        *state = ObservationState::default();
        let mut authorizations = self.cname_authorizations.lock().map_err(|_| {
            DnsMediationError::new(
                "dns_cname_authorization_state_failed",
                "DNS CNAME authorization state could not be reset after setup",
            )
        })?;
        *authorizations = CnameAuthorizationState::default();
        let evidence = evidence_from_state_and_authorizations(
            self.cloud,
            &state,
            self.scope.active_routing_status(),
            self.scope.report(self.hosted_egress_active),
            &authorizations,
            &self.hostname_policy,
            &self
                .resident_health
                .lock()
                .expect("resident health lock poisoned"),
        );
        drop(authorizations);
        let write_result = write_report(&self.report_path, &evidence);
        drop(state);
        write_result
    }

    fn take_report_write_failure(&self) -> bool {
        self.report_write_failed.swap(false, Ordering::Relaxed)
    }

    fn refresh_report(&self) -> Result<(), DnsMediationError> {
        let state = self.state.lock().map_err(|_| {
            DnsMediationError::new(
                "dns_observation_state_failed",
                "DNS observation state could not be read during resident verification",
            )
        })?;
        write_report(
            &self.report_path,
            &self.evidence_from_state(&state, self.scope.active_routing_status()),
        )
    }

    fn publish_initial_verified_health(
        &self,
        host_verification: Result<(), DnsMediationError>,
        workers: Vec<ResidentWorkerHealth>,
    ) -> Result<ResidentHealth, DnsMediationError> {
        host_verification?;
        let health = self.mark_verification_successful(workers);
        self.refresh_report()?;
        Ok(health)
    }

    fn mark_verification_successful(&self, workers: Vec<ResidentWorkerHealth>) -> ResidentHealth {
        let mut health = self
            .resident_health
            .lock()
            .expect("resident health lock poisoned");
        if health.status != "critical" {
            advance_resident_health(&mut health, workers, unix_time_milliseconds());
        }
        health.clone()
    }
}

fn query_authorization(
    authorized: bool,
    requires_runner_provenance: bool,
    provenance: DnsQueryProvenance,
) -> DnsQueryAuthorization {
    if authorized {
        DnsQueryAuthorization::Forward(None)
    } else if requires_runner_provenance && provenance != DnsQueryProvenance::Untrusted {
        DnsQueryAuthorization::RetryableFailure(Some("outside_policy"))
    } else if requires_runner_provenance {
        DnsQueryAuthorization::Refused(Some("outside_policy"))
    } else {
        DnsQueryAuthorization::Refused(None)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DockerDns {
    DisabledByPolicy,
    Unavailable,
    Mediated,
}

struct DnsRouting {
    executables: Arc<TrustedExecutableSet>,
    docker_dns: DockerDns,
    docker_original: Option<Vec<u8>>,
    resolver_source: PathBuf,
    resolver_target: PathBuf,
    resolver_before_mount: (u64, u64, u64),
    routing_marker: PathBuf,
    provisional: ProvisionalDnsRouting,
}

#[derive(Default)]
struct ProvisionalDnsRouting {
    routing_marker_created: bool,
    resolver_source_created: bool,
    resolver_mount: ResolverMount,
    docker_changed: bool,
    committed: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ResolverMount {
    #[default]
    NotMounted,
    Mounted,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsRollbackStep {
    RestoreDockerConfiguration,
    RestartDocker,
    UnmountResolver,
    RemoveResolverSource,
    RemoveRoutingMarker,
}

impl ProvisionalDnsRouting {
    fn rollback(
        &mut self,
        other_controls_restored: bool,
        mut apply: impl FnMut(DnsRollbackStep) -> Result<(), DnsMediationError>,
    ) -> Result<bool, DnsMediationError> {
        if self.committed {
            return Err(DnsMediationError::new(
                "dns_routing_rollback_after_commit",
                "DNS routing cannot be restored after readiness",
            ));
        }
        // The marker is created before the first mutation; remove it only after full rollback.
        if !self.routing_marker_created {
            return Ok(false);
        }
        let docker = (|| {
            if self.docker_changed {
                apply(DnsRollbackStep::RestoreDockerConfiguration)?;
                apply(DnsRollbackStep::RestartDocker)?;
                self.docker_changed = false;
            }
            Ok(())
        })();
        // Always try host cleanup, but never unlink the source of a surviving mount.
        let resolver = (|| {
            match self.resolver_mount {
                ResolverMount::NotMounted => {}
                ResolverMount::Mounted => {
                    apply(DnsRollbackStep::UnmountResolver)?;
                    self.resolver_mount = ResolverMount::NotMounted;
                }
                ResolverMount::Unknown => {
                    return Err(DnsMediationError::new(
                        "dns_routing_rollback_failed",
                        "cannot determine whether the provisional resolver was mounted",
                    ));
                }
            }
            if self.resolver_source_created {
                apply(DnsRollbackStep::RemoveResolverSource)?;
                self.resolver_source_created = false;
            }
            Ok(())
        })();
        docker.and(resolver)?;
        // Do not authorize a new launch over uncertain firewall or lockdown state.
        if !other_controls_restored {
            return Err(DnsMediationError::new(
                "dns_routing_rollback_failed",
                "cannot release provisional ownership after incomplete host-control rollback",
            ));
        }
        apply(DnsRollbackStep::RemoveRoutingMarker)?;
        self.routing_marker_created = false;
        Ok(true)
    }
}

impl DnsRouting {
    fn activate(
        runtime_directory: &Path,
        executables: Arc<TrustedExecutableSet>,
        docker_dns: DockerDns,
    ) -> Result<Self, DnsMediationError> {
        // Mount and roll back at the reviewed path, not a later link destination.
        let resolver_target = Self::reviewed_resolver_target(&executables)?;
        let resolver_before_mount = resolver_file_identity(&resolver_target)
            .ok_or(ResolverLayoutFailure::TargetUnavailable)?;
        let mut routing = Self {
            executables,
            docker_dns,
            docker_original: None,
            resolver_source: runtime_directory.join(RESOLVER_SOURCE_FILE_NAME),
            resolver_target,
            resolver_before_mount,
            routing_marker: runtime_directory.join(DNS_ROUTING_MARKER),
            provisional: ProvisionalDnsRouting::default(),
        };
        let result = routing.activate_inner();
        if result.is_err() {
            let _ = routing.rollback();
        }
        result.map(|()| routing)
    }

    fn activate_inner(&mut self) -> Result<(), DnsMediationError> {
        if self.resolver_source.exists() {
            return Err(DnsMediationError::new(
                "dns_routing_conflict",
                "DNS routing refuses a preexisting owned resolver file",
            ));
        }
        write_new_file(
            &self.routing_marker,
            b"",
            0o600,
            &mut self.provisional.routing_marker_created,
        )?;
        write_new_file(
            &self.resolver_source,
            RESOLVER_SOURCE_CONTENTS,
            0o644,
            &mut self.provisional.resolver_source_created,
        )
        .map_err(|_| {
            DnsMediationError::new(
                "dns_routing_setup_failed",
                "failed to create the owned resolver routing file",
            )
        })?;
        let source = self.resolver_source.to_str().ok_or_else(|| {
            DnsMediationError::new(
                "dns_routing_setup_failed",
                "owned resolver source path is not valid UTF-8",
            )
        })?;
        let target = self.resolver_target.to_str().ok_or_else(|| {
            DnsMediationError::new(
                "dns_routing_setup_failed",
                "accepted resolver target path is not valid UTF-8",
            )
        })?;
        if let Err(error) = fixed_command(
            &self.executables,
            TrustedExecutable::Mount,
            &["--bind", source, target],
        ) {
            self.provisional.resolver_mount =
                resolver_mount_identity(&self.resolver_source, &self.resolver_target);
            return Err(error);
        }
        self.provisional.resolver_mount = ResolverMount::Mounted;
        fixed_command(
            &self.executables,
            TrustedExecutable::Mount,
            &["-o", "remount,bind,ro,nodev,nosuid", source, target],
        )?;
        self.verify_active_resolver_mount()?;

        if self.docker_dns != DockerDns::Mediated {
            return Ok(());
        }
        let docker_path = Path::new(DOCKER_DAEMON_PATH);
        self.docker_original = read_optional_external_file(docker_path)?;
        let mut docker_config = match self.docker_original.as_deref() {
            Some(bytes) => serde_json::from_slice::<Value>(bytes).map_err(|_| {
                DnsMediationError::new(
                    "dns_routing_setup_failed",
                    "Docker DNS configuration is not structured JSON",
                )
            })?,
            None => Value::Object(Map::new()),
        };
        let Some(object) = docker_config.as_object_mut() else {
            return Err(DnsMediationError::new(
                "dns_routing_setup_failed",
                "Docker DNS configuration is not a JSON object",
            ));
        };
        object.insert(
            "dns".to_owned(),
            Value::Array(vec![Value::String("172.17.0.1".to_owned())]),
        );
        let docker_bytes = serde_json::to_vec(&docker_config).map_err(|_| {
            DnsMediationError::new(
                "dns_routing_setup_failed",
                "failed to serialize Docker DNS configuration",
            )
        })?;
        replace_external_file(docker_path, &docker_bytes, || {
            self.provisional.docker_changed = true;
        })?;
        fixed_command(
            &self.executables,
            TrustedExecutable::Systemctl,
            &["restart", "docker.service"],
        )?;
        self.verify_active()
    }

    fn rollback(&mut self) -> Result<bool, DnsMediationError> {
        self.rollback_after_host_controls(true)
    }

    fn rollback_after_host_controls(
        &mut self,
        other_controls_restored: bool,
    ) -> Result<bool, DnsMediationError> {
        let apply = |step| match step {
            DnsRollbackStep::RestoreDockerConfiguration => match self.docker_original.as_deref() {
                Some(bytes) => replace_external_file(Path::new(DOCKER_DAEMON_PATH), bytes, || {}),
                None => match fs::remove_file(DOCKER_DAEMON_PATH) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                    Err(_) => Err(DnsMediationError::new(
                        "dns_routing_rollback_failed",
                        "failed to remove provisional Docker DNS configuration",
                    )),
                },
            },
            DnsRollbackStep::RestartDocker => fixed_command(
                &self.executables,
                TrustedExecutable::Systemctl,
                &["restart", "docker.service"],
            ),
            DnsRollbackStep::UnmountResolver => {
                // A failed read-only remount can leave our bind writable. Check its
                // identity, not its final flags, at the already reviewed, protected path.
                if resolver_mount_identity(&self.resolver_source, &self.resolver_target)
                    != ResolverMount::Mounted
                {
                    return Err(DnsMediationError::new(
                        "dns_routing_rollback_failed",
                        "cannot identify the provisional resolver mount",
                    ));
                }
                let target = self.resolver_target.to_str().ok_or_else(|| {
                    DnsMediationError::new(
                        "dns_routing_rollback_failed",
                        "accepted resolver target path is not valid UTF-8",
                    )
                })?;
                fixed_command(
                    &self.executables,
                    TrustedExecutable::Umount,
                    &["--no-canonicalize", "--", target],
                )
            }
            DnsRollbackStep::RemoveResolverSource => {
                // Unmounting one layer does not prove the original resolver is visible.
                if resolver_file_identity(&self.resolver_target) != Some(self.resolver_before_mount)
                {
                    return Err(DnsMediationError::new(
                        "dns_routing_rollback_failed",
                        "cannot verify the original resolver file and mount",
                    ));
                }
                fs::remove_file(&self.resolver_source).map_err(|_| {
                    DnsMediationError::new(
                        "dns_routing_rollback_failed",
                        "failed to remove provisional resolver routing",
                    )
                })
            }
            DnsRollbackStep::RemoveRoutingMarker => {
                fs::remove_file(&self.routing_marker).map_err(|_| {
                    DnsMediationError::new(
                        "dns_routing_rollback_failed",
                        "failed to clear provisional DNS routing ownership",
                    )
                })
            }
        };
        let result = self.provisional.rollback(other_controls_restored, apply);
        if result.is_err() {
            // This fixed secondary diagnostic must not replace the original startup failure.
            let _ = std::io::stderr().write_all(
                b"Fence could not confirm complete rollback of provisional routing and host controls\n",
            );
        }
        result
    }

    fn verify_active(&self) -> Result<(), DnsMediationError> {
        self.verify_routes()?;
        Self::verify_docker_absence(self.docker_dns, &self.executables)
    }

    fn verify_routes(&self) -> Result<(), DnsMediationError> {
        self.verify_active_resolver_mount()?;
        if self.docker_dns == DockerDns::Mediated {
            verify_docker_dns_route()?;
        }
        Ok(())
    }

    fn verify_docker_absence(
        docker_dns: DockerDns,
        executables: &TrustedExecutableSet,
    ) -> Result<(), DnsMediationError> {
        if docker_dns == DockerDns::Unavailable
            && runner_docker_available(executables, DockerCheck::Resident)
                .map_err(lockdown_error)?
        {
            return Err(DnsMediationError::new(
                "dns_routing_verification_failed",
                "a container runtime appeared after host-only DNS routing was selected",
            ));
        }
        Ok(())
    }

    fn reviewed_resolver_target(
        executables: &TrustedExecutableSet,
    ) -> Result<PathBuf, DnsMediationError> {
        use ResolverLayoutFailure as Failure;
        let path = Path::new(HOST_RESOLVER_PATH);
        let canonical = reviewed_resolver_path(path, &SYSTEMD_RESOLVER_TARGETS.map(Path::new))?;
        let target_metadata =
            fs::symlink_metadata(&canonical).map_err(|_| Failure::TargetUnavailable)?;
        // Only the systemd layout may use the verified resolver service's ownership.
        let ((resolver_uid, resolver_gid), directories): (_, &[&str]) = if canonical == path {
            ((0, 0), &["/", "/etc"])
        } else {
            (
                Self::reviewed_resolver_service_identity(executables)?,
                &["/run", "/run/systemd", "/run/systemd/resolve"],
            )
        };
        for &path in directories {
            let metadata = fs::symlink_metadata(path).map_err(|_| Failure::DirectoryUnavailable)?;
            if !metadata.file_type().is_dir()
                || fs::canonicalize(path).ok().as_deref() != Some(Path::new(path))
            {
                return Err(Failure::DirectoryNotCanonical.into());
            }
            if (metadata.uid() != 0 && metadata.uid() != resolver_uid)
                || (metadata.gid() != 0 && metadata.gid() != resolver_gid)
            {
                return Err(Failure::DirectoryOwnerNotReviewed.into());
            }
            if metadata.permissions().mode() & 0o022 != 0 {
                return Err(Failure::DirectoryPermissionsUnsafe.into());
            }
            if runner_path_writable(executables, path.as_ref(), SOCKET_PROBE_TIMEOUT)
                .map_err(lockdown_error)?
            {
                return Err(Failure::DirectoryWritableByRunner.into());
            }
        }
        validate_resolver_target_metadata(
            target_metadata.file_type().is_file(),
            (target_metadata.uid(), target_metadata.gid()),
            target_metadata.permissions().mode() & 0o7777,
            (resolver_uid, resolver_gid),
        )?;
        if runner_path_writable(executables, canonical.as_os_str(), SOCKET_PROBE_TIMEOUT)
            .map_err(lockdown_error)?
        {
            return Err(Failure::TargetWritableByRunner.into());
        }
        Ok(canonical)
    }

    fn reviewed_resolver_service_identity(
        executables: &TrustedExecutableSet,
    ) -> Result<(u32, u32), DnsMediationError> {
        use ResolverLayoutFailure as Failure;
        let (uid, gid) = executables
            .reviewed_resolver_identity()
            .map_err(|error| DnsMediationError::new(error.code, error.message))?;
        let output = lockdown_fixed_command(
            executables,
            TrustedExecutable::Systemctl,
            &[
                "show",
                "--no-pager",
                "--property=MainPID",
                "systemd-resolved.service",
            ],
        )
        .map_err(lockdown_error)?;
        if !output.status.success() {
            return Err(Failure::ServiceQueryFailed.into());
        }
        let pid = std::str::from_utf8(&output.stdout)
            .ok()
            .and_then(reviewed_resolver_service_pid)
            .ok_or(Failure::ServicePidUnavailable)?;
        let process = PathBuf::from(format!("/proc/{pid}"));
        let process_metadata =
            fs::metadata(&process).map_err(|_| Failure::ServiceProcessUnavailable)?;
        if process_metadata.uid() != uid {
            return Err(Failure::ServiceOwnerNotReviewed.into());
        }
        let executable = process.join("exe");
        let executable_path =
            fs::canonicalize(executable).map_err(|_| Failure::ServiceExecutableUnavailable)?;
        let executable_metadata =
            fs::metadata(&executable_path).map_err(|_| Failure::ServiceExecutableUnavailable)?;
        if executable_path != Path::new("/usr/lib/systemd/systemd-resolved")
            || !executable_metadata.file_type().is_file()
            || executable_metadata.uid() != 0
            || executable_metadata.gid() != 0
            || executable_metadata.permissions().mode() & 0o022 != 0
        {
            return Err(Failure::ServiceExecutableNotReviewed.into());
        }
        Ok((uid, gid))
    }

    fn verify_active_resolver_mount(&self) -> Result<(), DnsMediationError> {
        let source_metadata = fs::symlink_metadata(&self.resolver_source).map_err(|_| {
            DnsMediationError::new(
                "dns_routing_verification_failed",
                "owned resolver source is unavailable",
            )
        })?;
        let inspect_target_error = |_| {
            DnsMediationError::new(
                "dns_routing_verification_failed",
                "failed to inspect the active resolver mount target",
            )
        };
        let target = open_resolver_target(&self.resolver_target).map_err(inspect_target_error)?;
        let target_metadata = target.metadata().map_err(inspect_target_error)?;
        let source_contents = fs::read(&self.resolver_source).map_err(|_| {
            DnsMediationError::new(
                "dns_routing_verification_failed",
                "owned resolver source could not be verified",
            )
        })?;
        let mut target_contents = Vec::new();
        (&target)
            .take(RESOLVER_SOURCE_CONTENTS.len() as u64 + 1)
            .read_to_end(&mut target_contents)
            .map_err(inspect_target_error)?;
        if !source_metadata.file_type().is_file()
            || source_metadata.file_type().is_symlink()
            || source_metadata.uid() != 0
            || source_metadata.permissions().mode() & 0o777 != 0o644
            || source_metadata.dev() != target_metadata.dev()
            || source_metadata.ino() != target_metadata.ino()
            || source_contents != RESOLVER_SOURCE_CONTENTS
            || target_contents != RESOLVER_SOURCE_CONTENTS
            || !mount_has_required_options(&self.resolver_target, &target)
        {
            return Err(DnsMediationError::new(
                "dns_routing_verification_failed",
                "active resolver mount does not match the reviewed direct-query routing",
            ));
        }
        // Matching mount evidence is not enough if the host now uses a different path.
        verify_live_resolver_target(Path::new(HOST_RESOLVER_PATH), &self.resolver_target)?;
        Ok(())
    }
}

fn resolver_target(path: &Path) -> Result<PathBuf, ResolverLayoutFailure> {
    use ResolverLayoutFailure as Failure;
    let entry = fs::symlink_metadata(path).map_err(|_| Failure::LinkUnavailable)?;
    if !entry.is_symlink() && !entry.is_file() {
        return Err(Failure::TargetNotRegularFile);
    }
    let target = fs::canonicalize(path).map_err(|_| Failure::TargetUnavailable)?;
    // A regular file reached through a symlinked directory is not the direct layout.
    if entry.is_file() && target != path {
        return Err(Failure::TargetNotReviewed);
    }
    Ok(target)
}

fn reviewed_resolver_path(
    path: &Path,
    symlink_targets: &[&Path],
) -> Result<PathBuf, ResolverLayoutFailure> {
    let target = resolver_target(path)?;
    if target != path && !symlink_targets.contains(&target.as_path()) {
        return Err(ResolverLayoutFailure::TargetNotReviewed);
    }
    Ok(target)
}

fn verify_live_resolver_target(path: &Path, expected: &Path) -> Result<(), ResolverLayoutFailure> {
    if resolver_target(path)? != expected {
        return Err(ResolverLayoutFailure::TargetChanged);
    }
    Ok(())
}

fn validate_resolver_target_metadata(
    target_is_file: bool,
    target_identity: (u32, u32),
    target_mode: u32,
    resolver_identity: (u32, u32),
) -> Result<(), ResolverLayoutFailure> {
    let (target_uid, target_gid) = target_identity;
    let (resolver_uid, resolver_gid) = resolver_identity;
    if !target_is_file {
        return Err(ResolverLayoutFailure::TargetNotRegularFile);
    }
    if (target_uid != 0 && target_uid != resolver_uid)
        || (target_gid != 0 && target_gid != resolver_gid)
    {
        return Err(ResolverLayoutFailure::TargetOwnerNotReviewed);
    }
    if target_mode & 0o7022 != 0 || target_mode & 0o400 == 0 {
        return Err(ResolverLayoutFailure::TargetPermissionsUnsafe);
    }
    Ok(())
}

fn reviewed_resolver_service_pid(contents: &str) -> Option<u32> {
    let mut lines = contents.lines();
    let pid = lines.next()?.strip_prefix("MainPID=")?.parse().ok()?;
    (pid != 0 && lines.next().is_none()).then_some(pid)
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ResolverLayoutFailure {
    LinkUnavailable,
    TargetUnavailable,
    TargetNotReviewed,
    TargetChanged,
    TargetNotRegularFile,
    TargetOwnerNotReviewed,
    TargetPermissionsUnsafe,
    TargetWritableByRunner,
    DirectoryUnavailable,
    DirectoryNotCanonical,
    DirectoryOwnerNotReviewed,
    DirectoryPermissionsUnsafe,
    DirectoryWritableByRunner,
    ServiceQueryFailed,
    ServicePidUnavailable,
    ServiceProcessUnavailable,
    ServiceOwnerNotReviewed,
    ServiceExecutableUnavailable,
    ServiceExecutableNotReviewed,
}

impl From<ResolverLayoutFailure> for DnsMediationError {
    fn from(reason: ResolverLayoutFailure) -> Self {
        // Resident drift checks use the same error without emitting a startup diagnostic.
        Self {
            code: "unsupported_resolver_layout",
            message: "host DNS resolver failed a reviewed layout check".into(),
            resolver_layout_failure: Some(reason),
        }
    }
}

fn open_resolver_target(path: &Path) -> std::io::Result<fs::File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn resolver_file_identity(path: &Path) -> Option<(u64, u64, u64)> {
    let file = open_resolver_target(path).ok()?;
    let metadata = file.metadata().ok()?;
    Some((metadata.dev(), metadata.ino(), resolver_mount_id(&file)?))
}

fn resolver_mount_identity(source: &Path, target: &Path) -> ResolverMount {
    match (fs::symlink_metadata(source), fs::symlink_metadata(target)) {
        (Ok(source), Ok(target))
            if (source.dev(), source.ino()) == (target.dev(), target.ino()) =>
        {
            ResolverMount::Mounted
        }
        (Ok(_), Ok(_)) => ResolverMount::NotMounted,
        _ => ResolverMount::Unknown,
    }
}

pub struct DnsMediationSession {
    pin: CloudPin,
    routing: DnsRouting,
    fence_owner: PinnedCurrentFenceOwner,
    recorder: ObservationRecorder,
    resident_health: Arc<Mutex<ResidentHealth>>,
    supervisor: ResidentWorkerSupervisor,
    attribution: AttributionCoordinator,
    hostname_refresh: Option<HostnameRefresh>,
    verifier: verification::Verifier<verification::HostChecks>,
    stop_workers: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

struct DnsProxyRuntime {
    threads: Vec<JoinHandle<()>>,
    supervisor: ResidentWorkerSupervisor,
    attribution: AttributionCoordinator,
    hostname_refresh: Option<HostnameRefresh>,
    verifier: verification::Verifier<verification::HostChecks>,
}

impl DnsMediationSession {
    fn establish(
        runtime_directory: &Path,
        pin: CloudPin,
        executables: Arc<TrustedExecutableSet>,
        lockdown: &SystemLockdownControl,
        scope: DnsEvidenceScope,
        hostname_policy: RuntimeHostnamePolicy,
        materializations: Option<MaterializationSubmitter>,
    ) -> Result<Self, DnsMediationError> {
        pin.verify()?;
        let local_name = checked_local_name(&pin.hostname, &hostname_policy)?;
        verify_cloud_dns(pin.cloud, &hostname_policy, &local_name)?;
        let docker_dns = if scope.lockdown_posture() == LockdownPosture::StandardBlock {
            DockerDns::DisabledByPolicy
        } else if lockdown
            .docker_available(StartupCheck::DockerDns)
            .map_err(startup_lockdown_error)?
        {
            DockerDns::Mediated
        } else {
            DockerDns::Unavailable
        };
        let mediate_docker = docker_dns == DockerDns::Mediated;
        let fence_owner =
            PinnedCurrentFenceOwner::capture(Path::new("/proc")).map_err(local_control_error)?;
        let trusted_runner_worker = Arc::new(
            TrustedRunnerWorker::discover_system()
                .map_err(|error| DnsMediationError::new(error.code, error.message))?,
        );
        let report_path = runtime_directory.join("dns-report.json");
        let resident_health = Arc::new(Mutex::new(initial_resident_health(
            scope.mode(),
            mediate_docker,
        )));
        let stop_workers = Arc::new(AtomicBool::new(false));
        let recorder = ObservationRecorder {
            cloud: pin.cloud,
            hosted_egress_active: executables.hosted_egress_active(),
            local_name,
            state: Arc::new(Mutex::new(ObservationState::default())),
            cname_authorizations: Arc::new(Mutex::new(CnameAuthorizationState::default())),
            report_write_failed: Arc::new(AtomicBool::new(false)),
            resident_health: Arc::clone(&resident_health),
            shutdown: Arc::clone(&stop_workers),
            report_path,
            scope,
            hostname_policy,
            materializations,
            trusted_runner_worker: Some(trusted_runner_worker),
        };
        write_report(
            &recorder.report_path,
            &evidence_from_state_and_authorizations(
                recorder.cloud,
                &recorder
                    .state
                    .lock()
                    .expect("DNS observation lock poisoned"),
                "setting_up",
                scope.report(recorder.hosted_egress_active),
                &recorder
                    .cname_authorizations
                    .lock()
                    .expect("DNS CNAME authorization lock poisoned"),
                &recorder.hostname_policy,
                &resident_health
                    .lock()
                    .expect("resident health lock poisoned"),
            ),
        )?;
        let DnsProxyRuntime {
            mut threads,
            mut supervisor,
            attribution,
            hostname_refresh,
            verifier,
        } = start_dns_proxy(recorder.clone(), Arc::clone(&stop_workers), mediate_docker)?;
        if let Err(error) = supervisor.wait_for_startup() {
            shutdown_dns_workers(&stop_workers, &mut threads);
            return Err(error);
        }
        {
            let mut health = resident_health
                .lock()
                .expect("resident health lock poisoned");
            health.workers = supervisor.worker_health();
        }
        let routing = match pin
            .verify()
            .and_then(|()| DnsRouting::activate(runtime_directory, executables, docker_dns))
            .inspect_err(DnsMediationError::report_resolver_startup_failure)
        {
            Ok(routing) => routing,
            Err(error) => {
                shutdown_dns_workers(&stop_workers, &mut threads);
                return Err(error);
            }
        };
        if let Err(error) = recorder.reset_after_activation() {
            let mut routing = routing;
            let _ = routing.rollback();
            shutdown_dns_workers(&stop_workers, &mut threads);
            return Err(error);
        }
        Ok(Self {
            pin,
            routing,
            fence_owner,
            recorder,
            resident_health,
            supervisor,
            attribution,
            hostname_refresh,
            verifier,
            stop_workers,
            threads,
        })
    }

    fn drain_worker_failures(&mut self) -> Vec<ResidentWorkerFailure> {
        let failures = self.supervisor.drain_failures();
        if !failures.is_empty() {
            self.mark_resident_critical();
        }
        self.sync_worker_health();
        failures
    }

    fn submit_attribution(
        &self,
        finding_index: usize,
        tuple: crate::attribution::SocketTuple,
    ) -> AttributionSubmission {
        self.attribution.submit(finding_index, tuple)
    }

    fn drain_attribution_results(&self) -> Vec<crate::attribution::AttributionResult> {
        self.attribution.drain()
    }

    fn observe_local_control(
        &self,
        retry: MissingOwnerRetry<'_>,
        startup_check: Option<StartupCheck>,
    ) -> LocalControlObservation {
        observe_local_control(
            &self.routing.executables,
            &self.fence_owner,
            retry,
            startup_check,
            None,
        )
    }

    fn verify_before_readiness(
        &self,
        baseline: &mut LocalControlSnapshot,
    ) -> Result<ResidentHealth, DnsMediationError> {
        let observed = self.observe_local_control(
            MissingOwnerRetry::Baseline(baseline),
            Some(StartupCheck::FinalReadiness),
        );
        let verified = observed
            .verify_and_record_activation(baseline)
            .map_err(local_control_error)
            .and_then(|()| self.pin.verify())
            .and_then(|()| {
                self.routing
                    .verify_active_resolver_mount()
                    .inspect_err(DnsMediationError::report_resolver_startup_failure)
            });
        self.recorder
            .publish_initial_verified_health(verified, self.supervisor.worker_health())
    }

    fn mark_verification_successful(&self) -> ResidentHealth {
        self.recorder
            .mark_verification_successful(self.supervisor.worker_health())
    }

    fn mark_resident_critical(&mut self) {
        self.resident_health
            .lock()
            .expect("resident health lock poisoned")
            .status = "critical";
    }

    fn resident_health(&self) -> ResidentHealth {
        self.resident_health
            .lock()
            .expect("resident health lock poisoned")
            .clone()
    }

    fn workers_healthy(&self) -> bool {
        self.supervisor.all_healthy()
    }

    fn sync_worker_health(&mut self) {
        self.resident_health
            .lock()
            .expect("resident health lock poisoned")
            .workers = self.supervisor.worker_health();
    }

    fn inject_test_worker_failure(&mut self) -> ResidentWorkerFailure {
        let failure = self
            .supervisor
            .apply_event(ResidentWorkerEvent::Fatal {
                worker: "host_udp_dns",
                code: "resident_worker_test_failure",
                message: "required resident DNS worker failed during hosted evidence",
            })
            .expect("test worker failure event must be fatal");
        self.mark_resident_critical();
        self.sync_worker_health();
        failure
    }
}

impl Drop for DnsMediationSession {
    fn drop(&mut self) {
        shutdown_dns_workers(&self.stop_workers, &mut self.threads);
    }
}

fn record_connection_event(
    mediation: &DnsMediationSession,
    findings: &mut FindingCollection,
    event: ConnectionEvent,
) {
    let tuple = event.tuple;
    let Some(index) = findings.record_finding(event.finding) else {
        return;
    };
    if let Some(tuple) = tuple
        && let AttributionSubmission::Rejected(attribution) =
            mediation.submit_attribution(index, tuple)
    {
        findings.record_attribution(index, attribution);
    }
}

fn apply_attribution_results(
    mediation: &DnsMediationSession,
    findings: &mut FindingCollection,
) -> bool {
    let results = mediation.drain_attribution_results();
    let changed = !results.is_empty();
    for result in results {
        findings.record_attribution(result.finding_index, result.attribution);
    }
    changed
}

fn local_control_error(
    error: crate::local_control::LocalControlVerificationError,
) -> DnsMediationError {
    DnsMediationError::new(error.code, error.message)
}

fn observe_local_control(
    executables: &TrustedExecutableSet,
    current_fence: &dyn CurrentFenceOwner,
    retry: MissingOwnerRetry<'_>,
    startup_check: Option<StartupCheck>,
    docker: Option<&DockerPublications>,
) -> LocalControlObservation {
    let socket_access = SystemUnixSocketAccess::new(executables);
    observe_local_control_inventory(
        Path::new("/proc"),
        &socket_access,
        current_fence,
        executables,
        retry,
        startup_check,
        docker,
    )
}

fn verify_pre_activation_local_control(
    executables: &TrustedExecutableSet,
    lockdown: &mut SystemLockdownControl,
) -> Result<LocalControlSnapshot, DnsMediationError> {
    let accepted = executables
        .reviewed_local_control_inventory()
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let expected = accepted_local_control_snapshot(&accepted).map_err(local_control_error)?;
    let check = Some(StartupCheck::InitialInventory);
    let observed = observe_local_control(
        executables,
        &NoCurrentFenceOwner,
        MissingOwnerRetry::Reviewed(&expected),
        check,
        None,
    );
    verify_reviewed_local_control_snapshot(&expected, &observed, check)
        .map_err(local_control_error)?;
    lockdown
        .capture_control_sockets(&observed.snapshot.unix_listeners)
        .map_err(startup_lockdown_error)?;
    Ok(observed.snapshot)
}

fn establish_local_control_baseline(
    mediation: &DnsMediationSession,
    posture: LockdownPosture,
    initial: &LocalControlSnapshot,
    lockdown: &SystemLockdownControl,
) -> Result<LocalControlSnapshot, DnsMediationError> {
    let accepted_inventory = mediation
        .routing
        .executables
        .reviewed_local_control_inventory()
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let projected;
    let initial = if posture != LockdownPosture::Audit {
        lockdown
            .verify_socket_seals()
            .map_err(startup_lockdown_error)?;
        projected = initial.clone().without_sealed_sockets();
        &projected
    } else {
        initial
    };
    let retry = match posture {
        LockdownPosture::StandardBlock => {
            MissingOwnerRetry::AfterLockdown(&accepted_inventory, initial)
        }
        LockdownPosture::UnsafePreserve | LockdownPosture::Audit => {
            MissingOwnerRetry::Baseline(initial)
        }
    };
    let observed = mediation.observe_local_control(retry, Some(StartupCheck::PostLockdownBaseline));
    let ubuntu26 = mediation.routing.executables.uses_ubuntu26_layout();
    if posture != LockdownPosture::Audit
        && observed.snapshot.unix_listeners.iter().any(|listener| {
            crate::local_control::requires_block_seal(&listener.name_sha256, ubuntu26)
        })
    {
        crate::local_control::report_reachable_drift(&observed, ubuntu26);
        return Err(DnsMediationError::new(
            "local_control_inventory_additive_drift",
            "an isolated host control endpoint remains reachable",
        ));
    }
    match posture {
        LockdownPosture::StandardBlock => {
            verify_no_additive_local_control_since(&accepted_inventory, initial, &observed)
        }
        LockdownPosture::UnsafePreserve | LockdownPosture::Audit => {
            verify_local_control_observation(initial, &observed)
        }
    }
    .map_err(local_control_error)?;
    Ok(observed.snapshot)
}

struct DnsMediatedAuditSession<R: RuntimeDocumentStore> {
    _mediation: DnsMediationSession,
    backend: NativeNftBackend<SystemNftExecutor>,
    reader: NflogReader,
    runtime: R,
    expected_state: OwnedNftState,
    evidence: DnsMediatedAuditEvidence,
    findings: FindingCollection,
}

impl<R: RuntimeDocumentStore> DnsMediatedAuditSession<R> {
    fn establish(
        runtime: R,
        mut mediation: DnsMediationSession,
        mut lockdown: SystemLockdownControl,
        plan: &PlanData,
        initial_local_control: &LocalControlSnapshot,
    ) -> Result<Self, DnsMediationError> {
        let ruleset =
            render_dns_mediated_ruleset_for_cloud(Mode::Audit, &plan.effective_policy, plan.cloud);
        let ruleset_hash = sha256_hex(ruleset.as_bytes());
        let expected_state = expected_dns_mediated_owned_state_for_cloud(
            Mode::Audit,
            &plan.effective_policy,
            plan.cloud,
        );
        let initial_health = mediation.resident_health();
        let mut evidence = initial_dns_audit_evidence(
            plan,
            ruleset_hash.clone(),
            initial_health.clone(),
            HostedStartup::observed(&mediation.routing.executables),
        );
        if let Err(error) = runtime.write_state_exclusive(&DnsMediatedAuditState {
            cloud: plan.cloud,
            runtime_evidence_schema_version: RUNTIME_EVIDENCE_SCHEMA_VERSION,
            status: PROTECTED_AUDIT_STATUS,
            mode: Mode::Audit,
            allow_github_artifacts: plan.allow_github_artifacts,
            hosted_egress_active: evidence.hosted_egress_active,
            additional_unix_sockets: evidence.additional_unix_sockets,
            profile_realization_id: DNS_MEDIATED_PROFILE_REALIZATION_ID,
            platform_profile_id: GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
            policy_hash_schema_version: plan.policy_hash_schema_version,
            policy_hash: &plan.policy_hash,
            base_ruleset_hash: &plan.ruleset_hash,
            ruleset_hash: &ruleset_hash,
            planned_owned_state: &expected_state,
            readiness_status: "not_emitted",
            resident_health: &initial_health,
        }) {
            let _ = mediation.routing.rollback();
            return Err(runtime_error(error));
        }
        if let Err(error) = runtime.replace_report(&evidence) {
            let _ = mediation.routing.rollback();
            return Err(runtime_error(error));
        }

        let executables = Arc::clone(&mediation.routing.executables);
        let mut backend = NativeNftBackend::new(SystemNftExecutor::host(executables));
        let reader = match NflogReader::bind(Mode::Audit) {
            Ok(reader) => reader,
            Err(error) => {
                let _ = mediation.routing.rollback();
                return Err(DnsMediationError::new(error.code, error.message));
            }
        };
        let setup_result = (|| {
            lockdown
                .verify_supported_host()
                .map_err(startup_lockdown_error)?;
            lockdown
                .verify_sudo_available()
                .map_err(startup_lockdown_error)?;
            if mediation.routing.docker_dns == DockerDns::Mediated {
                lockdown
                    .verify_containers_available()
                    .map_err(startup_lockdown_error)?;
            }
            backend.preflight(&ruleset).map_err(backend_error)?;
            backend.apply_provisional(&ruleset).map_err(backend_error)?;
            evidence.network_application_status = "applied";
            backend
                .verify_owned_state(&expected_state)
                .map_err(backend_error)?;
            evidence.network_verification_status = "verified";
            lockdown
                .verify_sudo_available()
                .map_err(startup_lockdown_error)?;
            if mediation.routing.docker_dns == DockerDns::Mediated {
                lockdown
                    .verify_containers_available()
                    .map_err(startup_lockdown_error)?;
            }
            evidence.sudo_status = "preserved_verified";
            evidence.container_status = "preserved_verified";
            evidence.counters.total_violations =
                backend.total_violation_packets().map_err(backend_error)?;
            establish_local_control_baseline(
                &mediation,
                LockdownPosture::Audit,
                initial_local_control,
                &lockdown,
            )
        })();
        let mut local_control_baseline = match setup_result {
            Ok(baseline) => baseline,
            Err(error) => {
                evidence.setup_status = "failed_pre_ready";
                evidence.rollback_status = rollback_dns_audit_setup(&mut backend, &mut mediation);
                let _ = runtime.replace_report(&evidence);
                return Err(error);
            }
        };

        if let Some(failure) = mediation.drain_worker_failures().into_iter().next() {
            evidence.setup_status = "failed_pre_ready";
            evidence.rollback_status = rollback_dns_audit_setup(&mut backend, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(DnsMediationError::new(failure.code, failure.message));
        }
        if !mediation.workers_healthy() {
            evidence.setup_status = "failed_pre_ready";
            evidence.rollback_status = rollback_dns_audit_setup(&mut backend, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(DnsMediationError::new(
                "resident_worker_unhealthy",
                "required resident DNS workers were not healthy before readiness",
            ));
        }
        if let Err(error) = runtime.verify_evidence_persistence(false) {
            evidence.setup_status = "failed_pre_ready";
            evidence.rollback_status = rollback_dns_audit_setup(&mut backend, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(runtime_error(error));
        }
        evidence.resident_health = match lockdown
            .verify_unmodified_sockets()
            .map_err(startup_lockdown_error)
            .and_then(|()| mediation.verify_before_readiness(&mut local_control_baseline))
        {
            Ok(health) => health,
            Err(error) => {
                evidence.setup_status = "failed_pre_ready";
                evidence.rollback_status = rollback_dns_audit_setup(&mut backend, &mut mediation);
                let _ = runtime.replace_report(&evidence);
                return Err(error);
            }
        };

        evidence.setup_status = "resident_observation_only";
        evidence.readiness_status = PROTECTED_AUDIT_READY_STATUS;
        let ready = DnsMediatedAuditReady {
            cloud: plan.cloud,
            runtime_evidence_schema_version: RUNTIME_EVIDENCE_SCHEMA_VERSION,
            status: PROTECTED_AUDIT_READY_STATUS,
            mode: Mode::Audit,
            allow_github_artifacts: plan.allow_github_artifacts,
            hosted_egress_active: evidence.hosted_egress_active,
            additional_unix_sockets: evidence.additional_unix_sockets,
            profile_realization_id: DNS_MEDIATED_PROFILE_REALIZATION_ID,
            platform_profile_id: GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
            policy_hash_schema_version: plan.policy_hash_schema_version,
            policy_hash: &plan.policy_hash,
            base_ruleset_hash: &plan.ruleset_hash,
            ruleset_hash: &ruleset_hash,
            resident_health: &evidence.resident_health,
            protection_available: false,
            limitations: &evidence.limitations,
        };
        // Only audit may recognize a later published port, and only using
        // Docker identities captured before the workflow regained control.
        let publications = if mediation.routing.docker_dns == DockerDns::Mediated {
            DockerPublications::capture(&local_control_baseline)
        } else {
            None
        };
        if let Err(error) = runtime.publish_readiness(&evidence, &ready) {
            evidence.setup_status = "failed_pre_ready";
            evidence.readiness_status = "not_emitted";
            evidence.rollback_status = rollback_dns_audit_setup(&mut backend, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(runtime_error(error));
        }
        mediation.routing.provisional.committed = true;
        lockdown.commit_no_restore();
        mediation.arm_verifier(
            lockdown,
            local_control_baseline,
            LockdownPosture::Audit,
            publications,
        );
        Ok(Self {
            _mediation: mediation,
            backend,
            reader,
            runtime,
            expected_state,
            evidence,
            findings: FindingCollection::empty(),
        })
    }

    fn poll_once(&mut self, finding_timeout: Duration) -> Result<(), DnsMediationError> {
        let mut changed = false;
        for failure in self._mediation.drain_worker_failures() {
            let _worker = failure.worker;
            self.record_critical(failure.code, failure.message);
            changed = true;
        }
        if self._mediation.recorder.take_report_write_failure() {
            self.record_critical(
                "dns_audit_evidence_write_failed",
                "DNS-mediated audit evidence could not be persisted after readiness",
            );
            changed = true;
        }
        if apply_attribution_results(&self._mediation, &mut self.findings) {
            changed = true;
        }
        let mut finding_received = false;
        let reader = &self.reader;
        let mediation = &self._mediation;
        let findings = &mut self.findings;
        match drain_connection_events(
            finding_timeout,
            &mut |timeout| reader.next_event(timeout).map_err(|_| ()),
            &mut |mut event| {
                mediation
                    .recorder
                    .annotate_audit_hostname_match(&mut event.finding, Instant::now());
                record_connection_event(mediation, findings, event);
                finding_received = true;
            },
        ) {
            Ok(ConnectionEventDrain::Exhausted | ConnectionEventDrain::Pending) => {}
            Err(_) => {
                self.record_critical(
                    "dns_audit_nflog_failure",
                    "DNS-mediated audit NFLOG collection failed after observation readiness",
                );
                changed = true;
            }
        }
        let attribution_changed = apply_attribution_results(&self._mediation, &mut self.findings);
        if finding_received || attribution_changed {
            changed = true;
        }
        let tick = self._mediation.verifier.poll(Instant::now());
        let verification_due = tick.due || tick.finished;
        for failure in tick.failures {
            let (code, message) = failure.record(
                self._mediation.recorder.scope.lockdown_posture(),
                &mut self.evidence.sudo_status,
                &mut self.evidence.container_status,
                &mut self.evidence.first_failed_local_control_scan,
            );
            self.record_critical(code, message);
            changed = true;
        }
        if verification_due {
            let mut verification_succeeded = true;
            if let Err(error) = self._mediation.pin.verify() {
                verification_succeeded = false;
                self.record_critical(
                    error.code,
                    "the trusted cloud identity changed or could not be reverified",
                );
            }
            if self._mediation.routing.verify_routes().is_err() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_audit_routing_drift",
                    "DNS-mediated audit routing drifted after observation readiness",
                );
            }
            if self
                .backend
                .verify_owned_state(&self.expected_state)
                .is_err()
            {
                verification_succeeded = false;
                self.evidence.network_verification_status = "critical_drift";
                self.record_critical(
                    "dns_audit_network_drift",
                    "DNS-mediated audit owned nftables state drifted after observation readiness",
                );
            }
            if !self._mediation.workers_healthy() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_audit_worker_unhealthy",
                    "required resident DNS worker health could not be verified after observation readiness",
                );
            }
            if self.runtime.verify_evidence_persistence(true).is_err() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_audit_evidence_persistence_failed",
                    "resident audit evidence files could not be verified after observation readiness",
                );
            }
            if self._mediation.recorder.refresh_report().is_err() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_audit_evidence_write_failed",
                    "DNS-mediated audit evidence could not be refreshed during resident verification",
                );
            }
            let now = Instant::now();
            if tick.finished && verification_succeeded && self.evidence.critical_findings.is_empty()
            {
                if !self._mediation.verifier.confirm(now) {
                    self.record_critical(
                        "resident_verification_timeout",
                        "host verification missed the resident health deadline",
                    );
                } else {
                    self.evidence.resident_health = self._mediation.mark_verification_successful();
                }
                if self._mediation.recorder.refresh_report().is_err() {
                    self.record_critical(
                        "dns_audit_evidence_write_failed",
                        "DNS-mediated audit evidence could not persist the resident verification heartbeat",
                    );
                }
            }
            changed = true;
        }
        if changed {
            self.evidence.findings = self.findings.retained.clone();
            self.evidence.findings_truncated = self.findings.truncated;
            self.evidence.counters.sampled_violations = self.findings.sampled_total;
            if verification_due || finding_received {
                self.evidence.counters.total_violations =
                    self.backend.total_violation_packets().unwrap_or_else(|_| {
                        self.record_critical(
                            "dns_audit_counter_read_failed",
                            "DNS-mediated audit violation counter could not be read after readiness",
                        );
                        self.evidence.counters.total_violations
                    });
            }
            if self.runtime.replace_report(&self.evidence).is_err() {
                self.record_critical(
                    "dns_audit_report_write_failed",
                    "resident audit report could not be persisted after readiness",
                );
                let _ = self.runtime.replace_report(&self.evidence);
            }
        }
        Ok(())
    }

    fn record_critical(&mut self, code: &'static str, message: &'static str) {
        self._mediation.mark_resident_critical();
        self.evidence.resident_health = self._mediation.resident_health();
        self.evidence.first_socket_failure = self
            ._mediation
            .routing
            .executables
            .socket_failure
            .get()
            .copied();
        if self.evidence.critical_findings.len() == MAX_CRITICAL_FINDINGS {
            self.evidence.critical_findings_truncated = true;
            return;
        }
        self.evidence.critical_findings.push(CriticalFinding {
            timestamp: bounded_timestamp_now(),
            code,
            message,
        });
    }
}

struct DnsMediatedBlockSession<R: RuntimeDocumentStore> {
    _mediation: DnsMediationSession,
    dns_work: BlockDnsWork,
    backend: NativeNftBackend<SystemNftExecutor>,
    reader: NflogReader,
    runtime: R,
    base_allowances: Vec<EffectiveAllowance>,
    active: BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    expected_state: OwnedNftState,
    evidence: DnsMediatedBlockEvidence,
    findings: FindingCollection,
}

impl<R: RuntimeDocumentStore> DnsMediatedBlockSession<R> {
    fn establish(
        runtime: R,
        mut mediation: DnsMediationSession,
        mut lockdown: SystemLockdownControl,
        materialization_requests: Receiver<MaterializationRequest>,
        plan: &PlanData,
        scope: DnsBlockRuntimeScope,
        initial_local_control: &LocalControlSnapshot,
    ) -> Result<Self, DnsMediationError> {
        let cloud = mediation.pin.cloud;
        let hostname_policy = mediation.recorder.hostname_policy.clone();
        let prehydrated = match prehydrate_exact_hostnames(
            &hostname_policy,
            cloud,
            &mediation.recorder.local_name,
        ) {
            Ok(materializations) => materializations,
            Err(error) => {
                let _ = mediation.routing.rollback();
                return Err(error.into_dns_error());
            }
        };
        if !cloud_materializations_allowed(cloud, &prehydrated) {
            let _ = mediation.routing.rollback();
            return Err(reserved_answer_error());
        }
        let mut active = BTreeMap::new();
        let merge = merge_materializations(&mut active, prehydrated, Instant::now());
        if !merge.rules_changed || !active_covers_exact_hostname_policy(&active, &hostname_policy) {
            let _ = mediation.routing.rollback();
            return Err(DnsMediationError::new(
                "dns_block_prehydration_failed",
                "DNS-mediated block lifecycle did not materialize every required exact hostname",
            ));
        }
        let allowances =
            effective_allowances_with_materializations(&plan.runtime_static_policy, &active);
        if allowances.len() > MAX_EXPANDED_RULES {
            let _ = mediation.routing.rollback();
            return Err(DnsMediationError::new(
                "dns_block_prehydration_failed",
                "DNS-mediated policy exceeded the fixed effective-rule bound before activation",
            ));
        }
        let ruleset = render_dns_mediated_ruleset_for_cloud(Mode::Block, &allowances, cloud);
        let ruleset_hash = sha256_hex(ruleset.as_bytes());
        let expected_state =
            expected_dns_mediated_owned_state_for_cloud(Mode::Block, &allowances, cloud);
        let initial_health = mediation.resident_health();
        let mut evidence = initial_dns_block_evidence(
            plan,
            &active,
            false,
            ruleset_hash.clone(),
            scope,
            initial_health.clone(),
            HostedStartup::observed(&mediation.routing.executables),
        );
        if let Err(error) = runtime.write_state_exclusive(&DnsMediatedBlockState {
            cloud: plan.cloud,
            runtime_evidence_schema_version: RUNTIME_EVIDENCE_SCHEMA_VERSION,
            status: scope.evidence_status(),
            mode: Mode::Block,
            allow_github_artifacts: plan.allow_github_artifacts,
            hosted_egress_active: evidence.hosted_egress_active,
            additional_unix_sockets: evidence.additional_unix_sockets,
            profile_realization_id: DNS_MEDIATED_PROFILE_REALIZATION_ID,
            platform_profile_id: GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
            policy_hash_schema_version: plan.policy_hash_schema_version,
            policy_hash: &plan.policy_hash,
            base_ruleset_hash: &plan.ruleset_hash,
            ruleset_hash: &ruleset_hash,
            planned_owned_state: &expected_state,
            readiness_status: "not_emitted",
            resident_health: &initial_health,
        }) {
            let _ = mediation.routing.rollback();
            return Err(runtime_error(error));
        }
        if let Err(error) = runtime.replace_report(&evidence) {
            let _ = mediation.routing.rollback();
            return Err(runtime_error(error));
        }

        let executables = Arc::clone(&mediation.routing.executables);
        let mut backend = NativeNftBackend::new(SystemNftExecutor::host(executables));
        let reader = match NflogReader::bind(Mode::Block) {
            Ok(reader) => reader,
            Err(error) => {
                let _ = mediation.routing.rollback();
                return Err(DnsMediationError::new(error.code, error.message));
            }
        };
        let setup_result = (|| {
            lockdown
                .verify_supported_host()
                .map_err(startup_lockdown_error)?;
            lockdown
                .verify_sudo_available()
                .map_err(startup_lockdown_error)?;
            if scope.lockdown_posture() == LockdownPosture::UnsafePreserve {
                lockdown
                    .verify_containers_available()
                    .map_err(startup_lockdown_error)?;
            }
            backend.preflight(&ruleset).map_err(backend_error)?;
            backend.apply_provisional(&ruleset).map_err(backend_error)?;
            evidence.network_application_status = "applied";
            backend
                .verify_owned_state(&expected_state)
                .map_err(backend_error)?;
            evidence.network_verification_status = "verified";
            match scope.lockdown_posture() {
                LockdownPosture::StandardBlock => {
                    lockdown.disable_sudo().map_err(startup_lockdown_error)?;
                    lockdown
                        .disable_containers()
                        .map_err(startup_lockdown_error)?;
                    lockdown
                        .verify_sudo_disabled()
                        .map_err(startup_lockdown_error)?;
                    lockdown
                        .verify_containers_disabled()
                        .map_err(startup_lockdown_error)?;
                    evidence.sudo_status = "disabled_verified";
                    evidence.container_status = "disabled_verified";
                }
                LockdownPosture::UnsafePreserve => {
                    lockdown.disable_sudo().map_err(startup_lockdown_error)?;
                    lockdown
                        .verify_sudo_disabled()
                        .map_err(startup_lockdown_error)?;
                    lockdown
                        .verify_containers_available()
                        .map_err(startup_lockdown_error)?;
                    evidence.sudo_status = "disabled_verified";
                    evidence.container_status = "preserved_unsafe";
                }
                LockdownPosture::Audit => unreachable!("block sessions cannot use audit posture"),
            }
            establish_local_control_baseline(
                &mediation,
                scope.lockdown_posture(),
                initial_local_control,
                &lockdown,
            )
        })();
        let mut local_control_baseline = match setup_result {
            Ok(baseline) => baseline,
            Err(error) => {
                evidence.setup_status = "failed_pre_ready";
                evidence.rollback_status =
                    rollback_dns_block_setup(&mut backend, &mut lockdown, &mut mediation);
                let _ = runtime.replace_report(&evidence);
                return Err(error);
            }
        };
        if let Some(failure) = mediation.drain_worker_failures().into_iter().next() {
            evidence.setup_status = "failed_pre_ready";
            evidence.rollback_status =
                rollback_dns_block_setup(&mut backend, &mut lockdown, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(DnsMediationError::new(failure.code, failure.message));
        }
        if !mediation.workers_healthy() {
            evidence.setup_status = "failed_pre_ready";
            evidence.rollback_status =
                rollback_dns_block_setup(&mut backend, &mut lockdown, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(DnsMediationError::new(
                "resident_worker_unhealthy",
                "required resident DNS workers were not healthy before readiness",
            ));
        }
        if let Err(error) = runtime.verify_evidence_persistence(false) {
            evidence.setup_status = "failed_pre_ready";
            evidence.rollback_status =
                rollback_dns_block_setup(&mut backend, &mut lockdown, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(runtime_error(error));
        }
        evidence.resident_health = match lockdown
            .verify_socket_seals()
            .map_err(startup_lockdown_error)
            .and_then(|()| mediation.verify_before_readiness(&mut local_control_baseline))
        {
            Ok(health) => health,
            Err(error) => {
                evidence.setup_status = "failed_pre_ready";
                evidence.rollback_status =
                    rollback_dns_block_setup(&mut backend, &mut lockdown, &mut mediation);
                let _ = runtime.replace_report(&evidence);
                return Err(error);
            }
        };
        evidence.setup_status = scope.resident_status();
        evidence.readiness_status = scope.ready_status();
        let ready = DnsMediatedBlockReady {
            cloud: plan.cloud,
            runtime_evidence_schema_version: RUNTIME_EVIDENCE_SCHEMA_VERSION,
            status: scope.ready_status(),
            mode: Mode::Block,
            allow_github_artifacts: plan.allow_github_artifacts,
            hosted_egress_active: evidence.hosted_egress_active,
            additional_unix_sockets: evidence.additional_unix_sockets,
            profile_realization_id: DNS_MEDIATED_PROFILE_REALIZATION_ID,
            platform_profile_id: GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
            policy_hash_schema_version: plan.policy_hash_schema_version,
            policy_hash: &plan.policy_hash,
            base_ruleset_hash: &plan.ruleset_hash,
            ruleset_hash: &ruleset_hash,
            resident_health: &evidence.resident_health,
            protection_available: evidence.protection_available,
            limitations: &evidence.limitations,
        };
        if let Err(error) = runtime.publish_readiness(&evidence, &ready) {
            evidence.setup_status = "failed_pre_ready";
            evidence.readiness_status = "not_emitted";
            evidence.rollback_status =
                rollback_dns_block_setup(&mut backend, &mut lockdown, &mut mediation);
            let _ = runtime.replace_report(&evidence);
            return Err(runtime_error(error));
        }
        mediation.routing.provisional.committed = true;
        lockdown.commit_no_restore();
        mediation.arm_verifier(
            lockdown,
            local_control_baseline,
            scope.lockdown_posture(),
            None,
        );
        let dns_work = BlockDnsWork {
            materialization_requests,
            pending_request: None,
            refresh: mediation
                .hostname_refresh
                .take()
                .expect("block mode supervises hostname refresh"),
            next_refresh: hostname_refresh_schedule(&hostname_policy, &active, Instant::now()),
        };
        Ok(Self {
            _mediation: mediation,
            dns_work,
            backend,
            reader,
            runtime,
            base_allowances: plan.runtime_static_policy.clone(),
            active,
            expected_state,
            evidence,
            findings: FindingCollection::empty(),
        })
    }

    fn poll_once(&mut self, finding_timeout: Duration) -> Result<bool, DnsMediationError> {
        let mut changed = false;
        for failure in self._mediation.drain_worker_failures() {
            let _worker = failure.worker;
            self.record_critical(failure.code, failure.message);
            changed = true;
        }
        if self._mediation.recorder.take_report_write_failure() {
            self.record_critical(
                "dns_block_evidence_write_failed",
                "DNS-mediated block evidence could not be persisted after readiness",
            );
            changed = true;
        }
        if apply_attribution_results(&self._mediation, &mut self.findings) {
            changed = true;
        }
        let mut finding_received = false;
        let reader = &self.reader;
        let mediation = &self._mediation;
        let findings = &mut self.findings;
        let more_findings_pending = match drain_connection_events(
            finding_timeout,
            &mut |timeout| reader.next_event(timeout).map_err(|_| ()),
            &mut |event| {
                record_connection_event(mediation, findings, event);
                finding_received = true;
            },
        ) {
            Ok(ConnectionEventDrain::Exhausted) => false,
            Ok(ConnectionEventDrain::Pending) => true,
            Err(_) => {
                self.record_critical(
                    "dns_block_nflog_failure",
                    "DNS-mediated block NFLOG collection failed after readiness",
                );
                changed = true;
                false
            }
        };
        let attribution_changed = apply_attribution_results(&self._mediation, &mut self.findings);
        if finding_received || attribution_changed {
            changed = true;
        }

        let cloud = self._mediation.pin.cloud;
        let mut root_refresh_error = None;
        let mut refresh_materializations = BTreeSet::new();
        let (requests, refresh) = self.dns_work.poll(Instant::now());
        let refresh_hostname = refresh.map(|(hostname, refresh)| {
            match refresh {
                Ok(materializations)
                    if !cloud_materializations_allowed(cloud, &materializations) =>
                {
                    root_refresh_error = Some(PrehydrationError::Fatal(reserved_answer_error()));
                }
                Ok(materializations) => refresh_materializations.extend(materializations),
                Err(error) => {
                    if matches!(error, PrehydrationError::Transient(_)) {
                        self.evidence.hostname_refresh_warnings =
                            self.evidence.hostname_refresh_warnings.saturating_add(1);
                        self._mediation.recorder.record_hostname_refresh_warning();
                    }
                    root_refresh_error = Some(error);
                }
            };
            changed = true;
            hostname
        });

        let refresh_attempted = !refresh_materializations.is_empty();
        let batch_started = Instant::now();
        let mut authorizations = self
            ._mediation
            .recorder
            .cname_authorizations
            .lock()
            .expect("DNS CNAME authorization lock poisoned");
        let transaction_now = Instant::now();
        let (
            proposed_authorizations,
            materializations,
            mut accepted_requests,
            rejected_requests,
            materialization_capacity_rejected,
        ) = stage_materialization_transactions(
            &authorizations,
            &self._mediation.recorder.hostname_policy,
            refresh_materializations,
            requests,
            transaction_now,
        );
        let accepted_request_count = accepted_requests.len();
        let rejected_request_count = rejected_requests.len();
        let batch_has_work = !materializations.is_empty();
        let (candidate, materialization_bound_exceeded) = bounded_materialization_candidate(
            &self.active,
            &self.base_allowances,
            materializations,
        );
        let MaterializationCandidate {
            active,
            allowances,
            merge,
        } = candidate;
        let transaction_requires_verification = materialization_candidate_requires_verification(
            accepted_request_count,
            materialization_bound_exceeded,
            &merge,
        );
        let verification_succeeded = if transaction_requires_verification {
            let expected =
                expected_dns_mediated_owned_state_for_cloud(Mode::Block, &allowances, cloud);
            let verified = self
                .backend
                .verify_or_replace_owned_state(&self.expected_state, &expected, || {
                    render_dns_mediated_replacement_ruleset_for_cloud(
                        Mode::Block,
                        &allowances,
                        cloud,
                    )
                })
                .is_ok();
            if verified {
                let ruleset =
                    render_dns_mediated_ruleset_for_cloud(Mode::Block, &allowances, cloud);
                self.evidence.ruleset_hash = sha256_hex(ruleset.as_bytes());
                self.expected_state = expected;
                self.evidence.network_verification_status = "verified";
            }
            verified
        } else {
            true
        };
        let update_result = publish_verified_materialization_transaction(
            verification_succeeded,
            materialization_bound_exceeded,
            &mut authorizations,
            &mut self.active,
            proposed_authorizations,
            active,
        );
        // Snapshot both grants at commit. Completion only wakes the DNS worker;
        // the owner never waits for that worker to write to the client.
        if update_result.is_ok() {
            complete_materialization_requests(accepted_requests.drain(..), |request| {
                self.dns_work.observe_committed_answer(
                    request,
                    &authorizations,
                    &self.active,
                    Instant::now(),
                )
            });
        }
        drop(authorizations);
        if let Some(hostname) = refresh_hostname {
            self.dns_work.schedule_after_refresh(
                hostname,
                &self._mediation.recorder.hostname_policy,
                &self.active,
                root_refresh_error.is_some(),
                Instant::now(),
            );
        }

        if rejected_request_count > 0 {
            for (_, reason) in &rejected_requests {
                self._mediation
                    .recorder
                    .record_materialization_rejection(*reason);
            }
            changed = true;
        }
        if materialization_capacity_rejected || materialization_bound_exceeded {
            self.evidence.materializations_truncated = true;
        }
        if let Err(reason) = update_result {
            for _ in 0..accepted_request_count {
                self._mediation
                    .recorder
                    .record_materialization_rejection(reason);
            }
            if refresh_attempted {
                self.evidence.hostname_refresh_warnings =
                    self.evidence.hostname_refresh_warnings.saturating_add(1);
                self._mediation.recorder.record_hostname_refresh_warning();
            }
            if reason == MaterializationRejectionReason::FirewallUpdateFailed {
                self.evidence.network_verification_status = "critical_dynamic_update_failed";
                self.record_critical(
                    "dns_block_dynamic_update_failed",
                    "approved DNS-derived owned nftables replacement failed after readiness",
                );
            }
        }
        if batch_has_work {
            self._mediation
                .recorder
                .record_materialization_batch(batch_started.elapsed());
        }
        if verification_succeeded && (merge.metadata_changed || merge.rules_changed) {
            self.evidence.materialized_allowances = report_materializations(&self.active);
            self.evidence.expired_materializations = self
                .evidence
                .expired_materializations
                .saturating_add(merge.expired);
        }
        complete_materialization_requests(
            accepted_requests
                .into_iter()
                .chain(rejected_requests.into_iter().map(|(request, _)| request)),
            |_| None,
        );
        if batch_has_work || merge.rules_changed || merge.metadata_changed {
            changed = true;
        }
        if let Some((code, message)) = root_refresh_critical_finding(
            root_refresh_error.as_ref(),
            &self.active,
            &self._mediation.recorder.hostname_policy,
        ) {
            self.evidence.network_verification_status = "critical_dynamic_update_failed";
            self.record_critical(code, message);
            changed = true;
        }

        let tick = self._mediation.verifier.poll(Instant::now());
        let verification_due = tick.due || tick.finished;
        for failure in tick.failures {
            let (code, message) = failure.record(
                self._mediation.recorder.scope.lockdown_posture(),
                &mut self.evidence.sudo_status,
                &mut self.evidence.container_status,
                &mut self.evidence.first_failed_local_control_scan,
            );
            self.record_critical(code, message);
            changed = true;
        }
        if verification_due {
            let mut verification_succeeded = true;
            if let Err(error) = self._mediation.pin.verify() {
                verification_succeeded = false;
                self.record_critical(
                    error.code,
                    "the trusted cloud identity changed or could not be reverified",
                );
            }
            if self._mediation.routing.verify_routes().is_err() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_block_routing_drift",
                    "DNS-mediated direct-query routing drifted after readiness",
                );
            }
            if self
                .backend
                .verify_owned_state(&self.expected_state)
                .is_err()
            {
                verification_succeeded = false;
                self.evidence.network_verification_status = "critical_drift";
                self.record_critical(
                    "dns_block_network_drift",
                    "DNS-mediated owned nftables state drifted after readiness",
                );
            }
            if !self._mediation.workers_healthy() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_block_worker_unhealthy",
                    "required resident DNS worker health could not be verified after readiness",
                );
            }
            if self.runtime.verify_evidence_persistence(true).is_err() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_block_evidence_persistence_failed",
                    "resident block evidence files could not be verified after readiness",
                );
            }
            if self._mediation.recorder.refresh_report().is_err() {
                verification_succeeded = false;
                self.record_critical(
                    "dns_block_evidence_write_failed",
                    "DNS-mediated block evidence could not be refreshed during resident verification",
                );
            }
            let now = Instant::now();
            if tick.finished && verification_succeeded && self.evidence.critical_findings.is_empty()
            {
                if !self._mediation.verifier.confirm(now) {
                    self.record_critical(
                        "resident_verification_timeout",
                        "host verification missed the resident health deadline",
                    );
                } else {
                    self.evidence.resident_health = self._mediation.mark_verification_successful();
                }
                if self._mediation.recorder.refresh_report().is_err() {
                    self.record_critical(
                        "dns_block_evidence_write_failed",
                        "DNS-mediated block evidence could not persist the resident verification heartbeat",
                    );
                }
            }
            changed = true;
        }
        if changed {
            self.evidence.findings = self.findings.retained.clone();
            self.evidence.findings_truncated = self.findings.truncated;
            self.evidence.counters.sampled_violations = self.findings.sampled_total;
            self.evidence.counters.total_violations =
                self.backend.total_violation_packets().unwrap_or_else(|_| {
                    self.record_critical(
                        "dns_block_counter_read_failed",
                        "DNS-mediated violation counter could not be read after readiness",
                    );
                    self.evidence.counters.total_violations
                });
            if self.runtime.replace_report(&self.evidence).is_err() {
                self.record_critical(
                    "dns_block_report_write_failed",
                    "resident block report could not be persisted after readiness",
                );
                let _ = self.runtime.replace_report(&self.evidence);
            }
        }
        Ok(more_findings_pending)
    }

    fn record_critical(&mut self, code: &'static str, message: &'static str) {
        self._mediation.mark_resident_critical();
        self.evidence.resident_health = self._mediation.resident_health();
        self.evidence.first_socket_failure = self
            ._mediation
            .routing
            .executables
            .socket_failure
            .get()
            .copied();
        if self.evidence.critical_findings.len() == MAX_CRITICAL_FINDINGS {
            self.evidence.critical_findings_truncated = true;
            return;
        }
        self.evidence.critical_findings.push(CriticalFinding {
            timestamp: bounded_timestamp_now(),
            code,
            message,
        });
    }
}

pub fn run_protected_service(config: &Path) -> Result<(), DnsMediationError> {
    require_production_root_process()
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let executables = TrustedExecutableSet::capture_reviewed_hosted()
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let runtime = ProductionRuntimeStore::open(config).map_err(runtime_error)?;
    validate_production_service_context(&runtime.invocation_id, &executables)
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let normalized = parse_and_normalize(&runtime.read_config_bounded().map_err(runtime_error)?)
        .map_err(config_error)?;
    if normalized.invocation_id != runtime.invocation_id {
        return Err(DnsMediationError::new(
            "unsafe_runtime_config",
            "trusted launcher configuration invocation identifier must match its runtime directory",
        ));
    }
    let pin = CloudPin::capture()?;
    let plan = build_activation_plan_for_cloud(normalized, pin.cloud).map_err(config_error)?;
    if plan.platform_profile.id != GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID
        || plan
            .platform_profile
            .dns_mediated_compatibility
            .as_ref()
            .is_none_or(|profile| {
                !reviewed_github_hosted_workflow_bootstrap_dns_mediation_plan_for_cloud(
                    profile, pin.cloud,
                )
            })
    {
        return Err(DnsMediationError::new(
            "protected_run_policy_not_activated",
            "protected run accepts only reviewed block or audit modes with the hosted workflow-bootstrap profile",
        ));
    }
    with_verified_host(
        executables,
        pin,
        plan.assurance_status == AssuranceStatus::AuditObservationOnly,
        |host| run_verified_service(runtime, plan, host),
    )
}

struct VerifiedHost {
    pin: CloudPin,
    executables: Arc<TrustedExecutableSet>,
    lockdown: SystemLockdownControl,
    initial_local_control: LocalControlSnapshot,
}

// All callers have validated their service context. Retain the original
// executable pins for cleanup even if a provisional guard fails to install.
fn with_verified_host<T>(
    mut executables: TrustedExecutableSet,
    pin: CloudPin,
    audit: bool,
    run: impl FnOnce(VerifiedHost) -> Result<T, DnsMediationError>,
) -> Result<T, DnsMediationError> {
    if executables.supports_hosted_egress() {
        executables.additional = Some(crate::local_control::AdditionalSockets::default());
        executables
            .pin_hosted_acl_verifier()
            .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    }
    if pin.cloud == Cloud::Azure && executables.supports_hosted_egress() {
        crate::local_control::HostedEgress::capture(&executables).map_err(|()| {
            DnsMediationError::new(
                "hosted_egress_unverified",
                "could not verify the hosted networking service pair",
            )
        })?;
    }
    let executables = Arc::new(executables);
    let result = verify_host(Arc::clone(&executables), pin, audit).and_then(run);
    if let Some(hosted) = executables.hosted_egress.get()
        && hosted.rollback_if_provisional(&executables).is_err()
    {
        return Err(DnsMediationError::new(
            "hosted_egress_guard_unverified",
            "could not verify provisional hosted directory cleanup",
        ));
    }
    result
}

fn verify_host(
    executables: Arc<TrustedExecutableSet>,
    pin: CloudPin,
    audit: bool,
) -> Result<VerifiedHost, DnsMediationError> {
    if let Some(hosted) = executables.hosted_egress.get() {
        hosted
            .install_guards(&executables, audit)
            .map_err(|code| DnsMediationError::new(code, "could not verify hosted isolation"))?;
    }
    let mut lockdown = SystemLockdownControl::new(Arc::clone(&executables));
    lockdown
        .verify_supported_host_at(StartupCheck::InitialHost)
        .map_err(startup_lockdown_error)?;
    let initial_local_control = verify_pre_activation_local_control(&executables, &mut lockdown)?;
    if let Some(hosted) = executables.hosted_egress.get() {
        hosted.test_relay(&executables).map_err(|()| {
            DnsMediationError::new(
                "hosted_challenge_failed",
                "could not confirm the hosted listener policy",
            )
        })?;
    }

    Ok(VerifiedHost {
        pin,
        executables,
        lockdown,
        initial_local_control,
    })
}

fn run_verified_service(
    runtime: ProductionRuntimeStore,
    plan: PlanData,
    host: VerifiedHost,
) -> Result<(), DnsMediationError> {
    let VerifiedHost {
        pin,
        executables,
        lockdown,
        initial_local_control,
    } = host;
    let hostname_policy = plan.runtime_hostname_policy.clone();
    match (plan.assurance_status, plan.container_policy) {
        (AssuranceStatus::AuditObservationOnly, None) => {
            let mediation = DnsMediationSession::establish(
                runtime.directory(),
                pin,
                executables,
                &lockdown,
                DnsEvidenceScope::ProtectedHostAudit,
                hostname_policy.clone(),
                None,
            )?;
            let mut session = DnsMediatedAuditSession::establish(
                runtime,
                mediation,
                lockdown,
                &plan,
                &initial_local_control,
            )?;
            loop {
                session.poll_once(RESIDENT_IDLE_INTERVAL)?;
            }
        }
        (AssuranceStatus::PlannedBlockContainment, Some(ContainerPolicy::Disable))
        | (
            AssuranceStatus::PlannedBlockDegradedContainerAccess,
            Some(ContainerPolicy::UnsafePreserve),
        ) => {
            let scope = match plan.assurance_status {
                AssuranceStatus::PlannedBlockContainment => {
                    DnsBlockRuntimeScope::ProductionStandardBlock
                }
                AssuranceStatus::PlannedBlockDegradedContainerAccess => {
                    DnsBlockRuntimeScope::ProductionUnsafePreserve
                }
                AssuranceStatus::AuditObservationOnly => unreachable!("block match excludes audit"),
            };
            let (materialization_submitter, materialization_requests) =
                materialization_request_channel();
            let mediation = DnsMediationSession::establish(
                runtime.directory(),
                pin,
                executables,
                &lockdown,
                scope.dns_scope(),
                hostname_policy.clone(),
                Some(materialization_submitter),
            )?;
            let mut session = DnsMediatedBlockSession::establish(
                runtime,
                mediation,
                lockdown,
                materialization_requests,
                &plan,
                scope,
                &initial_local_control,
            )?;
            loop {
                if !session.poll_once(Duration::ZERO)? {
                    session
                        .dns_work
                        .wait_for_materialization(RESIDENT_IDLE_INTERVAL);
                }
            }
        }
        _ => Err(DnsMediationError::new(
            "protected_run_policy_not_activated",
            "protected run accepts only reviewed block or audit modes with the hosted workflow-bootstrap profile",
        )),
    }
}

pub(crate) fn establish_lockdown_test(
    executables: TrustedExecutableSet,
    runtime_root: &Path,
    invocation_id: &str,
    posture: LockdownPosture,
    inject_pre_ready_failure: bool,
) -> Result<crate::lockdown::LockdownEvidence, DnsMediationError> {
    use crate::lockdown::{LockdownError, LockdownSession};

    with_verified_host(
        executables,
        CloudPin::capture()?,
        posture == LockdownPosture::Audit,
        |host| {
            let runtime =
                TestRuntimeStore::create(runtime_root, invocation_id).map_err(runtime_error)?;
            LockdownSession::establish_checked_test_only(
                runtime,
                posture,
                host.lockdown,
                inject_pre_ready_failure,
                || {
                    host.pin
                        .verify()
                        .map_err(|error| LockdownError::new(error.code, error.message))?;
                    if let Some(guard) = host.executables.hosted_egress.get()
                        && !guard.verify(&host.executables)
                    {
                        return Err(LockdownError::new(
                            "hosted_egress_guard_unverified",
                            "could not reverify hosted isolation",
                        ));
                    }
                    Ok(())
                },
            )
            .map(|session| session.evidence)
            .map_err(startup_lockdown_error)
        },
    )
}

pub fn run_selected_profile_runtime_test_service(
    unit_name: &str,
    runtime_root: &Path,
    config: crate::config::NormalizedConfig,
    inject_worker_failure: bool,
) -> Result<(), DnsMediationError> {
    let executables = TrustedExecutableSet::capture_reviewed_hosted()
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    validate_test_service_context(unit_name, &executables)
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let pin = CloudPin::capture()?;
    let plan = &build_activation_plan_for_cloud(config, pin.cloud).map_err(config_error)?;
    if plan.selected_mode != Mode::Block
        || plan.assurance_status != AssuranceStatus::PlannedBlockContainment
        || plan.platform_profile.id != GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID
        || plan
            .platform_profile
            .dns_mediated_compatibility
            .as_ref()
            .is_none_or(|profile| {
                !reviewed_github_hosted_workflow_bootstrap_dns_mediation_plan_for_cloud(
                    profile, pin.cloud,
                )
            })
        || !plan.requested_policy.is_empty()
    {
        return Err(DnsMediationError::new(
            "invalid_selected_profile_runtime_policy",
            "DNS-mediated block evidence accepts only standard block with the reviewed hosted workflow-bootstrap profile and no user allowlist entries",
        ));
    }
    let mut session = with_verified_host(executables, pin, false, |host| {
        let VerifiedHost {
            pin,
            executables,
            lockdown,
            initial_local_control,
        } = host;
        let runtime =
            TestRuntimeStore::create(runtime_root, &plan.invocation_id).map_err(runtime_error)?;
        let (materialization_submitter, materialization_requests) =
            materialization_request_channel();
        let mediation = DnsMediationSession::establish(
            &runtime.directory,
            pin,
            executables,
            &lockdown,
            DnsBlockRuntimeScope::TestEvidence.dns_scope(),
            plan.runtime_hostname_policy.clone(),
            Some(materialization_submitter),
        )?;
        DnsMediatedBlockSession::establish(
            runtime,
            mediation,
            lockdown,
            materialization_requests,
            plan,
            DnsBlockRuntimeScope::TestEvidence,
            &initial_local_control,
        )
    })?;
    if inject_worker_failure {
        let failure = session._mediation.inject_test_worker_failure();
        session.record_critical(failure.code, failure.message);
        let _ = session.runtime.replace_report(&session.evidence);
    }
    loop {
        if !session.poll_once(Duration::ZERO)? {
            session
                .dns_work
                .wait_for_materialization(RESIDENT_IDLE_INTERVAL);
        }
    }
}

struct HostedStartup {
    active: bool,
    additional_unix_sockets: bool,
    listener_retried: bool,
}

impl HostedStartup {
    fn observed(tools: &TrustedExecutableSet) -> Self {
        Self {
            active: tools.hosted_egress_active(),
            additional_unix_sockets: tools
                .additional
                .as_ref()
                .is_some_and(|guard| guard.files().next().is_some()),
            listener_retried: tools
                .hosted_egress
                .get()
                .is_some_and(|guard| guard.listener_retried()),
        }
    }
}

fn initial_dns_block_evidence(
    plan: &PlanData,
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    materializations_truncated: bool,
    ruleset_hash: String,
    scope: DnsBlockRuntimeScope,
    resident_health: ResidentHealth,
    hosted: HostedStartup,
) -> DnsMediatedBlockEvidence {
    let limitations = scope.limitations(
        plan.cloud,
        plan.runtime_hostname_policy.allow_dynamic_githubapp_suffix,
        plan.runtime_hostname_policy.has_user_wildcards(),
        plan.allow_github_artifacts,
    );
    DnsMediatedBlockEvidence {
        cloud: plan.cloud,
        runtime_evidence_schema_version: RUNTIME_EVIDENCE_SCHEMA_VERSION,
        status: scope.evidence_status(),
        mode: Mode::Block,
        allow_github_artifacts: plan.allow_github_artifacts,
        hosted_egress_active: hosted.active,
        additional_unix_sockets: hosted.additional_unix_sockets,
        hosted_listener_retried: hosted.listener_retried,
        profile_realization_id: DNS_MEDIATED_PROFILE_REALIZATION_ID,
        platform_profile_id: GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
        policy_hash_schema_version: plan.policy_hash_schema_version,
        policy_hash: plan.policy_hash.clone(),
        base_ruleset_hash: plan.ruleset_hash.clone(),
        bootstrap_hostnames: plan.runtime_hostname_policy.platform_hostnames(),
        hostname_policy: plan.runtime_hostname_policy.clone(),
        setup_status: "setting_up",
        network_application_status: "not_applied",
        network_verification_status: "not_verified",
        sudo_status: "not_checked",
        container_status: "not_checked",
        readiness_status: "not_emitted",
        rollback_status: "not_required",
        ruleset_hash,
        dns_upstream_policy: "root_resident_mediator_only_udp_53",
        materialization_status: "bounded_ttl_exact_host_user_wildcard_and_cname_transport_policy",
        materialized_allowances: report_materializations(active),
        materializations_truncated,
        expired_materializations: 0,
        hostname_refresh_warnings: 0,
        counters: NetworkEvidenceCounters {
            total_violations: 0,
            sampled_violations: 0,
        },
        findings: Vec::new(),
        findings_truncated: false,
        critical_findings: Vec::new(),
        critical_findings_truncated: false,
        first_failed_local_control_scan: None,
        first_socket_failure: None,
        resident_health,
        protection_available: scope.dns_scope().protection_available(),
        limitations,
    }
}

fn initial_dns_audit_evidence(
    plan: &PlanData,
    ruleset_hash: String,
    resident_health: ResidentHealth,
    hosted: HostedStartup,
) -> DnsMediatedAuditEvidence {
    let limitations =
        protected_audit_limitations(plan.runtime_hostname_policy.has_user_wildcards());
    DnsMediatedAuditEvidence {
        cloud: plan.cloud,
        runtime_evidence_schema_version: RUNTIME_EVIDENCE_SCHEMA_VERSION,
        status: PROTECTED_AUDIT_STATUS,
        mode: Mode::Audit,
        allow_github_artifacts: plan.allow_github_artifacts,
        hosted_egress_active: hosted.active,
        additional_unix_sockets: hosted.additional_unix_sockets,
        hosted_listener_retried: hosted.listener_retried,
        profile_realization_id: DNS_MEDIATED_PROFILE_REALIZATION_ID,
        platform_profile_id: GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
        policy_hash_schema_version: plan.policy_hash_schema_version,
        policy_hash: plan.policy_hash.clone(),
        base_ruleset_hash: plan.ruleset_hash.clone(),
        ruleset_hash,
        setup_status: "setting_up",
        network_application_status: "not_applied",
        network_verification_status: "not_verified",
        sudo_status: "not_checked",
        container_status: "not_checked",
        readiness_status: "not_emitted",
        rollback_status: "not_required",
        counters: NetworkEvidenceCounters {
            total_violations: 0,
            sampled_violations: 0,
        },
        findings: Vec::new(),
        findings_truncated: false,
        critical_findings: Vec::new(),
        critical_findings_truncated: false,
        first_failed_local_control_scan: None,
        first_socket_failure: None,
        resident_health,
        protection_available: false,
        limitations,
    }
}

fn githubapp_profile_limitations(allow_dynamic_githubapp_suffix: bool) -> Vec<&'static str> {
    if allow_dynamic_githubapp_suffix {
        vec![
            "bounded_githubapp_suffix_dns_authorization_remains_an_egress_limitation",
            "githubapp_suffix_authorizations_are_limited_to_8_unique_single_label_names",
        ]
    } else {
        vec!["dynamic_githubapp_suffix_authorization_disabled"]
    }
}

fn user_wildcard_limitations(has_user_wildcards: bool) -> Vec<&'static str> {
    if has_user_wildcards {
        vec![
            "bounded_user_wildcard_dns_authorization_remains_an_egress_limitation",
            "configured_user_wildcard_dns_names_and_transports_remain_egress_and_data_channels",
            "user_wildcard_authorizations_are_limited_to_8_unique_names_and_two_exact_prefix_label_shapes",
        ]
    } else {
        Vec::new()
    }
}

fn github_artifact_compatibility_limitations(allow_github_artifacts: bool) -> Vec<&'static str> {
    if allow_github_artifacts {
        vec![
            "github_artifact_compatibility_explicitly_enabled",
            "runner_owned_workflow_processes_can_authorize_bounded_results_storage",
            "github_artifact_uploads_remain_an_intentional_data_egress_channel",
        ]
    } else {
        Vec::new()
    }
}

fn dns_block_test_limitations(allow_dynamic_githubapp_suffix: bool) -> Vec<&'static str> {
    let mut limitations = vec![
        "selected_profile_runtime_test_only_no_public_activation",
        "test_only_evidence_path_does_not_activate_default_planning_descriptor",
        "bounded_actions_suffix_dns_authorization_remains_an_egress_limitation",
        "actions_suffix_authorizations_are_limited_to_8_unique_names_and_two_prefix_labels",
        "block_dns_queries_are_canonicalized_before_upstream_forwarding",
        "dns_query_timing_and_count_remain_egress_limitations",
        "post_ready_codeload_traffic_is_not_authorized",
        "runner_authorized_results_storage_accounts_remain_egress_channels",
        "static_results_storage_compatibility_account_remains_an_egress_channel",
        "results_storage_authorization_is_limited_to_four_runner_requested_accounts",
        "later_workflow_code_can_reach_authorized_results_storage_addresses",
        "cname_descendants_are_bounded_ttl_derived_authorizations",
        "dns_cname_descendants_may_delegate_to_external_dns_operator_names",
        "required_bootstrap_roots_prehydrated_before_ready_with_fixed_max_ttl",
        "bootstrap_roots_refresh_every_5_seconds",
        "https_materialization_expiry_includes_30_second_refresh_overlap",
        "approved_workflow_bootstrap_https_destinations_remain_egress_channels",
        "resolved_workflow_bootstrap_ip_addresses_may_serve_additional_destinations",
        "root_resident_dns_upstream_channel_remains_an_egress_limitation",
        "dynamic_owned_table_replacement_resets_network_counters",
        "local_process_attribution_is_bounded_best_effort_and_not_telemetry",
        "process_arguments_full_paths_and_environment_are_not_retained",
        "socket_ownership_races_may_produce_ambiguous_or_missing_attribution",
    ];
    limitations.extend(githubapp_profile_limitations(
        allow_dynamic_githubapp_suffix,
    ));
    limitations
}

fn protected_audit_limitations(has_user_wildcards: bool) -> Vec<&'static str> {
    let mut limitations = vec![
        "audit_observation_only_no_containment_claim",
        "audit_installs_owned_non_blocking_nftables_observation_rules",
        "audit_routes_host_dns_directly_and_docker_dns_separately_through_local_root_resident_mediator",
        "audit_forwards_dns_while_simulating_name_authorization",
        "audit_preserves_passwordless_sudo_and_container_control",
        "later_workflow_code_retains_arbitrary_egress_in_audit_mode",
        "packet_prefixes_transiently_inspected_in_memory_not_serialized",
        "local_process_attribution_is_bounded_best_effort_and_not_telemetry",
        "process_arguments_full_paths_and_environment_are_not_retained",
        "socket_ownership_races_may_produce_ambiguous_or_missing_attribution",
        "remote_reporting_not_implemented",
    ];
    limitations.extend(user_wildcard_limitations(has_user_wildcards));
    limitations
}

fn protected_block_limitations(allow_dynamic_githubapp_suffix: bool) -> Vec<&'static str> {
    protected_block_shared_limitations(allow_dynamic_githubapp_suffix)
}

fn protected_degraded_block_limitations(allow_dynamic_githubapp_suffix: bool) -> Vec<&'static str> {
    let mut limitations = protected_block_shared_limitations(allow_dynamic_githubapp_suffix);
    limitations.extend([
        "container_control_preserved_invalidates_containment",
        "container_control_remains_available_to_later_workflow_code",
    ]);
    limitations
}

fn protected_block_shared_limitations(allow_dynamic_githubapp_suffix: bool) -> Vec<&'static str> {
    let mut limitations = vec![
        "bounded_actions_suffix_dns_authorization_remains_an_egress_limitation",
        "actions_suffix_authorizations_are_limited_to_8_unique_names_and_two_prefix_labels",
        "block_dns_queries_are_canonicalized_before_upstream_forwarding",
        "dns_query_timing_and_count_remain_egress_limitations",
        "post_ready_codeload_traffic_is_not_authorized",
        "runner_authorized_results_storage_accounts_remain_egress_channels",
        "static_results_storage_compatibility_account_remains_an_egress_channel",
        "results_storage_authorization_is_limited_to_four_runner_requested_accounts",
        "later_workflow_code_can_reach_authorized_results_storage_addresses",
        "cname_descendants_are_bounded_ttl_derived_authorizations",
        "dns_cname_descendants_may_delegate_to_external_dns_operator_names",
        "bootstrap_roots_refresh_every_5_seconds",
        "https_materialization_expiry_includes_30_second_refresh_overlap",
        "approved_workflow_bootstrap_https_destinations_remain_egress_channels",
        "resolved_workflow_bootstrap_ip_addresses_may_serve_additional_destinations",
        "root_resident_dns_upstream_channel_remains_an_egress_limitation",
        "dynamic_owned_table_replacement_resets_network_counters",
        "local_process_attribution_is_bounded_best_effort_and_not_telemetry",
        "process_arguments_full_paths_and_environment_are_not_retained",
        "socket_ownership_races_may_produce_ambiguous_or_missing_attribution",
    ];
    limitations.extend(githubapp_profile_limitations(
        allow_dynamic_githubapp_suffix,
    ));
    limitations
}

#[derive(Debug)]
enum PrehydrationQueryError {
    Transient,
    Fatal(DnsMediationError),
}

#[derive(Debug)]
enum PrehydrationError {
    Transient(DnsMediationError),
    Fatal(DnsMediationError),
}

impl PrehydrationError {
    fn into_dns_error(self) -> DnsMediationError {
        match self {
            Self::Transient(error) | Self::Fatal(error) => error,
        }
    }
}

const CLOUD_DNS_PROBE_HOST: &str = "results-receiver.actions.githubusercontent.com";

fn cloud_materializations_allowed(cloud: Cloud, items: &[PendingMaterialization]) -> bool {
    cloud != Cloud::Aws
        || items
            .iter()
            .all(|item| !crate::nft::is_aws_reserved_address(item.address))
}

fn reserved_answer_error() -> DnsMediationError {
    DnsMediationError::new(
        "dns_block_prehydration_failed",
        "DNS answer included a reserved platform service",
    )
}

// Refuse aliases to the pinned VM name even when the queried name belongs to the policy.
// Do this before bootstrap, refresh or an availability probe can trust an answer.
fn protect_local_name(
    packet: Vec<u8>,
    local_name: &str,
    name: &str,
    ty: u16,
) -> Result<Vec<u8>, PrehydrationQueryError> {
    if parse_complete_dns_response(&packet, name, ty)
        .is_some_and(|records| records.references(local_name))
    {
        return Err(PrehydrationQueryError::Fatal(reserved_answer_error()));
    }
    Ok(packet)
}

fn verify_cloud_dns(
    cloud: Cloud,
    policy: &RuntimeHostnamePolicy,
    local_name: &str,
) -> Result<(), DnsMediationError> {
    verify_cloud_dns_with(
        cloud,
        policy,
        |cloud, name, ty| {
            let packet = query_fixed_upstream_for_prehydration(cloud, name, ty)?;
            protect_local_name(packet, local_name, name, ty)
        },
        &mut std::io::stderr().lock(),
    )
}

// Test reachability using a required profile root before changing host DNS. An
// answer is evidence only. It never authorizes a name, address, or different cloud.
fn verify_cloud_dns_with(
    cloud: Cloud,
    policy: &RuntimeHostnamePolicy,
    mut query: impl FnMut(Cloud, &str, u16) -> Result<Vec<u8>, PrehydrationQueryError>,
    journal: &mut impl Write,
) -> Result<(), DnsMediationError> {
    let mut passed = false;
    for _ in 0..2 {
        let packet = match query(cloud, CLOUD_DNS_PROBE_HOST, 1) {
            Ok(packet) => packet,
            Err(PrehydrationQueryError::Transient) => continue,
            Err(PrehydrationQueryError::Fatal(_)) => break,
        };
        // A non-success RCODE or an unexpected opcode cannot prove DNS support.
        if packet.len() < 12 || packet[2] & 0x78 != 0 || packet[3] & 0x0f != 0 {
            break;
        }
        let Ok(items) = pending_materializations_from_bootstrap_response(
            CLOUD_DNS_PROBE_HOST,
            1,
            &packet,
            Instant::now(),
            policy,
        ) else {
            break;
        };
        if !cloud_materializations_allowed(cloud, &items) {
            break;
        }
        if !items.is_empty() {
            passed = true;
            break;
        }
    }
    let probe = if passed { "pass" } else { "unavailable" };
    let _ = writeln!(
        journal,
        "{}",
        serde_json::json!({"fence_cloud":{"cloud":cloud,"dns_probe":probe}})
    );
    if !passed {
        return Err(DnsMediationError::new(
            "cloud_dns_unavailable",
            "the reviewed cloud DNS upstream could not be verified",
        ));
    }
    Ok(())
}

fn prehydrate_exact_hostnames(
    hostname_policy: &RuntimeHostnamePolicy,
    cloud: Cloud,
    local_name: &str,
) -> Result<Vec<PendingMaterialization>, PrehydrationError> {
    prehydrate_exact_hostnames_with_query(
        hostname_policy,
        Instant::now() + STARTUP_PREHYDRATION_TIMEOUT,
        &|hostname, query_type, timeout, cancellation| {
            let packet = query_fixed_upstream_for_prehydration_with_timeout_and_cancellation(
                cloud,
                hostname,
                query_type,
                timeout,
                Some(cancellation),
            )?;
            protect_local_name(packet, local_name, hostname, query_type)
        },
    )
}

fn prehydrate_exact_hostnames_with_query<F>(
    hostname_policy: &RuntimeHostnamePolicy,
    deadline: Instant,
    query: &F,
) -> Result<Vec<PendingMaterialization>, PrehydrationError>
where
    F: Fn(&str, u16, Duration, &AtomicBool) -> Result<Vec<u8>, PrehydrationQueryError> + Sync,
{
    let entries = startup_prehydration_entries(hostname_policy).collect::<Vec<_>>();
    let optional_start = entries
        .iter()
        .position(|entry| is_optional_platform_hostname_entry(entry))
        .unwrap_or(entries.len());
    let (required, optional) = entries.split_at(optional_start);
    let mut materializations = Vec::new();
    let cancellation = AtomicBool::new(false);
    let cancelled = &cancellation;

    for batch in required.chunks(MAX_STARTUP_PREHYDRATION_WORKERS) {
        if Instant::now() >= deadline {
            return Err(startup_deadline_exceeded());
        }

        let mut batch_materializations = Vec::new();
        let mut batch_failure = None;
        thread::scope(|scope| {
            let workers = batch
                .iter()
                .map(|entry| {
                    scope.spawn(move || {
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            prehydrate_exact_hostname_for_startup_with_query_and_cancellation(
                                entry,
                                hostname_policy,
                                deadline,
                                cancelled,
                                |hostname, query_type, timeout| {
                                    if cancelled.load(Ordering::Acquire) {
                                        Err(PrehydrationQueryError::Transient)
                                    } else {
                                        query(hostname, query_type, timeout, cancelled)
                                    }
                                },
                            )
                        }));
                        let result = match result {
                            Ok(result) => result,
                            Err(_) => Err(PrehydrationError::Fatal(DnsMediationError::new(
                                "dns_block_prehydration_failed",
                                "a fixed DNS-mediated bootstrap worker failed",
                            ))),
                        };
                        if matches!(&result, Err(PrehydrationError::Fatal(_))) {
                            cancelled.store(true, Ordering::Release);
                        }
                        result
                    })
                })
                .collect::<Vec<_>>();

            for worker in workers {
                match worker.join() {
                    Ok(Ok(hostname_materializations)) => {
                        batch_materializations.extend(hostname_materializations);
                    }
                    Ok(Err(error)) => retain_startup_failure(&mut batch_failure, error),
                    Err(_) => retain_startup_failure(
                        &mut batch_failure,
                        PrehydrationError::Fatal(DnsMediationError::new(
                            "dns_block_prehydration_failed",
                            "a fixed DNS-mediated bootstrap worker failed",
                        )),
                    ),
                }
            }
        });

        if let Some(error) = batch_failure {
            return Err(error);
        }
        if Instant::now() >= deadline {
            return Err(startup_deadline_exceeded());
        }
        extend_startup_materializations(&mut materializations, batch_materializations)?;
    }

    for entry in optional {
        if Instant::now() >= deadline {
            break;
        }

        let result =
            prehydrate_exact_hostname_with_query(entry, hostname_policy, |hostname, query_type| {
                let timeout = deadline
                    .saturating_duration_since(Instant::now())
                    .min(DNS_FORWARD_TIMEOUT);
                if timeout.is_zero() {
                    Err(PrehydrationQueryError::Transient)
                } else {
                    query(hostname, query_type, timeout, cancelled)
                }
            });
        match result {
            Ok(hostname_materializations) => {
                extend_startup_materializations(&mut materializations, hostname_materializations)?;
            }
            Err(PrehydrationError::Transient(_)) => {}
            Err(error) => return Err(error),
        }
    }

    Ok(materializations)
}

fn startup_deadline_exceeded() -> PrehydrationError {
    PrehydrationError::Transient(DnsMediationError::new(
        "dns_block_prehydration_failed",
        "fixed DNS-mediated bootstrap prehydration exceeded its startup deadline",
    ))
}

fn retain_startup_failure(
    first_failure: &mut Option<PrehydrationError>,
    candidate: PrehydrationError,
) {
    if matches!(
        (&*first_failure, &candidate),
        (None, _)
            | (
                Some(PrehydrationError::Transient(_)),
                PrehydrationError::Fatal(_)
            )
    ) {
        *first_failure = Some(candidate);
    }
}

fn extend_startup_materializations(
    materializations: &mut Vec<PendingMaterialization>,
    additions: Vec<PendingMaterialization>,
) -> Result<(), PrehydrationError> {
    if materializations.len().saturating_add(additions.len()) > MAX_ACTIVE_MATERIALIZATIONS {
        return Err(PrehydrationError::Fatal(DnsMediationError::new(
            "dns_block_prehydration_failed",
            "exact DNS-mediated hostnames exceeded the active materialization bound",
        )));
    }
    materializations.extend(additions);
    Ok(())
}

fn is_optional_platform_hostname_entry(entry: &ExactHostnamePolicy) -> bool {
    is_optional_github_hosted_workflow_bootstrap_hostname(&entry.hostname)
        && entry.origins.as_slice() == [HostnamePolicyOrigin::Platform]
}

fn startup_prehydration_entries(
    hostname_policy: &RuntimeHostnamePolicy,
) -> impl Iterator<Item = &ExactHostnamePolicy> {
    let required = hostname_policy
        .exact
        .iter()
        .filter(|entry| !is_optional_platform_hostname_entry(entry));
    let optional = hostname_policy
        .exact
        .iter()
        .filter(|entry| is_optional_platform_hostname_entry(entry));
    required.chain(optional)
}

#[cfg(test)]
fn prehydrate_exact_hostname_for_startup_with_query<F>(
    entry: &ExactHostnamePolicy,
    hostname_policy: &RuntimeHostnamePolicy,
    deadline: Instant,
    query: F,
) -> Result<Vec<PendingMaterialization>, PrehydrationError>
where
    F: FnMut(&str, u16, Duration) -> Result<Vec<u8>, PrehydrationQueryError>,
{
    let cancellation = AtomicBool::new(false);
    prehydrate_exact_hostname_for_startup_with_query_and_cancellation(
        entry,
        hostname_policy,
        deadline,
        &cancellation,
        query,
    )
}

fn prehydrate_exact_hostname_for_startup_with_query_and_cancellation<F>(
    entry: &ExactHostnamePolicy,
    hostname_policy: &RuntimeHostnamePolicy,
    deadline: Instant,
    cancellation: &AtomicBool,
    mut query: F,
) -> Result<Vec<PendingMaterialization>, PrehydrationError>
where
    F: FnMut(&str, u16, Duration) -> Result<Vec<u8>, PrehydrationQueryError>,
{
    let mut last_transient = None;
    for _ in 0..STARTUP_PREHYDRATION_MAX_ATTEMPTS {
        if cancellation.load(Ordering::Acquire) {
            return Err(PrehydrationError::Transient(DnsMediationError::new(
                "dns_block_prehydration_failed",
                "fixed DNS-mediated bootstrap work was cancelled after a fatal response",
            )));
        }
        if Instant::now() >= deadline {
            break;
        }
        let result =
            prehydrate_exact_hostname_with_query(entry, hostname_policy, |hostname, query_type| {
                let timeout = deadline
                    .saturating_duration_since(Instant::now())
                    .min(DNS_FORWARD_TIMEOUT);
                if timeout.is_zero() || cancellation.load(Ordering::Acquire) {
                    Err(PrehydrationQueryError::Transient)
                } else {
                    query(hostname, query_type, timeout)
                }
            });
        match result {
            Ok(materializations) => return Ok(materializations),
            Err(PrehydrationError::Fatal(error)) => {
                cancellation.store(true, Ordering::Release);
                return Err(PrehydrationError::Fatal(error));
            }
            Err(PrehydrationError::Transient(error)) => last_transient = Some(error),
        }
    }
    match last_transient {
        Some(error) => Err(PrehydrationError::Transient(error)),
        None => Err(startup_deadline_exceeded()),
    }
}

fn prehydrate_exact_hostname_with_query<F>(
    entry: &ExactHostnamePolicy,
    hostname_policy: &RuntimeHostnamePolicy,
    mut query: F,
) -> Result<Vec<PendingMaterialization>, PrehydrationError>
where
    F: FnMut(&str, u16) -> Result<Vec<u8>, PrehydrationQueryError>,
{
    let hostname = &entry.hostname;
    let materializations = materializations_from_bootstrap_query_results(
        hostname,
        Instant::now(),
        hostname_policy,
        [1_u16, 28_u16]
            .into_iter()
            .map(|query_type| (query_type, query(hostname, query_type))),
    )?;
    if materializations.len() > MAX_MATERIALIZATIONS_PER_UPDATE {
        return Err(PrehydrationError::Fatal(DnsMediationError::new(
            "dns_block_prehydration_failed",
            "one exact hostname exceeded the fixed per-update materialization bound",
        )));
    }
    Ok(materializations)
}

type HostnameRefreshResult = Result<Vec<PendingMaterialization>, PrehydrationError>;

struct BlockDnsWork {
    materialization_requests: Receiver<MaterializationRequest>,
    pending_request: Option<MaterializationRequest>,
    refresh: HostnameRefresh,
    next_refresh: BTreeMap<String, Instant>,
}

impl BlockDnsWork {
    fn poll(
        &mut self,
        now: Instant,
    ) -> (
        Vec<MaterializationRequest>,
        Option<(String, HostnameRefreshResult)>,
    ) {
        // Finish a ready refresh in its own transaction. Leave live requests queued: the
        // resident's subsequent wait returns immediately for a pending or queued request.
        if let Some(refresh) = self.refresh.poll(&self.next_refresh, now) {
            return (Vec::new(), Some(refresh));
        }
        let requests = self
            .pending_request
            .take()
            .into_iter()
            .chain(self.materialization_requests.try_iter())
            .take(MATERIALIZATION_REQUEST_QUEUE_CAPACITY)
            .collect();
        (requests, None)
    }

    fn schedule_after_refresh(
        &mut self,
        hostname: String,
        policy: &RuntimeHostnamePolicy,
        active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
        lookup_failed: bool,
        now: Instant,
    ) {
        // Use the earliest remaining verified coverage across both families, including when
        // the refresh was superseded or could not fit. Never schedule from a rejected answer.
        let entry = policy
            .exact_entry(&hostname)
            .expect("refresh requires an exact policy hostname");
        let mut interval = hostname_refresh_interval_from_active(entry, active, now);
        if lookup_failed {
            interval = interval.min(DNS_PROFILE_REFRESH_INTERVAL);
        }
        self.next_refresh.insert(hostname, now + interval);
    }

    fn observe_committed_answer(
        &mut self,
        request: &MaterializationRequest,
        authorizations: &CnameAuthorizationState,
        active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
        now: Instant,
    ) -> Option<VerifiedAnswerLifetime> {
        let lifetime = request.verified_answer_lifetime(authorizations, active)?;
        // A shorter user grant can bring the next lookup forward even if the refresh just
        // finished. A longer one cannot postpone another family's earlier refresh.
        // Validated answers have at least one address, all of the question family.
        let grant = &request.response.materializations[0];
        if !grant.origins.contains(&HostnamePolicyOrigin::Platform)
            && let Some(due) = self.next_refresh.get_mut(&request.queried_hostname)
        {
            let ttl = lifetime.cache_until.saturating_duration_since(now);
            *due = (*due).min(now + user_hostname_refresh_interval(ttl.as_secs()));
        }
        if let Some((hostname, superseded)) = &mut self.refresh.in_flight
            && *hostname == request.queried_hostname
        {
            superseded[usize::from(grant.address.is_ipv6())] = true;
        }
        Some(lifetime)
    }

    fn wait_for_materialization(&mut self, timeout: Duration) {
        if self.pending_request.is_none() {
            self.pending_request = self.materialization_requests.recv_timeout(timeout).ok();
        }
    }
}

struct HostnameRefresh {
    requests: SyncSender<String>,
    results: Receiver<HostnameRefreshResult>,
    // At most one lookup, with independent supersession for its A and AAAA answers.
    in_flight: Option<(String, [bool; 2])>,
}

impl HostnameRefresh {
    fn start(
        policy: RuntimeHostnamePolicy,
        stop: Arc<AtomicBool>,
        events: SyncSender<ResidentWorkerEvent>,
        mut query: impl FnMut(&str, u16) -> Result<Vec<u8>, PrehydrationQueryError> + Send + 'static,
    ) -> Result<(Self, JoinHandle<()>), DnsMediationError> {
        let (requests, work) = mpsc::sync_channel::<String>(1);
        let (completed, results) = mpsc::sync_channel(1);
        let thread = spawn_supervised_worker(HOSTNAME_REFRESH_WORKER, stop, events, move |stop| {
            while !stop.load(Ordering::Relaxed) {
                match work.recv_timeout(RESIDENT_IDLE_INTERVAL) {
                    Ok(hostname) => {
                        let entry = policy
                            .exact_entry(&hostname)
                            .expect("refresh requires an exact policy hostname");
                        let result =
                            prehydrate_exact_hostname_with_query(entry, &policy, &mut query);
                        if completed.try_send(result).is_err() {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok(())
        })?;
        Ok((
            Self {
                requests,
                results,
                in_flight: None,
            },
            thread,
        ))
    }

    fn poll(
        &mut self,
        schedule: &BTreeMap<String, Instant>,
        now: Instant,
    ) -> Option<(String, HostnameRefreshResult)> {
        if let Some((hostname, superseded)) = &mut self.in_flight {
            let result = self.results.try_recv().ok()?;
            let result = result.map(|mut grants| {
                grants.retain(|grant| !superseded[usize::from(grant.address.is_ipv6())]);
                grants
            });
            let hostname = std::mem::take(hostname);
            self.in_flight = None;
            return Some((hostname, result));
        }

        // Only the resident issues work, with at most one lookup or unconsumed result.
        // Worker exit is reported by the same required-worker supervisor as the DNS listeners.
        if let Some(hostname) = next_due_hostname_refresh(schedule, now)
            && self.requests.try_send(hostname.clone()).is_ok()
        {
            self.in_flight = Some((hostname, [false; 2]));
        }
        None
    }
}

fn hostname_refresh_schedule(
    hostname_policy: &RuntimeHostnamePolicy,
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    now: Instant,
) -> BTreeMap<String, Instant> {
    hostname_policy
        .exact
        .iter()
        .map(|entry| {
            (
                entry.hostname.clone(),
                now + hostname_refresh_interval_from_active(entry, active, now),
            )
        })
        .collect()
}

fn next_due_hostname_refresh(schedule: &BTreeMap<String, Instant>, now: Instant) -> Option<String> {
    schedule
        .iter()
        .filter(|(_, due)| **due <= now)
        .min_by_key(|(_, due)| **due)
        .map(|(hostname, _)| hostname.clone())
}

fn hostname_refresh_interval_from_active(
    entry: &ExactHostnamePolicy,
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    now: Instant,
) -> Duration {
    if entry.origins.contains(&HostnamePolicyOrigin::Platform) {
        return DNS_PROFILE_REFRESH_INTERVAL;
    }
    // A short-lived answer can enter its overlap while we wait for the other family.
    // We cannot tell it from a rotated-out address here. Refresh early until that
    // grant expires; never let an older, longer-lived address postpone its renewal.
    let ttl = active
        .values()
        .filter(|grant| grant.source_hostname == entry.hostname)
        .map(|grant| {
            (grant.expires_at - DNS_MATERIALIZATION_REFRESH_OVERLAP).saturating_duration_since(now)
        })
        .min()
        .unwrap_or_default();
    user_hostname_refresh_interval(ttl.as_secs())
}

fn user_hostname_refresh_interval(ttl_seconds: u64) -> Duration {
    let half_ttl = ttl_seconds.div_ceil(2).max(1);
    Duration::from_secs(half_ttl).min(MAX_USER_HOSTNAME_REFRESH_INTERVAL)
}

fn materializations_from_bootstrap_query_results(
    hostname: &str,
    now: Instant,
    hostname_policy: &RuntimeHostnamePolicy,
    results: impl IntoIterator<Item = (u16, Result<Vec<u8>, PrehydrationQueryError>)>,
) -> Result<Vec<PendingMaterialization>, PrehydrationError> {
    let mut materializations = Vec::new();
    let mut transient_failures = 0_u8;
    for (query_type, result) in results {
        match result {
            Ok(response) => materializations.extend(
                pending_materializations_from_bootstrap_response(
                    hostname,
                    query_type,
                    &response,
                    now,
                    hostname_policy,
                )
                .map_err(PrehydrationError::Fatal)?,
            ),
            Err(PrehydrationQueryError::Transient) => {
                transient_failures = transient_failures.saturating_add(1);
            }
            Err(PrehydrationQueryError::Fatal(error)) => {
                return Err(PrehydrationError::Fatal(error));
            }
        }
    }
    materializations.sort();
    materializations.dedup();
    if materializations.is_empty() {
        let message = if transient_failures > 0 {
            "a fixed DNS-mediated bootstrap hostname could not be materialized before its query attempts completed"
        } else {
            "a fixed DNS-mediated bootstrap hostname returned no upstream addresses"
        };
        let error = DnsMediationError::new("dns_block_prehydration_failed", message);
        return Err(PrehydrationError::Transient(error));
    }
    Ok(materializations)
}

fn root_refresh_critical_finding(
    error: Option<&PrehydrationError>,
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    hostname_policy: &RuntimeHostnamePolicy,
) -> Option<(&'static str, &'static str)> {
    match error {
        Some(PrehydrationError::Fatal(_)) => Some((
            "dns_block_root_refresh_integrity_failed",
            "DNS-mediated exact-root refresh received invalid bootstrap DNS evidence after readiness",
        )),
        _ if !active_covers_exact_hostname_policy(active, hostname_policy) => Some((
            "dns_block_root_refresh_failed",
            "DNS-mediated exact-root refresh lost required bootstrap coverage after readiness",
        )),
        _ => None,
    }
}

fn query_fixed_upstream_for_prehydration(
    cloud: Cloud,
    hostname: &str,
    query_type: u16,
) -> Result<Vec<u8>, PrehydrationQueryError> {
    query_fixed_upstream_for_prehydration_with_timeout(
        cloud,
        hostname,
        query_type,
        DNS_FORWARD_TIMEOUT,
    )
}

fn query_fixed_upstream_for_prehydration_with_timeout(
    cloud: Cloud,
    hostname: &str,
    query_type: u16,
    timeout: Duration,
) -> Result<Vec<u8>, PrehydrationQueryError> {
    query_fixed_upstream_for_prehydration_with_timeout_and_cancellation(
        cloud, hostname, query_type, timeout, None,
    )
}

fn query_fixed_upstream_for_prehydration_with_timeout_and_cancellation(
    cloud: Cloud,
    hostname: &str,
    query_type: u16,
    timeout: Duration,
    cancellation: Option<&AtomicBool>,
) -> Result<Vec<u8>, PrehydrationQueryError> {
    let timeout = timeout.min(DNS_FORWARD_TIMEOUT);
    if timeout.is_zero() || cancellation.is_some_and(|cancelled| cancelled.load(Ordering::Acquire))
    {
        return Err(PrehydrationQueryError::Transient);
    }
    let deadline = Instant::now() + timeout;
    let mut query = canonical_dns_query(hostname, query_type, 0x0100).ok_or_else(|| {
        PrehydrationQueryError::Fatal(DnsMediationError::new(
            "dns_block_prehydration_failed",
            "failed to build a fixed DNS-mediated bootstrap query",
        ))
    })?;
    randomize_upstream_id(&mut query).map_err(|_| PrehydrationQueryError::Transient)?;
    let upstream = UdpSocket::bind("0.0.0.0:0").map_err(|_| PrehydrationQueryError::Transient)?;
    upstream
        .connect(cloud.dns_endpoint())
        .map_err(|_| PrehydrationQueryError::Transient)?;

    query_connected_upstream_for_prehydration(&upstream, &query, deadline, cancellation)
}

fn query_connected_upstream_for_prehydration(
    upstream: &UdpSocket,
    query: &[u8],
    deadline: Instant,
    cancellation: Option<&AtomicBool>,
) -> Result<Vec<u8>, PrehydrationQueryError> {
    exchange_upstream_udp(upstream, query, deadline, cancellation).map_err(|error| {
        if error.kind() == ErrorKind::InvalidData {
            PrehydrationQueryError::Fatal(DnsMediationError::new(
                "dns_block_prehydration_failed",
                "fixed upstream DNS response did not match the bootstrap query",
            ))
        } else {
            PrehydrationQueryError::Transient
        }
    })
}

fn pending_materializations_from_bootstrap_response(
    queried_hostname: &str,
    query_type: u16,
    packet: &[u8],
    now: Instant,
    hostname_policy: &RuntimeHostnamePolicy,
) -> Result<Vec<PendingMaterialization>, DnsMediationError> {
    let records =
        parse_complete_dns_response(packet, queried_hostname, query_type).ok_or_else(|| {
            DnsMediationError::new(
                "dns_block_prehydration_failed",
                "fixed upstream DNS response did not match the bootstrap query",
            )
        })?;
    let authorizations = CnameAuthorizationState::default();
    let response = validate_dns_response_lineage(
        queried_hostname,
        &records,
        &authorizations,
        now,
        hostname_policy,
    )
    .map_err(|_| {
        DnsMediationError::new(
            "dns_block_prehydration_failed",
            "a fixed DNS-mediated bootstrap response had invalid response-local lineage",
        )
    })?;
    if response.requires_runner_provenance {
        return Err(DnsMediationError::new(
            "dns_block_prehydration_failed",
            "a runner-authorized results-storage hostname cannot be prehydrated without an attributed query",
        ));
    }
    let mut materializations = response.materializations;
    materializations.sort();
    materializations.dedup();
    if materializations
        .iter()
        .map(|materialization| materialization.address)
        .collect::<BTreeSet<_>>()
        .len()
        > MAX_RETAINED_ADDRESSES_PER_OBSERVATION
    {
        return Err(DnsMediationError::new(
            "dns_block_prehydration_failed",
            "a fixed DNS-mediated bootstrap hostname exceeded the address bound",
        ));
    }
    Ok(materializations)
}

fn materialization_request_channel() -> (MaterializationSubmitter, Receiver<MaterializationRequest>)
{
    let (requests, receiver) = mpsc::sync_channel(MATERIALIZATION_REQUEST_QUEUE_CAPACITY);
    (MaterializationSubmitter { requests }, receiver)
}

fn submit_materialization_request(
    submitter: &MaterializationSubmitter,
    queried_hostname: String,
    mut response: ValidatedDnsResponse,
    shutdown: &AtomicBool,
) -> Result<MaterializationCompletion, MaterializationRejectionReason> {
    response.materializations = coalesce_pending_materializations(response.materializations)
        .into_iter()
        .collect();
    let materialization_count = response.materializations.len();
    if materialization_count == 0 {
        return Err(MaterializationRejectionReason::InvalidResponse);
    }
    if materialization_count > MAX_MATERIALIZATIONS_PER_UPDATE {
        return Err(MaterializationRejectionReason::Capacity);
    }
    let (completion, result) = mpsc::sync_channel(1);
    let request = MaterializationRequest {
        queried_hostname,
        response,
        completion,
    };
    match submitter.requests.try_send(request) {
        Ok(()) => loop {
            match result.recv_timeout(Duration::from_millis(250)) {
                Ok(completion) => break Ok(completion),
                Err(mpsc::RecvTimeoutError::Timeout) if !shutdown.load(Ordering::Relaxed) => {}
                Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(MaterializationRejectionReason::QueueUnavailable);
                }
            }
        },
        Err(TrySendError::Full(_)) => Err(MaterializationRejectionReason::Capacity),
        Err(TrySendError::Disconnected(_)) => Err(MaterializationRejectionReason::QueueUnavailable),
    }
}

fn stage_materialization_transactions(
    current_authorizations: &CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
    initial: BTreeSet<PendingMaterialization>,
    requests: Vec<MaterializationRequest>,
    now: Instant,
) -> (
    CnameAuthorizationState,
    BTreeSet<PendingMaterialization>,
    Vec<MaterializationRequest>,
    Vec<RejectedMaterializationRequest>,
    bool,
) {
    let mut authorizations = current_authorizations.clone();
    let mut materializations = coalesce_pending_materializations(initial);
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut materialization_capacity_rejected = false;
    for request in requests {
        let mut proposed_authorizations = authorizations.clone();
        if let Err(reason) = commit_staged_dns_response(
            &mut proposed_authorizations,
            &request.queried_hostname,
            request.response.clone(),
            now,
            hostname_policy,
        ) {
            authorizations.truncated |= proposed_authorizations.truncated;
            rejected.push((request, reason));
            continue;
        }
        let combined = coalesce_pending_materializations(
            materializations
                .iter()
                .cloned()
                .chain(request.response.materializations.iter().cloned()),
        );
        if combined.len() > MAX_MATERIALIZATIONS_PER_UPDATE {
            materialization_capacity_rejected = true;
            rejected.push((request, MaterializationRejectionReason::Capacity));
        } else {
            authorizations = proposed_authorizations;
            materializations = combined;
            accepted.push(request);
        }
    }
    (
        authorizations,
        materializations,
        accepted,
        rejected,
        materialization_capacity_rejected,
    )
}

fn materialization_candidate_exceeds_bounds(
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    effective_allowances: &[EffectiveAllowance],
) -> bool {
    active.len() > MAX_ACTIVE_MATERIALIZATIONS || effective_allowances.len() > MAX_EXPANDED_RULES
}

fn bounded_materialization_candidate(
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    base: &[EffectiveAllowance],
    pending: BTreeSet<PendingMaterialization>,
) -> (MaterializationCandidate, bool) {
    let candidate = |pending| {
        let mut active = active.clone();
        let merge = merge_materializations(&mut active, pending, Instant::now());
        let allowances = effective_allowances_with_materializations(base, &active);
        MaterializationCandidate {
            active,
            allowances,
            merge,
        }
    };
    let proposed = candidate(pending);
    if !materialization_candidate_exceeds_bounds(&proposed.active, &proposed.allowances) {
        return (proposed, false);
    }
    // Refusing new addresses must not preserve expired ones. Start again from the
    // committed grants, so no part of an over-capacity answer can be installed.
    (candidate(BTreeSet::new()), true)
}

fn materialization_candidate_requires_verification(
    accepted_request_count: usize,
    materialization_bound_exceeded: bool,
    merge: &MaterializationMerge,
) -> bool {
    accepted_request_count > 0
        || materialization_bound_exceeded
        || merge.rules_changed
        || merge.metadata_changed
}

fn publish_verified_materialization_transaction(
    verification_succeeded: bool,
    materialization_bound_exceeded: bool,
    authorizations: &mut CnameAuthorizationState,
    active: &mut BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    proposed_authorizations: CnameAuthorizationState,
    proposed_active: BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
) -> Result<(), MaterializationRejectionReason> {
    if !verification_succeeded {
        return Err(MaterializationRejectionReason::FirewallUpdateFailed);
    }
    // At capacity the verified candidate contains only surviving grants.
    *active = proposed_active;
    if materialization_bound_exceeded {
        return Err(MaterializationRejectionReason::Capacity);
    }
    *authorizations = proposed_authorizations;
    Ok(())
}

fn coalesce_pending_materializations(
    materializations: impl IntoIterator<Item = PendingMaterialization>,
) -> BTreeSet<PendingMaterialization> {
    let mut coalesced = BTreeMap::<PendingMaterializationIdentity, PendingMaterialization>::new();
    for materialization in materializations {
        let identity = (
            materialization.source_hostname.clone(),
            materialization.hostname.clone(),
            materialization.address,
            materialization.protocol,
            materialization.port,
            materialization.origins.clone(),
        );
        match coalesced.entry(identity) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(materialization);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let minimum_ttl = entry.get().ttl_seconds.min(materialization.ttl_seconds);
                let minimum_expiry = entry.get().expires_at.min(materialization.expires_at);
                entry.get_mut().ttl_seconds = minimum_ttl;
                entry.get_mut().expires_at = minimum_expiry;
            }
        }
    }
    coalesced.into_values().collect()
}

fn merge_materializations(
    active: &mut BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    materializations: impl IntoIterator<Item = PendingMaterialization>,
    now: Instant,
) -> MaterializationMerge {
    let rules_before = active
        .values()
        .map(|materialization| {
            (
                materialization.address,
                materialization.protocol,
                materialization.port,
            )
        })
        .collect::<BTreeSet<_>>();
    let expired = active
        .extract_if(.., |_, materialization| materialization.expires_at <= now)
        .count() as u64;
    let mut metadata_changed = expired > 0;
    for materialization in coalesce_pending_materializations(materializations) {
        let expires_at = materialization.expires_at + DNS_MATERIALIZATION_REFRESH_OVERLAP;
        if expires_at <= now {
            continue;
        }
        let key = materialization.active_key();
        let replacement = ActiveMaterialization {
            source_hostname: materialization.source_hostname,
            hostname: materialization.hostname,
            address: materialization.address,
            protocol: materialization.protocol,
            port: materialization.port,
            origins: materialization.origins,
            observed_ttl_seconds: materialization.ttl_seconds,
            expires_at,
        };
        metadata_changed |= active.get(&key).is_none_or(|current| {
            current.observed_ttl_seconds != replacement.observed_ttl_seconds
                || current.expires_at != replacement.expires_at
        });
        active.insert(key, replacement);
    }
    let rules_after = active
        .values()
        .map(|materialization| {
            (
                materialization.address,
                materialization.protocol,
                materialization.port,
            )
        })
        .collect::<BTreeSet<_>>();
    MaterializationMerge {
        rules_changed: rules_before != rules_after,
        metadata_changed,
        expired,
    }
}

fn complete_materialization_requests(
    requests: impl IntoIterator<Item = MaterializationRequest>,
    mut verified_lifetime: impl FnMut(&MaterializationRequest) -> Option<VerifiedAnswerLifetime>,
) {
    for request in requests {
        let completion = verified_lifetime(&request).map_or(
            MaterializationCompletion::Failed,
            MaterializationCompletion::AppliedVerifiedAndCommitted,
        );
        let _ = request.completion.try_send(completion);
    }
}

impl MaterializationRequest {
    fn verified_answer_lifetime(
        &self,
        authorizations: &CnameAuthorizationState,
        active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    ) -> Option<VerifiedAnswerLifetime> {
        // Batched requests can shorten address grants; never advertise their private overlap.
        let response = &self.response;
        let mut cache_until = response.materializations.iter().try_fold(
            response.valid_until?,
            |until, materialization| {
                let grant = active.get(&materialization.active_key())?;
                Some(until.min(grant.expires_at - DNS_MATERIALIZATION_REFRESH_OVERLAP))
            },
        )?;
        let mut covered_until = cache_until + DNS_MATERIALIZATION_REFRESH_OVERLAP;

        // The committed CNAME lineage can be shorter than the proposed one. It has no overlap.
        let derived_root = response
            .root_authorization
            .as_ref()
            .map(|_| self.queried_hostname.as_str());
        let targets = response
            .authorizations
            .iter()
            .map(|(name, _)| name.as_str());
        for name in derived_root.into_iter().chain(targets) {
            let expires_at = authorizations.active.get(name)?.expires_at;
            cache_until = cache_until.min(expires_at);
            covered_until = covered_until.min(expires_at);
        }
        Some(VerifiedAnswerLifetime {
            cache_until,
            covered_until,
        })
    }
}

fn effective_allowances_with_materializations(
    base_allowances: &[EffectiveAllowance],
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
) -> Vec<EffectiveAllowance> {
    base_allowances
        .iter()
        .cloned()
        .chain(active.values().map(|materialization| EffectiveAllowance {
            destination_type: DestinationType::Ip,
            destination: materialization.address.to_string(),
            protocol: materialization.protocol,
            port: materialization.port,
        }))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn report_materializations(
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
) -> Vec<DnsMaterializedAllowance> {
    let now = Instant::now();
    active
        .values()
        .map(|materialization| DnsMaterializedAllowance {
            source_hostname: materialization.source_hostname.clone(),
            hostname: materialization.hostname.clone(),
            address: materialization.address.to_string(),
            protocol: materialization.protocol,
            port: materialization.port,
            origins: materialization.origins.clone(),
            observed_ttl_seconds: materialization.observed_ttl_seconds,
            expires_in_seconds: materialization
                .expires_at
                .saturating_duration_since(now)
                .as_secs(),
        })
        .collect()
}

fn active_covers_exact_hostname_policy(
    active: &BTreeMap<ActiveMaterializationKey, ActiveMaterialization>,
    hostname_policy: &RuntimeHostnamePolicy,
) -> bool {
    let covered = active
        .values()
        .map(|materialization| {
            (
                materialization.source_hostname.as_str(),
                HostnameTransport {
                    protocol: materialization.protocol,
                    port: materialization.port,
                },
            )
        })
        .collect::<BTreeSet<_>>();
    hostname_policy.exact.iter().all(|entry| {
        if is_optional_platform_hostname_entry(entry) {
            return true;
        }
        entry
            .transports
            .iter()
            .all(|transport| covered.contains(&(entry.hostname.as_str(), *transport)))
    })
}

fn rollback_dns_block_setup(
    backend: &mut NativeNftBackend<SystemNftExecutor>,
    lockdown: &mut SystemLockdownControl,
    mediation: &mut DnsMediationSession,
) -> &'static str {
    let lockdown_result = lockdown.rollback_pre_ready();
    let network_result = backend.rollback_pre_activation();
    let dns_result = mediation
        .routing
        .rollback_after_host_controls(lockdown_result.is_ok() && network_result.is_ok());
    match (lockdown_result, network_result, dns_result) {
        (Ok(lockdown_changed), Ok(network_changed), Ok(dns_changed))
            if lockdown_changed || network_changed || dns_changed =>
        {
            "rolled_back_pre_ready"
        }
        (Ok(_), Ok(_), Ok(_)) => "nothing_to_rollback",
        _ => "rollback_failed",
    }
}

fn rollback_dns_audit_setup(
    backend: &mut NativeNftBackend<SystemNftExecutor>,
    mediation: &mut DnsMediationSession,
) -> &'static str {
    let network_result = backend.rollback_pre_activation();
    let dns_result = mediation
        .routing
        .rollback_after_host_controls(network_result.is_ok());
    match (network_result, dns_result) {
        (Ok(network_changed), Ok(dns_changed)) if network_changed || dns_changed => {
            "rolled_back_pre_ready"
        }
        (Ok(_), Ok(_)) => "nothing_to_rollback",
        _ => "rollback_failed",
    }
}

fn runtime_error(error: RuntimeError) -> DnsMediationError {
    DnsMediationError::new(error.code, error.message)
}

fn config_error(error: ErrorDetail) -> DnsMediationError {
    DnsMediationError::new(error.code, error.message)
}

fn backend_error(error: crate::nft_backend::BackendError) -> DnsMediationError {
    DnsMediationError::new(error.code, error.message)
}

fn startup_lockdown_error(error: crate::lockdown::LockdownError) -> DnsMediationError {
    error.emit_fingerprint_diagnostic();
    lockdown_error(error)
}

fn lockdown_error(error: crate::lockdown::LockdownError) -> DnsMediationError {
    DnsMediationError::new(error.code, error.message)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hash = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut hash, "{byte:02x}").expect("writing hexadecimal bytes to String must succeed");
    }
    hash
}

fn start_dns_proxy(
    recorder: ObservationRecorder,
    stop: Arc<AtomicBool>,
    docker_available: bool,
) -> Result<DnsProxyRuntime, DnsMediationError> {
    let mut listeners = Vec::new();
    for (address, listener_kind, udp_worker, tcp_worker) in [
        (
            HOST_DNS_BIND,
            DnsListenerKind::Host,
            "host_udp_dns",
            "host_tcp_dns",
        ),
        (
            DOCKER_DNS_BIND,
            DnsListenerKind::Docker,
            "docker_udp_dns",
            "docker_tcp_dns",
        ),
    ] {
        if listener_kind == DnsListenerKind::Docker && !docker_available {
            continue;
        }
        let (udp, tcp) = bind_dns_listeners(address, listener_kind, &mut std::io::stderr().lock())?;
        listeners.push((listener_kind, udp_worker, udp, tcp_worker, tcp));
    }

    let (events, receiver) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
    let (attribution, attribution_worker) =
        attribution_channel().map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let mut threads = Vec::new();
    for (listener_kind, udp_worker, udp, tcp_worker, tcp) in listeners {
        let udp = Arc::new(udp);
        let forward = if listener_kind == DnsListenerKind::Host {
            let (sender, receiver) = mpsc::sync_channel(MAX_QUEUED_HOST_QUERIES);
            let queue = Arc::new(Mutex::new(receiver));
            for worker in UDP_FORWARDERS {
                let socket = Arc::clone(&udp);
                let queue = Arc::clone(&queue);
                let recorder = recorder.clone();
                let thread = spawn_supervised_worker(
                    worker,
                    Arc::clone(&stop),
                    events.clone(),
                    move |stop| forward_host_udp(&socket, &recorder, &queue, stop),
                )
                .inspect_err(|_| shutdown_dns_workers(&stop, &mut threads))?;
                threads.push(thread);
            }
            Some(sender)
        } else {
            None
        };
        let udp_recorder = recorder.clone();
        let udp_thread =
            spawn_supervised_worker(udp_worker, Arc::clone(&stop), events.clone(), move |stop| {
                serve_udp(&udp, listener_kind, &udp_recorder, forward.as_ref(), stop)
            });
        match udp_thread {
            Ok(thread) => threads.push(thread),
            Err(error) => {
                shutdown_dns_workers(&stop, &mut threads);
                return Err(error);
            }
        }
        let tcp_recorder = recorder.clone();
        let upstream = tcp_recorder.cloud.dns_endpoint();
        let tcp_thread =
            spawn_supervised_worker(tcp_worker, Arc::clone(&stop), events.clone(), move |stop| {
                serve_tcp(tcp, listener_kind, tcp_recorder, stop, upstream)
            });
        match tcp_thread {
            Ok(thread) => threads.push(thread),
            Err(error) => {
                shutdown_dns_workers(&stop, &mut threads);
                return Err(error);
            }
        }
    }
    match spawn_supervised_worker(
        ATTRIBUTION_WORKER_NAME,
        Arc::clone(&stop),
        events.clone(),
        move |stop| {
            attribution_worker
                .run(stop)
                .map_err(|error| DnsMediationError::new(error.code, error.message))
        },
    ) {
        Ok(thread) => threads.push(thread),
        Err(error) => {
            shutdown_dns_workers(&stop, &mut threads);
            return Err(error);
        }
    }
    let mode = recorder.scope.mode();
    let hostname_refresh = if mode == Mode::Block {
        let (refresh, thread) = HostnameRefresh::start(
            recorder.hostname_policy,
            Arc::clone(&stop),
            events.clone(),
            move |hostname, query_type| {
                let packet =
                    query_fixed_upstream_for_prehydration(recorder.cloud, hostname, query_type)?;
                protect_local_name(packet, &recorder.local_name, hostname, query_type)
            },
        )
        .inspect_err(|_| shutdown_dns_workers(&stop, &mut threads))?;
        threads.push(thread);
        Some(refresh)
    } else {
        None
    };
    let (verifier, thread) =
        verification::Verifier::start(Arc::clone(&stop), events, verification::HostChecks::verify)
            .inspect_err(|_| shutdown_dns_workers(&stop, &mut threads))?;
    threads.push(thread);
    Ok(DnsProxyRuntime {
        verifier,
        threads,
        supervisor: ResidentWorkerSupervisor::new(receiver, mode, docker_available),
        attribution,
        hostname_refresh,
    })
}

fn bind_dns_listeners(
    address: &str,
    listener_kind: DnsListenerKind,
    diagnostics: &mut dyn Write,
) -> Result<(UdpSocket, TcpListener), DnsMediationError> {
    let deadline = Instant::now() + HOST_UDP_BIND_TIMEOUT;
    let udp = loop {
        match UdpSocket::bind(address) {
            Ok(socket) => break socket,
            Err(error) => {
                if listener_kind == DnsListenerKind::Host && error.kind() == ErrorKind::AddrInUse {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if !remaining.is_zero() {
                        thread::sleep(HOST_UDP_BIND_RETRY_INTERVAL.min(remaining));
                        if Instant::now() < deadline {
                            continue;
                        }
                    }
                }
                return Err(dns_startup_error(
                    listener_kind,
                    Protocol::Udp,
                    DnsStartupOperation::Bind,
                    error,
                    diagnostics,
                ));
            }
        }
    };
    let tcp = TcpListener::bind(address).map_err(|error| {
        dns_startup_error(
            listener_kind,
            Protocol::Tcp,
            DnsStartupOperation::Bind,
            error,
            diagnostics,
        )
    })?;
    udp.set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|error| {
            dns_startup_error(
                listener_kind,
                Protocol::Udp,
                DnsStartupOperation::Configure,
                error,
                diagnostics,
            )
        })?;
    tcp.set_nonblocking(true).map_err(|error| {
        dns_startup_error(
            listener_kind,
            Protocol::Tcp,
            DnsStartupOperation::Configure,
            error,
            diagnostics,
        )
    })?;
    Ok((udp, tcp))
}

fn dns_startup_error(
    listener_kind: DnsListenerKind,
    protocol: Protocol,
    operation: DnsStartupOperation,
    error: std::io::Error,
    diagnostics: &mut dyn Write,
) -> DnsMediationError {
    // Error text, addresses and errno are not journal diagnostics: they may contain job data.
    let reason = match error.kind() {
        ErrorKind::AddrInUse => "address_in_use",
        ErrorKind::AddrNotAvailable => "address_unavailable",
        ErrorKind::PermissionDenied => "permission_denied",
        _ => "other",
    };
    let _ = writeln!(
        diagnostics,
        "{}",
        serde_json::json!({"fence_dns_startup": {
            "listener": listener_kind,
            "protocol": protocol,
            "operation": operation,
            "reason": reason,
        }})
    );
    let message = match (operation, protocol) {
        (DnsStartupOperation::Bind, Protocol::Udp) => {
            "failed to bind a fixed local DNS proxy listener"
        }
        (DnsStartupOperation::Bind, Protocol::Tcp) => {
            "failed to bind a fixed local DNS proxy stream listener"
        }
        (DnsStartupOperation::Configure, Protocol::Udp) => {
            "failed to configure a fixed local DNS proxy listener"
        }
        (DnsStartupOperation::Configure, Protocol::Tcp) => {
            "failed to configure a fixed local DNS proxy stream listener"
        }
    };
    DnsMediationError::new("dns_proxy_bind_failed", message)
}

fn spawn_supervised_worker<F>(
    name: &'static str,
    stop: Arc<AtomicBool>,
    events: SyncSender<ResidentWorkerEvent>,
    worker: F,
) -> Result<JoinHandle<()>, DnsMediationError>
where
    F: FnOnce(&AtomicBool) -> Result<(), DnsMediationError> + Send + 'static,
{
    thread::Builder::new()
        .name(format!("fence-{name}"))
        .spawn(move || {
            if events.send(ResidentWorkerEvent::Started(name)).is_err() {
                return;
            }
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker(&stop)));
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let event = match outcome {
                Ok(Ok(())) => ResidentWorkerEvent::Fatal {
                    worker: name,
                    code: "resident_worker_exited",
                    message: "required resident worker exited unexpectedly",
                },
                Ok(Err(error)) => ResidentWorkerEvent::Fatal {
                    worker: name,
                    code: error.code,
                    message: "required resident worker encountered a fatal failure",
                },
                Err(_) => ResidentWorkerEvent::Fatal {
                    worker: name,
                    code: "resident_worker_panicked",
                    message: "required resident worker panicked",
                },
            };
            let _ = events.send(event);
        })
        .map_err(|_| {
            DnsMediationError::new(
                "resident_worker_spawn_failed",
                "failed to start a required resident worker",
            )
        })
}

fn shutdown_dns_workers(stop: &AtomicBool, threads: &mut Vec<JoinHandle<()>>) {
    stop.store(true, Ordering::Relaxed);
    for thread in threads.drain(..) {
        let _ = thread.join();
    }
}

struct HostUdpQuery {
    bytes: Vec<u8>,
    client: DnsQueryClient,
    received: Instant,
}

// A host check may need the machine's own name. This exact local answer
// must not wait for an upstream lookup, firewall transaction or report lock.
fn dispatch_host_udp(
    local_name: &str,
    forward: &SyncSender<HostUdpQuery>,
    bytes: &[u8],
    client: DnsQueryClient,
) -> Result<Option<Vec<u8>>, DnsMediationError> {
    if let Some(DnsQueryDispatch::Local(reply)) = local_name_dispatch(
        local_name,
        bytes,
        parse_dns_question(bytes).as_ref(),
        Some(client),
    ) {
        return Ok(reply);
    }
    match forward.try_send(HostUdpQuery {
        bytes: bytes.to_vec(),
        client,
        received: Instant::now(),
    }) {
        Ok(()) => Ok(None),
        Err(TrySendError::Full(_)) => Ok(server_failure_response(bytes)),
        Err(TrySendError::Disconnected(_)) => Err(DnsMediationError::new(
            "resident_worker_channel_disconnected",
            "host DNS workers disconnected",
        )),
    }
}

fn forward_host_udp(
    socket: &UdpSocket,
    recorder: &ObservationRecorder,
    queue: &Mutex<Receiver<HostUdpQuery>>,
    stop: &AtomicBool,
) -> Result<(), DnsMediationError> {
    while !stop.load(Ordering::Relaxed) {
        // Release the receiver before starting any work on the request.
        let next = queue
            .lock()
            .expect("host DNS queue poisoned")
            .recv_timeout(RESIDENT_IDLE_INTERVAL);
        let query = match next {
            Ok(query) => query,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if query.received.elapsed() >= DNS_FORWARD_TIMEOUT {
            send_udp_retryable_failure(socket, &query.bytes, query.client.socket.peer);
            continue;
        }
        answer_udp(socket, recorder, &query.bytes, query.client)?;
    }
    Ok(())
}

fn serve_udp(
    socket: &UdpSocket,
    listener_kind: DnsListenerKind,
    recorder: &ObservationRecorder,
    forward: Option<&SyncSender<HostUdpQuery>>,
    stop: &AtomicBool,
) -> Result<(), DnsMediationError> {
    let listener = socket.local_addr().map_err(|_| {
        DnsMediationError::new(
            "dns_udp_listener_failed",
            "resident UDP DNS listener address could not be verified",
        )
    })?;
    let mut query = [0_u8; MAX_DNS_PACKET_BYTES];
    while !stop.load(Ordering::Relaxed) {
        let (length, peer) = match socket.recv_from(&mut query) {
            Ok(received) => received,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                return Err(DnsMediationError::new(
                    "dns_udp_listener_failed",
                    "resident UDP DNS listener failed",
                ));
            }
        };
        let bytes = &query[..length];
        let client = DnsQueryClient {
            listener_kind,
            socket: DnsClientSocket {
                protocol: SocketProtocol::Udp,
                accepted_inode: None,
                peer,
                listener,
            },
        };
        if let Some(forward) = forward {
            if let Some(reply) = dispatch_host_udp(&recorder.local_name, forward, bytes, client)? {
                let _ = socket.send_to(&reply, peer);
            }
        } else {
            answer_udp(socket, recorder, bytes, client)?;
        }
    }
    Ok(())
}

fn answer_udp(
    socket: &UdpSocket,
    recorder: &ObservationRecorder,
    bytes: &[u8],
    client: DnsQueryClient,
) -> Result<(), DnsMediationError> {
    let peer = client.socket.peer;
    let parsed_question = parse_dns_question(bytes);
    let (upstream_query, response_classification) =
        match query_for_upstream(recorder, bytes, parsed_question.as_ref(), Some(client))? {
            DnsQueryDispatch::Local(reply) => {
                if let Some(response) = reply {
                    let _ = socket.send_to(&response, peer);
                }
                return Ok(());
            }
            DnsQueryDispatch::Forward(query, classification_override) => {
                if let Some((hostname, query_type)) = &parsed_question {
                    recorder.record_query(hostname, *query_type, true, classification_override);
                }
                (query, classification_override)
            }
            DnsQueryDispatch::Refused(classification_override) => {
                record_rejected_query(recorder, parsed_question.as_ref(), classification_override);
                if let Some(response) = refused_response(bytes) {
                    let _ = socket.send_to(&response, peer);
                }
                return Ok(());
            }
            DnsQueryDispatch::RetryableFailure(classification_override) => {
                record_rejected_query(recorder, parsed_question.as_ref(), classification_override);
                send_udp_retryable_failure(socket, bytes, peer);
                return Ok(());
            }
        };
    let Ok(mut response) = forward_upstream_udp(
        recorder.cloud.dns_endpoint(),
        upstream_query,
        recorder.scope,
    ) else {
        recorder.record_upstream_request_failure();
        send_udp_retryable_failure(socket, bytes, peer);
        return Ok(());
    };
    restore_client_query_id(&mut response, bytes);
    let disposition = parsed_question
        .as_ref()
        .map(|(hostname, query_type)| {
            recorder.record_response(hostname, *query_type, &response, response_classification)
        })
        .unwrap_or(DnsResponseDisposition::ForwardOriginal);
    let Some((output, _)) =
        dns_response_for_disposition(bytes, response, disposition, Instant::now(), Duration::ZERO)
    else {
        return Ok(());
    };
    let _ = socket.send_to(&output, peer);
    Ok(())
}

fn send_udp_retryable_failure(socket: &UdpSocket, query: &[u8], peer: std::net::SocketAddr) {
    if let Some(response) = server_failure_response(query) {
        let _ = socket.send_to(&response, peer);
    }
}

struct DnsTcpClientCompletion {
    slot: usize,
    result: Result<(), DnsMediationError>,
}

struct DnsTcpClientPool {
    shutdown: Arc<AtomicBool>,
    sender: SyncSender<DnsTcpClientCompletion>,
    receiver: Receiver<DnsTcpClientCompletion>,
    slots: [Option<JoinHandle<()>>; MAX_DNS_TCP_CLIENTS],
}

impl DnsTcpClientPool {
    fn new() -> Self {
        let (sender, receiver) = mpsc::sync_channel(MAX_DNS_TCP_CLIENTS);
        Self {
            shutdown: Arc::new(AtomicBool::new(false)),
            sender,
            receiver,
            slots: std::array::from_fn(|_| None),
        }
    }

    fn free_slot(&self) -> Option<usize> {
        self.slots.iter().position(Option::is_none)
    }

    fn complete(&mut self, completion: DnsTcpClientCompletion) -> Result<(), DnsMediationError> {
        let worker = self
            .slots
            .get_mut(completion.slot)
            .and_then(Option::take)
            .ok_or_else(|| {
                DnsMediationError::new(
                    "dns_tcp_listener_failed",
                    "resident TCP DNS client reported an invalid worker slot",
                )
            })?;
        worker.join().map_err(|_| {
            DnsMediationError::new(
                "dns_tcp_client_panicked",
                "resident TCP DNS client worker panicked",
            )
        })?;
        completion.result
    }

    fn drain(&mut self) -> Result<(), DnsMediationError> {
        loop {
            match self.receiver.try_recv() {
                Ok(completion) => self.complete(completion)?,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    return Err(DnsMediationError::new(
                        "dns_tcp_listener_failed",
                        "resident TCP DNS client supervision disconnected",
                    ));
                }
            }
        }
    }

    fn wait(&mut self) -> Result<(), DnsMediationError> {
        match self.receiver.recv_timeout(DNS_TCP_POLL_INTERVAL) {
            Ok(completion) => self.complete(completion),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(()),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(DnsMediationError::new(
                "dns_tcp_listener_failed",
                "resident TCP DNS client supervision disconnected",
            )),
        }
    }

    fn spawn<F>(&mut self, slot: usize, work: F) -> Result<(), DnsMediationError>
    where
        F: FnOnce(Arc<AtomicBool>) -> Result<(), DnsMediationError> + Send + 'static,
    {
        let sender = self.sender.clone();
        let shutdown = Arc::clone(&self.shutdown);
        let worker = thread::Builder::new()
            .name(format!("fence-dns-tcp-client-{slot}"))
            .spawn(move || {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(shutdown)));
                let result = match result {
                    Ok(result) => result,
                    Err(_) => Err(DnsMediationError::new(
                        "dns_tcp_client_panicked",
                        "resident TCP DNS client worker panicked",
                    )),
                };
                let _ = sender.send(DnsTcpClientCompletion { slot, result });
            })
            .map_err(|_| {
                DnsMediationError::new(
                    "dns_tcp_client_spawn_failed",
                    "failed to start a bounded resident TCP DNS client worker",
                )
            })?;
        self.slots[slot] = Some(worker);
        Ok(())
    }
}

impl Drop for DnsTcpClientPool {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        for slot in &mut self.slots {
            if let Some(worker) = slot.take() {
                let _ = worker.join();
            }
        }
    }
}

fn serve_tcp(
    listener: TcpListener,
    listener_kind: DnsListenerKind,
    recorder: ObservationRecorder,
    stop: &AtomicBool,
    upstream_address: &str,
) -> Result<(), DnsMediationError> {
    let mut pool = DnsTcpClientPool::new();
    while !stop.load(Ordering::Relaxed) {
        pool.drain()?;
        let Some(slot) = pool.free_slot() else {
            pool.wait()?;
            continue;
        };

        let (client, peer) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(DNS_TCP_POLL_INTERVAL);
                continue;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                return Err(DnsMediationError::new(
                    "dns_tcp_listener_failed",
                    "resident TCP DNS listener failed",
                ));
            }
        };
        let client_recorder = recorder.clone();
        let client_upstream_address = upstream_address.to_owned();
        pool.spawn(slot, move |shutdown| {
            serve_tcp_client(
                client,
                peer,
                listener_kind,
                client_recorder,
                &client_upstream_address,
                shutdown.as_ref(),
            )
        })?;
    }
    Ok(())
}

fn serve_tcp_client(
    mut client: TcpStream,
    peer: std::net::SocketAddr,
    listener_kind: DnsListenerKind,
    recorder: ObservationRecorder,
    upstream_address: &str,
    shutdown: &AtomicBool,
) -> Result<(), DnsMediationError> {
    if set_dns_tcp_deadlines(&client).is_err() {
        return Ok(());
    }
    let Ok(local) = client.local_addr() else {
        return Ok(());
    };

    let accepted_inode = fs::metadata(format!("/proc/self/fd/{}", client.as_raw_fd()))
        .ok()
        .map(|metadata| metadata.ino());
    for _ in 0..MAX_DNS_TCP_FRAMES_PER_CLIENT {
        if shutdown.load(Ordering::Acquire) || recorder.shutdown.load(Ordering::Acquire) {
            return Ok(());
        }

        let frame_deadline = Instant::now() + DNS_FORWARD_TIMEOUT;
        let mut length = [0_u8; 2];
        if read_tcp_exact_until(&mut client, &mut length, frame_deadline, shutdown).is_err() {
            return Ok(());
        }
        let query_length = usize::from(u16::from_be_bytes(length));
        if query_length == 0 || query_length > MAX_DNS_PACKET_BYTES {
            return Ok(());
        }
        let mut query = vec![0_u8; query_length];
        if read_tcp_exact_until(&mut client, &mut query, frame_deadline, shutdown).is_err() {
            return Ok(());
        }
        let parsed_question = parse_dns_question(&query);
        let query_client = DnsQueryClient {
            listener_kind,
            socket: DnsClientSocket {
                protocol: SocketProtocol::Tcp,
                accepted_inode,
                peer,
                listener: local,
            },
        };
        let (upstream_query, response_classification) = match query_for_upstream(
            &recorder,
            &query,
            parsed_question.as_ref(),
            Some(query_client),
        )? {
            DnsQueryDispatch::Local(reply) => {
                if let Some(response) = reply
                    && !write_tcp_dns_response(
                        &mut client,
                        &response,
                        Instant::now() + DNS_FORWARD_TIMEOUT,
                        shutdown,
                    )
                {
                    return Ok(());
                }
                continue;
            }
            DnsQueryDispatch::Forward(query, classification_override) => {
                if let Some((hostname, query_type)) = &parsed_question {
                    recorder.record_query(hostname, *query_type, true, classification_override);
                }
                (query, classification_override)
            }
            DnsQueryDispatch::Refused(classification_override) => {
                record_rejected_query(&recorder, parsed_question.as_ref(), classification_override);
                if let Some(response) = refused_response(&query)
                    && !write_tcp_dns_response(
                        &mut client,
                        &response,
                        Instant::now() + DNS_FORWARD_TIMEOUT,
                        shutdown,
                    )
                {
                    return Ok(());
                }
                continue;
            }
            DnsQueryDispatch::RetryableFailure(classification_override) => {
                record_rejected_query(&recorder, parsed_question.as_ref(), classification_override);
                if !write_tcp_retryable_failure(&mut client, &query, shutdown) {
                    return Ok(());
                }
                continue;
            }
        };
        let Ok(mut response) =
            forward_upstream_udp(upstream_address, upstream_query, recorder.scope)
        else {
            recorder.record_upstream_request_failure();
            if !write_tcp_retryable_failure(&mut client, &query, shutdown) {
                return Ok(());
            }
            continue;
        };
        restore_client_query_id(&mut response, &query);
        let disposition = parsed_question
            .as_ref()
            .map(|(hostname, query_type)| {
                recorder.record_response(hostname, *query_type, &response, response_classification)
            })
            .unwrap_or(DnsResponseDisposition::ForwardOriginal);
        let Some((output, write_until)) = dns_response_for_disposition(
            &query,
            response,
            disposition,
            Instant::now(),
            DNS_FORWARD_TIMEOUT,
        ) else {
            continue;
        };
        if !write_tcp_dns_response(&mut client, &output, write_until, shutdown) {
            return Ok(());
        }
    }
    Ok(())
}

fn read_tcp_exact_until(
    client: &mut TcpStream,
    mut remaining: &mut [u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::io::Result<()> {
    while !remaining.is_empty() {
        if shutdown.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "resident TCP DNS client was stopped",
            ));
        }
        let remaining_time = deadline.saturating_duration_since(Instant::now());
        if remaining_time.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "resident TCP DNS frame exceeded its deadline",
            ));
        }
        client.set_read_timeout(Some(remaining_time.min(DNS_TCP_POLL_INTERVAL)))?;
        match client.read(remaining) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "resident TCP DNS frame ended before completion",
                ));
            }
            Ok(length) => remaining = &mut remaining[length..],
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_tcp_all_until(
    client: &mut TcpStream,
    mut remaining: &[u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::io::Result<()> {
    while !remaining.is_empty() {
        if shutdown.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "resident TCP DNS client was stopped",
            ));
        }
        let remaining_time = deadline.saturating_duration_since(Instant::now());
        if remaining_time.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "resident TCP DNS response exceeded its deadline",
            ));
        }
        client.set_write_timeout(Some(remaining_time.min(DNS_TCP_POLL_INTERVAL)))?;
        match client.write(remaining) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "resident TCP DNS response could not be written",
                ));
            }
            Ok(length) => remaining = &remaining[length..],
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_tcp_dns_response(
    client: &mut TcpStream,
    response: &[u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> bool {
    let Ok(length) = u16::try_from(response.len()) else {
        return false;
    };
    write_tcp_all_until(client, &length.to_be_bytes(), deadline, shutdown).is_ok()
        && write_tcp_all_until(client, response, deadline, shutdown).is_ok()
}

fn write_tcp_retryable_failure(
    client: &mut TcpStream,
    query: &[u8],
    shutdown: &AtomicBool,
) -> bool {
    let Some(response) = server_failure_response(query) else {
        return false;
    };
    write_tcp_dns_response(
        client,
        &response,
        Instant::now() + DNS_FORWARD_TIMEOUT,
        shutdown,
    )
}

fn randomize_upstream_id(query: &mut [u8]) -> std::io::Result<()> {
    fs::File::open("/dev/urandom")?.read_exact(&mut query[..2])
}

fn forward_upstream_udp(
    upstream_address: &str,
    mut query: Vec<u8>,
    scope: DnsEvidenceScope,
) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + DNS_FORWARD_TIMEOUT;
    if scope.is_block() {
        randomize_upstream_id(&mut query)?;
    }
    let upstream = UdpSocket::bind("0.0.0.0:0")?;
    upstream.connect(upstream_address)?;
    exchange_upstream_udp(&upstream, &query, deadline, None)
}

fn exchange_upstream_udp(
    upstream: &UdpSocket,
    query: &[u8],
    deadline: Instant,
    cancellation: Option<&AtomicBool>,
) -> std::io::Result<Vec<u8>> {
    let remaining = || {
        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() || cancellation.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(ErrorKind::TimedOut);
        }
        Ok(timeout)
    };
    let resolver = upstream.peer_addr()?;
    upstream.set_write_timeout(Some(remaining()?))?;
    upstream.send(query)?;

    let mut response = [0_u8; MAX_DNS_PACKET_BYTES];
    loop {
        let mut timeout = remaining()?;
        if cancellation.is_some() {
            timeout = timeout.min(STARTUP_PREHYDRATION_CANCELLATION_INTERVAL);
        }
        upstream.set_read_timeout(Some(timeout))?;
        // Linux can retain datagrams queued between bind and connect.
        match upstream.recv_from(&mut response) {
            Ok((_, sender)) if sender != resolver => continue,
            Ok((length, _)) => {
                remaining()?;
                if !response_matches_upstream_query(&response[..length], query) {
                    return Err(ErrorKind::InvalidData.into());
                }
                return Ok(response[..length].to_vec());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

fn set_dns_tcp_deadlines(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(DNS_FORWARD_TIMEOUT))?;
    stream.set_write_timeout(Some(DNS_FORWARD_TIMEOUT))
}

fn response_matches_upstream_query(response: &[u8], upstream_query: &[u8]) -> bool {
    response.len() >= 2 && upstream_query.len() >= 2 && response[..2] == upstream_query[..2]
}

fn parse_complete_dns_response(
    packet: &[u8],
    queried_hostname: &str,
    query_type: u16,
) -> Option<DnsAnswerRecords> {
    parse_dns_answer_records(packet, queried_hostname, query_type).map(|(records, _)| records)
}

fn parse_dns_answer_records(
    packet: &[u8],
    queried_hostname: &str,
    query_type: u16,
) -> Option<(DnsAnswerRecords, Vec<usize>)> {
    if !(12..=MAX_DNS_PACKET_BYTES).contains(&packet.len()) {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    if flags & 0x8000 == 0
        || flags & 0x0200 != 0
        || question_count != 1
        || parse_dns_question(packet) != Some((queried_hostname.to_owned(), query_type))
    {
        return None;
    }

    let question_name_end = skip_dns_name(packet, 12)?;
    if question_name_end + 4 > packet.len()
        || u16::from_be_bytes([packet[question_name_end], packet[question_name_end + 1]])
            != query_type
        || u16::from_be_bytes([packet[question_name_end + 2], packet[question_name_end + 3]]) != 1
    {
        return None;
    }

    let answer_count = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let record_count = answer_count
        .checked_add(usize::from(u16::from_be_bytes([packet[8], packet[9]])))
        .and_then(|count| {
            count.checked_add(usize::from(u16::from_be_bytes([packet[10], packet[11]])))
        });
    let record_count = record_count?;
    let mut records = DnsAnswerRecords::default();
    let mut name_bytes = vec![false; packet.len()];
    let mut ttl_offsets = Vec::new();
    let mut offset = question_name_end + 4;
    for record_index in 0..record_count {
        let owner_offset = offset;
        let owner_end = skip_dns_name(packet, owner_offset)?;
        if owner_end + 10 > packet.len() {
            return None;
        }
        let record_type = u16::from_be_bytes([packet[owner_end], packet[owner_end + 1]]);
        let record_class = u16::from_be_bytes([packet[owner_end + 2], packet[owner_end + 3]]);
        let ttl_seconds = u32::from_be_bytes([
            packet[owner_end + 4],
            packet[owner_end + 5],
            packet[owner_end + 6],
            packet[owner_end + 7],
        ]);
        let data_length = usize::from(u16::from_be_bytes([
            packet[owner_end + 8],
            packet[owner_end + 9],
        ]));
        let data_offset = owner_end + 10;
        let data_end = data_offset.checked_add(data_length)?;
        if data_end > packet.len() {
            return None;
        }
        offset = data_end;

        let owner_is_root = packet.get(owner_offset) == Some(&0);
        let owner = if owner_is_root {
            None
        } else {
            Some(parse_dns_name(packet, owner_offset, &mut name_bytes)?)
        };
        if record_class == 1 {
            match record_type {
                1 | 28 if record_type != query_type => {
                    return None;
                }
                1 if data_length != 4 || owner_is_root || record_index >= answer_count => {
                    return None;
                }
                28 if data_length != 16 || owner_is_root || record_index >= answer_count => {
                    return None;
                }
                5 if owner_is_root
                    || record_index >= answer_count
                    || skip_dns_name(packet, data_offset) != Some(data_end) =>
                {
                    return None;
                }
                1 => records.addresses.push(DnsAddressAnswer {
                    hostname: owner.expect("A owner checked above"),
                    address: IpAddr::V4(Ipv4Addr::new(
                        packet[data_offset],
                        packet[data_offset + 1],
                        packet[data_offset + 2],
                        packet[data_offset + 3],
                    )),
                    ttl_seconds,
                }),
                28 => {
                    let mut bytes = [0_u8; 16];
                    bytes.copy_from_slice(&packet[data_offset..data_end]);
                    records.addresses.push(DnsAddressAnswer {
                        hostname: owner.expect("AAAA owner checked above"),
                        address: IpAddr::V6(Ipv6Addr::from(bytes)),
                        ttl_seconds,
                    });
                }
                5 => records.aliases.push(DnsCnameAnswer {
                    owner: owner.expect("CNAME owner checked above"),
                    target: parse_dns_name(packet, data_offset, &mut name_bytes)?,
                    ttl_seconds,
                }),
                _ => continue,
            }
            // Change only address and CNAME answer TTLs, never OPT flags or
            // signed fields such as the RRSIG Original TTL.
            ttl_offsets.push(owner_end + 4);
        }
    }
    // Compression must not let rewriting a TTL change a name we just validated.
    // Check after all records, including indirect pointers and terminating bytes.
    let ttl_is_name = ttl_offsets
        .iter()
        .any(|&ttl| name_bytes[ttl..ttl + 4].contains(&true));
    (offset == packet.len() && !ttl_is_name).then_some((records, ttl_offsets))
}

// Never treat a workflow-selected name or a cloud search suffix as the local host.
// Invalid VM names and collisions are rejected before any resolver changes.
fn checked_local_name(
    raw: &str,
    policy: &RuntimeHostnamePolicy,
) -> Result<String, DnsMediationError> {
    let name = crate::config::normalize_hostname(raw).ok_or_else(|| {
        DnsMediationError::new(
            "local_hostname_unverified",
            "the kernel host name could not be verified",
        )
    })?;
    if policy.exact_entry(&name).is_some()
        || !policy.user_wildcard_transports(&name).is_empty()
        || matches_constrained_dynamic_actions_suffix_hostname(&name, policy)
        || matches_constrained_dynamic_githubapp_suffix_hostname(&name, policy)
        || matches_results_storage_hostname(&name)
    {
        return Err(DnsMediationError::new(
            "local_hostname_conflict",
            "the kernel host name conflicts with the network policy",
        ));
    }
    Ok(name)
}

// A DNS-dependent sudo probe must resolve the VM itself even with no search list.
// Reply locally, without a network grant, observation, or upstream query. Unsupported
// shapes and non-host clients get only a local refusal (or a drop if unparseable).
fn local_name_dispatch(
    local_name: &str,
    query: &[u8],
    parsed: Option<&(String, u16)>,
    client: Option<DnsQueryClient>,
) -> Option<DnsQueryDispatch> {
    if local_name.is_empty() {
        return None;
    }
    let mut rest = query.get(12..)?;
    for label in local_name.split('.') {
        if usize::from(*rest.first()?) != label.len()
            || !rest
                .get(1..=label.len())?
                .eq_ignore_ascii_case(label.as_bytes())
        {
            return None;
        }
        rest = &rest[1 + label.len()..];
    }
    if rest.first() != Some(&0) {
        return None;
    }
    let reject = || Some(DnsQueryDispatch::Local(refused_response(query)));
    let Some((parsed_name, ty)) = parsed else {
        return reject();
    };
    let Some(client) = client else {
        return reject();
    };
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if local_name.contains('.')
        || local_name == "localhost"
        || client.listener_kind != DnsListenerKind::Host
        || !client.socket.peer.ip().is_loopback()
        || !client.socket.listener.ip().is_loopback()
        || !matches_supported_block_query_type(*ty)
        || flags & !0x0110 != 0
        || query[4..12] != [0, 1, 0, 0, 0, 0, 0, 0]
        || rest.len() != 5
        || parsed_name != local_name
        || rest[1..3] != ty.to_be_bytes()
        || rest[3..5] != [0, 1]
    {
        return reject();
    }
    let mut reply = query.to_vec();
    reply[2..4].copy_from_slice(&(0x8080 | (flags & 0x0110)).to_be_bytes());
    if *ty == 1 {
        reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
        // Name pointer, IN A, zero TTL, 127.0.1.1. IPv6 requests receive NODATA.
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 1, 1]);
    }
    Some(DnsQueryDispatch::Local(Some(reply)))
}

fn query_for_upstream(
    recorder: &ObservationRecorder,
    query: &[u8],
    parsed_question: Option<&(String, u16)>,
    client: Option<DnsQueryClient>,
) -> Result<DnsQueryDispatch, DnsMediationError> {
    if let Some(local) = local_name_dispatch(&recorder.local_name, query, parsed_question, client) {
        return Ok(local);
    }
    let Some((hostname, query_type)) = parsed_question else {
        return Ok(if recorder.scope.is_block() {
            DnsQueryDispatch::Refused(None)
        } else {
            DnsQueryDispatch::Forward(query.to_vec(), None)
        });
    };
    let upstream = if recorder.scope.is_block() {
        let Some(canonical) = canonical_block_query(hostname, *query_type, query) else {
            return Ok(DnsQueryDispatch::Refused(None));
        };
        canonical
    } else {
        query.to_vec()
    };
    let authorization = recorder.forward_query(hostname, *query_type, client)?;
    Ok(match authorization {
        DnsQueryAuthorization::RetryOverTcp => {
            // TC and RA, with NOERROR. The TCP request will be checked independently.
            DnsQueryDispatch::Local(question_only_response(query, 0x0280))
        }
        DnsQueryAuthorization::Forward(classification) => {
            DnsQueryDispatch::Forward(upstream, classification)
        }
        DnsQueryAuthorization::Refused(classification) => DnsQueryDispatch::Refused(classification),
        DnsQueryAuthorization::RetryableFailure(classification) => {
            DnsQueryDispatch::RetryableFailure(classification)
        }
    })
}

fn record_rejected_query(
    recorder: &ObservationRecorder,
    parsed_question: Option<&(String, u16)>,
    classification_override: Option<&'static str>,
) {
    if let Some((hostname, query_type)) = parsed_question {
        recorder.record_query(hostname, *query_type, false, classification_override);
    }
}

fn canonical_block_query(hostname: &str, query_type: u16, query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12
        || u16::from_be_bytes([query[4], query[5]]) != 1
        || !matches_supported_block_query_type(query_type)
    {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & 0xf800 != 0 {
        return None;
    }
    let mut offset = 12;
    loop {
        let length = usize::from(*query.get(offset)?);
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 || offset.checked_add(length)? > query.len() {
            return None;
        }
        offset += length;
    }
    if offset + 4 > query.len()
        || u16::from_be_bytes([query[offset], query[offset + 1]]) != query_type
        || u16::from_be_bytes([query[offset + 2], query[offset + 3]]) != 1
    {
        return None;
    }
    canonical_dns_query(hostname, query_type, flags & 0x0110)
}

fn canonical_dns_query(hostname: &str, query_type: u16, flags: u16) -> Option<Vec<u8>> {
    if !matches_supported_block_query_type(query_type) {
        return None;
    }
    let hostname = normalize_hostname(hostname)?;
    let mut canonical = Vec::with_capacity(hostname.len() + 18);
    canonical.extend_from_slice(&0_u16.to_be_bytes());
    canonical.extend_from_slice(&(flags & 0x0110).to_be_bytes());
    canonical.extend_from_slice(&1_u16.to_be_bytes());
    canonical.extend_from_slice(&0_u16.to_be_bytes());
    canonical.extend_from_slice(&0_u16.to_be_bytes());
    canonical.extend_from_slice(&0_u16.to_be_bytes());
    for label in hostname.split('.') {
        canonical.push(u8::try_from(label.len()).ok()?);
        canonical.extend_from_slice(label.as_bytes());
    }
    canonical.push(0);
    canonical.extend_from_slice(&query_type.to_be_bytes());
    canonical.extend_from_slice(&1_u16.to_be_bytes());
    Some(canonical)
}

fn restore_client_query_id(response: &mut [u8], query: &[u8]) {
    if response.len() >= 2 && query.len() >= 2 {
        response[..2].copy_from_slice(&query[..2]);
    }
}

fn refused_response(query: &[u8]) -> Option<Vec<u8>> {
    question_only_response(query, 0x0005)
}

fn dns_response_for_disposition(
    query: &[u8],
    mut response: Vec<u8>,
    disposition: DnsResponseDisposition,
    now: Instant,
    write_budget: Duration,
) -> Option<(Vec<u8>, Instant)> {
    let write_until = now + write_budget;
    match disposition {
        DnsResponseDisposition::ForwardOriginal => Some((response, write_until)),
        DnsResponseDisposition::LimitAnswerTtls {
            lifetime,
            ttl_offsets,
        } => {
            if now >= lifetime.covered_until {
                return Some((server_failure_response(query)?, write_until));
            }
            // UDP sends a datagram now. TCP must write the whole frame by this same
            // deadline; shorten its write window, not the grant, for a short-lived answer.
            let write_until = write_until.min(lifetime.covered_until);
            let remaining = lifetime
                .cache_until
                .saturating_duration_since(write_until)
                .as_secs();
            let limit = u32::try_from(remaining).unwrap_or(u32::MAX);
            for offset in ttl_offsets {
                let ttl: &mut [u8; 4] = (&mut response[offset..offset + 4])
                    .try_into()
                    .expect("four-byte TTL from this DNS answer");
                *ttl = u32::from_be_bytes(*ttl).min(limit).to_be_bytes();
            }
            Some((response, write_until))
        }
        DnsResponseDisposition::RetryableFailure => {
            Some((server_failure_response(query)?, write_until))
        }
    }
}

fn server_failure_response(query: &[u8]) -> Option<Vec<u8>> {
    question_only_response(query, 0x0002)
}

fn question_only_response(query: &[u8], response_flags: u16) -> Option<Vec<u8>> {
    if query.len() < 12 || u16::from_be_bytes([query[4], query[5]]) != 1 {
        return None;
    }
    let mut offset = 12;
    loop {
        let length = usize::from(*query.get(offset)?);
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 || offset.checked_add(length)? > query.len() {
            return None;
        }
        offset += length;
    }
    let question_end = offset.checked_add(4)?;
    if question_end > query.len() {
        return None;
    }
    let mut response = query[..question_end].to_vec();
    let flags = u16::from_be_bytes([response[2], response[3]]);
    response[2..4].copy_from_slice(&(0x8000 | (flags & 0x7900) | response_flags).to_be_bytes());
    response[6..12].fill(0);
    Some(response)
}

fn parse_dns_question(packet: &[u8]) -> Option<(String, u16)> {
    if packet.len() < 12 || u16::from_be_bytes([packet[4], packet[5]]) == 0 {
        return None;
    }
    let mut offset = 12;
    let mut labels = Vec::new();
    while offset < packet.len() {
        let length = usize::from(packet[offset]);
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 || offset + length > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset..offset + length]).ok()?;
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        offset += length;
    }
    if labels.is_empty() || offset + 4 > packet.len() {
        return None;
    }
    Some((
        labels.join("."),
        u16::from_be_bytes([packet[offset], packet[offset + 1]]),
    ))
}

fn parse_dns_name(packet: &[u8], offset: usize, name_bytes: &mut [bool]) -> Option<String> {
    let mut current = offset;
    let mut labels = Vec::new();
    let mut pointers_followed = 0;
    loop {
        let length = *packet.get(current)?;
        name_bytes[current] = true;
        if length == 0 {
            break;
        }
        if length & 0xc0 == 0xc0 {
            let next = *packet.get(current + 1)?;
            name_bytes[current + 1] = true;
            current = usize::from(length & 0x3f) << 8 | usize::from(next);
            pointers_followed += 1;
            if pointers_followed > MAX_DERIVED_CNAME_DEPTH as usize {
                return None;
            }
            continue;
        }
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        current += 1;
        let end = current.checked_add(usize::from(length))?;
        let label = std::str::from_utf8(packet.get(current..end)?).ok()?;
        name_bytes[current..end].fill(true);
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        current = end;
    }
    normalize_hostname(&labels.join("."))
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *packet.get(offset)?;
        if length == 0 {
            return Some(offset + 1);
        }
        if length & 0xc0 == 0xc0 {
            packet.get(offset + 1)?;
            return Some(offset + 2);
        }
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        offset = offset.checked_add(usize::from(length) + 1)?;
        if offset > packet.len() {
            return None;
        }
    }
}

fn remove_expired_cname_authorizations(state: &mut CnameAuthorizationState, now: Instant) {
    state
        .active
        .retain(|_, authorization| authorization.expires_at > now);
}

fn bound_materialization_ttl(
    ttl_seconds: u32,
    authorization_remaining: Option<Duration>,
) -> Option<u32> {
    let mut bounded_ttl = ttl_seconds.clamp(1, MAX_DYNAMIC_TTL_SECONDS);
    if let Some(remaining) = authorization_remaining {
        let remaining_seconds = u32::try_from(remaining.as_secs()).unwrap_or(u32::MAX);
        if remaining_seconds == 0 {
            return None;
        }
        bounded_ttl = bounded_ttl.min(remaining_seconds);
    }
    Some(bounded_ttl)
}

fn platform_transport_policy() -> (Vec<HostnamePolicyOrigin>, Vec<HostnameTransport>) {
    (
        vec![HostnamePolicyOrigin::Platform],
        vec![HostnameTransport {
            protocol: Protocol::Tcp,
            port: 443,
        }],
    )
}

fn direct_hostname_policy(
    hostname: &str,
    state: &CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
) -> Option<(Vec<HostnamePolicyOrigin>, Vec<HostnameTransport>)> {
    let mut origins = BTreeSet::new();
    let mut transports = BTreeSet::new();
    if let Some(entry) = hostname_policy.exact_entry(hostname) {
        origins.extend(entry.origins.iter().copied());
        transports.extend(entry.transports.iter().copied());
    }
    if state.bounded_actions_suffix.contains(hostname)
        || state.bounded_githubapp_suffix.contains(hostname)
        || state.runner_authorized_results_storage.contains(hostname)
    {
        let (platform_origins, platform_transports) = platform_transport_policy();
        origins.extend(platform_origins);
        transports.extend(platform_transports);
    }
    if state.bounded_user_wildcard.contains(hostname) {
        let wildcard_transports = hostname_policy.user_wildcard_transports(hostname);
        if !wildcard_transports.is_empty() {
            origins.insert(HostnamePolicyOrigin::User);
            transports.extend(wildcard_transports);
        }
    }
    (!origins.is_empty() && !transports.is_empty()).then(|| {
        (
            origins.into_iter().collect(),
            transports.into_iter().collect(),
        )
    })
}

fn hostname_policy_for_authorized_name(
    hostname: &str,
    state: &CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
) -> Option<(Vec<HostnamePolicyOrigin>, Vec<HostnameTransport>)> {
    if let Some(policy) = direct_hostname_policy(hostname, state, hostname_policy) {
        return Some(policy);
    }
    cname_policy_for_authorized_name(hostname, state, hostname_policy)
}

fn cname_policy_for_authorized_name(
    hostname: &str,
    state: &CnameAuthorizationState,
    _hostname_policy: &RuntimeHostnamePolicy,
) -> Option<(Vec<HostnamePolicyOrigin>, Vec<HostnameTransport>)> {
    state.active.get(hostname).map(|authorization| {
        (
            authorization.origins.clone(),
            authorization.transports.clone(),
        )
    })
}

fn user_wildcard_capacity_rejected(
    hostname: &str,
    state: &CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
) -> bool {
    cname_policy_for_authorized_name(hostname, state, hostname_policy).is_none()
        && !state.bounded_user_wildcard.contains(hostname)
        && !hostname_policy
            .user_wildcard_transports(hostname)
            .is_empty()
        && state.bounded_user_wildcard.len() >= MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS
}

fn admit_user_wildcard_hostname(
    hostname: &str,
    state: &mut CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
) {
    if cname_policy_for_authorized_name(hostname, state, hostname_policy).is_some()
        || state.bounded_user_wildcard.contains(hostname)
        || hostname_policy
            .user_wildcard_transports(hostname)
            .is_empty()
    {
        return;
    }
    if state.bounded_user_wildcard.len() >= MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS {
        state.bounded_user_wildcard_truncated = true;
        return;
    }
    state.bounded_user_wildcard.insert(hostname.to_owned());
}

fn authorized_hostname(
    hostname: &str,
    state: &mut CnameAuthorizationState,
    now: Instant,
    hostname_policy: &RuntimeHostnamePolicy,
    provenance: DnsQueryProvenance,
) -> bool {
    remove_expired_cname_authorizations(state, now);
    if requires_runner_results_storage_provenance(hostname, state, hostname_policy)
        && provenance != DnsQueryProvenance::TrustedRunnerWorker
        && !(hostname_policy.allow_github_artifacts
            && provenance == DnsQueryProvenance::OptInGithubArtifact)
    {
        return false;
    }
    if cname_policy_for_authorized_name(hostname, state, hostname_policy).is_some() {
        return true;
    }
    if matches_results_storage_hostname(hostname) && hostname_policy.exact_entry(hostname).is_none()
    {
        if !state.runner_authorized_results_storage.contains(hostname)
            && state.runner_authorized_results_storage.len() >= MAX_RESULTS_STORAGE_AUTHORIZATIONS
        {
            state.runner_authorized_results_storage_truncated = true;
            return false;
        }
        if state
            .runner_authorized_results_storage
            .insert(hostname.to_owned())
            && provenance == DnsQueryProvenance::OptInGithubArtifact
        {
            state
                .artifact_authorized_results_storage
                .insert(hostname.to_owned());
        }
        admit_user_wildcard_hostname(hostname, state, hostname_policy);
        return hostname_policy_for_authorized_name(hostname, state, hostname_policy).is_some();
    }
    admit_user_wildcard_hostname(hostname, state, hostname_policy);
    if matches_constrained_dynamic_githubapp_suffix_hostname(hostname, hostname_policy) {
        if !state.bounded_githubapp_suffix.contains(hostname)
            && state.bounded_githubapp_suffix.len() >= MAX_DYNAMIC_GITHUBAPP_SUFFIX_AUTHORIZATIONS
        {
            state.bounded_githubapp_suffix_truncated = true;
        } else {
            state.bounded_githubapp_suffix.insert(hostname.to_owned());
        }
        return hostname_policy_for_authorized_name(hostname, state, hostname_policy).is_some();
    }
    if matches_constrained_dynamic_actions_suffix_hostname(hostname, hostname_policy) {
        if !state.bounded_actions_suffix.contains(hostname)
            && state.bounded_actions_suffix.len() >= MAX_DYNAMIC_ACTIONS_SUFFIX_AUTHORIZATIONS
        {
            state.bounded_actions_suffix_truncated = true;
        } else {
            state.bounded_actions_suffix.insert(hostname.to_owned());
        }
    }
    hostname_policy_for_authorized_name(hostname, state, hostname_policy).is_some()
}

fn validate_dns_response_lineage(
    queried_hostname: &str,
    records: &DnsAnswerRecords,
    state: &CnameAuthorizationState,
    now: Instant,
    hostname_policy: &RuntimeHostnamePolicy,
) -> Result<ValidatedDnsResponse, DnsResponseValidationError> {
    let policy = hostname_policy_for_authorized_name(queried_hostname, state, hostname_policy)
        .ok_or(DnsResponseValidationError::AuthorizationChanged)?;
    let requires_runner_provenance =
        requires_runner_results_storage_provenance(queried_hostname, state, hostname_policy);
    let mut forbidden = BTreeSet::from([queried_hostname.to_owned()]);
    let mut depth = 0_u8;
    let mut lineage_expiry: Option<Instant> = None;
    let mut root_authorization = None;
    if direct_hostname_policy(queried_hostname, state, hostname_policy).is_none() {
        let authorization = state
            .active
            .get(queried_hostname)
            .ok_or(DnsResponseValidationError::AuthorizationChanged)?;
        depth = authorization.depth;
        lineage_expiry = Some(authorization.expires_at);
        if authorization
            .expires_at
            .saturating_duration_since(now)
            .is_zero()
        {
            return Err(DnsResponseValidationError::AuthorizationChanged);
        }
        root_authorization = Some(authorization.clone());
    }

    let mut edges = BTreeMap::<String, DnsCnameAnswer>::new();
    let retains_lineage = !records.addresses.is_empty();
    for alias in &records.aliases {
        if alias.owner == alias.target {
            return Err(DnsResponseValidationError::Invalid);
        }
        match edges.entry(alias.owner.clone()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(alias.clone());
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if entry.get().target != alias.target {
                    return Err(DnsResponseValidationError::Invalid);
                }
                let ttl_seconds = entry.get().ttl_seconds.min(alias.ttl_seconds);
                entry.get_mut().ttl_seconds = ttl_seconds;
            }
        }
    }

    let mut current = queried_hostname.to_owned();
    let mut new_authorization_names = BTreeSet::new();
    let mut authorizations = Vec::new();
    while let Some(alias) = edges.remove(&current) {
        if matches_results_storage_hostname(&alias.target)
            && requires_runner_results_storage_provenance(&alias.target, state, hostname_policy)
        {
            return Err(DnsResponseValidationError::Invalid);
        }
        depth = depth
            .checked_add(1)
            .filter(|value| *value <= MAX_DERIVED_CNAME_DEPTH)
            .ok_or(DnsResponseValidationError::Invalid)?;
        if !forbidden.insert(alias.target.clone()) {
            return Err(DnsResponseValidationError::Invalid);
        }
        let edge_expiry = now
            + Duration::from_secs(u64::from(
                alias.ttl_seconds.clamp(1, MAX_DYNAMIC_TTL_SECONDS),
            ));
        lineage_expiry =
            Some(lineage_expiry.map_or(edge_expiry, |existing| existing.min(edge_expiry)));
        let expiry = lineage_expiry.ok_or(DnsResponseValidationError::Invalid)?;
        let observed_ttl_seconds = u32::try_from(expiry.saturating_duration_since(now).as_secs())
            .ok()
            .filter(|ttl| *ttl > 0)
            .ok_or(DnsResponseValidationError::Invalid)?;
        if retains_lineage
            && !state.active.contains_key(&alias.target)
            && new_authorization_names.insert(alias.target.clone())
            && state
                .active
                .len()
                .saturating_add(new_authorization_names.len())
                > MAX_DERIVED_CNAME_AUTHORIZATIONS
        {
            return Err(DnsResponseValidationError::Capacity);
        }
        if retains_lineage {
            authorizations.push((
                alias.target.clone(),
                ActiveCnameAuthorization {
                    source_hostname: current,
                    origins: policy.0.clone(),
                    transports: policy.1.clone(),
                    requires_runner_provenance,
                    observed_ttl_seconds,
                    depth,
                    expires_at: expiry,
                },
            ));
        }
        current = alias.target;
    }
    if !edges.is_empty() {
        return Err(DnsResponseValidationError::Invalid);
    }

    // A resolver can return a fully rooted CNAME chain without an address for
    // the requested family. Validate the complete chain and treat it as NODATA,
    // retain none of it because no terminal address proved a materializable
    // response-local lineage.
    if records.addresses.is_empty() {
        return Ok(ValidatedDnsResponse {
            authorizations: Vec::new(),
            materializations: Vec::new(),
            policy,
            requires_runner_provenance,
            root_authorization,
            valid_until: None,
        });
    }

    let mut materializations = Vec::new();
    let mut response_expiry = lineage_expiry;
    for answer in &records.addresses {
        if answer.hostname != current {
            return Err(DnsResponseValidationError::Invalid);
        }
        let remaining = lineage_expiry.map(|expiry| expiry.saturating_duration_since(now));
        let ttl_seconds = bound_materialization_ttl(answer.ttl_seconds, remaining)
            .ok_or(DnsResponseValidationError::Invalid)?;
        let address_expiry = now + Duration::from_secs(u64::from(ttl_seconds));
        response_expiry =
            Some(response_expiry.map_or(address_expiry, |existing| existing.min(address_expiry)));
        materializations.extend(policy.1.iter().map(|transport| PendingMaterialization {
            source_hostname: queried_hostname.to_owned(),
            hostname: answer.hostname.clone(),
            address: answer.address,
            protocol: transport.protocol,
            port: transport.port,
            origins: policy.0.clone(),
            ttl_seconds,
            expires_at: address_expiry,
        }));
    }
    if let Some(expiry) = response_expiry {
        let observed_ttl_seconds = u32::try_from(expiry.saturating_duration_since(now).as_secs())
            .ok()
            .filter(|ttl| *ttl > 0)
            .ok_or(DnsResponseValidationError::Invalid)?;
        for (_, authorization) in &mut authorizations {
            authorization.expires_at = authorization.expires_at.min(expiry);
            authorization.observed_ttl_seconds =
                authorization.observed_ttl_seconds.min(observed_ttl_seconds);
        }
    }
    let materializations = coalesce_pending_materializations(materializations)
        .into_iter()
        .collect::<Vec<_>>();
    if materializations.len() > MAX_MATERIALIZATIONS_PER_UPDATE {
        return Err(DnsResponseValidationError::Capacity);
    }
    Ok(ValidatedDnsResponse {
        authorizations,
        materializations,
        policy,
        requires_runner_provenance,
        root_authorization,
        valid_until: response_expiry,
    })
}

fn commit_staged_dns_response(
    state: &mut CnameAuthorizationState,
    queried_hostname: &str,
    response: ValidatedDnsResponse,
    now: Instant,
    hostname_policy: &RuntimeHostnamePolicy,
) -> Result<(), MaterializationRejectionReason> {
    remove_expired_cname_authorizations(state, now);
    let root_is_unchanged = match response.root_authorization.as_ref() {
        Some(expected) => {
            direct_hostname_policy(queried_hostname, state, hostname_policy).is_none()
                && state.active.get(queried_hostname) == Some(expected)
        }
        None => direct_hostname_policy(queried_hostname, state, hostname_policy).is_some(),
    };
    if !root_is_unchanged
        || response
            .valid_until
            .is_some_and(|valid_until| valid_until <= now)
        || hostname_policy_for_authorized_name(queried_hostname, state, hostname_policy)
            != Some(response.policy.clone())
        || requires_runner_results_storage_provenance(queried_hostname, state, hostname_policy)
            != response.requires_runner_provenance
    {
        return Err(MaterializationRejectionReason::AuthorizationChanged);
    }
    let new_authorizations = response
        .authorizations
        .iter()
        .map(|(hostname, _)| hostname)
        .filter(|hostname| !state.active.contains_key(*hostname))
        .collect::<BTreeSet<_>>()
        .len();
    if state.active.len().saturating_add(new_authorizations) > MAX_DERIVED_CNAME_AUTHORIZATIONS {
        state.truncated = true;
        return Err(MaterializationRejectionReason::Capacity);
    }
    if commit_dns_response_authorizations(state, response) {
        Ok(())
    } else {
        Err(MaterializationRejectionReason::AuthorizationChanged)
    }
}

fn commit_dns_response_authorizations(
    state: &mut CnameAuthorizationState,
    response: ValidatedDnsResponse,
) -> bool {
    if response
        .authorizations
        .iter()
        .any(|(hostname, authorization)| {
            state.active.get(hostname).is_some_and(|existing| {
                existing.origins != authorization.origins
                    || existing.transports != authorization.transports
                    || existing.requires_runner_provenance
                        != authorization.requires_runner_provenance
            })
        })
    {
        return false;
    }
    for (hostname, authorization) in response.authorizations {
        // A different validated parent can converge on an already authorized
        // name with the same effective policy. Keep the existing lineage and
        // expiry so the new response cannot refresh or reparent that grant.
        if state.active.get(&hostname).is_some_and(|existing| {
            existing.source_hostname != authorization.source_hostname
                || existing.depth != authorization.depth
        }) {
            continue;
        }
        state.active.insert(hostname, authorization);
    }
    true
}

fn requires_runner_results_storage_provenance(
    hostname: &str,
    state: &CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
) -> bool {
    if is_trusted_results_storage_hostname(hostname)
        && matches_exact_platform_hostname(hostname, hostname_policy)
    {
        return false;
    }
    if matches_results_storage_hostname(hostname)
        || state.runner_authorized_results_storage.contains(hostname)
    {
        return true;
    }
    state
        .active
        .get(hostname)
        .is_some_and(|authorization| authorization.requires_runner_provenance)
}

fn retain_address_answers(
    observation: &mut RetainedObservation,
    answers: impl IntoIterator<Item = DnsAddressAnswer>,
) {
    for answer in answers {
        observation.minimum_observed_ttl_seconds = Some(
            observation
                .minimum_observed_ttl_seconds
                .map_or(answer.ttl_seconds, |existing| {
                    existing.min(answer.ttl_seconds)
                }),
        );
        if observation.resolved_addresses.contains(&answer.address) {
            continue;
        }
        if observation.resolved_addresses.len() < MAX_RETAINED_ADDRESSES_PER_OBSERVATION {
            observation.resolved_addresses.insert(answer.address);
        } else {
            observation.addresses_truncated = true;
        }
    }
}

fn normalize_hostname(hostname: &str) -> Option<String> {
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    if hostname.ends_with('.') {
        return None;
    }
    let hostname = hostname.to_ascii_lowercase();
    if hostname.is_empty() || hostname.len() > 253 {
        return None;
    }
    hostname
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        .then_some(hostname)
}

#[cfg(test)]
fn matches_selected_profile_pattern(
    hostname: &str,
    hostname_policy: &RuntimeHostnamePolicy,
) -> bool {
    matches_actions_suffix_hostname(hostname)
        || matches_constrained_dynamic_githubapp_suffix_hostname(hostname, hostname_policy)
        || hostname_policy
            .exact_entry(hostname)
            .is_some_and(|entry| entry.origins.contains(&HostnamePolicyOrigin::Platform))
        || hostname == "actions-results-receiver-production.githubapp.com"
}

fn matches_exact_platform_hostname(
    hostname: &str,
    hostname_policy: &RuntimeHostnamePolicy,
) -> bool {
    hostname_policy
        .exact_entry(hostname)
        .is_some_and(|entry| entry.origins.contains(&HostnamePolicyOrigin::Platform))
}

#[cfg(test)]
fn matches_actions_suffix_hostname(hostname: &str) -> bool {
    hostname.ends_with(".actions.githubusercontent.com")
        && hostname != "actions.githubusercontent.com"
}

fn matches_constrained_dynamic_actions_suffix_hostname(
    hostname: &str,
    hostname_policy: &RuntimeHostnamePolicy,
) -> bool {
    let Some(prefix) = hostname.strip_suffix(".actions.githubusercontent.com") else {
        return false;
    };
    let labels: Vec<&str> = prefix.split('.').collect();
    !matches_exact_platform_hostname(hostname, hostname_policy)
        && !labels.is_empty()
        && labels.len() <= MAX_DYNAMIC_ACTIONS_SUFFIX_PREFIX_LABELS
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn matches_constrained_dynamic_githubapp_suffix_hostname(
    hostname: &str,
    hostname_policy: &RuntimeHostnamePolicy,
) -> bool {
    if !hostname_policy.allow_dynamic_githubapp_suffix {
        return false;
    }
    let Some(prefix) = hostname.strip_suffix(".githubapp.com") else {
        return false;
    };
    let labels: Vec<&str> = prefix.split('.').collect();
    !matches_exact_platform_hostname(hostname, hostname_policy)
        && !labels.is_empty()
        && labels.len() <= MAX_DYNAMIC_GITHUBAPP_SUFFIX_PREFIX_LABELS
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn matches_supported_block_query_type(query_type: u16) -> bool {
    matches!(query_type, 1 | 28)
}

fn policy_classification(
    hostname: &str,
    authorizations: &CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
) -> &'static str {
    if let Some((origins, _)) = direct_hostname_policy(hostname, authorizations, hostname_policy) {
        let wildcard = authorizations.bounded_user_wildcard.contains(hostname);
        return match (
            origins.contains(&HostnamePolicyOrigin::Platform),
            origins.contains(&HostnamePolicyOrigin::User),
        ) {
            (true, true) => "platform_and_user_allowlist",
            (true, false) => {
                if authorizations.bounded_actions_suffix.contains(hostname)
                    || authorizations.bounded_githubapp_suffix.contains(hostname)
                {
                    "dynamic_platform"
                } else if authorizations
                    .artifact_authorized_results_storage
                    .contains(hostname)
                {
                    "artifact_authorized_results_storage"
                } else if authorizations
                    .runner_authorized_results_storage
                    .contains(hostname)
                {
                    "runner_authorized_results_storage"
                } else {
                    "platform_profile"
                }
            }
            (false, true) => {
                if wildcard {
                    "user_wildcard_allowlist"
                } else {
                    "user_allowlist"
                }
            }
            (false, false) => "outside_policy",
        };
    }
    if let Some(authorization) = authorizations.active.get(hostname) {
        if authorization.requires_runner_provenance {
            return if artifact_authorized_cname_lineage(hostname, authorizations) {
                "artifact_authorized_results_storage_cname_derived"
            } else {
                "runner_authorized_results_storage_cname_derived"
            };
        }
        return if authorization.origins.contains(&HostnamePolicyOrigin::User) {
            "user_cname_derived"
        } else {
            "platform_cname_derived"
        };
    }
    "outside_policy"
}

fn artifact_authorized_cname_lineage(
    hostname: &str,
    authorizations: &CnameAuthorizationState,
) -> bool {
    let mut current = hostname;
    for _ in 0..=MAX_DERIVED_CNAME_DEPTH {
        if authorizations
            .artifact_authorized_results_storage
            .contains(current)
        {
            return true;
        }
        let Some(authorization) = authorizations.active.get(current) else {
            return false;
        };
        current = &authorization.source_hostname;
    }
    false
}

fn query_type_name(query_type: u16) -> String {
    match query_type {
        1 => "a".to_owned(),
        28 => "aaaa".to_owned(),
        value => format!("type_{value}"),
    }
}

#[cfg(test)]
fn evidence_from_state(
    state: &ObservationState,
    routing_status: &'static str,
    scope: DnsEvidenceScope,
) -> DnsMediationEvidence {
    let config = parse_and_normalize(
        br#"{"schema_version":1,"mode":"block","invocation_id":"evidence","allowlist":[]}"#,
    )
    .expect("test hostname policy must parse");
    let hostname_policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
    evidence_from_state_and_authorizations(
        Cloud::Azure,
        state,
        routing_status,
        scope.report(false),
        &CnameAuthorizationState::default(),
        &hostname_policy,
        &initial_resident_health(
            scope.mode(),
            scope.lockdown_posture() != LockdownPosture::StandardBlock,
        ),
    )
}

fn evidence_from_state_and_authorizations(
    cloud: Cloud,
    state: &ObservationState,
    routing_status: &'static str,
    report: DnsReportScope,
    cname_authorizations: &CnameAuthorizationState,
    hostname_policy: &RuntimeHostnamePolicy,
    resident_health: &ResidentHealth,
) -> DnsMediationEvidence {
    let DnsReportScope {
        scope,
        hosted_egress_active,
    } = report;
    DnsMediationEvidence {
        cloud,
        runtime_evidence_schema_version: RUNTIME_EVIDENCE_SCHEMA_VERSION,
        status: scope.status(),
        profile_realization_id: scope.profile_realization_id(),
        platform_profile_id: GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID,
        authorized_domain_patterns: authorized_domain_patterns(hostname_policy),
        bootstrap_hostnames: hostname_policy.platform_hostnames(),
        hostname_policy: hostname_policy.clone(),
        mode: scope.mode(),
        allow_github_artifacts: hostname_policy.allow_github_artifacts,
        hosted_egress_active,
        protection_available: scope.protection_available(),
        resident_health: resident_health.clone(),
        routing_status,
        host_dns_routing: match scope {
            DnsEvidenceScope::ProtectedHostAudit
            | DnsEvidenceScope::ProtectedHostBlock
            | DnsEvidenceScope::ProtectedHostBlockDegraded => {
                "direct_client_to_root_resident_mediator"
            }
            _ => "local_mediator_test_only",
        },
        docker_dns_routing: if !resident_health
            .workers
            .iter()
            .any(|worker| worker.name == "docker_udp_dns")
        {
            if scope.lockdown_posture() == LockdownPosture::StandardBlock {
                "not_configured_standard_block"
            } else {
                "not_present"
            }
        } else {
            match scope {
                DnsEvidenceScope::ProtectedHostAudit
                | DnsEvidenceScope::ProtectedHostBlock
                | DnsEvidenceScope::ProtectedHostBlockDegraded => "local_root_resident_mediator",
                _ => "local_mediator_test_only",
            }
        },
        answer_attribution_status: "bounded_reportable_hostname_answers_only",
        proxy_policy_status: match scope {
            DnsEvidenceScope::ProtectedHostAudit => {
                "audit_forwards_while_simulating_name_authorization"
            }
            DnsEvidenceScope::SelectedProfileRuntimeTest
            | DnsEvidenceScope::ProtectedHostBlock
            | DnsEvidenceScope::ProtectedHostBlockDegraded => {
                "block_forwards_exact_roots_bounded_user_wildcard_names_actions_suffix_names_githubapp_suffix_names_results_storage_and_bounded_cname_descendants"
            }
        },
        observations: state
            .retained
            .iter()
            .map(
                |((hostname, query_type, classification), observation)| DnsObservation {
                    hostname: hostname.clone(),
                    query_type: query_type_name(*query_type),
                    policy_classification: classification,
                    occurrences: observation.occurrences,
                    resolved_addresses: observation
                        .resolved_addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    minimum_observed_ttl_seconds: observation.minimum_observed_ttl_seconds,
                    addresses_truncated: observation.addresses_truncated,
                },
            )
            .collect(),
        observations_truncated: state.truncated,
        bounded_actions_suffix_authorizations: cname_authorizations
            .bounded_actions_suffix
            .iter()
            .cloned()
            .collect(),
        bounded_actions_suffix_authorizations_truncated: cname_authorizations
            .bounded_actions_suffix_truncated,
        bounded_githubapp_suffix_authorizations: cname_authorizations
            .bounded_githubapp_suffix
            .iter()
            .cloned()
            .collect(),
        bounded_githubapp_suffix_authorizations_truncated: cname_authorizations
            .bounded_githubapp_suffix_truncated,
        bounded_user_wildcard_authorizations: cname_authorizations
            .bounded_user_wildcard
            .iter()
            .cloned()
            .collect(),
        bounded_user_wildcard_authorizations_truncated: cname_authorizations
            .bounded_user_wildcard_truncated,
        user_wildcard_request_rejections: state.user_wildcard_request_rejections,
        runner_authorized_results_storage: cname_authorizations
            .runner_authorized_results_storage
            .iter()
            .map(|hostname| DnsResultsStorageAuthorization {
                hostname: hostname.clone(),
                authorization_origin: if cname_authorizations
                    .artifact_authorized_results_storage
                    .contains(hostname)
                {
                    "opt_in_github_artifact_dns"
                } else {
                    "pinned_runner_worker_dns"
                },
            })
            .collect(),
        runner_authorized_results_storage_truncated: cname_authorizations
            .runner_authorized_results_storage_truncated,
        results_storage_authorization_count: state.results_storage_authorization_count,
        results_storage_attribution_failures: state.results_storage_attribution_failures,
        results_storage_request_rejections: state.results_storage_request_rejections,
        derived_cname_authorizations: cname_authorizations
            .active
            .iter()
            .map(|(hostname, authorization)| DnsDerivedCnameAuthorization {
                hostname: hostname.clone(),
                source_hostname: authorization.source_hostname.clone(),
                observed_ttl_seconds: authorization.observed_ttl_seconds,
                depth: authorization.depth,
            })
            .collect(),
        derived_cname_authorizations_truncated: cname_authorizations.truncated,
        excluded_unretained_query_count: state.excluded_unretained_query_count,
        blocked_non_profile_query_count: state.blocked_non_profile_query_count,
        materialization_batch_count: state.materialization_batch_count,
        materialization_request_rejections: state.materialization_request_rejections,
        materialization_rejection_reasons: state.materialization_rejection_reasons,
        materialization_update_max_milliseconds: state.materialization_update_max_milliseconds,
        hostname_refresh_warnings: state.hostname_refresh_warnings,
        upstream_request_failures: state.upstream_request_failures,
        limitations: {
            let mut values = match scope {
                DnsEvidenceScope::ProtectedHostAudit => {
                    protected_dns_audit_limitations(hostname_policy.has_user_wildcards())
                }
                DnsEvidenceScope::SelectedProfileRuntimeTest => vec![
                    "selected_profile_runtime_test_only_no_public_activation",
                    "test_only_evidence_path_does_not_activate_default_planning_descriptor",
                    "bounded_actions_suffix_dns_authorization_remains_an_egress_limitation",
                    "actions_suffix_authorizations_are_limited_to_8_unique_names_and_two_prefix_labels",
                    "bounded_githubapp_suffix_dns_authorization_remains_an_egress_limitation",
                    "githubapp_suffix_authorizations_are_limited_to_8_unique_single_label_names",
                    "block_dns_queries_are_canonicalized_before_upstream_forwarding",
                    "dns_query_timing_and_count_remain_egress_limitations",
                    "post_ready_codeload_traffic_is_not_authorized",
                    "runner_authorized_results_storage_accounts_remain_egress_channels",
                    "static_results_storage_compatibility_account_remains_an_egress_channel",
                    "results_storage_authorization_is_limited_to_four_runner_requested_accounts",
                    "cname_descendants_are_bounded_ttl_derived_authorizations",
                    "dns_cname_descendants_may_delegate_to_external_dns_operator_names",
                    "required_bootstrap_roots_prehydrated_before_ready_with_fixed_max_ttl",
                    "bootstrap_roots_refresh_every_5_seconds",
                    "https_materialization_expiry_includes_30_second_refresh_overlap",
                    "dns_answers_materialize_only_bounded_profile_or_cname_descendant_https_addresses",
                    "approved_workflow_bootstrap_https_destinations_remain_egress_channels",
                    "resolved_workflow_bootstrap_ip_addresses_may_serve_additional_destinations",
                    "root_resident_dns_upstream_channel_remains_an_egress_limitation",
                ],
                DnsEvidenceScope::ProtectedHostBlock => protected_dns_scope_limitations(
                    false,
                    hostname_policy.allow_dynamic_githubapp_suffix,
                    hostname_policy.has_user_wildcards(),
                    hostname_policy.allow_github_artifacts,
                ),
                DnsEvidenceScope::ProtectedHostBlockDegraded => protected_dns_scope_limitations(
                    true,
                    hostname_policy.allow_dynamic_githubapp_suffix,
                    hostname_policy.has_user_wildcards(),
                    hostname_policy.allow_github_artifacts,
                ),
            };
            if scope.is_block() && cloud == Cloud::Azure {
                values.push("azure_instance_metadata_tcp_80_remains_an_egress_channel");
            }
            values
        },
    }
}

fn protected_dns_scope_limitations(
    degraded: bool,
    allow_dynamic_githubapp_suffix: bool,
    has_user_wildcards: bool,
    allow_github_artifacts: bool,
) -> Vec<&'static str> {
    let mut limitations = vec![
        "bounded_actions_suffix_dns_authorization_remains_an_egress_limitation",
        "actions_suffix_authorizations_are_limited_to_8_unique_names_and_two_prefix_labels",
        "block_dns_queries_are_canonicalized_before_upstream_forwarding",
        "dns_query_timing_and_count_remain_egress_limitations",
        "post_ready_codeload_traffic_is_not_authorized",
        "runner_authorized_results_storage_accounts_remain_egress_channels",
        "static_results_storage_compatibility_account_remains_an_egress_channel",
        "results_storage_authorization_is_limited_to_four_runner_requested_accounts",
        "later_workflow_code_can_reach_authorized_results_storage_addresses",
        "cname_descendants_are_bounded_ttl_derived_authorizations",
        "dns_cname_descendants_may_delegate_to_external_dns_operator_names",
        "required_bootstrap_roots_prehydrated_before_ready_with_fixed_max_ttl",
        "bootstrap_roots_refresh_every_5_seconds",
        "https_materialization_expiry_includes_30_second_refresh_overlap",
        "dns_answers_materialize_only_bounded_workflow_bootstrap_or_cname_descendant_https_addresses",
        "approved_workflow_bootstrap_https_destinations_remain_egress_channels",
        "resolved_workflow_bootstrap_ip_addresses_may_serve_additional_destinations",
        "root_resident_dns_upstream_channel_remains_an_egress_limitation",
    ];
    limitations.extend(githubapp_profile_limitations(
        allow_dynamic_githubapp_suffix,
    ));
    limitations.extend(user_wildcard_limitations(has_user_wildcards));
    limitations.extend(github_artifact_compatibility_limitations(
        allow_github_artifacts,
    ));
    if degraded {
        limitations.push("container_control_preserved_invalidates_containment");
    }
    limitations
}

fn protected_dns_audit_limitations(has_user_wildcards: bool) -> Vec<&'static str> {
    let mut limitations = vec![
        "audit_observation_only_no_containment_claim",
        "audit_routes_host_dns_directly_and_docker_dns_separately_through_local_root_resident_mediator",
        "audit_forwards_dns_while_simulating_name_authorization",
        "dns_query_timing_and_count_remain_egress_limitations",
        "dns_answers_attribute_addresses_without_authorizing_firewall_rules",
        "audit_preserves_passwordless_sudo_and_container_control",
        "later_workflow_code_retains_arbitrary_egress_in_audit_mode",
    ];
    limitations.extend(user_wildcard_limitations(has_user_wildcards));
    limitations
}

fn write_report(path: &Path, evidence: &DnsMediationEvidence) -> Result<(), DnsMediationError> {
    let bytes = serde_json::to_vec(evidence).map_err(|_| {
        DnsMediationError::new(
            "dns_evidence_serialize_failed",
            "failed to serialize bounded DNS mediation evidence",
        )
    })?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(DnsMediationError::new(
            "dns_evidence_report_too_large",
            "DNS mediation evidence exceeds the fixed report limit",
        ));
    }
    atomic_replace_report(path, |file| file.write_all(&bytes)).map_err(|_| {
        DnsMediationError::new(
            "dns_evidence_write_failed",
            "failed to atomically publish DNS mediation evidence",
        )
    })
}

fn write_new_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    created: &mut bool,
) -> Result<(), DnsMediationError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| {
            DnsMediationError::new(
                "dns_evidence_write_failed",
                "failed to create bounded DNS mediation evidence file",
            )
        })?;
    *created = true;
    file.write_all(bytes).map_err(|_| {
        DnsMediationError::new(
            "dns_evidence_write_failed",
            "failed to write bounded DNS mediation evidence file",
        )
    })
}

fn replace_external_file(
    path: &Path,
    bytes: &[u8],
    opened: impl FnOnce(),
) -> Result<(), DnsMediationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() || metadata.file_type().is_symlink() => {
            return Err(DnsMediationError::new(
                "dns_routing_setup_failed",
                "fixed DNS routing configuration is not a regular file",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(DnsMediationError::new(
                "dns_routing_setup_failed",
                "failed to inspect fixed DNS routing configuration",
            ));
        }
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| {
            DnsMediationError::new(
                "dns_routing_setup_failed",
                "failed to write fixed DNS routing configuration",
            )
        })?;
    // A successful open has already created or truncated the configuration.
    opened();
    let metadata = file.metadata().map_err(|_| {
        DnsMediationError::new(
            "dns_routing_setup_failed",
            "failed to inspect fixed DNS routing configuration output",
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(DnsMediationError::new(
            "dns_routing_setup_failed",
            "fixed DNS routing configuration output is not a regular file",
        ));
    }
    file.write_all(bytes).map_err(|_| {
        DnsMediationError::new(
            "dns_routing_setup_failed",
            "failed to persist fixed DNS routing configuration",
        )
    })
}

fn read_optional_external_file(path: &Path) -> Result<Option<Vec<u8>>, DnsMediationError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(DnsMediationError::new(
                "dns_routing_setup_failed",
                "failed to read bounded Docker DNS configuration input",
            ));
        }
    };
    let metadata = file.metadata().map_err(|_| {
        DnsMediationError::new(
            "dns_routing_setup_failed",
            "failed to inspect Docker DNS configuration input",
        )
    })?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_DOCKER_DAEMON_CONFIG_BYTES {
        return Err(DnsMediationError::new(
            "dns_routing_setup_failed",
            "Docker DNS configuration input is not a bounded regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_DOCKER_DAEMON_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            DnsMediationError::new(
                "dns_routing_setup_failed",
                "failed to read bounded Docker DNS configuration input",
            )
        })?;
    if bytes.len() as u64 > MAX_DOCKER_DAEMON_CONFIG_BYTES {
        return Err(DnsMediationError::new(
            "dns_routing_setup_failed",
            "Docker DNS configuration input exceeds its fixed size limit",
        ));
    }
    Ok(Some(bytes))
}

fn verify_docker_dns_route() -> Result<(), DnsMediationError> {
    let Some(bytes) = read_optional_external_file(Path::new(DOCKER_DAEMON_PATH))? else {
        return Err(DnsMediationError::new(
            "dns_routing_verification_failed",
            "Docker DNS routing configuration is unavailable",
        ));
    };
    let document = serde_json::from_slice::<Value>(&bytes).map_err(|_| {
        DnsMediationError::new(
            "dns_routing_verification_failed",
            "Docker DNS routing configuration is not structured JSON",
        )
    })?;
    if document.get("dns") != Some(&Value::Array(vec![Value::String("172.17.0.1".to_owned())])) {
        return Err(DnsMediationError::new(
            "dns_routing_verification_failed",
            "Docker DNS routing configuration drifted from the local mediator",
        ));
    }
    Ok(())
}

fn resolver_mount_id(resolver: &fs::File) -> Option<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", resolver.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:\t"))?
        .parse()
        .ok()
}

fn mount_has_required_options(target: &Path, resolver: &fs::File) -> bool {
    // The host resolver may itself be a mount. Check the visible mount's options,
    // not those of a mount hidden beneath it at the same path.
    let Some(mount_id) = resolver_mount_id(resolver) else {
        return false;
    };
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/proc/self/mountinfo")
    else {
        return false;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_MOUNTINFO_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
        || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_MOUNTINFO_BYTES
    {
        return false;
    }
    let Ok(contents) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Some(target) = target.to_str() else {
        return false;
    };
    mountinfo_has_required_options(contents, target, mount_id)
}

fn mountinfo_has_required_options(contents: &str, target: &str, mount_id: u64) -> bool {
    contents.lines().any(|line| {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || fields[4] != target || fields[0].parse().ok() != Some(mount_id) {
            return false;
        }
        let options = fields[5].split(',').collect::<BTreeSet<_>>();
        ["ro", "nodev", "nosuid"]
            .into_iter()
            .all(|required| options.contains(required))
    })
}

fn fixed_command(
    executables: &TrustedExecutableSet,
    executable: TrustedExecutable,
    arguments: &[&str],
) -> Result<(), DnsMediationError> {
    executables
        .verify_all()
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let mut command = executables
        .command(executable)
        .map_err(|error| DnsMediationError::new(error.code, error.message))?;
    let mut child = command
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| {
            DnsMediationError::new(
                "dns_routing_command_failed",
                "failed to execute a fixed DNS routing command",
            )
        })?;
    let deadline = Instant::now() + DNS_ROUTING_COMMAND_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|_| {
            DnsMediationError::new(
                "dns_routing_command_failed",
                "failed to wait for a fixed DNS routing command",
            )
        })? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DnsMediationError::new(
                "dns_routing_command_timeout",
                "a fixed DNS routing command exceeded its deadline",
            ));
        }
        thread::sleep(RESIDENT_IDLE_INTERVAL);
    };
    if status.success() {
        Ok(())
    } else {
        Err(DnsMediationError::new(
            "dns_routing_command_failed",
            "a fixed DNS routing command reported failure",
        ))
    }
}

mod cloud_pin {
    use super::{DnsMediationError, MAX_MOUNTINFO_BYTES, resolver_mount_id};
    use crate::cloud::{Cloud, classify};
    use std::fs::{File, OpenOptions};
    use std::io::{self, ErrorKind, Read};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    const MAX_DMI_BYTES: u64 = 256;
    const DIR_FLAGS: i32 =
        libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_DIRECTORY;
    const FILE_FLAGS: i32 = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;

    // A board tag can contain an instance identifier. Keep the entire snapshot private:
    // no Debug, Serialize, or error message derived from DMI or mount data.
    #[derive(Clone, Eq, PartialEq)]
    struct Marker {
        inode: u64,
        value: String,
    }

    #[derive(Clone, Eq, PartialEq)]
    pub(super) struct CloudPin {
        pub(super) cloud: Cloud,
        pub(super) hostname: String,
        mount: u64,
        directories: [u64; 5],
        vendor: Marker,
        chassis: Option<Marker>,
        board: Option<Marker>,
    }

    impl CloudPin {
        pub(super) fn capture() -> Result<Self, DnsMediationError> {
            Self::observe().ok_or_else(|| {
                DnsMediationError::new(
                    "cloud_identity_unverified",
                    "reviewed cloud identity could not be verified",
                )
            })
        }

        pub(super) fn verify(&self) -> Result<(), DnsMediationError> {
            self.verify_snapshot(Self::observe())
        }

        fn verify_snapshot(&self, next: Option<Self>) -> Result<(), DnsMediationError> {
            if next.as_ref() == Some(self) {
                return Ok(());
            }
            if next
                .as_ref()
                .is_some_and(|pin| pin.hostname != self.hostname)
            {
                return Err(DnsMediationError::new(
                    "local_hostname_changed",
                    "the kernel host name changed",
                ));
            }
            Err(DnsMediationError::new(
                "cloud_identity_changed",
                "the captured cloud identity could no longer be verified",
            ))
        }

        fn observe() -> Option<Self> {
            let mut directory = OpenOptions::new()
                .read(true)
                .custom_flags(DIR_FLAGS)
                .open("/sys")
                .ok()?;
            let mount = resolver_mount_id(&directory)?;
            let mut directories = [0; 5];
            directories[0] = trusted_inode(&directory, mount, true)?;
            let mountinfo = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAGS)
                .open("/proc/self/mountinfo")
                .ok()?;
            let mounts = bounded_text(mountinfo, MAX_MOUNTINFO_BYTES)?;
            if !pinned_mount(&mounts, mount, "/sys", "sysfs") {
                return None;
            }
            let hostname = kernel_hostname(&mounts)?;
            // Never follow /sys/class/dmi/id or trust a submount. Every component
            // is opened relative to its already checked parent descriptor.
            for (index, name) in ["devices", "virtual", "dmi", "id"].iter().enumerate() {
                directory = open_child(&directory, name, DIR_FLAGS).ok()?;
                directories[index + 1] = trusted_inode(&directory, mount, true)?;
            }
            let vendor = marker(&directory, mount, "sys_vendor")??;
            let chassis = marker(&directory, mount, "chassis_asset_tag")?;
            let board = marker(&directory, mount, "board_asset_tag")?;
            let cloud = classify(
                &vendor.value,
                chassis.as_ref().map(|tag| tag.value.as_str()),
                board.as_ref().map(|tag| tag.value.as_str()),
            )?;
            Some(Self {
                cloud,
                hostname,
                mount,
                directories,
                vendor,
                chassis,
                board,
            })
        }
    }

    fn open_child(parent: &File, name: &str, flags: i32) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(format!("/proc/self/fd/{}/{name}", parent.as_raw_fd()))
    }

    fn trusted_inode(file: &File, mount: u64, directory: bool) -> Option<u64> {
        let metadata = file.metadata().ok()?;
        if resolver_mount_id(file)? != mount
            || !trusted_metadata(metadata.mode(), metadata.uid(), metadata.gid(), directory)
        {
            return None;
        }
        Some(metadata.ino())
    }

    fn trusted_metadata(mode: u32, uid: u32, gid: u32, directory: bool) -> bool {
        let (kind, forbidden) = if directory {
            (libc::S_IFDIR, 0o022)
        } else {
            (libc::S_IFREG, 0o222)
        };
        uid == 0 && gid == 0 && mode & libc::S_IFMT == kind && mode & forbidden == 0
    }

    fn kernel_hostname(mounts: &str) -> Option<String> {
        let mut dir = OpenOptions::new()
            .read(true)
            .custom_flags(DIR_FLAGS)
            .open("/proc")
            .ok()?;
        let id = resolver_mount_id(&dir)?;
        if !pinned_mount(mounts, id, "/proc", "proc") {
            return None;
        }
        trusted_inode(&dir, id, true)?;
        for name in ["sys", "kernel"] {
            dir = open_child(&dir, name, DIR_FLAGS).ok()?;
            trusted_inode(&dir, id, true)?;
        }
        let file = open_child(&dir, "hostname", FILE_FLAGS).ok()?;
        let stat = file.metadata().ok()?;
        if resolver_mount_id(&file)? != id
            || !stat.is_file()
            || stat.uid() != 0
            || stat.gid() != 0
            || stat.mode() & 0o022 != 0
        {
            return None;
        }
        // Linux UTS names are bounded to 64 bytes, plus the procfs newline.
        let mut name = bounded_text(file, 65)?;
        if name.pop()? != '\n' {
            return None;
        }
        Some(name)
    }

    fn pinned_mount(mountinfo: &str, mount: u64, path: &str, kind: &str) -> bool {
        let mut rows = mountinfo.lines().filter(|line| {
            line.split_ascii_whitespace()
                .next()
                .and_then(|id| id.parse::<u64>().ok())
                == Some(mount)
        });
        let Some(row) = rows.next() else {
            return false;
        };
        if rows.next().is_some() {
            return false;
        }
        let Some((mount_fields, filesystem)) = row.split_once(" - ") else {
            return false;
        };
        let mut fields = mount_fields.split_ascii_whitespace();
        fields.nth(3) == Some("/")
            && fields.next() == Some(path)
            && fields.next().is_some()
            && filesystem.split_ascii_whitespace().next() == Some(kind)
    }

    fn bounded_text(input: impl Read, limit: u64) -> Option<String> {
        let mut text = String::new();
        input.take(limit + 1).read_to_string(&mut text).ok()?;
        (text.len() as u64 <= limit).then_some(text)
    }

    fn marker_value(input: impl Read) -> Option<String> {
        let mut text = bounded_text(input, MAX_DMI_BYTES)?;
        // sysfs emits exactly one terminating newline. A present but empty
        // optional field stays distinct from a missing field in the snapshot.
        if text.pop()? != '\n' || !text.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return None;
        }
        Some(text)
    }

    // Outer None means verification failed. Only genuine ENOENT may represent an
    // absent platform-specific marker. classify() still requires the selected marker.
    fn marker(directory: &File, mount: u64, name: &str) -> Option<Option<Marker>> {
        let file = match open_child(directory, name, FILE_FLAGS) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Some(None),
            Err(_) => return None,
        };
        let inode = trusted_inode(&file, mount, false)?;
        let value = marker_value(file)?;
        Some(Some(Marker { inode, value }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn requires_the_root_sysfs_mount_and_trusted_dmi_objects() {
            let sysfs_mount = |contents: &str, id| pinned_mount(contents, id, "/sys", "sysfs");
            let row = "42 1 0:14 / /sys rw,nosuid,nodev - sysfs sysfs rw";
            assert!(sysfs_mount(row, 42));
            assert!(!sysfs_mount(row, 1));
            for invalid in [
                row.replace(" / /sys ", " /devices /sys "),
                row.replace(" /sys ", " /sys/devices "),
                row.replace("- sysfs", "- tmpfs"),
                row.replace(" - ", " "),
                format!("{row}\n{row}"),
            ] {
                assert!(!sysfs_mount(&invalid, 42));
            }
            let dir = libc::S_IFDIR | 0o755;
            let file = libc::S_IFREG | 0o444;
            assert!(trusted_metadata(dir, 0, 0, true));
            assert!(trusted_metadata(file, 0, 0, false));
            assert!(!trusted_metadata(dir | 0o020, 0, 0, true));
            assert!(!trusted_metadata(file | 0o002, 0, 0, false));
            assert!(!trusted_metadata(file | 0o200, 0, 0, false));
            assert!(!trusted_metadata(file, 1000, 0, false));
            assert!(!trusted_metadata(file, 0, 1000, false));
            assert!(!trusted_metadata(libc::S_IFLNK | 0o777, 0, 0, false));
            assert!(!trusted_metadata(dir, 0, 0, false));
        }

        #[test]
        fn only_bounded_single_line_markers_are_admitted() {
            assert_eq!(
                marker_value(b"Amazon EC2\n".as_slice()).as_deref(),
                Some("Amazon EC2")
            );
            assert_eq!(marker_value(b"\n".as_slice()).as_deref(), Some(""));
            for malformed in [
                b"bad".as_slice(),
                b"bad\n\n",
                b"foo\0bar\n",
                b"\xff\n",
                b"\r\n",
                b"",
            ] {
                assert!(marker_value(malformed).is_none());
            }
            let limit = MAX_DMI_BYTES as usize;
            let full = format!("{}\n", "x".repeat(limit - 1));
            let oversized = format!("{}\n", "x".repeat(limit));
            assert!(marker_value(full.as_bytes()).is_some());
            assert!(marker_value(oversized.as_bytes()).is_none());
        }

        #[test]
        fn same_cloud_does_not_hide_changed_board_or_missing_mount_evidence() {
            let pin = CloudPin {
                cloud: Cloud::Aws,
                hostname: "fixture".to_owned(),
                mount: 42,
                directories: [1, 2, 3, 4, 5],
                vendor: Marker {
                    inode: 6,
                    value: "Amazon EC2".to_owned(),
                },
                chassis: None,
                board: Some(Marker {
                    inode: 7,
                    value: "i-0123456789abcdef0".to_owned(),
                }),
            };
            pin.verify_snapshot(Some(pin.clone())).unwrap();
            let mut renamed = pin.clone();
            renamed.hostname = "renamed-fixture".to_owned();
            assert_eq!(
                pin.verify_snapshot(Some(renamed)).unwrap_err().code,
                "local_hostname_changed"
            );
            let mut board = pin.clone();
            board.board.as_mut().unwrap().value = "i-0123456789abcdef1".to_owned();
            let mut directory = pin.clone();
            directory.directories[1] = 88;
            let mut mount = pin.clone();
            mount.mount = 99;
            let mut absent = pin.clone();
            absent.board = None;
            for observed in [
                None,
                Some(board),
                Some(directory),
                Some(mount),
                Some(absent),
            ] {
                let error = pin.verify_snapshot(observed).unwrap_err();
                assert_eq!(error.code, "cloud_identity_changed");
                assert_eq!(
                    error.message,
                    "the captured cloud identity could no longer be verified"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    static TEST_REPORT_ID: AtomicU64 = AtomicU64::new(0);

    fn host_client() -> DnsQueryClient {
        DnsQueryClient {
            listener_kind: DnsListenerKind::Host,
            socket: DnsClientSocket {
                protocol: SocketProtocol::Udp,
                accepted_inode: None,
                peer: "127.0.0.1:42000".parse().unwrap(),
                listener: "127.0.0.1:53".parse().unwrap(),
            },
        }
    }

    #[test]
    fn host_name_must_be_unambiguous_and_not_overlap_any_network_policy() {
        let policy = test_user_wildcard_hostname_policy();
        assert_eq!(
            checked_local_name("Fixture-01", &policy).unwrap(),
            "fixture-01"
        );
        assert_eq!(
            checked_local_name("fixture.example", &policy).unwrap(),
            "fixture.example"
        );
        for invalid in [
            "",
            "012",
            "0x7f000001",
            "127.1",
            "host_name",
            "foo.",
            "bad\nname",
            "-bad",
            "bad-",
        ] {
            let error = checked_local_name(invalid, &policy).unwrap_err();
            assert_eq!(error.code, "local_hostname_unverified");
        }
        for value in [
            "github.com",
            "auth.docker.io",
            "a.actions.githubusercontent.com",
            "prod.githubapp.com",
            "productionresultssa8.blob.core.windows.net",
        ] {
            let error = checked_local_name(value, &policy).unwrap_err();
            assert_eq!(error.code, "local_hostname_conflict");
            assert!(!error.message.contains(value));
        }
        let mut exact = policy;
        let mut entry = exact.exact[0].clone();
        entry.hostname = "fixture-local".into();
        exact.exact.push(entry);
        exact.exact.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        assert_eq!(
            checked_local_name("fixture-local", &exact)
                .unwrap_err()
                .code,
            "local_hostname_conflict"
        );
    }

    #[test]
    fn only_exact_host_queries_get_loopback_and_no_answers_escape_into_evidence_or_policy() {
        for scope in [
            DnsEvidenceScope::ProtectedHostAudit,
            DnsEvidenceScope::ProtectedHostBlock,
        ] {
            let (mut recorder, path) = test_recorder(scope, None);
            recorder.local_name = "fixture-local".into();
            for ty in [1, 28] {
                let mut request = query("Fixture-Local", ty);
                request[..2].copy_from_slice(&[0x12, 0x34]);
                request[2..4].copy_from_slice(&0x0100_u16.to_be_bytes());
                for protocol in [SocketProtocol::Tcp, SocketProtocol::Udp] {
                    let mut client = host_client();
                    client.socket.protocol = protocol;
                    let DnsQueryDispatch::Local(Some(reply)) = query_for_upstream(
                        &recorder,
                        &request,
                        parse_dns_question(&request).as_ref(),
                        Some(client),
                    )
                    .unwrap() else {
                        panic!("host query did not terminate locally")
                    };
                    assert_eq!(&reply[..2], &request[..2]);
                    assert_eq!(&reply[12..request.len()], &request[12..]);
                    assert_eq!(reply[3] & 0x0f, 0);
                    let records = parse_complete_dns_response(&reply, "fixture-local", ty).unwrap();
                    assert!(records.aliases.is_empty());
                    if ty == 1 {
                        assert_eq!(records.addresses.len(), 1);
                        assert_eq!(
                            records.addresses[0].address,
                            IpAddr::V4(Ipv4Addr::new(127, 0, 1, 1))
                        );
                        assert_eq!(records.addresses[0].ttl_seconds, 0);
                    } else {
                        assert!(records.addresses.is_empty());
                    }
                }
            }
            assert!(recorder.state.lock().unwrap().retained.is_empty());
            assert_eq!(
                *recorder.cname_authorizations.lock().unwrap(),
                CnameAuthorizationState::default()
            );
            assert!(!path.exists());
            recorder.refresh_report().unwrap();
            assert!(!fs::read_to_string(&path).unwrap().contains("fixture-local"));
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn malformed_nonhost_and_fully_qualified_local_queries_never_forward_or_become_observations() {
        for scope in [
            DnsEvidenceScope::ProtectedHostAudit,
            DnsEvidenceScope::ProtectedHostBlock,
        ] {
            let (mut recorder, path) = test_recorder(scope, None);
            recorder.local_name = "fixture-local".into();
            let mut docker = host_client();
            docker.listener_kind = DnsListenerKind::Docker;
            let mut external = host_client();
            external.socket.peer = "192.0.2.21:12345".parse().unwrap();
            let valid = query("fixture-local", 1);
            let mut wrong_class = valid.clone();
            *wrong_class.last_mut().unwrap() = 3;
            let mut extra = valid.clone();
            extra.push(0);
            let mut two = valid.clone();
            two[5] = 2;
            let mut malformed = valid.clone();
            malformed.truncate(malformed.len() - 2);
            let mut response = valid.clone();
            response[2] = 0x80;
            for (packet, client) in [
                (valid.clone(), Some(docker)),
                (valid.clone(), Some(external)),
                (valid, None),
                (wrong_class, Some(host_client())),
                (two, Some(host_client())),
                (extra, Some(host_client())),
                (response, Some(host_client())),
                (malformed, Some(host_client())),
                (query("fixture-local", 16), Some(host_client())),
            ] {
                let result = query_for_upstream(
                    &recorder,
                    &packet,
                    parse_dns_question(&packet).as_ref(),
                    client,
                )
                .unwrap();
                assert!(matches!(
                    result,
                    DnsQueryDispatch::Local(None) | DnsQueryDispatch::Local(Some(_))
                ));
                if let DnsQueryDispatch::Local(Some(reply)) = result {
                    assert_eq!(reply[3] & 0x0f, 5);
                }
            }
            let question = query("fixture-local.example", 1);
            let result = query_for_upstream(
                &recorder,
                &question,
                parse_dns_question(&question).as_ref(),
                Some(host_client()),
            )
            .unwrap();
            if scope.is_block() {
                assert!(matches!(result, DnsQueryDispatch::Refused(_)));
            } else {
                assert!(matches!(result, DnsQueryDispatch::Forward(_, _)));
            }
            recorder.local_name = "fixture-local.example".into();
            let DnsQueryDispatch::Local(Some(reply)) = query_for_upstream(
                &recorder,
                &question,
                parse_dns_question(&question).as_ref(),
                Some(host_client()),
            )
            .unwrap() else {
                panic!("qualified host name must never be forwarded")
            };
            assert_eq!(reply[3] & 0x0f, 5);
            assert!(recorder.state.lock().unwrap().retained.is_empty());
            assert!(!path.exists());
        }
    }

    #[test]
    fn reserved_local_aliases_are_rejected_before_materialization_and_reporting() {
        let packet =
            response_with_cname_and_address("github.com", "fixture-local", 60, 30, &[192, 0, 2, 1]);
        assert!(matches!(
            protect_local_name(packet.clone(), "fixture-local", "github.com", 1),
            Err(PrehydrationQueryError::Fatal(_))
        ));
        let good = response_with_address("github.com", 1, 30, &[192, 0, 2, 1]);
        assert_eq!(
            protect_local_name(good.clone(), "fixture-local", "github.com", 1).unwrap(),
            good
        );
        for scope in [
            DnsEvidenceScope::ProtectedHostAudit,
            DnsEvidenceScope::ProtectedHostBlock,
        ] {
            let (mut recorder, path) = test_recorder(scope, None);
            recorder.local_name = "fixture-local".into();
            assert_eq!(
                recorder.record_response("github.com", 1, &packet, None),
                DnsResponseDisposition::RetryableFailure
            );
            assert_eq!(
                *recorder.cname_authorizations.lock().unwrap(),
                CnameAuthorizationState::default()
            );
            assert!(recorder.state.lock().unwrap().retained.is_empty());
            assert!(!path.exists());
        }
    }

    #[test]
    fn cloud_dns_checks_only_the_selected_resolver_and_never_prints_answers() {
        for cloud in [Cloud::Aws, Cloud::Azure] {
            let mut seen = Vec::new();
            let mut journal = Vec::new();
            verify_cloud_dns_with(
                cloud,
                &test_hostname_policy(true),
                |selected, name, kind| {
                    assert_eq!((name, kind), (CLOUD_DNS_PROBE_HOST, 1));
                    seen.push(selected);
                    if seen.len() == 1 {
                        return Err(PrehydrationQueryError::Transient);
                    }
                    Ok(response_with_address(name, kind, 60, &[192, 0, 2, 1]))
                },
                &mut journal,
            )
            .unwrap();
            assert_eq!(seen, [cloud, cloud]);
            let record: Value = serde_json::from_slice(&journal).unwrap();
            assert_eq!(
                record,
                serde_json::json!({"fence_cloud": {"cloud": cloud, "dns_probe":"pass"}})
            );
        }
    }

    #[test]
    fn cloud_dns_disallows_endpoint_fallback_or_untrusted_evidence() {
        let policy = test_hostname_policy(false);
        let good = response_with_address(CLOUD_DNS_PROBE_HOST, 1, 30, &[192, 0, 2, 1]);
        let mut malformed = good.clone();
        malformed[3] |= 3;
        for packet in [
            vec![],
            malformed,
            response_with_address("api.github.com", 1, 30, &[192, 0, 2, 1]),
            response_with_address(CLOUD_DNS_PROBE_HOST, 1, 30, &[169, 254, 169, 254]),
            response_with_address(CLOUD_DNS_PROBE_HOST, 1, 30, &[169, 254, 169, 253]),
        ] {
            let mut attempts = 0;
            let mut journal = Vec::new();
            let err = verify_cloud_dns_with(
                Cloud::Aws,
                &policy,
                |cloud, _, _| {
                    assert_eq!(cloud, Cloud::Aws);
                    attempts += 1;
                    Ok(if attempts == 1 {
                        packet.clone()
                    } else {
                        good.clone()
                    })
                },
                &mut journal,
            )
            .unwrap_err();
            assert_eq!(err.code, "cloud_dns_unavailable");
            assert_eq!(attempts, 1);
            assert_eq!(
                serde_json::from_slice::<Value>(&journal).unwrap(),
                serde_json::json!({"fence_cloud": {"cloud":"aws","dns_probe":"unavailable"}})
            );
        }
        let mut attempts = 0;
        let err = verify_cloud_dns_with(
            Cloud::Azure,
            &policy,
            |cloud, _, _| {
                assert_eq!(cloud, Cloud::Azure);
                attempts += 1;
                Err(PrehydrationQueryError::Transient)
            },
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(err.code, "cloud_dns_unavailable");
        assert_eq!(attempts, 2);
    }

    #[test]
    fn aws_reserved_answers_never_publish_transport_or_auth_grants() {
        for scope in [
            DnsEvidenceScope::ProtectedHostBlock,
            DnsEvidenceScope::ProtectedHostAudit,
        ] {
            let (mut recorder, _) = test_recorder(scope, None);
            recorder.cloud = Cloud::Aws;
            for bytes in [
                [169, 254, 169, 254],
                [169, 254, 169, 253],
                [168, 63, 129, 16],
            ] {
                let packet = response_with_address("github.com", 1, 60, &bytes);
                let disposition = recorder.record_response("github.com", 1, &packet, None);
                if scope.is_block() {
                    assert!(matches!(
                        disposition,
                        DnsResponseDisposition::RetryableFailure
                    ));
                } else {
                    assert!(matches!(
                        disposition,
                        DnsResponseDisposition::ForwardOriginal
                    ));
                }
                let grants = recorder.cname_authorizations.lock().unwrap();
                assert!(grants.audit_hostname_policy.is_empty());
                assert!(grants.active.is_empty());
            }
            let report = recorder.evidence_from_state(&ObservationState::default(), "active");
            assert_eq!(report.cloud, Cloud::Aws);
            assert!(
                !report
                    .limitations
                    .iter()
                    .any(|s| s.contains("azure_instance_metadata"))
            );
        }
    }

    fn test_recorder(
        scope: DnsEvidenceScope,
        materializations: Option<MaterializationSubmitter>,
    ) -> (ObservationRecorder, PathBuf) {
        test_recorder_with_policy(scope, materializations, test_hostname_policy(false))
    }

    fn test_recorder_with_policy(
        scope: DnsEvidenceScope,
        materializations: Option<MaterializationSubmitter>,
        hostname_policy: RuntimeHostnamePolicy,
    ) -> (ObservationRecorder, PathBuf) {
        let report_path = std::env::temp_dir().join(format!(
            "fence-dns-response-{}-{}.json",
            std::process::id(),
            TEST_REPORT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let recorder = ObservationRecorder {
            cloud: Cloud::Azure,
            hosted_egress_active: false,
            local_name: String::new(),
            state: Arc::new(Mutex::new(ObservationState::default())),
            cname_authorizations: Arc::new(Mutex::new(CnameAuthorizationState::default())),
            report_write_failed: Arc::new(AtomicBool::new(false)),
            resident_health: Arc::new(Mutex::new(initial_resident_health(
                scope.mode(),
                scope.lockdown_posture() != LockdownPosture::StandardBlock,
            ))),
            shutdown: Arc::new(AtomicBool::new(false)),
            report_path: report_path.clone(),
            scope,
            hostname_policy,
            materializations,
            trusted_runner_worker: None,
        };
        (recorder, report_path)
    }

    #[test]
    fn dns_report_publication_preserves_a_preexisting_pending_file() {
        let (recorder, report) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        let pending = report.with_added_extension("next");
        fs::write(&pending, b"unrelated").unwrap();

        assert_eq!(
            recorder.refresh_report().unwrap_err().code,
            "dns_evidence_write_failed"
        );
        assert_eq!(fs::read(&pending).unwrap(), b"unrelated");
        assert!(!report.exists());

        fs::remove_file(pending).unwrap();
    }

    #[test]
    fn failed_dns_report_publication_does_not_block_later_updates() {
        let (recorder, report) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        fs::create_dir(&report).unwrap();

        assert_eq!(
            recorder.refresh_report().unwrap_err().code,
            "dns_evidence_write_failed"
        );
        assert!(!report.with_added_extension("next").exists());
        fs::remove_dir(&report).unwrap();
        recorder.refresh_report().unwrap();
        assert!(report.is_file());

        fs::remove_file(report).unwrap();
    }

    #[test]
    fn first_heartbeat_is_published_only_after_pre_ready_host_verification_succeeds() {
        let (recorder, report) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        recorder.refresh_report().unwrap();
        let starting_report = fs::read(&report).unwrap();
        let starting = recorder.resident_health.lock().unwrap().clone();
        assert_eq!(starting.status, "starting");
        assert_eq!(starting.verification_sequence, 0);
        assert_eq!(starting.last_successful_verification_unix_milliseconds, 0);

        let workers = starting.workers.clone();
        let failed = DnsMediationError::from(ResolverLayoutFailure::TargetChanged);
        assert_eq!(
            recorder.publish_initial_verified_health(Err(failed.clone()), workers.clone()),
            Err(failed)
        );
        assert_eq!(*recorder.resident_health.lock().unwrap(), starting);
        assert_eq!(fs::read(&report).unwrap(), starting_report);

        let verified = recorder
            .publish_initial_verified_health(Ok(()), workers)
            .unwrap();
        assert_eq!(verified.status, "healthy");
        assert_eq!(verified.verification_sequence, 1);
        let published: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        assert_eq!(
            published["resident_health"],
            serde_json::to_value(verified).unwrap()
        );
        fs::remove_file(report).unwrap();
    }

    fn assert_materialization_rejections(
        recorder: &ObservationRecorder,
        expected: MaterializationRejectionReasons,
    ) {
        let state = recorder.state.lock().unwrap();
        assert_eq!(state.materialization_rejection_reasons, expected);
        let total = [
            expected.invalid_response,
            expected.authorization_changed,
            expected.capacity,
            expected.queue_unavailable,
            expected.firewall_update_failed,
        ]
        .into_iter()
        .fold(0_u64, u64::saturating_add);
        assert_eq!(state.materialization_request_rejections, total);
    }

    fn query(name: &str, query_type: u16) -> Vec<u8> {
        let mut bytes = vec![0_u8; 12];
        bytes[4..6].copy_from_slice(&1_u16.to_be_bytes());
        append_dns_name(&mut bytes, name);
        bytes.extend_from_slice(&query_type.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes
    }

    fn append_dns_name(bytes: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
    }

    fn active_with_all_bootstrap_roots(
        now: Instant,
    ) -> BTreeMap<ActiveMaterializationKey, ActiveMaterialization> {
        test_hostname_policy(false)
            .exact
            .into_iter()
            .flat_map(|entry| {
                let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
                entry.transports.into_iter().map(move |transport| {
                    (
                        (
                            entry.hostname.clone(),
                            entry.hostname.clone(),
                            address,
                            transport.protocol,
                            transport.port,
                        ),
                        ActiveMaterialization {
                            source_hostname: entry.hostname.clone(),
                            hostname: entry.hostname.clone(),
                            address,
                            protocol: transport.protocol,
                            port: transport.port,
                            origins: entry.origins.clone(),
                            observed_ttl_seconds: 60,
                            expires_at: now + Duration::from_secs(60),
                        },
                    )
                })
            })
            .collect()
    }

    fn prehydration_error_code(error: &PrehydrationError) -> &'static str {
        match error {
            PrehydrationError::Transient(error) | PrehydrationError::Fatal(error) => error.code,
        }
    }

    fn response_with_address(
        name: &str,
        query_type: u16,
        ttl_seconds: u32,
        data: &[u8],
    ) -> Vec<u8> {
        response_with_typed_address(name, query_type, query_type, ttl_seconds, data)
    }

    fn response_with_typed_address(
        name: &str,
        query_type: u16,
        answer_type: u16,
        ttl_seconds: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let mut bytes = query(name, query_type);
        bytes[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&[0xc0, 0x0c]);
        bytes.extend_from_slice(&answer_type.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&ttl_seconds.to_be_bytes());
        bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(data);
        bytes
    }

    fn response_with_cname(name: &str, target: &str, ttl_seconds: u32) -> Vec<u8> {
        response_with_cname_for_type(name, 1, target, ttl_seconds)
    }

    fn response_with_cname_for_type(
        name: &str,
        query_type: u16,
        target: &str,
        ttl_seconds: u32,
    ) -> Vec<u8> {
        let mut bytes = query(name, query_type);
        bytes[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&[0xc0, 0x0c]);
        bytes.extend_from_slice(&5_u16.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&ttl_seconds.to_be_bytes());
        let mut target_bytes = Vec::new();
        append_dns_name(&mut target_bytes, target);
        bytes.extend_from_slice(&(target_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&target_bytes);
        bytes
    }

    fn response_with_unrelated_cname(
        question: &str,
        owner: &str,
        target: &str,
        ttl_seconds: u32,
    ) -> Vec<u8> {
        let mut bytes = query(question, 1);
        bytes[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&1_u16.to_be_bytes());
        append_dns_name(&mut bytes, owner);
        bytes.extend_from_slice(&5_u16.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&ttl_seconds.to_be_bytes());
        let mut target_bytes = Vec::new();
        append_dns_name(&mut target_bytes, target);
        bytes.extend_from_slice(&(target_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&target_bytes);
        bytes
    }

    fn append_test_cname_answer(bytes: &mut Vec<u8>, owner: &str, target: &str, ttl_seconds: u32) {
        append_dns_name(bytes, owner);
        bytes.extend_from_slice(&5_u16.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&ttl_seconds.to_be_bytes());
        let mut target_bytes = Vec::new();
        append_dns_name(&mut target_bytes, target);
        bytes.extend_from_slice(&(target_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&target_bytes);
    }

    fn append_test_ipv4_answer(
        bytes: &mut Vec<u8>,
        owner: &str,
        ttl_seconds: u32,
        address: [u8; 4],
    ) {
        append_dns_name(bytes, owner);
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&ttl_seconds.to_be_bytes());
        bytes.extend_from_slice(&4_u16.to_be_bytes());
        bytes.extend_from_slice(&address);
    }

    fn response_with_cname_and_address(
        name: &str,
        target: &str,
        cname_ttl_seconds: u32,
        address_ttl_seconds: u32,
        address: &[u8],
    ) -> Vec<u8> {
        response_with_cname_and_typed_address(
            name,
            1,
            target,
            1,
            cname_ttl_seconds,
            address_ttl_seconds,
            address,
        )
    }

    fn response_with_cname_and_typed_address(
        name: &str,
        query_type: u16,
        target: &str,
        answer_type: u16,
        cname_ttl_seconds: u32,
        address_ttl_seconds: u32,
        address: &[u8],
    ) -> Vec<u8> {
        let mut bytes = query(name, query_type);
        bytes[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&2_u16.to_be_bytes());
        bytes.extend_from_slice(&[0xc0, 0x0c]);
        bytes.extend_from_slice(&5_u16.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&cname_ttl_seconds.to_be_bytes());
        let mut target_bytes = Vec::new();
        append_dns_name(&mut target_bytes, target);
        bytes.extend_from_slice(&(target_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&target_bytes);
        append_dns_name(&mut bytes, target);
        bytes.extend_from_slice(&answer_type.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&address_ttl_seconds.to_be_bytes());
        bytes.extend_from_slice(&(address.len() as u16).to_be_bytes());
        bytes.extend_from_slice(address);
        bytes
    }

    fn response_with_unrelated_address(
        question: &str,
        query_type: u16,
        answer: &str,
        address: &[u8],
    ) -> Vec<u8> {
        let mut bytes = query(question, query_type);
        bytes[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&1_u16.to_be_bytes());
        append_dns_name(&mut bytes, answer);
        bytes.extend_from_slice(&query_type.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&60_u32.to_be_bytes());
        bytes.extend_from_slice(&(address.len() as u16).to_be_bytes());
        bytes.extend_from_slice(address);
        bytes
    }

    fn commit_test_cname_lineage(
        authorizations: &mut CnameAuthorizationState,
        root: &str,
        target: &str,
        ttl_seconds: u32,
        now: Instant,
        policy: &RuntimeHostnamePolicy,
    ) {
        let records = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: root.to_owned(),
                target: target.to_owned(),
                ttl_seconds,
            }],
            addresses: vec![DnsAddressAnswer {
                hostname: target.to_owned(),
                address: "192.0.2.10".parse().unwrap(),
                ttl_seconds,
            }],
        };
        let response =
            validate_dns_response_lineage(root, &records, authorizations, now, policy).unwrap();
        assert!(commit_dns_response_authorizations(authorizations, response));
    }

    fn direct_test_validated_response(
        hostname: &str,
        address: IpAddr,
        ttl_seconds: u32,
        now: Instant,
        policy: &RuntimeHostnamePolicy,
    ) -> ValidatedDnsResponse {
        validate_dns_response_lineage(
            hostname,
            &DnsAnswerRecords {
                aliases: Vec::new(),
                addresses: vec![DnsAddressAnswer {
                    hostname: hostname.to_owned(),
                    address,
                    ttl_seconds,
                }],
            },
            &CnameAuthorizationState::default(),
            now,
            policy,
        )
        .unwrap()
    }

    fn cname_test_validated_response(
        root: &str,
        target: &str,
        address: IpAddr,
        ttl_seconds: u32,
        now: Instant,
        policy: &RuntimeHostnamePolicy,
        authorizations: &CnameAuthorizationState,
    ) -> ValidatedDnsResponse {
        validate_dns_response_lineage(
            root,
            &DnsAnswerRecords {
                aliases: vec![DnsCnameAnswer {
                    owner: root.to_owned(),
                    target: target.to_owned(),
                    ttl_seconds,
                }],
                addresses: vec![DnsAddressAnswer {
                    hostname: target.to_owned(),
                    address,
                    ttl_seconds,
                }],
            },
            authorizations,
            now,
            policy,
        )
        .unwrap()
    }

    fn stage_and_complete_test_request(
        recorder: &ObservationRecorder,
        request: MaterializationRequest,
        mut dns_work: Option<&mut BlockDnsWork>,
    ) {
        let (failed_completion, failed_result) = mpsc::sync_channel(1);
        let failed_request = MaterializationRequest {
            queried_hostname: request.queried_hostname.clone(),
            response: request.response.clone(),
            completion: failed_completion,
        };
        let mut authorizations = recorder.cname_authorizations.lock().unwrap();
        let mut active = BTreeMap::new();
        let (staged, materializations, accepted, rejected, materialization_capacity_rejected) =
            stage_materialization_transactions(
                &authorizations,
                &recorder.hostname_policy,
                BTreeSet::new(),
                vec![failed_request],
                Instant::now(),
            );
        assert!(rejected.is_empty());
        assert!(!materialization_capacity_rejected);
        assert_eq!(accepted.len(), 1);
        let mut proposed_active = active.clone();
        merge_materializations(
            &mut proposed_active,
            materializations.clone(),
            Instant::now(),
        );
        assert_eq!(
            publish_verified_materialization_transaction(
                false,
                false,
                &mut authorizations,
                &mut active,
                staged,
                proposed_active,
            ),
            Err(MaterializationRejectionReason::FirewallUpdateFailed),
        );
        assert!(authorizations.active.is_empty());
        assert!(active.is_empty());
        complete_materialization_requests(accepted, |_| None);
        assert_eq!(
            failed_result.try_recv().unwrap(),
            MaterializationCompletion::Failed
        );

        let (staged, materializations, accepted, rejected, materialization_capacity_rejected) =
            stage_materialization_transactions(
                &authorizations,
                &recorder.hostname_policy,
                BTreeSet::new(),
                vec![request],
                Instant::now(),
            );
        assert!(rejected.is_empty());
        assert!(!materialization_capacity_rejected);
        assert_eq!(accepted.len(), 1);
        let mut proposed_active = active.clone();
        merge_materializations(&mut proposed_active, materializations, Instant::now());
        publish_verified_materialization_transaction(
            true,
            false,
            &mut authorizations,
            &mut active,
            staged,
            proposed_active,
        )
        .unwrap();
        assert!(!authorizations.active.is_empty());
        assert!(!active.is_empty());
        complete_materialization_requests(accepted, |request| match &mut dns_work {
            Some(work) => {
                work.observe_committed_answer(request, &authorizations, &active, Instant::now())
            }
            None => request.verified_answer_lifetime(&authorizations, &active),
        });
    }

    fn confirm_test_cache_deadline(
        request: MaterializationRequest,
        caller: thread::JoinHandle<DnsResponseDisposition>,
    ) {
        let cache_until = request.response.valid_until.unwrap();
        let expected = VerifiedAnswerLifetime {
            cache_until,
            covered_until: cache_until,
        };
        request
            .completion
            .send(MaterializationCompletion::AppliedVerifiedAndCommitted(
                expected,
            ))
            .unwrap();
        assert!(matches!(
            caller.join().unwrap(),
            DnsResponseDisposition::LimitAnswerTtls { lifetime, ttl_offsets }
                if lifetime == expected && !ttl_offsets.is_empty()
        ));
    }

    #[test]
    fn parses_and_normalizes_bounded_dns_questions() {
        assert_eq!(
            parse_dns_question(&query("Pipelines.Actions.GitHubusercontent.Com", 1)),
            Some(("pipelines.actions.githubusercontent.com".to_owned(), 1))
        );
        assert_eq!(
            normalize_hostname("Pipelines.Actions.GitHubusercontent.Com."),
            Some("pipelines.actions.githubusercontent.com".to_owned())
        );
        assert!(normalize_hostname("pipelines..actions.githubusercontent.com").is_none());
        assert!(normalize_hostname("-pipelines.actions.githubusercontent.com").is_none());
        assert!(normalize_hostname("pipelines-.actions.githubusercontent.com").is_none());
        assert!(normalize_hostname("pipelines.actions.githubusercontent.com..").is_none());
        assert!(normalize_hostname(&format!("{}.example.com", "a".repeat(64))).is_none());
        assert!(parse_dns_question(&[]).is_none());
        let mut compressed = query("example.com", 1);
        compressed[12] = 0xc0;
        assert!(parse_dns_question(&compressed).is_none());
    }

    #[test]
    fn canonicalizes_block_queries_before_upstream_forwarding() {
        let mut mixed_case = query("MiXeD.Actions.GitHubusercontent.Com", 1);
        mixed_case[..2].copy_from_slice(&0x1234_u16.to_be_bytes());
        mixed_case[2..4].copy_from_slice(&0x0110_u16.to_be_bytes());
        mixed_case.extend_from_slice(b"caller-controlled-additional-bytes");
        let canonical =
            canonical_block_query("mixed.actions.githubusercontent.com", 1, &mixed_case)
                .expect("valid block query must canonicalize");
        assert_eq!(&canonical[..2], &[0, 0]);
        assert_eq!(
            parse_dns_question(&canonical),
            Some(("mixed.actions.githubusercontent.com".to_owned(), 1))
        );
        assert!(
            !canonical
                .windows(b"caller-controlled-additional-bytes".len())
                .any(|window| window == b"caller-controlled-additional-bytes")
        );
        let mut response = canonical.clone();
        restore_client_query_id(&mut response, &mixed_case);
        assert_eq!(&response[..2], &0x1234_u16.to_be_bytes());
        assert!(response_matches_upstream_query(&canonical, &canonical));
        let mut mismatched_response = canonical.clone();
        mismatched_response[..2].copy_from_slice(&1_u16.to_be_bytes());
        assert!(!response_matches_upstream_query(
            &mismatched_response,
            &canonical
        ));

        let mut multiple_questions = query("mixed.actions.githubusercontent.com", 1);
        multiple_questions[4..6].copy_from_slice(&2_u16.to_be_bytes());
        assert!(
            canonical_block_query(
                "mixed.actions.githubusercontent.com",
                1,
                &multiple_questions,
            )
            .is_none()
        );
        assert!(
            canonical_block_query(
                "mixed.actions.githubusercontent.com",
                16,
                &query("mixed.actions.githubusercontent.com", 16),
            )
            .is_none()
        );
    }

    #[test]
    fn dns_startup_bind_failures_identify_the_listener_and_preserve_the_failure() {
        for (listener_kind, listener_name) in [
            (DnsListenerKind::Host, "host"),
            (DnsListenerKind::Docker, "docker"),
        ] {
            let occupied_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = occupied_udp.local_addr().unwrap().to_string();
            let mut diagnostics = Vec::new();
            let start = Instant::now();
            let failure =
                bind_dns_listeners(&address, listener_kind, &mut diagnostics).unwrap_err();
            if listener_kind == DnsListenerKind::Host {
                assert!(start.elapsed() >= HOST_UDP_BIND_TIMEOUT);
            } else {
                assert!(start.elapsed() < HOST_UDP_BIND_TIMEOUT);
            }
            assert_eq!(failure.code, "dns_proxy_bind_failed");
            assert_eq!(
                failure.message,
                "failed to bind a fixed local DNS proxy listener"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&diagnostics).unwrap(),
                serde_json::json!({"fence_dns_startup": {
                    "listener": listener_name, "protocol": "udp", "operation": "bind",
                    "reason": "address_in_use",
                }})
            );

            let occupied_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = occupied_tcp.local_addr().unwrap().to_string();
            diagnostics.clear();
            let start = Instant::now();
            let failure =
                bind_dns_listeners(&address, listener_kind, &mut diagnostics).unwrap_err();
            assert!(start.elapsed() < HOST_UDP_BIND_TIMEOUT);
            assert_eq!(failure.code, "dns_proxy_bind_failed");
            assert_eq!(
                failure.message,
                "failed to bind a fixed local DNS proxy stream listener"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&diagnostics).unwrap(),
                serde_json::json!({"fence_dns_startup": {
                    "listener": listener_name, "protocol": "tcp", "operation": "bind",
                    "reason": "address_in_use",
                }})
            );
            // A failed TCP bind must not retain the UDP listener from partial setup.
            UdpSocket::bind(&address).unwrap();
        }
    }

    #[test]
    fn host_udp_startup_retries_a_released_conflict_without_sharing_the_socket() {
        let occupied_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = occupied_udp.local_addr().unwrap().to_string();
        let release = thread::spawn(move || {
            thread::sleep(HOST_UDP_BIND_RETRY_INTERVAL * 2);
            drop(occupied_udp);
        });
        let mut diagnostics = Vec::new();
        let (udp, tcp) =
            bind_dns_listeners(&address, DnsListenerKind::Host, &mut diagnostics).unwrap();
        release.join().unwrap();
        assert!(diagnostics.is_empty());
        assert_eq!(udp.local_addr().unwrap().to_string(), address);
        assert_eq!(tcp.local_addr().unwrap().to_string(), address);
        assert_eq!(
            UdpSocket::bind(&address).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
    }

    #[test]
    fn host_udp_startup_does_not_retry_other_bind_errors() {
        // Reserved documentation address cannot be a hosted runner's local interface.
        let mut diagnostics = Vec::new();
        let start = Instant::now();
        let failure =
            bind_dns_listeners("192.0.2.1:0", DnsListenerKind::Host, &mut diagnostics).unwrap_err();
        assert!(start.elapsed() < HOST_UDP_BIND_TIMEOUT);
        assert_eq!(failure.code, "dns_proxy_bind_failed");
        assert_eq!(
            serde_json::from_slice::<Value>(&diagnostics).unwrap(),
            serde_json::json!({"fence_dns_startup": {
                "listener": "host", "protocol": "udp", "operation": "bind",
                "reason": "address_unavailable",
            }})
        );
    }

    #[test]
    fn dns_startup_diagnostics_only_contain_closed_values() {
        for (listener_kind, listener_name) in [
            (DnsListenerKind::Host, "host"),
            (DnsListenerKind::Docker, "docker"),
        ] {
            for (protocol, protocol_name) in [(Protocol::Udp, "udp"), (Protocol::Tcp, "tcp")] {
                for (operation, operation_name) in [
                    (DnsStartupOperation::Bind, "bind"),
                    (DnsStartupOperation::Configure, "configure"),
                ] {
                    for (kind, reason) in [
                        (ErrorKind::AddrInUse, "address_in_use"),
                        (ErrorKind::AddrNotAvailable, "address_unavailable"),
                        (ErrorKind::PermissionDenied, "permission_denied"),
                        (ErrorKind::InvalidInput, "other"),
                        (ErrorKind::Other, "other"),
                    ] {
                        let mut diagnostics = Vec::new();
                        let failure = dns_startup_error(
                            listener_kind,
                            protocol,
                            operation,
                            std::io::Error::new(kind, "secret\n::error::injected /tmp/private"),
                            &mut diagnostics,
                        );
                        assert_eq!(failure.code, "dns_proxy_bind_failed");
                        assert_eq!(
                            serde_json::from_slice::<Value>(&diagnostics).unwrap(),
                            serde_json::json!({"fence_dns_startup": {
                                "listener": listener_name, "protocol": protocol_name,
                                "operation": operation_name, "reason": reason,
                            }})
                        );
                        assert_eq!(diagnostics.iter().filter(|&&byte| byte == b'\n').count(), 1);
                    }
                }
            }
        }
    }

    #[test]
    fn forwards_local_tcp_dns_queries_through_the_udp_upstream() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        resolver
            .set_read_timeout(Some(DNS_FORWARD_TIMEOUT))
            .unwrap();
        let upstream_address = resolver.local_addr().unwrap().to_string();
        let resolver_thread = thread::spawn(move || {
            let mut request = [0_u8; MAX_DNS_PACKET_BYTES];
            for index in 0..MAX_DNS_TCP_FRAMES_PER_CLIENT {
                let (hostname, final_octet) = if index % 2 == 0 {
                    ("github.com", 10)
                } else {
                    ("api.github.com", 11)
                };
                let (length, peer) = resolver.recv_from(&mut request).unwrap();
                assert_eq!(request[..2], (0x1234 + index as u16).to_be_bytes());
                assert_eq!(
                    parse_dns_question(&request[..length]),
                    Some((hostname.to_owned(), 1)),
                );
                let mut response =
                    response_with_address(hostname, 1, 60, &[192, 0, 2, final_octet]);
                response[..2].copy_from_slice(&request[..2]);
                resolver.send_to(&response, peer).unwrap();
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener_address = listener.local_addr().unwrap();
        let (recorder, report_path) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let server = thread::spawn(move || {
            serve_tcp(
                listener,
                DnsListenerKind::Host,
                recorder,
                &server_stop,
                &upstream_address,
            )
        });

        let mut client = TcpStream::connect(listener_address).unwrap();
        set_dns_tcp_deadlines(&client).unwrap();
        for index in 0..MAX_DNS_TCP_FRAMES_PER_CLIENT {
            let (hostname, final_octet) = if index % 2 == 0 {
                ("github.com", 10)
            } else {
                ("api.github.com", 11)
            };
            let identifier = 0x1234_u16 + u16::try_from(index).unwrap();
            let mut request = query(hostname, 1);
            request[..2].copy_from_slice(&identifier.to_be_bytes());
            client
                .write_all(&(request.len() as u16).to_be_bytes())
                .unwrap();
            client.write_all(&request).unwrap();
            let mut response_length = [0_u8; 2];
            client.read_exact(&mut response_length).unwrap();
            let mut response = vec![0_u8; usize::from(u16::from_be_bytes(response_length))];
            client.read_exact(&mut response).unwrap();
            assert_eq!(&response[..2], &identifier.to_be_bytes());
            assert_eq!(
                parse_dns_question(&response),
                Some((hostname.to_owned(), 1))
            );
            assert_eq!(&response[response.len() - 4..], &[192, 0, 2, final_octet]);
        }

        let mut next_response = [0_u8; 2];
        let error = client.read_exact(&mut next_response).unwrap_err();
        assert!(matches!(
            error.kind(),
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
        ));

        stop.store(true, Ordering::Relaxed);
        server.join().unwrap().unwrap();
        resolver_thread.join().unwrap();
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn block_forwarding_checks_fresh_upstream_ids_and_questions_and_restores_the_client_id() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        resolver
            .set_read_timeout(Some(DNS_FORWARD_TIMEOUT))
            .unwrap();
        let address = resolver.local_addr().unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        set_dns_tcp_deadlines(&client).unwrap();
        let (connection, peer) = listener.accept().unwrap();
        let (recorder, report) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        let worker = thread::spawn(move || {
            serve_tcp_client(
                connection,
                peer,
                DnsListenerKind::Host,
                recorder,
                &address,
                &AtomicBool::new(false),
            )
        });

        let mut request = query("github.com", 1);
        request[..2].copy_from_slice(&0x1234_u16.to_be_bytes());
        let mut ids = BTreeSet::new();
        for index in 0..8 {
            client
                .write_all(&(request.len() as u16).to_be_bytes())
                .unwrap();
            client.write_all(&request).unwrap();
            let mut packet = [0_u8; MAX_DNS_PACKET_BYTES];
            let (length, sender) = resolver.recv_from(&mut packet).unwrap();
            assert_eq!(packet[2..length], request[2..]);
            ids.insert([packet[0], packet[1]]);
            packet[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            match index {
                0 => packet[0] ^= 1,    // Wrong ID.
                1 => packet[13] = b'x', // Wrong echoed hostname.
                _ => {}                 // Valid response with no addresses.
            }
            resolver.send_to(&packet[..length], sender).unwrap();

            let mut length = [0; 2];
            client.read_exact(&mut length).unwrap();
            let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(reply[..2], request[..2]);
            assert_eq!(reply[3] & 0x0f, if index < 2 { 2 } else { 0 });
        }
        // Individual 16-bit IDs may collide. A fixed ID must not survive a series of queries.
        assert!(ids.len() > 1);
        drop(client);
        worker.join().unwrap().unwrap();
        let _ = fs::remove_file(report);
    }

    #[test]
    fn limits_tcp_dns_to_a_fixed_number_of_concurrent_clients() {
        let mut pool = DnsTcpClientPool::new();
        let release = Arc::new(AtomicBool::new(false));

        for slot in 0..MAX_DNS_TCP_CLIENTS {
            let client_release = Arc::clone(&release);
            pool.spawn(slot, move |shutdown| {
                while !client_release.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire) {
                    thread::sleep(DNS_TCP_POLL_INTERVAL);
                }
                Ok(())
            })
            .unwrap();
        }

        assert!(pool.free_slot().is_none());
        release.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(1);
        while pool.free_slot().is_none() && Instant::now() < deadline {
            pool.wait().unwrap();
        }
        assert!(pool.free_slot().is_some());
    }

    #[test]
    fn tcp_dns_client_failures_preserve_the_original_security_error() {
        let mut pool = DnsTcpClientPool::new();
        let slot = pool.free_slot().unwrap();
        pool.spawn(slot, |_| {
            Err(DnsMediationError::new(
                "runner_worker_identity_drift",
                "trusted runner identity changed",
            ))
        })
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(1);
        let error = loop {
            match pool.wait() {
                Err(error) => break error,
                Ok(()) if Instant::now() < deadline => {}
                Ok(()) => panic!("TCP DNS client did not report its security failure"),
            }
        };

        assert_eq!(error.code, "runner_worker_identity_drift");
    }

    #[test]
    fn tcp_dns_frame_reads_keep_one_deadline_for_slow_partial_input() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let sender = thread::spawn(move || {
            for _ in 0..16 {
                if client.write_all(&[0]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
        });
        let shutdown = AtomicBool::new(false);
        let mut frame = [0_u8; 16];
        let started = Instant::now();

        let error = read_tcp_exact_until(
            &mut server,
            &mut frame,
            started + Duration::from_millis(60),
            &shutdown,
        )
        .unwrap_err();
        drop(server);
        sender.join().unwrap();

        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn slow_tcp_dns_clients_do_not_block_other_queries() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        resolver
            .set_read_timeout(Some(DNS_FORWARD_TIMEOUT))
            .unwrap();
        let upstream_address = resolver.local_addr().unwrap().to_string();
        let resolver_thread = thread::spawn(move || {
            let mut request = [0_u8; MAX_DNS_PACKET_BYTES];
            let (length, peer) = resolver.recv_from(&mut request).unwrap();
            assert_eq!(
                parse_dns_question(&request[..length]),
                Some(("github.com".to_owned(), 1)),
            );
            let mut response = response_with_address("github.com", 1, 60, &[192, 0, 2, 10]);
            response[..2].copy_from_slice(&request[..2]);
            resolver.send_to(&response, peer).unwrap();
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener_address = listener.local_addr().unwrap();
        let (recorder, report_path) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let server = thread::spawn(move || {
            serve_tcp(
                listener,
                DnsListenerKind::Host,
                recorder,
                &server_stop,
                &upstream_address,
            )
        });

        let mut stalled = TcpStream::connect(listener_address).unwrap();
        stalled.write_all(&[0, 32, 0]).unwrap();

        let mut client = TcpStream::connect(listener_address).unwrap();
        set_dns_tcp_deadlines(&client).unwrap();
        let mut request = query("github.com", 1);
        request[..2].copy_from_slice(&0x4321_u16.to_be_bytes());
        client
            .write_all(&(request.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(&request).unwrap();
        let mut response_length = [0_u8; 2];
        client.read_exact(&mut response_length).unwrap();
        let mut response = vec![0_u8; usize::from(u16::from_be_bytes(response_length))];
        client.read_exact(&mut response).unwrap();

        assert_eq!(&response[..2], &0x4321_u16.to_be_bytes());
        assert_eq!(
            parse_dns_question(&response),
            Some(("github.com".to_owned(), 1))
        );

        stop.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        resolver_thread.join().unwrap();
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn stalled_host_check_does_not_hold_up_verified_dns_answers() {
        let (started, held) = mpsc::sync_channel(1);
        let (release, wait) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let (events, _receiver) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
        let (mut verifier, worker) =
            verification::Verifier::start(Arc::clone(&stop), events, move |_, _| {
                started.send(()).unwrap();
                wait.recv().unwrap();
            })
            .unwrap();
        let now = Instant::now();
        verifier.arm((), now);
        verifier.poll(now + RESIDENT_VERIFICATION_INTERVAL);
        held.recv_timeout(RESIDENT_WORKER_START_TIMEOUT).unwrap();

        // The host proof cannot finish until the verified reply is released.
        // No network or real host commands are involved.
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(submitter));
        let client = recorder.clone();
        let caller = thread::spawn(move || {
            client.record_response(
                "github.com",
                1,
                &response_with_cname_and_address(
                    "github.com",
                    "edge.example",
                    60,
                    60,
                    &[192, 0, 2, 10],
                ),
                None,
            )
        });
        let request = requests
            .recv_timeout(RESIDENT_WORKER_START_TIMEOUT)
            .unwrap();
        assert!(!caller.is_finished());
        let pending = verifier.poll(now + RESIDENT_VERIFICATION_INTERVAL * 2);
        assert!(!pending.finished && pending.failures.is_empty());
        stage_and_complete_test_request(&recorder, request, None);
        assert!(matches!(
            caller.join().unwrap(),
            DnsResponseDisposition::LimitAnswerTtls { .. }
        ));
        assert!(!worker.is_finished());
        stop.store(true, Ordering::Relaxed);
        release.send(()).unwrap();
        worker.join().unwrap();
        let _ = fs::remove_file(report);
    }

    #[test]
    fn a_full_host_queue_preserves_only_the_local_answer_and_fails_closed() {
        let (send, work) = mpsc::sync_channel(1);
        let host = host_client();
        let dispatch =
            |name, family| dispatch_host_udp("fixture-local", &send, &query(name, family), host);
        assert!(dispatch("github.com", 1).unwrap().is_none());
        for family in [1, 28] {
            let packet = dispatch("fixture-local", family).unwrap().unwrap();
            let records = parse_complete_dns_response(&packet, "fixture-local", family).unwrap();
            assert_eq!(records.addresses.len(), usize::from(family == 1));
            assert!(
                records
                    .addresses
                    .iter()
                    .all(|a| a.address.is_loopback() && a.ttl_seconds == 0)
            );
        }
        assert_eq!(
            dispatch("fixture-local", 16).unwrap(),
            refused_response(&query("fixture-local", 16))
        );
        let other = query("api.github.com", 1);
        assert_eq!(
            dispatch("api.github.com", 1).unwrap().unwrap(),
            server_failure_response(&other).unwrap()
        );
        let pending = work.try_recv().unwrap();
        assert_eq!(pending.bytes, query("github.com", 1));
        assert_eq!(pending.client, host);
        assert!(matches!(work.try_recv(), Err(TryRecvError::Empty)));
        drop(work);
        assert_eq!(
            dispatch("api.github.com", 1).unwrap_err().code,
            "resident_worker_channel_disconnected"
        );
    }

    #[test]
    fn gates_approved_dns_answers_on_verified_materialization() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(submitter));
        let observations = recorder.clone();
        let caller = thread::spawn(move || {
            recorder.record_response(
                "github.com",
                1,
                &response_with_address("github.com", 1, 60, &[192, 0, 2, 10]),
                None,
            )
        });
        let request = requests.recv().unwrap();
        thread::sleep(Duration::from_millis(150));
        assert!(!caller.is_finished());
        confirm_test_cache_deadline(request, caller);
        assert_materialization_rejections(
            &observations,
            MaterializationRejectionReasons::default(),
        );
        let evidence: Value = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
        assert_eq!(evidence["materialization_request_rejections"], 0);
        assert_eq!(
            evidence["materialization_rejection_reasons"],
            serde_json::json!({
                "invalid_response": 0,
                "authorization_changed": 0,
                "capacity": 0,
                "queue_unavailable": 0,
                "firewall_update_failed": 0,
            }),
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn gates_zero_ttl_answers_with_a_bounded_minimum_materialization() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(submitter));
        let caller = thread::spawn(move || {
            recorder.record_response(
                "api.github.com",
                1,
                &response_with_address("api.github.com", 1, 0, &[192, 0, 2, 10]),
                None,
            )
        });
        let request = requests.recv().unwrap();
        assert_eq!(request.response.materializations.len(), 1);
        assert_eq!(
            request
                .response
                .materializations
                .first()
                .unwrap()
                .ttl_seconds,
            1
        );
        assert!(!caller.is_finished());
        confirm_test_cache_deadline(request, caller);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn gates_direct_results_storage_answers_on_verified_materialization() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(submitter));
        let hostname = "productionresultssa8.blob.core.windows.net";
        {
            let mut authorizations = recorder.cname_authorizations.lock().unwrap();
            assert!(authorized_hostname(
                hostname,
                &mut authorizations,
                Instant::now(),
                &recorder.hostname_policy,
                DnsQueryProvenance::TrustedRunnerWorker,
            ));
        }
        let caller = thread::spawn(move || {
            recorder.record_response(
                hostname,
                1,
                &response_with_address(hostname, 1, 60, &[192, 0, 2, 8]),
                None,
            )
        });
        let request = requests.recv().unwrap();
        let materialization = request.response.materializations.first().unwrap();
        assert_eq!(request.response.materializations.len(), 1);
        assert_eq!(materialization.hostname, hostname);
        assert_eq!(materialization.protocol, Protocol::Tcp);
        assert_eq!(materialization.port, 443);
        assert!(!caller.is_finished());
        confirm_test_cache_deadline(request, caller);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn gates_wildcard_answers_on_every_matching_transport_materialization() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostBlock,
            Some(submitter),
            test_user_wildcard_hostname_policy(),
        );
        let hostname = "auth.docker.io";
        {
            let mut authorizations = recorder.cname_authorizations.lock().unwrap();
            assert!(authorized_hostname(
                hostname,
                &mut authorizations,
                Instant::now(),
                &recorder.hostname_policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        let mut response = response_with_address(hostname, 1, 60, &[192, 0, 2, 44]);
        response[6..8].copy_from_slice(&2_u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&60_u32.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&[192, 0, 2, 45]);
        let caller = thread::spawn(move || recorder.record_response(hostname, 1, &response, None));
        let request = requests.recv().unwrap();
        assert_eq!(request.response.materializations.len(), 4);
        assert_eq!(
            request
                .response
                .materializations
                .iter()
                .map(|materialization| (materialization.protocol, materialization.port))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([(Protocol::Tcp, 443), (Protocol::Tcp, 8443)])
        );
        assert!(!caller.is_finished());
        confirm_test_cache_deadline(request, caller);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn gates_wildcard_aaaa_answers_on_verified_materialization() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostBlock,
            Some(submitter),
            test_user_wildcard_hostname_policy(),
        );
        let hostname = "auth.docker.io";
        assert!(
            recorder
                .forward_query(hostname, 28, None)
                .is_ok_and(|authorization| authorization == DnsQueryAuthorization::Forward(None))
        );
        let caller = thread::spawn(move || {
            recorder.record_response(
                hostname,
                28,
                &response_with_address(
                    hostname,
                    28,
                    60,
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 44],
                ),
                None,
            )
        });
        let request = requests.recv().unwrap();
        assert_eq!(request.response.materializations.len(), 2);
        assert!(
            request
                .response
                .materializations
                .iter()
                .all(|materialization| {
                    matches!(materialization.address, IpAddr::V6(_))
                        && materialization.protocol == Protocol::Tcp
                        && matches!(materialization.port, 443 | 8443)
                })
        );
        confirm_test_cache_deadline(request, caller);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn malformed_or_truncated_block_responses_fail_closed() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostBlock,
            Some(submitter),
            test_user_wildcard_hostname_policy(),
        );
        let hostname = "auth.docker.io";
        assert_eq!(
            recorder.forward_query(hostname, 1, None).unwrap(),
            DnsQueryAuthorization::Forward(None)
        );
        let mut malformed = response_with_address(hostname, 1, 60, &[192, 0, 2, 44]);
        malformed.pop();
        assert_eq!(
            recorder.record_response(hostname, 1, &malformed, None),
            DnsResponseDisposition::RetryableFailure
        );
        assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));

        let mut truncated = response_with_address(hostname, 1, 60, &[192, 0, 2, 44]);
        truncated[2..4].copy_from_slice(&0x8380_u16.to_be_bytes());
        assert_eq!(
            recorder.record_response(hostname, 1, &truncated, None),
            DnsResponseDisposition::RetryableFailure
        );
        assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
        assert_materialization_rejections(
            &recorder,
            MaterializationRejectionReasons {
                invalid_response: 2,
                ..MaterializationRejectionReasons::default()
            },
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn expired_dns_authorization_is_not_reported_as_a_malformed_response() {
        let (recorder, report_path) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        let now = Instant::now();
        {
            let mut authorizations = recorder.cname_authorizations.lock().unwrap();
            commit_test_cname_lineage(
                &mut authorizations,
                "github.com",
                "expired.example",
                1,
                now,
                &recorder.hostname_policy,
            );
            authorizations
                .active
                .get_mut("expired.example")
                .unwrap()
                .expires_at = now;
        }
        assert_eq!(
            recorder.record_response(
                "expired.example",
                1,
                &response_with_address("expired.example", 1, 60, &[192, 0, 2, 12]),
                None,
            ),
            DnsResponseDisposition::RetryableFailure,
        );
        assert_materialization_rejections(
            &recorder,
            MaterializationRejectionReasons {
                authorization_changed: 1,
                ..MaterializationRejectionReasons::default()
            },
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn rejects_an_address_response_unless_every_address_is_materializable() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(submitter));
        let mut response = response_with_address("github.com", 1, 60, &[192, 0, 2, 10]);
        response[6..8].copy_from_slice(&2_u16.to_be_bytes());
        append_dns_name(&mut response, "unrelated.example.net");
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&60_u32.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&[192, 0, 2, 11]);

        assert_eq!(
            recorder.record_response("github.com", 1, &response, None),
            DnsResponseDisposition::RetryableFailure
        );
        assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
        assert_eq!(
            recorder
                .state
                .lock()
                .unwrap()
                .materialization_request_rejections,
            1
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn compressed_names_cannot_depend_on_answer_ttls() {
        let name = "github.com";
        let first_owner = query(name, 1).len();
        let first_ttl = first_owner + 6;
        let pointer = |offset| (0xc000 | u16::try_from(offset).unwrap()).to_be_bytes();
        let ttl_with_pointer = u32::from_be_bytes([0, 0xc0, 0x0c, 0]);
        let mut owners = response_with_address(name, 1, ttl_with_pointer, &[192, 0, 2, 10]);
        owners[6..8].copy_from_slice(&2_u16.to_be_bytes());
        let first_record = owners[first_owner..].to_vec();
        let second_owner = owners.len();
        owners.extend_from_slice(&first_record);
        // An ordinary pointer to a compressed owner works. A pointer into a TTL
        // initially decodes to the same name, but could change when we cap that TTL.
        owners[second_owner..second_owner + 2].copy_from_slice(&pointer(first_owner));
        assert!(parse_complete_dns_response(&owners, name, 1).is_some());
        owners[second_owner..second_owner + 2].copy_from_slice(&pointer(first_ttl + 1));

        // A CNAME target whose label comes from its own TTL, followed by an A owner
        // that reaches the same TTL indirectly through that target.
        let ttl_with_label = u32::from_be_bytes([1, b'a', 0, 0]);
        let mut alias = response_with_cname(name, "a", ttl_with_label);
        alias[6..8].copy_from_slice(&2_u16.to_be_bytes());
        let target = alias.len() - 3;
        alias.truncate(target - 2);
        alias.extend_from_slice(&2_u16.to_be_bytes());
        alias.extend_from_slice(&pointer(first_ttl));
        alias.extend_from_slice(&pointer(target));
        alias.extend_from_slice(&first_record[2..]);

        let (recorder, report) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        let malformed = [&owners, &alias];
        for response in malformed {
            assert!(parse_complete_dns_response(response, name, 1).is_none());
            assert_eq!(
                recorder.record_response(name, 1, response, None),
                DnsResponseDisposition::RetryableFailure
            );
        }
        assert_materialization_rejections(
            &recorder,
            MaterializationRejectionReasons {
                invalid_response: malformed.len() as u64,
                ..MaterializationRejectionReasons::default()
            },
        );
        let _ = fs::remove_file(report);
    }

    #[test]
    fn user_hostname_answers_materialize_every_transport_and_cname_descendant() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"user-host","allowlist":[{"destination_type":"hostname","destination":"example.com","protocol":"tcp","port":8443},{"destination_type":"hostname","destination":"example.com","protocol":"udp","port":53}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostBlock,
            Some(submitter),
            policy,
        );
        let caller_recorder = recorder.clone();
        let caller = thread::spawn(move || {
            caller_recorder.record_response(
                "example.com",
                1,
                &response_with_cname_and_address(
                    "example.com",
                    "edge.example.net",
                    60,
                    60,
                    &[192, 0, 2, 10],
                ),
                None,
            )
        });
        let request = requests.recv().unwrap();
        assert_eq!(
            request
                .response
                .materializations
                .iter()
                .map(|materialization| (
                    materialization.hostname.as_str(),
                    materialization.protocol,
                    materialization.port,
                ))
                .collect::<Vec<_>>(),
            [
                ("edge.example.net", Protocol::Tcp, 8443),
                ("edge.example.net", Protocol::Udp, 53),
            ]
        );
        assert!(
            request
                .response
                .materializations
                .iter()
                .all(|materialization| { materialization.origins == [HostnamePolicyOrigin::User] })
        );
        stage_and_complete_test_request(&recorder, request, None);
        assert!(matches!(
            caller.join().unwrap(),
            DnsResponseDisposition::LimitAnswerTtls { .. }
        ));
        assert!(
            recorder
                .cname_authorizations
                .lock()
                .unwrap()
                .active
                .contains_key("edge.example.net")
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn unrelated_platform_cname_in_user_response_is_rejected_without_state() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"unrelated-cname","allowlist":[{"destination_type":"hostname","destination":"user.example","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostBlock,
            Some(submitter),
            policy,
        );
        let target = "attacker.example";
        let unrelated = response_with_unrelated_cname("user.example", "github.com", target, 60);
        assert!(parse_complete_dns_response(&unrelated, "user.example", 1).is_some());
        assert_eq!(
            recorder.record_response("user.example", 1, &unrelated, None),
            DnsResponseDisposition::RetryableFailure,
        );
        assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
        assert!(
            recorder
                .cname_authorizations
                .lock()
                .unwrap()
                .active
                .is_empty()
        );
        assert_eq!(
            recorder.forward_query(target, 1, None).unwrap(),
            DnsQueryAuthorization::Refused(None),
        );
        assert_eq!(recorder.policy_classification(target), "outside_policy");
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn user_cname_targets_cannot_bypass_runner_results_storage_provenance() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"results-cname","allowlist":[{"destination_type":"hostname","destination":"user.example","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let exact_policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let target = "productionresultssa8.blob.core.windows.net";

        for (scope, hostname, policy) in [
            (
                DnsEvidenceScope::ProtectedHostBlock,
                "user.example",
                exact_policy,
            ),
            (
                DnsEvidenceScope::ProtectedHostBlockDegraded,
                "auth.docker.io",
                test_user_wildcard_hostname_policy(),
            ),
        ] {
            for target_previously_authorized in [false, true] {
                let (submitter, requests) = materialization_request_channel();
                let (recorder, report_path) =
                    test_recorder_with_policy(scope, Some(submitter), policy.clone());
                assert_eq!(
                    recorder.forward_query(hostname, 1, None).unwrap(),
                    DnsQueryAuthorization::Forward(None),
                );
                if target_previously_authorized {
                    let mut authorizations = recorder.cname_authorizations.lock().unwrap();
                    assert!(authorized_hostname(
                        target,
                        &mut authorizations,
                        Instant::now(),
                        &recorder.hostname_policy,
                        DnsQueryProvenance::TrustedRunnerWorker,
                    ));
                }

                assert_eq!(
                    recorder.record_response(
                        hostname,
                        1,
                        &response_with_cname_and_address(
                            hostname,
                            target,
                            60,
                            60,
                            &[192, 0, 2, 17],
                        ),
                        None,
                    ),
                    DnsResponseDisposition::RetryableFailure,
                );
                assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
                let authorizations = recorder.cname_authorizations.lock().unwrap();
                assert!(authorizations.active.is_empty());
                assert_eq!(
                    authorizations.runner_authorized_results_storage.len(),
                    usize::from(target_previously_authorized),
                );
                assert_eq!(
                    authorizations
                        .runner_authorized_results_storage
                        .contains(target),
                    target_previously_authorized,
                );
                drop(authorizations);
                assert_eq!(
                    recorder
                        .state
                        .lock()
                        .unwrap()
                        .materialization_request_rejections,
                    1,
                );
                let _ = fs::remove_file(report_path);
            }
        }
    }

    #[test]
    fn rooted_cname_nodata_never_seeds_authorization_state() {
        let policy = test_hostname_policy(false);
        let target = "nodata-edge.example";
        let response = response_with_cname("github.com", target, 60);

        let (submitter, requests) = materialization_request_channel();
        let (block, block_report) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostBlock,
            Some(submitter),
            policy.clone(),
        );
        assert_eq!(
            block.record_response("github.com", 1, &response, None),
            DnsResponseDisposition::ForwardOriginal,
        );
        assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
        assert!(block.cname_authorizations.lock().unwrap().active.is_empty());
        assert_eq!(
            block.forward_query(target, 1, None).unwrap(),
            DnsQueryAuthorization::Refused(None),
        );

        let (audit, audit_report) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostAudit, None, policy);
        assert_eq!(
            audit.record_response("github.com", 1, &response, None),
            DnsResponseDisposition::ForwardOriginal,
        );
        assert!(audit.cname_authorizations.lock().unwrap().active.is_empty());

        let _ = fs::remove_file(block_report);
        let _ = fs::remove_file(audit_report);
    }

    #[test]
    fn wrong_family_addresses_fail_closed_without_authorization_state() {
        let policy = test_hostname_policy(false);
        for (query_type, answer_type, address) in [
            (28, 1, vec![192, 0, 2, 44]),
            (
                1,
                28,
                vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 44],
            ),
        ] {
            let response = response_with_cname_and_typed_address(
                "github.com",
                query_type,
                "wrong-family.example",
                answer_type,
                60,
                60,
                &address,
            );
            assert!(parse_complete_dns_response(&response, "github.com", query_type).is_none());

            let (submitter, requests) = materialization_request_channel();
            let (block, block_report) = test_recorder_with_policy(
                DnsEvidenceScope::ProtectedHostBlock,
                Some(submitter),
                policy.clone(),
            );
            assert_eq!(
                block.record_response("github.com", query_type, &response, None),
                DnsResponseDisposition::RetryableFailure,
            );
            assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
            assert!(block.cname_authorizations.lock().unwrap().active.is_empty());

            let (audit, audit_report) = test_recorder_with_policy(
                DnsEvidenceScope::ProtectedHostAudit,
                None,
                policy.clone(),
            );
            assert_eq!(
                audit.record_response("github.com", query_type, &response, None),
                DnsResponseDisposition::ForwardOriginal,
            );
            assert!(audit.cname_authorizations.lock().unwrap().active.is_empty());

            let _ = fs::remove_file(block_report);
            let _ = fs::remove_file(audit_report);
        }
    }

    #[test]
    fn materialization_capacity_overflow_rejects_block_and_retains_no_audit_state() {
        let policy = test_hostname_policy(false);
        let target = "x.example";
        let mut response = response_with_cname("github.com", target, 60);
        for index in 0..=MAX_MATERIALIZATIONS_PER_UPDATE {
            append_test_ipv4_answer(
                &mut response,
                target,
                60,
                [198, 51, (index / 256) as u8, (index % 256) as u8],
            );
        }
        response[6..8].copy_from_slice(
            &u16::try_from(MAX_MATERIALIZATIONS_PER_UPDATE + 2)
                .unwrap()
                .to_be_bytes(),
        );
        assert!(parse_complete_dns_response(&response, "github.com", 1).is_some());

        let (submitter, requests) = materialization_request_channel();
        let (block, block_report) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostBlock,
            Some(submitter),
            policy.clone(),
        );
        assert_eq!(
            block.record_response("github.com", 1, &response, None),
            DnsResponseDisposition::RetryableFailure,
        );
        assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
        let block_authorizations = block.cname_authorizations.lock().unwrap();
        assert!(block_authorizations.active.is_empty());
        assert!(block_authorizations.truncated);
        drop(block_authorizations);
        assert_materialization_rejections(
            &block,
            MaterializationRejectionReasons {
                capacity: 1,
                ..MaterializationRejectionReasons::default()
            },
        );

        let (audit, audit_report) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostAudit, None, policy);
        assert_eq!(
            audit.record_response("github.com", 1, &response, None),
            DnsResponseDisposition::ForwardOriginal,
        );
        let audit_authorizations = audit.cname_authorizations.lock().unwrap();
        assert!(audit_authorizations.active.is_empty());
        assert!(audit_authorizations.truncated);
        drop(audit_authorizations);
        assert_materialization_rejections(&audit, MaterializationRejectionReasons::default());

        let _ = fs::remove_file(block_report);
        let _ = fs::remove_file(audit_report);
    }

    #[test]
    fn audit_forwards_but_does_not_retain_invalid_response_lineage() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"audit","invocation_id":"audit-unrelated-cname","allowlist":[{"destination_type":"hostname","destination":"user.example","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let (recorder, report_path) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostAudit, None, policy);
        let target = "outside.example";
        let unrelated = response_with_unrelated_cname("user.example", "github.com", target, 60);

        assert_eq!(
            recorder.record_response("user.example", 1, &unrelated, None),
            DnsResponseDisposition::ForwardOriginal,
        );
        assert!(
            recorder
                .cname_authorizations
                .lock()
                .unwrap()
                .active
                .is_empty()
        );
        assert_eq!(
            recorder.forward_query(target, 1, None).unwrap(),
            DnsQueryAuthorization::Forward(Some("outside_policy")),
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn audit_retains_and_classifies_arbitrary_hostnames() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"audit","invocation_id":"audit-host","allowlist":[{"destination_type":"hostname","destination":"allowed.example","protocol":"tcp","port":443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let (recorder, report_path) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostAudit, None, policy);

        recorder.record_query("allowed.example", 1, true, None);
        recorder.record_query("outside.example", 28, true, None);
        let state = recorder.state.lock().unwrap();
        assert!(
            state
                .retained
                .contains_key(&("allowed.example".to_owned(), 1, "user_allowlist",))
        );
        assert!(
            state
                .retained
                .contains_key(&("outside.example".to_owned(), 28, "outside_policy",))
        );
        assert_eq!(state.excluded_unretained_query_count, 0);
        drop(state);
        let _ = fs::remove_file(report_path);
    }

    fn audit_matches_transport(
        recorder: &ObservationRecorder,
        address: Ipv4Addr,
        protocol: u8,
        port: u16,
        now: Instant,
    ) -> bool {
        let mut prefix = [0; 24];
        prefix[0] = 0x45;
        prefix[9] = protocol;
        prefix[16..20].copy_from_slice(&address.octets());
        prefix[22..24].copy_from_slice(&port.to_be_bytes());
        let mut finding = crate::findings::finding_from_prefix(Mode::Audit, String::new(), &prefix);
        let observed = finding.classification;
        recorder.annotate_audit_hostname_match(&mut finding, now);
        assert_eq!(
            finding.classification, observed,
            "do not reinterpret the observed packet"
        );
        finding.rule_class == AUDIT_HOSTNAME_POLICY_MATCH
    }

    #[test]
    fn audit_matches_only_validated_authorized_transports_until_their_actual_expiry() {
        let (audit, path) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        let root = "github.com";
        let address = Ipv4Addr::new(192, 0, 2, 10);
        let unrelated =
            response_with_unrelated_address(root, 1, "unrelated.example", &address.octets());
        let valid =
            response_with_cname_and_address(root, "edge.example", 60, 60, &address.octets());
        let matches =
            |protocol, port, now| audit_matches_transport(&audit, address, protocol, port, now);
        for (response, classification) in [(&unrelated, None), (&valid, Some("outside_policy"))] {
            assert_eq!(
                audit.record_response(root, 1, response, classification),
                DnsResponseDisposition::ForwardOriginal,
            );
            assert!(!matches(6, 443, Instant::now()));
        }
        assert_eq!(
            audit.record_response(root, 1, &valid, None),
            DnsResponseDisposition::ForwardOriginal
        );
        let policy = audit.cname_authorizations.lock().unwrap();
        let expiry = policy
            .audit_hostname_policy
            .values()
            .next()
            .unwrap()
            .expires_at;
        drop(policy);
        let now = Instant::now();
        assert!(matches(6, 443, now));
        assert!(!matches(6, 8443, now));
        assert!(!matches(17, 443, now));
        assert!(!matches(6, 443, expiry));
        audit.reset_after_activation().unwrap();
        assert!(!matches(6, 443, now));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn audit_does_not_explain_platform_service_violations_with_an_allowed_hostname() {
        let mut policy = test_hostname_policy(false);
        let root = "github.com";
        let hostname = policy
            .exact
            .iter_mut()
            .find(|entry| entry.hostname == root)
            .unwrap();
        hostname.transports.extend([
            HostnameTransport {
                protocol: Protocol::Tcp,
                port: AZURE_INSTANCE_METADATA_TCP_PORT,
            },
            HostnameTransport {
                protocol: Protocol::Udp,
                port: DNS_MEDIATOR_UPSTREAM_PORT,
            },
        ]);
        let (audit, path) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostAudit, None, policy);
        for (service, protocol, port) in [
            (AZURE_WIRESERVER_ADDRESS, 6, AZURE_WIRESERVER_TCP_PORTS[0]),
            (
                DNS_MEDIATOR_UPSTREAM_ADDRESS,
                17,
                DNS_MEDIATOR_UPSTREAM_PORT,
            ),
            (
                AZURE_INSTANCE_METADATA_ADDRESS,
                6,
                AZURE_INSTANCE_METADATA_TCP_PORT,
            ),
        ] {
            let address: Ipv4Addr = service.parse().unwrap();
            let response = response_with_address(root, 1, 60, &address.octets());
            assert_eq!(
                audit.record_response(root, 1, &response, None),
                DnsResponseDisposition::ForwardOriginal
            );
            let now = Instant::now();
            assert!(
                audit_matches_transport(&audit, address, 6, 443, now),
                "ordinary transport on the same IP"
            );
            assert!(!audit_matches_transport(
                &audit, address, protocol, port, now
            ));
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_disconnected_and_saturated_materialization_requests_fail_closed() {
        let (submitter, requests) = materialization_request_channel();
        let (recorder, report_path) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(submitter));
        let caller_recorder = recorder.clone();
        let caller = thread::spawn(move || {
            caller_recorder.record_response(
                "api.github.com",
                1,
                &response_with_address("api.github.com", 1, 60, &[192, 0, 2, 11]),
                None,
            )
        });
        requests
            .recv()
            .unwrap()
            .completion
            .send(MaterializationCompletion::Failed)
            .unwrap();
        assert_eq!(
            caller.join().unwrap(),
            DnsResponseDisposition::RetryableFailure
        );
        assert_materialization_rejections(&recorder, MaterializationRejectionReasons::default());

        let (abandoned, abandoned_requests) = materialization_request_channel();
        let (abandoned_recorder, abandoned_report) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(abandoned));
        let abandoned_observations = abandoned_recorder.clone();
        let abandoned_caller = thread::spawn(move || {
            abandoned_recorder.record_response(
                "api.github.com",
                1,
                &response_with_address("api.github.com", 1, 60, &[192, 0, 2, 11]),
                None,
            )
        });
        drop(abandoned_requests.recv().unwrap());
        assert_eq!(
            abandoned_caller.join().unwrap(),
            DnsResponseDisposition::RetryableFailure
        );
        assert_materialization_rejections(
            &abandoned_observations,
            MaterializationRejectionReasons {
                queue_unavailable: 1,
                ..MaterializationRejectionReasons::default()
            },
        );

        let (disconnected, receiver) = materialization_request_channel();
        drop(receiver);
        let (disconnected_recorder, disconnected_report) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(disconnected));
        assert_eq!(
            disconnected_recorder.record_response(
                "api.github.com",
                1,
                &response_with_address("api.github.com", 1, 60, &[192, 0, 2, 11]),
                None,
            ),
            DnsResponseDisposition::RetryableFailure
        );
        assert_materialization_rejections(
            &disconnected_recorder,
            MaterializationRejectionReasons {
                queue_unavailable: 1,
                ..MaterializationRejectionReasons::default()
            },
        );

        let (saturated, _receiver) = materialization_request_channel();
        let saturation_now = Instant::now();
        let saturation_policy = test_hostname_policy(false);
        for index in 0..MATERIALIZATION_REQUEST_QUEUE_CAPACITY {
            let (completion, _result) = mpsc::sync_channel(1);
            saturated
                .requests
                .try_send(MaterializationRequest {
                    queried_hostname: "api.github.com".to_owned(),
                    response: direct_test_validated_response(
                        "api.github.com",
                        IpAddr::V6(Ipv6Addr::from(index as u128 + 1)),
                        30,
                        saturation_now,
                        &saturation_policy,
                    ),
                    completion,
                })
                .unwrap();
        }
        let (saturated_recorder, saturated_report) =
            test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(saturated));
        assert_eq!(
            saturated_recorder.record_response(
                "api.github.com",
                1,
                &response_with_address("api.github.com", 1, 60, &[192, 0, 2, 11]),
                None,
            ),
            DnsResponseDisposition::RetryableFailure
        );
        assert_materialization_rejections(
            &saturated_recorder,
            MaterializationRejectionReasons {
                capacity: 1,
                ..MaterializationRejectionReasons::default()
            },
        );
        let _ = fs::remove_file(report_path);
        let _ = fs::remove_file(abandoned_report);
        let _ = fs::remove_file(disconnected_report);
        let _ = fs::remove_file(saturated_report);
    }

    #[test]
    fn materialization_evidence_counters_saturate_and_remain_bounded() {
        let (recorder, report_path) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        let reasons = [
            MaterializationRejectionReason::InvalidResponse,
            MaterializationRejectionReason::AuthorizationChanged,
            MaterializationRejectionReason::Capacity,
            MaterializationRejectionReason::QueueUnavailable,
            MaterializationRejectionReason::FirewallUpdateFailed,
        ];
        for reason in reasons {
            recorder.record_materialization_rejection(reason);
        }
        assert_materialization_rejections(
            &recorder,
            MaterializationRejectionReasons {
                invalid_response: 1,
                authorization_changed: 1,
                capacity: 1,
                queue_unavailable: 1,
                firewall_update_failed: 1,
            },
        );
        let saturated_reasons = MaterializationRejectionReasons {
            invalid_response: u64::MAX,
            authorization_changed: u64::MAX,
            capacity: u64::MAX,
            queue_unavailable: u64::MAX,
            firewall_update_failed: u64::MAX,
        };
        {
            let mut state = recorder.state.lock().unwrap();
            state.materialization_batch_count = u64::MAX;
            state.materialization_request_rejections = u64::MAX;
            state.materialization_rejection_reasons = saturated_reasons;
            state.materialization_update_max_milliseconds = u64::MAX - 1;
            state.hostname_refresh_warnings = u64::MAX;
            state.upstream_request_failures = u64::MAX;
        }
        for reason in reasons {
            recorder.record_materialization_rejection(reason);
        }
        recorder.record_materialization_batch(Duration::from_millis(u64::MAX));
        recorder.record_hostname_refresh_warning();
        recorder.record_upstream_request_failure();
        let state = recorder.state.lock().unwrap();
        assert_eq!(state.materialization_batch_count, u64::MAX);
        assert_eq!(state.materialization_update_max_milliseconds, u64::MAX);
        assert_eq!(state.hostname_refresh_warnings, u64::MAX);
        assert_eq!(state.upstream_request_failures, u64::MAX);
        drop(state);
        assert_materialization_rejections(&recorder, saturated_reasons);
        let evidence: Value = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
        assert_eq!(evidence["materialization_batch_count"], u64::MAX);
        assert_eq!(evidence["materialization_request_rejections"], u64::MAX);
        assert_eq!(
            evidence["materialization_rejection_reasons"],
            serde_json::json!({
                "invalid_response": u64::MAX,
                "authorization_changed": u64::MAX,
                "capacity": u64::MAX,
                "queue_unavailable": u64::MAX,
                "firewall_update_failed": u64::MAX,
            }),
        );
        assert_eq!(evidence["upstream_request_failures"], u64::MAX);
        assert_eq!(
            evidence["materialization_update_max_milliseconds"],
            u64::MAX
        );
        assert!(
            !fs::read(&report_path)
                .unwrap()
                .windows(b"raw-dns-payload".len())
                .any(|window| window == b"raw-dns-payload")
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn exact_hostname_refresh_intervals_are_origin_and_ttl_aware() {
        let now = Instant::now();
        let platform = ExactHostnamePolicy {
            hostname: "github.com".to_owned(),
            origins: vec![HostnamePolicyOrigin::Platform],
            transports: vec![HostnameTransport {
                protocol: Protocol::Tcp,
                port: 443,
            }],
        };
        let user = ExactHostnamePolicy {
            hostname: "example.com".to_owned(),
            origins: vec![HostnamePolicyOrigin::User],
            transports: vec![HostnameTransport {
                protocol: Protocol::Tcp,
                port: 8443,
            }],
        };
        let materialization = |ttl_seconds| PendingMaterialization {
            source_hostname: "example.com".to_owned(),
            hostname: "example.com".to_owned(),
            address: "192.0.2.10".parse().unwrap(),
            protocol: Protocol::Tcp,
            port: 8443,
            origins: vec![HostnamePolicyOrigin::User],
            ttl_seconds,
            expires_at: now + Duration::from_secs(u64::from(ttl_seconds)),
        };
        let mut active = BTreeMap::new();
        merge_materializations(&mut active, [materialization(300)], now);

        assert_eq!(
            hostname_refresh_interval_from_active(&platform, &active, now),
            Duration::from_secs(5)
        );
        assert_eq!(
            hostname_refresh_interval_from_active(&user, &active, now),
            Duration::from_secs(60)
        );
        let later = now + Duration::from_secs(291);
        assert_eq!(
            hostname_refresh_interval_from_active(&user, &active, later),
            Duration::from_secs(5)
        );

        // A new one-second A answer sits behind a slow AAAA query. The old A address
        // has a long TTL; it must not postpone renewal of the address we just received.
        let completed = now + Duration::from_secs(2);
        let new = PendingMaterialization {
            address: "192.0.2.20".parse().unwrap(),
            ..materialization(1)
        };
        merge_materializations(&mut active, [new], completed);
        assert_eq!(
            hostname_refresh_interval_from_active(&user, &active, completed),
            Duration::from_secs(1)
        );
        let after_overlap = completed + DNS_MATERIALIZATION_REFRESH_OVERLAP;
        merge_materializations(&mut active, [], after_overlap);
        assert_eq!(
            hostname_refresh_interval_from_active(&user, &active, after_overlap),
            MAX_USER_HOSTNAME_REFRESH_INTERVAL,
        );
    }

    #[test]
    fn due_hostname_refreshes_prioritize_deadlines_without_starving_platform_roots() {
        let now = Instant::now();
        let sooner = now + Duration::from_secs(1);
        let later = now + Duration::from_secs(5);
        let mut schedule = BTreeMap::from([
            ("a.example.com".to_owned(), later),
            ("github.com".to_owned(), sooner),
            ("z.example.com".to_owned(), sooner),
        ]);

        assert_eq!(next_due_hostname_refresh(&schedule, now), None);
        assert_eq!(
            next_due_hostname_refresh(&schedule, sooner),
            Some("github.com".to_owned())
        );
        assert_eq!(
            next_due_hostname_refresh(&schedule, later),
            Some("github.com".to_owned())
        );

        schedule.insert("a.example.com".to_owned(), sooner);
        schedule.insert("github.com".to_owned(), later);
        schedule.insert("z.example.com".to_owned(), later);
        assert_eq!(
            next_due_hostname_refresh(&schedule, later),
            Some("a.example.com".to_owned())
        );

        let completed = now + Duration::from_secs(7);
        schedule.insert(
            "a.example.com".to_owned(),
            completed + user_hostname_refresh_interval(1),
        );
        assert_eq!(
            next_due_hostname_refresh(&schedule, completed),
            Some("github.com".to_owned())
        );
    }

    fn in_flight_test_refresh(
        now: Instant,
    ) -> (
        BlockDnsWork,
        SyncSender<HostnameRefreshResult>,
        RuntimeHostnamePolicy,
    ) {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"user-host","allowlist":[{"destination_type":"hostname","destination":"example.com","protocol":"tcp","port":443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let (_submitter, materialization_requests) = materialization_request_channel();
        let (requests, lookups) = mpsc::sync_channel(1);
        let (completed, results) = mpsc::sync_channel(1);
        let mut work = BlockDnsWork {
            materialization_requests,
            pending_request: None,
            refresh: HostnameRefresh {
                requests,
                results,
                in_flight: None,
            },
            next_refresh: BTreeMap::from([("example.com".to_owned(), now)]),
        };
        let (requests, refresh) = work.poll(now);
        assert!(requests.is_empty() && refresh.is_none());
        assert_eq!(lookups.try_recv().unwrap(), "example.com");
        (work, completed, policy)
    }

    fn refresh_test_request(
        address: IpAddr,
        ttl: u32,
        now: Instant,
        policy: &RuntimeHostnamePolicy,
    ) -> (MaterializationRequest, Receiver<MaterializationCompletion>) {
        let (completion, result) = mpsc::sync_channel(1);
        let request = MaterializationRequest {
            queried_hostname: "example.com".to_owned(),
            response: direct_test_validated_response("example.com", address, ttl, now, policy),
            completion,
        };
        (request, result)
    }

    #[test]
    fn a_foreground_rotation_rejected_at_capacity_does_not_postpone_refresh() {
        let now = Instant::now();
        let (mut work, completed, policy) = in_flight_test_refresh(now);
        let request =
            |octet, ttl| refresh_test_request(IpAddr::from([192, 0, 2, octet]), ttl, now, &policy);
        let current = request(10, 1).0.response.materializations.pop().unwrap();
        let mut active = BTreeMap::new();
        let filler = (1..MAX_ACTIVE_MATERIALIZATIONS).map(|i| PendingMaterialization {
            source_hostname: format!("occupied-{i}.example"),
            ..current.clone()
        });
        merge_materializations(
            &mut active,
            std::iter::once(current.clone()).chain(filler),
            now,
        );

        // The client arrives while the refresh is in flight, but its new address cannot fit.
        let (rotation, result) = request(20, 120);
        work.pending_request = Some(rotation);
        let (requests, refresh) = work.poll(now);
        assert_eq!(requests.len(), 1);
        assert!(refresh.is_none());
        let mut authorizations = CnameAuthorizationState::default();
        let (staged, grants, accepted, rejected, _) = stage_materialization_transactions(
            &authorizations,
            &policy,
            BTreeSet::new(),
            requests,
            now,
        );
        assert!(rejected.is_empty());
        let mut candidate = active.clone();
        merge_materializations(&mut candidate, grants, now);
        let allowances = effective_allowances_with_materializations(&[], &candidate);
        let at_capacity = materialization_candidate_exceeds_bounds(&candidate, &allowances);
        assert!(at_capacity);
        let unchanged = active.clone();
        assert_eq!(
            publish_verified_materialization_transaction(
                true,
                at_capacity,
                &mut authorizations,
                &mut active,
                staged,
                unchanged,
            ),
            Err(MaterializationRejectionReason::Capacity)
        );
        complete_materialization_requests(accepted, |_| None);
        assert_eq!(
            result.try_recv().unwrap(),
            MaterializationCompletion::Failed
        );

        // Renew the existing address, even if another rotation is already queued. It gets the
        // very next owner turn, not a combined transaction that rejects the useful renewal too.
        let renewal = request(10, 9).0.response;
        let expected_expiry = renewal.valid_until.unwrap() + DNS_MATERIALIZATION_REFRESH_OVERLAP;
        completed.send(Ok(renewal.materializations)).unwrap();
        work.pending_request = Some(request(20, 120).0);
        let (requests, refresh) = work.poll(now);
        assert!(
            requests.is_empty(),
            "a ready refresh must have its own transaction"
        );
        let (hostname, grants) = refresh.unwrap();
        let merge = merge_materializations(&mut active, grants.unwrap(), now);
        assert!(merge.metadata_changed && !merge.rules_changed);
        assert_eq!(active[&current.active_key()].expires_at, expected_expiry);
        work.schedule_after_refresh(hostname, &policy, &active, false, now);
        assert_eq!(
            work.next_refresh["example.com"],
            now + Duration::from_secs(5)
        );
        work.wait_for_materialization(Duration::ZERO);
        let (requests, refresh) = work.poll(now);
        assert_eq!(requests.len(), 1);
        assert!(refresh.is_none());
    }

    #[test]
    fn committed_answers_supersede_only_their_family_and_keep_the_shorter_refresh_deadline() {
        let now = Instant::now();
        let v4 = IpAddr::from([192, 0, 2, 10]);
        let v6 = "2001:db8::10".parse().unwrap();
        for (live, other) in [(v4, v6), (v6, v4)] {
            for (live_ttl, other_ttl) in [(120, 1), (1, 120)] {
                let (mut work, completed, policy) = in_flight_test_refresh(now);
                let request = refresh_test_request(live, live_ttl, now, &policy).0;
                let committed = request.response.materializations[0].clone();
                let mut active = BTreeMap::new();
                merge_materializations(&mut active, [committed.clone()], now);
                let lifetime = work
                    .observe_committed_answer(
                        &request,
                        &CnameAuthorizationState::default(),
                        &active,
                        now,
                    )
                    .unwrap();
                assert_eq!(lifetime.cache_until, committed.expires_at);

                let response = |address, ttl| {
                    direct_test_validated_response("example.com", address, ttl, now, &policy)
                };
                let mut background = response(live, 300).materializations;
                background.extend(response(other, other_ttl).materializations);
                completed.send(Ok(background)).unwrap();
                let (_, refresh) = work.poll(now);
                let (hostname, grants) = refresh.unwrap();
                let [renewal]: [PendingMaterialization; 1] = grants.unwrap().try_into().unwrap();
                assert_eq!(renewal.address, other);
                merge_materializations(&mut active, [renewal], now);
                assert_eq!(
                    active[&committed.active_key()].expires_at,
                    lifetime.covered_until
                );
                work.schedule_after_refresh(hostname, &policy, &active, false, now);
                assert_eq!(
                    work.next_refresh["example.com"],
                    now + Duration::from_secs(1)
                );
            }
        }
    }

    #[test]
    fn a_short_foreground_grant_brings_forward_even_a_just_completed_refresh() {
        let now = Instant::now();
        let address = IpAddr::from([192, 0, 2, 10]);
        let (mut work, completed, policy) = in_flight_test_refresh(now);
        let request = |ttl| refresh_test_request(address, ttl, now, &policy).0;
        completed
            .send(Ok(request(120).response.materializations))
            .unwrap();
        let (_, refresh) = work.poll(now);
        let (hostname, grants) = refresh.unwrap();
        let mut active = BTreeMap::new();
        merge_materializations(&mut active, grants.unwrap(), now);
        work.schedule_after_refresh(hostname, &policy, &active, false, now);
        assert_eq!(
            work.next_refresh["example.com"],
            now + Duration::from_secs(60)
        );

        // A nine-second answer spent eight seconds in the queue. Refresh in one second;
        // neither the scheduling delay nor a subsequent longer grant may restart its TTL.
        let committed_at = now + Duration::from_secs(8);
        for ttl in [9, 120] {
            let request = request(ttl);
            merge_materializations(
                &mut active,
                request.response.materializations.clone(),
                committed_at,
            );
            work.observe_committed_answer(
                &request,
                &CnameAuthorizationState::default(),
                &active,
                committed_at,
            )
            .unwrap();
            assert_eq!(
                work.next_refresh["example.com"],
                committed_at + Duration::from_secs(1)
            );
        }
    }

    #[test]
    fn foreground_transaction_completes_while_older_hostname_refresh_is_blocked() {
        const ROOT: &str = "github.com";
        const TARGET: &str = "edge.example";
        const ADDRESS: &[u8] = &[192, 0, 2, 10];
        for (live_hostname, corrupt_refresh) in
            [(ROOT, false), (ROOT, true), ("api.github.com", false)]
        {
            let policy = test_hostname_policy(false);
            let stop = Arc::new(AtomicBool::new(false));
            let (events, _events) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
            let (entered, refresh_blocked) = mpsc::sync_channel(0);
            let (release, resume) = mpsc::sync_channel(0);
            let (refresh, worker) = HostnameRefresh::start(
                policy.clone(),
                stop.clone(),
                events,
                move |hostname, qtype| {
                    assert_eq!(hostname, ROOT);
                    if qtype == 1 {
                        return Ok(response_with_cname_and_address(
                            ROOT, TARGET, 300, 300, ADDRESS,
                        ));
                    }
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                    Ok(if corrupt_refresh {
                        Vec::new()
                    } else {
                        response_with_cname_for_type(ROOT, qtype, TARGET, 300)
                    })
                },
            )
            .unwrap();
            let (submitter, materialization_requests) = materialization_request_channel();
            let mut work = BlockDnsWork {
                materialization_requests,
                pending_request: None,
                refresh,
                next_refresh: BTreeMap::from([(ROOT.to_owned(), Instant::now())]),
            };
            work.poll(Instant::now());
            refresh_blocked.recv().unwrap();

            // Exercise the resident's real wake, poll, staging and completion paths. The
            // barrier, not a latency assertion, holds the older lookup until the client is done.
            let (recorder, report_path) =
                test_recorder(DnsEvidenceScope::ProtectedHostBlock, Some(submitter));
            let client = recorder.clone();
            let caller = thread::spawn(move || {
                client.record_response(
                    live_hostname,
                    1,
                    &response_with_cname_and_address(live_hostname, TARGET, 10, 10, ADDRESS),
                    None,
                )
            });
            work.wait_for_materialization(RESIDENT_WORKER_START_TIMEOUT);
            let (requests, refresh) = work.poll(Instant::now());
            assert!(refresh.is_none());
            let [request] = requests.try_into().unwrap();
            let cache_until = request.response.valid_until.unwrap();
            stage_and_complete_test_request(&recorder, request, Some(&mut work));
            assert!(
                matches!(caller.join().unwrap(), DnsResponseDisposition::LimitAnswerTtls { lifetime, .. }
                if lifetime.cache_until == cache_until && lifetime.covered_until == cache_until)
            );

            // Stop after publishing the held result so the final poll is deterministic too.
            stop.store(true, Ordering::Relaxed);
            release.send(()).unwrap();
            worker.join().unwrap();
            let (requests, refresh) = work.poll(Instant::now());
            assert!(requests.is_empty());
            let (hostname, refresh) = refresh.unwrap();
            assert_eq!(hostname, ROOT);
            if corrupt_refresh {
                assert!(matches!(refresh, Err(PrehydrationError::Fatal(_))));
            } else if live_hostname == ROOT {
                assert!(
                    refresh.unwrap().is_empty(),
                    "the older refresh must not lengthen the live grant"
                );
            } else {
                assert!(
                    !refresh.unwrap().is_empty(),
                    "an unrelated live answer must not suppress refresh"
                );
            }
            fs::remove_file(report_path).unwrap();
        }
    }

    #[test]
    fn hostname_refresh_worker_exit_is_reported_to_resident_supervision() {
        let (events, receiver) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
        let (refresh, worker) = HostnameRefresh::start(
            test_hostname_policy(false),
            Arc::new(AtomicBool::new(false)),
            events,
            |_, _| unreachable!("no lookup was requested"),
        )
        .unwrap();
        assert!(matches!(
            receiver.recv().unwrap(),
            ResidentWorkerEvent::Started(HOSTNAME_REFRESH_WORKER)
        ));
        drop(refresh.requests);
        worker.join().unwrap();
        assert!(matches!(
            receiver.recv().unwrap(),
            ResidentWorkerEvent::Fatal {
                worker: HOSTNAME_REFRESH_WORKER,
                code: "resident_worker_exited",
                ..
            }
        ));
    }

    #[test]
    fn block_missing_materialization_owner_fails_closed_but_empty_and_audit_answers_forward() {
        let (block, block_report) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        assert_eq!(
            block.record_response(
                "github.com",
                1,
                &response_with_address("github.com", 1, 60, &[192, 0, 2, 10]),
                None,
            ),
            DnsResponseDisposition::RetryableFailure
        );
        let mut negative_response = query("github.com", 1);
        negative_response[2..4].copy_from_slice(&0x8183_u16.to_be_bytes());
        assert_eq!(
            block.record_response("github.com", 1, &negative_response, None),
            DnsResponseDisposition::ForwardOriginal
        );
        let (audit, audit_report) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        assert_eq!(
            audit.record_response(
                "example.com",
                1,
                &response_with_address("example.com", 1, 60, &[192, 0, 2, 12]),
                None,
            ),
            DnsResponseDisposition::ForwardOriginal
        );
        let _ = fs::remove_file(block_report);
        let _ = fs::remove_file(audit_report);
    }

    #[test]
    fn client_cache_limit_is_applied_at_publication_without_changing_other_records() {
        let name = "github.com";
        let query = query(name, 1);
        let packet = |ttl| {
            let mut bytes = response_with_cname_and_address(
                name,
                "edge.example.net",
                ttl,
                ttl,
                &[192, 0, 2, 10],
            );
            bytes[6..8].copy_from_slice(&3_u16.to_be_bytes());
            bytes[10..12].copy_from_slice(&1_u16.to_be_bytes());
            // A CNAME RRSIG with its own TTL and a signed Original TTL.
            let rrsig = [
                0, 5, 15, 2, 0, 0, 2, 88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 99,
            ];
            bytes.extend_from_slice(&[0xc0, 0x0c, 0, 46, 0, 1]);
            bytes.extend_from_slice(&600_u32.to_be_bytes());
            bytes.extend_from_slice(&(rrsig.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&rrsig);
            // An OPT record with the DNSSEC OK bit in its TTL-shaped field.
            bytes.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
            bytes
        };
        let now = Instant::now();
        let cache_until = now + Duration::from_secs(u64::from(MAX_DYNAMIC_TTL_SECONDS));
        let long_ttl = MAX_DYNAMIC_TTL_SECONDS + 1;
        let reply = |upstream_ttl, publish_at| {
            let upstream = packet(upstream_ttl);
            let (_, ttl_offsets) = parse_dns_answer_records(&upstream, name, 1).unwrap();
            let disposition = DnsResponseDisposition::LimitAnswerTtls {
                lifetime: VerifiedAnswerLifetime {
                    cache_until,
                    covered_until: cache_until + DNS_MATERIALIZATION_REFRESH_OVERLAP,
                },
                ttl_offsets,
            };
            dns_response_for_disposition(&query, upstream, disposition, publish_at, Duration::ZERO)
                .unwrap()
                .0
        };

        let delayed = cache_until - Duration::from_millis(2_500);
        assert_eq!(reply(long_ttl, now), packet(MAX_DYNAMIC_TTL_SECONDS));
        assert_eq!(reply(long_ttl, delayed), packet(2));
        assert_eq!(reply(0, now), packet(0));
        assert_eq!(reply(long_ttl, cache_until), packet(0));
        assert_eq!(
            reply(long_ttl, cache_until + DNS_MATERIALIZATION_REFRESH_OVERLAP),
            server_failure_response(&query).unwrap()
        );
    }

    #[test]
    fn tcp_cache_lifetime_and_write_deadline_fit_within_the_grant() {
        let name = "github.com";
        let query = query(name, 1);
        let packet = |ttl| response_with_address(name, 1, ttl, &[192, 0, 2, 10]);
        let now = Instant::now();
        let expires = now + DNS_FORWARD_TIMEOUT + Duration::from_secs(1);
        let prepare = |at| {
            let upstream = packet(MAX_DYNAMIC_TTL_SECONDS);
            let (_, ttl_offsets) = parse_dns_answer_records(&upstream, name, 1).unwrap();
            let disposition = DnsResponseDisposition::LimitAnswerTtls {
                lifetime: VerifiedAnswerLifetime {
                    cache_until: expires,
                    covered_until: expires,
                },
                ttl_offsets,
            };
            dns_response_for_disposition(&query, upstream, disposition, at, DNS_FORWARD_TIMEOUT)
                .unwrap()
        };
        assert_eq!(prepare(now), (packet(1), now + DNS_FORWARD_TIMEOUT));
        // A short-lived CNAME still works. Send it before expiry, with a zero cache TTL.
        assert_eq!(
            prepare(expires - Duration::from_secs(1)),
            (packet(0), expires)
        );
        assert_eq!(
            prepare(expires),
            (
                server_failure_response(&query).unwrap(),
                expires + DNS_FORWARD_TIMEOUT
            )
        );
    }

    #[test]
    fn server_failure_preserves_only_the_dns_question() {
        let mut request = query("api.github.com", 1);
        request[..2].copy_from_slice(&0x1234_u16.to_be_bytes());
        request[2..4].copy_from_slice(&0x0110_u16.to_be_bytes());
        let question_length = request.len();
        request.extend_from_slice(b"caller-controlled-additional-bytes");
        let original = response_with_address("api.github.com", 1, 60, &[192, 0, 2, 10]);
        assert_eq!(
            dns_response_for_disposition(
                &request,
                original.clone(),
                DnsResponseDisposition::ForwardOriginal,
                Instant::now(),
                Duration::ZERO,
            )
            .map(|(response, _)| response),
            Some(original)
        );
        let response = dns_response_for_disposition(
            &request,
            Vec::new(),
            DnsResponseDisposition::RetryableFailure,
            Instant::now(),
            Duration::ZERO,
        )
        .unwrap()
        .0;
        assert_eq!(response.len(), question_length);
        assert_eq!(&response[..2], &0x1234_u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([response[2], response[3]]), 0x8102);
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 2);
        assert_eq!(&response[4..6], &1_u16.to_be_bytes());
        assert_eq!(&response[6..12], &[0; 6]);
        assert_eq!(
            parse_dns_question(&response),
            Some(("api.github.com".to_owned(), 1))
        );
        let records = parse_complete_dns_response(&response, "api.github.com", 1).unwrap();
        assert!(records.addresses.is_empty());
        assert!(records.aliases.is_empty());
        assert!(server_failure_response(&[]).is_none());
    }

    #[test]
    fn refused_response_preserves_only_the_dns_question() {
        let mut request = query("www.example.com", 1);
        request[..2].copy_from_slice(&0x1234_u16.to_be_bytes());
        request[2..4].copy_from_slice(&0x0110_u16.to_be_bytes());
        request[10..12].copy_from_slice(&1_u16.to_be_bytes());
        let question_length = request.len();
        request.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);

        let response = refused_response(&request).unwrap();
        assert_eq!(response.len(), question_length);
        assert_eq!(&response[..2], &0x1234_u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([response[2], response[3]]), 0x8105);
        assert_eq!(&response[4..6], &1_u16.to_be_bytes());
        assert_eq!(&response[6..12], &[0; 6]);
        let records = parse_complete_dns_response(&response, "www.example.com", 1).unwrap();
        assert!(records.addresses.is_empty());
        assert!(records.aliases.is_empty());
        assert!(refused_response(&[]).is_none());
    }

    #[test]
    fn refuses_ip_like_dns_names_and_counts_them_without_retaining_them() {
        let (recorder, report) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        let reportable = "127.1.example.com";
        let unreportable = ["192.0.2.1", "127.1", "0x7f000001"];
        for hostname in [reportable].into_iter().chain(unreportable) {
            let request = query(hostname, 1);
            let parsed = parse_dns_question(&request).unwrap();
            let dispatch = query_for_upstream(&recorder, &request, Some(&parsed), None).unwrap();
            let DnsQueryDispatch::Refused(classification) = dispatch else {
                panic!("DNS query for {hostname} was not refused");
            };
            record_rejected_query(&recorder, Some(&parsed), classification);
        }

        let evidence: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        let observations = evidence["observations"].as_array().unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0]["hostname"], reportable);
        assert_eq!(
            evidence["excluded_unretained_query_count"],
            unreportable.len()
        );
        assert_eq!(
            evidence["blocked_non_profile_query_count"],
            unreportable.len() + 1
        );
        fs::remove_file(report).unwrap();
    }

    #[test]
    fn malformed_block_queries_do_not_consume_dynamic_authorizations() {
        let recorder = ObservationRecorder {
            cloud: Cloud::Azure,
            hosted_egress_active: false,
            local_name: String::new(),
            state: Arc::new(Mutex::new(ObservationState::default())),
            cname_authorizations: Arc::new(Mutex::new(CnameAuthorizationState::default())),
            report_write_failed: Arc::new(AtomicBool::new(false)),
            resident_health: Arc::new(Mutex::new(initial_resident_health(Mode::Block, false))),
            shutdown: Arc::new(AtomicBool::new(false)),
            report_path: PathBuf::from("unused-test-report.json"),
            scope: DnsEvidenceScope::SelectedProfileRuntimeTest,
            hostname_policy: test_hostname_policy(false),
            materializations: None,
            trusted_runner_worker: None,
        };
        let mut malformed = query("malformed.actions.githubusercontent.com", 1);
        malformed[4..6].copy_from_slice(&2_u16.to_be_bytes());
        let parsed = parse_dns_question(&malformed);
        assert_eq!(
            query_for_upstream(&recorder, &malformed, parsed.as_ref(), None).unwrap(),
            DnsQueryDispatch::Refused(None)
        );
        assert!(
            recorder
                .cname_authorizations
                .lock()
                .unwrap()
                .bounded_actions_suffix
                .is_empty()
        );

        let valid = query("validated.actions.githubusercontent.com", 1);
        let parsed = parse_dns_question(&valid);
        assert!(matches!(
            query_for_upstream(&recorder, &valid, parsed.as_ref(), None).unwrap(),
            DnsQueryDispatch::Forward(_, None)
        ));
        assert!(
            recorder
                .cname_authorizations
                .lock()
                .unwrap()
                .bounded_actions_suffix
                .contains("validated.actions.githubusercontent.com")
        );
    }

    #[test]
    fn classifies_selected_profile_patterns_without_authorizing_extra_hosts() {
        let policy = test_hostname_policy(false);
        let opt_out = test_hostname_policy(true);
        let authorizations = CnameAuthorizationState::default();
        assert!(matches_selected_profile_pattern(
            "pipelines.actions.githubusercontent.com",
            &policy
        ));
        assert!(matches_selected_profile_pattern(
            "actions-results-receiver-production.githubapp.com",
            &policy
        ));
        assert!(matches_selected_profile_pattern(
            "hosted-compute-request-orchestrator-prod-eus-02.githubapp.com",
            &policy
        ));
        assert!(!matches_selected_profile_pattern(
            "hosted-compute-request-orchestrator-prod-eus-02.githubapp.com",
            &opt_out
        ));
        for hostname in
            crate::platform_profile::GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_TRUSTED_RESULTS_STORAGE_HOSTNAMES
        {
            assert!(matches_selected_profile_pattern(hostname, &policy));
            assert!(matches_selected_profile_pattern(hostname, &opt_out));
            assert_eq!(
                policy_classification(hostname, &authorizations, &policy),
                "platform_profile"
            );
        }
        assert!(!matches_selected_profile_pattern(
            "productionresultssa8.blob.core.windows.net",
            &policy
        ));
        assert!(!matches_selected_profile_pattern(
            "codeload.github.com",
            &policy
        ));
        assert!(matches_selected_profile_pattern("api.github.com", &policy));
        assert!(matches_exact_platform_hostname("github.com", &policy));
        assert!(matches_exact_platform_hostname("api.github.com", &policy));
        assert!(matches_exact_platform_hostname(
            "release-assets.githubusercontent.com",
            &policy
        ));
        assert!(matches_exact_platform_hostname(
            "hosted-compute-watchdog-prod-eus-01.githubapp.com",
            &policy
        ));
        assert!(!matches_exact_platform_hostname(
            "uploads.github.com",
            &policy
        ));
        assert!(!matches_selected_profile_pattern(
            "unrelated.example.com",
            &policy
        ));
        assert_eq!(
            policy_classification("api.github.com", &authorizations, &policy),
            "platform_profile"
        );
        assert_eq!(
            policy_classification("uploads.github.com", &authorizations, &policy),
            "outside_policy"
        );
        assert!(!matches_exact_platform_hostname("github.com", &opt_out));
        assert!(!matches_exact_platform_hostname("api.github.com", &opt_out));
        assert!(!matches_exact_platform_hostname(
            "release-assets.githubusercontent.com",
            &opt_out
        ));
        assert!(!matches_exact_platform_hostname(
            "hosted-compute-watchdog-prod-eus-01.githubapp.com",
            &opt_out
        ));
        assert!(matches_exact_platform_hostname(
            "pipelines.actions.githubusercontent.com",
            &opt_out
        ));
        assert_eq!(
            policy_classification("api.github.com", &authorizations, &opt_out),
            "outside_policy"
        );
    }

    #[test]
    fn results_storage_grammar_and_runner_authorization_are_strict_and_bounded() {
        for hostname in [
            "productionresultssa0.blob.core.windows.net",
            "productionresultssa17.blob.core.windows.net",
            "productionresultssa99999.blob.core.windows.net",
        ] {
            assert!(matches_results_storage_hostname(hostname));
        }
        for hostname in [
            "productionresultssa.blob.core.windows.net",
            "productionresultssa100000.blob.core.windows.net",
            "productionresults-17.blob.core.windows.net",
            "productionresultssa17.example.com",
            "prefix.productionresultssa17.blob.core.windows.net",
        ] {
            assert!(!matches_results_storage_hostname(hostname));
        }

        let policy = test_hostname_policy(false);
        let opt_out_policy = test_hostname_policy(true);
        let now = Instant::now();
        let mut authorizations = CnameAuthorizationState::default();
        for hostname in
            crate::platform_profile::GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_TRUSTED_RESULTS_STORAGE_HOSTNAMES
        {
            assert!(authorized_hostname(
                hostname,
                &mut authorizations,
                now,
                &policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        assert!(authorizations.runner_authorized_results_storage.is_empty());
        assert!(!authorized_hostname(
            "productionresultssa1.blob.core.windows.net",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(authorizations.runner_authorized_results_storage.is_empty());
        for account in 1..=MAX_RESULTS_STORAGE_AUTHORIZATIONS {
            assert!(authorized_hostname(
                &format!("productionresultssa{account}.blob.core.windows.net"),
                &mut authorizations,
                now,
                &policy,
                DnsQueryProvenance::TrustedRunnerWorker,
            ));
        }
        assert!(!authorized_hostname(
            "productionresultssa5.blob.core.windows.net",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
        assert!(authorizations.runner_authorized_results_storage_truncated);

        let state = ObservationState {
            results_storage_authorization_count: 4,
            results_storage_request_rejections: 1,
            ..ObservationState::default()
        };
        let evidence = evidence_from_state_and_authorizations(
            Cloud::Azure,
            &state,
            "active",
            DnsEvidenceScope::ProtectedHostBlock.report(false),
            &authorizations,
            &policy,
            &initial_resident_health(Mode::Block, false),
        );
        assert_eq!(evidence.runner_authorized_results_storage.len(), 4);
        assert!(
            evidence
                .runner_authorized_results_storage
                .iter()
                .all(|item| item.authorization_origin == "pinned_runner_worker_dns")
        );
        assert!(evidence.runner_authorized_results_storage_truncated);
        assert_eq!(evidence.results_storage_authorization_count, 4);
        assert_eq!(evidence.results_storage_request_rejections, 1);

        let mut opt_out_authorizations = CnameAuthorizationState::default();
        for hostname in
            crate::platform_profile::GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_TRUSTED_RESULTS_STORAGE_HOSTNAMES
        {
            assert!(authorized_hostname(
                hostname,
                &mut opt_out_authorizations,
                now,
                &opt_out_policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        assert!(
            opt_out_authorizations
                .runner_authorized_results_storage
                .is_empty()
        );
        assert!(authorized_hostname(
            "productionresultssa8.blob.core.windows.net",
            &mut opt_out_authorizations,
            now,
            &opt_out_policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
    }

    #[test]
    fn artifact_compatibility_requires_opt_in_and_shares_the_results_storage_bound() {
        let now = Instant::now();
        let strict_policy = test_hostname_policy(false);
        let artifact_config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"artifact-policy","allow_github_artifacts":true,"allowlist":[]}"#,
        )
        .unwrap();
        let artifact_policy =
            crate::hostname_policy::build_runtime_hostname_policy(&artifact_config);
        let mut authorizations = CnameAuthorizationState::default();

        assert!(!authorized_hostname(
            "productionresultssa10.blob.core.windows.net",
            &mut authorizations,
            now,
            &strict_policy,
            DnsQueryProvenance::OptInGithubArtifact,
        ));
        assert!(authorizations.runner_authorized_results_storage.is_empty());
        assert!(
            authorizations
                .artifact_authorized_results_storage
                .is_empty()
        );

        assert!(authorized_hostname(
            "productionresultssa10.blob.core.windows.net",
            &mut authorizations,
            now,
            &artifact_policy,
            DnsQueryProvenance::OptInGithubArtifact,
        ));
        assert_eq!(
            policy_classification(
                "productionresultssa10.blob.core.windows.net",
                &authorizations,
                &artifact_policy,
            ),
            "artifact_authorized_results_storage"
        );
        assert!(authorized_hostname(
            "productionresultssa11.blob.core.windows.net",
            &mut authorizations,
            now,
            &artifact_policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
        assert_eq!(
            policy_classification(
                "productionresultssa11.blob.core.windows.net",
                &authorizations,
                &artifact_policy,
            ),
            "runner_authorized_results_storage"
        );
        for account in [12, 14] {
            assert!(authorized_hostname(
                &format!("productionresultssa{account}.blob.core.windows.net"),
                &mut authorizations,
                now,
                &artifact_policy,
                DnsQueryProvenance::OptInGithubArtifact,
            ));
        }
        assert_eq!(
            authorizations.runner_authorized_results_storage.len(),
            MAX_RESULTS_STORAGE_AUTHORIZATIONS
        );
        assert_eq!(authorizations.artifact_authorized_results_storage.len(), 3);
        assert!(!authorized_hostname(
            "productionresultssa16.blob.core.windows.net",
            &mut authorizations,
            now,
            &artifact_policy,
            DnsQueryProvenance::OptInGithubArtifact,
        ));
        assert!(authorizations.runner_authorized_results_storage_truncated);
        assert!(
            !authorizations
                .artifact_authorized_results_storage
                .contains("productionresultssa16.blob.core.windows.net")
        );

        let evidence = evidence_from_state_and_authorizations(
            Cloud::Azure,
            &ObservationState {
                results_storage_authorization_count: 4,
                results_storage_request_rejections: 1,
                ..ObservationState::default()
            },
            "active",
            DnsEvidenceScope::ProtectedHostBlock.report(false),
            &authorizations,
            &artifact_policy,
            &initial_resident_health(Mode::Block, false),
        );
        assert!(evidence.allow_github_artifacts);
        assert!(evidence.hostname_policy.allow_github_artifacts);
        assert_eq!(evidence.runner_authorized_results_storage.len(), 4);
        assert_eq!(
            evidence
                .runner_authorized_results_storage
                .iter()
                .filter(|entry| entry.authorization_origin == "opt_in_github_artifact_dns")
                .count(),
            3
        );
        assert_eq!(
            evidence
                .runner_authorized_results_storage
                .iter()
                .filter(|entry| entry.authorization_origin == "pinned_runner_worker_dns")
                .count(),
            1
        );
        for limitation in [
            "github_artifact_compatibility_explicitly_enabled",
            "runner_owned_workflow_processes_can_authorize_bounded_results_storage",
            "github_artifact_uploads_remain_an_intentional_data_egress_channel",
        ] {
            assert!(evidence.limitations.contains(&limitation));
        }
    }

    #[test]
    fn artifact_storage_cname_descendants_preserve_opt_in_provenance() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"artifact-cname","allow_github_artifacts":true,"allowlist":[]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let now = Instant::now();
        let mut authorizations = CnameAuthorizationState::default();
        let root = "productionresultssa10.blob.core.windows.net";
        let target = "blob.region.store.core.windows.net";

        assert!(authorized_hostname(
            root,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::OptInGithubArtifact,
        ));
        commit_test_cname_lineage(&mut authorizations, root, target, 60, now, &policy);
        assert!(!authorized_hostname(
            target,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(authorized_hostname(
            target,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::OptInGithubArtifact,
        ));
        assert_eq!(
            policy_classification(target, &authorizations, &policy),
            "artifact_authorized_results_storage_cname_derived"
        );
        assert_eq!(authorizations.runner_authorized_results_storage.len(), 1);
        assert_eq!(authorizations.artifact_authorized_results_storage.len(), 1);
    }

    #[test]
    fn results_storage_cname_descendants_preserve_runner_provenance() {
        let policy = test_hostname_policy(false);
        let now = Instant::now();
        let mut authorizations = CnameAuthorizationState::default();
        let root = "productionresultssa8.blob.core.windows.net";
        assert!(authorized_hostname(
            root,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
        commit_test_cname_lineage(
            &mut authorizations,
            root,
            "blob.region.store.core.windows.net",
            60,
            now,
            &policy,
        );
        assert!(!authorized_hostname(
            "blob.region.store.core.windows.net",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(authorized_hostname(
            "blob.region.store.core.windows.net",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
        assert_eq!(
            policy_classification(
                "blob.region.store.core.windows.net",
                &authorizations,
                &policy,
            ),
            "runner_authorized_results_storage_cname_derived"
        );

        let (recorder, _) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostBlock, None, policy);
        *recorder.cname_authorizations.lock().unwrap() = authorizations;
        assert_eq!(
            recorder
                .forward_query("blob.region.store.core.windows.net", 1, Some(host_client()))
                .unwrap(),
            DnsQueryAuthorization::RetryOverTcp
        );
    }

    #[test]
    fn results_storage_cname_targets_cannot_silently_admit_another_account() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let root = "productionresultssa8.blob.core.windows.net";
        let target = "productionresultssa18.blob.core.windows.net";
        let mut authorizations = CnameAuthorizationState::default();
        assert!(authorized_hostname(
            root,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));

        assert!(matches!(
            validate_dns_response_lineage(
                root,
                &DnsAnswerRecords {
                    aliases: vec![DnsCnameAnswer {
                        owner: root.to_owned(),
                        target: target.to_owned(),
                        ttl_seconds: 60,
                    }],
                    addresses: vec![DnsAddressAnswer {
                        hostname: target.to_owned(),
                        address: "192.0.2.18".parse().unwrap(),
                        ttl_seconds: 60,
                    }],
                },
                &authorizations,
                now,
                &policy,
            ),
            Err(DnsResponseValidationError::Invalid),
        ));
        assert_eq!(authorizations.runner_authorized_results_storage.len(), 1);
        assert!(!authorizations.runner_authorized_results_storage_truncated);
        assert!(authorizations.active.is_empty());
    }

    #[test]
    fn static_results_storage_cname_target_remains_available_without_runner_provenance() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"static-results-cname","allowlist":[{"destination_type":"hostname","destination":"user.example","protocol":"tcp","port":443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        for target in
            crate::platform_profile::GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_TRUSTED_RESULTS_STORAGE_HOSTNAMES
        {
            let mut authorizations = CnameAuthorizationState::default();
            let response = validate_dns_response_lineage(
                "user.example",
                &DnsAnswerRecords {
                    aliases: vec![DnsCnameAnswer {
                        owner: "user.example".to_owned(),
                        target: target.to_owned(),
                        ttl_seconds: 60,
                    }],
                    addresses: vec![DnsAddressAnswer {
                        hostname: target.to_owned(),
                        address: "192.0.2.19".parse().unwrap(),
                        ttl_seconds: 60,
                    }],
                },
                &authorizations,
                Instant::now(),
                &policy,
            )
            .unwrap();

            assert!(!response.requires_runner_provenance);
            assert_eq!(response.materializations[0].hostname, target);
            assert_eq!(response.materializations[0].port, 443);
            assert!(commit_dns_response_authorizations(
                &mut authorizations,
                response,
            ));
            assert!(authorizations.runner_authorized_results_storage.is_empty());
            assert!(authorizations.active.contains_key(target));
        }
    }

    #[test]
    fn host_udp_requests_tcp_before_any_results_storage_authorization() {
        let hostname = "productionresultssa8.blob.core.windows.net";
        let client = host_client();
        for scope in [
            DnsEvidenceScope::ProtectedHostBlock,
            DnsEvidenceScope::ProtectedHostBlockDegraded,
            DnsEvidenceScope::SelectedProfileRuntimeTest,
        ] {
            let (recorder, report_path) = test_recorder(scope, None);
            for ty in [1, 28] {
                let mut request = query(hostname, ty);
                request[..4].copy_from_slice(&[0x12, 0x34, 0x01, 0x00]);
                let mut expected = request.clone();
                expected[2..4].copy_from_slice(&0x8380_u16.to_be_bytes());
                // Do not echo the EDNS record or send the query upstream.
                request[11] = 1;
                request.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
                assert_eq!(
                    query_for_upstream(
                        &recorder,
                        &request,
                        parse_dns_question(&request).as_ref(),
                        Some(client)
                    )
                    .unwrap(),
                    DnsQueryDispatch::Local(Some(expected))
                );
            }
            assert_eq!(
                *recorder.cname_authorizations.lock().unwrap(),
                CnameAuthorizationState::default()
            );
            let state = recorder.state.lock().unwrap();
            assert_eq!(state.results_storage_authorization_count, 0);
            assert_eq!(state.results_storage_request_rejections, 0);
            assert_eq!(state.results_storage_attribution_failures, 0);
            drop(state);
            let allowed = query("productionresultssa19.blob.core.windows.net", 1);
            assert_eq!(
                query_for_upstream(
                    &recorder,
                    &allowed,
                    parse_dns_question(&allowed).as_ref(),
                    Some(client)
                )
                .unwrap(),
                DnsQueryDispatch::Forward(allowed, None)
            );
            let _ = fs::remove_file(report_path);
        }
    }

    #[test]
    fn untrusted_and_unattributed_results_storage_queries_fail_closed() {
        let (recorder, report_path) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        let request = query("productionresultssa8.blob.core.windows.net", 1);
        let parsed = parse_dns_question(&request);
        let docker = DnsQueryClient {
            listener_kind: DnsListenerKind::Docker,
            socket: DnsClientSocket {
                protocol: SocketProtocol::Udp,
                accepted_inode: None,
                peer: "172.17.0.2:40000".parse().unwrap(),
                listener: "172.17.0.1:53".parse().unwrap(),
            },
        };
        assert_eq!(
            query_for_upstream(&recorder, &request, parsed.as_ref(), Some(docker)).unwrap(),
            DnsQueryDispatch::Refused(Some("outside_policy"))
        );
        assert_eq!(
            query_for_upstream(&recorder, &request, parsed.as_ref(), None).unwrap(),
            DnsQueryDispatch::RetryableFailure(Some("outside_policy"))
        );
        for hostname in
            crate::platform_profile::GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_TRUSTED_RESULTS_STORAGE_HOSTNAMES
        {
            let trusted_static = query(hostname, 28);
            let parsed_static = parse_dns_question(&trusted_static);
            assert_eq!(
                query_for_upstream(&recorder, &trusted_static, parsed_static.as_ref(), None)
                    .unwrap(),
                DnsQueryDispatch::Forward(trusted_static, None)
            );
        }
        let state = recorder.state.lock().unwrap();
        assert_eq!(state.results_storage_authorization_count, 0);
        assert_eq!(state.results_storage_attribution_failures, 1);
        assert_eq!(state.results_storage_request_rejections, 2);
        drop(state);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn artifact_compatibility_rejects_docker_and_unattributed_dns_clients() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"artifact-client","allow_github_artifacts":true,"allowlist":[]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let (recorder, report_path) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostBlock, None, policy);
        let request = query("productionresultssa10.blob.core.windows.net", 1);
        let parsed = parse_dns_question(&request);
        let docker = DnsQueryClient {
            listener_kind: DnsListenerKind::Docker,
            socket: DnsClientSocket {
                protocol: SocketProtocol::Udp,
                accepted_inode: None,
                peer: "172.17.0.2:40000".parse().unwrap(),
                listener: "172.17.0.1:53".parse().unwrap(),
            },
        };

        assert_eq!(
            query_for_upstream(&recorder, &request, parsed.as_ref(), Some(docker)).unwrap(),
            DnsQueryDispatch::Refused(Some("outside_policy"))
        );
        assert_eq!(
            query_for_upstream(&recorder, &request, parsed.as_ref(), None).unwrap(),
            DnsQueryDispatch::RetryableFailure(Some("outside_policy"))
        );
        let state = recorder.state.lock().unwrap();
        assert_eq!(state.results_storage_authorization_count, 0);
        assert_eq!(state.results_storage_attribution_failures, 1);
        assert_eq!(state.results_storage_request_rejections, 2);
        drop(state);
        let authorizations = recorder.cname_authorizations.lock().unwrap();
        assert!(authorizations.runner_authorized_results_storage.is_empty());
        assert!(
            authorizations
                .artifact_authorized_results_storage
                .is_empty()
        );
        drop(authorizations);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn artifact_aaaa_query_cannot_reuse_attribution_from_an_allowed_a_query() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"artifact-dns","allow_github_artifacts":true,"allowlist":[]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let (mut recorder, report_path) =
            test_recorder_with_policy(DnsEvidenceScope::ProtectedHostBlock, None, policy);
        let (root, worker, socket) = crate::attribution::tests::runner_owned_workflow_dns_client();
        recorder.trusted_runner_worker = Some(Arc::new(worker));
        let mut client = DnsQueryClient {
            listener_kind: DnsListenerKind::Host,
            socket,
        };
        let hostname = "productionresultssa10.blob.core.windows.net";
        let a = query(hostname, 1);
        let udp = host_client();
        let mut truncated = a.clone();
        truncated[2..4].copy_from_slice(&0x8280_u16.to_be_bytes());
        assert_eq!(
            query_for_upstream(&recorder, &a, parse_dns_question(&a).as_ref(), Some(udp)).unwrap(),
            DnsQueryDispatch::Local(Some(truncated))
        );
        assert!(
            recorder
                .cname_authorizations
                .lock()
                .unwrap()
                .runner_authorized_results_storage
                .is_empty()
        );

        assert_eq!(
            query_for_upstream(&recorder, &a, parse_dns_question(&a).as_ref(), Some(client))
                .unwrap(),
            DnsQueryDispatch::Forward(a, None),
        );

        // The AAAA question has the same hostname but no matching client socket.
        client.socket.peer.set_port(socket.peer.port() + 1);
        let aaaa = query(hostname, 28);
        assert_eq!(
            query_for_upstream(
                &recorder,
                &aaaa,
                parse_dns_question(&aaaa).as_ref(),
                Some(client)
            )
            .unwrap(),
            DnsQueryDispatch::RetryableFailure(Some("outside_policy")),
        );
        let state = recorder.state.lock().unwrap();
        assert_eq!(state.results_storage_authorization_count, 1);
        assert_eq!(state.results_storage_request_rejections, 1);
        assert_eq!(state.results_storage_attribution_failures, 1);
        fs::remove_dir_all(root).unwrap();
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn trusted_results_storage_capacity_rejection_is_retryable() {
        assert_eq!(
            query_authorization(false, true, DnsQueryProvenance::TrustedRunnerWorker,),
            DnsQueryAuthorization::RetryableFailure(Some("outside_policy"))
        );
        assert_eq!(
            query_authorization(false, true, DnsQueryProvenance::AttributionFailed),
            DnsQueryAuthorization::RetryableFailure(Some("outside_policy"))
        );
        assert_eq!(
            query_authorization(false, true, DnsQueryProvenance::Untrusted),
            DnsQueryAuthorization::Refused(Some("outside_policy"))
        );
    }

    #[test]
    fn audit_forwards_unattributed_results_storage_without_calling_it_allowed() {
        let (recorder, report_path) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        let request = query("productionresultssa8.blob.core.windows.net", 1);
        let parsed = parse_dns_question(&request);
        assert_eq!(
            query_for_upstream(&recorder, &request, parsed.as_ref(), Some(host_client())).unwrap(),
            DnsQueryDispatch::Forward(request.clone(), Some("outside_policy"))
        );
        let dispatch = query_for_upstream(&recorder, &request, parsed.as_ref(), None).unwrap();
        assert_eq!(
            dispatch,
            DnsQueryDispatch::Forward(request, Some("outside_policy"))
        );
        recorder.record_query(
            "productionresultssa8.blob.core.windows.net",
            1,
            true,
            Some("outside_policy"),
        );
        assert_eq!(
            recorder.record_response(
                "productionresultssa8.blob.core.windows.net",
                1,
                &response_with_address(
                    "productionresultssa8.blob.core.windows.net",
                    1,
                    60,
                    &[192, 0, 2, 8],
                ),
                Some("outside_policy"),
            ),
            DnsResponseDisposition::ForwardOriginal
        );
        let state = recorder.state.lock().unwrap();
        assert_eq!(state.results_storage_attribution_failures, 1);
        assert_eq!(state.results_storage_request_rejections, 0);
        assert!(
            state
                .retained
                .keys()
                .any(|(_, _, classification)| { *classification == "outside_policy" })
        );
        assert!(
            state
                .retained
                .get(&(
                    "productionresultssa8.blob.core.windows.net".to_owned(),
                    1,
                    "outside_policy",
                ))
                .is_some_and(|observation| {
                    observation
                        .resolved_addresses
                        .contains(&"192.0.2.8".parse().unwrap())
                })
        );
        drop(state);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn blocking_scope_forwards_only_selected_profile_names_and_refuses_others() {
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("vstoken.actions.githubusercontent.com", 1)
        );
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("pipelines.actions.githubusercontent.com", 1)
        );
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("results-receiver.actions.githubusercontent.com", 1)
        );
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("payload.pipelines.actions.githubusercontent.com", 1)
        );
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("actions-results-receiver-production.githubapp.com", 1)
        );
        assert!(DnsEvidenceScope::SelectedProfileRuntimeTest.forward_query("github.com", 1));
        assert!(DnsEvidenceScope::SelectedProfileRuntimeTest.forward_query("api.github.com", 1));
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("release-assets.githubusercontent.com", 1)
        );
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("hosted-compute-watchdog-prod-eus-01.githubapp.com", 1)
        );
        assert!(DnsEvidenceScope::SelectedProfileRuntimeTest.forward_query(
            "hosted-compute-request-orchestrator-prod-eus-02.githubapp.com",
            1,
        ));
        for hostname in
            crate::platform_profile::GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_TRUSTED_RESULTS_STORAGE_HOSTNAMES
        {
            assert!(DnsEvidenceScope::SelectedProfileRuntimeTest.forward_query(hostname, 1));
        }
        assert!(
            DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("bounded-dynamic.pipelines.actions.githubusercontent.com", 1,),
            "the selected profile permits only bounded dynamic names in the documented suffix class"
        );
        assert!(
            !DnsEvidenceScope::SelectedProfileRuntimeTest.forward_query(
                "lookalike.payload.pipelines.actions.githubusercontent.com",
                1,
            ),
            "dynamic suffix names may have at most two prefix labels"
        );
        assert!(
            !DnsEvidenceScope::SelectedProfileRuntimeTest.forward_query("codeload.github.com", 1)
        );
        assert!(
            !DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("productionresultssa8.blob.core.windows.net", 1)
        );
        assert!(
            !DnsEvidenceScope::SelectedProfileRuntimeTest.forward_query("uploads.github.com", 1)
        );
        assert!(
            !DnsEvidenceScope::SelectedProfileRuntimeTest
                .forward_query("bounded-dynamic.actions.githubusercontent.com", 16,)
        );
        assert!(
            DnsEvidenceScope::ProtectedHostAudit
                .forward_query("productionresultssa8.blob.core.windows.net", 1)
        );
        assert!(DnsEvidenceScope::ProtectedHostAudit.forward_query("api.github.com", 16));
        let response = refused_response(&query("api.github.com", 1)).unwrap();
        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 5);
        assert_ne!(u16::from_be_bytes([response[2], response[3]]) & 0x8000, 0);
    }

    #[test]
    fn block_refuses_and_audit_marks_wildcard_budget_overflow() {
        for scope in [
            DnsEvidenceScope::ProtectedHostBlock,
            DnsEvidenceScope::ProtectedHostAudit,
        ] {
            let (recorder, report_path) =
                test_recorder_with_policy(scope, None, test_user_wildcard_hostname_policy());
            for index in 0..MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS {
                assert_eq!(
                    recorder
                        .forward_query(&format!("host-{index}.docker.io"), 1, None)
                        .unwrap(),
                    DnsQueryAuthorization::Forward(None)
                );
            }
            assert_eq!(
                recorder
                    .forward_query("host-0.docker.io", 28, None)
                    .unwrap(),
                DnsQueryAuthorization::Forward(None)
            );
            let overflow = recorder
                .forward_query("overflow.docker.io", 1, None)
                .unwrap();
            if scope.is_block() {
                assert_eq!(overflow, DnsQueryAuthorization::Refused(None));
            } else {
                assert_eq!(
                    overflow,
                    DnsQueryAuthorization::Forward(Some("outside_policy"))
                );
            }
            assert_eq!(
                recorder
                    .state
                    .lock()
                    .unwrap()
                    .user_wildcard_request_rejections,
                1
            );
            assert_eq!(
                recorder
                    .cname_authorizations
                    .lock()
                    .unwrap()
                    .bounded_user_wildcard
                    .len(),
                MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS
            );
            let _ = fs::remove_file(report_path);
        }
    }

    #[test]
    fn audit_forwards_unsupported_wildcard_queries_as_outside_policy() {
        let (recorder, report_path) = test_recorder_with_policy(
            DnsEvidenceScope::ProtectedHostAudit,
            None,
            test_user_wildcard_hostname_policy(),
        );
        assert_eq!(
            recorder.forward_query("auth.docker.io", 16, None).unwrap(),
            DnsQueryAuthorization::Forward(Some("outside_policy"))
        );
        assert!(
            recorder
                .cname_authorizations
                .lock()
                .unwrap()
                .bounded_user_wildcard
                .is_empty()
        );
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn bounds_dynamic_actions_suffix_names_for_the_profile_lifetime() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut authorizations = CnameAuthorizationState::default();
        for index in 0..MAX_DYNAMIC_ACTIONS_SUFFIX_AUTHORIZATIONS {
            assert!(authorized_hostname(
                &format!("dynamic-{index}.actions.githubusercontent.com"),
                &mut authorizations,
                now,
                &policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        assert_eq!(
            authorizations.bounded_actions_suffix.len(),
            MAX_DYNAMIC_ACTIONS_SUFFIX_AUTHORIZATIONS
        );
        assert!(authorized_hostname(
            "dynamic-0.actions.githubusercontent.com",
            &mut authorizations,
            now + Duration::from_secs(600),
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(!authorized_hostname(
            "dynamic-overflow.actions.githubusercontent.com",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(authorizations.bounded_actions_suffix_truncated);
        assert!(!authorized_hostname(
            "three.labels.deep.actions.githubusercontent.com",
            &mut CnameAuthorizationState::default(),
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(!authorized_hostname(
            "-invalid.actions.githubusercontent.com",
            &mut CnameAuthorizationState::default(),
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
    }

    #[test]
    fn bounds_dynamic_githubapp_names_and_honors_broad_domain_opt_out() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut authorizations = CnameAuthorizationState::default();
        for index in 0..MAX_DYNAMIC_GITHUBAPP_SUFFIX_AUTHORIZATIONS {
            assert!(authorized_hostname(
                &format!("hosted-compute-{index}.githubapp.com"),
                &mut authorizations,
                now,
                &policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        assert_eq!(
            authorizations.bounded_githubapp_suffix.len(),
            MAX_DYNAMIC_GITHUBAPP_SUFFIX_AUTHORIZATIONS
        );
        assert!(!authorized_hostname(
            "hosted-compute-overflow.githubapp.com",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(authorizations.bounded_githubapp_suffix_truncated);
        let evidence = evidence_from_state_and_authorizations(
            Cloud::Azure,
            &ObservationState::default(),
            "active",
            DnsEvidenceScope::ProtectedHostBlock.report(false),
            &authorizations,
            &policy,
            &initial_resident_health(Mode::Block, false),
        );
        assert_eq!(
            evidence.bounded_githubapp_suffix_authorizations.len(),
            MAX_DYNAMIC_GITHUBAPP_SUFFIX_AUTHORIZATIONS
        );
        assert!(evidence.bounded_githubapp_suffix_authorizations_truncated);
        assert!(!authorized_hostname(
            "nested.hosted-compute.githubapp.com",
            &mut CnameAuthorizationState::default(),
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(!authorized_hostname(
            "hosted-compute.githubapp.com",
            &mut CnameAuthorizationState::default(),
            now,
            &test_hostname_policy(true),
            DnsQueryProvenance::Untrusted,
        ));
        assert!(
            !authorized_domain_patterns(&test_hostname_policy(true)).contains(&"*.githubapp.com")
        );
        let opt_out_policy = test_hostname_policy(true);
        let opt_out_evidence = evidence_from_state_and_authorizations(
            Cloud::Azure,
            &ObservationState::default(),
            "active",
            DnsEvidenceScope::ProtectedHostBlock.report(false),
            &CnameAuthorizationState::default(),
            &opt_out_policy,
            &initial_resident_health(Mode::Block, false),
        );
        assert!(
            opt_out_evidence
                .limitations
                .contains(&"dynamic_githubapp_suffix_authorization_disabled")
        );
        assert!(
            !opt_out_evidence.limitations.contains(
                &"bounded_githubapp_suffix_dns_authorization_remains_an_egress_limitation"
            )
        );
        assert!(authorized_hostname(
            "actions-results-receiver-production.githubapp.com",
            &mut CnameAuthorizationState::default(),
            now,
            &test_hostname_policy(true),
            DnsQueryProvenance::Untrusted,
        ));
    }

    #[test]
    fn bounds_user_wildcard_names_across_exact_one_and_two_label_patterns() {
        let now = Instant::now();
        let policy = test_user_wildcard_hostname_policy();
        let mut authorizations = CnameAuthorizationState::default();
        for index in 0..MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS - 1 {
            assert!(authorized_hostname(
                &format!("host-{index}.docker.io"),
                &mut authorizations,
                now,
                &policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        assert!(authorized_hostname(
            "edge.registry.docker.io",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            authorizations.bounded_user_wildcard.len(),
            MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS
        );
        assert!(authorized_hostname(
            "host-0.docker.io",
            &mut authorizations,
            now + Duration::from_secs(600),
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(!authorized_hostname(
            "overflow.docker.io",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(authorizations.bounded_user_wildcard_truncated);
        assert!(user_wildcard_capacity_rejected(
            "overflow.docker.io",
            &authorizations,
            &policy,
        ));
        assert_eq!(
            policy_classification("host-0.docker.io", &authorizations, &policy),
            "user_wildcard_allowlist"
        );
        let evidence = evidence_from_state_and_authorizations(
            Cloud::Azure,
            &ObservationState {
                user_wildcard_request_rejections: 1,
                ..ObservationState::default()
            },
            "active",
            DnsEvidenceScope::ProtectedHostBlock.report(false),
            &authorizations,
            &policy,
            &initial_resident_health(Mode::Block, false),
        );
        assert_eq!(
            evidence.bounded_user_wildcard_authorizations.len(),
            MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS
        );
        assert!(evidence.bounded_user_wildcard_authorizations_truncated);
        assert_eq!(evidence.user_wildcard_request_rejections, 1);
        assert!(
            evidence
                .limitations
                .contains(&"bounded_user_wildcard_dns_authorization_remains_an_egress_limitation")
        );
        assert!(evidence.limitations.contains(
            &"configured_user_wildcard_dns_names_and_transports_remain_egress_and_data_channels"
        ));
        for outside in [
            "docker.io",
            "too.deep.edge.registry.docker.io",
            "example.com",
        ] {
            assert!(!authorized_hostname(
                outside,
                &mut CnameAuthorizationState::default(),
                now,
                &policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
    }

    #[test]
    fn user_wildcards_union_transports_and_preserve_results_storage_provenance() {
        let now = Instant::now();
        let policy = test_user_wildcard_hostname_policy();
        let mut authorizations = CnameAuthorizationState::default();
        assert!(authorized_hostname(
            "auth.docker.io",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            hostname_policy_for_authorized_name("auth.docker.io", &authorizations, &policy)
                .unwrap(),
            (
                vec![HostnamePolicyOrigin::User],
                vec![
                    HostnameTransport {
                        protocol: Protocol::Tcp,
                        port: 443,
                    },
                    HostnameTransport {
                        protocol: Protocol::Tcp,
                        port: 8443,
                    },
                ],
            )
        );

        let results_config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"wildcard-results","allowlist":[{"destination_type":"hostname","destination":"*.blob.core.windows.net","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let results_policy = crate::hostname_policy::build_runtime_hostname_policy(&results_config);
        let results_hostname = "productionresultssa8.blob.core.windows.net";
        let mut results_authorizations = CnameAuthorizationState::default();
        assert!(!authorized_hostname(
            results_hostname,
            &mut results_authorizations,
            now,
            &results_policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(results_authorizations.bounded_user_wildcard.is_empty());
        assert!(authorized_hostname(
            results_hostname,
            &mut results_authorizations,
            now,
            &results_policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
        assert!(
            results_authorizations
                .runner_authorized_results_storage
                .contains(results_hostname)
        );
        assert!(
            results_authorizations
                .bounded_user_wildcard
                .contains(results_hostname)
        );
        for account in [1, 2, 3] {
            assert!(authorized_hostname(
                &format!("productionresultssa{account}.blob.core.windows.net"),
                &mut results_authorizations,
                now,
                &results_policy,
                DnsQueryProvenance::TrustedRunnerWorker,
            ));
        }
        assert_eq!(
            results_authorizations
                .runner_authorized_results_storage
                .len(),
            MAX_RESULTS_STORAGE_AUTHORIZATIONS
        );
        let over_capacity = "productionresultssa4.blob.core.windows.net";
        assert!(!authorized_hostname(
            over_capacity,
            &mut results_authorizations,
            now,
            &results_policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
        assert!(results_authorizations.runner_authorized_results_storage_truncated);
        assert!(
            !results_authorizations
                .runner_authorized_results_storage
                .contains(over_capacity)
        );
        assert!(
            !results_authorizations
                .bounded_user_wildcard
                .contains(over_capacity)
        );
        assert!(
            hostname_policy_for_authorized_name(
                over_capacity,
                &results_authorizations,
                &results_policy,
            )
            .is_none()
        );
        assert!(authorized_hostname(
            results_hostname,
            &mut results_authorizations,
            now,
            &results_policy,
            DnsQueryProvenance::TrustedRunnerWorker,
        ));
        assert_eq!(
            results_authorizations
                .runner_authorized_results_storage
                .len(),
            MAX_RESULTS_STORAGE_AUTHORIZATIONS
        );
    }

    #[test]
    fn exact_policy_survives_wildcard_budget_exhaustion_without_wildcard_transports() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"wildcard-exact","allowlist":[{"destination_type":"hostname","destination":"auth.docker.io","protocol":"tcp","port":8443},{"destination_type":"hostname","destination":"*.docker.io","protocol":"tcp","port":443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let now = Instant::now();
        let mut authorizations = CnameAuthorizationState::default();
        for index in 0..MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS {
            assert!(authorized_hostname(
                &format!("host-{index}.docker.io"),
                &mut authorizations,
                now,
                &policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        assert!(user_wildcard_capacity_rejected(
            "auth.docker.io",
            &authorizations,
            &policy,
        ));
        assert!(authorized_hostname(
            "auth.docker.io",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            hostname_policy_for_authorized_name("auth.docker.io", &authorizations, &policy)
                .unwrap()
                .1,
            vec![HostnameTransport {
                protocol: Protocol::Tcp,
                port: 8443,
            }]
        );
    }

    #[test]
    fn platform_policy_survives_wildcard_budget_exhaustion_without_wildcard_transports() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"wildcard-platform","allowlist":[{"destination_type":"hostname","destination":"*.github.com","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let now = Instant::now();
        let mut authorizations = CnameAuthorizationState::default();
        for index in 0..MAX_DYNAMIC_USER_WILDCARD_AUTHORIZATIONS {
            assert!(authorized_hostname(
                &format!("host-{index}.github.com"),
                &mut authorizations,
                now,
                &policy,
                DnsQueryProvenance::Untrusted,
            ));
        }
        assert!(user_wildcard_capacity_rejected(
            "api.github.com",
            &authorizations,
            &policy,
        ));
        assert!(authorized_hostname(
            "api.github.com",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            hostname_policy_for_authorized_name("api.github.com", &authorizations, &policy)
                .unwrap(),
            (
                vec![HostnamePolicyOrigin::Platform],
                vec![HostnameTransport {
                    protocol: Protocol::Tcp,
                    port: 443,
                }],
            )
        );
    }

    #[test]
    fn platform_broad_opt_out_does_not_remove_explicit_user_wildcards() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"wildcard-opt-out","disable_broad_github_domains":true,"allowlist":[{"destination_type":"hostname","destination":"*.githubapp.com","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        assert!(!policy.allow_dynamic_githubapp_suffix);
        let hostname = "explicit-user.githubapp.com";
        let mut authorizations = CnameAuthorizationState::default();
        assert!(authorized_hostname(
            hostname,
            &mut authorizations,
            Instant::now(),
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            hostname_policy_for_authorized_name(hostname, &authorizations, &policy).unwrap(),
            (
                vec![HostnamePolicyOrigin::User],
                vec![HostnameTransport {
                    protocol: Protocol::Tcp,
                    port: 8443,
                }],
            )
        );
        let exact_platform = "actions-results-receiver-production.githubapp.com";
        assert!(authorized_hostname(
            exact_platform,
            &mut authorizations,
            Instant::now(),
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            hostname_policy_for_authorized_name(exact_platform, &authorizations, &policy).unwrap(),
            (
                vec![HostnamePolicyOrigin::Platform, HostnamePolicyOrigin::User],
                vec![
                    HostnameTransport {
                        protocol: Protocol::Tcp,
                        port: 443,
                    },
                    HostnameTransport {
                        protocol: Protocol::Tcp,
                        port: 8443,
                    },
                ],
            )
        );
    }

    #[test]
    fn wildcard_cname_descendants_inherit_transports_with_existing_ttl_bounds() {
        let now = Instant::now();
        let policy = test_user_wildcard_hostname_policy();
        let mut authorizations = CnameAuthorizationState::default();
        let root = "registry.docker.io";
        assert!(authorized_hostname(
            root,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        commit_test_cname_lineage(
            &mut authorizations,
            root,
            "registry-cdn.example.net",
            60,
            now,
            &policy,
        );
        assert!(authorized_hostname(
            "registry-cdn.example.net",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            policy_classification("registry-cdn.example.net", &authorizations, &policy,),
            "user_cname_derived"
        );
        assert_eq!(
            hostname_policy_for_authorized_name(
                "registry-cdn.example.net",
                &authorizations,
                &policy,
            )
            .unwrap()
            .1,
            vec![
                HostnameTransport {
                    protocol: Protocol::Tcp,
                    port: 443,
                },
                HostnameTransport {
                    protocol: Protocol::Tcp,
                    port: 8443,
                },
            ]
        );
        assert!(!authorized_hostname(
            "registry-cdn.example.net",
            &mut authorizations,
            now + Duration::from_secs(61),
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
    }

    #[test]
    fn wildcard_matching_cname_descendants_do_not_consume_root_slots() {
        let now = Instant::now();
        let policy = test_user_wildcard_hostname_policy();
        let mut authorizations = CnameAuthorizationState::default();
        let root = "registry.docker.io";
        let descendant = "registry-cdn.docker.io";
        assert!(authorized_hostname(
            root,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        commit_test_cname_lineage(&mut authorizations, root, descendant, 60, now, &policy);
        assert!(authorized_hostname(
            descendant,
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert_eq!(
            authorizations.bounded_user_wildcard,
            BTreeSet::from([root.to_owned()])
        );
        assert_eq!(
            policy_classification(descendant, &authorizations, &policy),
            "user_cname_derived"
        );
    }

    #[test]
    fn extracts_bounded_dns_answer_addresses_and_ttls() {
        assert_eq!(
            parse_complete_dns_response(
                &response_with_address(
                    "pipelines.actions.githubusercontent.com",
                    1,
                    30,
                    &[192, 0, 2, 10],
                ),
                "pipelines.actions.githubusercontent.com",
                1,
            )
            .unwrap()
            .addresses,
            vec![DnsAddressAnswer {
                hostname: "pipelines.actions.githubusercontent.com".to_owned(),
                address: "192.0.2.10".parse().expect("IPv4 fixture must parse"),
                ttl_seconds: 30,
            }]
        );
        assert_eq!(
            parse_complete_dns_response(
                &response_with_address(
                    "pipelines.actions.githubusercontent.com",
                    28,
                    60,
                    &"2001:db8::1"
                        .parse::<Ipv6Addr>()
                        .expect("IPv6 fixture must parse")
                        .octets(),
                ),
                "pipelines.actions.githubusercontent.com",
                28,
            )
            .unwrap()
            .addresses,
            vec![DnsAddressAnswer {
                hostname: "pipelines.actions.githubusercontent.com".to_owned(),
                address: "2001:db8::1".parse().expect("IPv6 fixture must parse"),
                ttl_seconds: 60,
            }]
        );
        assert!(parse_complete_dns_response(&[], "example.com", 1).is_none());
    }

    #[test]
    fn validates_reordered_duplicate_cname_chain_with_cumulative_ttl() {
        let mut packet = query("github.com", 1);
        packet[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        packet[6..8].copy_from_slice(&4_u16.to_be_bytes());
        append_test_ipv4_answer(&mut packet, "edge-two.example", 120, [192, 0, 2, 30]);
        append_test_cname_answer(&mut packet, "edge-one.example", "edge-two.example", 40);
        append_test_cname_answer(&mut packet, "github.com", "edge-one.example", 60);
        append_test_cname_answer(&mut packet, "github.com", "edge-one.example", 30);
        let records = parse_complete_dns_response(&packet, "github.com", 1).unwrap();
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut authorizations = CnameAuthorizationState::default();
        let response =
            validate_dns_response_lineage("github.com", &records, &authorizations, now, &policy)
                .unwrap();

        assert_eq!(response.authorizations.len(), 2);
        assert!(
            response
                .authorizations
                .iter()
                .all(|(_, authorization)| authorization.observed_ttl_seconds == 30)
        );
        assert_eq!(response.materializations.len(), 1);
        assert_eq!(response.materializations[0].hostname, "edge-two.example");
        assert_eq!(response.materializations[0].ttl_seconds, 30);
        assert_eq!(response.materializations[0].protocol, Protocol::Tcp);
        assert_eq!(response.materializations[0].port, 443);
        assert_eq!(
            response.materializations[0].origins,
            [HostnamePolicyOrigin::Platform]
        );
        assert!(commit_dns_response_authorizations(
            &mut authorizations,
            response
        ));
        assert!(authorized_hostname(
            "edge-two.example",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
    }

    #[test]
    fn zero_ttl_address_or_cname_caps_derived_authorization_lifetime() {
        let now = Instant::now();
        let records = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "github.com".to_owned(),
                target: "short-lived.example".to_owned(),
                ttl_seconds: 60,
            }],
            addresses: vec![DnsAddressAnswer {
                hostname: "short-lived.example".to_owned(),
                address: "192.0.2.36".parse().unwrap(),
                ttl_seconds: 0,
            }],
        };
        let response = validate_dns_response_lineage(
            "github.com",
            &records,
            &CnameAuthorizationState::default(),
            now,
            &test_hostname_policy(false),
        )
        .unwrap();

        assert_eq!(response.authorizations[0].1.observed_ttl_seconds, 1);
        assert_eq!(
            response.authorizations[0].1.expires_at,
            now + Duration::from_secs(1)
        );
        assert_eq!(response.materializations[0].ttl_seconds, 1);
        assert_eq!(response.valid_until, Some(now + Duration::from_secs(1)));

        let zero_middle_edge = DnsAnswerRecords {
            aliases: vec![
                DnsCnameAnswer {
                    owner: "github.com".to_owned(),
                    target: "first.example".to_owned(),
                    ttl_seconds: 60,
                },
                DnsCnameAnswer {
                    owner: "first.example".to_owned(),
                    target: "terminal.example".to_owned(),
                    ttl_seconds: 0,
                },
            ],
            addresses: vec![DnsAddressAnswer {
                hostname: "terminal.example".to_owned(),
                address: "192.0.2.37".parse().unwrap(),
                ttl_seconds: 60,
            }],
        };
        let response = validate_dns_response_lineage(
            "github.com",
            &zero_middle_edge,
            &CnameAuthorizationState::default(),
            now,
            &test_hostname_policy(false),
        )
        .unwrap();
        assert_eq!(response.authorizations.len(), 2);
        assert!(
            response
                .authorizations
                .iter()
                .all(|(_, authorization)| authorization.observed_ttl_seconds == 1)
        );
        assert_eq!(response.materializations[0].ttl_seconds, 1);
        assert_eq!(response.valid_until, Some(now + Duration::from_secs(1)));

        let zero_cname = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "github.com".to_owned(),
                target: "short-lived.example".to_owned(),
                ttl_seconds: 0,
            }],
            addresses: vec![DnsAddressAnswer {
                hostname: "short-lived.example".to_owned(),
                address: "192.0.2.36".parse().unwrap(),
                ttl_seconds: 60,
            }],
        };
        let response = validate_dns_response_lineage(
            "github.com",
            &zero_cname,
            &CnameAuthorizationState::default(),
            now,
            &test_hostname_policy(false),
        )
        .unwrap();
        assert_eq!(response.authorizations[0].1.observed_ttl_seconds, 1);
        assert_eq!(
            response.authorizations[0].1.expires_at,
            now + Duration::from_secs(1)
        );
        assert_eq!(response.materializations[0].ttl_seconds, 1);
        assert_eq!(response.valid_until, Some(now + Duration::from_secs(1)));
    }

    #[test]
    fn duplicate_terminal_addresses_use_the_minimum_ttl() {
        let now = Instant::now();
        let address = "192.0.2.37".parse().unwrap();
        let records = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "github.com".to_owned(),
                target: "duplicate.example".to_owned(),
                ttl_seconds: 60,
            }],
            addresses: vec![
                DnsAddressAnswer {
                    hostname: "duplicate.example".to_owned(),
                    address,
                    ttl_seconds: 40,
                },
                DnsAddressAnswer {
                    hostname: "duplicate.example".to_owned(),
                    address,
                    ttl_seconds: 5,
                },
            ],
        };
        let response = validate_dns_response_lineage(
            "github.com",
            &records,
            &CnameAuthorizationState::default(),
            now,
            &test_hostname_policy(false),
        )
        .unwrap();

        assert_eq!(response.materializations.len(), 1);
        assert_eq!(response.materializations[0].ttl_seconds, 5);
        assert_eq!(response.authorizations[0].1.observed_ttl_seconds, 5);
        assert_eq!(response.valid_until, Some(now + Duration::from_secs(5)));
    }

    #[test]
    fn derived_query_extension_inherits_depth_policy_and_remaining_lifetime() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut authorizations = CnameAuthorizationState::default();
        commit_test_cname_lineage(
            &mut authorizations,
            "github.com",
            "edge-one.example",
            20,
            now,
            &policy,
        );
        let records = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "edge-one.example".to_owned(),
                target: "edge-two.example".to_owned(),
                ttl_seconds: 60,
            }],
            addresses: vec![DnsAddressAnswer {
                hostname: "edge-two.example".to_owned(),
                address: "192.0.2.31".parse().unwrap(),
                ttl_seconds: 120,
            }],
        };
        let response = validate_dns_response_lineage(
            "edge-one.example",
            &records,
            &authorizations,
            now + Duration::from_secs(5),
            &policy,
        )
        .unwrap();

        assert_eq!(response.authorizations[0].1.depth, 2);
        assert_eq!(response.authorizations[0].1.observed_ttl_seconds, 15);
        assert_eq!(response.materializations[0].ttl_seconds, 15);
        assert_eq!(
            response.materializations[0].origins,
            [HostnamePolicyOrigin::Platform]
        );
    }

    #[test]
    fn staged_commit_rechecks_derived_root_without_restarting_ttl() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut staged_root = CnameAuthorizationState::default();
        commit_test_cname_lineage(
            &mut staged_root,
            "github.com",
            "edge.example",
            20,
            now,
            &policy,
        );
        let direct_records = DnsAnswerRecords {
            aliases: Vec::new(),
            addresses: vec![DnsAddressAnswer {
                hostname: "edge.example".to_owned(),
                address: "192.0.2.34".parse().unwrap(),
                ttl_seconds: 1,
            }],
        };
        let response = validate_dns_response_lineage(
            "edge.example",
            &direct_records,
            &staged_root,
            now,
            &policy,
        )
        .unwrap();
        assert!(response.authorizations.is_empty());
        assert_eq!(
            commit_staged_dns_response(
                &mut staged_root,
                "edge.example",
                response,
                now + Duration::from_secs(2),
                &policy,
            ),
            Err(MaterializationRejectionReason::AuthorizationChanged),
        );
        assert!(staged_root.active.contains_key("edge.example"));

        let mut active_root = CnameAuthorizationState::default();
        commit_test_cname_lineage(
            &mut active_root,
            "github.com",
            "edge.example",
            60,
            now,
            &policy,
        );
        let extension = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "edge.example".to_owned(),
                target: "terminal.example".to_owned(),
                ttl_seconds: 30,
            }],
            addresses: vec![DnsAddressAnswer {
                hostname: "terminal.example".to_owned(),
                address: "192.0.2.35".parse().unwrap(),
                ttl_seconds: 120,
            }],
        };
        let response =
            validate_dns_response_lineage("edge.example", &extension, &active_root, now, &policy)
                .unwrap();
        let changed_root = active_root.active.get_mut("edge.example").unwrap();
        changed_root.depth = MAX_DERIVED_CNAME_DEPTH;
        changed_root.expires_at = now + Duration::from_secs(15);
        assert_eq!(
            commit_staged_dns_response(
                &mut active_root,
                "edge.example",
                response,
                now + Duration::from_secs(10),
                &policy,
            ),
            Err(MaterializationRejectionReason::AuthorizationChanged),
        );
        assert!(!active_root.active.contains_key("terminal.example"));

        let mut active_root = CnameAuthorizationState::default();
        commit_test_cname_lineage(
            &mut active_root,
            "github.com",
            "edge.example",
            60,
            now,
            &policy,
        );
        let response =
            validate_dns_response_lineage("edge.example", &extension, &active_root, now, &policy)
                .unwrap();
        let initial_expiry = response.authorizations[0].1.expires_at;
        commit_staged_dns_response(
            &mut active_root,
            "edge.example",
            response,
            now + Duration::from_secs(10),
            &policy,
        )
        .unwrap();
        assert_eq!(
            active_root
                .active
                .get("terminal.example")
                .unwrap()
                .expires_at,
            initial_expiry
        );
    }

    #[test]
    fn cname_chain_keeps_queried_policy_across_directly_authorized_intermediate() {
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"rooted-policy","allowlist":[{"destination_type":"hostname","destination":"user.example","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let records = DnsAnswerRecords {
            aliases: vec![
                DnsCnameAnswer {
                    owner: "user.example".to_owned(),
                    target: "github.com".to_owned(),
                    ttl_seconds: 60,
                },
                DnsCnameAnswer {
                    owner: "github.com".to_owned(),
                    target: "terminal.example".to_owned(),
                    ttl_seconds: 60,
                },
            ],
            addresses: vec![DnsAddressAnswer {
                hostname: "terminal.example".to_owned(),
                address: "192.0.2.32".parse().unwrap(),
                ttl_seconds: 60,
            }],
        };
        let mut authorizations = CnameAuthorizationState::default();
        let response = validate_dns_response_lineage(
            "user.example",
            &records,
            &authorizations,
            Instant::now(),
            &policy,
        )
        .unwrap();

        assert_eq!(response.materializations[0].port, 8443);
        assert_eq!(
            response.materializations[0].origins,
            [HostnamePolicyOrigin::User]
        );
        assert_eq!(
            response.authorizations[1].1.origins,
            [HostnamePolicyOrigin::User]
        );
        assert!(commit_dns_response_authorizations(
            &mut authorizations,
            response
        ));
        assert_eq!(
            hostname_policy_for_authorized_name("terminal.example", &authorizations, &policy),
            Some((
                vec![HostnamePolicyOrigin::User],
                vec![HostnameTransport {
                    protocol: Protocol::Tcp,
                    port: 8443,
                }],
            ))
        );
    }

    #[test]
    fn conflicting_retained_target_rejects_the_owner_transaction() {
        let now = Instant::now();
        let platform_policy = test_hostname_policy(false);
        let mut authorizations = CnameAuthorizationState::default();
        commit_test_cname_lineage(
            &mut authorizations,
            "github.com",
            "shared.example",
            60,
            now,
            &platform_policy,
        );
        let config = parse_and_normalize(
            br#"{"schema_version":1,"mode":"block","invocation_id":"retained-policy","allowlist":[{"destination_type":"hostname","destination":"user.example","protocol":"tcp","port":8443}]}"#,
        )
        .unwrap();
        let policy = crate::hostname_policy::build_runtime_hostname_policy(&config);
        let records = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "user.example".to_owned(),
                target: "shared.example".to_owned(),
                ttl_seconds: 60,
            }],
            addresses: vec![DnsAddressAnswer {
                hostname: "shared.example".to_owned(),
                address: "192.0.2.33".parse().unwrap(),
                ttl_seconds: 60,
            }],
        };
        let response =
            validate_dns_response_lineage("user.example", &records, &authorizations, now, &policy)
                .unwrap();
        assert_eq!(response.materializations[0].port, 8443);
        let (completion, result) = mpsc::sync_channel(1);
        let (staged, materializations, accepted, rejected, capacity_rejected) =
            stage_materialization_transactions(
                &authorizations,
                &policy,
                BTreeSet::new(),
                vec![MaterializationRequest {
                    queried_hostname: "user.example".to_owned(),
                    response,
                    completion,
                }],
                now,
            );
        assert_eq!(staged, authorizations);
        assert!(materializations.is_empty());
        assert!(accepted.is_empty());
        assert_eq!(rejected.len(), 1);
        assert!(!capacity_rejected);
        assert_eq!(
            rejected[0].1,
            MaterializationRejectionReason::AuthorizationChanged
        );
        complete_materialization_requests(rejected.into_iter().map(|(request, _)| request), |_| {
            None
        });
        assert_eq!(
            result.try_recv().unwrap(),
            MaterializationCompletion::Failed
        );

        let retained = authorizations.active.get("shared.example").unwrap();
        assert_eq!(retained.source_hostname, "github.com");
        assert_eq!(retained.origins, [HostnamePolicyOrigin::Platform]);
        assert_eq!(retained.transports[0].port, 443);
    }

    #[test]
    fn retained_target_accepts_compatible_convergence_and_same_lineage_refresh() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut authorizations = CnameAuthorizationState::default();
        commit_test_cname_lineage(
            &mut authorizations,
            "github.com",
            "shared.example",
            20,
            now,
            &policy,
        );

        let different_parent = validate_dns_response_lineage(
            "api.github.com",
            &DnsAnswerRecords {
                aliases: vec![
                    DnsCnameAnswer {
                        owner: "api.github.com".to_owned(),
                        target: "new-intermediate.example".to_owned(),
                        ttl_seconds: 60,
                    },
                    DnsCnameAnswer {
                        owner: "new-intermediate.example".to_owned(),
                        target: "shared.example".to_owned(),
                        ttl_seconds: 60,
                    },
                ],
                addresses: vec![DnsAddressAnswer {
                    hostname: "shared.example".to_owned(),
                    address: "192.0.2.34".parse().unwrap(),
                    ttl_seconds: 60,
                }],
            },
            &authorizations,
            now + Duration::from_secs(5),
            &policy,
        )
        .unwrap();
        let (completion, result) = mpsc::sync_channel(1);
        let (staged, materializations, accepted, rejected, capacity_rejected) =
            stage_materialization_transactions(
                &authorizations,
                &policy,
                BTreeSet::new(),
                vec![MaterializationRequest {
                    queried_hostname: "api.github.com".to_owned(),
                    response: different_parent,
                    completion,
                }],
                now + Duration::from_secs(5),
            );
        assert_eq!(materializations.len(), 1);
        assert_eq!(accepted.len(), 1);
        assert!(rejected.is_empty());
        assert!(!capacity_rejected);
        assert!(staged.active.contains_key("new-intermediate.example"));
        assert_eq!(
            staged.active.get("shared.example"),
            authorizations.active.get("shared.example")
        );
        let mut expired_convergence = staged.clone();
        remove_expired_cname_authorizations(
            &mut expired_convergence,
            now + Duration::from_secs(21),
        );
        assert!(!expired_convergence.active.contains_key("shared.example"));
        assert!(
            expired_convergence
                .active
                .contains_key("new-intermediate.example")
        );

        let original_expiry = authorizations
            .active
            .get("shared.example")
            .unwrap()
            .expires_at;
        // The converging response proposed a longer address and CNAME lifetime.
        // Its client may cache only until the original, retained CNAME expires.
        let mut active = BTreeMap::new();
        merge_materializations(&mut active, materializations, now + Duration::from_secs(5));
        complete_materialization_requests(accepted, |request| {
            request.verified_answer_lifetime(&staged, &active)
        });
        assert_eq!(
            result.try_recv().unwrap(),
            MaterializationCompletion::AppliedVerifiedAndCommitted(VerifiedAnswerLifetime {
                cache_until: original_expiry,
                covered_until: original_expiry,
            })
        );
        let same_lineage = cname_test_validated_response(
            "github.com",
            "shared.example",
            "192.0.2.35".parse().unwrap(),
            60,
            now + Duration::from_secs(5),
            &policy,
            &authorizations,
        );
        let (completion, _result) = mpsc::sync_channel(1);
        let (staged, materializations, accepted, rejected, capacity_rejected) =
            stage_materialization_transactions(
                &authorizations,
                &policy,
                BTreeSet::new(),
                vec![MaterializationRequest {
                    queried_hostname: "github.com".to_owned(),
                    response: same_lineage,
                    completion,
                }],
                now + Duration::from_secs(5),
            );
        assert!(rejected.is_empty());
        assert_eq!(accepted.len(), 1);
        assert_eq!(materializations.len(), 1);
        assert!(!capacity_rejected);
        assert!(staged.active.get("shared.example").unwrap().expires_at > original_expiry);
    }

    #[test]
    fn rejects_invalid_response_graphs_without_partial_authorization() {
        let policy = test_hostname_policy(false);
        let now = Instant::now();
        let address = |hostname: &str| DnsAddressAnswer {
            hostname: hostname.to_owned(),
            address: "192.0.2.40".parse().unwrap(),
            ttl_seconds: 60,
        };
        let invalid = vec![
            DnsAnswerRecords {
                aliases: vec![
                    DnsCnameAnswer {
                        owner: "github.com".to_owned(),
                        target: "one.example".to_owned(),
                        ttl_seconds: 60,
                    },
                    DnsCnameAnswer {
                        owner: "github.com".to_owned(),
                        target: "two.example".to_owned(),
                        ttl_seconds: 60,
                    },
                ],
                addresses: vec![address("one.example")],
            },
            DnsAnswerRecords {
                aliases: vec![
                    DnsCnameAnswer {
                        owner: "github.com".to_owned(),
                        target: "edge.example".to_owned(),
                        ttl_seconds: 60,
                    },
                    DnsCnameAnswer {
                        owner: "edge.example".to_owned(),
                        target: "github.com".to_owned(),
                        ttl_seconds: 60,
                    },
                ],
                addresses: vec![address("github.com")],
            },
            DnsAnswerRecords {
                aliases: vec![DnsCnameAnswer {
                    owner: "github.com".to_owned(),
                    target: "github.com".to_owned(),
                    ttl_seconds: 60,
                }],
                addresses: vec![address("github.com")],
            },
            DnsAnswerRecords {
                aliases: vec![DnsCnameAnswer {
                    owner: "unrelated.example".to_owned(),
                    target: "edge.example".to_owned(),
                    ttl_seconds: 60,
                }],
                addresses: vec![address("edge.example")],
            },
            DnsAnswerRecords {
                aliases: vec![DnsCnameAnswer {
                    owner: "github.com".to_owned(),
                    target: "edge.example".to_owned(),
                    ttl_seconds: 60,
                }],
                addresses: vec![address("github.com")],
            },
            DnsAnswerRecords {
                aliases: vec![
                    DnsCnameAnswer {
                        owner: "github.com".to_owned(),
                        target: "edge.example".to_owned(),
                        ttl_seconds: 60,
                    },
                    DnsCnameAnswer {
                        owner: "unrelated.example".to_owned(),
                        target: "outside.example".to_owned(),
                        ttl_seconds: 60,
                    },
                ],
                addresses: vec![address("edge.example")],
            },
        ];
        for records in invalid {
            let authorizations = CnameAuthorizationState::default();
            assert_eq!(
                validate_dns_response_lineage(
                    "github.com",
                    &records,
                    &authorizations,
                    now,
                    &policy,
                )
                .unwrap_err(),
                DnsResponseValidationError::Invalid,
            );
            assert!(authorizations.active.is_empty());
        }

        let mut over_depth_aliases = Vec::new();
        let mut owner = "github.com".to_owned();
        for index in 0..=MAX_DERIVED_CNAME_DEPTH {
            let target = format!("edge-{index}.example");
            over_depth_aliases.push(DnsCnameAnswer {
                owner,
                target: target.clone(),
                ttl_seconds: 60,
            });
            owner = target;
        }
        let over_depth = DnsAnswerRecords {
            aliases: over_depth_aliases,
            addresses: vec![address(&owner)],
        };
        assert_eq!(
            validate_dns_response_lineage(
                "github.com",
                &over_depth,
                &CnameAuthorizationState::default(),
                now,
                &policy,
            )
            .unwrap_err(),
            DnsResponseValidationError::Invalid,
        );

        let mut full = CnameAuthorizationState::default();
        for index in 0..MAX_DERIVED_CNAME_AUTHORIZATIONS {
            full.active.insert(
                format!("existing-{index}.example"),
                ActiveCnameAuthorization {
                    source_hostname: "github.com".to_owned(),
                    origins: vec![HostnamePolicyOrigin::Platform],
                    transports: vec![HostnameTransport {
                        protocol: Protocol::Tcp,
                        port: 443,
                    }],
                    requires_runner_provenance: false,
                    observed_ttl_seconds: 60,
                    depth: 1,
                    expires_at: now + Duration::from_secs(60),
                },
            );
        }
        let over_capacity = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "github.com".to_owned(),
                target: "new.example".to_owned(),
                ttl_seconds: 60,
            }],
            addresses: vec![address("new.example")],
        };
        assert_eq!(
            validate_dns_response_lineage("github.com", &over_capacity, &full, now, &policy)
                .unwrap_err(),
            DnsResponseValidationError::Capacity,
        );
        assert_eq!(full.active.len(), MAX_DERIVED_CNAME_AUTHORIZATIONS);
    }

    #[test]
    fn accepts_empty_negative_response_and_rejects_cname_outside_answer_section() {
        let mut negative = query("github.com", 1);
        negative[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        let records = parse_complete_dns_response(&negative, "github.com", 1).unwrap();
        let response = validate_dns_response_lineage(
            "github.com",
            &records,
            &CnameAuthorizationState::default(),
            Instant::now(),
            &test_hostname_policy(false),
        )
        .unwrap();
        assert!(response.authorizations.is_empty());
        assert!(response.materializations.is_empty());

        let cname_nodata = response_with_cname("github.com", "edge.example", 60);
        let records = parse_complete_dns_response(&cname_nodata, "github.com", 1).unwrap();
        let response = validate_dns_response_lineage(
            "github.com",
            &records,
            &CnameAuthorizationState::default(),
            Instant::now(),
            &test_hostname_policy(false),
        )
        .unwrap();
        assert!(response.authorizations.is_empty());
        assert!(response.materializations.is_empty());
        assert!(response.valid_until.is_none());

        let mut authority_cname = negative;
        authority_cname[8..10].copy_from_slice(&1_u16.to_be_bytes());
        append_test_cname_answer(&mut authority_cname, "github.com", "edge.example", 60);
        assert!(parse_complete_dns_response(&authority_cname, "github.com", 1).is_none());
    }

    #[test]
    fn authorizes_only_bounded_ttl_cname_descendants_of_exact_roots() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut authorizations = CnameAuthorizationState::default();
        assert_eq!(bound_materialization_ttl(0, None), Some(1));
        assert_eq!(
            bound_materialization_ttl(0, Some(Duration::from_secs(20))),
            Some(1)
        );
        assert_eq!(bound_materialization_ttl(600, None), Some(300));
        assert_eq!(
            bound_materialization_ttl(300, Some(Duration::from_secs(20))),
            Some(20)
        );
        assert_eq!(
            bound_materialization_ttl(300, Some(Duration::from_millis(999))),
            None
        );
        assert!(!authorized_hostname(
            "glb-example.github.com",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        commit_test_cname_lineage(
            &mut authorizations,
            "payload.pipelines.actions.githubusercontent.com",
            "glb-example.github.com",
            60,
            now,
            &policy,
        );
        assert!(authorized_hostname(
            "glb-example.github.com",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        assert!(!authorized_hostname(
            "glb-example.github.com",
            &mut authorizations,
            now + Duration::from_secs(61),
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        commit_test_cname_lineage(
            &mut authorizations,
            "payload.pipelines.actions.githubusercontent.com",
            "edge.example.net",
            60,
            now,
            &policy,
        );
        assert!(authorized_hostname(
            "edge.example.net",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        let unrelated = DnsAnswerRecords {
            aliases: vec![DnsCnameAnswer {
                owner: "unrelated.example.net".to_owned(),
                target: "not-derived.example.net".to_owned(),
                ttl_seconds: 60,
            }],
            addresses: vec![DnsAddressAnswer {
                hostname: "not-derived.example.net".to_owned(),
                address: "192.0.2.20".parse().unwrap(),
                ttl_seconds: 60,
            }],
        };
        assert_eq!(
            validate_dns_response_lineage(
                "payload.pipelines.actions.githubusercontent.com",
                &unrelated,
                &authorizations,
                now,
                &policy,
            )
            .unwrap_err(),
            DnsResponseValidationError::Invalid,
        );
        assert!(!authorized_hostname(
            "not-derived.example.net",
            &mut authorizations,
            now,
            &policy,
            DnsQueryProvenance::Untrusted,
        ));
        let mut truncated = response_with_cname(
            "payload.pipelines.actions.githubusercontent.com",
            "glb-example.github.com",
            60,
        );
        truncated.pop();
        assert!(
            parse_complete_dns_response(
                &truncated,
                "payload.pipelines.actions.githubusercontent.com",
                1,
            )
            .is_none()
        );
    }

    #[test]
    fn bounds_and_deduplicates_retained_address_attribution() {
        let mut observation = RetainedObservation::default();
        retain_address_answers(
            &mut observation,
            [
                DnsAddressAnswer {
                    hostname: "pipelines.actions.githubusercontent.com".to_owned(),
                    address: "192.0.2.10".parse().expect("IPv4 fixture must parse"),
                    ttl_seconds: 60,
                },
                DnsAddressAnswer {
                    hostname: "pipelines.actions.githubusercontent.com".to_owned(),
                    address: "192.0.2.10".parse().expect("IPv4 fixture must parse"),
                    ttl_seconds: 30,
                },
            ],
        );
        for value in 0..=MAX_RETAINED_ADDRESSES_PER_OBSERVATION {
            retain_address_answers(
                &mut observation,
                [DnsAddressAnswer {
                    hostname: "pipelines.actions.githubusercontent.com".to_owned(),
                    address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, value as u8)),
                    ttl_seconds: 45,
                }],
            );
        }
        assert_eq!(
            observation.resolved_addresses.len(),
            MAX_RETAINED_ADDRESSES_PER_OBSERVATION
        );
        assert_eq!(observation.minimum_observed_ttl_seconds, Some(30));
        assert!(observation.addresses_truncated);
    }

    #[test]
    fn materializes_only_bounded_ttl_transport_rules_and_expires_them() {
        let now = Instant::now();
        let materialization = PendingMaterialization {
            source_hostname: "pipelines.actions.githubusercontent.com".to_owned(),
            hostname: "pipelines.actions.githubusercontent.com".to_owned(),
            address: "192.0.2.10".parse().unwrap(),
            protocol: Protocol::Tcp,
            port: 443,
            origins: vec![HostnamePolicyOrigin::Platform],
            ttl_seconds: 30,
            expires_at: now + Duration::from_secs(30),
        };
        let mut active = BTreeMap::new();
        let mut longer_duplicate = materialization.clone();
        longer_duplicate.ttl_seconds = 90;
        longer_duplicate.expires_at = now + Duration::from_secs(90);
        let merge = merge_materializations(
            &mut active,
            [longer_duplicate.clone(), materialization.clone()],
            now,
        );

        assert!(merge.rules_changed);
        assert!(merge.metadata_changed);
        assert_eq!(merge.expired, 0);
        assert_eq!(active.values().next().unwrap().observed_ttl_seconds, 30);
        assert_eq!(
            active.values().next().unwrap().expires_at,
            now + Duration::from_secs(30) + DNS_MATERIALIZATION_REFRESH_OVERLAP,
        );

        // Both DNS clients get the shorter verified deadline, without the overlap.
        for pending in [&materialization, &longer_duplicate] {
            let response = direct_test_validated_response(
                &pending.hostname,
                pending.address,
                pending.ttl_seconds,
                now,
                &test_hostname_policy(false),
            );
            let (completion, result) = mpsc::sync_channel(1);
            let request = MaterializationRequest {
                queried_hostname: pending.hostname.clone(),
                response,
                completion,
            };
            complete_materialization_requests([request], |request| {
                request.verified_answer_lifetime(&CnameAuthorizationState::default(), &active)
            });
            assert_eq!(
                result.try_recv().unwrap(),
                MaterializationCompletion::AppliedVerifiedAndCommitted(VerifiedAnswerLifetime {
                    cache_until: materialization.expires_at,
                    covered_until: materialization.expires_at + DNS_MATERIALIZATION_REFRESH_OVERLAP,
                }),
            );
        }

        assert_eq!(
            effective_allowances_with_materializations(&[], &active),
            vec![EffectiveAllowance {
                destination_type: DestinationType::Ip,
                destination: "192.0.2.10".to_owned(),
                protocol: Protocol::Tcp,
                port: 443,
            }]
        );
        let merge = merge_materializations(
            &mut active,
            [materialization],
            now + Duration::from_secs(31),
        );
        assert!(!merge.rules_changed);
        assert!(!merge.metadata_changed);
        assert_eq!(merge.expired, 0);
        assert_eq!(active.len(), 1);
        let merge = merge_materializations(
            &mut active,
            std::iter::empty(),
            now + Duration::from_secs(61),
        );
        assert!(merge.rules_changed);
        assert!(merge.metadata_changed);
        assert_eq!(merge.expired, 1);
        assert!(active.is_empty());
    }

    #[test]
    fn materialization_transactions_recheck_capacity_roots_and_deadlines_atomically() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let request = |queried_hostname: &str, response: ValidatedDnsResponse| {
            let (completion, _result) = mpsc::sync_channel(1);
            MaterializationRequest {
                queried_hostname: queried_hostname.to_owned(),
                response,
                completion,
            }
        };

        let mut nearly_full = CnameAuthorizationState::default();
        for index in 0..MAX_DERIVED_CNAME_AUTHORIZATIONS - 1 {
            nearly_full.active.insert(
                format!("existing-{index}.example"),
                ActiveCnameAuthorization {
                    source_hostname: "github.com".to_owned(),
                    origins: vec![HostnamePolicyOrigin::Platform],
                    transports: vec![HostnameTransport {
                        protocol: Protocol::Tcp,
                        port: 443,
                    }],
                    requires_runner_provenance: false,
                    observed_ttl_seconds: 60,
                    depth: 1,
                    expires_at: now + Duration::from_secs(60),
                },
            );
        }
        let first = cname_test_validated_response(
            "github.com",
            "first.example",
            "192.0.2.51".parse().unwrap(),
            60,
            now,
            &policy,
            &nearly_full,
        );
        let second = cname_test_validated_response(
            "github.com",
            "second.example",
            "192.0.2.52".parse().unwrap(),
            60,
            now,
            &policy,
            &nearly_full,
        );
        let (staged, materializations, accepted, rejected, materialization_capacity_rejected) =
            stage_materialization_transactions(
                &nearly_full,
                &policy,
                BTreeSet::new(),
                vec![request("github.com", first), request("github.com", second)],
                now,
            );
        assert_eq!(staged.active.len(), MAX_DERIVED_CNAME_AUTHORIZATIONS);
        assert!(staged.active.contains_key("first.example"));
        assert!(!staged.active.contains_key("second.example"));
        assert!(staged.truncated);
        assert!(!materialization_capacity_rejected);
        assert_eq!(accepted.len(), 1);
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].1, MaterializationRejectionReason::Capacity);
        assert_eq!(materializations.len(), 1);
        assert_eq!(
            materializations.iter().next().unwrap().address,
            "192.0.2.51".parse::<IpAddr>().unwrap(),
        );

        let mut original_root = CnameAuthorizationState::default();
        commit_test_cname_lineage(
            &mut original_root,
            "github.com",
            "derived.example",
            60,
            now,
            &policy,
        );
        let extension = cname_test_validated_response(
            "derived.example",
            "extended.example",
            "192.0.2.53".parse().unwrap(),
            60,
            now,
            &policy,
            &original_root,
        );
        // A shorter AAAA response in the same batch can shorten the derived root
        // of an earlier A response without shortening that response's address grant.
        let shorter = cname_test_validated_response(
            "github.com",
            "derived.example",
            "2001:db8::53".parse().unwrap(),
            1,
            now,
            &policy,
            &original_root,
        );
        let (committed, grants, accepted, rejected, _) = stage_materialization_transactions(
            &original_root,
            &policy,
            BTreeSet::new(),
            vec![
                request("derived.example", extension.clone()),
                request("github.com", shorter),
            ],
            now,
        );
        assert!(rejected.is_empty());
        let expires = now + Duration::from_secs(1);
        let mut active = BTreeMap::new();
        merge_materializations(&mut active, grants, now);
        let earlier = &accepted[0];
        assert_eq!(
            earlier.verified_answer_lifetime(&committed, &active),
            Some(VerifiedAnswerLifetime {
                cache_until: expires,
                covered_until: expires
            })
        );
        for required in ["derived.example", "extended.example"] {
            let mut incomplete = committed.clone();
            incomplete.active.remove(required);
            assert_eq!(earlier.verified_answer_lifetime(&incomplete, &active), None);
        }
        assert_eq!(
            earlier.verified_answer_lifetime(&committed, &BTreeMap::new()),
            None
        );

        let mut changed_root = original_root.clone();
        changed_root
            .active
            .get_mut("derived.example")
            .unwrap()
            .source_hostname = "changed.example".to_owned();
        let (staged, materializations, accepted, rejected, materialization_capacity_rejected) =
            stage_materialization_transactions(
                &changed_root,
                &policy,
                BTreeSet::new(),
                vec![request("derived.example", extension)],
                now,
            );
        assert_eq!(staged.active, changed_root.active);
        assert!(materializations.is_empty());
        assert!(accepted.is_empty());
        assert_eq!(rejected.len(), 1);
        assert_eq!(
            rejected[0].1,
            MaterializationRejectionReason::AuthorizationChanged
        );
        assert!(!materialization_capacity_rejected);

        let expired = direct_test_validated_response(
            "github.com",
            "192.0.2.54".parse().unwrap(),
            5,
            now,
            &policy,
        );
        let (staged, materializations, accepted, rejected, materialization_capacity_rejected) =
            stage_materialization_transactions(
                &CnameAuthorizationState::default(),
                &policy,
                BTreeSet::new(),
                vec![request("github.com", expired)],
                now + Duration::from_secs(6),
            );
        assert!(staged.active.is_empty());
        assert!(materializations.is_empty());
        assert!(accepted.is_empty());
        assert_eq!(rejected.len(), 1);
        assert_eq!(
            rejected[0].1,
            MaterializationRejectionReason::AuthorizationChanged
        );
        assert!(!materialization_capacity_rejected);

        let mut current_authorizations = CnameAuthorizationState::default();
        let mut current_active = BTreeMap::new();
        let mut proposed_authorizations = CnameAuthorizationState::default();
        proposed_authorizations.active.insert(
            "published.example".to_owned(),
            ActiveCnameAuthorization {
                source_hostname: "github.com".to_owned(),
                origins: vec![HostnamePolicyOrigin::Platform],
                transports: vec![HostnameTransport {
                    protocol: Protocol::Tcp,
                    port: 443,
                }],
                requires_runner_provenance: false,
                observed_ttl_seconds: 30,
                depth: 1,
                expires_at: now + Duration::from_secs(30),
            },
        );
        let mut proposed_active = BTreeMap::new();
        merge_materializations(
            &mut proposed_active,
            [PendingMaterialization {
                source_hostname: "github.com".to_owned(),
                hostname: "published.example".to_owned(),
                address: "192.0.2.55".parse().unwrap(),
                protocol: Protocol::Tcp,
                port: 443,
                origins: vec![HostnamePolicyOrigin::Platform],
                ttl_seconds: 30,
                expires_at: now + Duration::from_secs(30),
            }],
            now,
        );
        let (recorder, report_path) = test_recorder(DnsEvidenceScope::ProtectedHostBlock, None);
        for (verified, bound_exceeded, expected_reason) in [
            (
                false,
                false,
                MaterializationRejectionReason::FirewallUpdateFailed,
            ),
            (true, true, MaterializationRejectionReason::Capacity),
        ] {
            let reason = publish_verified_materialization_transaction(
                verified,
                bound_exceeded,
                &mut current_authorizations,
                &mut current_active,
                proposed_authorizations.clone(),
                BTreeMap::new(),
            )
            .unwrap_err();
            assert_eq!(reason, expected_reason);
            recorder.record_materialization_rejection(reason);
        }
        assert_materialization_rejections(
            &recorder,
            MaterializationRejectionReasons {
                capacity: 1,
                firewall_update_failed: 1,
                ..MaterializationRejectionReasons::default()
            },
        );
        assert!(current_authorizations.active.is_empty());
        assert!(current_active.is_empty());
        publish_verified_materialization_transaction(
            true,
            false,
            &mut current_authorizations,
            &mut current_active,
            proposed_authorizations.clone(),
            proposed_active.clone(),
        )
        .unwrap();
        assert_eq!(current_authorizations, proposed_authorizations);
        assert_eq!(current_active, proposed_active);
        let _ = fs::remove_file(report_path);
    }

    #[test]
    fn materialization_transaction_preserves_batch_and_active_capacity_bounds() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let initial = (0..MAX_MATERIALIZATIONS_PER_UPDATE)
            .map(|index| PendingMaterialization {
                source_hostname: format!("source-{index}.example"),
                hostname: format!("target-{index}.example"),
                address: "192.0.2.60".parse().unwrap(),
                protocol: Protocol::Tcp,
                port: 443,
                origins: vec![HostnamePolicyOrigin::Platform],
                ttl_seconds: 60,
                expires_at: now + Duration::from_secs(60),
            })
            .collect::<BTreeSet<_>>();
        let response = direct_test_validated_response(
            "github.com",
            "192.0.2.61".parse().unwrap(),
            60,
            now,
            &policy,
        );
        let (completion, _result) = mpsc::sync_channel(1);
        let (staged, materializations, accepted, rejected, capacity_rejected) =
            stage_materialization_transactions(
                &CnameAuthorizationState::default(),
                &policy,
                initial,
                vec![MaterializationRequest {
                    queried_hostname: "github.com".to_owned(),
                    response,
                    completion,
                }],
                now,
            );
        assert!(staged.active.is_empty());
        assert_eq!(materializations.len(), MAX_MATERIALIZATIONS_PER_UPDATE);
        assert!(accepted.is_empty());
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].1, MaterializationRejectionReason::Capacity);
        assert!(capacity_rejected);

        let address = "192.0.2.62".parse().unwrap();
        let mut active = BTreeMap::new();
        for index in 0..=MAX_ACTIVE_MATERIALIZATIONS {
            let source_hostname = format!("source-{index}.example");
            let hostname = format!("target-{index}.example");
            active.insert(
                (
                    source_hostname.clone(),
                    hostname.clone(),
                    address,
                    Protocol::Tcp,
                    443,
                ),
                ActiveMaterialization {
                    source_hostname,
                    hostname,
                    address,
                    protocol: Protocol::Tcp,
                    port: 443,
                    origins: vec![HostnamePolicyOrigin::Platform],
                    observed_ttl_seconds: 60,
                    expires_at: now + Duration::from_secs(60),
                },
            );
        }
        let effective = effective_allowances_with_materializations(&[], &active);
        assert_eq!(effective.len(), 1);
        assert!(materialization_candidate_exceeds_bounds(
            &active, &effective
        ));

        let (audit, path) = test_recorder(DnsEvidenceScope::ProtectedHostAudit, None);
        audit
            .cname_authorizations
            .lock()
            .unwrap()
            .audit_hostname_policy = active;
        let response = response_with_address("github.com", 1, 60, &[192, 0, 2, 10]);
        assert_eq!(
            audit.record_response("github.com", 1, &response, None),
            DnsResponseDisposition::ForwardOriginal,
        );
        assert!(
            audit
                .cname_authorizations
                .lock()
                .unwrap()
                .audit_hostname_policy
                .is_empty()
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_full_policy_still_retires_expired_grants_without_admitting_the_answer() {
        let now = Instant::now();
        let pending = |index: usize| PendingMaterialization {
            source_hostname: "source.example".into(),
            hostname: format!("target-{index}.example"),
            address: if index == 0 {
                "192.0.2.10"
            } else {
                "192.0.2.11"
            }
            .parse()
            .unwrap(),
            protocol: Protocol::Tcp,
            port: 443,
            origins: vec![HostnamePolicyOrigin::User],
            ttl_seconds: 60,
            expires_at: now + Duration::from_secs(60),
        };
        let limit = MAX_ACTIVE_MATERIALIZATIONS;
        let mut active = BTreeMap::new();
        merge_materializations(&mut active, (0..limit).map(pending), now);

        // An over-capacity background refresh must verify even when no grants expire.
        let refresh = BTreeSet::from([pending(limit)]);
        let (candidate, exceeded) = bounded_materialization_candidate(&active, &[], refresh);
        assert!(exceeded);
        assert_eq!(candidate.active, active);
        assert!(materialization_candidate_requires_verification(
            0,
            exceeded,
            &candidate.merge,
        ));

        let expired = pending(0).active_key();
        active.get_mut(&expired).unwrap().expires_at = now;
        let mut survivors = active.clone();
        survivors.remove(&expired).unwrap();

        // One grant expires as two arrive. Keep the other grants, not the first new one.
        let incoming = BTreeSet::from([pending(limit), pending(limit + 1)]);
        let (candidate, exceeded) = bounded_materialization_candidate(&active, &[], incoming);
        assert!(exceeded);
        assert_eq!(candidate.active, survivors);
        assert_eq!(candidate.merge.expired, 1);
        assert!(candidate.merge.rules_changed);
        assert_eq!(candidate.allowances.len(), 1);
        assert_eq!(candidate.allowances[0].destination, "192.0.2.11");

        let mut authorizations = CnameAuthorizationState::default();
        let mut staged = authorizations.clone();
        staged.bounded_user_wildcard.insert("new.example".into());
        for (verified, reason) in [
            (false, MaterializationRejectionReason::FirewallUpdateFailed),
            (true, MaterializationRejectionReason::Capacity),
        ] {
            let result = publish_verified_materialization_transaction(
                verified,
                exceeded,
                &mut authorizations,
                &mut active,
                staged.clone(),
                candidate.active.clone(),
            );
            assert_eq!(result, Err(reason));
            assert_eq!(active.contains_key(&expired), !verified);
            assert!(authorizations.bounded_user_wildcard.is_empty());
        }
        assert_eq!(active, survivors);
    }

    #[test]
    fn refresh_only_metadata_requires_verification_before_publication() {
        let now = Instant::now();
        let idle = MaterializationMerge {
            rules_changed: false,
            metadata_changed: false,
            expired: 0,
        };
        assert!(!materialization_candidate_requires_verification(
            0, false, &idle
        ));
        let pending = |expires_at| PendingMaterialization {
            source_hostname: "github.com".to_owned(),
            hostname: "edge.example".to_owned(),
            address: "192.0.2.63".parse().unwrap(),
            protocol: Protocol::Tcp,
            port: 443,
            origins: vec![HostnamePolicyOrigin::Platform],
            ttl_seconds: 60,
            expires_at,
        };
        let mut current_active = BTreeMap::new();
        merge_materializations(
            &mut current_active,
            [pending(now + Duration::from_secs(30))],
            now,
        );
        let original_active = current_active.clone();
        let mut proposed_active = current_active.clone();
        let merge = merge_materializations(
            &mut proposed_active,
            [pending(now + Duration::from_secs(60))],
            now,
        );
        assert!(!merge.rules_changed);
        assert!(merge.metadata_changed);
        assert!(materialization_candidate_requires_verification(
            0, false, &merge
        ));

        // An address already allowed by a static entry also needs verification, not a new table.
        let base = effective_allowances_with_materializations(&[], &current_active);
        let incoming = BTreeSet::from([pending(now + Duration::from_secs(60))]);
        let (candidate, exceeded) =
            bounded_materialization_candidate(&BTreeMap::new(), &base, incoming);
        assert!(!exceeded);
        assert!(candidate.merge.rules_changed);
        assert_eq!(candidate.allowances, base);

        let mut current_authorizations = CnameAuthorizationState::default();
        assert_eq!(
            publish_verified_materialization_transaction(
                false,
                false,
                &mut current_authorizations,
                &mut current_active,
                CnameAuthorizationState::default(),
                proposed_active,
            ),
            Err(MaterializationRejectionReason::FirewallUpdateFailed),
        );
        assert_eq!(current_active, original_active);
        assert!(current_authorizations.active.is_empty());
    }

    #[test]
    fn prehydrated_bootstrap_materializations_are_deterministic_and_bounded() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let root_materializations = pending_materializations_from_bootstrap_response(
            "github.com",
            1,
            &response_with_address("github.com", 1, 600, &[192, 0, 2, 10]),
            now,
            &policy,
        )
        .unwrap();
        let cname_materializations = pending_materializations_from_bootstrap_response(
            "github.com",
            1,
            &response_with_cname_and_address(
                "github.com",
                "edge.example.net",
                40,
                120,
                &[192, 0, 2, 20],
            ),
            now,
            &policy,
        )
        .unwrap();
        let zero_ttl_cname_materializations = pending_materializations_from_bootstrap_response(
            "github.com",
            1,
            &response_with_cname_and_address(
                "github.com",
                "zero-ttl-edge.example.net",
                0,
                120,
                &[192, 0, 2, 21],
            ),
            now,
            &policy,
        )
        .unwrap();
        assert_eq!(zero_ttl_cname_materializations.len(), 1);
        assert_eq!(zero_ttl_cname_materializations[0].ttl_seconds, 1);
        assert_eq!(
            pending_materializations_from_bootstrap_response(
                "github.com",
                1,
                &response_with_unrelated_address(
                    "github.com",
                    1,
                    "unrelated.example.net",
                    &[192, 0, 2, 30],
                ),
                now,
                &policy,
            )
            .unwrap_err()
            .code,
            "dns_block_prehydration_failed"
        );
        let mut materializations = root_materializations;
        materializations.extend(cname_materializations);
        materializations.sort();
        materializations.dedup();

        assert_eq!(
            materializations
                .iter()
                .map(|materialization| (
                    materialization.hostname.as_str(),
                    materialization.address.to_string(),
                    materialization.ttl_seconds
                ))
                .collect::<Vec<_>>(),
            vec![
                ("edge.example.net", "192.0.2.20".to_owned(), 40),
                (
                    "github.com",
                    "192.0.2.10".to_owned(),
                    MAX_DYNAMIC_TTL_SECONDS
                ),
            ]
        );

        let mut active = BTreeMap::new();
        let merge = merge_materializations(&mut active, materializations, Instant::now());
        assert!(merge.rules_changed);
        assert!(merge.metadata_changed);
        assert_eq!(merge.expired, 0);
        assert_eq!(active.len(), 2);
        assert!(active_covers_exact_hostname_policy(
            &active_with_all_bootstrap_roots(now),
            &policy,
        ));
        assert!(!active_covers_exact_hostname_policy(&active, &policy));
        let mut required_only = active_with_all_bootstrap_roots(now);
        required_only
            .retain(|key, _| !is_optional_github_hosted_workflow_bootstrap_hostname(&key.0));
        assert!(active_covers_exact_hostname_policy(&required_only, &policy));
        let mut user_required_policy = policy.clone();
        user_required_policy
            .exact
            .iter_mut()
            .find(|entry| is_optional_github_hosted_workflow_bootstrap_hostname(&entry.hostname))
            .unwrap()
            .origins
            .push(HostnamePolicyOrigin::User);
        assert!(!active_covers_exact_hostname_policy(
            &required_only,
            &user_required_policy,
        ));

        assert_eq!(
            pending_materializations_from_bootstrap_response(
                "api.github.com",
                1,
                &response_with_address("github.com", 1, 60, &[192, 0, 2, 10]),
                now,
                &policy,
            )
            .unwrap_err()
            .code,
            "dns_block_prehydration_failed"
        );
        let mut oversized = query("github.com", 1);
        oversized[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        oversized[6..8]
            .copy_from_slice(&((MAX_RETAINED_ADDRESSES_PER_OBSERVATION + 1) as u16).to_be_bytes());
        for value in 0..=MAX_RETAINED_ADDRESSES_PER_OBSERVATION {
            oversized.extend_from_slice(&[0xc0, 0x0c]);
            oversized.extend_from_slice(&1_u16.to_be_bytes());
            oversized.extend_from_slice(&1_u16.to_be_bytes());
            oversized.extend_from_slice(&60_u32.to_be_bytes());
            oversized.extend_from_slice(&4_u16.to_be_bytes());
            oversized.extend_from_slice(&[198, 51, 100, value as u8]);
        }
        assert_eq!(
            pending_materializations_from_bootstrap_response(
                "github.com",
                1,
                &oversized,
                now,
                &policy,
            )
            .unwrap_err()
            .code,
            "dns_block_prehydration_failed"
        );
    }

    #[test]
    fn bootstrap_prehydration_tolerates_one_transient_query_family_failure() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let materializations = materializations_from_bootstrap_query_results(
            "github.com",
            now,
            &policy,
            [
                (1, Err(PrehydrationQueryError::Transient)),
                (
                    28,
                    Ok(response_with_address(
                        "github.com",
                        28,
                        60,
                        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    )),
                ),
            ],
        )
        .unwrap();

        assert_eq!(materializations.len(), 1);
        assert_eq!(materializations[0].source_hostname, "github.com");
        assert_eq!(materializations[0].hostname, "github.com");
        assert_eq!(
            materializations[0].address,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))
        );

        let error = materializations_from_bootstrap_query_results(
            "github.com",
            now,
            &policy,
            [
                (1, Err(PrehydrationQueryError::Transient)),
                (28, Err(PrehydrationQueryError::Transient)),
            ],
        )
        .unwrap_err();
        assert!(matches!(error, PrehydrationError::Transient(_)));
        assert_eq!(
            prehydration_error_code(&error),
            "dns_block_prehydration_failed"
        );

        let materializations = materializations_from_bootstrap_query_results(
            "github.com",
            now,
            &policy,
            [
                (
                    1,
                    Ok(response_with_address("github.com", 1, 60, &[192, 0, 2, 10])),
                ),
                (
                    28,
                    Ok(response_with_cname_for_type(
                        "github.com",
                        28,
                        "nodata-edge.example",
                        60,
                    )),
                ),
            ],
        )
        .unwrap();
        assert_eq!(materializations.len(), 1);

        let error = materializations_from_bootstrap_query_results(
            "github.com",
            now,
            &policy,
            [
                (
                    1,
                    Ok(response_with_unrelated_address(
                        "github.com",
                        1,
                        "unrelated.example.net",
                        &[192, 0, 2, 30],
                    )),
                ),
                (
                    28,
                    Ok(response_with_unrelated_address(
                        "github.com",
                        28,
                        "unrelated.example.net",
                        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                    )),
                ),
            ],
        )
        .unwrap_err();
        assert!(matches!(error, PrehydrationError::Fatal(_)));
        assert_eq!(
            prehydration_error_code(&error),
            "dns_block_prehydration_failed"
        );

        let error = materializations_from_bootstrap_query_results(
            "github.com",
            now,
            &policy,
            [(
                1,
                Ok(response_with_address(
                    "api.github.com",
                    1,
                    60,
                    &[192, 0, 2, 10],
                )),
            )],
        )
        .unwrap_err();
        assert!(matches!(error, PrehydrationError::Fatal(_)));
        assert_eq!(
            prehydration_error_code(&error),
            "dns_block_prehydration_failed"
        );
    }

    #[test]
    fn startup_prehydrates_required_hostnames_with_bounded_parallelism() {
        let mut policy = test_hostname_policy(false);
        for index in 0..(MAX_STARTUP_PREHYDRATION_WORKERS + 9) {
            policy.exact.push(ExactHostnamePolicy {
                hostname: format!("prehydration-{index:02}.example.test"),
                origins: vec![HostnamePolicyOrigin::User],
                transports: vec![HostnameTransport {
                    protocol: Protocol::Tcp,
                    port: 443,
                }],
            });
        }
        policy.exact.sort();

        let active = AtomicUsize::new(0);
        let maximum_active = AtomicUsize::new(0);
        let query = |hostname: &str, query_type: u16, _: Duration, _: &AtomicBool| {
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            maximum_active.fetch_max(current, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(5));
            let result = if query_type == 1 {
                Ok(response_with_address(
                    hostname,
                    query_type,
                    60,
                    &[192, 0, 2, 10],
                ))
            } else {
                Err(PrehydrationQueryError::Transient)
            };
            active.fetch_sub(1, Ordering::SeqCst);
            result
        };

        let materializations = prehydrate_exact_hostnames_with_query(
            &policy,
            Instant::now() + STARTUP_PREHYDRATION_TIMEOUT,
            &query,
        )
        .unwrap();

        assert!(maximum_active.load(Ordering::SeqCst) > 1);
        assert!(maximum_active.load(Ordering::SeqCst) <= MAX_STARTUP_PREHYDRATION_WORKERS);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(
            materializations
                .iter()
                .map(|materialization| materialization.source_hostname.as_str())
                .collect::<Vec<_>>(),
            startup_prehydration_entries(&policy)
                .map(|entry| entry.hostname.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn startup_prehydration_rejects_expired_required_deadlines_before_queries() {
        let policy = test_hostname_policy(false);
        let calls = AtomicUsize::new(0);
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let error = prehydrate_exact_hostnames_with_query(&policy, expired, &|_, _, _, _| {
            calls.fetch_add(1, Ordering::Relaxed);
            Err(PrehydrationQueryError::Transient)
        })
        .unwrap_err();

        assert!(matches!(error, PrehydrationError::Transient(_)));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn startup_prehydration_skips_expired_optional_watchdog_queries() {
        let mut policy = test_hostname_policy(false);
        policy.exact.retain(is_optional_platform_hostname_entry);
        assert_eq!(policy.exact.len(), 1);

        let calls = AtomicUsize::new(0);
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let materializations =
            prehydrate_exact_hostnames_with_query(&policy, expired, &|_, _, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                Err(PrehydrationQueryError::Transient)
            })
            .unwrap();

        assert!(materializations.is_empty());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn startup_prehydration_attempts_optional_watchdog_only_once() {
        let policy = test_hostname_policy(false);
        let optional_calls = AtomicUsize::new(0);
        let query = |hostname: &str, query_type: u16, _: Duration, _: &AtomicBool| {
            if is_optional_github_hosted_workflow_bootstrap_hostname(hostname) {
                optional_calls.fetch_add(1, Ordering::Relaxed);
                return Err(PrehydrationQueryError::Transient);
            }
            if query_type == 1 {
                Ok(response_with_address(
                    hostname,
                    query_type,
                    60,
                    &[192, 0, 2, 10],
                ))
            } else {
                Err(PrehydrationQueryError::Transient)
            }
        };

        let materializations = prehydrate_exact_hostnames_with_query(
            &policy,
            Instant::now() + STARTUP_PREHYDRATION_TIMEOUT,
            &query,
        )
        .unwrap();

        assert_eq!(optional_calls.load(Ordering::Relaxed), 2);
        assert_eq!(materializations.len(), policy.exact.len() - 1);
        assert!(materializations.iter().all(|materialization| {
            !is_optional_github_hosted_workflow_bootstrap_hostname(&materialization.source_hostname)
        }));
    }

    #[test]
    fn startup_prehydration_rejects_invalid_optional_watchdog_responses() {
        let policy = test_hostname_policy(false);
        let query = |hostname: &str, query_type: u16, _: Duration, _: &AtomicBool| {
            if is_optional_github_hosted_workflow_bootstrap_hostname(hostname) {
                return Ok(response_with_unrelated_address(
                    hostname,
                    query_type,
                    "unrelated.example.net",
                    &[192, 0, 2, 10],
                ));
            }
            if query_type == 1 {
                Ok(response_with_address(
                    hostname,
                    query_type,
                    60,
                    &[192, 0, 2, 10],
                ))
            } else {
                Err(PrehydrationQueryError::Transient)
            }
        };

        let error = prehydrate_exact_hostnames_with_query(
            &policy,
            Instant::now() + STARTUP_PREHYDRATION_TIMEOUT,
            &query,
        )
        .unwrap_err();

        assert!(matches!(error, PrehydrationError::Fatal(_)));
    }

    #[test]
    fn startup_prehydration_keeps_a_user_requested_watchdog_required() {
        let mut policy = test_hostname_policy(false);
        policy
            .exact
            .iter_mut()
            .find(|entry| is_optional_platform_hostname_entry(entry))
            .unwrap()
            .origins
            .push(HostnamePolicyOrigin::User);

        let watchdog_calls = AtomicUsize::new(0);
        let query = |hostname: &str, query_type: u16, _: Duration, _: &AtomicBool| {
            if is_optional_github_hosted_workflow_bootstrap_hostname(hostname) {
                watchdog_calls.fetch_add(1, Ordering::Relaxed);
                return Err(PrehydrationQueryError::Transient);
            }
            if query_type == 1 {
                Ok(response_with_address(
                    hostname,
                    query_type,
                    60,
                    &[192, 0, 2, 10],
                ))
            } else {
                Err(PrehydrationQueryError::Transient)
            }
        };

        let error = prehydrate_exact_hostnames_with_query(
            &policy,
            Instant::now() + STARTUP_PREHYDRATION_TIMEOUT,
            &query,
        )
        .unwrap_err();

        assert!(matches!(error, PrehydrationError::Transient(_)));
        assert_eq!(
            watchdog_calls.load(Ordering::Relaxed),
            STARTUP_PREHYDRATION_MAX_ATTEMPTS * 2
        );
    }

    #[test]
    fn startup_prehydration_prioritizes_fatal_responses_over_transient_failures() {
        let policy = test_hostname_policy(false);
        let query = |hostname: &str, query_type: u16, _: Duration, _: &AtomicBool| {
            if hostname == "api.github.com" {
                return Err(PrehydrationQueryError::Transient);
            }
            if hostname == "github.com" && query_type == 28 {
                return Ok(response_with_unrelated_address(
                    hostname,
                    query_type,
                    "unrelated.example.net",
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                ));
            }
            if query_type == 1 {
                Ok(response_with_address(
                    hostname,
                    query_type,
                    60,
                    &[192, 0, 2, 10],
                ))
            } else {
                Err(PrehydrationQueryError::Transient)
            }
        };

        let error = prehydrate_exact_hostnames_with_query(
            &policy,
            Instant::now() + STARTUP_PREHYDRATION_TIMEOUT,
            &query,
        )
        .unwrap_err();

        assert!(matches!(error, PrehydrationError::Fatal(_)));
        assert_eq!(
            prehydration_error_code(&error),
            "dns_block_prehydration_failed"
        );
    }

    #[test]
    fn startup_prehydration_immediately_cancels_sibling_queries_after_fatal_responses() {
        let policy = test_hostname_policy(false);
        let sibling_started = AtomicBool::new(false);
        let sibling_cancelled = AtomicBool::new(false);
        let sibling_attempts = AtomicUsize::new(0);
        let query = |hostname: &str, query_type: u16, _: Duration, cancellation: &AtomicBool| {
            if hostname == "github.com" {
                sibling_attempts.fetch_add(1, Ordering::Relaxed);
                sibling_started.store(true, Ordering::Release);
                while !cancellation.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(5));
                }
                sibling_cancelled.store(true, Ordering::Release);
                return Err(PrehydrationQueryError::Transient);
            }

            if hostname == "api.github.com" {
                while !sibling_started.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                return Err(PrehydrationQueryError::Fatal(DnsMediationError::new(
                    "dns_block_prehydration_failed",
                    "invalid fixed DNS-mediated bootstrap response",
                )));
            }

            if query_type == 1 {
                Ok(response_with_address(
                    hostname,
                    query_type,
                    60,
                    &[192, 0, 2, 10],
                ))
            } else {
                Err(PrehydrationQueryError::Transient)
            }
        };
        let started = Instant::now();

        let error = prehydrate_exact_hostnames_with_query(
            &policy,
            started + STARTUP_PREHYDRATION_TIMEOUT,
            &query,
        )
        .unwrap_err();

        assert!(matches!(error, PrehydrationError::Fatal(_)));
        assert!(sibling_started.load(Ordering::Acquire));
        assert!(sibling_cancelled.load(Ordering::Acquire));
        assert_eq!(sibling_attempts.load(Ordering::Relaxed), 1);
        assert!(started.elapsed() < DNS_FORWARD_TIMEOUT);
    }

    #[test]
    fn startup_prehydration_treats_worker_panics_as_fatal() {
        let policy = test_hostname_policy(false);
        let query = |hostname: &str, query_type: u16, _: Duration, _: &AtomicBool| {
            assert_ne!(hostname, "api.github.com", "test bootstrap worker panic");
            if query_type == 1 {
                Ok(response_with_address(
                    hostname,
                    query_type,
                    60,
                    &[192, 0, 2, 10],
                ))
            } else {
                Err(PrehydrationQueryError::Transient)
            }
        };

        let error = prehydrate_exact_hostnames_with_query(
            &policy,
            Instant::now() + STARTUP_PREHYDRATION_TIMEOUT,
            &query,
        )
        .unwrap_err();

        assert!(matches!(error, PrehydrationError::Fatal(_)));
    }

    #[test]
    fn bootstrap_upstream_socket_enforces_one_shared_deadline() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream.connect(server.local_addr().unwrap()).unwrap();
        let packet = canonical_dns_query("github.com", 1, 0x0100).unwrap();
        let started = Instant::now();

        let error = query_connected_upstream_for_prehydration(
            &upstream,
            &packet,
            started + Duration::from_millis(40),
            None,
        )
        .unwrap_err();

        assert!(matches!(error, PrehydrationQueryError::Transient));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn bootstrap_upstream_socket_stops_promptly_after_cancellation() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream.connect(server.local_addr().unwrap()).unwrap();
        let packet = canonical_dns_query("github.com", 1, 0x0100).unwrap();
        let cancellation = Arc::new(AtomicBool::new(false));
        let worker_cancellation = Arc::clone(&cancellation);
        let worker = thread::spawn(move || {
            thread::sleep(STARTUP_PREHYDRATION_CANCELLATION_INTERVAL);
            worker_cancellation.store(true, Ordering::Release);
        });
        let started = Instant::now();

        let error = query_connected_upstream_for_prehydration(
            &upstream,
            &packet,
            started + DNS_FORWARD_TIMEOUT,
            Some(cancellation.as_ref()),
        )
        .unwrap_err();
        worker.join().unwrap();

        assert!(matches!(error, PrehydrationQueryError::Transient));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn bootstrap_upstream_socket_rejects_responses_for_another_query() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream.connect(server.local_addr().unwrap()).unwrap();
        let packet = canonical_dns_query("github.com", 1, 0x0100).unwrap();
        let worker = thread::spawn(move || {
            let mut incoming = [0_u8; MAX_DNS_PACKET_BYTES];
            let (_, peer) = server.recv_from(&mut incoming).unwrap();
            let mut response = response_with_address("github.com", 1, 60, &[192, 0, 2, 10]);
            response[0] ^= 0xff;
            server.send_to(&response, peer).unwrap();
        });

        let error = query_connected_upstream_for_prehydration(
            &upstream,
            &packet,
            Instant::now() + Duration::from_secs(1),
            None,
        )
        .unwrap_err();
        worker.join().unwrap();

        assert!(matches!(error, PrehydrationQueryError::Fatal(_)));
    }

    #[test]
    fn bootstrap_upstream_socket_ignores_unrelated_datagrams_queued_before_connect() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let destination = upstream.local_addr().unwrap();
        let address = resolver.local_addr().unwrap();
        let query = canonical_dns_query("github.com", 1, 0x0100).unwrap();
        let forged = response_with_address("github.com", 1, 60, &[192, 0, 2, 99]);
        let expected = response_with_address("github.com", 1, 60, &[192, 0, 2, 10]);

        // Both packets match the ID and question. Linux keeps them queued across connect.
        let wrong_port = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wrong_ip = UdpSocket::bind(("127.0.0.2", address.port())).unwrap();
        wrong_port.send_to(&forged, destination).unwrap();
        wrong_ip.send_to(&forged, destination).unwrap();
        upstream.connect(address).unwrap();
        resolver.send_to(&expected, destination).unwrap();

        let response = query_connected_upstream_for_prehydration(
            &upstream,
            &query,
            Instant::now() + DNS_FORWARD_TIMEOUT,
            None,
        )
        .unwrap();
        assert_eq!(response, expected);
    }

    #[test]
    fn bootstrap_upstream_socket_accepts_matching_responses() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream.connect(server.local_addr().unwrap()).unwrap();
        let packet = canonical_dns_query("github.com", 1, 0x0100).unwrap();
        let worker = thread::spawn(move || {
            let mut incoming = [0_u8; MAX_DNS_PACKET_BYTES];
            let (_, peer) = server.recv_from(&mut incoming).unwrap();
            let mut response = response_with_address("github.com", 1, 60, &[192, 0, 2, 10]);
            response[0..2].copy_from_slice(&incoming[0..2]);
            server.send_to(&response, peer).unwrap();
        });

        let response = query_connected_upstream_for_prehydration(
            &upstream,
            &packet,
            Instant::now() + Duration::from_secs(1),
            None,
        )
        .unwrap();
        worker.join().unwrap();

        assert!(response_matches_upstream_query(&response, &packet));
    }

    #[test]
    fn startup_prehydration_retries_only_transient_failures_within_fixed_bounds() {
        let policy = test_hostname_policy(false);
        let entry = policy.exact_entry("github.com").unwrap().clone();
        let mut watchdog = policy
            .exact
            .iter()
            .find(|entry| is_optional_github_hosted_workflow_bootstrap_hostname(&entry.hostname))
            .unwrap()
            .clone();
        assert!(is_optional_platform_hostname_entry(&watchdog));
        let ordered = startup_prehydration_entries(&policy).collect::<Vec<_>>();
        assert!(
            ordered[..ordered.len() - 1]
                .iter()
                .all(|entry| !is_optional_platform_hostname_entry(entry))
        );
        assert!(is_optional_platform_hostname_entry(ordered.last().unwrap()));

        watchdog.origins.push(HostnamePolicyOrigin::User);
        assert!(!is_optional_platform_hostname_entry(&watchdog));
        let mut user_required_policy = policy.clone();
        *user_required_policy
            .exact
            .iter_mut()
            .find(|entry| is_optional_github_hosted_workflow_bootstrap_hostname(&entry.hostname))
            .unwrap() = watchdog;
        assert!(
            startup_prehydration_entries(&user_required_policy)
                .all(|entry| !is_optional_platform_hostname_entry(entry))
        );

        assert!(matches!(
            query_fixed_upstream_for_prehydration_with_timeout(
                Cloud::Azure,
                "github.com",
                1,
                Duration::ZERO
            ),
            Err(PrehydrationQueryError::Transient)
        ));
        let deadline = Instant::now() + STARTUP_PREHYDRATION_TIMEOUT;
        let mut retry_calls = 0;
        let materializations = prehydrate_exact_hostname_for_startup_with_query(
            &entry,
            &policy,
            deadline,
            |hostname, query_type, timeout| {
                retry_calls += 1;
                assert_eq!(hostname, "github.com");
                assert!(!timeout.is_zero());
                assert!(timeout <= DNS_FORWARD_TIMEOUT);
                if retry_calls <= 2 || query_type == 28 {
                    Err(PrehydrationQueryError::Transient)
                } else {
                    Ok(response_with_address("github.com", 1, 60, &[192, 0, 2, 10]))
                }
            },
        )
        .unwrap();
        assert_eq!(retry_calls, 4);
        assert_eq!(materializations.len(), 1);
        assert_eq!(
            materializations[0].address,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
        );

        let mut addressless_calls = 0;
        let materializations = prehydrate_exact_hostname_for_startup_with_query(
            &entry,
            &policy,
            deadline,
            |_, query_type, _| {
                addressless_calls += 1;
                if addressless_calls <= 2 {
                    Ok(response_with_cname_for_type(
                        "github.com",
                        query_type,
                        "nodata-edge.example",
                        60,
                    ))
                } else if query_type == 1 {
                    Ok(response_with_address("github.com", 1, 60, &[192, 0, 2, 11]))
                } else {
                    Err(PrehydrationQueryError::Transient)
                }
            },
        )
        .unwrap();
        assert_eq!(addressless_calls, 4);
        assert_eq!(materializations.len(), 1);
        assert_eq!(
            materializations[0].address,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))
        );

        let mut zero_ttl_cname_calls = 0;
        let materializations = prehydrate_exact_hostname_for_startup_with_query(
            &entry,
            &policy,
            deadline,
            |_, query_type, _| {
                zero_ttl_cname_calls += 1;
                if query_type == 1 {
                    Ok(response_with_cname_and_address(
                        "github.com",
                        "zero-ttl-edge.example.net",
                        0,
                        60,
                        &[192, 0, 2, 13],
                    ))
                } else {
                    Err(PrehydrationQueryError::Transient)
                }
            },
        )
        .unwrap();
        assert_eq!(zero_ttl_cname_calls, 2);
        assert_eq!(materializations.len(), 1);
        assert_eq!(materializations[0].ttl_seconds, 1);

        let mut transient_calls = 0;
        let error = prehydrate_exact_hostname_for_startup_with_query(
            &entry,
            &policy,
            deadline,
            |_, _, _| {
                transient_calls += 1;
                Err(PrehydrationQueryError::Transient)
            },
        )
        .unwrap_err();
        assert_eq!(transient_calls, STARTUP_PREHYDRATION_MAX_ATTEMPTS * 2);
        assert!(matches!(error, PrehydrationError::Transient(_)));

        let mut fatal_calls = 0;
        let error = prehydrate_exact_hostname_for_startup_with_query(
            &entry,
            &policy,
            deadline,
            |_, query_type, _| {
                fatal_calls += 1;
                if query_type == 1 {
                    Err(PrehydrationQueryError::Fatal(DnsMediationError::new(
                        "dns_block_prehydration_failed",
                        "invalid fixed response",
                    )))
                } else {
                    Err(PrehydrationQueryError::Transient)
                }
            },
        )
        .unwrap_err();
        assert_eq!(fatal_calls, 1);
        assert!(matches!(error, PrehydrationError::Fatal(_)));

        let mut invalid_response_calls = 0;
        let error = prehydrate_exact_hostname_for_startup_with_query(
            &entry,
            &policy,
            deadline,
            |_, query_type, _| {
                invalid_response_calls += 1;
                if query_type == 1 {
                    Ok(response_with_unrelated_address(
                        "github.com",
                        1,
                        "unrelated.example.net",
                        &[192, 0, 2, 12],
                    ))
                } else {
                    Err(PrehydrationQueryError::Transient)
                }
            },
        )
        .unwrap_err();
        assert_eq!(invalid_response_calls, 1);
        assert!(matches!(error, PrehydrationError::Fatal(_)));

        let mut expired_calls = 0;
        let expired_deadline = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let error = prehydrate_exact_hostname_for_startup_with_query(
            &entry,
            &policy,
            expired_deadline,
            |_, _, _| {
                expired_calls += 1;
                Err(PrehydrationQueryError::Transient)
            },
        )
        .unwrap_err();
        assert_eq!(expired_calls, 0);
        assert!(matches!(error, PrehydrationError::Transient(_)));
    }

    #[test]
    fn bootstrap_rejects_runner_authorized_results_storage_materialization() {
        let hostname = "productionresultssa8.blob.core.windows.net";
        let mut policy = test_hostname_policy(false);
        policy.exact.push(ExactHostnamePolicy {
            hostname: hostname.to_owned(),
            origins: vec![HostnamePolicyOrigin::User],
            transports: vec![HostnameTransport {
                protocol: Protocol::Tcp,
                port: 8443,
            }],
        });
        policy.exact.sort();

        let error = pending_materializations_from_bootstrap_response(
            hostname,
            1,
            &response_with_address(hostname, 1, 60, &[192, 0, 2, 8]),
            Instant::now(),
            &policy,
        )
        .unwrap_err();

        assert_eq!(error.code, "dns_block_prehydration_failed");
        assert_eq!(
            error.message,
            "a runner-authorized results-storage hostname cannot be prehydrated without an attributed query"
        );
    }

    #[test]
    fn bootstrap_rejects_cname_delegation_to_runner_authorized_results_storage() {
        let hostname = "github.com";
        let target = "productionresultssa8.blob.core.windows.net";
        let error = pending_materializations_from_bootstrap_response(
            hostname,
            1,
            &response_with_cname_and_address(hostname, target, 60, 60, &[192, 0, 2, 8]),
            Instant::now(),
            &test_hostname_policy(false),
        )
        .unwrap_err();

        assert_eq!(error.code, "dns_block_prehydration_failed");
        assert_eq!(
            error.message,
            "a fixed DNS-mediated bootstrap response had invalid response-local lineage",
        );
    }

    #[test]
    fn post_ready_root_refresh_preserves_fatal_error_classification() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let active = active_with_all_bootstrap_roots(now);
        let mut required_only = active.clone();
        required_only
            .retain(|key, _| !is_optional_github_hosted_workflow_bootstrap_hostname(&key.0));
        assert_eq!(root_refresh_critical_finding(None, &active, &policy), None);
        assert_eq!(
            root_refresh_critical_finding(None, &required_only, &policy),
            None
        );
        assert_eq!(
            root_refresh_critical_finding(
                Some(&PrehydrationError::Transient(DnsMediationError::new(
                    "dns_block_prehydration_failed",
                    "optional refresh miss"
                ))),
                &required_only,
                &policy,
            ),
            None
        );
        let mut user_required_policy = policy.clone();
        user_required_policy
            .exact
            .iter_mut()
            .find(|entry| is_optional_github_hosted_workflow_bootstrap_hostname(&entry.hostname))
            .unwrap()
            .origins
            .push(HostnamePolicyOrigin::User);
        assert_eq!(
            root_refresh_critical_finding(None, &required_only, &user_required_policy)
                .map(|(code, _)| code),
            Some("dns_block_root_refresh_failed")
        );
        assert_eq!(
            root_refresh_critical_finding(
                Some(&PrehydrationError::Transient(DnsMediationError::new(
                    "dns_block_prehydration_failed",
                    "user-required refresh miss"
                ))),
                &required_only,
                &user_required_policy,
            )
            .map(|(code, _)| code),
            Some("dns_block_root_refresh_failed")
        );
        assert_eq!(
            root_refresh_critical_finding(
                Some(&PrehydrationError::Transient(DnsMediationError::new(
                    "dns_block_prehydration_failed",
                    "transient refresh miss"
                ))),
                &active,
                &policy,
            ),
            None
        );
        assert_eq!(
            root_refresh_critical_finding(
                Some(&PrehydrationError::Fatal(DnsMediationError::new(
                    "dns_block_prehydration_failed",
                    "invalid refresh response"
                ))),
                &active,
                &policy,
            )
            .map(|(code, _)| code),
            Some("dns_block_root_refresh_integrity_failed")
        );
        assert_eq!(
            root_refresh_critical_finding(
                Some(&PrehydrationError::Transient(DnsMediationError::new(
                    "dns_block_prehydration_failed",
                    "transient refresh miss"
                ))),
                &BTreeMap::new(),
                &policy,
            )
            .map(|(code, _)| code),
            Some("dns_block_root_refresh_failed")
        );
        assert_eq!(
            root_refresh_critical_finding(None, &BTreeMap::new(), &policy).map(|(code, _)| code),
            Some("dns_block_root_refresh_failed")
        );
    }

    #[test]
    fn expired_required_root_is_critical_without_a_failed_refresh() {
        let now = Instant::now();
        let policy = test_hostname_policy(false);
        let mut active = active_with_all_bootstrap_roots(now);
        active
            .iter_mut()
            .find(|(key, _)| key.0 == "github.com")
            .expect("the reviewed profile contains the github.com root")
            .1
            .expires_at = now;

        let merge = merge_materializations(
            &mut active,
            std::iter::empty::<PendingMaterialization>(),
            now,
        );

        assert_eq!(merge.expired, 1);
        assert!(merge.metadata_changed);
        assert!(!active_covers_exact_hostname_policy(&active, &policy));
        assert_eq!(
            root_refresh_critical_finding(None, &active, &policy).map(|(code, _)| code),
            Some("dns_block_root_refresh_failed")
        );
    }

    #[test]
    fn builds_bounded_sanitized_evidence() {
        let mut state = ObservationState::default();
        state.retained.insert(
            (
                "pipelines.actions.githubusercontent.com".to_owned(),
                1,
                "matches_selected_profile_pattern",
            ),
            RetainedObservation {
                occurrences: 2,
                resolved_addresses: BTreeSet::from([
                    "192.0.2.10".parse().expect("IPv4 fixture must parse"),
                    "2001:db8::1".parse().expect("IPv6 fixture must parse"),
                ]),
                minimum_observed_ttl_seconds: Some(30),
                addresses_truncated: false,
            },
        );
        state.excluded_unretained_query_count = 1;
        let evidence = evidence_from_state(&state, "active", DnsEvidenceScope::ProtectedHostAudit);
        assert_eq!(evidence.observations.len(), 1);
        assert_eq!(evidence.observations[0].query_type, "a");
        assert_eq!(evidence.observations[0].occurrences, 2);
        assert_eq!(
            evidence.observations[0].resolved_addresses,
            vec!["192.0.2.10", "2001:db8::1"]
        );
        assert_eq!(
            evidence.observations[0].minimum_observed_ttl_seconds,
            Some(30)
        );
        assert!(!evidence.observations[0].addresses_truncated);
        assert_eq!(evidence.excluded_unretained_query_count, 1);
        assert!(!evidence.protection_available);
    }

    #[test]
    fn automatic_hosted_isolation_preserves_mode_and_evidence() {
        for mode in ["block", "audit"] {
            for (active, listener_retried) in [(false, false), (true, false), (true, true)] {
                let config = format!(
                    r#"{{"schema_version":1,"mode":"{mode}","invocation_id":"hosted-egress","allowlist":[]}}"#
                );
                let plan = build_activation_plan_for_cloud(
                    parse_and_normalize(config.as_bytes()).unwrap(),
                    Cloud::Azure,
                )
                .unwrap();
                let health = initial_resident_health(plan.selected_mode, false);
                let report = match plan.selected_mode {
                    Mode::Block => serde_json::to_value(initial_dns_block_evidence(
                        &plan,
                        &BTreeMap::new(),
                        false,
                        plan.ruleset_hash.clone(),
                        DnsBlockRuntimeScope::ProductionStandardBlock,
                        health,
                        HostedStartup {
                            active,
                            additional_unix_sockets: !active,
                            listener_retried,
                        },
                    )),
                    Mode::Audit => serde_json::to_value(initial_dns_audit_evidence(
                        &plan,
                        plan.ruleset_hash.clone(),
                        health,
                        HostedStartup {
                            active,
                            additional_unix_sockets: !active,
                            listener_retried,
                        },
                    )),
                }
                .unwrap();
                assert!(report.get("allow_hosted_egress").is_none());
                assert_eq!(report["hosted_egress_active"], active);
                assert_eq!(report["additional_unix_sockets"], !active);
                assert_eq!(
                    report
                        .get("hosted_listener_retried")
                        .and_then(serde_json::Value::as_bool),
                    listener_retried.then_some(true)
                );
                let protected = plan.selected_mode == Mode::Block;
                assert_eq!(report["protection_available"], protected);
                let scope = match plan.selected_mode {
                    Mode::Block => DnsEvidenceScope::ProtectedHostBlock,
                    Mode::Audit => DnsEvidenceScope::ProtectedHostAudit,
                };
                let (mut recorder, _) = test_recorder(scope, None);
                recorder.hosted_egress_active = active;
                let dns = recorder.evidence_from_state(&ObservationState::default(), "active");
                assert_eq!(dns.hosted_egress_active, active);
                assert_eq!(dns.protection_available, protected);
                assert!(
                    !report["limitations"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|entry| entry == "hosted_egress_compatibility_reduces_assurance")
                );
            }
        }
    }

    #[test]
    fn degraded_production_scope_preserves_container_limitation_without_protection_claim() {
        let scope = DnsBlockRuntimeScope::ProductionUnsafePreserve;
        let evidence =
            evidence_from_state(&ObservationState::default(), "active", scope.dns_scope());

        assert_eq!(scope.evidence_status(), PROTECTED_DEGRADED_BLOCK_STATUS);
        assert_eq!(scope.ready_status(), PROTECTED_DEGRADED_BLOCK_READY_STATUS);
        assert_eq!(scope.resident_status(), "resident_degraded");
        assert_eq!(scope.lockdown_posture(), LockdownPosture::UnsafePreserve);
        assert!(!scope.dns_scope().protection_available());
        assert_eq!(evidence.status, PROTECTED_DEGRADED_BLOCK_STATUS);
        assert!(!evidence.protection_available);
        assert!(
            evidence
                .limitations
                .contains(&"container_control_preserved_invalidates_containment")
        );
        assert!(
            scope
                .limitations(Cloud::Azure, true, false, false)
                .contains(&"container_control_remains_available_to_later_workflow_code")
        );
    }

    #[test]
    fn protected_audit_scope_is_observation_only_with_preserved_privilege_paths() {
        let evidence = evidence_from_state(
            &ObservationState::default(),
            "active",
            DnsEvidenceScope::ProtectedHostAudit,
        );

        assert_eq!(evidence.status, PROTECTED_AUDIT_STATUS);
        assert_eq!(evidence.mode, Mode::Audit);
        assert_eq!(
            evidence.platform_profile_id,
            GITHUB_HOSTED_WORKFLOW_BOOTSTRAP_PROFILE_ID
        );
        assert_eq!(evidence.routing_status, "active");
        assert_eq!(
            evidence.host_dns_routing,
            "direct_client_to_root_resident_mediator"
        );
        assert_eq!(evidence.docker_dns_routing, "local_root_resident_mediator");
        assert!(!evidence.protection_available);
        assert!(
            evidence
                .limitations
                .contains(&"audit_observation_only_no_containment_claim")
        );
        assert!(
            protected_audit_limitations(false)
                .contains(&"audit_preserves_passwordless_sudo_and_container_control")
        );
    }

    #[test]
    fn bounds_tcp_dns_socket_io_and_external_docker_configuration_inputs() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        set_dns_tcp_deadlines(&server).unwrap();
        assert_eq!(server.read_timeout().unwrap(), Some(DNS_FORWARD_TIMEOUT));
        assert_eq!(server.write_timeout().unwrap(), Some(DNS_FORWARD_TIMEOUT));
        // If preparation used the write budget, do not even send a frame length.
        assert!(!write_tcp_dns_response(
            &mut server,
            b"answer",
            Instant::now(),
            &AtomicBool::new(false)
        ));
        client.set_nonblocking(true).unwrap();
        assert_eq!(
            client.peek(&mut [0; 2]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        drop(client);

        let root = Path::new("target/tmp/dns-mediator-safe-file-tests");
        let _ = fs::remove_dir_all(root);
        fs::create_dir_all(root).unwrap();
        let config = root.join("daemon.json");
        fs::write(&config, b"{}").unwrap();
        assert_eq!(
            read_optional_external_file(&config).unwrap(),
            Some(b"{}".to_vec())
        );

        let oversized = root.join("oversized.json");
        fs::write(
            &oversized,
            vec![b'x'; MAX_DOCKER_DAEMON_CONFIG_BYTES as usize + 1],
        )
        .unwrap();
        assert_eq!(
            read_optional_external_file(&oversized).unwrap_err().code,
            "dns_routing_setup_failed"
        );

        let linked = root.join("linked.json");
        std::os::unix::fs::symlink(&config, &linked).unwrap();
        assert_eq!(
            read_optional_external_file(&linked).unwrap_err().code,
            "dns_routing_setup_failed"
        );
        assert_eq!(
            replace_external_file(&linked, b"{}", || panic!("symlink was opened"))
                .unwrap_err()
                .code,
            "dns_routing_setup_failed"
        );

        let directory = root.join("directory");
        fs::create_dir(&directory).unwrap();
        assert_eq!(
            read_optional_external_file(&directory).unwrap_err().code,
            "dns_routing_setup_failed"
        );
        assert_eq!(
            replace_external_file(&directory, b"{}", || panic!("directory was opened"))
                .unwrap_err()
                .code,
            "dns_routing_setup_failed"
        );
        let mut truncated = false;
        replace_external_file(&config, b"{}", || {
            assert_eq!(fs::metadata(&config).unwrap().len(), 0);
            truncated = true;
        })
        .unwrap();
        assert!(truncated);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn provisional_dns_rollback_attempts_both_routes_and_retains_only_unfinished_work() {
        use DnsRollbackStep::{
            RemoveResolverSource, RemoveRoutingMarker, RestartDocker, RestoreDockerConfiguration,
            UnmountResolver,
        };
        for docker_failure in [None, Some(RestoreDockerConfiguration), Some(RestartDocker)] {
            for resolver_failure in [None, Some(UnmountResolver), Some(RemoveResolverSource)] {
                let mut routing = ProvisionalDnsRouting {
                    docker_changed: true,
                    resolver_mount: ResolverMount::Mounted,
                    resolver_source_created: true,
                    routing_marker_created: true,
                    committed: false,
                };
                let mut steps = Vec::new();
                let result = routing.rollback(true, |step| {
                    steps.push(step);
                    if [docker_failure, resolver_failure].contains(&Some(step)) {
                        Err(DnsMediationError::new("test_failure", format!("{step:?}")))
                    } else {
                        Ok(())
                    }
                });
                if let Some(first_failure) = docker_failure.or(resolver_failure) {
                    assert_eq!(result.unwrap_err().message, format!("{first_failure:?}"));
                    assert!(!steps.contains(&RemoveRoutingMarker));
                    assert!(routing.routing_marker_created);
                } else {
                    assert_eq!(result, Ok(true));
                    assert_eq!(steps.last(), Some(&RemoveRoutingMarker));
                }
                assert!(steps.contains(&UnmountResolver));
                assert_eq!(
                    steps.contains(&RestartDocker),
                    docker_failure != Some(RestoreDockerConfiguration)
                );
                assert_eq!(
                    steps.contains(&RemoveResolverSource),
                    resolver_failure != Some(UnmountResolver)
                );
                assert_eq!(routing.docker_changed, docker_failure.is_some());
                assert_eq!(
                    routing.resolver_mount == ResolverMount::Mounted,
                    resolver_failure == Some(UnmountResolver)
                );
                assert_eq!(routing.resolver_source_created, resolver_failure.is_some());
                routing.rollback(true, |_| Ok(())).unwrap();
                assert_eq!(
                    routing.rollback(true, |_| panic!("nothing left to undo")),
                    Ok(false)
                );
            }
        }
    }

    #[test]
    fn ambiguous_bind_failure_preserves_the_resolver_and_routing_marker_without_unmounting() {
        let mut routing = ProvisionalDnsRouting {
            routing_marker_created: true,
            resolver_mount: ResolverMount::Unknown,
            resolver_source_created: true,
            ..ProvisionalDnsRouting::default()
        };
        let result = routing.rollback(true, |_| {
            panic!("must not unmount or remove a resolver of unknown identity")
        });
        assert_eq!(result.unwrap_err().code, "dns_routing_rollback_failed");
        assert!(routing.resolver_source_created && routing.routing_marker_created);
    }

    #[test]
    fn failure_to_remove_the_last_marker_is_not_successful_rollback() {
        let mut routing = ProvisionalDnsRouting {
            routing_marker_created: true,
            ..ProvisionalDnsRouting::default()
        };
        let result = routing.rollback(true, |step| {
            assert_eq!(step, DnsRollbackStep::RemoveRoutingMarker);
            Err(DnsMediationError::new(
                "test_failure",
                "could not remove marker",
            ))
        });
        assert_eq!(result.unwrap_err().code, "test_failure");
        assert!(routing.routing_marker_created);
    }

    #[test]
    fn incomplete_host_control_rollback_still_cleans_dns_and_preserves_ownership() {
        let mut routing = ProvisionalDnsRouting {
            resolver_source_created: true,
            routing_marker_created: true,
            ..ProvisionalDnsRouting::default()
        };
        let result = routing.rollback(false, |step| {
            assert_eq!(step, DnsRollbackStep::RemoveResolverSource);
            Ok(())
        });
        assert_eq!(result.unwrap_err().code, "dns_routing_rollback_failed");
        assert!(!routing.resolver_source_created && routing.routing_marker_created);
    }

    #[test]
    fn committed_dns_routing_refuses_every_rollback_step() {
        let mut routing = ProvisionalDnsRouting {
            committed: true,
            ..ProvisionalDnsRouting::default()
        };
        let result = routing.rollback(true, |_| panic!("must not restore DNS after readiness"));
        assert_eq!(
            result.unwrap_err().code,
            "dns_routing_rollback_after_commit"
        );
    }

    #[test]
    fn resolver_mount_evidence_requires_the_exact_target_and_read_only_options() {
        let mountinfo = concat!(
            "31 22 0:28 / / rw,relatime - ext4 /dev/root rw\n",
            "44 31 0:28 /run/fence/example/resolv.conf /run/systemd/resolve/stub-resolv.conf ro,nosuid,nodev,relatime - ext4 /dev/root rw\n",
            "45 44 0:28 /source /run/systemd/resolve/stub-resolv.conf rw,relatime - ext4 /dev/root rw\n",
        );
        let target = SYSTEMD_RESOLVER_TARGETS[0];
        assert!(mountinfo_has_required_options(mountinfo, target, 44));
        assert!(mountinfo_has_required_options(
            &mountinfo.replace(target, HOST_RESOLVER_PATH),
            HOST_RESOLVER_PATH,
            44,
        ));
        assert!(!mountinfo_has_required_options(
            mountinfo,
            SYSTEMD_RESOLVER_TARGETS[1],
            44,
        ));
        assert!(!mountinfo_has_required_options(mountinfo, target, 45));
    }

    #[test]
    fn resolver_mount_identity_requires_the_same_backing_file() {
        let root = Path::new("target/tmp/dns-mediator-resolver-identity");
        let _ = fs::remove_dir_all(root);
        fs::create_dir_all(root).unwrap();
        let source = root.join("source");
        let same = root.join("same");
        let different = root.join("different");
        fs::write(&source, RESOLVER_SOURCE_CONTENTS).unwrap();
        fs::hard_link(&source, &same).unwrap();
        fs::write(&different, RESOLVER_SOURCE_CONTENTS).unwrap();
        let link = root.join("symlink");
        std::os::unix::fs::symlink(fs::canonicalize(&source).unwrap(), &link).unwrap();
        let original = resolver_file_identity(&source).unwrap();
        assert_eq!(resolver_file_identity(&same), Some(original));
        assert_ne!(resolver_file_identity(&different), Some(original));
        assert_eq!(resolver_file_identity(&link), None);
        let missing = root.join("missing");
        for (source, target, expected) in [
            (&source, &same, ResolverMount::Mounted),
            (&source, &different, ResolverMount::NotMounted),
            (&source, &link, ResolverMount::NotMounted),
            (&source, &missing, ResolverMount::Unknown),
            (&missing, &same, ResolverMount::Unknown),
        ] {
            assert_eq!(resolver_mount_identity(source, target), expected);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_resolver_must_reach_the_reviewed_path_even_when_backing_identity_matches() {
        use ResolverLayoutFailure as Failure;
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!(
            "fence-resolver-link-{}-{}",
            std::process::id(),
            TEST_REPORT_ID.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let link = root.join("resolv.conf");
        let first = root.join("first");
        let second = root.join("second");
        assert_eq!(resolver_target(&link), Err(Failure::LinkUnavailable));
        symlink(&first, &link).unwrap();
        assert_eq!(resolver_target(&link), Err(Failure::TargetUnavailable));
        fs::write(&first, RESOLVER_SOURCE_CONTENTS).unwrap();
        assert_eq!(resolver_target(&root), Err(Failure::TargetNotRegularFile));
        assert_eq!(
            reviewed_resolver_path(&link, &[&second]),
            Err(Failure::TargetNotReviewed)
        );
        let reviewed = reviewed_resolver_path(&link, &[&first, &second]).unwrap();
        assert_eq!(reviewed, first);
        assert_eq!(verify_live_resolver_target(&link, &reviewed), Ok(()));

        fs::hard_link(&first, &second).unwrap();
        let pending_link = root.join("new-link");
        symlink(&second, &pending_link).unwrap();
        fs::rename(pending_link, &link).unwrap();
        assert_eq!(
            resolver_mount_identity(&first, &second),
            ResolverMount::Mounted
        );
        for _ in 0..2 {
            let failed = verify_live_resolver_target(&link, &reviewed).unwrap_err();
            assert_eq!(failed, Failure::TargetChanged);
            assert_eq!(
                DnsMediationError::from(failed).code,
                "unsupported_resolver_layout"
            );
        }

        // A direct file is accepted only at its canonical path, and cannot be
        // replaced with a symlink even if it points to the very same inode.
        let direct = reviewed_resolver_path(&first, &[]).unwrap();
        assert_eq!(direct, first);
        assert_eq!(verify_live_resolver_target(&first, &direct), Ok(()));
        let alias = root.join("dir-symlink");
        symlink(&root, &alias).unwrap();
        assert_eq!(
            reviewed_resolver_path(&alias.join("first"), &[&first]),
            Err(Failure::TargetNotReviewed)
        );
        fs::remove_file(&first).unwrap();
        symlink(&second, &first).unwrap();
        assert_eq!(
            verify_live_resolver_target(&first, &direct),
            Err(Failure::TargetChanged)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn repeated_live_resolver_drift_checks_do_not_write_startup_diagnostics_to_stderr() {
        // Isolate stderr from the other parallel tests.
        let drift_test =
            "live_resolver_must_reach_the_reviewed_path_even_when_backing_identity_matches";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([drift_test, "--nocapture"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn resolver_layout_checks_regular_target_owner_and_permissions() {
        use ResolverLayoutFailure as Failure;
        for (uid, gid, mode) in [(991, 992, 0o644), (0, 0, 0o640), (1201, 1202, 0o444)] {
            let resolver = if uid == 0 { (991, 992) } else { (uid, gid) };
            assert_eq!(
                validate_resolver_target_metadata(true, (uid, gid), mode, resolver),
                Ok(())
            );
        }
        for (regular, uid, gid, mode, reason) in [
            (false, 991, 992, 0o644, Failure::TargetNotRegularFile),
            (true, 1000, 992, 0o644, Failure::TargetOwnerNotReviewed),
            (true, 991, 1000, 0o644, Failure::TargetOwnerNotReviewed),
            (true, 991, 992, 0o666, Failure::TargetPermissionsUnsafe),
            (true, 991, 992, 0o244, Failure::TargetPermissionsUnsafe),
        ] {
            assert_eq!(
                validate_resolver_target_metadata(regular, (uid, gid), mode, (991, 992)),
                Err(reason)
            );
        }
    }

    #[test]
    fn direct_resolver_file_accepts_only_root_ownership() {
        let root = (0, 0);
        assert_eq!(
            validate_resolver_target_metadata(true, root, 0o644, root),
            Ok(())
        );
        for owner in [(991, 0), (0, 992), (991, 992)] {
            assert_eq!(
                validate_resolver_target_metadata(true, owner, 0o644, root),
                Err(ResolverLayoutFailure::TargetOwnerNotReviewed)
            );
        }
    }

    #[test]
    fn unsupported_resolver_layout_reports_only_the_failed_check_at_startup() {
        let mut journal = Vec::new();
        let error = DnsMediationError::from(ResolverLayoutFailure::TargetChanged);
        assert_eq!(error.code, "unsupported_resolver_layout");
        error.write_resolver_startup_diagnostic(&mut journal);
        assert_eq!(
            serde_json::from_slice::<Value>(&journal).unwrap(),
            serde_json::json!({"fence_resolver_layout": {"reason": "target_changed"}}),
        );
        assert_eq!(journal.iter().filter(|&&byte| byte == b'\n').count(), 1);

        journal.clear();
        DnsMediationError::new("lockdown_command_timeout", "private host details")
            .write_resolver_startup_diagnostic(&mut journal);
        assert!(journal.is_empty());
    }

    #[test]
    fn resolver_service_identity_requires_exactly_one_active_process() {
        assert_eq!(reviewed_resolver_service_pid("MainPID=123\n"), Some(123));
        for unsupported in [
            "MainPID=0\n",
            "MainPID=nope\n",
            "User=systemd-resolve\n",
            "MainPID=123\nMainPID=456\n",
            "MainPID=123\nUnexpected=true\n",
        ] {
            assert!(reviewed_resolver_service_pid(unsupported).is_none());
        }
    }

    #[test]
    fn retains_dns_observation_report_write_failures_for_resident_checks() {
        let root = Path::new("target/tmp/dns-mediator-report-write-failure");
        let _ = fs::remove_dir_all(root);
        let recorder = ObservationRecorder {
            cloud: Cloud::Azure,
            hosted_egress_active: false,
            local_name: String::new(),
            state: Arc::new(Mutex::new(ObservationState::default())),
            cname_authorizations: Arc::new(Mutex::new(CnameAuthorizationState::default())),
            report_write_failed: Arc::new(AtomicBool::new(false)),
            resident_health: Arc::new(Mutex::new(initial_resident_health(Mode::Audit, true))),
            shutdown: Arc::new(AtomicBool::new(false)),
            report_path: root.join("missing/report.json"),
            scope: DnsEvidenceScope::ProtectedHostAudit,
            hostname_policy: test_hostname_policy(false),
            materializations: None,
            trusted_runner_worker: None,
        };
        recorder.record_query("pipelines.actions.githubusercontent.com", 1, true, None);
        assert!(recorder.take_report_write_failure());
        assert!(!recorder.take_report_write_failure());
    }

    #[test]
    fn resident_worker_supervisor_requires_all_workers_and_reports_fatal_exit() {
        let (sender, receiver) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
        let mut supervisor = ResidentWorkerSupervisor::new(receiver, Mode::Block, true);
        for worker in REQUIRED_RESIDENT_WORKERS {
            sender.send(ResidentWorkerEvent::Started(worker)).unwrap();
        }
        supervisor.wait_for_startup().unwrap();
        assert!(supervisor.all_healthy());
        assert!(
            supervisor
                .worker_health()
                .iter()
                .all(|worker| worker.status == "running")
        );

        sender
            .send(ResidentWorkerEvent::Fatal {
                worker: "host_udp_dns",
                code: "dns_udp_listener_failed",
                message: "required resident DNS worker encountered a fatal listener failure",
            })
            .unwrap();
        let failures = supervisor.drain_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].worker, "host_udp_dns");
        assert_eq!(failures[0].code, "dns_udp_listener_failed");
        assert!(!supervisor.all_healthy());
    }

    #[test]
    fn host_only_worker_supervision_omits_only_container_dns_workers() {
        let (sender, receiver) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
        let mut supervisor = ResidentWorkerSupervisor::new(receiver, Mode::Block, false);
        let required = [
            verification::WORKER,
            "host_tcp_dns",
            "host_udp_dns",
            UDP_FORWARDERS[0],
            UDP_FORWARDERS[1],
            HOSTNAME_REFRESH_WORKER,
            ATTRIBUTION_WORKER_NAME,
        ];
        for worker in required {
            sender.send(ResidentWorkerEvent::Started(worker)).unwrap();
        }
        supervisor.wait_for_startup().unwrap();
        assert!(supervisor.all_healthy());
        assert_eq!(
            supervisor
                .worker_health()
                .iter()
                .map(|worker| worker.name)
                .collect::<Vec<_>>(),
            required
        );
        assert!(
            initial_resident_health(Mode::Block, false)
                .workers
                .iter()
                .all(|worker| !worker.name.starts_with("docker_"))
        );
    }

    #[test]
    fn resident_worker_supervisor_reports_channel_disconnect_once() {
        let (sender, receiver) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
        let mut supervisor = ResidentWorkerSupervisor::new(receiver, Mode::Block, true);
        for worker in REQUIRED_RESIDENT_WORKERS {
            sender.send(ResidentWorkerEvent::Started(worker)).unwrap();
        }
        supervisor.wait_for_startup().unwrap();
        drop(sender);
        let failures = supervisor.drain_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].code, "resident_worker_channel_disconnected");
        assert!(supervisor.drain_failures().is_empty());
    }

    #[test]
    fn supervised_worker_converts_panics_and_unexpected_exits_to_fatal_events() {
        for panic_worker in [false, true] {
            let stop = Arc::new(AtomicBool::new(false));
            let (sender, receiver) = mpsc::sync_channel(RESIDENT_EVENT_CHANNEL_CAPACITY);
            let mut supervisor = ResidentWorkerSupervisor::new(receiver, Mode::Block, true);
            let worker = if panic_worker {
                ATTRIBUTION_WORKER_NAME
            } else {
                "host_udp_dns"
            };
            let handle = spawn_supervised_worker(
                worker,
                Arc::clone(&stop),
                sender,
                move |_| -> Result<(), DnsMediationError> {
                    if panic_worker {
                        panic!("bounded test panic");
                    }
                    Ok(())
                },
            )
            .unwrap();
            let error = supervisor.wait_for_startup().unwrap_err();
            handle.join().unwrap();
            assert_eq!(
                error.code,
                if panic_worker {
                    "resident_worker_panicked"
                } else {
                    "resident_worker_exited"
                }
            );
        }
    }

    #[test]
    fn resident_verification_sequence_and_timestamp_are_bounded() {
        let mut health = initial_resident_health(Mode::Block, true);
        health.verification_sequence = u64::MAX;
        let workers = health
            .workers
            .iter()
            .map(|worker| ResidentWorkerHealth {
                name: worker.name,
                status: "running",
            })
            .collect();
        advance_resident_health(&mut health, workers, u64::MAX);
        assert_eq!(health.status, "healthy");
        assert_eq!(health.verification_sequence, u64::MAX);
        assert_eq!(
            health.last_successful_verification_unix_milliseconds,
            u64::MAX
        );
        assert!(
            health
                .workers
                .iter()
                .all(|worker| worker.status == "running")
        );
    }
}
