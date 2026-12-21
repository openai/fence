#[cfg(test)]
use crate::hosted_runner::ACPI_PATH;
use crate::hosted_runner::{
    AcceptedLocalControlInventoryV2, AcceptedLocalControlOwnerV2, AcceptedSocketV2, SERVICES,
    Service, UNIX_NAME_HASH_SCHEMA_V1, ubuntu26,
};
use crate::trusted_executable::TrustedExecutableSet;
use netlink_sys::{Socket, SocketAddr, constants::NETLINK_SOCK_DIAG};
#[cfg(test)]
use serde::Deserialize;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::{Display, Formatter};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

mod additional;
pub(crate) use additional::AdditionalSockets;
mod docker;
mod hosted_pair;
mod hosted_udp;
mod manager_binding;
mod tcp_mismatch;
use tcp_mismatch::{Mismatch as TcpMismatch, Reason as ExecutableFailure};

pub const MAX_PROCESSES: usize = 2_048;
pub const MAX_FILE_DESCRIPTORS_PER_PROCESS: usize = 2_048;
pub const MAX_TOTAL_FILE_DESCRIPTORS: usize = 32_768;
pub const MAX_OWNERS_PER_SOCKET: usize = 4;
// The runner must prove access before we know which listeners to retain.
pub const MAX_FILESYSTEM_PROBES: usize = 128;
pub const MAX_UNIX_LISTENERS: usize = 40;
pub const MAX_TCP_LISTENERS: usize = 40;
pub const MAX_CONTAINER_PROCESSES: usize = 16;
pub const STABILITY_ATTEMPTS: u32 = 3;
pub const STABILITY_INTERVAL_MILLISECONDS: u64 = 50;
pub const OBSERVATION_TIMEOUT: Duration = Duration::from_secs(5);
pub const SOCKET_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

const MAX_LISTENER_TABLE_BYTES: usize = 1024 * 1024;
const MAX_PROCESS_FILE_BYTES: u64 = 4_096;
const UNIX_LISTEN_FLAG: u64 = 0x0001_0000;
const UNIX_STREAM: u64 = 1;
const UNIX_SEQPACKET: u64 = 5;
// Linux UAPI: linux/sock_diag.h and linux/inet_diag.h.
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const TCP_LISTEN_STATE: u8 = 0x0a;
const MAX_TCP_DIAG_DATAGRAM_BYTES: usize = 32 * 1024;
// Includes non-root listeners: a root process can hold a non-root socket.
const MAX_TCP_DIAG_ROWS: usize = 4096;
// Each family dump uses a new socket with exactly one request.
const TCP_DIAG_SEQUENCE: u32 = 1;
const UNREVIEWED_EXECUTABLE_PATH: &str = "unreviewed_executable_path";
const UNREVIEWED_CGROUP: &str = "unreviewed_cgroup";

fn snapd_socket(digest: &str) -> bool {
    SERVICES.sockets.snapd.contains(&digest)
}

fn activation_socket(digest: &str) -> bool {
    digest == SERVICES.sockets.uuidd || snapd_socket(digest)
}

fn reviewed_executable_paths() -> [&'static str; 9] {
    let common = &SERVICES.common;
    [
        common.containerd.executable,
        common.dbus.executable,
        common.dockerd.executable,
        common.systemd.executable,
        common.journald.executable,
        common.networkd.executable,
        common.resolved.executable,
        common.udevd.executable,
        common.multipathd.executable,
    ]
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationStatus {
    Stable,
    Unstable,
    BoundsExceeded,
    Unavailable,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    WithinBounds,
    BoundsExceeded,
    Unavailable,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundReason {
    ContainerProcesses,
    FdsPerProcess,
    FilesystemProbes,
    Processes,
    SocketOwners,
    TcpListeners,
    TotalFds,
    UnixListeners,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    CgroupIdentity,
    Ipv4Table,
    Ipv6Table,
    MalformedRows,
    Proc,
    ProcScan,
    ProcessFdReadlink,
    ProcessFdScan,
    ProcessIdentity,
    ProcessIdentityDrift,
    SocketOwnership,
    UnixReachability,
    UnixTable,
}

impl UnavailableReason {
    fn is_acquisition(self) -> bool {
        matches!(
            self,
            Self::Proc
                | Self::ProcScan
                | Self::ProcessIdentity
                | Self::ProcessIdentityDrift
                | Self::ProcessFdScan
                | Self::ProcessFdReadlink
                | Self::CgroupIdentity
                | Self::UnixTable
                | Self::Ipv4Table
                | Self::Ipv6Table
        )
    }
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InternetAddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BindClass {
    Loopback,
    OtherLocal,
    Wildcard,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(Deserialize))]
pub enum UnixSocketType {
    Seqpacket,
    Stream,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(Deserialize))]
pub enum UnixNameKind {
    Abstract,
    Filesystem,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct LocalControlOwner {
    pub uid: u32,
    pub executable_basename: String,
    pub canonical_executable: String,
    pub unified_cgroup: String,
    pub processes: u32,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct RootContainerProcess {
    pub uid: u32,
    pub executable_basename: String,
    pub canonical_executable: String,
    pub unified_cgroup: String,
    pub instances: u32,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct UnixListener {
    pub socket_type: UnixSocketType,
    pub name_kind: UnixNameKind,
    pub name_sha256: String,
    pub runner_reachable: bool,
    pub owners: Vec<LocalControlOwner>,
    pub ownership_complete: bool,
    pub instances: u32,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct TcpListener {
    pub family: InternetAddressFamily,
    pub bind_class: BindClass,
    pub port: u16,
    pub owners: Vec<LocalControlOwner>,
    pub ownership_complete: bool,
    pub instances: u32,
}

type EndpointPins = BTreeMap<PublicEndpointKey, BTreeMap<u64, BTreeSet<ProcessPin>>>;

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct LocalControlSnapshot {
    // Kept in memory only. Synthetic reference inventories have no host pins.
    #[serde(skip)]
    endpoint_pins: EndpointPins,
    #[serde(skip)]
    docker_daemon: Option<ProcessPin>,
    #[serde(skip)]
    snapd: SnapdOwner,
    #[serde(skip)]
    unverified_acpi: bool,
    #[serde(skip)]
    verified_manager_count: Option<u32>,
    #[serde(skip)]
    ubuntu26: bool,
    pub scan_status: ScanStatus,
    pub bounds_exceeded: Vec<BoundReason>,
    pub unavailable_inputs: Vec<UnavailableReason>,
    pub malformed_row_count: u64,
    pub unresolved_unix_listener_count: u64,
    pub inaccessible_root_filesystem_listener_count: u64,
    pub reachability_complete: bool,
    pub ownership_complete: bool,
    pub root_container_processes: Vec<RootContainerProcess>,
    pub unix_listeners: Vec<UnixListener>,
    pub tcp_listeners: Vec<TcpListener>,
}

pub(crate) fn requires_block_seal(digest: &str, ubuntu26: bool) -> bool {
    digest == SERVICES.sockets.acpid
        || ubuntu26
            && ubuntu26::CONTROL_SOCKETS
                .iter()
                .any(|entry| entry.name_sha256 == digest && entry.requires_block_seal())
}

impl LocalControlSnapshot {
    pub(crate) fn without_sealed_sockets(mut self) -> Self {
        // Preserve the ACPI and manager listener and process pins after sealing.
        self.unix_listeners
            .retain(|socket| !requires_block_seal(&socket.name_sha256, self.ubuntu26));
        self.endpoint_pins.retain(
            |key, _| !matches!(key, PublicEndpointKey::Unix(_, _, digest) if digest != SERVICES.sockets.acpid && digest != ubuntu26::MANAGER_SHA256 && requires_block_seal(digest, self.ubuntu26)),
        );
        self
    }

    pub(crate) fn without_container_controls(mut self, sockets: &[AcceptedSocketV2]) -> Self {
        self.root_container_processes.clear();
        // Systemd can hold a reachable control socket before the daemon starts.
        for socket in sockets {
            let name = unix_name_sha256(socket.path.as_bytes());
            self.unix_listeners.retain(|listener| {
                listener.name_kind != UnixNameKind::Filesystem || listener.name_sha256 != name
            });
        }
        self
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub struct LocalControlLimits {
    pub processes: usize,
    pub file_descriptors_per_process: usize,
    pub total_file_descriptors: usize,
    pub owners_per_socket: usize,
    pub unix_listeners: usize,
    pub tcp_listeners: usize,
    pub container_processes: usize,
}

impl LocalControlLimits {
    pub const fn reviewed() -> Self {
        Self {
            processes: MAX_PROCESSES,
            file_descriptors_per_process: MAX_FILE_DESCRIPTORS_PER_PROCESS,
            total_file_descriptors: MAX_TOTAL_FILE_DESCRIPTORS,
            owners_per_socket: MAX_OWNERS_PER_SOCKET,
            unix_listeners: MAX_UNIX_LISTENERS,
            tcp_listeners: MAX_TCP_LISTENERS,
            container_processes: MAX_CONTAINER_PROCESSES,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct LocalControlObservation {
    pub status: ObservationStatus,
    pub stable: bool,
    pub attempts: u32,
    pub interval_milliseconds: u64,
    pub limits: LocalControlLimits,
    pub snapshot: LocalControlSnapshot,
    #[serde(skip)]
    socket_probe_failure: Option<SocketProbeFailure>,
    #[serde(skip)]
    tcp_mismatch: Option<TcpMismatch>,
    #[serde(skip)]
    unix_owner: Option<tcp_mismatch::Rejection>,
    #[serde(skip)]
    unix_service: Option<additional::Diagnostic>,
    #[serde(skip)]
    hosted_guard_failure: Option<OwnershipDetail>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SocketProbeFailure {
    ProbeTimeout,
    ScanDeadline,
    Launch,
    InvalidResult,
    IdentityUnavailable,
    IdentityChanged,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub(crate) struct LocalControlScanDiagnostic {
    status: ObservationStatus,
    attempts: u32,
    unavailable_inputs: Vec<UnavailableReason>,
    bounds_exceeded: Vec<BoundReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socket_probe_failure: Option<SocketProbeFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hosted_guard_failure: Option<OwnershipDetail>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    ownership_detail: BTreeSet<OwnershipDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_mismatch: Option<TcpMismatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unix_owner: Option<tcp_mismatch::Rejection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unix_service: Option<additional::Diagnostic>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StartupCheck {
    InitialHost,
    InitialInventory,
    SetupHost,
    ContainerDisable,
    ContainerVerification,
    PostLockdownBaseline,
    FinalReadiness,
    DockerDns,
    ContainerAvailability,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum OwnershipDetail {
    NoOwnerObserved,
    ObservedOwnershipIncomplete,
    IdentityNotReviewed,
    SnapdPinConflict,
    SnapSocketCheckFailed,
    UnixSocketCheckFailed,
    TcpSocketCheckFailed,
    ExecutableUnverified,
    CgroupUnverified,
    RetryInventoryMismatch,
    HostedAbsenceUnverified,
    HostedPairAppeared,
    HostedPairUnverified,
    HostedPairMissing,
    HostedServiceChanged,
    HostedDirectoryGuardUnverified,
    HostedFilterUnverified,
    HostedListenerMissing,
    HostedListenerTimeout,
    HostedListenerLate,
    HostedListenerUnverified,
    HostedListenerDuplicate,
    HostedListenerChanged,
}

impl LocalControlObservation {
    pub(crate) fn verify_and_record_activation(
        &self,
        baseline: &mut LocalControlSnapshot,
    ) -> Result<(), LocalControlVerificationError> {
        verify_local_control_observation(baseline, self)?;
        // Only an observed idle interval can release the previous daemon pin.
        // Listener inodes, PID 1, and all other baseline evidence stay pinned.
        baseline.snapd.clone_from(&self.snapshot.snapd);
        Ok(())
    }

    pub(crate) fn diagnostic(&self) -> LocalControlScanDiagnostic {
        self.scan_diagnostic(Some(MissingOwnerRetry::Never), None)
    }

    fn scan_diagnostic(
        &self,
        retry: Option<MissingOwnerRetry<'_>>,
        hosted: Option<OwnershipDetail>,
    ) -> LocalControlScanDiagnostic {
        let inputs = &self.snapshot.unavailable_inputs;
        let ownership_failed = matches!(
            self.status,
            ObservationStatus::Unavailable | ObservationStatus::Unstable
        ) && inputs.contains(&UnavailableReason::SocketOwnership);
        let mut details = BTreeSet::new();
        if let Some(retry) = retry
            && self.status == ObservationStatus::Unavailable
            && inputs == &[UnavailableReason::SocketOwnership]
            && self.snapshot.bounds_exceeded.is_empty()
        {
            details = ownership_detail(&self.snapshot, retry);
            details.extend(hosted);
        }
        let rejected = |kind| {
            details.contains(&kind)
                && details.contains(&OwnershipDetail::ExecutableUnverified)
                && details.contains(&OwnershipDetail::ObservedOwnershipIncomplete)
        };
        LocalControlScanDiagnostic {
            status: self.status,
            attempts: self.attempts,
            unavailable_inputs: inputs.clone(),
            bounds_exceeded: self.snapshot.bounds_exceeded.clone(),
            socket_probe_failure: self.socket_probe_failure.filter(|_| {
                ownership_failed && inputs.contains(&UnavailableReason::UnixReachability)
            }),
            hosted_guard_failure: self.hosted_guard_failure.filter(|_| ownership_failed),
            tcp_mismatch: self
                .tcp_mismatch
                .filter(|_| rejected(OwnershipDetail::TcpSocketCheckFailed)),
            unix_owner: self.unix_owner.filter(|_| {
                rejected(OwnershipDetail::UnixSocketCheckFailed)
                    || rejected(OwnershipDetail::SnapSocketCheckFailed)
            }),
            unix_service: self.unix_service.filter(|_| {
                self.unix_owner.is_some() && rejected(OwnershipDetail::UnixSocketCheckFailed)
            }),
            ownership_detail: details,
        }
    }

    pub(crate) fn verify_resident_baseline(
        &self,
        baseline: &mut LocalControlSnapshot,
        first_failed_scan: &mut Option<LocalControlScanDiagnostic>,
    ) -> Result<(), LocalControlVerificationError> {
        self.verify_and_record_activation(baseline)
            .inspect_err(|_| {
                first_failed_scan.get_or_insert_with(|| self.diagnostic());
            })
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum FilesystemSocketAccess {
    Reachable { owner_uid: u32 },
    Unreachable { owner_uid: u32 },
    Absent,
    Unavailable,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum FilesystemSocketIdentity {
    Present { owner_uid: u32 },
    Absent,
    Unavailable,
}

pub(crate) trait UnixSocketAccess {
    fn identity(&self, path: &OsStr) -> FilesystemSocketIdentity;

    fn inspect_batch(
        &self,
        paths: &[(&OsStr, FilesystemSocketIdentity)],
    ) -> Vec<FilesystemSocketAccess>;

    fn tracks_additional(&self, _name: &str) -> bool {
        false
    }

    fn reset_probe_failure(&self) {}

    fn first_probe_failure(&self) -> Option<SocketProbeFailure> {
        None
    }
}

pub trait CurrentFenceOwner {
    fn owns_process(
        &self,
        pid: u32,
        start_time_ticks: u64,
        executable_device: u64,
        executable_inode: u64,
    ) -> bool;
}

#[derive(Debug, Default)]
pub struct NoCurrentFenceOwner;

impl CurrentFenceOwner for NoCurrentFenceOwner {
    fn owns_process(
        &self,
        _pid: u32,
        _start_time_ticks: u64,
        _executable_device: u64,
        _executable_inode: u64,
    ) -> bool {
        false
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PinnedCurrentFenceOwner {
    pin: ProcessPin,
}

impl PinnedCurrentFenceOwner {
    pub fn capture(proc_root: &Path) -> Result<Self, LocalControlVerificationError> {
        let pid = std::process::id();
        let process_root = proc_root.join(pid.to_string());
        let (before, _) = observe_process(&process_root, false, 0).map_err(|_| {
            verification_error(
                LocalControlVerificationErrorKind::Unavailable,
                "local_control_current_process_unavailable",
                "current Fence process identity could not be pinned",
            )
        })?;
        let (after, _) = observe_process(&process_root, false, 0).map_err(|_| {
            verification_error(
                LocalControlVerificationErrorKind::Unavailable,
                "local_control_current_process_unavailable",
                "current Fence process identity could not be pinned",
            )
        })?;
        if before != after {
            return Err(verification_error(
                LocalControlVerificationErrorKind::Unavailable,
                "local_control_current_process_unavailable",
                "current Fence process identity could not be pinned",
            ));
        }
        Ok(Self {
            pin: before.pin(pid),
        })
    }
}

impl CurrentFenceOwner for PinnedCurrentFenceOwner {
    fn owns_process(
        &self,
        pid: u32,
        start_time_ticks: u64,
        executable_device: u64,
        executable_inode: u64,
    ) -> bool {
        self.pin
            == (ProcessPin {
                pid,
                start_time_ticks,
                executable_device,
                executable_inode,
            })
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum LocalControlDriftKind {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum LocalControlVerificationErrorKind {
    InvalidAcceptedFingerprint,
    Unstable,
    BoundsExceeded,
    Unavailable,
    Incomplete,
    Drift(LocalControlDriftKind),
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct LocalControlVerificationError {
    pub kind: LocalControlVerificationErrorKind,
    pub code: &'static str,
    pub message: &'static str,
}

impl Display for LocalControlVerificationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}

impl std::error::Error for LocalControlVerificationError {}

pub fn verify_local_control_observation(
    accepted: &LocalControlSnapshot,
    observed: &LocalControlObservation,
) -> Result<(), LocalControlVerificationError> {
    verify_complete_local_control_observation(observed)?;
    compare_local_control_snapshots(accepted, &observed.snapshot)
}

fn verify_complete_local_control_observation(
    observed: &LocalControlObservation,
) -> Result<(), LocalControlVerificationError> {
    if !observed.stable || observed.status == ObservationStatus::Unstable {
        return Err(verification_error(
            LocalControlVerificationErrorKind::Unstable,
            "local_control_inventory_unstable",
            "local control inventory did not stabilize",
        ));
    }
    if observed.status == ObservationStatus::BoundsExceeded
        || observed.snapshot.scan_status == ScanStatus::BoundsExceeded
        || !observed.snapshot.bounds_exceeded.is_empty()
    {
        return Err(verification_error(
            LocalControlVerificationErrorKind::BoundsExceeded,
            "local_control_inventory_bounds_exceeded",
            "local control inventory exceeded a fixed bound",
        ));
    }
    if observed.status == ObservationStatus::Unavailable
        || observed.snapshot.scan_status == ScanStatus::Unavailable
        || !observed.snapshot.unavailable_inputs.is_empty()
    {
        return Err(verification_error(
            LocalControlVerificationErrorKind::Unavailable,
            "local_control_inventory_unavailable",
            "local control inventory acquisition was unavailable",
        ));
    }
    if !observed.snapshot.reachability_complete || !observed.snapshot.ownership_complete {
        return Err(verification_error(
            LocalControlVerificationErrorKind::Incomplete,
            "local_control_inventory_incomplete",
            "local control inventory was incomplete",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub fn verify_no_additive_local_control_observation(
    accepted_inventory: &AcceptedLocalControlInventoryV2,
    observed: &LocalControlObservation,
) -> Result<(), LocalControlVerificationError> {
    let accepted = accepted_local_control_snapshot(accepted_inventory)?;
    verify_no_additive_local_control_since(accepted_inventory, &accepted, observed)
}

pub(crate) fn verify_no_additive_local_control_since(
    accepted_inventory: &AcceptedLocalControlInventoryV2,
    accepted: &LocalControlSnapshot,
    observed: &LocalControlObservation,
) -> Result<(), LocalControlVerificationError> {
    verify_reviewed_local_control_snapshot(
        accepted,
        observed,
        Some(StartupCheck::PostLockdownBaseline),
    )?;
    if !lockdown_removals_match(
        accepted_inventory,
        accepted,
        &observed.snapshot,
        Owners::Required,
    ) {
        return Err(verification_error(
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Removed),
            "local_control_inventory_unreviewed_reduction",
            "local control inventory lost a non-container endpoint or owner",
        ));
    }
    Ok(())
}

fn lockdown_removals_match(
    accepted_inventory: &AcceptedLocalControlInventoryV2,
    accepted: &LocalControlSnapshot,
    snapshot: &LocalControlSnapshot,
    owners: Owners,
) -> bool {
    if !owners.pins_match(accepted, snapshot) {
        return false;
    }
    let reviewed_containers = &accepted.root_container_processes;
    let mut accepted_unix_projection =
        non_container_unix_projection(&accepted.unix_listeners, reviewed_containers);
    accepted_unix_projection.retain(|listener| {
        let removable = accepted_inventory.standard_lockdown_removable_unix_listener_name_sha256
            == listener.name_sha256.as_str();
        let remains = snapshot
            .unix_listeners
            .iter()
            .any(|observed| same_unix_key(listener, observed));
        let reviewed_container_owner_remains = accepted
            .unix_listeners
            .iter()
            .find(|accepted| same_unix_key(listener, accepted))
            .is_some_and(|accepted| {
                accepted.owners.iter().any(|owner| {
                    is_reviewed_container_owner(owner, &snapshot.root_container_processes)
                })
            });
        !removable || remains || reviewed_container_owner_remains
    });
    owners.tcp_match(
        &non_container_tcp_projection(&accepted.tcp_listeners, reviewed_containers),
        &non_container_tcp_projection(&snapshot.tcp_listeners, reviewed_containers),
    ) && owners.unix_match(
        &accepted_unix_projection,
        &non_container_unix_projection(&snapshot.unix_listeners, reviewed_containers),
    )
}

#[cfg(test)]
pub(crate) fn verify_reviewed_local_control_observation(
    accepted_inventory: &AcceptedLocalControlInventoryV2,
    observed: &LocalControlObservation,
) -> Result<(), LocalControlVerificationError> {
    let accepted = accepted_local_control_snapshot(accepted_inventory)?;
    verify_reviewed_local_control_snapshot(&accepted, observed, None)
}

pub(crate) fn verify_reviewed_local_control_snapshot(
    accepted: &LocalControlSnapshot,
    observed: &LocalControlObservation,
    startup_check: Option<StartupCheck>,
) -> Result<(), LocalControlVerificationError> {
    verify_complete_local_control_observation(observed)?;
    if !reviewed_inventory_subset(accepted, &observed.snapshot, Owners::Required) {
        if let Some(check) = startup_check {
            report_drift(inventory_drift_diagnostic(
                check,
                accepted,
                &observed.snapshot,
            ));
        }
        return Err(verification_error(
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added),
            "local_control_inventory_additive_drift",
            "runner exposes an unreviewed privileged service, endpoint, or owner",
        ));
    }
    Ok(())
}

fn reviewed_inventory_subset(
    accepted: &LocalControlSnapshot,
    observed: &LocalControlSnapshot,
    owners: Owners,
) -> bool {
    root_container_processes_are_subset(
        &observed.root_container_processes,
        &accepted.root_container_processes,
    ) && tcp_listeners_are_subset(&observed.tcp_listeners, &accepted.tcp_listeners, owners)
        && unix_listeners_are_subset(
            &observed.unix_listeners,
            &accepted.unix_listeners,
            owners,
            accepted.ubuntu26,
            observed.verified_manager_count,
        )
}

fn non_container_tcp_projection(
    listeners: &[TcpListener],
    reviewed_containers: &[RootContainerProcess],
) -> Vec<TcpListener> {
    listeners
        .iter()
        .cloned()
        .map(|mut projected| {
            projected
                .owners
                .retain(|owner| !is_reviewed_container_owner(owner, reviewed_containers));
            projected
        })
        .collect()
}

fn non_container_unix_projection(
    listeners: &[UnixListener],
    reviewed_containers: &[RootContainerProcess],
) -> Vec<UnixListener> {
    listeners
        .iter()
        .cloned()
        .map(|mut projected| {
            projected
                .owners
                .retain(|owner| !is_reviewed_container_owner(owner, reviewed_containers));
            projected
        })
        .collect()
}

fn is_reviewed_container_owner(
    owner: &LocalControlOwner,
    reviewed_containers: &[RootContainerProcess],
) -> bool {
    reviewed_containers.iter().any(|container| {
        owner.uid == container.uid
            && owner.executable_basename == container.executable_basename
            && owner.canonical_executable == container.canonical_executable
            && owner.unified_cgroup == container.unified_cgroup
    })
}

fn root_container_processes_are_subset(
    observed: &[RootContainerProcess],
    accepted: &[RootContainerProcess],
) -> bool {
    if contains_duplicate_root_container_key(accepted)
        || contains_duplicate_root_container_key(observed)
        || observed.iter().any(|item| {
            item.instances == 0
                || !accepted
                    .iter()
                    .any(|expected| reviewed_root_container_matches(item, expected))
        })
    {
        return false;
    }

    observed
        .iter()
        .map(|item| u64::from(item.instances))
        .sum::<u64>()
        <= MAX_CONTAINER_PROCESSES as u64
}

fn tcp_listeners_are_subset(
    observed: &[TcpListener],
    accepted: &[TcpListener],
    owners: Owners,
) -> bool {
    if contains_duplicate_tcp_key(accepted)
        || contains_duplicate_tcp_key(observed)
        || observed.iter().any(|item| {
            item.instances == 0
                || !accepted.iter().any(|expected| {
                    same_tcp_key(item, expected)
                        && if expected
                            .owners
                            .iter()
                            .any(|owner| owner.canonical_executable == SERVICES.sshd.executable)
                        {
                            item.instances == 1
                                && owners.match_exact(
                                    item.ownership_complete,
                                    &item.owners,
                                    &expected.owners,
                                )
                        } else {
                            owners.match_subset(
                                item.ownership_complete,
                                &item.owners,
                                &expected.owners,
                            )
                        }
                })
        })
    {
        return false;
    }

    observed
        .iter()
        .map(|item| u64::from(item.instances))
        .sum::<u64>()
        <= MAX_TCP_LISTENERS as u64
}

fn unix_listeners_are_subset(
    observed: &[UnixListener],
    accepted: &[UnixListener],
    owners: Owners,
    ubuntu26: bool,
    verified_manager_count: Option<u32>,
) -> bool {
    if contains_duplicate_unix_key(accepted)
        || contains_duplicate_unix_key(observed)
        || observed.iter().any(|item| {
            item.instances == 0
                || !item.runner_reachable
                || !accepted.iter().any(|expected| {
                    same_unix_key(item, expected)
                        && if expected.name_sha256 == SERVICES.sockets.acpid {
                            reviewed_acpi_listener(item)
                        } else if activation_socket(&expected.name_sha256) {
                            item.instances == 1
                                && (owners.missing(item.ownership_complete, &item.owners)
                                    || reviewed_activation_pair(expected, item))
                        } else if exact_unix_owners(&expected.name_sha256, ubuntu26) {
                            (item.instances == 1
                                || (ubuntu26
                                    && item.name_sha256 == ubuntu26::MANAGER_SHA256
                                    && verified_manager_count == Some(item.instances)))
                                && owners.match_exact(
                                    item.ownership_complete,
                                    &item.owners,
                                    &expected.owners,
                                )
                        } else {
                            owners.match_subset(
                                item.ownership_complete,
                                &item.owners,
                                &expected.owners,
                            )
                        }
                })
        })
    {
        return false;
    }

    observed
        .iter()
        .map(|item| u64::from(item.instances))
        .sum::<u64>()
        <= MAX_UNIX_LISTENERS as u64
}

fn exact_unix_owners(digest: &str, ubuntu26: bool) -> bool {
    (ubuntu26 && digest == crate::hosted_runner::SYSTEM_BUS_NAME_SHA256)
        || ubuntu26::CONTROL_SOCKETS
            .iter()
            .any(|entry| entry.name_sha256 == digest)
}

pub(crate) fn reviewed_acpi_listener(listener: &UnixListener) -> bool {
    listener.name_sha256 == SERVICES.sockets.acpid
        && listener.name_kind == UnixNameKind::Filesystem
        && listener.socket_type == UnixSocketType::Stream
        && listener.instances == 1
        && listener.ownership_complete
        && listener.owners.len() == 2
        && listener
            .owners
            .iter()
            .any(|o| exact_root_service(o, SERVICES.common.systemd))
        && listener
            .owners
            .iter()
            .any(|o| exact_root_service(o, SERVICES.acpid))
}

// systemd keeps the original stream after activation. The two root identities
// for snapd sort differently from the non-root uuidd owner.
fn reviewed_activation_listener(listener: &UnixListener) -> bool {
    if !activation_socket(&listener.name_sha256)
        || listener.socket_type != UnixSocketType::Stream
        || listener.name_kind != UnixNameKind::Filesystem
        || listener.instances != 1
        || !listener.runner_reachable
        || !listener.ownership_complete
    {
        return false;
    }
    let manager = |o: &LocalControlOwner| exact_root_service(o, SERVICES.common.systemd);
    let service = |o: &LocalControlOwner| {
        if listener.name_sha256 == SERVICES.sockets.uuidd {
            (1..1000).contains(&o.uid) && exact_service(o, SERVICES.uuidd)
        } else {
            exact_root_service(o, SERVICES.snapd)
        }
    };
    match &listener.owners[..] {
        [owner] => manager(owner),
        [a, b] => manager(a) && service(b) || manager(b) && service(a),
        _ => false,
    }
}

// An active daemon may become idle, but cannot silently change identities while active.
fn reviewed_activation_pair(before: &UnixListener, after: &UnixListener) -> bool {
    same_unix_key(before, after)
        && (before.owners == after.owners || before.owners.len() != after.owners.len())
        && reviewed_activation_listener(before)
        && reviewed_activation_listener(after)
}

#[derive(Clone, Copy)]
enum Owners {
    Required,
    ForRetryOnly,
}

impl Owners {
    fn pins_match(self, before: &LocalControlSnapshot, after: &LocalControlSnapshot) -> bool {
        if !before.snapd.permits(&after.snapd)
            || before.verified_manager_count != after.verified_manager_count
        {
            return false;
        }
        let expected = &before.endpoint_pins;
        let observed = &after.endpoint_pins;
        if expected == observed {
            return true;
        }
        // Startup may retry a wholly ownerless listener, but its kernel socket must
        // still be the same. Every other listener keeps its exact process pins.
        matches!(self, Self::ForRetryOnly)
            && expected.keys().eq(observed.keys())
            && expected.iter().all(|(key, sockets)| {
                let current = &observed[key];
                sockets == current
                    || sockets.keys().eq(current.keys()) && current.values().all(BTreeSet::is_empty)
            })
    }

    fn missing(self, complete: bool, owners: &[LocalControlOwner]) -> bool {
        matches!(self, Self::ForRetryOnly) && !complete && owners.is_empty()
    }

    fn match_exact(
        self,
        complete: bool,
        observed: &[LocalControlOwner],
        expected: &[LocalControlOwner],
    ) -> bool {
        self.missing(complete, observed)
            || complete
                && !expected.is_empty()
                && observed.len() == expected.len()
                && expected.iter().all(|owner| observed.contains(owner))
    }

    fn match_subset(
        self,
        complete: bool,
        observed: &[LocalControlOwner],
        expected: &[LocalControlOwner],
    ) -> bool {
        self.missing(complete, observed)
            || complete && !observed.is_empty() && owners_are_subset(observed, expected)
    }

    fn tcp_match(self, accepted: &[TcpListener], observed: &[TcpListener]) -> bool {
        accepted.len() == observed.len()
            && accepted.iter().zip(observed).all(|(a, b)| {
                a == b
                    || self.missing(b.ownership_complete, &b.owners)
                        && same_tcp_key(a, b)
                        && a.instances == b.instances
            })
    }

    fn unix_match(self, accepted: &[UnixListener], observed: &[UnixListener]) -> bool {
        accepted.len() == observed.len()
            && accepted.iter().zip(observed).all(|(a, b)| {
                a == b
                    || reviewed_activation_pair(a, b)
                    || self.missing(b.ownership_complete, &b.owners)
                        && same_unix_key(a, b)
                        && a.runner_reachable == b.runner_reachable
                        && a.instances == b.instances
            })
    }
}

fn owners_are_subset(observed: &[LocalControlOwner], accepted: &[LocalControlOwner]) -> bool {
    if contains_duplicate_owner_key(accepted)
        || contains_duplicate_owner_key(observed)
        || observed.iter().any(|item| {
            item.processes == 0
                || !accepted
                    .iter()
                    .any(|expected| reviewed_owner_matches(item, expected))
        })
    {
        return false;
    }

    observed
        .iter()
        .map(|item| u64::from(item.processes))
        .sum::<u64>()
        <= MAX_PROCESSES as u64
}

fn reviewed_root_container_matches(
    observed: &RootContainerProcess,
    accepted: &RootContainerProcess,
) -> bool {
    observed.uid == accepted.uid
        && observed.executable_basename == accepted.executable_basename
        && observed.canonical_executable == accepted.canonical_executable
        && reviewed_cgroup(&observed.unified_cgroup)
        && reviewed_cgroup(&accepted.unified_cgroup)
}

fn reviewed_owner_matches(observed: &LocalControlOwner, accepted: &LocalControlOwner) -> bool {
    observed.uid == accepted.uid
        && observed.executable_basename == accepted.executable_basename
        && observed.canonical_executable == accepted.canonical_executable
        && reviewed_cgroup(&observed.unified_cgroup)
        && reviewed_cgroup(&accepted.unified_cgroup)
}

fn contains_duplicate_root_container_key(items: &[RootContainerProcess]) -> bool {
    items.iter().enumerate().any(|(index, item)| {
        items[..index]
            .iter()
            .any(|other| same_root_container_key(item, other))
    })
}

fn same_root_container_key(left: &RootContainerProcess, right: &RootContainerProcess) -> bool {
    left.uid == right.uid
        && left.executable_basename == right.executable_basename
        && left.canonical_executable == right.canonical_executable
        && left.unified_cgroup == right.unified_cgroup
}

fn contains_duplicate_tcp_key(items: &[TcpListener]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(index, item)| items[..index].iter().any(|other| same_tcp_key(item, other)))
}

fn same_tcp_key(left: &TcpListener, right: &TcpListener) -> bool {
    left.family == right.family && left.bind_class == right.bind_class && left.port == right.port
}

fn contains_duplicate_unix_key(items: &[UnixListener]) -> bool {
    items.iter().enumerate().any(|(index, item)| {
        items[..index]
            .iter()
            .any(|other| same_unix_key(item, other))
    })
}

fn same_unix_key(left: &UnixListener, right: &UnixListener) -> bool {
    left.socket_type == right.socket_type
        && left.name_kind == right.name_kind
        && left.name_sha256 == right.name_sha256
}

fn contains_duplicate_owner_key(items: &[LocalControlOwner]) -> bool {
    items.iter().enumerate().any(|(index, item)| {
        items[..index]
            .iter()
            .any(|other| same_owner_key(item, other))
    })
}

fn same_owner_key(left: &LocalControlOwner, right: &LocalControlOwner) -> bool {
    left.uid == right.uid
        && left.executable_basename == right.executable_basename
        && left.canonical_executable == right.canonical_executable
        && left.unified_cgroup == right.unified_cgroup
}

fn standard_lockdown_removals_are_valid(
    accepted: &AcceptedLocalControlInventoryV2,
    unix_listeners: &[UnixListener],
    reviewed_containers: &[RootContainerProcess],
) -> bool {
    let name_sha256 = accepted.standard_lockdown_removable_unix_listener_name_sha256;
    if name_sha256.len() != 64
        || !name_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return false;
    }
    let mut matching = unix_listeners
        .iter()
        .filter(|listener| listener.name_sha256 == name_sha256);
    let Some(listener) = matching.next() else {
        return false;
    };
    matching.next().is_none()
        && listener.socket_type == UnixSocketType::Stream
        && listener.name_kind == UnixNameKind::Filesystem
        && listener.instances == 1
        && listener
            .owners
            .iter()
            .any(|owner| is_reviewed_container_owner(owner, reviewed_containers))
        && listener
            .owners
            .iter()
            .any(|owner| !is_reviewed_container_owner(owner, reviewed_containers))
}

pub fn accepted_local_control_snapshot(
    accepted: &AcceptedLocalControlInventoryV2,
) -> Result<LocalControlSnapshot, LocalControlVerificationError> {
    if accepted.unix_name_hash_schema != UNIX_NAME_HASH_SCHEMA_V1 {
        return Err(invalid_accepted_fingerprint());
    }
    let root_container_processes: Vec<RootContainerProcess> = accepted
        .root_container_processes
        .iter()
        .map(|process| RootContainerProcess {
            uid: process.uid,
            executable_basename: process.executable_basename.to_owned(),
            canonical_executable: process.canonical_executable.to_owned(),
            unified_cgroup: process.unified_cgroup.to_owned(),
            instances: process.instances,
        })
        .collect();
    let tcp_listeners = accepted
        .tcp_listeners
        .iter()
        .map(|listener| {
            Ok(TcpListener {
                family: parse_family(listener.family)?,
                bind_class: parse_bind_class(listener.bind_class)?,
                port: listener.port,
                owners: accepted_owners(&listener.owners),
                ownership_complete: true,
                instances: listener.instances,
            })
        })
        .collect::<Result<Vec<_>, LocalControlVerificationError>>()?;
    let unix_listeners = accepted
        .unix_listeners
        .iter()
        .map(|listener| {
            Ok(UnixListener {
                socket_type: parse_socket_type(listener.socket_type)?,
                name_kind: parse_name_kind(listener.name_kind)?,
                name_sha256: listener.name_sha256.to_owned(),
                runner_reachable: true,
                owners: accepted_owners(&listener.owners),
                ownership_complete: true,
                instances: listener.instances,
            })
        })
        .collect::<Result<Vec<_>, LocalControlVerificationError>>()?;
    if root_container_processes
        .iter()
        .any(|process: &RootContainerProcess| process.instances == 0)
        || contains_duplicate_root_container_key(&root_container_processes)
        || tcp_listeners.iter().any(|listener| {
            listener.instances == 0
                || listener.owners.is_empty()
                || listener.owners.iter().any(|owner| owner.processes == 0)
                || contains_duplicate_owner_key(&listener.owners)
        })
        || contains_duplicate_tcp_key(&tcp_listeners)
        || unix_listeners.iter().any(|listener| {
            listener.instances == 0
                || listener.owners.is_empty()
                || listener.owners.iter().any(|owner| owner.processes == 0)
                || contains_duplicate_owner_key(&listener.owners)
                || listener.name_sha256.len() != 64
                || !listener
                    .name_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        || contains_duplicate_unix_key(&unix_listeners)
        || !standard_lockdown_removals_are_valid(
            accepted,
            &unix_listeners,
            &root_container_processes,
        )
    {
        return Err(invalid_accepted_fingerprint());
    }
    Ok(LocalControlSnapshot {
        docker_daemon: None,
        ubuntu26: accepted.ubuntu26,
        endpoint_pins: BTreeMap::new(),
        snapd: SnapdOwner::Idle,
        unverified_acpi: false,
        verified_manager_count: None,
        scan_status: ScanStatus::WithinBounds,
        bounds_exceeded: Vec::new(),
        unavailable_inputs: Vec::new(),
        malformed_row_count: 0,
        unresolved_unix_listener_count: 0,
        inaccessible_root_filesystem_listener_count: 0,
        reachability_complete: true,
        ownership_complete: true,
        root_container_processes,
        unix_listeners,
        tcp_listeners,
    })
}

fn accepted_owners(owners: &[AcceptedLocalControlOwnerV2]) -> Vec<LocalControlOwner> {
    owners
        .iter()
        .map(|owner| LocalControlOwner {
            uid: owner.uid,
            executable_basename: owner.executable_basename.to_owned(),
            canonical_executable: owner.canonical_executable.to_owned(),
            unified_cgroup: owner.unified_cgroup.to_owned(),
            processes: owner.processes,
        })
        .collect()
}

fn parse_family(value: &str) -> Result<InternetAddressFamily, LocalControlVerificationError> {
    match value {
        "ipv4" => Ok(InternetAddressFamily::Ipv4),
        "ipv6" => Ok(InternetAddressFamily::Ipv6),
        _ => Err(invalid_accepted_fingerprint()),
    }
}

fn parse_bind_class(value: &str) -> Result<BindClass, LocalControlVerificationError> {
    match value {
        "wildcard" => Ok(BindClass::Wildcard),
        "loopback" => Ok(BindClass::Loopback),
        "other_local" => Ok(BindClass::OtherLocal),
        _ => Err(invalid_accepted_fingerprint()),
    }
}

fn parse_socket_type(value: &str) -> Result<UnixSocketType, LocalControlVerificationError> {
    match value {
        "stream" => Ok(UnixSocketType::Stream),
        "seqpacket" => Ok(UnixSocketType::Seqpacket),
        _ => Err(invalid_accepted_fingerprint()),
    }
}

fn parse_name_kind(value: &str) -> Result<UnixNameKind, LocalControlVerificationError> {
    match value {
        "abstract" => Ok(UnixNameKind::Abstract),
        "filesystem" => Ok(UnixNameKind::Filesystem),
        _ => Err(invalid_accepted_fingerprint()),
    }
}

fn invalid_accepted_fingerprint() -> LocalControlVerificationError {
    verification_error(
        LocalControlVerificationErrorKind::InvalidAcceptedFingerprint,
        "local_control_accepted_fingerprint_invalid",
        "accepted local control fingerprint is invalid",
    )
}

pub fn compare_local_control_snapshots(
    accepted: &LocalControlSnapshot,
    observed: &LocalControlSnapshot,
) -> Result<(), LocalControlVerificationError> {
    if local_control_snapshots_match(accepted, observed) {
        return Ok(());
    }
    let accepted_endpoints = public_endpoint_keys(accepted);
    let observed_endpoints = public_endpoint_keys(observed);
    let kind = if observed_endpoints
        .iter()
        .any(|endpoint| !accepted_endpoints.contains(endpoint))
    {
        LocalControlDriftKind::Added
    } else if accepted_endpoints
        .iter()
        .any(|endpoint| !observed_endpoints.contains(endpoint))
    {
        LocalControlDriftKind::Removed
    } else {
        LocalControlDriftKind::Changed
    };
    Err(verification_error(
        LocalControlVerificationErrorKind::Drift(kind),
        "local_control_inventory_drift",
        "local control inventory did not match the accepted fingerprint",
    ))
}

fn local_control_snapshots_match(
    accepted: &LocalControlSnapshot,
    observed: &LocalControlSnapshot,
) -> bool {
    Owners::Required.pins_match(accepted, observed)
        && accepted.scan_status == observed.scan_status
        && accepted.bounds_exceeded == observed.bounds_exceeded
        && accepted.unavailable_inputs == observed.unavailable_inputs
        && accepted.malformed_row_count == observed.malformed_row_count
        && accepted.unresolved_unix_listener_count == observed.unresolved_unix_listener_count
        && accepted.reachability_complete == observed.reachability_complete
        && accepted.ownership_complete == observed.ownership_complete
        && accepted.root_container_processes == observed.root_container_processes
        && Owners::Required.unix_match(&accepted.unix_listeners, &observed.unix_listeners)
        && accepted.tcp_listeners == observed.tcp_listeners
}

fn verification_error(
    kind: LocalControlVerificationErrorKind,
    code: &'static str,
    message: &'static str,
) -> LocalControlVerificationError {
    LocalControlVerificationError {
        kind,
        code,
        message,
    }
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
enum PublicEndpointKey {
    Container(String, String),
    Unix(UnixSocketType, UnixNameKind, String),
    Tcp(InternetAddressFamily, BindClass, u16),
}

fn public_endpoint_keys(snapshot: &LocalControlSnapshot) -> BTreeSet<PublicEndpointKey> {
    let mut keys = BTreeSet::new();
    keys.extend(snapshot.root_container_processes.iter().map(|process| {
        PublicEndpointKey::Container(
            process.executable_basename.clone(),
            process.canonical_executable.clone(),
        )
    }));
    keys.extend(snapshot.unix_listeners.iter().map(|listener| {
        PublicEndpointKey::Unix(
            listener.socket_type,
            listener.name_kind,
            listener.name_sha256.clone(),
        )
    }));
    keys.extend(snapshot.tcp_listeners.iter().map(|listener| {
        PublicEndpointKey::Tcp(listener.family, listener.bind_class, listener.port)
    }));
    keys
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
struct ProcessPin {
    pid: u32,
    start_time_ticks: u64,
    executable_device: u64,
    executable_inode: u64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ProcessObservation {
    uid: u32,
    start_time_ticks: u64,
    executable_device: u64,
    executable_inode: u64,
    executable_basename: String,
    canonical_executable: String,
    executable_path_fingerprint: String,
}

impl ProcessObservation {
    fn pin(&self, pid: u32) -> ProcessPin {
        ProcessPin {
            pid,
            start_time_ticks: self.start_time_ticks,
            executable_device: self.executable_device,
            executable_inode: self.executable_inode,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct CgroupObservation {
    unified_cgroup: String,
    fingerprint: Option<String>,
    reviewed: bool,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
struct PrivateOwnerKey {
    uid: u32,
    executable_basename: String,
    canonical_executable: String,
    unified_cgroup: String,
    executable_path_fingerprint: String,
    cgroup_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct PrivateOwner {
    key: PrivateOwnerKey,
    identity_complete: bool,
    process_pins: BTreeSet<ProcessPin>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct PrivateContainer {
    key: PrivateOwnerKey,
    identity_complete: bool,
    process_pin: ProcessPin,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct PrivateUnixListener {
    socket_inode: u64,
    socket_type: UnixSocketType,
    name_kind: UnixNameKind,
    name_sha256: String,
    owners: Vec<PrivateOwner>,
    ownership_complete: bool,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct PrivateTcpListener {
    socket_inode: u64,
    socket_uid: u32,
    family: InternetAddressFamily,
    bind_class: BindClass,
    port: u16,
    owners: Vec<PrivateOwner>,
    ownership_complete: bool,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum ExcludedAccessState {
    AbstractOwnerUnresolved,
    Unreachable,
    AbsentUnreachable,
    Unavailable,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ExcludedUnixListener {
    socket_inode: u64,
    socket_type: UnixSocketType,
    name_kind: UnixNameKind,
    name_sha256: String,
    access_state: ExcludedAccessState,
    root_control_candidate: bool,
    owners: Vec<PrivateOwner>,
    ownership_complete: bool,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct PrivateSnapshot {
    additional: additional::Candidates,
    // Checked separately against the first binding for each hosted role.
    hosted_sockets: HostedBindings,
    publications: BTreeMap<u64, Publication>,
    // Evidence only. Excluded from the stability key and the public inventory.
    tcp_mismatch: Option<TcpMismatch>,
    unix_rejections: BTreeMap<u64, tcp_mismatch::Rejection>,
    ubuntu26: bool,
    acpi_unreachable: bool,
    manager_unreachable: bool,
    bounds_exceeded: BTreeSet<BoundReason>,
    unavailable_inputs: BTreeSet<UnavailableReason>,
    malformed_row_count: u64,
    unresolved_unix_listener_count: u64,
    inaccessible_root_filesystem_listener_count: u64,
    excluded_unix_listeners: Vec<ExcludedUnixListener>,
    root_container_processes: Vec<PrivateContainer>,
    unix_listeners: Vec<PrivateUnixListener>,
    tcp_listeners: Vec<PrivateTcpListener>,
}

#[derive(Debug, Eq, PartialEq)]
struct PrivateSnapshotStabilityKey<'a> {
    additional: &'a additional::Candidates,
    publications: &'a BTreeMap<u64, Publication>,
    acpi_unreachable: bool,
    manager_unreachable: bool,
    bounds_exceeded: &'a BTreeSet<BoundReason>,
    unavailable_inputs: &'a BTreeSet<UnavailableReason>,
    malformed_row_count: u64,
    unresolved_unix_listener_count: u64,
    root_container_processes: &'a [PrivateContainer],
    unix_listeners: &'a [PrivateUnixListener],
    tcp_listeners: &'a [PrivateTcpListener],
}

impl PrivateSnapshot {
    fn security_relevant_stability_key(&self) -> PrivateSnapshotStabilityKey<'_> {
        PrivateSnapshotStabilityKey {
            additional: &self.additional,
            publications: &self.publications,
            acpi_unreachable: self.acpi_unreachable,
            manager_unreachable: self.manager_unreachable,
            bounds_exceeded: &self.bounds_exceeded,
            unavailable_inputs: &self.unavailable_inputs,
            malformed_row_count: self.malformed_row_count,
            unresolved_unix_listener_count: self.unresolved_unix_listener_count,
            root_container_processes: &self.root_container_processes,
            unix_listeners: &self.unix_listeners,
            tcp_listeners: &self.tcp_listeners,
        }
    }

    fn unavailable(reason: UnavailableReason) -> Self {
        Self {
            additional: additional::Candidates::default(),
            hosted_sockets: [None, None],
            publications: BTreeMap::new(),
            tcp_mismatch: None,
            unix_rejections: BTreeMap::new(),
            ubuntu26: false,
            acpi_unreachable: false,
            manager_unreachable: false,
            bounds_exceeded: BTreeSet::new(),
            unavailable_inputs: BTreeSet::from([reason]),
            malformed_row_count: 0,
            unresolved_unix_listener_count: 0,
            inaccessible_root_filesystem_listener_count: 0,
            excluded_unix_listeners: Vec::new(),
            root_container_processes: Vec::new(),
            unix_listeners: Vec::new(),
            tcp_listeners: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ParsedTcpListener {
    address: IpAddr,
    cookie: u64,
    cgroup_id: Option<u64>,
    inode: u64,
    socket_uid: u32,
    family: InternetAddressFamily,
    bind_class: BindClass,
    port: u16,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ParsedUnixListener {
    inode: u64,
    socket_type: UnixSocketType,
    name_kind: UnixNameKind,
    raw_name: OsString,
    name_sha256: String,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ParsedTable<T> {
    rows: Vec<T>,
    malformed_rows: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum AcquisitionError {
    Missing,
    Unavailable,
    Malformed,
    TooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DockerBindings {
    LoopbackOnly,
    LoopbackOrWildcard,
}

pub(crate) struct DockerPublications {
    bindings: DockerBindings,
    daemon: ProcessPin,
    proxy: File,
    group: File,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Publication {
    socket: ParsedTcpListener,
    holder: ProcessPin,
    target: (IpAddr, u16),
}

impl DockerPublications {
    // Absence leaves normal inventory checks in force. A package appearing
    // after readiness cannot grant itself a role.
    pub(crate) fn capture(
        baseline: &LocalControlSnapshot,
        bindings: DockerBindings,
    ) -> Option<Self> {
        let daemon = baseline.docker_daemon.as_ref()?;
        let proxy = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(docker::PROXY)
            .ok()?;
        let group = File::open(format!("/sys/fs/cgroup{}", SERVICES.common.dockerd.cgroup)).ok()?;
        let meta = group.metadata().ok()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.ino() == 0 {
            return None;
        }
        let pin = proxy.metadata().ok()?;
        if packaged_service_identity(Path::new(docker::PROXY)).ok()? != (pin.dev(), pin.ino())
            || !live_package(
                Path::new("/proc"),
                daemon,
                SERVICES.common.dockerd.executable,
            )
        {
            return None;
        }
        Some(Self {
            bindings,
            daemon: daemon.clone(),
            proxy,
            group,
        })
    }

    fn matches_daemon(&self, processes: &[PrivateContainer]) -> bool {
        docker::daemon_pin(processes) == Some(&self.daemon)
    }

    fn verify(
        &self,
        proc_root: &Path,
        row: &ParsedTcpListener,
        owners: &[PrivateOwner],
        complete: bool,
    ) -> Option<Publication> {
        let package = self.proxy.metadata().ok()?;
        let pin = docker::holder(
            row,
            owners,
            complete,
            self.bindings,
            self.group.metadata().ok()?.ino(),
            (package.dev(), package.ino()),
        )?;
        let root = proc_root.join(pin.pid.to_string());
        let args = read_bounded(&root.join("cmdline"), MAX_PROCESS_FILE_BYTES).ok()?;
        let target = docker::binding(row, &args)?;
        let status = read_bounded(&root.join("status"), MAX_PROCESS_FILE_BYTES).ok()?;
        if !docker::child_of(&status, self.daemon.pid)
            || !live_package(proc_root, &self.daemon, SERVICES.common.dockerd.executable)
            || !hosted_pair::shares_host_view(&root).ok()?
            || !live_package(proc_root, pin, docker::PROXY)
        {
            return None;
        }
        Some(Publication {
            socket: row.clone(),
            holder: pin.clone(),
            target,
        })
    }
}

fn live_package(proc_root: &Path, pin: &ProcessPin, executable: &str) -> bool {
    let root = proc_root.join(pin.pid.to_string());
    let file = root.join("exe");
    let expected = (pin.executable_device, pin.executable_inode);
    packaged_service_identity(Path::new(executable)) == Ok(expected)
        && fs::read_link(&file).is_ok_and(|path| path == Path::new(executable))
        && fs::metadata(file).is_ok_and(|meta| (meta.dev(), meta.ino()) == expected)
        && observe_cgroup(&root).unified_cgroup == SERVICES.common.dockerd.cgroup
        && read_bounded(&root.join("stat"), MAX_PROCESS_FILE_BYTES)
            .and_then(|stat| parse_process_start_time(&stat))
            .is_ok_and(|start| start == pin.start_time_ticks)
}

type HostedBindings = [Option<ParsedTcpListener>; 2];

// Isolate the verified pair without adding the services to the trusted
// executable list or launching either binary.
pub(crate) struct HostedEgress {
    pair: Option<hosted_pair::HostedPair>,
    relay: std::sync::OnceLock<hosted_pair::Relay>,
    guards: std::sync::Mutex<Vec<hosted_pair::Guard>>,
    committed: std::sync::OnceLock<()>,
    proxy: std::sync::OnceLock<ParsedTcpListener>,
    resolver: std::sync::OnceLock<Option<ParsedTcpListener>>,
    udp: std::sync::OnceLock<HostedBindings>,
    late_resolver: std::sync::OnceLock<ParsedTcpListener>,
    // Evidence only. Never consulted when matching or deciding to retry.
    listener_retried: std::sync::OnceLock<()>,
    drift: std::sync::OnceLock<()>,
    // Diagnostic only. The drift latch and live checks decide verification.
    first_failure: std::sync::OnceLock<OwnershipDetail>,
}

impl std::fmt::Debug for HostedEgress {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostedEgress")
    }
}

impl HostedEgress {
    pub(crate) fn capture(tools: &TrustedExecutableSet) -> Result<(), ()> {
        let pair = hosted_pair::HostedPair::capture(tools, None)?;
        tools
            .hosted_egress
            .set(Self {
                pair,
                relay: Default::default(),
                guards: Default::default(),
                committed: Default::default(),
                proxy: Default::default(),
                resolver: Default::default(),
                udp: Default::default(),
                late_resolver: Default::default(),
                listener_retried: Default::default(),
                drift: std::sync::OnceLock::new(),
                first_failure: Default::default(),
            })
            .map_err(|_| ())
    }

    pub(crate) fn install_guards(
        &self,
        tools: &TrustedExecutableSet,
        audit: bool,
    ) -> Result<(), &'static str> {
        const FAILED: &str = "hosted_egress_guard_unverified";
        if let Some(pair) = &self.pair {
            let mut guards = self.guards.lock().map_err(|_| FAILED)?;
            pair.install_guards(tools, &mut guards)
                .map_err(|_| FAILED)?;
            self.relay
                .set(hosted_pair::Relay::install(tools, audit)?)
                .map_err(|_| FAILED)?;
        }
        self.verify(tools).then_some(()).ok_or(FAILED)
    }

    pub(crate) fn test_relay(&self, tools: &TrustedExecutableSet) -> Result<(), ()> {
        if self.active() {
            let relay = self.relay.get().ok_or(())?;
            self.udp.get().ok_or(())?;
            let check = |i, row: &ParsedTcpListener| {
                relay.challenge(tools, i, (row.address, row.port).into())?;
                verify_challenged_socket(row)
            };
            check(0, self.proxy.get().ok_or(())?)?;
            if let Some(resolver) = self.resolver.get().ok_or(())? {
                check(1, resolver)?;
            }
        }
        Ok(())
    }

    pub(crate) fn commit_no_restore(&self) {
        let _ = self.committed.set(());
    }

    pub(crate) fn rollback_if_provisional(&self, tools: &TrustedExecutableSet) -> Result<(), ()> {
        if self.committed.get().is_some() {
            return Ok(());
        }
        let _ = self.drift.set(());
        let mut guards = self.guards.lock().map_err(|_| ())?;
        let mut result = self.relay.get().map_or(Ok(()), |rule| rule.rollback(tools));
        for guard in guards.iter_mut().rev() {
            if guard.rollback(tools).is_err() {
                result = Err(());
            }
        }
        result
    }

    pub(crate) fn active(&self) -> bool {
        self.pair.is_some()
    }

    pub(crate) fn verify(&self, tools: &TrustedExecutableSet) -> bool {
        if self.drift.get().is_some() {
            return false;
        }
        let result = self.recheck_pins(tools, None);
        if let Err(reason) = result {
            self.reject_binding(reason);
        }
        result.is_ok()
    }

    fn recheck_pins(
        &self,
        tools: &TrustedExecutableSet,
        deadline: Option<Instant>,
    ) -> Result<(), OwnershipDetail> {
        let capture = || hosted_pair::HostedPair::capture(tools, deadline);
        match &self.pair {
            Some(pair) => self
                .guards
                .lock()
                .map_err(|_| OwnershipDetail::HostedDirectoryGuardUnverified)
                .and_then(|mut guards| {
                    for guard in guards.iter() {
                        guard
                            .verify_protection(tools, deadline)
                            .map_err(|_| OwnershipDetail::HostedDirectoryGuardUnverified)?;
                    }
                    pair.recheck(&mut guards, capture)
                })
                .and_then(|()| {
                    self.relay
                        .get()
                        .ok_or(())
                        .and_then(|guard| guard.verify(tools, deadline))
                        .map(|_| ())
                        .map_err(|_| OwnershipDetail::HostedFilterUnverified)
                }),
            None => hosted_pair::HostedPair::recheck_absence(capture()),
        }
    }

    fn reject_binding(&self, reason: OwnershipDetail) {
        let _ = self.drift.set(());
        let _ = self.first_failure.set(reason);
    }

    pub(crate) fn listener_retried(&self) -> bool {
        self.listener_retried.get().is_some()
    }

    // Socket creation and descriptor ownership are independent. Inherited
    // descriptors must also belong to the service group pinned by the filter.
    fn pin_sockets(
        &self,
        groups: [u64; 2],
        tcp: &HostedBindings,
        udp: HostedBindings,
    ) -> Result<(), OwnershipDetail> {
        let mut seen = BTreeSet::new();
        for (role, row) in tcp.iter().enumerate().chain(udp.iter().map(|row| (1, row))) {
            if let Some(socket) = row {
                if groups[role] == 0 || socket.cgroup_id != Some(groups[role]) {
                    return Err(OwnershipDetail::HostedListenerUnverified);
                }
                if !seen.insert(socket.cookie) {
                    return Err(OwnershipDetail::HostedListenerDuplicate);
                }
            }
        }
        if udp.iter().all(Option::is_none) {
            return Err(OwnershipDetail::HostedListenerMissing);
        }
        if self.udp.get_or_init(|| udp.clone()) != &udp {
            return Err(OwnershipDetail::HostedListenerChanged);
        }
        Ok(())
    }

    fn observe_bindings(&self, [proxy, resolver]: &HostedBindings) -> HostedBinding {
        // Pin the optional resolver (including absence) even while the proxy starts.
        if self.drift.get().is_some() {
            return HostedBinding::Rejected;
        }
        if matches!((proxy, resolver), (Some(a), Some(b)) if a.cookie == b.cookie) {
            self.reject_binding(OwnershipDetail::HostedListenerDuplicate);
        } else if self
            .resolver
            .get_or_init(|| resolver.clone())
            .as_ref()
            .or_else(|| self.late_resolver.get())
            != resolver.as_ref()
        {
            self.reject_binding(OwnershipDetail::HostedListenerChanged);
        } else if let Some(proxy) = proxy {
            if self.proxy.get_or_init(|| proxy.clone()) == proxy {
                return HostedBinding::Verified;
            }
            self.reject_binding(OwnershipDetail::HostedListenerChanged);
        } else if self.proxy.get().is_some() {
            self.reject_binding(OwnershipDetail::HostedListenerMissing);
        } else {
            return HostedBinding::Pending;
        }
        HostedBinding::Rejected
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum HostedBinding {
    Pending,
    Verified,
    Rejected,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HostedAfterTimeout {
    LateVerified,
    LateUnconfirmed,
    StillAbsent,
    Changed,
    Unverified,
}

// Evidence only, after the original timeout is irrevocable. Never pass these
// samples through observe_bindings or install a new pin on the failed guard.
fn hosted_after_timeout(
    guard: &HostedEgress,
    expected: &LocalControlSnapshot,
    deadline: Instant,
    mut capture: impl FnMut() -> PrivateSnapshot,
    recheck: impl FnOnce() -> Result<(), OwnershipDetail>,
    sleep: impl Fn(Duration),
) -> HostedAfterTimeout {
    use HostedAfterTimeout::*;
    let Some(resolver) = guard.resolver.get() else {
        return Unverified;
    };
    if guard.first_failure.get() != Some(&OwnershipDetail::HostedListenerTimeout)
        || guard.drift.get().is_none()
        || guard.committed.get().is_some()
        || guard.proxy.get().is_some()
    {
        return Unverified;
    }
    let delay = Duration::from_secs(2);
    let interval = Duration::from_millis(STABILITY_INTERVAL_MILLISECONDS);
    let mut sample = |wait| {
        if Instant::now() + wait >= deadline {
            return None;
        }
        sleep(wait);
        (Instant::now() < deadline).then(&mut capture)
    };
    let Some(first) = sample(delay) else {
        return Unverified;
    };
    let Some(second) = sample(interval) else {
        return Unverified;
    };
    if Instant::now() >= deadline
        || first.security_relevant_stability_key() != second.security_relevant_stability_key()
    {
        return Unverified;
    }
    let [a, dns_a] = &first.hosted_sockets;
    let [b, dns_b] = &second.hosted_sockets;
    let ordinary = public_snapshot(second.clone());
    if ordinary.scan_status != ScanStatus::WithinBounds
        || !reviewed_inventory_subset(expected, &ordinary, Owners::Required)
        || [a, b]
            .iter()
            .any(|proxy| matches!((proxy, resolver), (Some(p), Some(r)) if p.cookie == r.cookie))
    {
        return Unverified;
    }
    let pins = recheck();
    if Instant::now() >= deadline {
        return Unverified;
    }
    match pins {
        Err(OwnershipDetail::HostedServiceChanged | OwnershipDetail::HostedPairMissing) => Changed,
        Err(_) => Unverified,
        Ok(()) if dns_a != resolver || dns_b != resolver => Changed,
        Ok(()) => match (a, b) {
            (None, None) => StillAbsent,
            (None, Some(_)) => LateUnconfirmed,
            (Some(x), Some(y)) if x == y => LateVerified,
            _ => Changed,
        },
    }
}

struct HostedScan<'a> {
    guard: &'a HostedEgress,
    recheck: &'a dyn Fn() -> bool,
    challenge: &'a dyn Fn(&ParsedTcpListener) -> bool,
}

impl HostedScan<'_> {
    // Only the first TCP appearance on an already pinned UDP DNS endpoint
    // can qualify. The original filter must cover the entire transition.
    fn check_new_resolver(&self, first: &PrivateSnapshot, second: &PrivateSnapshot) {
        let guard = self.guard;
        if guard.resolver.get() != Some(&None)
            || guard.late_resolver.get().is_some()
            || guard.drift.get().is_some()
        {
            return;
        }
        let Some(row) = &second.hosted_sockets[1] else {
            return;
        };
        if first.hosted_sockets != second.hosted_sockets
            || first.security_relevant_stability_key() != second.security_relevant_stability_key()
            || public_snapshot(second.clone()).scan_status != ScanStatus::WithinBounds
            || guard.proxy.get().is_none()
            || guard.proxy.get() != second.hosted_sockets[0].as_ref()
            || !guard.udp.get().is_some_and(|pins| {
                pins.iter().flatten().any(|udp| {
                    udp.address == row.address
                        && udp.port == row.port
                        && udp.cgroup_id == row.cgroup_id
                })
            })
        {
            guard.reject_binding(OwnershipDetail::HostedListenerChanged);
        } else if !(self.recheck)() || !(self.challenge)(row) || !(self.recheck)() {
            guard.reject_binding(OwnershipDetail::HostedFilterUnverified);
        } else if guard.late_resolver.set(row.clone()).is_err() {
            guard.reject_binding(OwnershipDetail::HostedListenerChanged);
        }
    }

    fn check_pair(
        &self,
        first: &PrivateSnapshot,
        second: &PrivateSnapshot,
        retry: MissingOwnerRetry<'_>,
        attempt: u32,
    ) -> HostedBinding {
        use HostedBinding::*;
        self.check_new_resolver(first, second);
        let a = self.guard.observe_bindings(&first.hosted_sockets);
        let b = self.guard.observe_bindings(&second.hosted_sockets);
        match (a, b) {
            (Verified, Verified) => return Verified,
            (Rejected, _) | (_, Rejected) => return Rejected,
            _ => {}
        }

        // Only a never-seen proxy may be pending. Both ordinary inventories
        // must already match and pass the caller's full owner checks.
        let reviewed = match retry {
            MissingOwnerRetry::Reviewed(expected)
                if self.guard.committed.get().is_none()
                    && first.security_relevant_stability_key()
                        == second.security_relevant_stability_key() =>
            {
                let snapshot = public_snapshot(second.clone());
                snapshot.scan_status == ScanStatus::WithinBounds
                    && reviewed_inventory_subset(expected, &snapshot, Owners::Required)
            }
            _ => false,
        };
        if !reviewed {
            self.guard
                .reject_binding(OwnershipDetail::HostedListenerUnverified);
        } else if !(self.recheck)() {
            // Preserve the first failure from the live service and guard recheck.
            self.guard
                .reject_binding(OwnershipDetail::HostedPairUnverified);
        } else if attempt == STABILITY_ATTEMPTS {
            self.guard.reject_binding(if b == Pending {
                OwnershipDetail::HostedListenerTimeout
            } else {
                OwnershipDetail::HostedListenerLate
            });
        } else {
            // Never count a mixed pair as stable, even if the second sample matched.
            let _ = self.guard.listener_retried.set(());
            return Pending;
        }
        Rejected
    }
}

fn hosted_socket(
    row: &ParsedTcpListener,
    owners: &[PrivateOwner],
    enumeration_complete: bool,
    role: impl FnOnce(&ProcessPin, &PrivateOwnerKey) -> Option<usize>,
) -> Option<usize> {
    let [owner] = owners else { return None };
    if !enumeration_complete
        || owner.process_pins.len() != 1
        || owner.key.uid != 0
        || owner.key.canonical_executable != UNREVIEWED_EXECUTABLE_PATH
        || row.socket_uid != 0
        || row.bind_class != BindClass::Loopback
        || matches!(row.cookie, 0 | u64::MAX)
        || row.port == 0
    {
        return None;
    }
    match role(owner.process_pins.first()?, &owner.key)? {
        0 if row.port != 53 => Some(0),
        1 if row.port == 53 => Some(1),
        _ => None,
    }
}

fn verify_challenged_socket(row: &ParsedTcpListener) -> Result<(), ()> {
    let rows =
        read_tcp_listeners(row.family, Instant::now() + SOCKET_PROBE_TIMEOUT).map_err(|_| ())?;
    unchanged_listener(row, &rows).then_some(()).ok_or(())
}

fn unchanged_listener(expected: &ParsedTcpListener, rows: &[ParsedTcpListener]) -> bool {
    let mut candidates = rows.iter().filter(|row| {
        row.port == expected.port
            && (row.address.is_unspecified() || row.address == expected.address)
    });
    candidates.next() == Some(expected) && candidates.next().is_none()
}

pub(crate) fn observe_local_control_inventory(
    proc_root: &Path,
    socket_access: &dyn UnixSocketAccess,
    current_fence: &dyn CurrentFenceOwner,
    tools: &TrustedExecutableSet,
    retry: MissingOwnerRetry<'_>,
    startup_check: Option<StartupCheck>,
    docker: Option<&DockerPublications>,
) -> LocalControlObservation {
    let ubuntu26 = tools.uses_ubuntu26_layout();
    let hosted = tools.hosted_egress.get().filter(|guard| guard.active());
    let recheck = || hosted.is_some_and(|guard| guard.verify(tools));
    let challenge = |row: &ParsedTcpListener| {
        hosted
            .and_then(|guard| guard.relay.get())
            .is_some_and(|relay| {
                relay
                    .challenge(tools, 1, (row.address, row.port).into())
                    .and_then(|()| verify_challenged_socket(row))
                    .is_ok()
            })
    };
    let deadline = Instant::now() + OBSERVATION_TIMEOUT;
    let capture = |limit: Option<Instant>| {
        collect_private_snapshot(
            proc_root,
            socket_access,
            current_fence,
            ubuntu26,
            hosted,
            docker,
            |family, end| read_tcp_listeners(family, limit.map_or(end, |limit| limit.min(end))),
        )
    };
    let mut observed = observe_local_control_with(
        Some((tools, startup_check, deadline)),
        || capture(None),
        || thread::sleep(Duration::from_millis(STABILITY_INTERVAL_MILLISECONDS)),
        retry,
        socket_access,
        hosted.map(|guard| HostedScan {
            guard,
            recheck: &recheck,
            challenge: &challenge,
        }),
    );
    let mut hosted_failure = None;
    if let Some(guard) = tools.hosted_egress.get()
        && !guard.verify(tools)
    {
        hosted_failure = guard.first_failure.get().copied();
        if observed.stable {
            observed.status = ObservationStatus::Unavailable;
        }
        observed.snapshot.scan_status = ScanStatus::Unavailable;
        observed.snapshot.ownership_complete = false;
        if !observed
            .snapshot
            .unavailable_inputs
            .contains(&UnavailableReason::SocketOwnership)
        {
            observed
                .snapshot
                .unavailable_inputs
                .push(UnavailableReason::SocketOwnership);
        }
    }
    if ubuntu26
        && verify_complete_local_control_observation(&observed).is_ok()
        && let Err(failure) = verify_manager_group(&mut observed.snapshot, tools, startup_check)
    {
        tools.record_socket_failure(failure);
        // Leave a rejected startup count intact for the existing fixed diagnostic.
        // Loss or replacement after capture must also fail comparisons to a live baseline.
        if tools.manager_files.get().is_some()
            || !observed
                .snapshot
                .unix_listeners
                .iter()
                .any(|row| row.name_sha256 == ubuntu26::MANAGER_SHA256 && row.instances > 1)
        {
            observed.status = ObservationStatus::Unavailable;
            observed.snapshot.scan_status = ScanStatus::Unavailable;
            observed.snapshot.ownership_complete = false;
            observed
                .snapshot
                .unavailable_inputs
                .push(UnavailableReason::SocketOwnership);
        }
    }
    if let Some(mut diagnostic) =
        local_control_failure_diagnostic(&observed, retry, startup_check, hosted_failure)
    {
        if hosted_failure == Some(OwnershipDetail::HostedListenerTimeout)
            && observed.attempts == STABILITY_ATTEMPTS
            && matches!(
                startup_check,
                Some(StartupCheck::InitialInventory | StartupCheck::InitialHost)
            )
            && let MissingOwnerRetry::Reviewed(expected) = retry
            && let Some(guard) = hosted
        {
            let outcome = hosted_after_timeout(
                guard,
                expected,
                deadline,
                || capture(Some(deadline)),
                || guard.recheck_pins(tools, Some(deadline)),
                thread::sleep,
            );
            diagnostic["fence_local_control"]["hosted_listener_after_timeout"] =
                serde_json::json!(outcome);
        }
        let _ = writeln!(std::io::stderr().lock(), "{diagnostic}");
    }
    // Keep the first rejected guard check in resident evidence only.
    if startup_check.is_none()
        && let Some(guard) = tools.hosted_egress.get()
        && guard.committed.get().is_some()
    {
        observed.hosted_guard_failure = hosted_failure;
    }
    observed
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum DriftDetail {
    InventoryContainer,
    InventoryTcp,
    InventoryUnixAcpi,
    InventoryUnixOther,
    InventoryUnknown,
    ReachableAcpi,
    ReachableOther,
    ReachableUnknown,
}

fn report_drift(diagnostic: serde_json::Value) {
    let _ = writeln!(std::io::stderr().lock(), "{diagnostic}");
}

fn drift_diagnostic(check: StartupCheck, detail: BTreeSet<DriftDetail>) -> serde_json::Value {
    serde_json::json!({
        "fence_local_control_drift": {"startup_check": check, "drift_detail": detail},
    })
}

// Only a complete snapshot already rejected by the subset check gets here.
// Reuse its predicates on all groups so a second mismatch isn't hidden.
fn inventory_drift_diagnostic(
    check: StartupCheck,
    accepted: &LocalControlSnapshot,
    observed: &LocalControlSnapshot,
) -> serde_json::Value {
    let mut detail = BTreeSet::new();
    let mut mismatches = BTreeSet::new();
    let mut manager_count = None;
    if !root_container_processes_are_subset(
        &observed.root_container_processes,
        &accepted.root_container_processes,
    ) {
        detail.insert(DriftDetail::InventoryContainer);
    }
    if !tcp_listeners_are_subset(
        &observed.tcp_listeners,
        &accepted.tcp_listeners,
        Owners::Required,
    ) {
        detail.insert(DriftDetail::InventoryTcp);
    }
    let unix_subset = |rows: &[UnixListener]| {
        unix_listeners_are_subset(
            rows,
            &accepted.unix_listeners,
            Owners::Required,
            accepted.ubuntu26,
            observed.verified_manager_count,
        )
    };
    if !unix_subset(&observed.unix_listeners) {
        // A duplicate expected key would reject *every* individual row.
        if contains_duplicate_unix_key(&accepted.unix_listeners) {
            return drift_diagnostic(check, BTreeSet::from([DriftDetail::InventoryUnknown]));
        }
        let before = detail.len();
        for row in &observed.unix_listeners {
            if !unix_subset(std::slice::from_ref(row)) {
                detail.insert(if row.name_sha256 == SERVICES.sockets.acpid {
                    DriftDetail::InventoryUnixAcpi
                } else {
                    let pair = unix_mismatch(accepted, row);
                    if pair == Some(("manager", "instance_count")) {
                        manager_count = Some(row);
                    }
                    mismatches.insert(pair);
                    DriftDetail::InventoryUnixOther
                });
            }
        }
        // Duplicate observed keys and aggregate bounds can fail the set alone.
        if detail.len() == before {
            return drift_diagnostic(check, BTreeSet::from([DriftDetail::InventoryUnknown]));
        }
    }
    let mut diagnostic = drift_diagnostic(check, detail);
    if (1..=MAX_UNIX_MISMATCHES).contains(&mismatches.len())
        && !mismatches.contains(&None)
        && !contains_duplicate_unix_key(&observed.unix_listeners)
    {
        let record = &mut diagnostic["fence_local_control_drift"];
        record["unix_mismatch"] = serde_json::json!(mismatches);
        if let Some(row) = manager_count {
            let (binding, owner) = manager_count_detail(observed, row, matching_manager_bindings);
            record["manager_binding"] = binding.into();
            record["manager_owner"] = owner.into();
        }
    }
    diagnostic
}

const MAX_UNIX_MISMATCHES: usize = 8;

// Aggregation groups sockets with identical owner summaries. The rejected
// snapshot also retains distinct socket identities and each holder's pin.
fn manager_count_detail(
    observed: &LocalControlSnapshot,
    row: &UnixListener,
    query: impl FnOnce(&str, &[u64]) -> Option<usize>,
) -> (&'static str, &'static str) {
    let unverified = ("unverified", "unverified");
    let Some(entry) = ubuntu26::CONTROL_SOCKETS
        .iter()
        .find(|entry| entry.name_sha256 == row.name_sha256)
    else {
        return unverified;
    };
    let key = PublicEndpointKey::Unix(row.socket_type, row.name_kind, row.name_sha256.clone());
    let Some(pins) = observed.endpoint_pins.get(&key) else {
        return unverified;
    };
    if !observed.ubuntu26
        || row.socket_type != UnixSocketType::Stream
        || row.name_kind != UnixNameKind::Filesystem
        || !(2..=MAX_UNIX_LISTENERS).contains(&pins.len())
        || pins.len() != row.instances as usize
        || pins.contains_key(&0)
    {
        return unverified;
    }
    let first = pins.values().next();
    let owner = if row.owners.is_empty()
        || pins.values().any(BTreeSet::is_empty)
        || pins
            .values()
            .flatten()
            .any(|p| p.executable_device == 0 || p.executable_inode == 0)
    {
        "unverified"
    } else if !matches!(&row.owners[..], [o] if exact_root_service(o, SERVICES.common.systemd))
        || pins
            .values()
            .any(|owners| owners.len() != 1 || owners.iter().any(|pin| pin.pid != 1))
    {
        "mismatch"
    } else if pins.values().any(|owners| Some(owners) != first) {
        "unverified"
    } else {
        "reviewed_only"
    };
    let inodes: Vec<_> = pins.keys().copied().collect();
    (manager_binding::classify(query(entry.path, &inodes)), owner)
}

// Called only for individual rejected non-ACPI rows. Never serialize the
// observed key or owner, or name a listener based on a partial key match.
fn unix_mismatch(
    accepted: &LocalControlSnapshot,
    row: &UnixListener,
) -> Option<(&'static str, &'static str)> {
    if !row.ownership_complete || contains_duplicate_owner_key(&row.owners) {
        return None;
    }
    let Some(expected) = accepted
        .unix_listeners
        .iter()
        .find(|e| same_unix_key(row, e))
    else {
        return Some(("unknown", "unreviewed_key"));
    };
    if contains_duplicate_owner_key(&expected.owners) {
        return None;
    }
    let label = crate::hosted_runner::unix_listener_label(&expected.name_sha256)?;
    let exact = exact_unix_owners(&expected.name_sha256, accepted.ubuntu26);
    let activation = activation_socket(&expected.name_sha256);
    let rule = if row.instances == 0
        || row.instances as usize > MAX_UNIX_LISTENERS
        || ((exact || activation) && row.instances != 1)
    {
        "instance_count"
    } else if !row.runner_reachable {
        "unreachable"
    } else if activation {
        "activation_rule"
    } else if exact
        && row.owners.len() < expected.owners.len()
        && row.owners.iter().all(|o| expected.owners.contains(o))
    {
        "missing_required_owner"
    } else if row.owners.len() > expected.owners.len()
        && expected.owners.iter().all(|o| row.owners.contains(o))
    {
        "unexpected_owner"
    } else {
        "owner_set_mismatch"
    };
    Some((label, rule))
}

pub(crate) fn report_reachable_drift(observed: &LocalControlObservation, ubuntu26: bool) {
    report_drift(drift_diagnostic(
        StartupCheck::PostLockdownBaseline,
        reachable_drift_detail(observed, ubuntu26),
    ));
}

fn reachable_drift_detail(
    observed: &LocalControlObservation,
    ubuntu26: bool,
) -> BTreeSet<DriftDetail> {
    // The seal guard fails even on an incomplete scan. Don't attribute that failure.
    if verify_complete_local_control_observation(observed).is_err() {
        return BTreeSet::from([DriftDetail::ReachableUnknown]);
    }
    observed
        .snapshot
        .unix_listeners
        .iter()
        .filter(|row| requires_block_seal(&row.name_sha256, ubuntu26))
        .map(|row| {
            if row.name_sha256 == SERVICES.sockets.acpid {
                DriftDetail::ReachableAcpi
            } else {
                DriftDetail::ReachableOther
            }
        })
        .collect()
}

fn local_control_failure_diagnostic(
    observed: &LocalControlObservation,
    retry: MissingOwnerRetry<'_>,
    startup_check: Option<StartupCheck>,
    hosted_failure: Option<OwnershipDetail>,
) -> Option<serde_json::Value> {
    if observed.status == ObservationStatus::Stable {
        return None;
    }
    // The last attempt returns without evaluating the retry inventory.
    let evaluated = startup_check.map(|_| {
        if observed.attempts < STABILITY_ATTEMPTS {
            retry
        } else {
            MissingOwnerRetry::Never
        }
    });
    let scan = observed.scan_diagnostic(evaluated, hosted_failure);
    let mut diagnostic = serde_json::json!(scan);
    if let Some(check) = startup_check
        && !scan.ownership_detail.is_empty()
    {
        diagnostic["startup_check"] = serde_json::json!(check);
    }
    Some(serde_json::json!({ "fence_local_control": diagnostic }))
}

fn ownership_detail(
    snapshot: &LocalControlSnapshot,
    retry: MissingOwnerRetry<'_>,
) -> BTreeSet<OwnershipDetail> {
    let mut detail = BTreeSet::new();
    if snapshot.snapd == SnapdOwner::Unverified {
        detail.insert(OwnershipDetail::SnapdPinConflict);
    }
    if snapshot.unverified_acpi {
        detail.insert(OwnershipDetail::UnixSocketCheckFailed);
    }
    for listener in &snapshot.unix_listeners {
        if !unix_listener_identities_reviewed(listener) {
            detail.insert(if snapd_socket(&listener.name_sha256) {
                OwnershipDetail::SnapSocketCheckFailed
            } else {
                OwnershipDetail::UnixSocketCheckFailed
            });
        }
    }
    if !snapshot
        .tcp_listeners
        .iter()
        .all(tcp_listener_identities_reviewed)
    {
        detail.insert(OwnershipDetail::TcpSocketCheckFailed);
    }
    if !detail.is_empty()
        || !snapshot
            .root_container_processes
            .iter()
            .all(root_container_identity_reviewed)
    {
        detail.insert(OwnershipDetail::IdentityNotReviewed);
    }

    let unix = snapshot
        .unix_listeners
        .iter()
        .map(|s| (s.ownership_complete, &s.owners));
    let tcp = snapshot
        .tcp_listeners
        .iter()
        .map(|s| (s.ownership_complete, &s.owners));
    for (complete, owners) in unix.chain(tcp) {
        // Report only the classifier's fixed failure markers. A recognized
        // executable can still fail a listener's stricter activation rule.
        for owner in owners {
            if owner.canonical_executable == UNREVIEWED_EXECUTABLE_PATH {
                detail.insert(OwnershipDetail::ExecutableUnverified);
            }
            if owner.unified_cgroup == UNREVIEWED_CGROUP {
                detail.insert(OwnershipDetail::CgroupUnverified);
            }
        }
        if !complete {
            detail.insert(if owners.is_empty() {
                OwnershipDetail::NoOwnerObserved
            } else {
                OwnershipDetail::ObservedOwnershipIncomplete
            });
        }
    }
    // The same ownerless listener can match one startup inventory and contradict another.
    if detail.contains(&OwnershipDetail::NoOwnerObserved)
        && !matches!(retry, MissingOwnerRetry::Never)
        && !retry.permits(snapshot)
    {
        detail.insert(OwnershipDetail::RetryInventoryMismatch);
    }
    detail
}

// Each startup check may resample an ownerless listener only if the rest of that
// same check would pass. This predicate never marks a snapshot complete.
#[derive(Clone, Copy)]
pub(crate) enum MissingOwnerRetry<'a> {
    Never,
    Reviewed(&'a LocalControlSnapshot),
    Baseline(&'a LocalControlSnapshot),
    AfterLockdown(
        &'a AcceptedLocalControlInventoryV2,
        &'a LocalControlSnapshot,
    ),
}

impl MissingOwnerRetry<'_> {
    fn permits(self, snapshot: &LocalControlSnapshot) -> bool {
        let owners = Owners::ForRetryOnly;
        let missing_owner_only = || {
            snapshot.unavailable_inputs == [UnavailableReason::SocketOwnership]
                && (snapshot
                    .tcp_listeners
                    .iter()
                    .any(|s| owners.missing(s.ownership_complete, &s.owners))
                    || snapshot
                        .unix_listeners
                        .iter()
                        .any(|s| owners.missing(s.ownership_complete, &s.owners)))
        };
        match self {
            Self::Never => false,
            _ if snapshot.snapd == SnapdOwner::Unverified
                || snapshot.unverified_acpi
                || !missing_owner_only() =>
            {
                false
            }
            Self::Reviewed(expected) => reviewed_inventory_subset(expected, snapshot, owners),
            Self::AfterLockdown(policy, initial) => {
                reviewed_inventory_subset(initial, snapshot, owners)
                    && lockdown_removals_match(policy, initial, snapshot, owners)
            }
            Self::Baseline(expected) => {
                owners.pins_match(expected, snapshot)
                    && snapshot.root_container_processes == expected.root_container_processes
                    && owners.tcp_match(&expected.tcp_listeners, &snapshot.tcp_listeners)
                    && owners.unix_match(&expected.unix_listeners, &snapshot.unix_listeners)
            }
        }
    }
}

fn observe_local_control_with<C, S>(
    context: Option<(&TrustedExecutableSet, Option<StartupCheck>, Instant)>,
    mut capture: C,
    mut sleep: S,
    retry: MissingOwnerRetry<'_>,
    socket_access: &dyn UnixSocketAccess,
    hosted: Option<HostedScan<'_>>,
) -> LocalControlObservation
where
    C: FnMut() -> PrivateSnapshot,
    S: FnMut(),
{
    let mut last = PrivateSnapshot::unavailable(UnavailableReason::Proc);
    for attempt in 1..=STABILITY_ATTEMPTS {
        // Keep the first failure in this pair only. Recovered attempts are unrelated.
        socket_access.reset_probe_failure();
        let mut first = capture();
        sleep();
        let mut second = capture();
        let stable =
            first.security_relevant_stability_key() == second.security_relevant_stability_key();
        let additional = context.and_then(|(tools, check, deadline)| {
            let guard = tools.additional.as_ref()?;
            Some(guard.check_pair(tools, check, deadline, &mut first, &mut second, stable))
        });
        let additional_failed = additional.as_ref().is_some_and(Result::is_err);
        let binding = hosted
            .as_ref()
            .map(|scan| scan.check_pair(&first, &second, retry, attempt));
        if !additional_failed && binding == Some(HostedBinding::Pending) {
            continue;
        }
        let rejected = additional_failed || binding == Some(HostedBinding::Rejected);
        if rejected {
            second
                .unavailable_inputs
                .insert(UnavailableReason::SocketOwnership);
        }
        last = second.clone();
        if stable || rejected {
            let tcp_mismatch = TcpMismatch::reconcile(first.tcp_mismatch, second.tcp_mismatch);
            let mut snapshot = public_snapshot(second);
            if additional_failed {
                snapshot.ownership_complete = false;
            }
            let status = match snapshot.scan_status {
                ScanStatus::WithinBounds => ObservationStatus::Stable,
                ScanStatus::BoundsExceeded => ObservationStatus::BoundsExceeded,
                ScanStatus::Unavailable => ObservationStatus::Unavailable,
            };
            // Resample, never accept, an incomplete pair. Keep the original scan budget.
            if !rejected
                && status == ObservationStatus::Unavailable
                && attempt < STABILITY_ATTEMPTS
                && snapshot.bounds_exceeded.is_empty()
                && snapshot.malformed_row_count == 0
                && (snapshot
                    .unavailable_inputs
                    .iter()
                    .any(|reason| reason.is_acquisition())
                    || retry.permits(&snapshot))
            {
                continue;
            }
            let (unix_owner, unix_service) = if stable && status == ObservationStatus::Unavailable {
                let checked = additional.is_some();
                let (owner, service) =
                    additional::rejection(&first, &last, additional.and_then(Result::err)).unzip();
                (owner, service.filter(|_| checked))
            } else {
                (None, None)
            };
            return LocalControlObservation {
                status: if stable {
                    status
                } else {
                    ObservationStatus::Unstable
                },
                stable,
                attempts: attempt,
                interval_milliseconds: STABILITY_INTERVAL_MILLISECONDS,
                limits: LocalControlLimits::reviewed(),
                snapshot,
                tcp_mismatch,
                unix_owner,
                unix_service,
                socket_probe_failure: socket_access.first_probe_failure(),
                hosted_guard_failure: None,
            };
        }
    }
    LocalControlObservation {
        status: ObservationStatus::Unstable,
        stable: false,
        attempts: STABILITY_ATTEMPTS,
        interval_milliseconds: STABILITY_INTERVAL_MILLISECONDS,
        limits: LocalControlLimits::reviewed(),
        snapshot: public_snapshot(last),
        tcp_mismatch: None,
        unix_owner: None,
        unix_service: None,
        socket_probe_failure: socket_access.first_probe_failure(),
        hosted_guard_failure: None,
    }
}

fn collect_private_snapshot(
    proc_root: &Path,
    socket_access: &dyn UnixSocketAccess,
    current_fence: &dyn CurrentFenceOwner,
    ubuntu26: bool,
    hosted: Option<&HostedEgress>,
    docker: Option<&DockerPublications>,
    tcp_listeners: impl Fn(
        InternetAddressFamily,
        Instant,
    ) -> Result<Vec<ParsedTcpListener>, AcquisitionError>,
) -> PrivateSnapshot {
    let mut bounds = BTreeSet::new();
    let mut unavailable = BTreeSet::new();
    let mut malformed_row_count = 0_u64;
    let mut unix = match read_bounded(&proc_root.join("net/unix"), MAX_LISTENER_TABLE_BYTES as u64)
        .and_then(|contents| parse_unix_table(&contents))
    {
        Ok(parsed) => {
            malformed_row_count = malformed_row_count.saturating_add(parsed.malformed_rows);
            parsed.rows
        }
        Err(_) => {
            unavailable.insert(UnavailableReason::UnixTable);
            Vec::new()
        }
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut all_tcp = Vec::new();
    for (family, reason) in [
        (InternetAddressFamily::Ipv4, UnavailableReason::Ipv4Table),
        (InternetAddressFamily::Ipv6, UnavailableReason::Ipv6Table),
    ] {
        match tcp_listeners(family, deadline) {
            Ok(rows) => all_tcp.extend(rows),
            Err(AcquisitionError::TooLarge) => {
                bounds.insert(BoundReason::TcpListeners);
            }
            Err(error) => {
                malformed_row_count += u64::from(error == AcquisitionError::Malformed);
                unavailable.insert(reason);
            }
        }
    }

    let udp = if let Some(guard) = hosted {
        hosted_udp::read(deadline).unwrap_or_else(|_| {
            guard.reject_binding(OwnershipDetail::HostedListenerUnverified);
            unavailable.insert(UnavailableReason::SocketOwnership);
            Vec::new()
        })
    } else {
        Vec::new()
    };
    let mut seen_inodes = BTreeSet::new();
    unix.retain(|listener| {
        if listener.inode == 0 || !seen_inodes.insert(listener.inode) {
            malformed_row_count = malformed_row_count.saturating_add(1);
            false
        } else {
            true
        }
    });
    all_tcp.retain(|listener| {
        if listener.inode == 0 || !seen_inodes.insert(listener.inode) {
            malformed_row_count = malformed_row_count.saturating_add(1);
            false
        } else {
            true
        }
    });
    if udp.iter().any(|row| !seen_inodes.insert(row.inode)) {
        unavailable.insert(UnavailableReason::SocketOwnership);
        if let Some(guard) = hosted {
            guard.reject_binding(OwnershipDetail::HostedListenerDuplicate);
        }
    }
    let relevant_inodes = unix
        .iter()
        .map(|listener| listener.inode)
        .chain(all_tcp.iter().map(|listener| listener.inode))
        .chain(udp.iter().map(|listener| listener.inode))
        .collect::<BTreeSet<_>>();
    let shared_inodes = unix
        .iter()
        .filter_map(|socket| {
            if socket.socket_type != UnixSocketType::Stream
                || socket.name_kind != UnixNameKind::Filesystem
            {
                return None;
            }
            let service = if snapd_socket(&socket.name_sha256) {
                SharedService::Snapd
            } else if socket.name_sha256 == SERVICES.sockets.acpid {
                SharedService::Acpi
            } else {
                return None;
            };
            Some((socket.inode, service))
        })
        .collect();
    let scan = scan_processes(proc_root, &relevant_inodes, &shared_inodes, ubuntu26);
    let verified_udp = hosted
        .and_then(|guard| guard.pair.as_ref())
        .map(|pair| hosted_udp::verify(&udp, &scan, pair, current_fence, &mut bounds));
    unavailable.extend(scan.unavailable_inputs.iter().copied());
    bounds.extend(scan.bounds_exceeded);

    let mut unresolved_unix_listener_count = 0_u64;
    let mut inaccessible_root_filesystem_listener_count = 0_u64;
    let mut excluded_unix_listeners = Vec::new();
    let mut unix_listeners = Vec::new();
    let mut acpi_unreachable = false;
    let mut manager_unreachable = None;
    let mut filesystem_probe_candidates = 0_usize;
    let mut filesystem = Vec::new();
    let mut additional = additional::Candidates::default();
    let mut names = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    for row in &unix {
        if !names.insert(&row.name_sha256) {
            repeated.insert(row.name_sha256.clone());
        }
    }
    drop(names);
    for row in unix {
        let (owners, owners_truncated) = bounded_owners(&scan.owners, row.inode, &mut bounds);
        let owner_enumeration_complete = socket_owner_enumeration_complete(
            row.inode,
            &owners,
            owners_truncated,
            &scan.unresolved_owner_inodes,
        );
        let ownership_complete =
            owner_enumeration_complete && owners.iter().all(|owner| owner.identity_complete);
        let has_root_owner = owners.iter().any(|owner| owner.key.uid == 0);
        let acpi = row.name_sha256 == SERVICES.sockets.acpid;
        let manager = ubuntu26 && row.name_sha256 == ubuntu26::MANAGER_SHA256;
        let tracked = socket_access.tracks_additional(&row.name_sha256);
        let retained = acpi || manager || tracked;
        if !retained
            && exclusively_current_fence_owned(owner_enumeration_complete, &owners, current_fence)
        {
            continue;
        }
        if row.name_kind == UnixNameKind::Abstract {
            if scan.unresolved_root_inodes.contains(&row.inode) && !has_root_owner {
                unresolved_unix_listener_count = unresolved_unix_listener_count.saturating_add(1);
                excluded_unix_listeners.push(excluded_unix_listener(
                    &row,
                    owners,
                    ownership_complete,
                    ExcludedAccessState::AbstractOwnerUnresolved,
                    true,
                ));
            } else if owners.is_empty() {
                if !scan.known_nonroot_drift_inodes.contains(&row.inode) {
                    unresolved_unix_listener_count =
                        unresolved_unix_listener_count.saturating_add(1);
                    excluded_unix_listeners.push(excluded_unix_listener(
                        &row,
                        owners,
                        ownership_complete,
                        ExcludedAccessState::AbstractOwnerUnresolved,
                        false,
                    ));
                }
            } else if has_root_owner {
                unix_listeners.push(PrivateUnixListener {
                    socket_inode: row.inode,
                    socket_type: row.socket_type,
                    name_kind: row.name_kind,
                    name_sha256: row.name_sha256,
                    owners,
                    ownership_complete,
                });
            }
            continue;
        }

        let identity = socket_access.identity(row.raw_name.as_os_str());
        let root_control_candidate = retained
            || filesystem_root_control_candidate(
                has_root_owner,
                scan.unresolved_root_inodes.contains(&row.inode),
                identity,
            );
        if !root_control_candidate {
            continue;
        }
        if !reserve_filesystem_probe(&mut filesystem_probe_candidates, &mut bounds) {
            continue;
        }
        let eligible = owner_enumeration_complete && !repeated.contains(&row.name_sha256);
        filesystem.push((
            row,
            owners,
            ownership_complete,
            identity,
            acpi,
            manager,
            tracked,
            eligible,
        ));
    }
    let paths: Vec<_> = filesystem
        .iter()
        .map(|(row, _, _, identity, ..)| (row.raw_name.as_os_str(), *identity))
        .collect();
    let access = socket_access.inspect_batch(&paths);
    if access.len() != paths.len() {
        unresolved_unix_listener_count = unresolved_unix_listener_count.saturating_add(1);
    }
    for ((row, owners, ownership_complete, identity, acpi, manager, tracked, eligible), access) in
        filesystem.into_iter().zip(access)
    {
        let retained = acpi || manager || tracked;
        if eligible
            && !acpi
            && !manager
            && identity == (FilesystemSocketIdentity::Present { owner_uid: 0 })
            && (matches!(access, FilesystemSocketAccess::Reachable { owner_uid: 0 })
                || tracked
                    && matches!(access, FilesystemSocketAccess::Unreachable { owner_uid: 0 }))
        {
            additional.consider(
                &row,
                &owners,
                matches!(access, FilesystemSocketAccess::Reachable { .. }),
            );
        }
        if retained {
            if identity != (FilesystemSocketIdentity::Present { owner_uid: 0 })
                || !matches!(
                    access,
                    FilesystemSocketAccess::Reachable { owner_uid: 0 }
                        | FilesystemSocketAccess::Unreachable { owner_uid: 0 }
                )
            {
                unresolved_unix_listener_count = unresolved_unix_listener_count.saturating_add(1);
                break;
            }
            let hidden = matches!(access, FilesystemSocketAccess::Unreachable { .. });
            if manager
                && manager_unreachable
                    .replace(hidden)
                    .is_some_and(|v| v != hidden)
            {
                unresolved_unix_listener_count += 1;
                break;
            }
            if hidden {
                acpi_unreachable |= acpi;
                inaccessible_root_filesystem_listener_count =
                    inaccessible_root_filesystem_listener_count.saturating_add(1);
            }
        }
        // Keep guarded listeners in both private samples after restriction.
        // Only the public inventory drops them after their separate proofs.
        match (retained, access) {
            (_, FilesystemSocketAccess::Reachable { .. })
            | (true, FilesystemSocketAccess::Unreachable { .. }) => {
                unix_listeners.push(PrivateUnixListener {
                    socket_inode: row.inode,
                    socket_type: row.socket_type,
                    name_kind: row.name_kind,
                    name_sha256: row.name_sha256,
                    owners,
                    ownership_complete,
                });
            }
            (_, FilesystemSocketAccess::Unreachable { .. } | FilesystemSocketAccess::Absent) => {
                inaccessible_root_filesystem_listener_count =
                    inaccessible_root_filesystem_listener_count.saturating_add(1);
                excluded_unix_listeners.push(excluded_unix_listener(
                    &row,
                    owners,
                    ownership_complete,
                    if access == FilesystemSocketAccess::Absent {
                        ExcludedAccessState::AbsentUnreachable
                    } else {
                        ExcludedAccessState::Unreachable
                    },
                    true,
                ));
            }
            (_, FilesystemSocketAccess::Unavailable) => {
                unresolved_unix_listener_count = unresolved_unix_listener_count.saturating_add(1);
                excluded_unix_listeners.push(excluded_unix_listener(
                    &row,
                    owners,
                    ownership_complete,
                    ExcludedAccessState::Unavailable,
                    true,
                ));
                break;
            }
        }
    }

    let mut tcp_listeners = Vec::new();
    let mut tcp_mismatch = None;
    let mut hosted_sockets = [None, None];
    let mut publications = BTreeMap::new();
    let docker = docker.filter(|guard| guard.matches_daemon(&scan.root_container_processes));
    for row in all_tcp {
        let (owners, owners_truncated) = bounded_owners(&scan.owners, row.inode, &mut bounds);
        let has_root_owner = owners.iter().any(|owner| owner.key.uid == 0);
        let root_control_candidate = row.socket_uid == 0
            || has_root_owner
            || scan.unresolved_root_inodes.contains(&row.inode);
        let owner_enumeration_complete = socket_owner_enumeration_complete(
            row.inode,
            &owners,
            owners_truncated,
            &scan.unresolved_owner_inodes,
        );
        let ownership_complete =
            owner_enumeration_complete && owners.iter().all(|owner| owner.identity_complete);
        if !retain_tcp_listener(
            root_control_candidate,
            owner_enumeration_complete,
            &owners,
            current_fence,
        ) {
            continue;
        }
        if let Some(pair) = hosted.and_then(|guard| guard.pair.as_ref())
            && let Some(slot) =
                hosted_socket(&row, &owners, owner_enumeration_complete, |pin, key| {
                    pair.role(pin, &key.unified_cgroup, &key.executable_path_fingerprint)
                })
        {
            if hosted_sockets[slot].replace(row).is_some() {
                if let Some(guard) = hosted {
                    guard.reject_binding(OwnershipDetail::HostedListenerDuplicate);
                }
                unavailable.insert(UnavailableReason::SocketOwnership);
            }
            continue;
        }
        if let Some(guard) = docker
            && let Some(publication) =
                guard.verify(proc_root, &row, &owners, owner_enumeration_complete)
        {
            publications.insert(row.inode, publication);
            continue;
        }
        if let Some(&rejection) = scan.rejected_executables.get(&row.inode) {
            TcpMismatch::record(&mut tcp_mismatch, &row, rejection);
        }
        tcp_listeners.push(PrivateTcpListener {
            socket_inode: row.inode,
            socket_uid: row.socket_uid,
            family: row.family,
            bind_class: row.bind_class,
            port: row.port,
            owners,
            ownership_complete,
        });
    }

    if let (Some(guard), Some(bindings)) = (hosted, verified_udp)
        && let Err(reason) = bindings.and_then(|udp| {
            let groups = guard
                .relay
                .get()
                .and_then(|relay| relay.group_ids().ok())
                .ok_or(OwnershipDetail::HostedFilterUnverified)?;
            guard.pin_sockets(groups, &hosted_sockets, udp)
        })
    {
        guard.reject_binding(reason);
        unavailable.insert(UnavailableReason::SocketOwnership);
    }
    unix_listeners.sort_by(private_unix_sort);
    tcp_listeners.sort_by(private_tcp_sort);
    excluded_unix_listeners.sort_by(excluded_unix_sort);
    if unix_listeners.len() > MAX_UNIX_LISTENERS {
        bounds.insert(BoundReason::UnixListeners);
        unix_listeners.truncate(MAX_UNIX_LISTENERS);
    }
    if tcp_listeners.len() + hosted_sockets.iter().flatten().count() + publications.len()
        > MAX_TCP_LISTENERS
    {
        bounds.insert(BoundReason::TcpListeners);
        tcp_listeners.truncate(MAX_TCP_LISTENERS);
    }

    // Capture only the retained rows. Never attribute an inaccessible socket's
    // failed executable check to a different, reachable listener.
    let unix_rejections = unix_listeners
        .iter()
        .filter_map(|row| {
            scan.rejected_executables
                .get_key_value(&row.socket_inode)
                .map(|(&id, &reason)| (id, reason))
        })
        .collect();
    PrivateSnapshot {
        additional,
        hosted_sockets,
        publications,
        unix_rejections,
        tcp_mismatch,
        ubuntu26,
        acpi_unreachable,
        manager_unreachable: manager_unreachable.unwrap_or(false),
        bounds_exceeded: bounds,
        unavailable_inputs: unavailable,
        malformed_row_count,
        unresolved_unix_listener_count,
        inaccessible_root_filesystem_listener_count,
        excluded_unix_listeners,
        root_container_processes: scan.root_container_processes,
        unix_listeners,
        tcp_listeners,
    }
}

fn excluded_unix_listener(
    row: &ParsedUnixListener,
    owners: Vec<PrivateOwner>,
    ownership_complete: bool,
    access_state: ExcludedAccessState,
    root_control_candidate: bool,
) -> ExcludedUnixListener {
    ExcludedUnixListener {
        socket_inode: row.inode,
        socket_type: row.socket_type,
        name_kind: row.name_kind,
        name_sha256: row.name_sha256.clone(),
        access_state,
        root_control_candidate,
        owners,
        ownership_complete,
    }
}

fn reserve_filesystem_probe(candidates: &mut usize, bounds: &mut BTreeSet<BoundReason>) -> bool {
    if *candidates >= MAX_FILESYSTEM_PROBES {
        bounds.insert(BoundReason::FilesystemProbes);
        false
    } else {
        *candidates += 1;
        true
    }
}

fn filesystem_root_control_candidate(
    has_root_owner: bool,
    unresolved_root_owner: bool,
    identity: FilesystemSocketIdentity,
) -> bool {
    has_root_owner
        || unresolved_root_owner
        || matches!(
            identity,
            FilesystemSocketIdentity::Present { owner_uid: 0 }
                | FilesystemSocketIdentity::Unavailable
        )
}

fn retain_tcp_listener(
    root_control_candidate: bool,
    owner_enumeration_complete: bool,
    owners: &[PrivateOwner],
    current_fence: &dyn CurrentFenceOwner,
) -> bool {
    root_control_candidate
        && !exclusively_current_fence_owned(owner_enumeration_complete, owners, current_fence)
}

fn exclusively_current_fence_owned(
    ownership_complete: bool,
    owners: &[PrivateOwner],
    current_fence: &dyn CurrentFenceOwner,
) -> bool {
    ownership_complete
        && !owners.is_empty()
        && owners.iter().all(|owner| {
            !owner.process_pins.is_empty()
                && owner.process_pins.iter().all(|pin| {
                    current_fence.owns_process(
                        pin.pid,
                        pin.start_time_ticks,
                        pin.executable_device,
                        pin.executable_inode,
                    )
                })
        })
}

fn socket_owner_enumeration_complete(
    inode: u64,
    owners: &[PrivateOwner],
    owners_truncated: bool,
    unresolved_owner_inodes: &BTreeSet<u64>,
) -> bool {
    !owners.is_empty() && !owners_truncated && !unresolved_owner_inodes.contains(&inode)
}

fn bounded_owners(
    owners_by_inode: &BTreeMap<u64, BTreeMap<PrivateOwnerKey, PrivateOwner>>,
    inode: u64,
    bounds: &mut BTreeSet<BoundReason>,
) -> (Vec<PrivateOwner>, bool) {
    let mut owners = owners_by_inode
        .get(&inode)
        .map(|values| values.values().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    owners.sort_by(|left, right| left.key.cmp(&right.key));
    let truncated = owners.len() > MAX_OWNERS_PER_SOCKET;
    if truncated {
        bounds.insert(BoundReason::SocketOwners);
        owners.truncate(MAX_OWNERS_PER_SOCKET);
    }
    (owners, truncated)
}

#[derive(Default)]
struct ProcessScan {
    rejected_executables: BTreeMap<u64, tcp_mismatch::Rejection>,
    owners: BTreeMap<u64, BTreeMap<PrivateOwnerKey, PrivateOwner>>,
    unresolved_owner_inodes: BTreeSet<u64>,
    unresolved_root_inodes: BTreeSet<u64>,
    known_nonroot_drift_inodes: BTreeSet<u64>,
    root_container_processes: Vec<PrivateContainer>,
    bounds_exceeded: BTreeSet<BoundReason>,
    unavailable_inputs: BTreeSet<UnavailableReason>,
}

#[derive(Clone, Copy)]
enum SharedService {
    Snapd,
    Acpi,
}

fn scan_processes(
    proc_root: &Path,
    relevant_inodes: &BTreeSet<u64>,
    shared_inodes: &BTreeMap<u64, SharedService>,
    ubuntu26: bool,
) -> ProcessScan {
    let mut scan = ProcessScan::default();
    let mut process_entries = match numeric_process_entries(proc_root, &mut scan) {
        Some(entries) => entries,
        None => return scan,
    };
    process_entries.sort_by_key(|(pid, _)| *pid);
    let mut total_descriptors = 0_usize;
    'processes: for (pid, process_root) in process_entries {
        let (before, before_rejection) = match observe_process(&process_root, ubuntu26, pid) {
            Ok(observation) => observation,
            Err(AcquisitionError::Missing) => continue,
            Err(_) => {
                scan.unavailable_inputs
                    .insert(UnavailableReason::ProcessIdentity);
                continue;
            }
        };
        let before_cgroup = observe_cgroup(&process_root);
        let mut socket_inodes = BTreeSet::new();
        let descriptors = match fs::read_dir(process_root.join("fd")) {
            Ok(descriptors) => descriptors,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                scan.unavailable_inputs
                    .insert(UnavailableReason::ProcessFdScan);
                continue;
            }
        };
        for (process_descriptors, descriptor) in descriptors.enumerate() {
            if process_descriptors >= MAX_FILE_DESCRIPTORS_PER_PROCESS {
                scan.bounds_exceeded.insert(BoundReason::FdsPerProcess);
                break;
            }
            if total_descriptors >= MAX_TOTAL_FILE_DESCRIPTORS {
                scan.bounds_exceeded.insert(BoundReason::TotalFds);
                break;
            }
            total_descriptors += 1;
            let descriptor = match descriptor {
                Ok(descriptor) => descriptor,
                Err(_) => {
                    scan.unavailable_inputs
                        .insert(UnavailableReason::ProcessFdScan);
                    continue;
                }
            };
            let target = match fs::read_link(descriptor.path()) {
                Ok(target) => target,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(_) => {
                    scan.unavailable_inputs
                        .insert(UnavailableReason::ProcessFdReadlink);
                    continue;
                }
            };
            if let Some(inode) = socket_inode_from_target(target.as_os_str())
                && relevant_inodes.contains(&inode)
            {
                socket_inodes.insert(inode);
            }
        }
        let is_root_container = before.uid == 0
            && matches!(
                before.executable_basename.as_str(),
                "containerd" | "dockerd"
            );
        if socket_inodes.is_empty() && !is_root_container {
            if scan.bounds_exceeded.contains(&BoundReason::TotalFds) {
                break 'processes;
            }
            continue;
        }

        let (after, after_rejection) = match observe_process(&process_root, ubuntu26, pid) {
            Ok(observation) => observation,
            Err(AcquisitionError::Missing) => {
                mark_process_drift(
                    &mut scan,
                    &socket_inodes,
                    if before.uid == 0 {
                        ProcessDriftScope::RootOrAmbiguous
                    } else {
                        ProcessDriftScope::KnownNonRoot
                    },
                );
                continue;
            }
            Err(_) => {
                mark_process_drift(
                    &mut scan,
                    &socket_inodes,
                    ProcessDriftScope::RootOrAmbiguous,
                );
                continue;
            }
        };
        let after_cgroup = observe_cgroup(&process_root);
        if before != after {
            let scope = if before.uid == 0 || after.uid == 0 {
                ProcessDriftScope::RootOrAmbiguous
            } else {
                ProcessDriftScope::KnownNonRoot
            };
            mark_process_drift(&mut scan, &socket_inodes, scope);
            continue;
        }
        let cgroup_matches = compare_process_cgroup_identity(
            &mut scan,
            is_root_container,
            &before_cgroup,
            &after_cgroup,
        );
        let cgroup_reviewed = before_cgroup.reviewed && cgroup_matches;
        let key = PrivateOwnerKey {
            uid: before.uid,
            executable_basename: before.executable_basename.clone(),
            canonical_executable: before.canonical_executable.clone(),
            unified_cgroup: before_cgroup.unified_cgroup.clone(),
            executable_path_fingerprint: before.executable_path_fingerprint.clone(),
            cgroup_fingerprint: before_cgroup.fingerprint.clone(),
        };
        let pin = before.pin(pid);
        for inode in socket_inodes {
            let mut socket_key = key.clone();
            if let Some(&service) = shared_inodes.get(&inode) {
                socket_key.canonical_executable =
                    shared_owner_executable(service, &process_root, &pin, &key, |path| {
                        packaged_service_identity(path).ok()
                    })
                    .to_string();
            }
            let identity_complete =
                cgroup_reviewed && socket_key.canonical_executable != UNREVIEWED_EXECUTABLE_PATH;
            if socket_key.canonical_executable == UNREVIEWED_EXECUTABLE_PATH {
                if !cgroup_reviewed {
                    scan.unresolved_owner_inodes.insert(inode);
                }
                let rejection = match (before_rejection, after_rejection) {
                    (Some(a), Some(b)) if a == b && cgroup_matches => {
                        tcp_mismatch::with_unit(a, &socket_key.unified_cgroup)
                    }
                    _ => tcp_mismatch::UNKNOWN,
                };
                scan.rejected_executables
                    .entry(inode)
                    .and_modify(|prior| {
                        if *prior != rejection {
                            *prior = tcp_mismatch::UNKNOWN;
                        }
                    })
                    .or_insert(rejection);
            }
            let owner = scan
                .owners
                .entry(inode)
                .or_default()
                .entry(socket_key.clone())
                .or_insert_with(|| PrivateOwner {
                    key: socket_key,
                    identity_complete: true,
                    process_pins: BTreeSet::new(),
                });
            owner.identity_complete &= identity_complete;
            owner.process_pins.insert(pin.clone());
        }
        if is_root_container {
            let identity_complete =
                cgroup_reviewed && key.canonical_executable != UNREVIEWED_EXECUTABLE_PATH;
            scan.root_container_processes.push(PrivateContainer {
                key,
                identity_complete,
                process_pin: pin,
            });
        }
        if scan.bounds_exceeded.contains(&BoundReason::TotalFds) {
            break 'processes;
        }
    }

    scan.root_container_processes.sort_by(|left, right| {
        (&left.key, &left.process_pin, left.identity_complete).cmp(&(
            &right.key,
            &right.process_pin,
            right.identity_complete,
        ))
    });
    if scan.root_container_processes.len() > MAX_CONTAINER_PROCESSES {
        scan.bounds_exceeded.insert(BoundReason::ContainerProcesses);
        scan.root_container_processes
            .truncate(MAX_CONTAINER_PROCESSES);
    }
    scan
}

fn compare_process_cgroup_identity(
    scan: &mut ProcessScan,
    is_root_container: bool,
    before: &CgroupObservation,
    after: &CgroupObservation,
) -> bool {
    let matches = before == after;
    if is_root_container && !matches {
        scan.unavailable_inputs
            .insert(UnavailableReason::CgroupIdentity);
    }
    matches
}

fn numeric_process_entries(
    proc_root: &Path,
    scan: &mut ProcessScan,
) -> Option<Vec<(u32, PathBuf)>> {
    let entries = match fs::read_dir(proc_root) {
        Ok(entries) => entries,
        Err(_) => {
            scan.unavailable_inputs.insert(UnavailableReason::Proc);
            return None;
        }
    };
    let mut processes = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                scan.unavailable_inputs.insert(UnavailableReason::ProcScan);
                continue;
            }
        };
        let name = entry.file_name();
        let bytes = name.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(pid) = std::str::from_utf8(bytes)
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or(())
        else {
            continue;
        };
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => {}
            Ok(_) => continue,
            Err(_) => {
                scan.unavailable_inputs.insert(UnavailableReason::ProcScan);
                continue;
            }
        }
        if processes.len() >= MAX_PROCESSES {
            scan.bounds_exceeded.insert(BoundReason::Processes);
            break;
        }
        processes.push((pid, entry.path()));
    }
    Some(processes)
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ProcessDriftScope {
    KnownNonRoot,
    RootOrAmbiguous,
}

fn mark_process_drift(scan: &mut ProcessScan, inodes: &BTreeSet<u64>, scope: ProcessDriftScope) {
    scan.unresolved_owner_inodes.extend(inodes.iter().copied());
    match scope {
        ProcessDriftScope::KnownNonRoot => {
            scan.known_nonroot_drift_inodes
                .extend(inodes.iter().copied());
        }
        ProcessDriftScope::RootOrAmbiguous => {
            scan.unavailable_inputs
                .insert(UnavailableReason::ProcessIdentityDrift);
            scan.unresolved_root_inodes.extend(inodes.iter().copied());
        }
    }
}

fn observe_process(
    process_root: &Path,
    ubuntu26: bool,
    pid: u32,
) -> Result<(ProcessObservation, Option<tcp_mismatch::Rejection>), AcquisitionError> {
    let process_metadata = fs::metadata(process_root).map_err(acquisition_io)?;
    let stat_contents = read_bounded(&process_root.join("stat"), MAX_PROCESS_FILE_BYTES)?;
    let start_time_ticks = parse_process_start_time(&stat_contents)?;
    let executable_link = process_root.join("exe");
    let executable_metadata = fs::metadata(&executable_link).map_err(acquisition_io)?;
    if !executable_metadata.is_file() {
        return Err(AcquisitionError::Malformed);
    }
    let executable_target = fs::read_link(executable_link).map_err(acquisition_io)?;
    let executable_bytes = strip_deleted_suffix(executable_target.as_os_str().as_bytes());
    let mut canonical_executable = reviewed_executable(executable_bytes);
    let mut reason = ExecutableFailure::UnreviewedExecutable;
    if ubuntu26 {
        let common = &SERVICES.common;
        let candidate = [
            common.dbus,
            common.systemd,
            common.journald,
            common.resolved,
            common.networkd,
            SERVICES.logind,
            common.multipathd,
            SERVICES.sshd,
        ]
        .iter()
        .any(|service| executable_bytes == service.executable.as_bytes());
        if candidate {
            let proof = verify_service_executable(
                executable_target.as_os_str().as_bytes() == executable_bytes,
                executable_bytes == common.systemd.executable.as_bytes() && pid != 1,
                (executable_metadata.dev(), executable_metadata.ino()),
                || packaged_service_identity(&executable_target),
            );
            canonical_executable = match proof {
                Ok(()) => executable_target.to_string_lossy().into_owned(),
                Err(failure) => {
                    reason = failure;
                    UNREVIEWED_EXECUTABLE_PATH.to_owned()
                }
            };
        }
    }
    let rejection = (canonical_executable == UNREVIEWED_EXECUTABLE_PATH)
        .then(|| tcp_mismatch::candidate(executable_bytes, reason));
    Ok((
        ProcessObservation {
            uid: process_metadata.uid(),
            start_time_ticks,
            executable_device: executable_metadata.dev(),
            executable_inode: executable_metadata.ino(),
            executable_basename: safe_basename(executable_bytes),
            canonical_executable,
            executable_path_fingerprint: domain_hash(
                b"fence-executable-path-v1\0",
                executable_bytes,
            ),
        },
        rejection,
    ))
}

fn verify_service_executable(
    direct: bool,
    wrong_manager: bool,
    running: (u64, u64),
    package: impl FnOnce() -> Result<(u64, u64), ExecutableFailure>,
) -> Result<(), ExecutableFailure> {
    if !direct {
        return Err(ExecutableFailure::NotDirect);
    }
    if wrong_manager {
        return Err(ExecutableFailure::ManagerIdentity);
    }
    if package()? != running {
        return Err(ExecutableFailure::FileMismatch);
    }
    Ok(())
}

// Classify holders of each reviewed socket independently. A daemon that also
// holds an unrelated listener gets no special treatment on that descriptor.
fn shared_owner_executable(
    service: SharedService,
    process_root: &Path,
    pin: &ProcessPin,
    owner: &PrivateOwnerKey,
    package_identity: impl FnOnce(&Path) -> Option<(u64, u64)>,
) -> &'static str {
    let manager = SERVICES.common.systemd;
    let expected = match (service, pin.pid) {
        (_, 1) if owner.canonical_executable == manager.executable => manager,
        (SharedService::Snapd, 2..) => SERVICES.snapd,
        (SharedService::Acpi, 2..) => SERVICES.acpid,
        _ => return UNREVIEWED_EXECUTABLE_PATH,
    };
    if owner.uid != 0
        || owner.executable_basename != expected.basename()
        || owner.unified_cgroup != expected.cgroup
    {
        return UNREVIEWED_EXECUTABLE_PATH;
    }
    let expected = expected.executable;
    let expected_path = Path::new(expected);
    if owner.executable_path_fingerprint
        == domain_hash(b"fence-executable-path-v1\0", expected.as_bytes())
        && fs::read_link(process_root.join("exe"))
            .is_ok_and(|target| target.as_os_str() == expected_path.as_os_str())
        && package_identity(expected_path) == Some((pin.executable_device, pin.executable_inode))
    {
        expected
    } else {
        UNREVIEWED_EXECUTABLE_PATH
    }
}

// Read the identity only from a reviewed package file in Fence's host namespace.
fn packaged_service_identity(path: &Path) -> Result<(u64, u64), ExecutableFailure> {
    let metadata =
        |path: &Path| fs::symlink_metadata(path).map_err(|_| ExecutableFailure::PackageUnavailable);
    for ancestor in path.ancestors().skip(1) {
        let meta = metadata(ancestor)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(ExecutableFailure::PackageUnsafe);
        }
    }
    let meta = metadata(path)?;
    if !meta.is_file() || meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o7777 != 0o755 {
        return Err(ExecutableFailure::PackageUnsafe);
    }
    Ok((meta.dev(), meta.ino()))
}

fn observe_cgroup(process_root: &Path) -> CgroupObservation {
    let contents = match read_bounded(&process_root.join("cgroup"), MAX_PROCESS_FILE_BYTES) {
        Ok(contents) => contents,
        Err(_) => {
            return CgroupObservation {
                unified_cgroup: UNREVIEWED_CGROUP.to_string(),
                fingerprint: None,
                reviewed: false,
            };
        }
    };
    let fingerprint = domain_hash(b"fence-cgroup-v1\0", &contents);
    let Some(cgroup) = parse_unified_cgroup(&contents) else {
        return CgroupObservation {
            unified_cgroup: UNREVIEWED_CGROUP.to_string(),
            fingerprint: Some(fingerprint),
            reviewed: false,
        };
    };
    let Ok(cgroup) = std::str::from_utf8(cgroup) else {
        return CgroupObservation {
            unified_cgroup: UNREVIEWED_CGROUP.to_string(),
            fingerprint: Some(fingerprint),
            reviewed: false,
        };
    };
    if !reviewed_cgroup(cgroup) {
        return CgroupObservation {
            unified_cgroup: UNREVIEWED_CGROUP.to_string(),
            fingerprint: Some(fingerprint),
            reviewed: false,
        };
    }
    CgroupObservation {
        unified_cgroup: cgroup.to_string(),
        fingerprint: Some(fingerprint),
        reviewed: true,
    }
}

fn parse_process_start_time(contents: &[u8]) -> Result<u64, AcquisitionError> {
    let closing = contents
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or(AcquisitionError::Malformed)?;
    let remaining = std::str::from_utf8(&contents[closing + 1..])
        .map_err(|_| AcquisitionError::Malformed)?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    remaining
        .get(19)
        .ok_or(AcquisitionError::Malformed)?
        .parse::<u64>()
        .map_err(|_| AcquisitionError::Malformed)
}

fn parse_unified_cgroup(contents: &[u8]) -> Option<&[u8]> {
    let text = std::str::from_utf8(contents).ok()?;
    let mut unified = None;
    for line in text.lines() {
        let mut fields = line.splitn(3, ':');
        let hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let path = fields.next()?;
        if hierarchy == "0" && controllers.is_empty() {
            if unified.is_some() {
                return None;
            }
            let start = path.as_ptr() as usize - text.as_ptr() as usize;
            unified = Some(&contents[start..start + path.len()]);
        }
    }
    unified
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, AcquisitionError> {
    let file = File::open(path).map_err(acquisition_io)?;
    let mut contents = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut contents)
        .map_err(|_| AcquisitionError::Unavailable)?;
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) > maximum {
        return Err(AcquisitionError::TooLarge);
    }
    Ok(contents)
}

fn acquisition_io(error: std::io::Error) -> AcquisitionError {
    if error.kind() == ErrorKind::NotFound {
        AcquisitionError::Missing
    } else {
        AcquisitionError::Unavailable
    }
}

// Linux x86-64 only. No modules or shell. The helper keeps only O_PATH
// backings while the resident copies them. The manager always uses PID 1.
// For a separate service only, the measured owner travels over the same
// private channel as the descriptors. Code and syscall numbers stay fixed.
const MANAGER_PINS: &str = r#"
alarm 2;
sub reject { syswrite(STDOUT, $_[0]); exit 1; }
sub denied { $_[0] == 1 || $_[0] == 13 } # EPERM or EACCES
my $n = sysread(STDIN, my $request, 4096);
reject('?') unless $n && $n < 4096 && $request =~ /\n\z/;
if (!defined($owner)) {
    reject('?') unless $request =~ s/\A([0-9]+)\n// && $1 > 1;
    $owner = 0 + $1;
}
my $pidfd = syscall(434, $owner, 0); # pidfd_open
reject(denied($!) ? 'P' : 'p') if $pidfd < 0;
reject('?') unless $pidfd >= 3;
my $reply = '';
for (split /\n/, $request) {
    reject('?') unless /\A([0-9]+) ([0-9]+) ([0-9]+)\z/;
    my ($fd, $dev, $ino) = (0 + $1, $2, $3);
    my $listener = syscall(438, $pidfd, $fd, 0); # pidfd_getfd
    reject(denied($!) ? 'L' : 'l') if $listener < 0;
    reject('?') unless $listener >= 3;
    my @s = stat("/proc/self/fd/$listener");
    unless (@s && -S _ && $s[0] eq $dev && $s[1] eq $ino) {
        syscall(3, 0 + $listener);
        reject(@s ? 'D' : 'S');
    }
    my $file = syscall(16, 0 + $listener, 0x89e0, 0); # ioctl SIOCUNIXFILE
    my $error = 0 + $!;
    my $closed = syscall(3, 0 + $listener);
    reject(denied($error) ? 'B' : 'b') if $file < 0;
    reject('?') unless $closed == 0 && $file >= 3;
    $reply .= pack("L<", $file);
}
reject('?') unless syscall(3, $pidfd) == 0;
exit 1 unless syswrite(STDOUT, $reply) == length($reply);
exit 1 unless sysread(STDIN, my $ack, 2) == 1;
exit($ack eq '1' ? 0 : 1);
"#;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HelperFailure {
    ExecutableUnverified,
    DescriptorScanFailed,
    DescriptorChanged,
    SpawnFailed,
    Timeout,
    ProtocolError,
    ProcessHandleDenied,
    ProcessHandleFailed,
    ListenerHandleDenied,
    ListenerHandleFailed,
    BackingHandleDenied,
    BackingHandleFailed,
    BackingCopyFailed,
}

impl HelperFailure {
    // Only single-byte failure records are meaningful. A complete pin reply
    // contains at least two four-byte descriptors.
    fn from_reply(reply: &[u8]) -> Self {
        match reply {
            b"P" => Self::ProcessHandleDenied,
            b"p" => Self::ProcessHandleFailed,
            b"L" => Self::ListenerHandleDenied,
            b"l" => Self::ListenerHandleFailed,
            b"B" => Self::BackingHandleDenied,
            b"b" => Self::BackingHandleFailed,
            b"D" => Self::DescriptorChanged,
            b"S" => Self::DescriptorScanFailed,
            _ => Self::ProtocolError,
        }
    }

    fn channel(error: std::io::Error) -> Self {
        match error.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Self::Timeout,
            _ => Self::ProtocolError,
        }
    }
}

fn pin_manager_files(
    tools: &TrustedExecutableSet,
    inodes: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, File>, HelperFailure> {
    let mut cmd = tools
        .manager_pin_command()
        .map_err(|_| HelperFailure::ExecutableUnverified)?;
    cmd.args(["-e", "my $owner = 1;", "-e", MANAGER_PINS]);
    manager_files_from(&mut cmd, 1, inodes)
}

fn manager_files_from(
    cmd: &mut std::process::Command,
    owner: u32,
    inodes: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, File>, HelperFailure> {
    if !(2..=MAX_UNIX_LISTENERS).contains(&inodes.len()) {
        return Err(HelperFailure::ProtocolError);
    }
    listener_files_from(cmd, owner, inodes, Instant::now() + SOCKET_PROBE_TIMEOUT)
}

fn listener_files_from(
    cmd: &mut std::process::Command,
    owner: u32,
    inodes: &BTreeSet<u64>,
    deadline: Instant,
) -> Result<BTreeMap<u64, File>, HelperFailure> {
    use HelperFailure::{
        BackingCopyFailed, DescriptorChanged, DescriptorScanFailed, ProtocolError, SpawnFailed,
        Timeout,
    };
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::process::Stdio;
    if !cfg!(all(target_arch = "x86_64", target_pointer_width = "64"))
        || !(1..=MAX_UNIX_LISTENERS).contains(&inodes.len())
        || inodes.contains(&0)
    {
        return Err(ProtocolError);
    }
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .ok_or(Timeout)
    };
    let dir = PathBuf::from(format!("/proc/{owner}/fd"));
    let mut source = BTreeMap::new();
    let entries = fs::read_dir(&dir).map_err(|_| DescriptorScanFailed)?;
    for (index, entry) in entries.enumerate() {
        remaining()?;
        if index >= MAX_FILE_DESCRIPTORS_PER_PROCESS {
            return Err(DescriptorScanFailed);
        }
        let entry = entry.map_err(|_| DescriptorScanFailed)?;
        let target = fs::read_link(entry.path()).map_err(|_| DescriptorScanFailed)?;
        if let Some(ino) = socket_inode_from_target(target.as_os_str())
            && inodes.contains(&ino)
        {
            let fd = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(DescriptorScanFailed)?;
            let meta = fs::metadata(entry.path()).map_err(|_| DescriptorScanFailed)?;
            if !meta.file_type().is_socket() || meta.ino() != ino {
                return Err(DescriptorChanged);
            }
            source.entry(ino).or_insert((fd, meta.dev()));
        }
    }
    if source.len() != inodes.len() {
        return Err(DescriptorScanFailed);
    }
    let mut request = Vec::new();
    if inodes.len() == 1 {
        writeln!(request, "{owner}").map_err(|_| ProtocolError)?;
    }
    for (ino, (fd, dev)) in &source {
        writeln!(request, "{fd} {dev} {ino}").map_err(|_| ProtocolError)?;
    }
    let (local, remote) = UnixDatagram::pair().map_err(HelperFailure::channel)?;
    let mut child = cmd
        .stdin(OwnedFd::from(
            remote.try_clone().map_err(HelperFailure::channel)?,
        ))
        .stdout(OwnedFd::from(remote))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| SpawnFailed)?;
    let pins = (|| {
        let send = |bytes: &[u8]| {
            local
                .set_write_timeout(Some(remaining()?))
                .map_err(HelperFailure::channel)?;
            if local.send(bytes).map_err(HelperFailure::channel)? != bytes.len() {
                return Err(ProtocolError);
            }
            Ok(())
        };
        send(&request)?;
        local
            .set_read_timeout(Some(remaining()?))
            .map_err(HelperFailure::channel)?;
        let mut reply = [0; 4 * MAX_UNIX_LISTENERS + 1];
        let size = local.recv(&mut reply).map_err(HelperFailure::channel)?;
        if size != 4 * source.len() {
            return Err(HelperFailure::from_reply(&reply[..size]));
        }
        let mut pins = BTreeMap::new();
        for ((ino, (original, dev)), bytes) in
            source.into_iter().zip(reply[..size].as_chunks::<4>().0)
        {
            let fd = u32::from_le_bytes(*bytes);
            if fd < 3 {
                return Err(ProtocolError);
            }
            // Follow only this child's procfd to keep the identical object
            // even when there is no directory entry left for it.
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
                .open(format!("/proc/{}/fd/{fd}", child.id()))
                .map_err(|_| BackingCopyFailed)?;
            let after =
                fs::metadata(dir.join(original.to_string())).map_err(|_| DescriptorScanFailed)?;
            if !after.file_type().is_socket() || (after.dev(), after.ino()) != (dev, ino) {
                return Err(DescriptorChanged);
            }
            if !file
                .metadata()
                .map_err(|_| BackingCopyFailed)?
                .file_type()
                .is_socket()
            {
                return Err(BackingCopyFailed);
            }
            pins.insert(ino, file);
        }
        send(b"1")?;
        loop {
            remaining()?;
            if let Some(status) = child.try_wait().map_err(|_| ProtocolError)? {
                return status.success().then_some(pins).ok_or(ProtocolError);
            }
            thread::sleep(Duration::from_millis(1));
        }
    })();
    if pins.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    pins
}

#[test]
fn manager_helper_rejects_incomplete_or_unknown_failures() {
    use HelperFailure::{DescriptorChanged, DescriptorScanFailed, ProtocolError, Timeout};

    assert_eq!(HelperFailure::from_reply(b"D"), DescriptorChanged);
    assert_eq!(HelperFailure::from_reply(b"S"), DescriptorScanFailed);
    for reply in [b"".as_slice(), b"?", b"X", b"LL", b"B\0\0\0"] {
        assert_eq!(HelperFailure::from_reply(reply), ProtocolError);
    }
    for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        assert_eq!(HelperFailure::channel(kind.into()), Timeout);
    }
    assert_eq!(
        HelperFailure::channel(ErrorKind::BrokenPipe.into()),
        ProtocolError
    );
}

#[cfg(test)]
fn fixture_pin_command(tools: &TrustedExecutableSet) -> std::process::Command {
    let mut cmd = tools.manager_pin_command().unwrap();
    cmd.args(["-e", "my $owner = getppid();", "-e", MANAGER_PINS]);
    cmd
}

#[cfg(test)]
pub(crate) fn fixture_manager_files(
    tools: &TrustedExecutableSet,
    path: &str,
    listeners: [&std::os::unix::net::UnixListener; 2],
) -> ManagerFiles {
    use std::os::fd::AsRawFd;
    let inodes = listeners
        .iter()
        .map(|s| {
            fs::metadata(format!("/proc/self/fd/{}", s.as_raw_fd()))
                .unwrap()
                .ino()
        })
        .collect();
    let bindings = kernel_bindings(path, &inodes).unwrap();
    let owner = ProcessPin {
        pid: std::process::id(),
        start_time_ticks: 1,
        executable_device: 1,
        executable_inode: 2,
    };
    let files = manager_files_from(&mut fixture_pin_command(tools), owner.pid, &inodes).unwrap();
    ManagerFiles::from_files(&owner, bindings, files, fs::metadata(path).unwrap()).unwrap()
}

#[test]
#[ignore = "requires a disposable privileged Ubuntu 26.04 runner"]
fn manager_adapter_pins_rebound_fixture() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::UnixListener;

    let tools = TrustedExecutableSet::capture_reviewed_hosted().unwrap();
    let mut cmd = fixture_pin_command(&tools);
    let dir = format!("/dev/shm/fence-manager-{}", std::process::id());
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = format!("{dir}/socket");
    let inode = |s: &UnixListener| {
        fs::metadata(format!("/proc/self/fd/{}", s.as_raw_fd()))
            .unwrap()
            .ino()
    };
    let old = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    let alias = format!("{dir}/alias");
    fs::hard_link(&path, &alias).unwrap();
    let old_file = fs::metadata(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let current = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    let current_file = fs::metadata(&path).unwrap();
    let ids = BTreeSet::from([inode(&old), inode(&current)]);
    let bindings = kernel_bindings(&path, &ids).unwrap();
    let owner = ProcessPin {
        pid: std::process::id(),
        start_time_ticks: 1,
        executable_device: 1,
        executable_inode: 2,
    };
    let pins = manager_files_from(&mut cmd, std::process::id(), &ids).unwrap();
    // Inject errors into the same helper, targeting only this fixture's sockets.
    use HelperFailure::*;
    for (call, denied, failed) in [
        (434, ProcessHandleDenied, ProcessHandleFailed),
        (438, ListenerHandleDenied, ListenerHandleFailed),
        (16, BackingHandleDenied, BackingHandleFailed),
    ] {
        for (errno, expected) in [
            (libc::EPERM, denied),
            (libc::EACCES, denied),
            (libc::EIO, failed),
        ] {
            let mut injected = tools.manager_pin_command().unwrap();
            let prefix = format!("syscall({call},");
            let (before, args) = MANAGER_PINS.split_once(&prefix).unwrap();
            let (_, after) = args.split_once(')').unwrap();
            assert!(!after.contains(&prefix));
            let helper = format!("{before}do {{ $! = {errno}; -1 }}{after}");
            injected.args(["-e", "my $owner = getppid();", "-e", &helper]);
            let failure = manager_files_from(&mut injected, owner.pid, &ids)
                .err()
                .unwrap();
            assert_eq!(failure, expected);
            if failure == ListenerHandleDenied {
                tools.record_socket_failure(SocketFailure::ManagerHelper(failure));
            }
        }
    }
    let proof = |bindings| {
        let copies = pins
            .iter()
            .map(|(id, f)| (*id, f.try_clone().unwrap()))
            .collect();
        ManagerFiles::from_files(&owner, bindings, copies, fs::metadata(&path).unwrap())
    };
    let error = proof(bindings.clone()).unwrap_err();
    assert_eq!(error, FileFailure::ExtraLinked);
    tools.record_socket_failure(SocketFailure::ManagerFiles(error));
    // A later error must not overwrite the first diagnostic or change the proof.
    assert_eq!(
        serde_json::to_value(tools.socket_failure.get()).unwrap(),
        serde_json::json!({"socket_check":"manager_helper","socket_detail":"listener_handle_denied"})
    );
    fs::remove_file(alias).unwrap();
    assert!(proof(bindings.clone()).is_ok());
    assert!(kernel_bindings(&path, &ids).unwrap() == bindings);
    let mut invalid = bindings.clone();
    invalid.get_mut(&inode(&old)).unwrap().cookie = bindings[&inode(&current)].cookie;
    assert_eq!(proof(invalid).unwrap_err(), FileFailure::CookieInvalid);
    let mut invalid = bindings.clone();
    invalid.get_mut(&inode(&old)).unwrap().inode = bindings[&inode(&current)].inode;
    assert_eq!(
        proof(invalid).unwrap_err(),
        FileFailure::BackingIdentityMismatch
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        proof(bindings.clone()).unwrap_err(),
        FileFailure::BackingModeMismatch
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    for (listener, expected, links) in [(&old, old_file, 0), (&current, current_file, 1)] {
        let meta = pins[&inode(listener)].metadata().unwrap();
        assert!((meta.dev(), meta.ino(), meta.nlink()) == (expected.dev(), expected.ino(), links));
    }
    drop(old);
    assert_eq!(
        manager_files_from(&mut cmd, owner.pid, &ids).err(),
        Some(DescriptorScanFailed)
    );
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}

// A kernel cookie identifies the listener across scans. UNIX_DIAG_VFS alone
// cannot pin its backing file. Match it to a full-width, retained O_PATH file.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct Binding {
    cookie: u64,
    inode: u32,
    device: u64,
}

pub(crate) struct ManagerFiles {
    bindings: BTreeMap<u64, Binding>,
    owner: ProcessPin,
    pub(crate) visible: File,
    pub(crate) extras: Vec<File>,
}

impl std::fmt::Debug for ManagerFiles {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagerFiles")
    }
}

fn manager_members<'a>(
    snapshot: &'a LocalControlSnapshot,
    row: &UnixListener,
) -> Option<(&'a ProcessPin, BTreeSet<u64>)> {
    if !snapshot.ubuntu26
        || row.name_sha256 != ubuntu26::MANAGER_SHA256
        || row.socket_type != UnixSocketType::Stream
        || row.name_kind != UnixNameKind::Filesystem
        || !row.ownership_complete
        || !matches!(&row.owners[..], [o] if exact_root_service(o, SERVICES.common.systemd))
    {
        return None;
    }
    let key = PublicEndpointKey::Unix(row.socket_type, row.name_kind, row.name_sha256.clone());
    let members = snapshot.endpoint_pins.get(&key)?;
    let owner = members.values().next()?.first()?;
    (owner.pid == 1
        && owner.executable_device != 0
        && owner.executable_inode != 0
        && members.len() == row.instances as usize
        && members.len() <= MAX_UNIX_LISTENERS
        && !members.contains_key(&0)
        && members
            .values()
            .all(|p| p.len() == 1 && p.first() == Some(owner)))
    .then(|| (owner, members.keys().copied().collect()))
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum InventoryFailure {
    MembersUnverified,
    OwnerChanged,
    ListenersChanged,
    UnexpectedGroup,
    BindingUnavailable,
    BindingChanged,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileFailure {
    VisibleFileUnverified,
    BackingUnavailable,
    BackingIdentityMismatch,
    BackingOwnerMismatch,
    BackingModeMismatch,
    ExtraLinked,
    CookieInvalid,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SealFailure {
    Layout,
    Namespace,
    VisibleFile,
    ExtraFile,
    Mount,
    Mode,
    Acl,
    RunnerAccess,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(
    tag = "socket_check",
    content = "socket_detail",
    rename_all = "snake_case"
)]
pub(crate) enum SocketFailure {
    ManagerInventory(InventoryFailure),
    ManagerHelper(HelperFailure),
    ManagerFiles(FileFailure),
    ManagerOriginal(SealFailure),
    ManagerRestrict(SealFailure),
    ManagerSealed(SealFailure),
    SocketsOriginal(SealFailure),
    SocketsRestrict(SealFailure),
    SocketsSealed(SealFailure),
}

impl TrustedExecutableSet {
    pub(crate) fn record_socket_failure(&self, failure: SocketFailure) {
        if self.socket_failure.set(failure).is_ok() {
            let diagnostic = serde_json::json!({ "fence_socket_failure": failure });
            let _ = writeln!(std::io::stderr().lock(), "{diagnostic}");
        }
    }
}

impl ManagerFiles {
    fn capture(
        tools: &TrustedExecutableSet,
        owner: &ProcessPin,
        inodes: &BTreeSet<u64>,
    ) -> Result<Self, SocketFailure> {
        use SocketFailure::{ManagerHelper, ManagerInventory};
        let path = ubuntu26::MANAGER_PATH;
        let bindings = kernel_bindings(path, inodes)
            .ok_or(ManagerInventory(InventoryFailure::BindingUnavailable))?;
        let files = pin_manager_files(tools, inodes).map_err(ManagerHelper)?;
        if !files.keys().eq(bindings.keys()) {
            return Err(SocketFailure::ManagerFiles(
                FileFailure::BackingIdentityMismatch,
            ));
        }
        verify_bindings(&bindings, kernel_bindings(path, inodes)).map_err(ManagerInventory)?;
        let named = fs::symlink_metadata(path)
            .map_err(|_| SocketFailure::ManagerFiles(FileFailure::VisibleFileUnverified))?;
        Self::from_files(owner, bindings, files, named).map_err(SocketFailure::ManagerFiles)
    }

    fn from_files(
        owner: &ProcessPin,
        bindings: BTreeMap<u64, Binding>,
        files: BTreeMap<u64, File>,
        named: fs::Metadata,
    ) -> Result<Self, FileFailure> {
        if !(2..=MAX_UNIX_LISTENERS).contains(&files.len()) || !files.keys().eq(bindings.keys()) {
            return Err(FileFailure::BackingIdentityMismatch);
        }
        if !named.file_type().is_socket() || named.nlink() != 1 {
            return Err(FileFailure::VisibleFileUnverified);
        }
        let mut visible = None;
        let mut extras = Vec::new();
        let mut identities = BTreeSet::new();
        let mut cookies = BTreeSet::new();
        for (id, file) in files {
            let binding = bindings
                .get(&id)
                .ok_or(FileFailure::BackingIdentityMismatch)?;
            let meta = file
                .metadata()
                .map_err(|_| FileFailure::BackingUnavailable)?;
            if !meta.file_type().is_socket() {
                return Err(FileFailure::BackingIdentityMismatch);
            }
            if meta.uid() != 0 || meta.gid() != 0 {
                return Err(FileFailure::BackingOwnerMismatch);
            }
            if meta.mode() & 0o7777 != 0o666 {
                return Err(FileFailure::BackingModeMismatch);
            }
            if meta.dev() != named.dev()
                || meta.dev() != binding.device
                || meta.ino() != u64::from(binding.inode)
                || !identities.insert(meta.ino())
            {
                return Err(FileFailure::BackingIdentityMismatch);
            }
            if !cookies.insert(binding.cookie) || matches!(binding.cookie, 0 | u64::MAX) {
                return Err(FileFailure::CookieInvalid);
            }
            if meta.ino() == named.ino() && meta.nlink() == 1 {
                visible = Some(file);
            } else if meta.nlink() == 0 {
                extras.push(file);
            } else {
                return Err(FileFailure::ExtraLinked);
            }
        }
        Ok(Self {
            owner: owner.clone(),
            bindings,
            visible: visible.ok_or(FileFailure::VisibleFileUnverified)?,
            extras,
        })
    }
}

fn verify_bindings(
    pinned: &BTreeMap<u64, Binding>,
    live: Option<BTreeMap<u64, Binding>>,
) -> Result<(), InventoryFailure> {
    if live.as_ref().ok_or(InventoryFailure::BindingUnavailable)? != pinned {
        return Err(InventoryFailure::BindingChanged);
    }
    Ok(())
}

// Run only after two complete, matching samples. Never replace a captured
// group, borrow a listener after startup, or consult the diagnostic strings.
fn verify_manager_group(
    snapshot: &mut LocalControlSnapshot,
    tools: &TrustedExecutableSet,
    check: Option<StartupCheck>,
) -> Result<(), SocketFailure> {
    use SocketFailure::ManagerInventory;
    let mut rows = snapshot
        .unix_listeners
        .iter()
        .enumerate()
        .filter(|(_, row)| row.name_sha256 == ubuntu26::MANAGER_SHA256);
    let Some((index, row)) = rows.next() else {
        return if tools.manager_files.get().is_none() {
            Ok(())
        } else {
            Err(ManagerInventory(InventoryFailure::ListenersChanged))
        };
    };
    if rows.next().is_some() {
        return Err(ManagerInventory(InventoryFailure::MembersUnverified));
    }
    let (owner, inodes) = manager_members(snapshot, row)
        .ok_or(ManagerInventory(InventoryFailure::MembersUnverified))?;
    if let Some(files) = tools.manager_files.get() {
        if owner != &files.owner {
            return Err(ManagerInventory(InventoryFailure::OwnerChanged));
        }
        if !files.bindings.keys().eq(inodes.iter()) {
            return Err(ManagerInventory(InventoryFailure::ListenersChanged));
        }
        verify_bindings(
            &files.bindings,
            kernel_bindings(ubuntu26::MANAGER_PATH, &inodes),
        )
        .map_err(ManagerInventory)?;
    } else if inodes.len() > 1 {
        if !row.runner_reachable
            || !matches!(
                check,
                Some(StartupCheck::InitialInventory | StartupCheck::InitialHost)
            )
        {
            return Err(ManagerInventory(InventoryFailure::UnexpectedGroup));
        }
        tools
            .manager_files
            .set(ManagerFiles::capture(tools, owner, &inodes)?)
            .map_err(|_| ManagerInventory(InventoryFailure::UnexpectedGroup))?;
    }
    if inodes.len() > 1 {
        snapshot.verified_manager_count = Some(row.instances);
    }
    if !row.runner_reachable {
        snapshot.unix_listeners.remove(index);
    }
    Ok(())
}

fn matching_manager_bindings(path: &str, inodes: &[u64]) -> Option<usize> {
    if !(2..=MAX_UNIX_LISTENERS).contains(&inodes.len()) {
        return None;
    }
    let deadline = Instant::now() + SOCKET_PROBE_TIMEOUT;
    let pin = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let identity = |m: fs::Metadata| {
        (m.file_type().is_socket() && m.nlink() == 1 && m.ino() != 0)
            .then_some((u32::try_from(m.ino()).ok()?, m.dev()))
    };
    let visible = identity(pin.metadata().ok()?)?;
    let ids: BTreeSet<_> = inodes.iter().copied().collect();
    if ids.len() != inodes.len() {
        return None;
    }
    let matches = kernel_bindings(path, &ids)?
        .values()
        .filter(|v| (v.inode, v.device) == visible)
        .count();
    (identity(fs::symlink_metadata(path).ok()?)? == visible && Instant::now() < deadline)
        .then_some(matches)
}

fn kernel_bindings(path: &str, inodes: &BTreeSet<u64>) -> Option<BTreeMap<u64, Binding>> {
    if !(1..=MAX_UNIX_LISTENERS).contains(&inodes.len()) {
        return None;
    }
    let deadline = Instant::now() + SOCKET_PROBE_TIMEOUT;
    let mut socket = Socket::new(NETLINK_SOCK_DIAG).ok()?;
    let port = socket.bind_auto().ok()?.port_number();
    let kernel = SocketAddr::new(0, 0);
    let mut result = BTreeMap::new();
    for &inode in inodes {
        let inode = u32::try_from(inode).ok()?;
        if inode == 0 || Instant::now() >= deadline {
            return None;
        }
        let request = manager_binding::request(port, inode);
        if socket.send_to(&request, &kernel, libc::MSG_DONTWAIT).ok()? != request.len() {
            return None;
        }
        let mut buf = [0; 256];
        let (len, sender) = socket
            .recv_from(
                &mut buf.as_mut_slice(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
            .ok()?;
        if sender != kernel {
            return None;
        }
        let (file, device) = manager_binding::parse_reply(buf.get(..len)?, port, inode, path)?;
        let cookie = u64::from_ne_bytes(buf[24..32].try_into().ok()?);
        result.insert(
            u64::from(inode),
            Binding {
                cookie,
                inode: file,
                device,
            },
        );
    }
    (Instant::now() < deadline).then_some(result)
}

#[derive(Clone, Copy)]
enum InetQuery {
    TcpListeners,
    UdpDns,
}

fn inet_diag_request(family: InternetAddressFamily, port_id: u32, query: InetQuery) -> [u8; 72] {
    // nlmsghdr followed by inet_diag_req_v2: all addresses and owners.
    let mut request = [0_u8; 72];
    let length = request.len() as u32;
    request[..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    request[6..8].copy_from_slice(&flags.to_ne_bytes());
    request[8..12].copy_from_slice(&TCP_DIAG_SEQUENCE.to_ne_bytes());
    request[12..16].copy_from_slice(&port_id.to_ne_bytes());
    request[16] = family.diag_family();
    match query {
        InetQuery::TcpListeners => {
            request[17] = libc::IPPROTO_TCP as u8;
            request[20..24].copy_from_slice(&(1_u32 << TCP_LISTEN_STATE).to_ne_bytes());
        }
        InetQuery::UdpDns => {
            // Request every state on the local DNS port, including connected
            // sockets which could shadow a listener for selected senders.
            request[17] = libc::IPPROTO_UDP as u8;
            request[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
            request[24..26].copy_from_slice(&53_u16.to_be_bytes());
        }
    }
    request[64..].fill(0xff); // INET_DIAG_NOCOOKIE
    request
}

// Request TCP_LISTEN in the kernel: unrelated connections (including TIME_WAIT)
// must not consume the listener budget, and a partial dump must never be used.
fn read_tcp_listeners(
    family: InternetAddressFamily,
    deadline: Instant,
) -> Result<Vec<ParsedTcpListener>, AcquisitionError> {
    read_inet_listeners(family, deadline, InetQuery::TcpListeners)
}

fn read_inet_listeners(
    family: InternetAddressFamily,
    deadline: Instant,
    query: InetQuery,
) -> Result<Vec<ParsedTcpListener>, AcquisitionError> {
    let mut socket = Socket::new(NETLINK_SOCK_DIAG).map_err(acquisition_io)?;
    let port_id = socket.bind_auto().map_err(acquisition_io)?.port_number();
    let kernel = SocketAddr::new(0, 0);

    let request = inet_diag_request(family, port_id, query);
    let sent = socket
        .send_to(&request, &kernel, libc::MSG_DONTWAIT)
        .map_err(acquisition_io)?;
    if sent != request.len() {
        return Err(AcquisitionError::Unavailable);
    }

    let mut rows = Vec::new();
    let mut buffer = [0_u8; MAX_TCP_DIAG_DATAGRAM_BYTES];
    let mut remaining = MAX_LISTENER_TABLE_BYTES;
    while Instant::now() < deadline {
        // MSG_TRUNC returns the actual datagram length even if it did not fit.
        let flags = libc::MSG_DONTWAIT | libc::MSG_TRUNC;
        let (length, sender) = match socket.recv_from(&mut buffer.as_mut_slice(), flags) {
            Ok(datagram) => datagram,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(AcquisitionError::Unavailable),
        };
        if sender != kernel {
            return Err(AcquisitionError::Malformed);
        }
        let bytes = buffer.get(..length).ok_or(AcquisitionError::TooLarge)?;
        remaining = remaining
            .checked_sub(length)
            .ok_or(AcquisitionError::TooLarge)?;
        if parse_inet_diag_datagram(bytes, family, port_id, query, &mut rows)? {
            return Ok(rows);
        }
    }
    Err(AcquisitionError::Unavailable)
}

// Return true only for a successful NLMSG_DONE at the end of the datagram.
fn parse_inet_diag_datagram(
    mut bytes: &[u8],
    family: InternetAddressFamily,
    port_id: u32,
    query: InetQuery,
    rows: &mut Vec<ParsedTcpListener>,
) -> Result<bool, AcquisitionError> {
    let malformed = AcquisitionError::Malformed;
    loop {
        let hdr = bytes.first_chunk::<16>().ok_or(malformed)?;
        let length = u32::from_ne_bytes(hdr[..4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes([hdr[4], hdr[5]]);
        let flags = i32::from(u16::from_ne_bytes([hdr[6], hdr[7]]));
        if hdr[8..12] != TCP_DIAG_SEQUENCE.to_ne_bytes() || hdr[12..] != port_id.to_ne_bytes() {
            return Err(malformed);
        }
        let payload = bytes.get(16..length).ok_or(malformed)?;
        bytes = bytes.get(length.next_multiple_of(4)..).ok_or(malformed)?;
        // A kernel error can be a single message, even for a multipart request.
        // Discard the whole dump; the existing acquisition retry starts a fresh one.
        if kind == libc::NLMSG_ERROR as u16 && payload.len() < size_of::<libc::nlmsgerr>() {
            return Err(malformed);
        }
        if flags & libc::NLM_F_DUMP_INTR != 0
            || matches!(i32::from(kind), libc::NLMSG_ERROR | libc::NLMSG_OVERRUN)
        {
            return Err(AcquisitionError::Unavailable);
        }
        if flags & libc::NLM_F_MULTI == 0 {
            return Err(malformed);
        }
        if i32::from(kind) == libc::NLMSG_DONE {
            return if payload == [0; 4] && bytes.is_empty() {
                Ok(true)
            } else {
                Err(malformed)
            };
        }
        if kind != SOCK_DIAG_BY_FAMILY {
            return Err(AcquisitionError::Unavailable);
        }
        if rows.len() >= MAX_TCP_DIAG_ROWS {
            return Err(AcquisitionError::TooLarge);
        }
        rows.push(parse_diag_listener(payload, family, query)?);
        if bytes.is_empty() {
            return Ok(false);
        }
    }
}

// Linux INET_DIAG_CGROUP_ID identifies the socket's original group, which
// can differ from the process now holding its descriptor.
fn socket_cgroup(mut attrs: &[u8]) -> Result<Option<u64>, AcquisitionError> {
    const INET_DIAG_CGROUP_ID: u16 = 21;
    let invalid = AcquisitionError::Malformed;
    let mut id = None;
    while !attrs.is_empty() {
        let hdr = attrs.first_chunk::<4>().ok_or(invalid)?;
        let length = usize::from(u16::from_ne_bytes([hdr[0], hdr[1]]));
        let kind = u16::from_ne_bytes([hdr[2], hdr[3]]);
        let value = attrs.get(4..length).ok_or(invalid)?;
        attrs = attrs.get(length.next_multiple_of(4)..).ok_or(invalid)?;
        if kind & 0x3fff == INET_DIAG_CGROUP_ID {
            if kind != INET_DIAG_CGROUP_ID || id.is_some() {
                return Err(invalid);
            }
            id = Some(u64::from_ne_bytes(value.try_into().map_err(|_| invalid)?));
        }
    }
    Ok(id)
}

fn parse_diag_listener(
    payload: &[u8],
    family: InternetAddressFamily,
    query: InetQuery,
) -> Result<ParsedTcpListener, AcquisitionError> {
    // inet_diag_msg, followed by aligned netlink attributes.
    let msg = payload
        .first_chunk::<72>()
        .ok_or(AcquisitionError::Malformed)?;
    let valid = match query {
        InetQuery::TcpListeners => msg[1] == TCP_LISTEN_STATE,
        InetQuery::UdpDns => hosted_udp::unconnected_dns(msg),
    };
    if msg[0] != family.diag_family() || !valid {
        return Err(AcquisitionError::Malformed);
    }
    let address: IpAddr = match family {
        InternetAddressFamily::Ipv4 => Ipv4Addr::new(msg[8], msg[9], msg[10], msg[11]).into(),
        InternetAddressFamily::Ipv6 => {
            Ipv6Addr::from(<[u8; 16]>::try_from(&msg[8..24]).unwrap()).into()
        }
    };
    Ok(ParsedTcpListener {
        address,
        cookie: u64::from_ne_bytes(msg[44..52].try_into().unwrap()),
        cgroup_id: socket_cgroup(&payload[msg.len()..])?,
        family,
        bind_class: if address.is_unspecified() {
            BindClass::Wildcard
        } else if address.is_loopback() {
            BindClass::Loopback
        } else {
            BindClass::OtherLocal
        },
        port: u16::from_be_bytes([msg[4], msg[5]]),
        socket_uid: u32::from_ne_bytes(msg[64..68].try_into().unwrap()),
        inode: u64::from(u32::from_ne_bytes(msg[68..72].try_into().unwrap())),
    })
}

impl InternetAddressFamily {
    fn diag_family(self) -> u8 {
        match self {
            Self::Ipv4 => libc::AF_INET as u8,
            Self::Ipv6 => libc::AF_INET6 as u8,
        }
    }
}

fn parse_unix_table(contents: &[u8]) -> Result<ParsedTable<ParsedUnixListener>, AcquisitionError> {
    let mut lines = contents.split(|byte| *byte == b'\n');
    let header = lines.next().ok_or(AcquisitionError::Malformed)?;
    let expected = [
        b"Num".as_slice(),
        b"RefCount".as_slice(),
        b"Protocol".as_slice(),
        b"Flags".as_slice(),
        b"Type".as_slice(),
        b"St".as_slice(),
        b"Inode".as_slice(),
        b"Path".as_slice(),
    ];
    if ascii_fields(header) != expected {
        return Err(AcquisitionError::Malformed);
    }
    let mut rows = Vec::new();
    let mut malformed_rows = 0_u64;
    for line in lines.filter(|line| line.iter().any(|byte| !byte.is_ascii_whitespace())) {
        match parse_unix_row(line) {
            Ok(Some(row)) => rows.push(row),
            Ok(None) => {}
            Err(_) => malformed_rows = malformed_rows.saturating_add(1),
        }
    }
    Ok(ParsedTable {
        rows,
        malformed_rows,
    })
}

fn parse_unix_row(line: &[u8]) -> Result<Option<ParsedUnixListener>, AcquisitionError> {
    let fields = ascii_field_ranges(line);
    if fields.len() < 7 {
        return Err(AcquisitionError::Malformed);
    }
    let field = |index: usize| &line[fields[index].clone()];
    if !field(0).ends_with(b":") {
        return Err(AcquisitionError::Malformed);
    }
    parse_bounded_ascii_hex(&field(0)[..field(0).len() - 1], 16)?;
    parse_bounded_ascii_hex(field(1), 8)?;
    parse_bounded_ascii_hex(field(2), 8)?;
    let flags = parse_bounded_ascii_hex(field(3), 8)?;
    let socket_type = parse_bounded_ascii_hex(field(4), 4)?;
    parse_bounded_ascii_hex(field(5), 2)?;
    let inode = parse_bounded_ascii_decimal(field(6), 20)?;
    if flags & UNIX_LISTEN_FLAG == 0 || !matches!(socket_type, UNIX_STREAM | UNIX_SEQPACKET) {
        return Ok(None);
    }
    let Some(path_start) = fields.get(7).map(|range| range.start) else {
        return Ok(None);
    };
    let raw_name = trim_ascii_end(&line[path_start..]);
    if raw_name.is_empty() {
        return Ok(None);
    }
    let name_kind = if raw_name.starts_with(b"@") {
        UnixNameKind::Abstract
    } else {
        UnixNameKind::Filesystem
    };
    Ok(Some(ParsedUnixListener {
        inode,
        socket_type: if socket_type == UNIX_STREAM {
            UnixSocketType::Stream
        } else {
            UnixSocketType::Seqpacket
        },
        name_kind,
        raw_name: OsString::from_vec(raw_name.to_vec()),
        name_sha256: unix_name_sha256(raw_name),
    }))
}

fn ascii_fields(line: &[u8]) -> Vec<&[u8]> {
    ascii_field_ranges(line)
        .into_iter()
        .map(|range| &line[range])
        .collect()
}

fn ascii_field_ranges(line: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut fields = Vec::new();
    let mut index = 0;
    while index < line.len() {
        while index < line.len() && line[index].is_ascii_whitespace() {
            index += 1;
        }
        if index == line.len() {
            break;
        }
        let start = index;
        while index < line.len() && !line[index].is_ascii_whitespace() {
            index += 1;
        }
        fields.push(start..index);
    }
    fields
}

fn trim_ascii_end(value: &[u8]) -> &[u8] {
    let end = value
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(0, |index| index + 1);
    &value[..end]
}

fn parse_bounded_ascii_hex(value: &[u8], maximum: usize) -> Result<u64, AcquisitionError> {
    let value = std::str::from_utf8(value).map_err(|_| AcquisitionError::Malformed)?;
    parse_bounded_hex(value, maximum)
}

fn parse_bounded_ascii_decimal(value: &[u8], maximum: usize) -> Result<u64, AcquisitionError> {
    let value = std::str::from_utf8(value).map_err(|_| AcquisitionError::Malformed)?;
    parse_bounded_decimal(value, maximum)
}

fn parse_bounded_hex(value: &str, maximum: usize) -> Result<u64, AcquisitionError> {
    if value.is_empty()
        || value.len() > maximum
        || !value.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return Err(AcquisitionError::Malformed);
    }
    u64::from_str_radix(value, 16).map_err(|_| AcquisitionError::Malformed)
}

fn parse_bounded_decimal(value: &str, maximum: usize) -> Result<u64, AcquisitionError> {
    if value.is_empty() || value.len() > maximum || !value.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(AcquisitionError::Malformed);
    }
    value
        .parse::<u64>()
        .map_err(|_| AcquisitionError::Malformed)
}

fn socket_inode_from_target(target: &OsStr) -> Option<u64> {
    let bytes = target.as_bytes();
    let inode = bytes.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    std::str::from_utf8(inode).ok()?.parse::<u64>().ok()
}

fn strip_deleted_suffix(value: &[u8]) -> &[u8] {
    value.strip_suffix(b" (deleted)").unwrap_or(value)
}

fn safe_basename(path: &[u8]) -> String {
    let basename = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
    if !basename.is_empty()
        && basename.len() <= 128
        && basename
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(byte))
    {
        String::from_utf8(basename.to_vec()).unwrap_or_else(|_| "unreportable".to_string())
    } else {
        "unreportable".to_string()
    }
}

fn reviewed_executable(path: &[u8]) -> String {
    // Capture the identity so it can be validated in the one reviewed Unix
    // listener. Do not add it to the general TCP/Unix owner allowlist.
    if path == SERVICES.uuidd.executable.as_bytes() {
        return SERVICES.uuidd.executable.to_string();
    }
    reviewed_executable_paths()
        .iter()
        .find(|candidate| candidate.as_bytes() == path)
        .map_or_else(
            || UNREVIEWED_EXECUTABLE_PATH.to_string(),
            |candidate| (*candidate).to_string(),
        )
}

fn unix_name_sha256(raw_name: &[u8]) -> String {
    domain_hash(b"fence-unix-name-v1\0", raw_name)
}

fn domain_hash(domain: &[u8], value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(value);
    let digest = digest.finalize();
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn private_unix_sort(
    left: &PrivateUnixListener,
    right: &PrivateUnixListener,
) -> std::cmp::Ordering {
    (
        left.socket_type,
        left.name_kind,
        &left.name_sha256,
        left.socket_inode,
        left.ownership_complete,
    )
        .cmp(&(
            right.socket_type,
            right.name_kind,
            &right.name_sha256,
            right.socket_inode,
            right.ownership_complete,
        ))
}

fn private_tcp_sort(left: &PrivateTcpListener, right: &PrivateTcpListener) -> std::cmp::Ordering {
    (
        left.family,
        left.bind_class,
        left.port,
        left.socket_inode,
        left.socket_uid,
        left.ownership_complete,
    )
        .cmp(&(
            right.family,
            right.bind_class,
            right.port,
            right.socket_inode,
            right.socket_uid,
            right.ownership_complete,
        ))
}

fn excluded_unix_sort(
    left: &ExcludedUnixListener,
    right: &ExcludedUnixListener,
) -> std::cmp::Ordering {
    (
        left.socket_type,
        left.name_kind,
        &left.name_sha256,
        left.access_state,
        left.root_control_candidate,
        left.ownership_complete,
        left.socket_inode,
    )
        .cmp(&(
            right.socket_type,
            right.name_kind,
            &right.name_sha256,
            right.access_state,
            right.root_control_candidate,
            right.ownership_complete,
            right.socket_inode,
        ))
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum SnapdOwner {
    Idle,
    Active(ProcessPin),
    Unverified,
}

impl SnapdOwner {
    fn permits(&self, next: &Self) -> bool {
        match (self, next) {
            (Self::Unverified, _) | (_, Self::Unverified) => false,
            (Self::Active(a), Self::Active(b)) => a == b,
            _ => true,
        }
    }
}

fn private_endpoint_pins(snapshot: &PrivateSnapshot) -> (EndpointPins, SnapdOwner) {
    let mut pins = EndpointPins::new();
    let mut snapd = SnapdOwner::Idle;
    let mut add = |key, inode, owners: &[PrivateOwner], activation: bool| {
        let socket = pins.entry(key).or_default().entry(inode).or_default();
        for owner in owners {
            if activation && owner.key.canonical_executable == SERVICES.snapd.executable {
                for pin in &owner.process_pins {
                    let active = SnapdOwner::Active(pin.clone());
                    snapd = if snapd.permits(&active) {
                        active
                    } else {
                        SnapdOwner::Unverified
                    };
                }
            } else {
                socket.extend(owner.process_pins.iter().cloned());
            }
        }
    };
    for socket in &snapshot.unix_listeners {
        let activation = snapd_socket(&socket.name_sha256);
        if activation
            || socket.name_sha256 == SERVICES.sockets.acpid
            || snapshot.ubuntu26
                && (socket.name_sha256 == crate::hosted_runner::SYSTEM_BUS_NAME_SHA256
                    || ubuntu26::CONTROL_SOCKETS
                        .iter()
                        .any(|entry| entry.name_sha256 == socket.name_sha256))
        {
            add(
                PublicEndpointKey::Unix(
                    socket.socket_type,
                    socket.name_kind,
                    socket.name_sha256.clone(),
                ),
                socket.socket_inode,
                &socket.owners,
                activation,
            );
        }
    }
    for socket in &snapshot.tcp_listeners {
        if snapshot.ubuntu26 && socket.bind_class == BindClass::Wildcard && socket.port == 22 {
            add(
                PublicEndpointKey::Tcp(socket.family, socket.bind_class, socket.port),
                socket.socket_inode,
                &socket.owners,
                false,
            );
        }
    }
    (pins, snapd)
}

fn public_snapshot(private: PrivateSnapshot) -> LocalControlSnapshot {
    let root_container_processes = aggregate_containers(&private.root_container_processes);
    let mut unix_listeners = aggregate_unix_listeners(&private.unix_listeners);
    let mut acpi = unix_listeners
        .iter()
        .filter(|s| s.name_sha256 == SERVICES.sockets.acpid);
    let unverified_acpi =
        acpi.next().is_some_and(|s| !reviewed_acpi_listener(s)) || acpi.next().is_some();
    if private.acpi_unreachable {
        unix_listeners.retain(|s| s.name_sha256 != SERVICES.sockets.acpid);
    }
    // Do not drop a hidden group until all of its members have been verified.
    if private.manager_unreachable {
        for row in &mut unix_listeners {
            if row.name_sha256 == ubuntu26::MANAGER_SHA256 {
                row.runner_reachable = false;
            }
        }
    }
    let tcp_listeners = aggregate_tcp_listeners(&private.tcp_listeners);
    let (endpoint_pins, snapd) = private_endpoint_pins(&private);
    let mut unavailable_inputs = private.unavailable_inputs;
    if private.malformed_row_count > 0 {
        unavailable_inputs.insert(UnavailableReason::MalformedRows);
    }
    let reachability_failures = [
        UnavailableReason::Proc,
        UnavailableReason::UnixTable,
        UnavailableReason::MalformedRows,
    ];
    let reachability_complete = private.unresolved_unix_listener_count == 0
        && reachability_failures
            .iter()
            .all(|reason| !unavailable_inputs.contains(reason));
    if !reachability_complete {
        unavailable_inputs.insert(UnavailableReason::UnixReachability);
    }
    let ownership_failure = unavailable_inputs
        .iter()
        .any(|reason| reason.is_acquisition() || *reason == UnavailableReason::MalformedRows);
    let ownership_complete = reachability_complete
        && !ownership_failure
        && snapd != SnapdOwner::Unverified
        && !unverified_acpi
        && identities_reviewed(&root_container_processes, &unix_listeners, &tcp_listeners)
        && unix_listeners
            .iter()
            .all(|listener| listener.ownership_complete)
        && tcp_listeners
            .iter()
            .all(|listener| listener.ownership_complete);
    if !ownership_complete {
        unavailable_inputs.insert(UnavailableReason::SocketOwnership);
    }
    let scan_status = if unavailable_inputs.is_empty() {
        if private.bounds_exceeded.is_empty() {
            ScanStatus::WithinBounds
        } else {
            ScanStatus::BoundsExceeded
        }
    } else {
        ScanStatus::Unavailable
    };
    let mut snapshot = LocalControlSnapshot {
        endpoint_pins,
        docker_daemon: docker::daemon_pin(&private.root_container_processes).cloned(),
        snapd,
        unverified_acpi,
        verified_manager_count: None,
        ubuntu26: private.ubuntu26,
        scan_status,
        bounds_exceeded: private.bounds_exceeded.into_iter().collect(),
        unavailable_inputs: unavailable_inputs.into_iter().collect(),
        malformed_row_count: private.malformed_row_count,
        unresolved_unix_listener_count: private.unresolved_unix_listener_count,
        inaccessible_root_filesystem_listener_count: private
            .inaccessible_root_filesystem_listener_count,
        reachability_complete,
        ownership_complete,
        root_container_processes,
        unix_listeners,
        tcp_listeners,
    };
    // Keep unrelated startup retry checks unchanged on the ordinary layout.
    // A hidden singleton still needs its full owner proof and private pins.
    if private.manager_unreachable {
        let mut rows = snapshot
            .unix_listeners
            .iter()
            .enumerate()
            .filter(|(_, s)| s.name_sha256 == ubuntu26::MANAGER_SHA256);
        if let Some((i, row)) = rows.next()
            && rows.next().is_none()
            && row.instances == 1
            && manager_members(&snapshot, row).is_some()
        {
            snapshot.unix_listeners.remove(i);
        }
    }
    snapshot
}

fn aggregate_containers(processes: &[PrivateContainer]) -> Vec<RootContainerProcess> {
    let mut grouped = BTreeMap::<(u32, String, String, String), u32>::new();
    for process in processes {
        let key = (
            process.key.uid,
            process.key.executable_basename.clone(),
            process.key.canonical_executable.clone(),
            process.key.unified_cgroup.clone(),
        );
        let count = grouped.entry(key).or_default();
        *count = count.saturating_add(1);
    }
    let mut public = grouped
        .into_iter()
        .map(
            |((uid, executable_basename, canonical_executable, unified_cgroup), instances)| {
                RootContainerProcess {
                    uid,
                    executable_basename,
                    canonical_executable,
                    unified_cgroup,
                    instances,
                }
            },
        )
        .collect::<Vec<_>>();
    public.sort_by(|left, right| {
        (
            &left.executable_basename,
            &left.canonical_executable,
            &left.unified_cgroup,
            left.instances,
        )
            .cmp(&(
                &right.executable_basename,
                &right.canonical_executable,
                &right.unified_cgroup,
                right.instances,
            ))
    });
    public
}

fn public_owners(owners: &[PrivateOwner]) -> Vec<LocalControlOwner> {
    let mut grouped = BTreeMap::<(u32, String, String, String), u32>::new();
    for owner in owners {
        let key = (
            owner.key.uid,
            owner.key.executable_basename.clone(),
            owner.key.canonical_executable.clone(),
            owner.key.unified_cgroup.clone(),
        );
        let count = grouped.entry(key).or_default();
        *count = count.saturating_add(u32::try_from(owner.process_pins.len()).unwrap_or(u32::MAX));
    }
    grouped
        .into_iter()
        .map(
            |((uid, executable_basename, canonical_executable, unified_cgroup), processes)| {
                LocalControlOwner {
                    uid,
                    executable_basename,
                    canonical_executable,
                    unified_cgroup,
                    processes,
                }
            },
        )
        .collect()
}

fn aggregate_unix_listeners(listeners: &[PrivateUnixListener]) -> Vec<UnixListener> {
    let mut grouped = BTreeMap::<
        (
            UnixSocketType,
            UnixNameKind,
            String,
            bool,
            Vec<LocalControlOwner>,
        ),
        u32,
    >::new();
    for listener in listeners {
        let key = (
            listener.socket_type,
            listener.name_kind,
            listener.name_sha256.clone(),
            listener.ownership_complete,
            public_owners(&listener.owners),
        );
        let count = grouped.entry(key).or_default();
        *count = count.saturating_add(1);
    }
    grouped
        .into_iter()
        .map(
            |((socket_type, name_kind, name_sha256, ownership_complete, owners), instances)| {
                UnixListener {
                    socket_type,
                    name_kind,
                    name_sha256,
                    runner_reachable: true,
                    owners,
                    ownership_complete,
                    instances,
                }
            },
        )
        .collect()
}

fn aggregate_tcp_listeners(listeners: &[PrivateTcpListener]) -> Vec<TcpListener> {
    let mut grouped = BTreeMap::<
        (
            InternetAddressFamily,
            BindClass,
            u16,
            bool,
            Vec<LocalControlOwner>,
        ),
        u32,
    >::new();
    for listener in listeners {
        let key = (
            listener.family,
            listener.bind_class,
            listener.port,
            listener.ownership_complete,
            public_owners(&listener.owners),
        );
        let count = grouped.entry(key).or_default();
        *count = count.saturating_add(1);
    }
    grouped
        .into_iter()
        .map(
            |((family, bind_class, port, ownership_complete, owners), instances)| TcpListener {
                family,
                bind_class,
                port,
                owners,
                ownership_complete,
                instances,
            },
        )
        .collect()
}

fn owner_identity_reviewed(owner: &LocalControlOwner) -> bool {
    reviewed_executable_paths().contains(&owner.canonical_executable.as_str())
        && reviewed_cgroup(&owner.unified_cgroup)
}

fn identities_reviewed(
    root_container_processes: &[RootContainerProcess],
    unix_listeners: &[UnixListener],
    tcp_listeners: &[TcpListener],
) -> bool {
    root_container_processes
        .iter()
        .all(root_container_identity_reviewed)
        && unix_listeners.iter().all(unix_listener_identities_reviewed)
        && tcp_listeners.iter().all(tcp_listener_identities_reviewed)
}

fn unix_listener_identities_reviewed(listener: &UnixListener) -> bool {
    if listener.name_sha256 == SERVICES.sockets.acpid {
        return reviewed_acpi_listener(listener);
    }
    if activation_socket(&listener.name_sha256) {
        // Missing owners are handled separately by the bounded startup retry.
        return (!listener.ownership_complete && listener.owners.is_empty())
            || reviewed_activation_listener(listener);
    }
    listener.owners.iter().all(|owner| {
        owner_identity_reviewed(owner)
            || (listener.name_kind == UnixNameKind::Filesystem
                && listener.socket_type == UnixSocketType::Stream
                && listener.name_sha256 == ubuntu26::LOGIN_SOCKET_SHA256
                && exact_root_service(owner, SERVICES.logind))
    })
}

fn tcp_listener_identities_reviewed(listener: &TcpListener) -> bool {
    listener.owners.iter().all(|owner| {
        owner_identity_reviewed(owner)
            || (listener.bind_class == BindClass::Wildcard
                && listener.port == 22
                && exact_root_service(owner, SERVICES.sshd))
    })
}

fn exact_root_service(owner: &LocalControlOwner, service: Service) -> bool {
    owner.uid == 0 && exact_service(owner, service)
}

fn exact_service(owner: &LocalControlOwner, service: Service) -> bool {
    owner.processes == 1
        && owner.executable_basename == service.basename()
        && owner.canonical_executable == service.executable
        && owner.unified_cgroup == service.cgroup
}

fn root_container_identity_reviewed(process: &RootContainerProcess) -> bool {
    reviewed_executable_paths().contains(&process.canonical_executable.as_str())
        && reviewed_cgroup(&process.unified_cgroup)
}

fn reviewed_cgroup(value: &str) -> bool {
    if value == "/" || value == SERVICES.common.systemd.cgroup {
        return true;
    }
    let service = value
        .strip_prefix("/system.slice/")
        .or_else(|| value.strip_prefix("/azure.slice/"));
    service.is_some_and(|name| {
        name.len() <= 128
            && name.ends_with(".service")
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._@:+-".contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fence-local-control-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir_all(path.join("net")).unwrap();
            Self(path)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct TestSocketAccess {
        states: BTreeMap<Vec<u8>, FilesystemSocketAccess>,
        failure: Cell<Option<SocketProbeFailure>>,
    }

    impl UnixSocketAccess for TestSocketAccess {
        fn identity(&self, path: &OsStr) -> FilesystemSocketIdentity {
            match self.inspect(path) {
                FilesystemSocketAccess::Reachable { owner_uid }
                | FilesystemSocketAccess::Unreachable { owner_uid } => {
                    FilesystemSocketIdentity::Present { owner_uid }
                }
                FilesystemSocketAccess::Absent => FilesystemSocketIdentity::Absent,
                FilesystemSocketAccess::Unavailable => FilesystemSocketIdentity::Unavailable,
            }
        }

        fn inspect_batch(
            &self,
            paths: &[(&OsStr, FilesystemSocketIdentity)],
        ) -> Vec<FilesystemSocketAccess> {
            paths.iter().map(|(path, _)| self.inspect(path)).collect()
        }

        fn reset_probe_failure(&self) {
            self.failure.set(None);
        }

        fn first_probe_failure(&self) -> Option<SocketProbeFailure> {
            self.failure.get()
        }
    }

    impl TestSocketAccess {
        fn inspect(&self, path: &OsStr) -> FilesystemSocketAccess {
            self.states
                .get(path.as_bytes())
                .copied()
                .unwrap_or(FilesystemSocketAccess::Unavailable)
        }
    }

    struct EveryFenceProcess;

    impl CurrentFenceOwner for EveryFenceProcess {
        fn owns_process(
            &self,
            _pid: u32,
            _start_time_ticks: u64,
            _executable_device: u64,
            _executable_inode: u64,
        ) -> bool {
            true
        }
    }

    fn owner(
        uid: u32,
        executable_basename: &str,
        canonical_executable: &str,
        unified_cgroup: &str,
    ) -> LocalControlOwner {
        LocalControlOwner {
            uid,
            executable_basename: executable_basename.to_string(),
            canonical_executable: canonical_executable.to_string(),
            unified_cgroup: unified_cgroup.to_string(),
            processes: 1,
        }
    }

    fn systemd_owner() -> LocalControlOwner {
        owner(0, "systemd", "/usr/lib/systemd/systemd", "/init.scope")
    }

    fn uuid_listener(observed: &mut LocalControlObservation) -> &mut UnixListener {
        observed
            .snapshot
            .unix_listeners
            .iter_mut()
            .find(|listener| {
                listener.name_sha256
                    == "e84916b142c7b55bdf364843e9360867ec403fc602cfb662c95d6299ebfb8e77"
            })
            .unwrap()
    }

    fn active_uuid_observation() -> LocalControlObservation {
        let mut active = accepted_observation();
        uuid_listener(&mut active).owners.push(owner(
            103,
            "uuidd",
            "/usr/sbin/uuidd",
            "/system.slice/uuidd.service",
        ));
        active
    }

    #[test]
    fn uuid_activation_and_idle_are_valid_at_startup_lockdown_and_resident_checks() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let idle = accepted_observation();
        let active = active_uuid_observation();
        // Startup can encounter either state. Both modes also verify during setup
        // and continuously after readiness, including a daemon timeout to idle.
        for observation in [&idle, &active] {
            verify_reviewed_local_control_observation(&inventory, observation).unwrap();
        }
        for (before, after) in [(&idle, &active), (&active, &idle), (&active, &active)] {
            verify_local_control_observation(&before.snapshot, after).unwrap();
            verify_no_additive_local_control_since(&inventory, &before.snapshot, after).unwrap();
        }
    }

    #[test]
    fn uuid_acquisition_reviews_the_complete_endpoint_not_just_the_executable() {
        let mut private = empty_private();
        let systemd = private_owner(0, true, &[1]);
        let mut uuidd = private_owner(103, true, &[42]);
        uuidd.key.executable_basename = "uuidd".to_string();
        uuidd.key.canonical_executable = reviewed_executable(b"/usr/sbin/uuidd");
        uuidd.key.unified_cgroup = "/system.slice/uuidd.service".to_string();
        private.unix_listeners.push(PrivateUnixListener {
            socket_inode: 10,
            socket_type: UnixSocketType::Stream,
            name_kind: UnixNameKind::Filesystem,
            name_sha256: unix_name_sha256(b"/run/uuidd/request"),
            owners: vec![systemd, uuidd.clone()],
            ownership_complete: true,
        });
        let reviewed = public_snapshot(private.clone());
        assert_eq!(reviewed.scan_status, ScanStatus::WithinBounds);
        assert!(ownership_detail(&reviewed, MissingOwnerRetry::Never).is_empty());
        private.unix_listeners[0].name_sha256 = unix_name_sha256(b"/run/other/request");
        let unreviewed = public_snapshot(private.clone());
        assert!(
            unreviewed
                .unavailable_inputs
                .contains(&UnavailableReason::SocketOwnership)
        );
        assert_eq!(
            ownership_detail(&unreviewed, MissingOwnerRetry::Never),
            BTreeSet::from([
                OwnershipDetail::IdentityNotReviewed,
                OwnershipDetail::UnixSocketCheckFailed
            ])
        );
        private.unix_listeners.clear();
        private.tcp_listeners.push(PrivateTcpListener {
            socket_inode: 11,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 22,
            owners: vec![uuidd],
            ownership_complete: true,
        });
        assert!(
            public_snapshot(private)
                .unavailable_inputs
                .contains(&UnavailableReason::SocketOwnership)
        );
    }

    #[test]
    fn uuid_transition_never_hides_unreviewed_socket_or_owner_changes() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let idle = accepted_observation();
        type Change = fn(&mut UnixListener);
        let changes: &[(&str, Change)] = &[
            ("missing systemd", |l| {
                l.owners.remove(0);
            }),
            ("empty", |l| l.owners.clear()),
            ("uuid root", |l| l.owners[1].uid = 0),
            ("uuid user uid", |l| l.owners[1].uid = 1001),
            ("uuid uid upper boundary", |l| l.owners[1].uid = 1000),
            ("wrong executable", |l| {
                l.owners[1].canonical_executable = "/tmp/uuidd".into()
            }),
            ("wrong basename", |l| {
                l.owners[1].executable_basename = "other".into()
            }),
            ("other service", |l| {
                l.owners[1].unified_cgroup = "/system.slice/other.service".into()
            }),
            ("child cgroup", |l| {
                l.owners[1].unified_cgroup.push_str("/child")
            }),
            ("uuid twice", |l| l.owners[1].processes = 2),
            ("zero uuid", |l| l.owners[1].processes = 0),
            ("duplicate uuid", |l| l.owners.push(l.owners[1].clone())),
            ("wrong systemd uid", |l| l.owners[0].uid = 1),
            ("wrong systemd group", |l| {
                l.owners[0].unified_cgroup = "/system.slice/other.service".into()
            }),
            ("systemd twice", |l| l.owners[0].processes = 2),
            ("socket incomplete", |l| l.ownership_complete = false),
            ("socket unreachable", |l| l.runner_reachable = false),
            ("duplicate socket", |l| l.instances = 2),
            ("no socket", |l| l.instances = 0),
            ("abstract", |l| l.name_kind = UnixNameKind::Abstract),
            ("seqpacket", |l| l.socket_type = UnixSocketType::Seqpacket),
            ("other socket", |l| {
                l.name_sha256 = unix_name_sha256(b"/run/other/request")
            }),
        ];
        for &(label, change) in changes {
            let mut observed = active_uuid_observation();
            change(uuid_listener(&mut observed));
            assert!(
                verify_reviewed_local_control_observation(&inventory, &observed).is_err(),
                "startup: {label}"
            );
            assert!(
                verify_local_control_observation(&idle.snapshot, &observed).is_err(),
                "resident: {label}"
            );
            assert!(
                verify_no_additive_local_control_since(&inventory, &idle.snapshot, &observed)
                    .is_err(),
                "lockdown: {label}"
            );
        }
    }

    #[test]
    fn uuid_activation_cannot_authorize_new_endpoints_or_mask_unrelated_drift() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let idle = accepted_observation();
        let active = active_uuid_observation();
        let mut absent = idle.clone();
        absent
            .snapshot
            .unix_listeners
            .retain(|l| l.name_sha256 != unix_name_sha256(b"/run/uuidd/request"));
        assert!(verify_local_control_observation(&absent.snapshot, &active).is_err());
        assert!(
            verify_no_additive_local_control_since(&inventory, &absent.snapshot, &active).is_err()
        );
        assert!(verify_local_control_observation(&active.snapshot, &absent).is_err());
        let mut changed = active.clone();
        changed.snapshot.tcp_listeners[0].port += 1;
        assert!(verify_local_control_observation(&idle.snapshot, &changed).is_err());
        let mut changed = active.clone();
        changed.snapshot.unix_listeners[0].owners[0].processes += 1;
        assert!(verify_local_control_observation(&idle.snapshot, &changed).is_err());
        let mut changed = active.clone();
        uuid_listener(&mut changed).owners[1].uid += 1;
        assert!(verify_local_control_observation(&active.snapshot, &changed).is_err());
        let mut changed = active;
        changed
            .snapshot
            .unavailable_inputs
            .push(UnavailableReason::SocketOwnership);
        assert!(verify_local_control_observation(&idle.snapshot, &changed).is_err());
    }

    fn accepted_observation() -> LocalControlObservation {
        let systemd = systemd_owner();
        let multipathd = owner(
            0,
            "multipathd",
            "/usr/sbin/multipathd",
            "/system.slice/multipathd.service",
        );
        let dockerd = owner(
            0,
            "dockerd",
            "/usr/bin/dockerd",
            "/system.slice/docker.service",
        );
        let journald = owner(
            0,
            "systemd-journald",
            "/usr/lib/systemd/systemd-journald",
            "/system.slice/systemd-journald.service",
        );
        let dbus = owner(
            101,
            "dbus-daemon",
            "/usr/bin/dbus-daemon",
            "/system.slice/dbus.service",
        );
        let unix = [
            (
                UnixNameKind::Abstract,
                "2098ac544ed7672deda4863cf7f1ec11fd3916b31f7f02f8b1190394218612ec",
                vec![multipathd, systemd.clone()],
            ),
            (
                UnixNameKind::Abstract,
                "caf0d5ac99f3b95f921556138b2adbf4ceb0e8d48c61ef23d5180aa480b45743",
                vec![systemd.clone()],
            ),
            (
                UnixNameKind::Filesystem,
                "1f76b0a726958dc80a872b9ae4fb414457f7ee9cc80f419ff7dfc509f236e469",
                vec![systemd.clone()],
            ),
            (
                UnixNameKind::Filesystem,
                "2a5962ed41259a31b1587bcae589fcee6b9d6767ef064ac317e6d398b96a81f2",
                vec![dockerd, systemd.clone()],
            ),
            (
                UnixNameKind::Filesystem,
                "68c0b0a26da3ac420889ddd0ab629df3f9defb482cf5a9daf7fdcd28ee545f29",
                vec![systemd.clone(), journald],
            ),
            (
                UnixNameKind::Filesystem,
                "8b5e213b2b72a7033476e1f46afb302f0e4123c6e6fd746f77eeb744050e3b91",
                vec![systemd.clone(), dbus],
            ),
            (
                UnixNameKind::Filesystem,
                "ac10a069436547a18b02df8078e06421de7fc8953887fcc32f817af06b1b09bb",
                vec![systemd.clone()],
            ),
            (
                UnixNameKind::Filesystem,
                SERVICES.sockets.acpid,
                vec![
                    owner(0, "acpid", SERVICES.acpid.executable, SERVICES.acpid.cgroup),
                    systemd.clone(),
                ],
            ),
            (
                UnixNameKind::Filesystem,
                "ded56518cb66a7ddcdf9434f3280745cbb457869ea692d34cf0df494949bca96",
                vec![systemd.clone()],
            ),
            (
                UnixNameKind::Filesystem,
                "e84916b142c7b55bdf364843e9360867ec403fc602cfb662c95d6299ebfb8e77",
                vec![systemd.clone()],
            ),
            (
                UnixNameKind::Filesystem,
                "f7978cc2493e0ecd56d54a3f49e36c3bde79b3ac281baa0a0aed0efab0898c23",
                vec![systemd.clone()],
            ),
        ]
        .into_iter()
        .map(|(name_kind, name_sha256, owners)| UnixListener {
            socket_type: UnixSocketType::Stream,
            name_kind,
            name_sha256: name_sha256.to_string(),
            runner_reachable: true,
            owners,
            ownership_complete: true,
            instances: 1,
        })
        .collect();
        LocalControlObservation {
            status: ObservationStatus::Stable,
            stable: true,
            attempts: 1,
            interval_milliseconds: 50,
            limits: LocalControlLimits::reviewed(),
            socket_probe_failure: None,
            hosted_guard_failure: None,
            tcp_mismatch: None,
            unix_owner: None,
            unix_service: None,
            snapshot: LocalControlSnapshot {
                docker_daemon: None,
                ubuntu26: false,
                endpoint_pins: BTreeMap::new(),
                snapd: SnapdOwner::Idle,
                unverified_acpi: false,
                verified_manager_count: None,
                scan_status: ScanStatus::WithinBounds,
                bounds_exceeded: Vec::new(),
                unavailable_inputs: Vec::new(),
                malformed_row_count: 0,
                unresolved_unix_listener_count: 0,
                inaccessible_root_filesystem_listener_count: 14,
                reachability_complete: true,
                ownership_complete: true,
                root_container_processes: vec![
                    RootContainerProcess {
                        uid: 0,
                        executable_basename: "containerd".to_string(),
                        canonical_executable: "/usr/bin/containerd".to_string(),
                        unified_cgroup: "/system.slice/containerd.service".to_string(),
                        instances: 1,
                    },
                    RootContainerProcess {
                        uid: 0,
                        executable_basename: "dockerd".to_string(),
                        canonical_executable: "/usr/bin/dockerd".to_string(),
                        unified_cgroup: "/system.slice/docker.service".to_string(),
                        instances: 1,
                    },
                ],
                unix_listeners: unix,
                tcp_listeners: vec![
                    TcpListener {
                        family: InternetAddressFamily::Ipv4,
                        bind_class: BindClass::Wildcard,
                        port: 22,
                        owners: vec![systemd.clone()],
                        ownership_complete: true,
                        instances: 1,
                    },
                    TcpListener {
                        family: InternetAddressFamily::Ipv6,
                        bind_class: BindClass::Wildcard,
                        port: 22,
                        owners: vec![systemd],
                        ownership_complete: true,
                        instances: 1,
                    },
                ],
            },
        }
    }

    fn assert_unreviewed_standard_reduction(
        accepted: &AcceptedLocalControlInventoryV2,
        observed: &LocalControlObservation,
    ) {
        let error = verify_no_additive_local_control_observation(accepted, observed).unwrap_err();
        assert_eq!(
            error.kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Removed)
        );
        assert_eq!(error.code, "local_control_inventory_unreviewed_reduction");
    }

    pub(super) fn empty_private() -> PrivateSnapshot {
        PrivateSnapshot {
            additional: additional::Candidates::default(),
            hosted_sockets: [None, None],
            publications: BTreeMap::new(),
            tcp_mismatch: None,
            unix_rejections: BTreeMap::new(),
            ubuntu26: false,
            acpi_unreachable: false,
            manager_unreachable: false,
            bounds_exceeded: BTreeSet::new(),
            unavailable_inputs: BTreeSet::new(),
            malformed_row_count: 0,
            unresolved_unix_listener_count: 0,
            inaccessible_root_filesystem_listener_count: 0,
            excluded_unix_listeners: Vec::new(),
            root_container_processes: Vec::new(),
            unix_listeners: Vec::new(),
            tcp_listeners: Vec::new(),
        }
    }

    pub(super) fn private_owner(uid: u32, reviewed: bool, pins: &[u32]) -> PrivateOwner {
        let (executable, cgroup) = if reviewed {
            ("/usr/lib/systemd/systemd", "/init.scope")
        } else {
            (UNREVIEWED_EXECUTABLE_PATH, UNREVIEWED_CGROUP)
        };
        PrivateOwner {
            key: PrivateOwnerKey {
                uid,
                executable_basename: "systemd".to_string(),
                canonical_executable: executable.to_string(),
                unified_cgroup: cgroup.to_string(),
                executable_path_fingerprint: "private-executable-fingerprint".to_string(),
                cgroup_fingerprint: Some("private-cgroup-fingerprint".to_string()),
            },
            identity_complete: reviewed,
            process_pins: pins
                .iter()
                .map(|pid| ProcessPin {
                    pid: *pid,
                    start_time_ticks: u64::from(*pid) + 100,
                    executable_device: 7,
                    executable_inode: 9,
                })
                .collect(),
        }
    }

    pub(super) fn hosted_proxy() -> ParsedTcpListener {
        ParsedTcpListener {
            address: Ipv4Addr::LOCALHOST.into(),
            cookie: 31,
            cgroup_id: Some(41),
            inode: 42,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 8080,
        }
    }

    #[test]
    fn hosted_socket_requires_complete_exclusive_ownership_and_matching_role() {
        let proxy = hosted_proxy();
        let owner = private_owner(0, false, &[47]);
        let check =
            |row: &ParsedTcpListener, owners: &[PrivateOwner], complete, role: Option<usize>| {
                hosted_socket(row, owners, complete, |pin, _| {
                    role.filter(|_| pin.pid == 47)
                })
            };
        let owners = std::slice::from_ref(&owner);
        assert_eq!(check(&proxy, owners, true, Some(0)), Some(0));
        assert_eq!(check(&proxy, owners, true, None), None);
        assert_eq!(check(&proxy, owners, true, Some(1)), None);
        let resolver = ParsedTcpListener {
            port: 53,
            ..hosted_proxy()
        };
        assert_eq!(check(&resolver, owners, true, Some(1)), Some(1));
        assert_eq!(check(&resolver, owners, true, Some(0)), None);
        assert_eq!(check(&proxy, owners, false, Some(0)), None);
        for invalid in [
            vec![],
            vec![owner.clone(), private_owner(0, true, &[1])],
            vec![private_owner(0, false, &[47, 48])],
            vec![private_owner(0, false, &[48])],
            vec![private_owner(1, false, &[47])],
            vec![private_owner(0, true, &[47])],
        ] {
            assert_eq!(check(&proxy, &invalid, true, Some(0)), None);
        }
        for changed in [
            ParsedTcpListener {
                socket_uid: 1,
                ..hosted_proxy()
            },
            ParsedTcpListener {
                bind_class: BindClass::Wildcard,
                ..hosted_proxy()
            },
            ParsedTcpListener {
                bind_class: BindClass::OtherLocal,
                ..hosted_proxy()
            },
            ParsedTcpListener {
                cookie: u64::MAX,
                ..hosted_proxy()
            },
            ParsedTcpListener {
                cookie: 0,
                ..hosted_proxy()
            },
            ParsedTcpListener {
                port: 0,
                ..hosted_proxy()
            },
        ] {
            assert_eq!(check(&changed, owners, true, Some(0)), None);
        }
    }

    fn hosted_guard() -> HostedEgress {
        HostedEgress {
            pair: None,
            relay: Default::default(),
            guards: Default::default(),
            committed: Default::default(),
            proxy: Default::default(),
            resolver: Default::default(),
            udp: Default::default(),
            late_resolver: Default::default(),
            listener_retried: Default::default(),
            drift: Default::default(),
            first_failure: Default::default(),
        }
    }

    fn hosted_sample(proxy: bool, resolver: bool) -> PrivateSnapshot {
        PrivateSnapshot {
            ubuntu26: true,
            hosted_sockets: [
                proxy.then(hosted_proxy),
                resolver.then(|| ParsedTcpListener {
                    cookie: 13,
                    cgroup_id: Some(42),
                    inode: 46,
                    port: 53,
                    ..hosted_proxy()
                }),
            ],
            ..empty_private()
        }
    }

    fn observe_hosted(
        guard: &HostedEgress,
        samples: impl IntoIterator<Item = PrivateSnapshot>,
        retry: MissingOwnerRetry<'_>,
        recheck: &dyn Fn() -> bool,
    ) -> LocalControlObservation {
        let mut samples = samples.into_iter();
        let observed = observe_local_control_with(
            None,
            || samples.next().expect("unexpected resample"),
            || {},
            retry,
            &TestSocketAccess::default(),
            Some(HostedScan {
                guard,
                recheck,
                challenge: &|_| false,
            }),
        );
        assert!(samples.next().is_none(), "unused hosted samples");
        observed
    }

    #[test]
    fn late_proxy_requires_an_entire_verified_pair_within_the_original_budget() {
        let expected = public_snapshot(hosted_sample(true, true));
        let retry = MissingOwnerRetry::Reviewed(&expected);
        for resolver in [true, false] {
            for missing in 0..=2 * STABILITY_ATTEMPTS {
                let guard = hosted_guard();
                let waited = missing.div_ceil(2);
                let attempts = (waited + 1).min(STABILITY_ATTEMPTS);
                let checks = std::cell::Cell::new(0);
                let result = observe_hosted(
                    &guard,
                    (0..attempts * 2).map(|i| hosted_sample(i >= missing, resolver)),
                    retry,
                    &|| {
                        checks.set(checks.get() + 1);
                        true
                    },
                );
                assert_eq!(result.attempts, attempts);
                assert_eq!(checks.get(), waited);
                assert_eq!(guard.listener_retried(), missing > 0);
                if waited < STABILITY_ATTEMPTS {
                    assert!(
                        verify_reviewed_local_control_snapshot(&expected, &result, None).is_ok()
                    );
                    assert!(guard.first_failure.get().is_none());
                    assert_eq!(guard.proxy.get(), Some(&hosted_proxy()));
                } else {
                    assert!(verify_complete_local_control_observation(&result).is_err());
                    let reason = if missing == 2 * STABILITY_ATTEMPTS {
                        OwnershipDetail::HostedListenerTimeout
                    } else {
                        OwnershipDetail::HostedListenerLate
                    };
                    assert_eq!(guard.first_failure.get(), Some(&reason));
                }
            }
        }
    }

    #[test]
    fn post_timeout_samples_can_explain_but_never_recover_a_failed_startup() {
        use HostedAfterTimeout::*;
        let expected = public_snapshot(hosted_sample(true, true));
        for dns in [true, false] {
            let guard = hosted_guard();
            let observed = observe_hosted(
                &guard,
                (0..2 * STABILITY_ATTEMPTS).map(|_| hosted_sample(false, dns)),
                MissingOwnerRetry::Reviewed(&expected),
                &|| true,
            );
            let check = |a, b, pins| {
                let mut samples = [a, b].into_iter();
                let outcome = hosted_after_timeout(
                    &guard,
                    &expected,
                    Instant::now() + OBSERVATION_TIMEOUT,
                    || samples.next().expect("unexpected third sample"),
                    || pins,
                    |_| {},
                );
                assert!(samples.next().is_none());
                assert!(guard.proxy.get().is_none());
                assert_eq!(
                    guard.resolver.get(),
                    Some(&hosted_sample(false, dns).hosted_sockets[1])
                );
                assert_eq!(
                    guard.first_failure.get(),
                    Some(&OwnershipDetail::HostedListenerTimeout)
                );
                assert_eq!(
                    guard.observe_bindings(&hosted_sample(true, dns).hosted_sockets),
                    HostedBinding::Rejected
                );
                assert!(
                    verify_reviewed_local_control_snapshot(&expected, &observed, None).is_err()
                );
                outcome
            };
            let absent = hosted_sample(false, dns);
            let late = hosted_sample(true, dns);
            for (a, b, outcome, label) in [
                (false, false, StillAbsent, "still_absent"),
                (false, true, LateUnconfirmed, "late_unconfirmed"),
                (true, true, LateVerified, "late_verified"),
                (true, false, Changed, "changed"),
            ] {
                let result = check(hosted_sample(a, dns), hosted_sample(b, dns), Ok(()));
                assert_eq!(result, outcome);
                assert_eq!(serde_json::json!(result), label);
            }
            let mut replacement = late.clone();
            replacement.hosted_sockets[0].as_mut().unwrap().cookie += 1;
            assert_eq!(check(late.clone(), replacement, Ok(())), Changed);
            assert_eq!(check(absent, hosted_sample(false, !dns), Ok(())), Changed);
            for (reason, outcome) in [
                (OwnershipDetail::HostedServiceChanged, Changed),
                (OwnershipDetail::HostedPairMissing, Changed),
                (OwnershipDetail::HostedDirectoryGuardUnverified, Unverified),
                (OwnershipDetail::HostedPairUnverified, Unverified),
            ] {
                assert_eq!(check(late.clone(), late.clone(), Err(reason)), outcome);
            }
            let mut malformed = late.clone();
            malformed.malformed_row_count = 1;
            let mut bounded = late.clone();
            bounded.bounds_exceeded.insert(BoundReason::Processes);
            for bad in [
                malformed,
                bounded,
                owned_listeners(),
                PrivateSnapshot::unavailable(UnavailableReason::SocketOwnership),
            ] {
                let result = check(bad.clone(), bad, Ok(()));
                assert_eq!(result, Unverified);
                assert_eq!(serde_json::json!(result), "unverified");
            }
            assert_eq!(check(late, owned_listeners(), Ok(())), Unverified);
        }
    }

    #[test]
    fn post_timeout_diagnostics_require_a_latched_timeout_and_remaining_time() {
        let guard = hosted_guard();
        let expected = public_snapshot(hosted_sample(true, false));
        let no_work = |deadline| {
            assert_eq!(
                hosted_after_timeout(
                    &guard,
                    &expected,
                    deadline,
                    || panic!("unexpected sample"),
                    || panic!("unexpected recheck"),
                    |_| panic!("unexpected delay")
                ),
                HostedAfterTimeout::Unverified
            );
        };
        guard.observe_bindings(&[None, None]);
        no_work(Instant::now() + OBSERVATION_TIMEOUT);
        guard.reject_binding(OwnershipDetail::HostedListenerTimeout);
        no_work(Instant::now());
        guard.commit_no_restore();
        no_work(Instant::now() + OBSERVATION_TIMEOUT);
    }

    #[test]
    fn pending_proxy_cannot_hide_an_incomplete_or_unreviewed_inventory() {
        let expected = public_snapshot(hosted_sample(true, false));
        let retry = MissingOwnerRetry::Reviewed(&expected);
        let missing = hosted_sample(false, false);
        let mut bounded = missing.clone();
        bounded.bounds_exceeded.insert(BoundReason::Processes);
        let mut malformed = missing.clone();
        malformed.malformed_row_count = 1;
        let mut partial = owned_listeners();
        partial.tcp_listeners[0].ownership_complete = false;
        let mut unknown = owned_listeners();
        unknown.tcp_listeners[0].owners = vec![private_owner(0, false, &[2])];
        for bad in [
            bounded,
            malformed,
            partial,
            unknown,
            owned_listeners(),
            without_tcp_owner(owned_listeners()),
            PrivateSnapshot::unavailable(UnavailableReason::Ipv4Table),
        ] {
            for second in [bad.clone(), hosted_sample(true, false)] {
                let guard = hosted_guard();
                let result = observe_hosted(&guard, [bad.clone(), second], retry, &|| {
                    panic!("unexpected recheck")
                });
                assert!(verify_complete_local_control_observation(&result).is_err());
                assert!(!guard.listener_retried());
                assert_eq!(
                    guard.first_failure.get(),
                    Some(&OwnershipDetail::HostedListenerUnverified)
                );
            }
        }
        for retry in [
            MissingOwnerRetry::Never,
            MissingOwnerRetry::Baseline(&expected),
        ] {
            let guard = hosted_guard();
            let result =
                observe_hosted(&guard, [missing.clone(), missing.clone()], retry, &|| false);
            assert!(verify_complete_local_control_observation(&result).is_err());
            assert!(!guard.listener_retried());
        }
    }

    #[test]
    fn waiting_for_proxy_never_rebases_the_resolver_or_ignores_failed_guards() {
        let expected = public_snapshot(hosted_sample(true, true));
        let retry = MissingOwnerRetry::Reviewed(&expected);
        let mut replaced = hosted_sample(true, true);
        replaced.hosted_sockets[1].as_mut().unwrap().cookie += 1;
        for (a, b) in [
            (hosted_sample(false, true), hosted_sample(true, false)),
            (hosted_sample(false, false), hosted_sample(false, true)),
            (hosted_sample(false, true), replaced),
        ] {
            let guard = hosted_guard();
            let result = observe_hosted(&guard, [a, b], retry, &|| panic!("unexpected recheck"));
            assert!(verify_complete_local_control_observation(&result).is_err());
            assert_eq!(
                guard.first_failure.get(),
                Some(&OwnershipDetail::HostedListenerChanged)
            );
        }
        let guard = hosted_guard();
        let result = observe_hosted(
            &guard,
            [hosted_sample(false, true), hosted_sample(true, true)],
            retry,
            &|| {
                guard.reject_binding(OwnershipDetail::HostedServiceChanged);
                false
            },
        );
        assert!(verify_complete_local_control_observation(&result).is_err());
        assert_eq!(
            guard.first_failure.get(),
            Some(&OwnershipDetail::HostedServiceChanged)
        );
        assert!(!guard.listener_retried());
    }

    #[test]
    fn proxy_loss_after_a_single_late_sighting_stops_the_scan() {
        let guard = hosted_guard();
        let expected = public_snapshot(hosted_sample(true, false));
        let observed = observe_hosted(
            &guard,
            [false, true, false, true].map(|present| hosted_sample(present, false)),
            MissingOwnerRetry::Reviewed(&expected),
            &|| true,
        );
        assert!(verify_complete_local_control_observation(&observed).is_err());
        assert_eq!(
            guard.first_failure.get(),
            Some(&OwnershipDetail::HostedListenerMissing)
        );
    }

    #[test]
    fn hosted_socket_pins_cannot_be_rebased_during_or_after_startup() {
        use HostedBinding::*;
        let initial = hosted_sample(true, false).hosted_sockets;
        let duplicate = hosted_guard();
        assert_eq!(
            duplicate.observe_bindings(&[Some(hosted_proxy()), Some(hosted_proxy())]),
            Rejected
        );
        assert_eq!(
            duplicate.first_failure.get(),
            Some(&OwnershipDetail::HostedListenerDuplicate)
        );
        for changed in [
            [None, None],
            hosted_sample(true, true).hosted_sockets,
            [
                Some(ParsedTcpListener {
                    cookie: 14,
                    ..hosted_proxy()
                }),
                None,
            ],
            [
                Some(ParsedTcpListener {
                    port: 8081,
                    ..hosted_proxy()
                }),
                None,
            ],
            [
                Some(ParsedTcpListener {
                    inode: 67,
                    ..hosted_proxy()
                }),
                None,
            ],
        ] {
            let guard = hosted_guard();
            assert_eq!(guard.observe_bindings(&initial), Verified);
            assert_eq!(guard.observe_bindings(&initial), Verified);
            let expected = if changed[0].is_none() {
                OwnershipDetail::HostedListenerMissing
            } else {
                OwnershipDetail::HostedListenerChanged
            };
            assert_eq!(guard.observe_bindings(&changed), Rejected);
            assert_eq!(guard.observe_bindings(&initial), Rejected);
            assert_eq!(guard.first_failure.get(), Some(&expected));
        }
    }

    #[test]
    fn unverified_late_resolver_latches_drift() {
        let guard = hosted_guard();
        let initial = hosted_sample(true, false).hosted_sockets;
        let late = hosted_sample(true, true).hosted_sockets;
        assert_eq!(guard.observe_bindings(&initial), HostedBinding::Verified);
        guard.commit_no_restore();
        assert_eq!(guard.observe_bindings(&late), HostedBinding::Rejected);
        assert_eq!(
            guard.first_failure.get(),
            Some(&OwnershipDetail::HostedListenerChanged)
        );
        assert_eq!(guard.observe_bindings(&initial), HostedBinding::Rejected);
    }

    #[test]
    fn challenge_cannot_confirm_a_replaced_or_ambiguous_socket() {
        let row = hosted_proxy();
        assert!(unchanged_listener(&row, std::slice::from_ref(&row)));
        assert!(!unchanged_listener(&row, &[]));
        let mut other = row.clone();
        other.cookie += 1;
        assert!(!unchanged_listener(&row, std::slice::from_ref(&other)));
        other.address = Ipv4Addr::UNSPECIFIED.into();
        assert!(!unchanged_listener(&row, &[row.clone(), other]));
    }

    #[test]
    fn hosted_group_and_udp_pins_reject_missing_inherited_or_replaced_sockets() {
        let guard = hosted_guard();
        let tcp = hosted_sample(true, true).hosted_sockets;
        let dns = ParsedTcpListener {
            cookie: 73,
            inode: 83,
            ..tcp[1].clone().unwrap()
        };
        let pin = |row| guard.pin_sockets([41, 42], &tcp, [row, None]);
        assert!(pin(Some(dns.clone())).is_ok());
        assert!(pin(None).is_err());
        for changed in [
            ParsedTcpListener {
                cookie: 13,
                ..dns.clone()
            },
            ParsedTcpListener {
                cgroup_id: None,
                ..dns.clone()
            },
            ParsedTcpListener {
                cgroup_id: Some(41),
                ..dns.clone()
            },
            ParsedTcpListener {
                inode: 84,
                ..dns.clone()
            },
            ParsedTcpListener {
                cookie: 75,
                ..dns.clone()
            },
        ] {
            assert!(pin(Some(changed)).is_err());
        }
        let udp = [Some(dns), None];
        assert!(
            hosted_guard()
                .pin_sockets([43, 42], &tcp, udp.clone())
                .is_err()
        );
        assert!(guard.pin_sockets([41, 42], &tcp, udp).is_ok());
    }

    #[test]
    fn late_resolver_must_pass_a_single_verified_transition() {
        let initial = hosted_sample(true, false);
        let late = hosted_sample(true, true);
        let dns = ParsedTcpListener {
            cookie: 73,
            inode: 83,
            ..late.hosted_sockets[1].clone().unwrap()
        };
        for committed in [false, true] {
            for failure in [
                "none",
                "challenge",
                "guard",
                "mixed",
                "address",
                "incomplete",
            ] {
                let guard = hosted_guard();
                let mut udp = dns.clone();
                if failure == "address" {
                    udp.address = [127, 0, 0, 2].into();
                }
                guard
                    .pin_sockets([41, 42], &initial.hosted_sockets, [Some(udp), None])
                    .unwrap();
                assert_eq!(
                    guard.observe_bindings(&initial.hosted_sockets),
                    HostedBinding::Verified
                );
                if committed {
                    guard.commit_no_restore();
                }
                let calls = std::cell::Cell::new(0);
                let scan = HostedScan {
                    guard: &guard,
                    recheck: &|| failure != "guard",
                    challenge: &|_| {
                        calls.set(calls.get() + 1);
                        failure != "challenge"
                    },
                };
                let mut second = late.clone();
                if failure == "incomplete" {
                    second
                        .unavailable_inputs
                        .insert(UnavailableReason::SocketOwnership);
                }
                let first = if failure == "mixed" {
                    &initial
                } else {
                    &second
                };
                let check = |a, b| scan.check_pair(a, b, MissingOwnerRetry::Never, 1);
                if failure == "none" {
                    assert_eq!(check(first, &second), HostedBinding::Verified);
                    assert_eq!(check(&late, &late), HostedBinding::Verified);
                    assert_eq!(calls.get(), 1);
                    assert_eq!(check(&initial, &initial), HostedBinding::Rejected);
                } else {
                    assert_eq!(check(first, &second), HostedBinding::Rejected);
                }
                assert_eq!(check(&late, &late), HostedBinding::Rejected);
            }
        }
    }

    #[test]
    fn resident_scan_preserves_only_the_first_failed_hosted_guard() {
        let guard = hosted_guard();
        guard.commit_no_restore();
        guard.reject_binding(OwnershipDetail::HostedFilterUnverified);
        guard.reject_binding(OwnershipDetail::HostedServiceChanged);
        let mut observed = accepted_observation();
        let mut baseline = observed.snapshot.clone();
        observed.hosted_guard_failure = guard.first_failure.get().copied();
        assert!(observed.diagnostic().hosted_guard_failure.is_none());
        observed.status = ObservationStatus::Unavailable;
        observed.snapshot.scan_status = ScanStatus::Unavailable;
        observed.snapshot.ownership_complete = false;
        observed.snapshot.unavailable_inputs = vec![UnavailableReason::ProcessFdScan];
        assert!(observed.diagnostic().hosted_guard_failure.is_none());
        observed.snapshot.unavailable_inputs = vec![UnavailableReason::SocketOwnership];
        let mut first = None;
        for detail in [observed.hosted_guard_failure, None] {
            observed.hosted_guard_failure = detail;
            let error = observed
                .verify_resident_baseline(&mut baseline, &mut first)
                .unwrap_err();
            assert_eq!(error.code, "local_control_inventory_unavailable");
        }
        assert_eq!(
            serde_json::json!(first),
            serde_json::json!({
                "status": "unavailable", "attempts": 1, "bounds_exceeded": [],
                "unavailable_inputs": ["socket_ownership"],
                "hosted_guard_failure": "hosted_filter_unverified",
            })
        );
    }

    #[test]
    fn hosted_failure_explains_only_a_failed_startup_ownership_check() {
        use OwnershipDetail::*;
        let mut observed = accepted_observation();
        let report = |obs: &LocalControlObservation, phase, detail| {
            local_control_failure_diagnostic(obs, MissingOwnerRetry::Never, phase, Some(detail))
        };
        let phase = Some(StartupCheck::InitialInventory);
        assert!(report(&observed, phase, HostedListenerMissing).is_none());
        observed.status = ObservationStatus::Unavailable;
        observed.snapshot.scan_status = ScanStatus::Unavailable;
        observed.snapshot.ownership_complete = false;
        observed.snapshot.unavailable_inputs = vec![UnavailableReason::SocketOwnership];
        for (detail, label) in [
            (HostedAbsenceUnverified, "hosted_absence_unverified"),
            (HostedPairAppeared, "hosted_pair_appeared"),
            (HostedPairUnverified, "hosted_pair_unverified"),
            (HostedPairMissing, "hosted_pair_missing"),
            (HostedServiceChanged, "hosted_service_changed"),
            (HostedFilterUnverified, "hosted_filter_unverified"),
            (
                HostedDirectoryGuardUnverified,
                "hosted_directory_guard_unverified",
            ),
            (HostedListenerMissing, "hosted_listener_missing"),
            (HostedListenerTimeout, "hosted_listener_timeout"),
            (HostedListenerLate, "hosted_listener_late"),
            (HostedListenerUnverified, "hosted_listener_unverified"),
            (HostedListenerDuplicate, "hosted_listener_duplicate"),
            (HostedListenerChanged, "hosted_listener_changed"),
        ] {
            assert_eq!(
                report(&observed, phase, detail).unwrap(),
                serde_json::json!({
                    "fence_local_control": {
                        "status":"unavailable", "attempts":1, "unavailable_inputs":["socket_ownership"],
                        "bounds_exceeded":[], "startup_check":"initial_inventory", "ownership_detail":[label],
                    }
                })
            );
            assert!(verify_complete_local_control_observation(&observed).is_err());
        }
        let resident = report(&observed, None, HostedListenerMissing).unwrap();
        assert!(
            resident["fence_local_control"]
                .get("ownership_detail")
                .is_none()
        );
        observed
            .snapshot
            .unavailable_inputs
            .push(UnavailableReason::UnixReachability);
        let other = report(&observed, phase, HostedListenerMissing).unwrap();
        assert!(
            other["fence_local_control"]
                .get("ownership_detail")
                .is_none()
        );
    }

    fn snapd_sockets(ubuntu26: bool, daemon: Option<u32>) -> PrivateSnapshot {
        let mut snapshot = empty_private();
        snapshot.ubuntu26 = ubuntu26;
        for (inode, path) in [(71, "/run/snapd.socket"), (72, "/run/snapd-snap.socket")] {
            let mut owners = vec![private_owner(0, true, &[1])];
            if let Some(pid) = daemon {
                let mut owner = private_owner(0, true, &[pid]);
                owner.key.executable_basename = "snapd".into();
                owner.key.canonical_executable = SERVICES.snapd.executable.into();
                owner.key.unified_cgroup = SERVICES.snapd.cgroup.into();
                owners.push(owner);
            }
            snapshot.unix_listeners.push(PrivateUnixListener {
                socket_inode: inode,
                socket_type: UnixSocketType::Stream,
                name_kind: UnixNameKind::Filesystem,
                name_sha256: unix_name_sha256(path.as_bytes()),
                ownership_complete: true,
                owners,
            });
        }
        snapshot
    }

    fn acpi_socket(ubuntu26: bool) -> PrivateSnapshot {
        let mut daemon = private_owner(0, true, &[42]);
        daemon.key.executable_basename = "acpid".into();
        daemon.key.canonical_executable = SERVICES.acpid.executable.into();
        daemon.key.unified_cgroup = SERVICES.acpid.cgroup.into();
        PrivateSnapshot {
            ubuntu26,
            unix_listeners: vec![PrivateUnixListener {
                socket_inode: 73,
                socket_type: UnixSocketType::Stream,
                name_kind: UnixNameKind::Filesystem,
                name_sha256: unix_name_sha256(ACPI_PATH.as_bytes()),
                ownership_complete: true,
                owners: vec![daemon, private_owner(0, true, &[1])],
            }],
            ..empty_private()
        }
    }

    #[test]
    fn acpi_requires_protected_direct_files_and_the_real_manager() {
        assert_eq!(
            reviewed_executable(SERVICES.acpid.executable.as_bytes()),
            UNREVIEWED_EXECUTABLE_PATH
        );
        for mut owner in acpi_socket(false).unix_listeners.remove(0).owners {
            let proc = TestRoot::new();
            let pin = owner.process_pins.first().unwrap();
            let expected = owner.key.canonical_executable.clone();
            owner.key.executable_path_fingerprint =
                domain_hash(b"fence-executable-path-v1\0", expected.as_bytes());
            let file = Some((pin.executable_device, pin.executable_inode));
            let check = |service, pin: &ProcessPin, identity| {
                shared_owner_executable(service, &proc.0, pin, &owner.key, |_| identity)
            };
            let link = proc.0.join("exe");
            std::os::unix::fs::symlink(format!("{expected} (deleted)"), &link).unwrap();
            assert_eq!(
                check(SharedService::Acpi, pin, file),
                UNREVIEWED_EXECUTABLE_PATH
            );
            fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(&expected, &link).unwrap();
            assert_eq!(check(SharedService::Acpi, pin, file), expected);
            assert_eq!(
                check(SharedService::Acpi, pin, None),
                UNREVIEWED_EXECUTABLE_PATH
            );
            let mut replaced = pin.clone();
            replaced.executable_inode += 1;
            assert_eq!(
                check(SharedService::Acpi, &replaced, file),
                UNREVIEWED_EXECUTABLE_PATH
            );
            replaced = pin.clone();
            replaced.pid = if pin.pid == 1 { 42 } else { 1 };
            assert_eq!(
                check(SharedService::Acpi, &replaced, file),
                UNREVIEWED_EXECUTABLE_PATH
            );
            if pin.pid != 1 {
                assert_eq!(
                    check(SharedService::Snapd, pin, file),
                    UNREVIEWED_EXECUTABLE_PATH
                );
            }
        }
    }

    #[test]
    fn acpi_pins_both_owners_and_the_listener_even_after_sealing() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        for ubuntu26 in [false, true] {
            let mut private = acpi_socket(ubuntu26);
            let observe = |p: &PrivateSnapshot| observe_samples([p.clone(), p.clone()]);
            let initial = observe(&private);
            verify_reviewed_local_control_observation(&inventory, &initial).unwrap();
            let projected = initial.snapshot.clone().without_sealed_sockets();
            assert!(projected.unix_listeners.is_empty());
            assert_eq!(projected.endpoint_pins.len(), 1);
            for (sealed, baseline) in [(false, &initial.snapshot), (true, &projected)] {
                private.acpi_unreachable = sealed;
                let current = observe(&private);
                verify_local_control_observation(baseline, &current).unwrap();
                verify_no_additive_local_control_since(&inventory, baseline, &current).unwrap();
                let json = serde_json::to_string(&current).unwrap();
                assert!(!json.contains("endpoint_pins") && !json.contains("start_time_ticks"));
                assert_eq!(json.contains("acpid"), !sealed);
                let mut swapped = private.clone();
                swapped.unix_listeners[0].socket_inode += 1;
                assert!(verify_local_control_observation(baseline, &observe(&swapped)).is_err());
                for index in 0..2 {
                    let mut restarted = private.clone();
                    let pins = &mut restarted.unix_listeners[0].owners[index].process_pins;
                    let mut pin = pins.pop_first().unwrap();
                    pin.start_time_ticks += 1;
                    pins.insert(pin);
                    assert!(
                        verify_local_control_observation(baseline, &observe(&restarted)).is_err()
                    );
                }
                let absent = observe(&empty_private());
                verify_reviewed_local_control_observation(&inventory, &absent).unwrap();
                assert!(verify_local_control_observation(baseline, &absent).is_err());
                assert!(verify_local_control_observation(&absent.snapshot, &current).is_err());
            }
            assert!(verify_local_control_observation(&projected, &initial).is_err());
        }
    }

    #[test]
    fn acpi_rejects_incomplete_or_unexpected_owners_without_retry_or_disclosure() {
        let changes: &[fn(&mut PrivateUnixListener)] = &[
            |l| {
                l.owners.remove(0);
            },
            |l| {
                l.owners.pop();
            },
            |l| {
                l.owners.clear();
                l.ownership_complete = false;
            },
            |l| l.owners.push(l.owners[0].clone()),
            |l| l.owners[0].key.uid = 1001,
            |l| l.owners[0].key.canonical_executable = UNREVIEWED_EXECUTABLE_PATH.into(),
            |l| l.owners[0].key.unified_cgroup = "/system.slice/other.service".into(),
            |l| l.ownership_complete = false,
            |l| l.socket_type = UnixSocketType::Seqpacket,
        ];
        for sealed in [false, true] {
            let mut valid = acpi_socket(false);
            valid.acpi_unreachable = sealed;
            let baseline = public_snapshot(valid.clone());
            let retry = MissingOwnerRetry::Baseline(&baseline);
            for change in changes {
                let mut invalid = valid.clone();
                change(&mut invalid.unix_listeners[0]);
                let observed = observe_samples_with([invalid.clone(), invalid], retry);
                assert_eq!(observed.status, ObservationStatus::Unavailable);
                let diagnostic = local_control_failure_diagnostic(
                    &observed,
                    retry,
                    Some(StartupCheck::InitialInventory),
                    None,
                )
                .unwrap()
                .to_string();
                assert!(diagnostic.contains("unix_socket_check_failed"));
                assert!(!diagnostic.contains("acpid") && !diagnostic.contains("systemd"));
            }
            let mut duplicate = valid.unix_listeners[0].clone();
            duplicate.socket_inode += 1;
            valid.unix_listeners.push(duplicate);
            assert!(!public_snapshot(valid).ownership_complete);
        }
        let mut wrong = acpi_socket(false);
        wrong.unix_listeners[0].name_sha256 = unix_name_sha256(b"/run/other.sock");
        assert!(!public_snapshot(wrong).ownership_complete);
    }

    #[test]
    fn inaccessible_acpi_is_still_scanned_and_requires_a_root_socket_file() {
        let root = TestRoot::new();
        fs::write(
            root.0.join("net/unix"),
            format!(
                "Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 00010000 0001 01 42 {}\n",
                ACPI_PATH
            ),
        )
        .unwrap();
        for access in [
            FilesystemSocketAccess::Unreachable { owner_uid: 0 },
            FilesystemSocketAccess::Unreachable { owner_uid: 1001 },
            FilesystemSocketAccess::Absent,
            FilesystemSocketAccess::Unavailable,
        ] {
            let sockets = TestSocketAccess {
                states: BTreeMap::from([(ACPI_PATH.as_bytes().to_vec(), access)]),
                ..TestSocketAccess::default()
            };
            let sample = collect_private_snapshot(
                &root.0,
                &sockets,
                &NoCurrentFenceOwner,
                false,
                None,
                None,
                |_, _| Ok(Vec::new()),
            );
            let root_file = access == (FilesystemSocketAccess::Unreachable { owner_uid: 0 });
            assert_eq!(sample.acpi_unreachable, root_file);
            let snapshot = public_snapshot(sample);
            assert!(snapshot.unix_listeners.is_empty());
            assert_eq!(snapshot.reachability_complete, root_file);
            assert!(!snapshot.ownership_complete);
        }
    }

    #[test]
    fn snapd_requires_the_direct_protected_executable_on_its_own_socket() {
        // The same process on another inode uses the generic classifier.
        assert_eq!(
            reviewed_executable(SERVICES.snapd.executable.as_bytes()),
            UNREVIEWED_EXECUTABLE_PATH
        );
        let proc = TestRoot::new();
        let listener = snapd_sockets(false, Some(42)).unix_listeners.remove(0);
        let mut owner = listener
            .owners
            .into_iter()
            .find(|owner| owner.key.executable_basename == "snapd")
            .unwrap();
        let pin = owner.process_pins.pop_first().unwrap();
        // Supply only the protected package identity; exercise the real proc link,
        // captured path fingerprint, and device/inode comparison independently.
        let package_identity = |path: &Path| {
            assert_eq!(path.as_os_str(), OsStr::new(SERVICES.snapd.executable));
            Some((pin.executable_device, pin.executable_inode))
        };
        owner.key.executable_path_fingerprint = domain_hash(
            b"fence-executable-path-v1\0",
            SERVICES.snapd.executable.as_bytes(),
        );
        let link = proc.0.join("exe");
        for target in [
            "/tmp/snapd",
            "/usr/lib/snapd/snapd (deleted)",
            "/usr/lib/snapd/./snapd",
        ] {
            std::os::unix::fs::symlink(target, &link).unwrap();
            assert_eq!(
                shared_owner_executable(
                    SharedService::Snapd,
                    &proc.0,
                    &pin,
                    &owner.key,
                    package_identity
                ),
                UNREVIEWED_EXECUTABLE_PATH
            );
            fs::remove_file(&link).unwrap();
        }
        std::os::unix::fs::symlink(SERVICES.snapd.executable, &link).unwrap();
        assert_eq!(
            shared_owner_executable(
                SharedService::Snapd,
                &proc.0,
                &pin,
                &owner.key,
                package_identity
            ),
            SERVICES.snapd.executable
        );
        let mut replaced = pin.clone();
        replaced.executable_inode += 1;
        assert_eq!(
            shared_owner_executable(
                SharedService::Snapd,
                &proc.0,
                &replaced,
                &owner.key,
                package_identity
            ),
            UNREVIEWED_EXECUTABLE_PATH
        );
        owner.key.executable_path_fingerprint.clear();
        assert_eq!(
            shared_owner_executable(
                SharedService::Snapd,
                &proc.0,
                &pin,
                &owner.key,
                package_identity
            ),
            UNREVIEWED_EXECUTABLE_PATH
        );
    }

    #[test]
    fn only_common_services_are_general_owner_candidates_in_both_observers() {
        let rules: Value =
            serde_json::from_str(include_str!("hosted_runner/service_fingerprints.json")).unwrap();
        let common: BTreeSet<_> = rules["common"]
            .as_object()
            .unwrap()
            .values()
            .map(|service| service["executable"].as_str().unwrap())
            .collect();
        assert_eq!(
            reviewed_executable_paths()
                .into_iter()
                .collect::<BTreeSet<_>>(),
            common
        );
        for service in [
            SERVICES.uuidd,
            SERVICES.snapd,
            SERVICES.acpid,
            SERVICES.sshd,
            SERVICES.logind,
        ] {
            assert!(!common.contains(service.executable));
        }
    }

    #[test]
    fn activation_owner_rules_agree_with_saved_observer_cases() {
        #[derive(Deserialize)]
        struct Case {
            name: String,
            accepted: bool,
            listener: UnixListener,
        }
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../tests/fixtures/socket-activation-owners.json"
        ))
        .unwrap();
        for ubuntu26 in [false, true] {
            let mut inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
                .accepted
                .local_control_inventory;
            if ubuntu26 {
                ubuntu26::extend_inventory(&mut inventory, 998, 997, 995);
            }
            let expected = accepted_local_control_snapshot(&inventory).unwrap();
            for case in &cases {
                let listeners = std::slice::from_ref(&case.listener);
                let accepted = unix_listeners_are_subset(
                    listeners,
                    &expected.unix_listeners,
                    Owners::Required,
                    ubuntu26,
                    None,
                );
                assert_eq!(accepted, case.accepted, "{}", case.name);
                if case.accepted {
                    assert!(identities_reviewed(&[], listeners, &[]), "{}", case.name);
                }
            }
        }
    }

    #[test]
    fn snapd_reactivation_requires_an_observed_idle_interval() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        for ubuntu26 in [false, true] {
            let observe = |pid| {
                let snapshot = snapd_sockets(ubuntu26, pid);
                observe_samples([snapshot.clone(), snapshot])
            };
            let idle = observe(None);
            let active = observe(Some(55));
            let restarted = observe(Some(62));
            for observation in [&idle, &active] {
                verify_reviewed_local_control_observation(&inventory, observation).unwrap();
            }
            verify_no_additive_local_control_since(&inventory, &idle.snapshot, &active).unwrap();
            verify_no_additive_local_control_since(&inventory, &active.snapshot, &idle).unwrap();
            let mut baseline = idle.snapshot.clone();
            active.verify_and_record_activation(&mut baseline).unwrap();
            assert!(
                verify_no_additive_local_control_since(&inventory, &baseline, &restarted).is_err()
            );
            assert!(
                restarted
                    .verify_and_record_activation(&mut baseline)
                    .is_err()
            );
            active.verify_and_record_activation(&mut baseline).unwrap();
            idle.verify_and_record_activation(&mut baseline).unwrap();
            restarted
                .verify_and_record_activation(&mut baseline)
                .unwrap();
            assert!(
                !serde_json::to_string(&baseline)
                    .unwrap()
                    .contains("start_time_ticks")
            );
        }
    }

    #[test]
    fn ownership_details_identify_only_the_listeners_that_failed_review() {
        use OwnershipDetail::{
            CgroupUnverified, ExecutableUnverified, IdentityNotReviewed,
            ObservedOwnershipIncomplete, SnapSocketCheckFailed, TcpSocketCheckFailed,
            UnixSocketCheckFailed,
        };

        let healthy_snap = snapd_sockets(true, Some(55));
        let mut partial_snap = healthy_snap.clone();
        partial_snap.unix_listeners[0].ownership_complete = false;
        let mut tcp = healthy_snap;
        tcp.tcp_listeners = owned_listeners().tcp_listeners;
        tcp.tcp_listeners[0].owners = vec![private_owner(0, false, &[10])];
        tcp.tcp_listeners[0].ownership_complete = false;

        let mut unix = owned_listeners();
        unix.unix_listeners[0].owners[0].key.canonical_executable =
            UNREVIEWED_EXECUTABLE_PATH.into();
        unix.unix_listeners[0].ownership_complete = false;

        let mut mixed = partial_snap.clone();
        mixed.tcp_listeners.clone_from(&tcp.tcp_listeners);
        mixed.unix_listeners.extend(unix.unix_listeners.clone());

        for (sample, expected) in [
            (
                tcp,
                vec![TcpSocketCheckFailed, ExecutableUnverified, CgroupUnverified],
            ),
            (unix, vec![UnixSocketCheckFailed, ExecutableUnverified]),
            (partial_snap, vec![SnapSocketCheckFailed]),
            (
                mixed,
                vec![
                    SnapSocketCheckFailed,
                    UnixSocketCheckFailed,
                    TcpSocketCheckFailed,
                    ExecutableUnverified,
                    CgroupUnverified,
                ],
            ),
        ] {
            let observed = observe_samples([sample.clone(), sample]);
            assert_eq!(observed.attempts, 1);
            assert!(verify_complete_local_control_observation(&observed).is_err());
            let mut reasons = BTreeSet::from([IdentityNotReviewed, ObservedOwnershipIncomplete]);
            reasons.extend(expected);
            assert_eq!(
                ownership_detail(&observed.snapshot, MissingOwnerRetry::Never),
                reasons
            );
        }
    }

    #[test]
    fn snapd_activation_rejects_split_owners_and_anchor_drift() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        for ubuntu26 in [false, true] {
            let idle = public_snapshot(snapd_sockets(ubuntu26, None));
            let active = snapd_sockets(ubuntu26, Some(55));
            let changed_daemon = snapd_sockets(ubuntu26, Some(62));
            let mut split = active.clone();
            split.unix_listeners[1] = changed_daemon.unix_listeners[1].clone();
            let observed = observe_samples([split.clone(), split]);
            assert_eq!(observed.status, ObservationStatus::Unavailable);
            assert_eq!(
                ownership_detail(&observed.snapshot, MissingOwnerRetry::Never),
                BTreeSet::from([
                    OwnershipDetail::IdentityNotReviewed,
                    OwnershipDetail::SnapdPinConflict
                ])
            );
            assert!(verify_reviewed_local_control_observation(&inventory, &observed).is_err());
            let mut new_socket = active.clone();
            new_socket.unix_listeners[0].socket_inode += 10;
            let mut new_manager = active.clone();
            let pins = &mut new_manager.unix_listeners[0].owners[0].process_pins;
            let mut changed = pins.pop_first().unwrap();
            changed.executable_inode += 1;
            pins.insert(changed);
            let mut lost_socket = active.clone();
            lost_socket.unix_listeners.pop();
            for changed in [new_socket, new_manager, lost_socket] {
                let observation = observe_samples([changed.clone(), changed]);
                assert!(
                    verify_no_additive_local_control_since(&inventory, &idle, &observation)
                        .is_err()
                );
                assert!(verify_local_control_observation(&idle, &observation).is_err());
            }
            let mut unreviewed_tcp = empty_private();
            unreviewed_tcp.tcp_listeners.push(PrivateTcpListener {
                socket_inode: 80,
                socket_uid: 0,
                family: InternetAddressFamily::Ipv4,
                bind_class: BindClass::Loopback,
                port: 22,
                ownership_complete: true,
                owners: active.unix_listeners[0].owners.clone(),
            });
            assert!(!public_snapshot(unreviewed_tcp).ownership_complete);
        }
    }

    fn ubuntu26_observation() -> LocalControlObservation {
        let mut inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        ubuntu26::extend_inventory(&mut inventory, 998, 997, 995);
        LocalControlObservation {
            snapshot: accepted_local_control_snapshot(&inventory).unwrap(),
            ..accepted_observation()
        }
    }

    #[test]
    fn startup_inventory_drift_reports_only_failed_groups_and_keeps_the_error() {
        let mut observed = ubuntu26_observation();
        let mut expected = observed.snapshot.clone();
        let check = StartupCheck::InitialInventory;
        verify_reviewed_local_control_snapshot(&expected, &observed, Some(check)).unwrap();
        observed.snapshot.tcp_listeners[0].owners[0].processes += 1;
        observed
            .snapshot
            .unix_listeners
            .iter_mut()
            .find(|row| row.name_sha256 == ubuntu26::LOGIN_SOCKET_SHA256)
            .unwrap()
            .owners
            .pop()
            .unwrap();
        assert_eq!(
            inventory_drift_diagnostic(check, &expected, &observed.snapshot),
            serde_json::json!({"fence_local_control_drift": {
                "startup_check": "initial_inventory",
                "drift_detail": ["inventory_tcp", "inventory_unix_other"],
                "unix_mismatch": [["login", "missing_required_owner"]]
            }}),
        );
        expected.root_container_processes.clear();
        expected
            .unix_listeners
            .retain(|row| row.name_sha256 != SERVICES.sockets.acpid);
        for phase in [None, Some(check)] {
            let error =
                verify_reviewed_local_control_snapshot(&expected, &observed, phase).unwrap_err();
            assert_eq!(error.code, "local_control_inventory_additive_drift");
        }
        assert_eq!(
            inventory_drift_diagnostic(check, &expected, &observed.snapshot),
            serde_json::json!({"fence_local_control_drift": {
                "startup_check": "initial_inventory",
                "drift_detail": ["inventory_container", "inventory_tcp", "inventory_unix_acpi", "inventory_unix_other"],
                "unix_mismatch": [["login", "missing_required_owner"]]
            }})
        );
    }

    fn drift_pairs(
        expected: &LocalControlSnapshot,
        observed: &LocalControlSnapshot,
    ) -> serde_json::Value {
        inventory_drift_diagnostic(StartupCheck::InitialInventory, expected, observed)
            ["fence_local_control_drift"]["unix_mismatch"].clone()
    }

    #[test]
    fn unix_mismatch_distinguishes_exact_owner_changes_from_allowed_subsets() {
        use crate::hosted_runner::SYSTEM_BUS_NAME_SHA256;
        let expected = ubuntu26_observation().snapshot;
        let mut actual = expected.clone();
        actual
            .unix_listeners
            .retain(|row| row.name_sha256 == SYSTEM_BUS_NAME_SHA256);
        let bus = actual.unix_listeners[0].clone();
        let mut extra = bus.owners[0].clone();
        extra.executable_basename = "private-owner".into();
        let assert_rule = |observed: &LocalControlSnapshot, rule| {
            assert_eq!(
                drift_pairs(&expected, observed),
                serde_json::json!([["system_bus", rule]])
            );
        };
        actual.unix_listeners[0].owners.push(extra);
        assert_rule(&actual, "unexpected_owner");
        actual.unix_listeners[0].owners.remove(0);
        assert_rule(&actual, "owner_set_mismatch");
        actual.unix_listeners[0].owners.pop();
        assert_rule(&actual, "missing_required_owner");
        let mut subset = expected.clone();
        subset.ubuntu26 = false;
        assert!(drift_pairs(&subset, &actual).is_null());
        actual.unix_listeners[0] = bus;
        actual.unix_listeners[0].owners[0].processes += 1;
        assert_rule(&actual, "owner_set_mismatch");
        actual.unix_listeners[0].instances += 1;
        assert_rule(&actual, "instance_count");
        actual.unix_listeners[0].instances = 1;
        actual.unix_listeners[0].runner_reachable = false;
        assert_rule(&actual, "unreachable");
    }

    #[test]
    fn unix_mismatch_checks_activation_alternatives_and_never_labels_a_partial_key() {
        let expected = accepted_observation().snapshot;
        let mut active = active_uuid_observation();
        assert!(drift_pairs(&expected, &active.snapshot).is_null());
        active
            .snapshot
            .unix_listeners
            .iter_mut()
            .find(|row| row.name_sha256 == SERVICES.sockets.snapd[0])
            .unwrap()
            .owners[0]
            .processes += 1;
        assert_eq!(
            drift_pairs(&expected, &active.snapshot),
            serde_json::json!([["snapd", "activation_rule"]])
        );
        uuid_listener(&mut active).owners[1].processes += 1;
        let mut wrong = uuid_listener(&mut active).clone();
        wrong.socket_type = UnixSocketType::Seqpacket;
        active.snapshot.unix_listeners.push(wrong.clone());
        wrong.name_sha256 = "private-key".into();
        active.snapshot.unix_listeners.push(wrong);
        assert_eq!(
            drift_pairs(&expected, &active.snapshot),
            serde_json::json!([
                ["snapd", "activation_rule"],
                ["unknown", "unreviewed_key"],
                ["uuidd", "activation_rule"]
            ])
        );
        uuid_listener(&mut active).ownership_complete = false;
        assert!(drift_pairs(&expected, &active.snapshot).is_null());
    }

    #[test]
    fn unix_mismatch_omits_ambiguous_or_oversized_lists_without_hiding_drift() {
        let expected = ubuntu26_observation().snapshot;
        let mut actual = expected.clone();
        actual
            .unix_listeners
            .retain(|row| row.name_sha256 != SERVICES.sockets.acpid);
        for row in &mut actual.unix_listeners {
            row.runner_reachable = false;
        }
        let check = StartupCheck::InitialInventory;
        let fallback = drift_diagnostic(check, BTreeSet::from([DriftDetail::InventoryUnixOther]));
        assert_eq!(
            inventory_drift_diagnostic(check, &expected, &actual),
            fallback
        );
        actual.unix_listeners.truncate(MAX_UNIX_MISMATCHES);
        assert_eq!(
            drift_pairs(&expected, &actual).as_array().unwrap().len(),
            MAX_UNIX_MISMATCHES
        );
        actual.unix_listeners.push(actual.unix_listeners[0].clone());
        assert_eq!(
            inventory_drift_diagnostic(check, &expected, &actual),
            fallback
        );
    }

    #[test]
    fn manager_count_diagnostic_never_accepts_drift_or_infers_pins_from_inventory() {
        let mut observed = ubuntu26_observation();
        let expected = observed.snapshot.clone();
        let row = observed
            .snapshot
            .unix_listeners
            .iter_mut()
            .find(|row| {
                crate::hosted_runner::unix_listener_label(&row.name_sha256) == Some("manager")
            })
            .unwrap();
        row.instances = 2;
        let check = StartupCheck::InitialInventory;
        assert_eq!(
            inventory_drift_diagnostic(check, &expected, &observed.snapshot),
            serde_json::json!({"fence_local_control_drift":{
                "startup_check":"initial_inventory", "drift_detail":["inventory_unix_other"],
                "unix_mismatch":[["manager","instance_count"]],
                "manager_binding":"unverified", "manager_owner":"unverified"
            }})
        );
        assert_eq!(
            verify_reviewed_local_control_snapshot(&expected, &observed, Some(check))
                .unwrap_err()
                .code,
            "local_control_inventory_additive_drift"
        );
    }

    #[test]
    fn rebound_manager_name_matches_only_the_current_listener() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::net::UnixListener;

        let classify = |path: &str, ids: &[u64]| {
            manager_binding::classify(matching_manager_bindings(path, ids))
        };
        // Use tmpfs for a short Unix path with a representable inode.
        let dir = format!("/dev/shm/fence-binding-{}", std::process::id());
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = format!("{dir}/socket");
        let inode = |s: &UnixListener| {
            fs::metadata(format!("/proc/self/fd/{}", s.as_raw_fd()))
                .unwrap()
                .ino()
        };
        let old = UnixListener::bind(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let current = UnixListener::bind(&path).unwrap();
        let ids = [inode(&old), inode(&current)];
        let rebound = classify(&path, &ids);
        let duplicate = classify(&path, &[ids[0], ids[0]]);
        fs::remove_file(&path).unwrap();
        let missing = classify(&path, &ids);
        let _replacement = UnixListener::bind(&path).unwrap();
        let replaced = classify(&path, &ids);
        drop(old);
        let stale = classify(&path, &ids);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(dir).unwrap();
        assert_eq!(rebound, "one_matches");
        assert_eq!(duplicate, "unverified");
        assert_eq!(missing, "unverified");
        assert_eq!(replaced, "none_match");
        assert_eq!(stale, "unverified");
    }

    #[test]
    fn changed_or_missing_kernel_bindings_stay_fatal_with_distinct_reasons() {
        let pinned = BTreeMap::from([(
            1,
            Binding {
                cookie: 7,
                inode: 8,
                device: 9,
            },
        )]);
        assert_eq!(verify_bindings(&pinned, Some(pinned.clone())), Ok(()));
        assert_eq!(
            verify_bindings(&pinned, None),
            Err(InventoryFailure::BindingUnavailable)
        );
        let mut changed = pinned.clone();
        changed.get_mut(&1).unwrap().cookie += 1;
        let error = verify_bindings(&pinned, Some(changed)).unwrap_err();
        assert_eq!(error, InventoryFailure::BindingChanged);
        assert_eq!(
            serde_json::to_value(SocketFailure::ManagerInventory(error)).unwrap(),
            serde_json::json!({"socket_check":"manager_inventory","socket_detail":"binding_changed"})
        );
    }

    #[test]
    fn manager_count_requires_the_same_sole_reviewed_owner_on_each_socket() {
        let entry = ubuntu26::CONTROL_SOCKETS
            .iter()
            .find(|entry| {
                crate::hosted_runner::unix_listener_label(entry.name_sha256) == Some("manager")
            })
            .unwrap();
        let mut private = empty_private();
        private.ubuntu26 = true;
        for socket_inode in [71, 72] {
            let mut owner = private_owner(0, true, &[1]);
            let mut pin = owner.process_pins.pop_first().unwrap();
            // PID 1 can start in the first clock tick.
            pin.start_time_ticks = 0;
            owner.process_pins.insert(pin);
            private.unix_listeners.push(PrivateUnixListener {
                socket_inode,
                socket_type: UnixSocketType::Stream,
                name_kind: UnixNameKind::Filesystem,
                name_sha256: entry.name_sha256.into(),
                owners: vec![owner],
                ownership_complete: true,
            });
        }
        let mut observed = public_snapshot(private);
        assert!(!reviewed_inventory_subset(
            &ubuntu26_observation().snapshot,
            &observed,
            Owners::Required
        ));
        let classify = |s: &LocalControlSnapshot| {
            manager_count_detail(s, &s.unix_listeners[0], |path, inodes| {
                assert_eq!(path, entry.path);
                assert_eq!(inodes, &[71, 72]);
                Some(1)
            })
        };
        assert_eq!(classify(&observed), ("one_matches", "reviewed_only"));
        assert!(manager_members(&observed, &observed.unix_listeners[0]).is_some());
        let reference = ubuntu26_observation().snapshot;
        let mut verified = observed.clone();
        verified.verified_manager_count = Some(2);
        assert!(reviewed_inventory_subset(
            &reference,
            &verified,
            Owners::Required
        ));
        let hidden = verified.clone().without_sealed_sockets();
        assert!(hidden.unix_listeners.is_empty());
        assert!(Owners::Required.pins_match(&verified, &hidden));
        assert!(!Owners::Required.pins_match(&observed, &hidden));
        verified.unix_listeners[0].instances += 1;
        assert!(!reviewed_inventory_subset(
            &reference,
            &verified,
            Owners::Required
        ));
        observed.unix_listeners[0].owners[0].processes += 1;
        assert_eq!(classify(&observed).1, "mismatch");
        observed.unix_listeners[0].owners[0].processes -= 1;
        let key = observed.endpoint_pins.keys().next().unwrap().clone();
        let original = observed.endpoint_pins[&key][&71].first().unwrap().clone();
        let mut different = original.clone();
        different.executable_inode += 1;
        let mut other = original.clone();
        other.pid += 1;
        let mut missing = original.clone();
        missing.executable_inode = 0;
        for (pins, expected) in [
            (BTreeSet::from([different]), "unverified"),
            (BTreeSet::from([missing]), "unverified"),
            (BTreeSet::from([other.clone()]), "mismatch"),
            (BTreeSet::from([original, other]), "mismatch"),
            (BTreeSet::new(), "unverified"),
        ] {
            observed
                .endpoint_pins
                .get_mut(&key)
                .unwrap()
                .insert(72, pins);
            assert_eq!(classify(&observed).1, expected);
            assert!(manager_members(&observed, &observed.unix_listeners[0]).is_none());
        }
        observed.endpoint_pins.get_mut(&key).unwrap().remove(&72);
        assert_eq!(classify(&observed), ("unverified", "unverified"));
    }

    #[test]
    fn unix_set_failures_without_a_rejected_row_do_not_implicate_acpi() {
        let expected = accepted_observation().snapshot;
        let mut duplicate = expected.clone();
        duplicate
            .unix_listeners
            .push(expected.unix_listeners[0].clone());
        let mut aggregate = expected.clone();
        aggregate.unix_listeners[0].instances = MAX_UNIX_LISTENERS as u32;
        for (reference, actual) in [
            (&expected, &duplicate),
            (&duplicate, &expected),
            (&expected, &aggregate),
        ] {
            assert!(!reviewed_inventory_subset(
                reference,
                actual,
                Owners::Required
            ));
            assert_eq!(
                inventory_drift_diagnostic(StartupCheck::InitialInventory, reference, actual),
                drift_diagnostic(
                    StartupCheck::InitialInventory,
                    BTreeSet::from([DriftDetail::InventoryUnknown])
                )
            );
        }
    }

    #[test]
    fn reachable_drift_requires_complete_evidence_and_reports_each_seal_class_once() {
        let mut observed = ubuntu26_observation();
        assert_eq!(
            drift_diagnostic(
                StartupCheck::PostLockdownBaseline,
                reachable_drift_detail(&observed, true)
            ),
            serde_json::json!({"fence_local_control_drift": {
                "startup_check": "post_lockdown_baseline",
                "drift_detail": ["reachable_acpi", "reachable_other"]
            }})
        );
        assert_eq!(
            reachable_drift_detail(&accepted_observation(), false),
            BTreeSet::from([DriftDetail::ReachableAcpi])
        );
        observed.snapshot.ownership_complete = false;
        assert_eq!(
            reachable_drift_detail(&observed, true),
            BTreeSet::from([DriftDetail::ReachableUnknown])
        );
        observed.snapshot.ownership_complete = true;
        observed
            .snapshot
            .unix_listeners
            .retain(|row| row.name_sha256 != SERVICES.sockets.acpid);
        assert_eq!(
            reachable_drift_detail(&observed, true),
            BTreeSet::from([DriftDetail::ReachableOther])
        );
        observed.snapshot = observed.snapshot.without_sealed_sockets();
        assert!(reachable_drift_detail(&observed, true).is_empty());
    }

    #[test]
    fn ubuntu26_additions_require_one_socket_and_each_exact_owner() {
        let mut inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let previous = accepted_local_control_snapshot(&inventory).unwrap();
        ubuntu26::extend_inventory(&mut inventory, 998, 997, 995);
        let expected = accepted_local_control_snapshot(&inventory).unwrap();
        let mut actual = expected.clone();
        assert!(reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::Required
        ));
        assert!(!reviewed_inventory_subset(
            &previous,
            &actual,
            Owners::Required
        ));

        let login = actual
            .unix_listeners
            .iter_mut()
            .find(|socket| socket.name_sha256 == ubuntu26::LOGIN_SOCKET_SHA256)
            .unwrap();
        login.owners.pop().unwrap();
        assert!(!reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::ForRetryOnly
        ));
        actual = expected.clone();
        let login = actual
            .unix_listeners
            .iter_mut()
            .find(|socket| socket.name_sha256 == ubuntu26::LOGIN_SOCKET_SHA256)
            .unwrap();
        login.instances += 1;
        assert!(!reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::Required
        ));
        actual = expected.clone();
        let ssh = &mut actual.tcp_listeners[0];
        ssh.owners[0].processes += 1;
        assert!(!reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::Required
        ));
        actual = expected.clone();
        actual.tcp_listeners[0].owners.clear();
        actual.tcp_listeners[0].ownership_complete = false;
        assert!(reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::ForRetryOnly
        ));
        assert!(!reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::Required
        ));
    }

    #[test]
    fn ubuntu26_system_bus_requires_the_exact_named_account_and_service() {
        let mut inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let legacy = accepted_local_control_snapshot(&inventory).unwrap();
        ubuntu26::extend_inventory(&mut inventory, 998, 997, 995);
        let expected = accepted_local_control_snapshot(&inventory).unwrap();
        let mut actual = expected.clone();
        let bus = |row: &&mut UnixListener| {
            row.name_sha256 == crate::hosted_runner::SYSTEM_BUS_NAME_SHA256
        };
        let daemon = &mut actual.unix_listeners.iter_mut().find(bus).unwrap().owners[1];
        assert_eq!(daemon.uid, 995);
        daemon.uid = 101;
        assert!(!reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::ForRetryOnly
        ));
        let daemon = &mut actual.unix_listeners.iter_mut().find(bus).unwrap().owners[1];
        daemon.uid = 995;
        daemon.unified_cgroup = "/system.slice/other.service".into();
        assert!(!reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::Required
        ));
        actual = expected.clone();
        actual
            .unix_listeners
            .iter_mut()
            .find(bus)
            .unwrap()
            .owners
            .remove(0);
        assert!(!reviewed_inventory_subset(
            &expected,
            &actual,
            Owners::Required
        ));
        assert_eq!(
            legacy
                .unix_listeners
                .iter()
                .find(|row| row.name_sha256 == crate::hosted_runner::SYSTEM_BUS_NAME_SHA256)
                .unwrap()
                .owners[1]
                .uid,
            101
        );
    }

    #[test]
    fn new_root_services_are_reviewed_only_on_their_packaged_endpoint() {
        let mut inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        ubuntu26::extend_inventory(&mut inventory, 998, 997, 995);
        let expected = accepted_local_control_snapshot(&inventory).unwrap();
        let mut login = expected
            .unix_listeners
            .into_iter()
            .find(|socket| socket.name_sha256 == ubuntu26::LOGIN_SOCKET_SHA256)
            .unwrap();
        let mut ssh = expected.tcp_listeners[0].clone();
        assert!(identities_reviewed(
            &[],
            std::slice::from_ref(&login),
            std::slice::from_ref(&ssh)
        ));
        login.owners[1].unified_cgroup = "/system.slice/other.service".into();
        assert!(!identities_reviewed(&[], std::slice::from_ref(&login), &[]));
        login.owners[1].unified_cgroup = SERVICES.logind.cgroup.into();
        login.name_sha256 = SERVICES.sockets.uuidd.into();
        assert!(!identities_reviewed(&[], &[login], &[]));
        let daemon = ssh
            .owners
            .iter_mut()
            .find(|owner| owner.canonical_executable == SERVICES.sshd.executable)
            .unwrap();
        daemon.uid = 1001;
        assert!(!identities_reviewed(&[], &[], std::slice::from_ref(&ssh)));
        ssh.owners
            .iter_mut()
            .find(|owner| owner.canonical_executable == SERVICES.sshd.executable)
            .unwrap()
            .uid = 0;
        ssh.port += 1;
        assert!(!identities_reviewed(&[], &[], &[ssh]));
    }

    #[test]
    fn endpoint_pins_survive_only_the_exact_sealed_socket_projection() {
        let mut private = empty_private();
        private.ubuntu26 = true;
        let mut sshd = private_owner(0, true, &[10]);
        sshd.key.executable_basename = "sshd".into();
        sshd.key.canonical_executable = SERVICES.sshd.executable.into();
        sshd.key.unified_cgroup = SERVICES.sshd.cgroup.into();
        private.tcp_listeners.push(PrivateTcpListener {
            socket_inode: 123,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Wildcard,
            port: 22,
            ownership_complete: true,
            owners: vec![private_owner(0, true, &[1]), sshd],
        });
        private.unix_listeners.push(PrivateUnixListener {
            socket_inode: 456,
            socket_type: UnixSocketType::Stream,
            name_kind: UnixNameKind::Filesystem,
            name_sha256: ubuntu26::LOGIN_SOCKET_SHA256.into(),
            ownership_complete: true,
            owners: vec![private_owner(0, true, &[1])],
        });
        for (inode, path) in [
            (457, "/run/multipathd.socket"),
            (458, "/run/systemd/resolve.hook/io.systemd.Network"),
        ] {
            private.unix_listeners.push(PrivateUnixListener {
                socket_inode: inode,
                socket_type: UnixSocketType::Stream,
                name_kind: UnixNameKind::Filesystem,
                name_sha256: unix_name_sha256(path.as_bytes()),
                ownership_complete: true,
                owners: vec![private_owner(0, true, &[1])],
            });
        }
        let initial = public_snapshot(private.clone());
        let projected = initial.clone().without_sealed_sockets();
        assert_eq!(initial.endpoint_pins.len(), 4);
        assert_eq!(projected.endpoint_pins.len(), 3);
        assert!(
            !serde_json::to_string(&initial)
                .unwrap()
                .contains("endpoint_pins")
        );
        private.unix_listeners.remove(0);
        assert!(local_control_snapshots_match(
            &projected,
            &public_snapshot(private.clone())
        ));
        for index in 0..private.unix_listeners.len() {
            let mut replaced = private.clone();
            replaced.unix_listeners[index].socket_inode += 100;
            assert!(!local_control_snapshots_match(
                &projected,
                &public_snapshot(replaced)
            ));
            let mut changed_owner = private.clone();
            let pins = &mut changed_owner.unix_listeners[index].owners[0].process_pins;
            let mut pin = pins.pop_first().unwrap();
            pin.start_time_ticks += 1;
            pins.insert(pin);
            assert!(!local_control_snapshots_match(
                &projected,
                &public_snapshot(changed_owner)
            ));
        }
        private.tcp_listeners[0].socket_inode += 1;
        assert!(!local_control_snapshots_match(
            &projected,
            &public_snapshot(private.clone())
        ));
        private.tcp_listeners[0].socket_inode -= 1;
        let owner = &mut private.tcp_listeners[0].owners[1];
        let mut pin = owner.process_pins.pop_first().unwrap();
        pin.start_time_ticks += 1;
        owner.process_pins.insert(pin);
        assert!(!local_control_snapshots_match(
            &projected,
            &public_snapshot(private)
        ));
    }

    #[test]
    fn hash_domains_match_the_reviewed_observer_contract() {
        assert_eq!(
            unix_name_sha256(b"@root-control"),
            "94e42880b01c85d2d11cccb5c2846e5863baf3d2a7a032443dedbb2e2d97473c"
        );
        assert_eq!(
            unix_name_sha256(b"root-control"),
            "f277e7437ceed4cdfaff0fd695c13e3f50def1b2edff4c474579f7e609b0095e"
        );
        assert_ne!(
            unix_name_sha256(b"@root-control"),
            unix_name_sha256(b"root-control")
        );
        assert_eq!(
            domain_hash(b"fence-executable-path-v1\0", b"/usr/bin/dockerd"),
            "7d0a151fa9518d080ef7cbe10629f032313d14ed5080f9dc7b3df240f983cf69"
        );
        assert_eq!(
            domain_hash(b"fence-cgroup-v1\0", b"0::/system.slice/docker.service\n"),
            "ca00cb68788a89432d58b2e6a72a2afbf0b1ad745effd63b1ba5d96a86f37376"
        );
    }

    #[test]
    fn unix_table_preserves_complete_names_and_counts_malformed_rows() {
        let mut unix = b"Num RefCount Protocol Flags Type St Inode Path\n".to_vec();
        unix.extend_from_slice(b"0: 2 0 00010000 0001 01 42 @root-control\n1: malformed\n");
        let parsed = parse_unix_table(&unix).unwrap();
        assert_eq!(parsed.malformed_rows, 1);
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.rows[0].raw_name.as_bytes(), b"@root-control");
        assert_eq!(
            parsed.rows[0].name_sha256,
            "94e42880b01c85d2d11cccb5c2846e5863baf3d2a7a032443dedbb2e2d97473c"
        );
    }

    #[test]
    fn tcp_dump_matches_observer_cases_without_requesting_unrelated_connections() {
        #[derive(Deserialize)]
        struct Case {
            family: String,
            address: IpAddr,
            bind_class: String,
            socket_uid: u32,
        }
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../tests/fixtures/tcp-listeners.json")).unwrap();
        for case in cases {
            let family = parse_family(&case.family).unwrap();
            let request = inet_diag_request(family, 42, InetQuery::TcpListeners);
            let mut message = [0_u8; 72];
            match case.address {
                IpAddr::V4(ip) => {
                    message[0] = libc::AF_INET as u8;
                    message[8..12].copy_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    message[0] = libc::AF_INET6 as u8;
                    message[8..24].copy_from_slice(&ip.octets());
                }
            }
            assert_eq!(request[16], message[0]);
            assert_eq!(request[17], libc::IPPROTO_TCP as u8);
            // TCP_LISTEN only, no endpoint or cookie filter.
            assert_eq!(request[20..24], (1_u32 << 10).to_ne_bytes());
            assert_eq!(request[24..64], [0; 40]);
            assert_eq!(request[64..], [0xff; 8]);

            message[1] = 10;
            message[4..6].copy_from_slice(&8080_u16.to_be_bytes());
            message[64..68].copy_from_slice(&case.socket_uid.to_ne_bytes());
            message[68..72].copy_from_slice(&42_u32.to_ne_bytes());
            let listener = parse_diag_listener(&message, family, InetQuery::TcpListeners).unwrap();
            assert_eq!(
                listener.bind_class,
                parse_bind_class(&case.bind_class).unwrap()
            );
            assert_eq!(listener.port, 8080);
            assert_eq!(listener.socket_uid, case.socket_uid);
            assert_eq!(listener.inode, 42);
        }
    }

    #[test]
    fn kernel_tcp_dumps_include_listeners_but_not_their_established_connections() {
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::AsRawFd;

        for (family, address) in [
            (
                InternetAddressFamily::Ipv4,
                IpAddr::from(Ipv4Addr::LOCALHOST),
            ),
            (
                InternetAddressFamily::Ipv6,
                IpAddr::from(Ipv6Addr::LOCALHOST),
            ),
        ] {
            let listener = TcpListener::bind((address, 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let client = TcpStream::connect(address).unwrap();
            let (server, _) = listener.accept().unwrap();

            let socket = |fd| fs::metadata(format!("/proc/self/fd/{fd}")).unwrap();
            let expected = socket(listener.as_raw_fd());
            let rows = read_tcp_listeners(family, Instant::now() + Duration::from_secs(1)).unwrap();
            let matched = rows.iter().find(|row| row.inode == expected.ino()).unwrap();
            assert!(!matches!(matched.cookie, 0 | u64::MAX));
            assert!(rows.contains(&ParsedTcpListener {
                address: address.ip(),
                cookie: matched.cookie,
                cgroup_id: matched.cgroup_id,
                inode: expected.ino(),
                socket_uid: expected.uid(),
                family,
                bind_class: BindClass::Loopback,
                port: address.port(),
            }));
            for inode in [
                socket(client.as_raw_fd()).ino(),
                socket(server.as_raw_fd()).ino(),
            ] {
                assert!(!rows.iter().any(|row| row.inode == inode));
            }
        }
    }

    #[test]
    fn tcp_diag_requires_complete_matching_uninterrupted_multipart_dump() {
        let family = InternetAddressFamily::Ipv4;
        let port_id = 42_u32;
        let header = |length: u32, kind: u16| {
            let mut bytes = vec![0; length as usize];
            bytes[..4].copy_from_slice(&length.to_ne_bytes());
            bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
            bytes[6..8].copy_from_slice(&(libc::NLM_F_MULTI as u16).to_ne_bytes());
            bytes[8..12].copy_from_slice(&TCP_DIAG_SEQUENCE.to_ne_bytes());
            bytes[12..16].copy_from_slice(&port_id.to_ne_bytes());
            bytes
        };
        let mut listener = header(88, SOCK_DIAG_BY_FAMILY);
        listener[16] = family.diag_family();
        listener[17] = TCP_LISTEN_STATE;
        let done = header(20, libc::NLMSG_DONE as u16);
        let query = InetQuery::TcpListeners;
        let parse =
            |bytes: &[u8]| parse_inet_diag_datagram(bytes, family, port_id, query, &mut Vec::new());
        assert_eq!(parse(&listener), Ok(false));
        assert_eq!(parse(&[listener.as_slice(), &done].concat()), Ok(true));
        assert_eq!(parse(&done), Ok(true)); // no listeners is also a complete dump

        for invalid in [
            &done[..15],
            &done[..19],
            &[done.as_slice(), &listener].concat(),
        ] {
            assert_eq!(parse(invalid), Err(AcquisitionError::Malformed));
        }
        // Invalid length, flags, sequence, port ID, address family or TCP state.
        for (offset, byte) in [(0, 0), (6, 0), (8, 0), (12, 0), (16, 0), (17, 1)] {
            let mut invalid = listener.clone();
            invalid[offset] = byte;
            assert_eq!(parse(&invalid), Err(AcquisitionError::Malformed));
        }
        let mut failed = done.clone();
        failed[16] = 1;
        assert!(parse(&failed).is_err());
        let mut interrupted = done;
        interrupted[6] |= libc::NLM_F_DUMP_INTR as u8;
        assert_eq!(parse(&interrupted), Err(AcquisitionError::Unavailable));
        assert_eq!(
            parse(&header(16, libc::NLMSG_ERROR as u16)),
            Err(AcquisitionError::Malformed)
        );
        for kind in [libc::NLMSG_ERROR, libc::NLMSG_OVERRUN] {
            let mut error = header(36, kind as u16);
            error[6..8].fill(0); // Kernel errors need not carry NLM_F_MULTI.
            error[16..20].copy_from_slice(&(-libc::ENOBUFS).to_ne_bytes());
            assert_eq!(
                parse(&[listener.as_slice(), &error].concat()),
                Err(AcquisitionError::Unavailable)
            );
            error[8..12].fill(0); // An error for another request is still malformed.
            assert_eq!(parse(&error), Err(AcquisitionError::Malformed));
        }

        let mut rows = Vec::new();
        for _ in 0..MAX_TCP_DIAG_ROWS {
            assert_eq!(
                parse_inet_diag_datagram(&listener, family, port_id, query, &mut rows),
                Ok(false)
            );
        }
        assert_eq!(
            parse_inet_diag_datagram(&listener, family, port_id, query, &mut rows),
            Err(AcquisitionError::TooLarge)
        );
    }

    #[test]
    fn private_process_and_cgroup_pins_detect_drift_without_public_values() {
        let before = ProcessObservation {
            uid: 0,
            start_time_ticks: 100,
            executable_device: 7,
            executable_inode: 9,
            executable_basename: "dockerd".to_string(),
            canonical_executable: "/usr/bin/dockerd".to_string(),
            executable_path_fingerprint: "private-a".to_string(),
        };
        let mut after = before.clone();
        after.start_time_ticks += 1;
        assert_ne!(before, after);
        assert_ne!(before.pin(10), after.pin(10));

        let first_cgroup = CgroupObservation {
            unified_cgroup: "/system.slice/docker.service".to_string(),
            fingerprint: Some("private-cgroup-a".to_string()),
            reviewed: true,
        };
        let second_cgroup = CgroupObservation {
            unified_cgroup: "/init.scope".to_string(),
            fingerprint: Some("private-cgroup-b".to_string()),
            reviewed: true,
        };
        assert_ne!(first_cgroup, second_cgroup);

        let mut scan = ProcessScan::default();
        assert!(!compare_process_cgroup_identity(
            &mut scan,
            true,
            &first_cgroup,
            &second_cgroup,
        ));
        assert_eq!(
            scan.unavailable_inputs,
            BTreeSet::from([UnavailableReason::CgroupIdentity])
        );
        let mut nonroot_scan = ProcessScan::default();
        assert!(!compare_process_cgroup_identity(
            &mut nonroot_scan,
            false,
            &first_cgroup,
            &second_cgroup,
        ));
        assert!(nonroot_scan.unavailable_inputs.is_empty());

        let mut snapshot = empty_private();
        snapshot.unavailable_inputs = scan.unavailable_inputs;
        snapshot.root_container_processes.push(PrivateContainer {
            key: PrivateOwnerKey {
                uid: 0,
                executable_basename: "dockerd".to_string(),
                canonical_executable: "/usr/bin/dockerd".to_string(),
                unified_cgroup: "/system.slice/docker.service".to_string(),
                executable_path_fingerprint: "private-a".to_string(),
                cgroup_fingerprint: first_cgroup.fingerprint,
            },
            identity_complete: false,
            process_pin: before.pin(10),
        });
        let public = public_snapshot(snapshot);
        assert_eq!(public.scan_status, ScanStatus::Unavailable);
        assert!(!public.ownership_complete);
        assert!(
            serde_json::to_string(&public)
                .unwrap()
                .contains("cgroup_identity")
        );
    }

    #[test]
    fn known_nonroot_process_drift_does_not_poison_root_control_acquisition() {
        let inodes = BTreeSet::from([42_u64]);
        let mut nonroot = ProcessScan::default();
        mark_process_drift(&mut nonroot, &inodes, ProcessDriftScope::KnownNonRoot);
        assert!(nonroot.unavailable_inputs.is_empty());
        assert_eq!(nonroot.unresolved_owner_inodes, inodes);
        assert_eq!(nonroot.known_nonroot_drift_inodes, inodes);
        assert!(nonroot.unresolved_root_inodes.is_empty());

        let mut ambiguous = ProcessScan::default();
        mark_process_drift(&mut ambiguous, &inodes, ProcessDriftScope::RootOrAmbiguous);
        assert_eq!(
            ambiguous.unavailable_inputs,
            BTreeSet::from([UnavailableReason::ProcessIdentityDrift])
        );
        assert_eq!(ambiguous.unresolved_root_inodes, inodes);
        assert!(ambiguous.known_nonroot_drift_inodes.is_empty());
    }

    fn observe_samples(
        samples: impl IntoIterator<Item = PrivateSnapshot>,
    ) -> LocalControlObservation {
        observe_samples_with(samples, MissingOwnerRetry::Never)
    }

    fn observe_samples_with(
        samples: impl IntoIterator<Item = PrivateSnapshot>,
        retry: MissingOwnerRetry<'_>,
    ) -> LocalControlObservation {
        let mut samples = samples.into_iter();
        let observed = observe_local_control_with(
            None,
            || samples.next().unwrap(),
            || {},
            retry,
            &TestSocketAccess::default(),
            None,
        );
        assert!(samples.next().is_none(), "unused inventory retry samples");
        observed
    }

    fn owned_listeners() -> PrivateSnapshot {
        let owners = vec![private_owner(0, true, &[1])];
        PrivateSnapshot {
            tcp_listeners: vec![PrivateTcpListener {
                socket_inode: 10,
                socket_uid: 0,
                family: InternetAddressFamily::Ipv4,
                bind_class: BindClass::Wildcard,
                port: 22,
                owners: owners.clone(),
                ownership_complete: true,
            }],
            unix_listeners: vec![PrivateUnixListener {
                socket_inode: 11,
                socket_type: UnixSocketType::Stream,
                name_kind: UnixNameKind::Filesystem,
                name_sha256: unix_name_sha256(b"/run/uuidd/request"),
                owners,
                ownership_complete: true,
            }],
            ..empty_private()
        }
    }

    fn without_tcp_owner(mut snapshot: PrivateSnapshot) -> PrivateSnapshot {
        snapshot.tcp_listeners[0].owners.clear();
        snapshot.tcp_listeners[0].ownership_complete = false;
        snapshot
    }

    fn without_unix_owner(mut snapshot: PrivateSnapshot) -> PrivateSnapshot {
        snapshot.unix_listeners[0].owners.clear();
        snapshot.unix_listeners[0].ownership_complete = false;
        snapshot
    }

    #[test]
    fn ubuntu26_missing_owner_retry_preserves_the_socket_and_other_owner_pins() {
        let mut private = owned_listeners();
        private.ubuntu26 = true;
        private.unix_listeners[0].name_sha256 = ubuntu26::LOGIN_SOCKET_SHA256.into();
        let baseline = public_snapshot(private.clone());
        let policy = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let retries = [
            MissingOwnerRetry::Baseline(&baseline),
            MissingOwnerRetry::AfterLockdown(&policy, &baseline),
        ];
        for retry in retries {
            for missing in [
                without_tcp_owner(private.clone()),
                without_unix_owner(private.clone()),
            ] {
                assert!(retry.permits(&public_snapshot(missing.clone())));
                let mut reused = missing.clone();
                reused.tcp_listeners[0].socket_inode += 1;
                assert!(!retry.permits(&public_snapshot(reused)));
                let mut drift = missing;
                let owners = if drift.tcp_listeners[0].owners.is_empty() {
                    &mut drift.unix_listeners[0].owners
                } else {
                    &mut drift.tcp_listeners[0].owners
                };
                let mut pin = owners[0].process_pins.pop_first().unwrap();
                pin.start_time_ticks += 1;
                owners[0].process_pins.insert(pin);
                assert!(!retry.permits(&public_snapshot(drift)));
            }
        }
    }

    #[test]
    fn startup_can_recover_missing_owners_but_resident_checks_fail_immediately() {
        let host = crate::hosted_runner::hosted_runner_fingerprint_requirement().accepted;
        let policy = host.local_control_inventory;
        let reviewed = accepted_local_control_snapshot(&policy).unwrap();
        let container_free = reviewed
            .clone()
            .without_container_controls(&host.container_sockets);
        let owned = owned_listeners();
        let baseline = public_snapshot(owned.clone());
        let mut before_lockdown = baseline.clone();
        before_lockdown.root_container_processes = reviewed.root_container_processes.clone();

        for missing in [
            without_tcp_owner(owned.clone()),
            without_unix_owner(owned.clone()),
        ] {
            let observed = observe_samples([missing.clone(), missing.clone()]);
            assert_eq!(observed.attempts, 1);
            assert!(verify_local_control_observation(&baseline, &observed).is_err());
            for retry in [
                MissingOwnerRetry::Reviewed(&reviewed),
                MissingOwnerRetry::Reviewed(&container_free),
                MissingOwnerRetry::Baseline(&baseline),
                MissingOwnerRetry::AfterLockdown(&policy, &before_lockdown),
            ] {
                let observed = observe_samples_with(
                    [
                        missing.clone(),
                        missing.clone(),
                        owned.clone(),
                        owned.clone(),
                    ],
                    retry,
                );
                assert_eq!(observed.attempts, 2);
                verify_local_control_observation(&baseline, &observed).unwrap();
            }
        }
    }

    #[test]
    fn startup_requires_a_complete_matching_pair_within_the_existing_budget() {
        let owned = owned_listeners();
        let baseline = public_snapshot(owned.clone());
        let missing = without_tcp_owner(owned.clone());
        for (second, status) in [
            (missing.clone(), ObservationStatus::Unavailable),
            (owned, ObservationStatus::Unstable),
        ] {
            let samples = (0..STABILITY_ATTEMPTS).flat_map(|_| [missing.clone(), second.clone()]);
            let retry = MissingOwnerRetry::Baseline(&baseline);
            let observed = observe_samples_with(samples, retry);
            assert_eq!(observed.status, status);
            assert_eq!(observed.attempts, STABILITY_ATTEMPTS);
            assert!(verify_local_control_observation(&baseline, &observed).is_err());
            let journal = local_control_failure_diagnostic(
                &observed,
                retry,
                Some(StartupCheck::FinalReadiness),
                None,
            )
            .unwrap();
            let diagnostic = &journal["fence_local_control"];
            if status == ObservationStatus::Unavailable {
                assert_eq!(
                    diagnostic["ownership_detail"],
                    serde_json::json!(["no_owner_observed"])
                );
            } else {
                assert!(diagnostic.get("ownership_detail").is_none());
                assert!(diagnostic.get("startup_check").is_none());
            }
        }
    }

    #[test]
    fn final_ownerless_pair_does_not_report_an_unevaluated_retry_mismatch() {
        let owned = owned_listeners();
        let baseline = public_snapshot(owned.clone());
        let retry = MissingOwnerRetry::Baseline(&baseline);
        let missing = without_tcp_owner(owned);
        let mut mismatch = missing.clone();
        mismatch.tcp_listeners[0].port += 1;
        assert!(!retry.permits(&public_snapshot(mismatch.clone())));
        let samples = (1..STABILITY_ATTEMPTS)
            .flat_map(|_| [missing.clone(), missing.clone()])
            .chain([mismatch.clone(), mismatch]);
        let observed = observe_samples_with(samples, retry);
        assert_eq!(observed.attempts, STABILITY_ATTEMPTS);
        let journal = local_control_failure_diagnostic(
            &observed,
            retry,
            Some(StartupCheck::FinalReadiness),
            None,
        )
        .unwrap();
        assert_eq!(
            journal["fence_local_control"]["ownership_detail"],
            serde_json::json!(["no_owner_observed"])
        );
    }

    #[test]
    fn missing_owner_retries_cannot_hide_other_inventory_failures() {
        let owned = owned_listeners();
        let baseline = public_snapshot(owned.clone());
        let host = crate::hosted_runner::hosted_runner_fingerprint_requirement().accepted;
        let policy = host.local_control_inventory;
        let reviewed = accepted_local_control_snapshot(&policy).unwrap();
        let container_free = reviewed
            .clone()
            .without_container_controls(&host.container_sockets);
        let reject = |snapshot: PrivateSnapshot, retry| {
            let observed = observe_samples_with([snapshot.clone(), snapshot], retry);
            assert_eq!(observed.attempts, 1);
            assert!(verify_complete_local_control_observation(&observed).is_err());
            if !observed.snapshot.bounds_exceeded.is_empty() {
                let journal = local_control_failure_diagnostic(
                    &observed,
                    retry,
                    Some(StartupCheck::SetupHost),
                    None,
                )
                .unwrap();
                assert!(
                    journal["fence_local_control"]
                        .get("startup_check")
                        .is_none()
                );
                assert!(
                    journal["fence_local_control"]
                        .get("ownership_detail")
                        .is_none()
                );
            }
        };
        let retries = [
            MissingOwnerRetry::Reviewed(&reviewed),
            MissingOwnerRetry::Reviewed(&container_free),
            MissingOwnerRetry::Baseline(&baseline),
            MissingOwnerRetry::AfterLockdown(&policy, &baseline),
        ];
        let missing = without_unix_owner(owned.clone());
        // These containers are reviewed, but their presence contradicts an absence check.
        let mut running = public_snapshot(missing.clone());
        running.root_container_processes = reviewed.root_container_processes.clone();
        assert!(MissingOwnerRetry::Reviewed(&reviewed).permits(&running));
        assert!(!MissingOwnerRetry::Reviewed(&container_free).permits(&running));
        assert_eq!(
            ownership_detail(&running, MissingOwnerRetry::Reviewed(&reviewed)),
            BTreeSet::from([OwnershipDetail::NoOwnerObserved])
        );
        assert_eq!(
            ownership_detail(&running, MissingOwnerRetry::Reviewed(&container_free)),
            BTreeSet::from([
                OwnershipDetail::NoOwnerObserved,
                OwnershipDetail::RetryInventoryMismatch
            ])
        );

        for snapshot in [owned, missing.clone()] {
            let mut partial = snapshot.clone();
            partial.tcp_listeners[0].ownership_complete = false; // Nonempty owners.
            let mut unreviewed = snapshot;
            unreviewed.tcp_listeners[0].owners = vec![private_owner(0, false, &[1])];
            for invalid in [partial, unreviewed] {
                for retry in retries {
                    reject(invalid.clone(), retry);
                }
            }
        }
        let mut wrong_owner = missing.clone();
        wrong_owner.tcp_listeners[0].owners = vec![private_owner(1001, true, &[1])];
        let mut wrong_endpoint = missing.clone();
        wrong_endpoint.unix_listeners[0].name_sha256 = unix_name_sha256(b"/run/other.sock");
        let mut unresolved = missing.clone();
        unresolved.unresolved_unix_listener_count = 1;
        let mut malformed = missing.clone();
        malformed.malformed_row_count = 1;
        let mut bounded = missing.clone();
        bounded.bounds_exceeded.insert(BoundReason::Processes);
        for invalid in [wrong_owner, wrong_endpoint, unresolved, malformed, bounded] {
            for retry in retries {
                reject(invalid.clone(), retry);
            }
        }
        // Removing a non-container listener is not a valid lockdown reduction.
        let mut removed = missing;
        removed.tcp_listeners.clear();
        reject(removed.clone(), MissingOwnerRetry::Baseline(&baseline));
        reject(
            removed,
            MissingOwnerRetry::AfterLockdown(&policy, &baseline),
        );
    }

    #[test]
    fn container_absence_rejects_a_reachable_docker_socket_even_without_a_daemon() {
        let host = crate::hosted_runner::hosted_runner_fingerprint_requirement().accepted;
        let reviewed = accepted_local_control_snapshot(&host.local_control_inventory).unwrap();
        let container_free = reviewed
            .clone()
            .without_container_controls(&host.container_sockets);
        let absence = MissingOwnerRetry::Reviewed(&container_free);
        let owned = owned_listeners();
        let mut with_docker = owned.clone();
        let mut socket = with_docker.unix_listeners[0].clone(); // systemd-owned
        socket.socket_inode += 1;
        socket.name_sha256 = unix_name_sha256(b"/run/docker.sock");
        with_docker.unix_listeners.push(socket);

        let mixed = without_tcp_owner(with_docker.clone());
        assert!(MissingOwnerRetry::Reviewed(&reviewed).permits(&public_snapshot(mixed.clone())));
        let observed = observe_samples_with([mixed.clone(), mixed], absence);
        assert_eq!(observed.attempts, 1);
        assert_eq!(observed.status, ObservationStatus::Unavailable);

        let mut wrong_owner = owned.clone();
        wrong_owner.tcp_listeners[0].owners = vec![private_owner(1001, true, &[1])];
        let missing = without_tcp_owner(owned);
        for invalid in [with_docker, wrong_owner] {
            let observed = observe_samples_with(
                [missing.clone(), missing.clone(), invalid.clone(), invalid],
                absence,
            );
            assert_eq!(observed.attempts, 2);
            assert_eq!(observed.status, ObservationStatus::Stable);
            assert_eq!(
                verify_reviewed_local_control_snapshot(&container_free, &observed, None)
                    .unwrap_err()
                    .kind,
                LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added)
            );
        }
    }

    #[test]
    fn matching_acquisition_failures_use_remaining_attempts() {
        let unavailable = PrivateSnapshot::unavailable(UnavailableReason::ProcessIdentityDrift);
        for failed_attempts in 1..STABILITY_ATTEMPTS {
            let samples = std::iter::repeat_n(unavailable.clone(), (failed_attempts * 2) as usize)
                .chain([empty_private(), empty_private()]);
            let observed = observe_samples(samples);
            assert_eq!(observed.status, ObservationStatus::Stable);
            assert_eq!(observed.attempts, failed_attempts + 1);
            verify_local_control_observation(&public_snapshot(empty_private()), &observed).unwrap();
            assert!(
                local_control_failure_diagnostic(&observed, MissingOwnerRetry::Never, None, None)
                    .is_none()
            );
        }
    }

    #[test]
    fn publication_evidence_must_match_twice_without_changing_the_baseline() {
        let original = owned_listeners();
        let baseline = public_snapshot(original.clone());
        let mut running = original.clone();
        let socket = hosted_proxy();
        running.publications.insert(
            socket.inode,
            Publication {
                socket: socket.clone(),
                holder: private_owner(0, false, &[15])
                    .process_pins
                    .pop_first()
                    .unwrap(),
                target: ("10.0.0.2".parse().unwrap(), 80),
            },
        );
        let healthy = observe_samples([running.clone(), running.clone()]);
        verify_local_control_observation(&baseline, &healthy).unwrap();
        assert_eq!(
            serde_json::to_value(&healthy.snapshot).unwrap(),
            serde_json::to_value(&baseline).unwrap()
        );
        let mut changed = running.clone();
        changed
            .publications
            .get_mut(&socket.inode)
            .unwrap()
            .socket
            .cookie += 1;
        let unstable = observe_samples(
            (0..STABILITY_ATTEMPTS).flat_map(|_| [running.clone(), changed.clone()]),
        );
        assert_eq!(unstable.status, ObservationStatus::Unstable);
        let mut drift = running;
        drift.tcp_listeners.clear();
        let observed = observe_samples([drift.clone(), drift]);
        assert!(verify_local_control_observation(&baseline, &observed).is_err());
        let stopped = observe_samples([original.clone(), original]);
        verify_local_control_observation(&baseline, &stopped).unwrap();
    }

    #[test]
    fn failed_unix_owner_is_diagnostic_only_at_startup_and_in_the_resident() {
        let mut rejected = owned_listeners();
        rejected.unix_listeners[0].owners[0]
            .key
            .canonical_executable = UNREVIEWED_EXECUTABLE_PATH.into();
        rejected.unix_listeners[0].ownership_complete = false;
        rejected.unix_rejections.insert(
            rejected.unix_listeners[0].socket_inode,
            (
                tcp_mismatch::Role::Container,
                ExecutableFailure::UnreviewedExecutable,
            ),
        );
        for conflict in [false, true] {
            let mut next = rejected.clone();
            if conflict {
                next.unix_rejections.clear();
            }
            let observed = observe_samples([rejected.clone(), next]);
            assert_eq!(observed.attempts, 1);
            let mut first = None;
            assert!(
                observed
                    .verify_resident_baseline(&mut public_snapshot(owned_listeners()), &mut first)
                    .is_err()
            );
            let resident = serde_json::json!(first);
            let journal = local_control_failure_diagnostic(
                &observed,
                MissingOwnerRetry::Never,
                Some(StartupCheck::InitialInventory),
                None,
            )
            .unwrap();
            let startup = &journal["fence_local_control"];
            assert_eq!(startup["ownership_detail"], resident["ownership_detail"]);
            assert_eq!(startup["unix_owner"], resident["unix_owner"]);
            assert_eq!(
                resident["unix_owner"],
                if conflict {
                    serde_json::json!(["unknown", "unknown"])
                } else {
                    serde_json::json!(["container", "unreviewed_executable"])
                }
            );
            assert!(resident.get("startup_check").is_none());
            assert!(resident.get("tcp_mismatch").is_none());
            assert!(!resident.to_string().contains("private-"));
        }
    }

    #[test]
    fn resident_keeps_only_the_first_failed_scan() {
        let baseline = &mut public_snapshot(owned_listeners());
        let mut transient = owned_listeners();
        transient.tcp_listeners.clear();
        let healthy = observe_samples([
            owned_listeners(),
            transient,
            owned_listeners(),
            owned_listeners(),
        ]);
        assert_eq!(healthy.attempts, 2);
        let missing = without_tcp_owner(owned_listeners());
        let unavailable = observe_samples([missing.clone(), missing]);
        let drift = observe_samples([empty_private(), empty_private()]);

        for (first, later, code, diagnostic) in [
            (
                &unavailable,
                &drift,
                "local_control_inventory_unavailable",
                serde_json::json!({"status": "unavailable", "attempts": 1,
                    "unavailable_inputs": ["socket_ownership"], "bounds_exceeded": [],
                    "ownership_detail": ["no_owner_observed"]}),
            ),
            (
                &drift,
                &unavailable,
                "local_control_inventory_drift",
                serde_json::json!({"status": "stable", "attempts": 1,
                    "unavailable_inputs": [], "bounds_exceeded": []}),
            ),
        ] {
            let mut retained = None;
            healthy
                .verify_resident_baseline(baseline, &mut retained)
                .unwrap();
            assert!(retained.is_none());
            assert_eq!(
                first
                    .verify_resident_baseline(baseline, &mut retained)
                    .unwrap_err()
                    .code,
                code
            );
            assert_eq!(serde_json::to_value(&retained).unwrap(), diagnostic);
            healthy
                .verify_resident_baseline(baseline, &mut retained)
                .unwrap();
            assert!(
                later
                    .verify_resident_baseline(baseline, &mut retained)
                    .is_err()
            );
            assert_eq!(serde_json::to_value(retained).unwrap(), diagnostic);
        }
    }

    #[test]
    fn startup_and_resident_report_only_the_first_probe_failure_in_the_rejected_pair() {
        let access = TestSocketAccess::default();
        let mut unresolved = empty_private();
        unresolved.unresolved_unix_listener_count = 1;
        let mut samples = [
            (unresolved.clone(), Some(SocketProbeFailure::Launch)),
            (empty_private(), None),
            (unresolved.clone(), Some(SocketProbeFailure::ProbeTimeout)),
            (unresolved, Some(SocketProbeFailure::ScanDeadline)),
        ]
        .into_iter();
        let observed = observe_local_control_with(
            None,
            || {
                let (sample, reason) = samples.next().unwrap();
                access.failure.set(access.failure.get().or(reason));
                sample
            },
            || {},
            MissingOwnerRetry::Never,
            &access,
            None,
        );
        let journal = local_control_failure_diagnostic(
            &observed,
            MissingOwnerRetry::Never,
            Some(StartupCheck::FinalReadiness),
            None,
        )
        .unwrap();
        let mut first = None;
        let error = observed
            .verify_resident_baseline(&mut public_snapshot(empty_private()), &mut first)
            .unwrap_err();
        assert_eq!(error.code, "local_control_inventory_unavailable");
        let finding = (error.code, error.message);
        let container_error = crate::lockdown::LockdownError::from_failed_scan(error, &observed);
        let mut container_scan = None;
        assert_eq!(
            container_error
                .clone()
                .retain_failed_scan(&mut container_scan),
            Some(finding)
        );
        assert_eq!(container_scan, first);
        assert!(
            container_error
                .retain_failed_scan(&mut container_scan)
                .is_none()
        );
        assert_eq!(
            serde_json::to_value(first).unwrap(),
            journal["fence_local_control"]
        );
        assert_eq!(
            journal,
            serde_json::json!({"fence_local_control": {
                "status": "unavailable", "attempts": 2, "bounds_exceeded": [],
                "unavailable_inputs": ["socket_ownership", "unix_reachability"],
                "socket_probe_failure": "probe_timeout",
            }})
        );
        let recovered = observe_local_control_with(
            None,
            empty_private,
            || {},
            MissingOwnerRetry::Never,
            &access,
            None,
        );
        assert!(recovered.socket_probe_failure.is_none());
        assert!(verify_complete_local_control_observation(&recovered).is_ok());
    }

    #[test]
    fn persistent_acquisition_failures_remain_unavailable() {
        let observed = observe_samples(std::iter::repeat_n(
            PrivateSnapshot::unavailable(UnavailableReason::ProcessFdScan),
            (STABILITY_ATTEMPTS * 2) as usize,
        ));
        assert_eq!(observed.status, ObservationStatus::Unavailable);
        assert_eq!(observed.attempts, STABILITY_ATTEMPTS);
        let mut first_failed_scan = None;
        assert_eq!(
            observed
                .verify_resident_baseline(
                    &mut public_snapshot(empty_private()),
                    &mut first_failed_scan
                )
                .unwrap_err()
                .code,
            "local_control_inventory_unavailable"
        );
        let journal = local_control_failure_diagnostic(
            &observed,
            MissingOwnerRetry::Never,
            Some(StartupCheck::InitialInventory),
            None,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(first_failed_scan).unwrap(),
            journal["fence_local_control"]
        );
        assert_eq!(
            journal,
            serde_json::json!({"fence_local_control": {
                "status": "unavailable", "attempts": STABILITY_ATTEMPTS,
                "unavailable_inputs": ["process_fd_scan", "socket_ownership"],
                "bounds_exceeded": [],
            }})
        );
    }

    #[test]
    fn retries_still_require_two_complete_matching_snapshots() {
        let samples = (0..STABILITY_ATTEMPTS).flat_map(|_| {
            [
                PrivateSnapshot::unavailable(UnavailableReason::ProcessIdentityDrift),
                empty_private(),
            ]
        });
        let observed = observe_samples(samples);
        assert_eq!(observed.status, ObservationStatus::Unstable);
        assert_eq!(observed.attempts, STABILITY_ATTEMPTS);
        assert_eq!(
            verify_complete_local_control_observation(&observed)
                .unwrap_err()
                .code,
            "local_control_inventory_unstable"
        );
    }

    #[test]
    fn bounds_malformed_rows_and_unreviewed_owners_do_not_gain_retries() {
        let mut bounded = PrivateSnapshot::unavailable(UnavailableReason::ProcScan);
        bounded.bounds_exceeded.insert(BoundReason::Processes);
        let mut malformed = PrivateSnapshot::unavailable(UnavailableReason::Ipv4Table);
        malformed.malformed_row_count = 1;
        let mut unreviewed = empty_private();
        let owner = private_owner(0, false, &[10]);
        unreviewed.root_container_processes.push(PrivateContainer {
            key: owner.key,
            identity_complete: false,
            process_pin: owner.process_pins.into_iter().next().unwrap(),
        });
        assert_eq!(
            ownership_detail(
                &public_snapshot(unreviewed.clone()),
                MissingOwnerRetry::Never
            ),
            BTreeSet::from([OwnershipDetail::IdentityNotReviewed])
        );
        for snapshot in [bounded, malformed, unreviewed] {
            let observed = observe_samples([snapshot.clone(), snapshot]);
            assert_eq!(observed.attempts, 1);
            assert!(verify_complete_local_control_observation(&observed).is_err());
        }
    }

    #[test]
    fn recovered_acquisition_does_not_hide_added_root_listeners() {
        let mut added = empty_private();
        added.tcp_listeners.push(PrivateTcpListener {
            socket_inode: 43,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 443,
            owners: vec![private_owner(0, true, &[10])],
            ownership_complete: true,
        });
        let unavailable = PrivateSnapshot::unavailable(UnavailableReason::ProcessIdentityDrift);
        let observed = observe_samples([unavailable.clone(), unavailable, added.clone(), added]);
        assert_eq!(
            verify_local_control_observation(&public_snapshot(empty_private()), &observed)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added)
        );
    }

    #[test]
    fn failure_diagnostics_omit_inventory_details() {
        let baseline = public_snapshot(owned_listeners());
        let retry = MissingOwnerRetry::Baseline(&baseline);
        let mut private = without_unix_owner(owned_listeners());
        let mut owner = private_owner(0, false, &[10]);
        owner.key.executable_basename = "private-process".into();
        owner.key.canonical_executable = "/private/executable".into();
        private.tcp_listeners[0] = PrivateTcpListener {
            socket_inode: 43,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 8443,
            owners: vec![owner],
            ownership_complete: false,
        };
        let observed = observe_samples_with([private.clone(), private], retry);
        assert_eq!(observed.attempts, 1);
        assert_eq!(
            local_control_failure_diagnostic(&observed, retry, None, None).unwrap(),
            serde_json::json!({
                "fence_local_control": {
                    "status": "unavailable", "attempts": 1,
                    "unavailable_inputs": ["socket_ownership"], "bounds_exceeded": [],
                }
            })
        );
        assert_eq!(
            local_control_failure_diagnostic(
                &observed,
                retry,
                Some(StartupCheck::InitialInventory),
                None
            )
            .unwrap(),
            serde_json::json!({"fence_local_control": {
                "status": "unavailable", "attempts": 1, "unavailable_inputs": ["socket_ownership"],
                "bounds_exceeded": [], "startup_check": "initial_inventory",
                "ownership_detail": ["no_owner_observed", "observed_ownership_incomplete", "identity_not_reviewed", "tcp_socket_check_failed", "cgroup_unverified", "retry_inventory_mismatch"],
            }})
        );
        assert!(
            !ownership_detail(&observed.snapshot, MissingOwnerRetry::Never)
                .contains(&OwnershipDetail::RetryInventoryMismatch)
        );
    }

    #[test]
    fn stability_ignores_excluded_unix_identity_and_inaccessible_counts() {
        let excluded = |inode, pid| ExcludedUnixListener {
            socket_inode: inode,
            socket_type: UnixSocketType::Stream,
            name_kind: UnixNameKind::Filesystem,
            name_sha256: "a".repeat(64),
            access_state: ExcludedAccessState::Unreachable,
            root_control_candidate: true,
            owners: vec![private_owner(0, true, &[pid])],
            ownership_complete: true,
        };
        let mut first = empty_private();
        first.inaccessible_root_filesystem_listener_count = 1;
        first.excluded_unix_listeners.push(excluded(42, 10));

        let mut second = empty_private();
        second.inaccessible_root_filesystem_listener_count = 2;
        second.excluded_unix_listeners.push(excluded(43, 11));
        second.excluded_unix_listeners.push(excluded(44, 12));

        assert_ne!(first, second);
        assert_eq!(
            first.security_relevant_stability_key(),
            second.security_relevant_stability_key()
        );
        assert!(local_control_snapshots_match(
            &public_snapshot(first.clone()),
            &public_snapshot(second.clone())
        ));

        let samples = RefCell::new([first, second].into_iter());
        let sleeps = Cell::new(0_u32);
        let observation = observe_local_control_with(
            None,
            || samples.borrow_mut().next().unwrap(),
            || sleeps.set(sleeps.get() + 1),
            MissingOwnerRetry::Never,
            &TestSocketAccess::default(),
            None,
        );
        assert_eq!(observation.status, ObservationStatus::Stable);
        assert_eq!(observation.attempts, 1);
        assert_eq!(sleeps.get(), 1);
        assert_eq!(
            observation
                .snapshot
                .inaccessible_root_filesystem_listener_count,
            2
        );
    }

    #[test]
    fn stability_preserves_security_relevant_private_identities_and_acquisition_state() {
        let owner = private_owner(0, true, &[10]);
        let mut stable = empty_private();
        stable.root_container_processes.push(PrivateContainer {
            key: owner.key.clone(),
            identity_complete: true,
            process_pin: owner.process_pins.iter().next().cloned().unwrap(),
        });
        stable.unix_listeners.push(PrivateUnixListener {
            socket_inode: 42,
            socket_type: UnixSocketType::Stream,
            name_kind: UnixNameKind::Filesystem,
            name_sha256: "a".repeat(64),
            owners: vec![owner.clone()],
            ownership_complete: true,
        });
        stable.tcp_listeners.push(PrivateTcpListener {
            socket_inode: 43,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 443,
            owners: vec![owner],
            ownership_complete: true,
        });

        let mut changed_container = stable.clone();
        changed_container.root_container_processes[0]
            .process_pin
            .start_time_ticks += 1;

        let mut changed_unix_inode = stable.clone();
        changed_unix_inode.unix_listeners[0].socket_inode += 1;

        let mut changed_unix_owner = stable.clone();
        changed_unix_owner.unix_listeners[0].owners[0] = private_owner(0, true, &[11]);

        let mut changed_tcp_inode = stable.clone();
        changed_tcp_inode.tcp_listeners[0].socket_inode += 1;

        let mut changed_tcp_owner = stable.clone();
        changed_tcp_owner.tcp_listeners[0].owners[0] = private_owner(0, true, &[11]);

        let mut bounds_exceeded = stable.clone();
        bounds_exceeded
            .bounds_exceeded
            .insert(BoundReason::TcpListeners);

        let mut unavailable = stable.clone();
        unavailable
            .unavailable_inputs
            .insert(UnavailableReason::Proc);

        let mut malformed = stable.clone();
        malformed.malformed_row_count = 1;

        let mut unresolved = stable.clone();
        unresolved.unresolved_unix_listener_count = 1;

        for changed in [
            changed_container,
            changed_unix_inode,
            changed_unix_owner,
            changed_tcp_inode,
            changed_tcp_owner,
            bounds_exceeded,
            unavailable,
            malformed,
            unresolved,
        ] {
            assert_ne!(
                stable.security_relevant_stability_key(),
                changed.security_relevant_stability_key()
            );

            let calls = Cell::new(0_u32);
            let observation = observe_local_control_with(
                None,
                || {
                    let call = calls.get();
                    calls.set(call + 1);
                    if call.is_multiple_of(2) {
                        stable.clone()
                    } else {
                        changed.clone()
                    }
                },
                || {},
                MissingOwnerRetry::Never,
                &TestSocketAccess::default(),
                None,
            );
            assert_eq!(observation.status, ObservationStatus::Unstable);
            assert!(!observation.stable);
            assert_eq!(calls.get(), STABILITY_ATTEMPTS * 2);
        }
    }

    #[test]
    fn excluded_unix_listener_becoming_reachable_remains_fatal() {
        let owner = private_owner(0, true, &[10]);
        let mut excluded = empty_private();
        excluded.inaccessible_root_filesystem_listener_count = 1;
        excluded.excluded_unix_listeners.push(ExcludedUnixListener {
            socket_inode: 42,
            socket_type: UnixSocketType::Stream,
            name_kind: UnixNameKind::Filesystem,
            name_sha256: "a".repeat(64),
            access_state: ExcludedAccessState::Unreachable,
            root_control_candidate: true,
            owners: vec![owner.clone()],
            ownership_complete: true,
        });
        let mut reachable = empty_private();
        reachable.unix_listeners.push(PrivateUnixListener {
            socket_inode: 42,
            socket_type: UnixSocketType::Stream,
            name_kind: UnixNameKind::Filesystem,
            name_sha256: "a".repeat(64),
            owners: vec![owner],
            ownership_complete: true,
        });

        assert_ne!(
            excluded.security_relevant_stability_key(),
            reachable.security_relevant_stability_key()
        );
        let accepted = public_snapshot(excluded);
        let observation = observe_local_control_with(
            None,
            || reachable.clone(),
            || {},
            MissingOwnerRetry::Never,
            &TestSocketAccess::default(),
            None,
        );
        assert_eq!(observation.status, ObservationStatus::Stable);
        assert_eq!(
            verify_local_control_observation(&accepted, &observation)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added)
        );
    }

    #[test]
    fn bounds_malformed_ownership_and_reachability_gaps_are_explicit() {
        let mut bounded = empty_private();
        bounded.bounds_exceeded.insert(BoundReason::TcpListeners);
        let bounded = public_snapshot(bounded);
        assert_eq!(bounded.scan_status, ScanStatus::BoundsExceeded);
        assert!(bounded.ownership_complete);

        let mut malformed = empty_private();
        malformed.malformed_row_count = 1;
        let malformed = public_snapshot(malformed);
        assert_eq!(malformed.scan_status, ScanStatus::Unavailable);
        assert!(!malformed.reachability_complete);
        assert!(!malformed.ownership_complete);
        assert_eq!(
            malformed.unavailable_inputs,
            vec![
                UnavailableReason::MalformedRows,
                UnavailableReason::SocketOwnership,
                UnavailableReason::UnixReachability,
            ]
        );

        let mut missing_owner = empty_private();
        missing_owner.tcp_listeners.push(PrivateTcpListener {
            socket_inode: 42,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Wildcard,
            port: 22,
            owners: Vec::new(),
            ownership_complete: false,
        });
        let missing_owner = public_snapshot(missing_owner);
        assert!(missing_owner.reachability_complete);
        assert!(!missing_owner.ownership_complete);
        assert_eq!(missing_owner.scan_status, ScanStatus::Unavailable);

        let mut unresolved = empty_private();
        unresolved.unresolved_unix_listener_count = 1;
        let unresolved = public_snapshot(unresolved);
        assert!(!unresolved.reachability_complete);
        assert!(!unresolved.ownership_complete);
        assert_eq!(unresolved.scan_status, ScanStatus::Unavailable);
    }

    #[test]
    fn root_file_ownership_fallback_is_retained_but_incomplete_without_process_owners() {
        let root = TestRoot::new();
        fs::write(
            root.0.join("net/unix"),
            b"Num RefCount Protocol Flags Type St Inode Path\n\
0: 2 0 00010000 0001 01 42 /run/root-owned.sock\n",
        )
        .unwrap();
        let access = TestSocketAccess {
            states: BTreeMap::from([(
                b"/run/root-owned.sock".to_vec(),
                FilesystemSocketAccess::Reachable { owner_uid: 0 },
            )]),
            ..TestSocketAccess::default()
        };
        let private = collect_private_snapshot(
            &root.0,
            &access,
            &NoCurrentFenceOwner,
            false,
            None,
            None,
            |_, _| Ok(Vec::new()),
        );
        assert_eq!(private.unix_listeners.len(), 1);
        assert!(!private.unix_listeners[0].ownership_complete);
        let public = public_snapshot(private);
        assert_eq!(public.unix_listeners.len(), 1);
        assert!(!public.ownership_complete);
        assert_eq!(public.scan_status, ScanStatus::Unavailable);
    }

    #[test]
    fn multiplicity_aggregates_without_serializing_private_pins_or_paths() {
        let owner = private_owner(0, false, &[10, 11]);
        let mut private = empty_private();
        private.tcp_listeners.push(PrivateTcpListener {
            socket_inode: 42,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 1234,
            owners: vec![owner],
            ownership_complete: false,
        });
        let public = public_snapshot(private);
        assert_eq!(public.tcp_listeners[0].owners[0].processes, 2);
        let encoded = serde_json::to_string(&public).unwrap();
        for private_value in [
            "private-executable-fingerprint",
            "private-cgroup-fingerprint",
            "\"pid\"",
            "start_time_ticks",
            "executable_device",
            "executable_inode",
        ] {
            assert!(!encoded.contains(private_value));
        }
        assert!(encoded.contains(UNREVIEWED_EXECUTABLE_PATH));
        assert!(encoded.contains(UNREVIEWED_CGROUP));
    }

    #[test]
    fn current_fence_exclusion_requires_complete_owner_enumeration() {
        let owner = private_owner(0, false, &[10]);
        assert!(exclusively_current_fence_owned(
            true,
            std::slice::from_ref(&owner),
            &EveryFenceProcess,
        ));
        assert!(!exclusively_current_fence_owned(
            false,
            std::slice::from_ref(&owner),
            &EveryFenceProcess,
        ));
        assert!(!exclusively_current_fence_owned(
            true,
            &[],
            &EveryFenceProcess,
        ));
    }

    #[test]
    fn service_proof_preserves_the_first_failure_and_requires_the_same_file() {
        use ExecutableFailure::*;
        let running = (7, 9);
        for (direct, wrong_manager, package, result) in [
            (false, true, Err(PackageUnsafe), Err(NotDirect)),
            (true, true, Ok(running), Err(ManagerIdentity)),
            (
                true,
                false,
                Err(PackageUnavailable),
                Err(PackageUnavailable),
            ),
            (true, false, Err(PackageUnsafe), Err(PackageUnsafe)),
            (true, false, Ok((7, 10)), Err(FileMismatch)),
            (true, false, Ok((8, 9)), Err(FileMismatch)),
            (true, false, Ok(running), Ok(())),
        ] {
            assert_eq!(
                verify_service_executable(direct, wrong_manager, running, || package),
                result
            );
        }
    }

    #[test]
    fn tcp_mismatch_stays_private_until_a_matching_startup_rejection() {
        use std::os::unix::fs::symlink;
        let root = TestRoot::new();
        fs::write(
            root.0.join("net/unix"),
            "Num RefCount Protocol Flags Type St Inode Path\n",
        )
        .unwrap();
        let process = root.0.join("42");
        fs::create_dir_all(process.join("fd")).unwrap();
        let executable = root.0.join("private-fixture");
        fs::write(&executable, "").unwrap();
        symlink(&executable, process.join("exe")).unwrap();
        symlink("socket:[12345]", process.join("fd/3")).unwrap();
        fs::write(
            process.join("stat"),
            format!("42 (fixture) S {}7", "0 ".repeat(18)),
        )
        .unwrap();
        fs::write(process.join("cgroup"), "0::/system.slice/fixture.service\n").unwrap();
        let sample = collect_private_snapshot(
            &root.0,
            &TestSocketAccess::default(),
            &NoCurrentFenceOwner,
            true,
            None,
            None,
            |family, _| {
                Ok(if family == InternetAddressFamily::Ipv4 {
                    vec![ParsedTcpListener {
                        address: Ipv4Addr::LOCALHOST.into(),
                        cookie: 33,
                        cgroup_id: None,
                        inode: 12345,
                        socket_uid: 0,
                        family,
                        bind_class: BindClass::Loopback,
                        port: 22,
                    }]
                } else {
                    Vec::new()
                })
            },
        );
        let baseline = public_snapshot(empty_private());
        let retry = MissingOwnerRetry::Baseline(&baseline);
        let observed = observe_samples_with([sample.clone(), sample.clone()], retry);
        assert_eq!(observed.attempts, 1);
        assert!(verify_local_control_observation(&baseline, &observed).is_err());
        let report = |obs: &LocalControlObservation, check| {
            local_control_failure_diagnostic(obs, retry, check, None).unwrap()["fence_local_control"]
                .clone()
        };
        let startup = Some(StartupCheck::InitialInventory);
        let diagnostic = report(&observed, startup);
        assert_eq!(
            diagnostic["tcp_mismatch"],
            serde_json::json!(["loopback", "other", "unreviewed_executable"])
        );
        assert!(!diagnostic.to_string().contains("fixture"));
        assert!(report(&observed, None).get("tcp_mismatch").is_none());
        assert!(
            serde_json::to_value(&observed)
                .unwrap()
                .get("tcp_mismatch")
                .is_none()
        );

        let mut ambiguous = sample.clone();
        ambiguous.tcp_mismatch = None;
        let observed = observe_samples_with([sample, ambiguous], retry);
        assert_eq!(observed.attempts, 1);
        assert!(verify_complete_local_control_observation(&observed).is_err());
        assert_eq!(
            report(&observed, startup)["tcp_mismatch"],
            serde_json::json!(["unknown", "unknown", "unknown"])
        );
    }

    #[test]
    fn root_tcp_collector_excludes_only_completely_enumerated_current_fence_owners() {
        let unreviewed_fence_owner = private_owner(0, false, &[10]);
        assert!(!retain_tcp_listener(
            true,
            true,
            std::slice::from_ref(&unreviewed_fence_owner),
            &EveryFenceProcess,
        ));
        assert!(retain_tcp_listener(
            true,
            false,
            std::slice::from_ref(&unreviewed_fence_owner),
            &EveryFenceProcess,
        ));
        assert!(!retain_tcp_listener(
            false,
            true,
            &[unreviewed_fence_owner],
            &EveryFenceProcess,
        ));
    }

    #[test]
    fn filesystem_reachability_probes_have_a_fixed_fail_closed_bound() {
        let mut probes = 0_usize;
        let mut bounds = BTreeSet::new();
        for _ in 0..MAX_FILESYSTEM_PROBES {
            assert!(reserve_filesystem_probe(&mut probes, &mut bounds));
        }
        assert!(bounds.is_empty());
        assert!(!reserve_filesystem_probe(&mut probes, &mut bounds));
        assert_eq!(probes, MAX_FILESYSTEM_PROBES);
        assert_eq!(bounds, BTreeSet::from([BoundReason::FilesystemProbes]));
    }

    #[test]
    fn only_retained_listeners_use_the_unix_inventory_limit() {
        let root = TestRoot::new();
        let mut table = String::from("Num RefCount Protocol Flags Type St Inode Path\n");
        let mut access = TestSocketAccess::default();
        let paths: Vec<_> = (1..=MAX_UNIX_LISTENERS + 1)
            .map(|inode| {
                let path = format!("/run/example-{inode}.sock");
                table.push_str(&format!("0: 2 0 00010000 0001 01 {inode} {path}\n"));
                path.into_bytes()
            })
            .collect();
        fs::write(root.0.join("net/unix"), table).unwrap();
        let sample = |access: &TestSocketAccess| {
            collect_private_snapshot(
                &root.0,
                access,
                &NoCurrentFenceOwner,
                false,
                None,
                None,
                |_, _| Ok(Vec::new()),
            )
        };
        access.states = paths
            .iter()
            .cloned()
            .map(|path| (path, FilesystemSocketAccess::Unreachable { owner_uid: 0 }))
            .collect();
        let hidden = sample(&access);
        assert!(hidden.bounds_exceeded.is_empty());
        assert!(hidden.unix_listeners.is_empty());
        assert_eq!(hidden.excluded_unix_listeners.len(), paths.len());
        // An accessible listener in the last batch still needs a verified owner.
        let reachable = FilesystemSocketAccess::Reachable { owner_uid: 0 };
        access
            .states
            .insert(paths.last().unwrap().clone(), reachable);
        let retained = public_snapshot(sample(&access));
        assert_eq!(retained.unix_listeners.len(), 1);
        assert_eq!(retained.scan_status, ScanStatus::Unavailable);
        for state in access.states.values_mut() {
            *state = reachable;
        }
        assert_eq!(
            sample(&access).bounds_exceeded,
            BTreeSet::from([BoundReason::UnixListeners])
        );
    }

    #[test]
    fn only_possible_root_control_filesystem_sockets_require_a_probe() {
        #[derive(Deserialize)]
        struct Case {
            file: String,
            root_owner: bool,
            unresolved_root: bool,
            candidate: bool,
        }
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../tests/fixtures/unix-socket-probes.json"))
                .unwrap();
        for case in cases {
            let identity = match case.file.as_str() {
                "root" => FilesystemSocketIdentity::Present { owner_uid: 0 },
                "nonroot" => FilesystemSocketIdentity::Present { owner_uid: 1_001 },
                "absent" => FilesystemSocketIdentity::Absent,
                "unavailable" => FilesystemSocketIdentity::Unavailable,
                _ => panic!("unexpected socket fixture"),
            };
            assert_eq!(
                filesystem_root_control_candidate(case.root_owner, case.unresolved_root, identity),
                case.candidate
            );
        }
    }

    #[test]
    fn missing_proc_acquisition_is_stably_unavailable_and_rejected() {
        let root = TestRoot::new();
        let missing_proc = root.0.join("missing-proc");
        let access = TestSocketAccess::default();
        let observation = observe_local_control_with(
            None,
            || {
                collect_private_snapshot(
                    &missing_proc,
                    &access,
                    &NoCurrentFenceOwner,
                    false,
                    None,
                    None,
                    |_, _| Ok(Vec::new()),
                )
            },
            || {},
            MissingOwnerRetry::Never,
            &access,
            None,
        );
        assert_eq!(observation.status, ObservationStatus::Unavailable);
        assert!(observation.stable);
        assert_eq!(observation.attempts, STABILITY_ATTEMPTS);
        assert_eq!(observation.snapshot.scan_status, ScanStatus::Unavailable);
        assert!(
            observation
                .snapshot
                .unavailable_inputs
                .contains(&UnavailableReason::Proc)
        );
        let accepted = accepted_observation();
        assert_eq!(
            verify_local_control_observation(&accepted.snapshot, &observation)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Unavailable
        );
    }

    #[test]
    fn verification_rejects_every_non_complete_state_and_classifies_drift() {
        let accepted = accepted_observation();
        assert!(verify_local_control_observation(&accepted.snapshot, &accepted).is_ok());

        let mut unstable = accepted.clone();
        unstable.status = ObservationStatus::Unstable;
        unstable.stable = false;
        assert_eq!(
            verify_local_control_observation(&accepted.snapshot, &unstable)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Unstable
        );

        let mut bounded = accepted.clone();
        bounded.status = ObservationStatus::BoundsExceeded;
        bounded.snapshot.scan_status = ScanStatus::BoundsExceeded;
        bounded.snapshot.bounds_exceeded = vec![BoundReason::Processes];
        assert_eq!(
            verify_local_control_observation(&accepted.snapshot, &bounded)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::BoundsExceeded
        );

        let mut incomplete = accepted.clone();
        incomplete.snapshot.ownership_complete = false;
        assert_eq!(
            verify_local_control_observation(&accepted.snapshot, &incomplete)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Incomplete
        );

        let mut added = accepted.clone();
        added.snapshot.tcp_listeners.push(TcpListener {
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 80,
            owners: vec![systemd_owner()],
            ownership_complete: true,
            instances: 1,
        });
        assert_eq!(
            verify_local_control_observation(&accepted.snapshot, &added)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added)
        );
    }

    #[test]
    fn reviewed_observation_accepts_safe_reductions_but_not_new_control_paths() {
        let inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let accepted = accepted_observation();
        verify_reviewed_local_control_observation(&inventory, &accepted).unwrap();

        let mut reduced = accepted.clone();
        reduced.snapshot.tcp_listeners.pop();
        verify_reviewed_local_control_observation(&inventory, &reduced).unwrap();
        verify_no_additive_local_control_since(&inventory, &reduced.snapshot, &reduced).unwrap();

        let mut varied = accepted.clone();
        varied.snapshot.tcp_listeners[0].instances = 2;
        varied.snapshot.tcp_listeners[0].owners[0].processes = 2;
        varied.snapshot.tcp_listeners[0].owners[0].unified_cgroup =
            "/system.slice/hosted-platform.service".to_owned();
        varied.snapshot.root_container_processes[0].instances = 2;
        varied.snapshot.root_container_processes[0].unified_cgroup =
            "/system.slice/hosted-container-runtime.service".to_owned();
        verify_reviewed_local_control_observation(&inventory, &varied).unwrap();

        let mut changed = reduced.clone();
        changed.snapshot.tcp_listeners[0].owners[0].processes += 1;
        assert_eq!(
            verify_local_control_observation(&reduced.snapshot, &changed)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Changed)
        );

        let mut added = accepted;
        added.snapshot.tcp_listeners.push(TcpListener {
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 4242,
            owners: vec![systemd_owner()],
            ownership_complete: true,
            instances: 1,
        });
        let error = verify_reviewed_local_control_observation(&inventory, &added).unwrap_err();
        assert_eq!(
            error.kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added)
        );
        assert!(error.message.contains("privileged service"));
    }

    #[test]
    fn reviewed_service_cgroups_reject_paths_outside_bounded_system_slices() {
        for accepted in [
            "/system.slice/hosted-agent.service",
            "/system.slice/docker@default.service",
            "/azure.slice/platform-agent.service",
        ] {
            assert!(reviewed_cgroup(accepted));
        }
        for rejected in [
            "/user.slice/hosted-agent.service",
            "/system.slice/../hosted-agent.service",
            "/system.slice/.hidden.service",
            "/system.slice/hosted-agent.scope",
            "/system.slice/hosted/agent.service",
        ] {
            assert!(!reviewed_cgroup(rejected));
        }
    }

    #[test]
    fn accepted_fixture_matches_all_three_reviewed_schema4_observations_exactly() {
        const EXPECTED: &str = r#"{
          "attempts":1,
          "interval_milliseconds":50,
          "limits":{"container_processes":16,"file_descriptors_per_process":2048,"owners_per_socket":4,"processes":2048,"tcp_listeners":40,"total_file_descriptors":32768,"unix_listeners":40},
          "snapshot":{
            "bounds_exceeded":[],"inaccessible_root_filesystem_listener_count":14,"malformed_row_count":0,"ownership_complete":true,"reachability_complete":true,
            "root_container_processes":[
              {"canonical_executable":"/usr/bin/containerd","executable_basename":"containerd","instances":1,"uid":0,"unified_cgroup":"/system.slice/containerd.service"},
              {"canonical_executable":"/usr/bin/dockerd","executable_basename":"dockerd","instances":1,"uid":0,"unified_cgroup":"/system.slice/docker.service"}
            ],
            "scan_status":"within_bounds",
            "tcp_listeners":[
              {"bind_class":"wildcard","family":"ipv4","instances":1,"owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"port":22},
              {"bind_class":"wildcard","family":"ipv6","instances":1,"owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"port":22}
            ],
            "unavailable_inputs":[],
            "unix_listeners":[
              {"instances":1,"name_kind":"abstract","name_sha256":"2098ac544ed7672deda4863cf7f1ec11fd3916b31f7f02f8b1190394218612ec","owners":[{"canonical_executable":"/usr/sbin/multipathd","executable_basename":"multipathd","processes":1,"uid":0,"unified_cgroup":"/system.slice/multipathd.service"},{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"abstract","name_sha256":"caf0d5ac99f3b95f921556138b2adbf4ceb0e8d48c61ef23d5180aa480b45743","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"1f76b0a726958dc80a872b9ae4fb414457f7ee9cc80f419ff7dfc509f236e469","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"2a5962ed41259a31b1587bcae589fcee6b9d6767ef064ac317e6d398b96a81f2","owners":[{"canonical_executable":"/usr/bin/dockerd","executable_basename":"dockerd","processes":1,"uid":0,"unified_cgroup":"/system.slice/docker.service"},{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"68c0b0a26da3ac420889ddd0ab629df3f9defb482cf5a9daf7fdcd28ee545f29","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"},{"canonical_executable":"/usr/lib/systemd/systemd-journald","executable_basename":"systemd-journald","processes":1,"uid":0,"unified_cgroup":"/system.slice/systemd-journald.service"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"8b5e213b2b72a7033476e1f46afb302f0e4123c6e6fd746f77eeb744050e3b91","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"},{"canonical_executable":"/usr/bin/dbus-daemon","executable_basename":"dbus-daemon","processes":1,"uid":101,"unified_cgroup":"/system.slice/dbus.service"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"ac10a069436547a18b02df8078e06421de7fc8953887fcc32f817af06b1b09bb","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"bd2ac0ffbc30238ee008d2538c48380a07484b43099cc924d90a4e56a8224cb9","owners":[{"canonical_executable":"/usr/sbin/acpid","executable_basename":"acpid","processes":1,"uid":0,"unified_cgroup":"/system.slice/acpid.service"},{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"ded56518cb66a7ddcdf9434f3280745cbb457869ea692d34cf0df494949bca96","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"e84916b142c7b55bdf364843e9360867ec403fc602cfb662c95d6299ebfb8e77","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"},
              {"instances":1,"name_kind":"filesystem","name_sha256":"f7978cc2493e0ecd56d54a3f49e36c3bde79b3ac281baa0a0aed0efab0898c23","owners":[{"canonical_executable":"/usr/lib/systemd/systemd","executable_basename":"systemd","processes":1,"uid":0,"unified_cgroup":"/init.scope"}],"ownership_complete":true,"runner_reachable":true,"socket_type":"stream"}
            ],
            "unresolved_unix_listener_count":0
          },
          "stable":true,"status":"stable"
        }"#;
        let expected: Value = serde_json::from_str(EXPECTED).unwrap();
        let actual = serde_json::to_value(accepted_observation()).unwrap();
        assert_eq!(actual, expected);

        let canonical = serde_json::to_vec(&expected).unwrap();
        assert_eq!(
            domain_hash(b"", &canonical),
            "7a6b84e1a42fd3fe26055bbb3c8755ee09a4e669796249cf186ca74d65c7d45c"
        );
    }

    #[test]
    fn fingerprint_v3_converts_to_the_reviewed_enforced_inventory() {
        let fingerprint = crate::hosted_runner::hosted_runner_fingerprint_requirement();
        let accepted =
            accepted_local_control_snapshot(&fingerprint.accepted.local_control_inventory).unwrap();
        let observed = accepted_observation();

        assert_eq!(
            accepted.root_container_processes,
            observed.snapshot.root_container_processes
        );
        assert_eq!(accepted.tcp_listeners, observed.snapshot.tcp_listeners);
        assert_eq!(accepted.unix_listeners, observed.snapshot.unix_listeners);
        assert_eq!(accepted.inaccessible_root_filesystem_listener_count, 0);
        assert_eq!(
            observed
                .snapshot
                .inaccessible_root_filesystem_listener_count,
            14
        );
        verify_local_control_observation(&accepted, &observed).unwrap();
    }

    #[test]
    fn standard_lockdown_allows_only_reviewed_container_reductions() {
        let accepted_inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let mut reduced = accepted_observation();
        reduced.snapshot.root_container_processes.clear();
        let dockerd_listener = reduced
            .snapshot
            .unix_listeners
            .iter_mut()
            .find(|listener| {
                listener
                    .owners
                    .iter()
                    .any(|owner| owner.executable_basename == "dockerd")
            })
            .unwrap();
        dockerd_listener
            .owners
            .retain(|owner| owner.executable_basename != "dockerd");
        verify_no_additive_local_control_observation(&accepted_inventory, &reduced).unwrap();

        let mut missing_tcp = accepted_observation();
        missing_tcp.snapshot.tcp_listeners.remove(0);
        assert_unreviewed_standard_reduction(&accepted_inventory, &missing_tcp);

        let mut missing_non_container_owner = accepted_observation();
        missing_non_container_owner
            .snapshot
            .unix_listeners
            .iter_mut()
            .find(|listener| {
                listener
                    .owners
                    .iter()
                    .any(|owner| owner.executable_basename == "multipathd")
            })
            .unwrap()
            .owners
            .retain(|owner| owner.executable_basename == "multipathd");
        assert_unreviewed_standard_reduction(&accepted_inventory, &missing_non_container_owner);

        let mut missing_non_tagged_listener = accepted_observation();
        let listener = missing_non_tagged_listener
            .snapshot
            .unix_listeners
            .iter()
            .position(|listener| {
                listener.name_sha256
                    == "caf0d5ac99f3b95f921556138b2adbf4ceb0e8d48c61ef23d5180aa480b45743"
            })
            .unwrap();
        missing_non_tagged_listener
            .snapshot
            .unix_listeners
            .remove(listener);
        assert_unreviewed_standard_reduction(&accepted_inventory, &missing_non_tagged_listener);

        let mut missing_explicitly_removable_listener = accepted_observation();
        let dockerd_listener = missing_explicitly_removable_listener
            .snapshot
            .unix_listeners
            .iter()
            .position(|listener| {
                listener
                    .owners
                    .iter()
                    .any(|owner| owner.executable_basename == "dockerd")
            })
            .unwrap();
        missing_explicitly_removable_listener
            .snapshot
            .unix_listeners
            .remove(dockerd_listener);
        assert_unreviewed_standard_reduction(
            &accepted_inventory,
            &missing_explicitly_removable_listener,
        );
        missing_explicitly_removable_listener
            .snapshot
            .root_container_processes
            .retain(|process| process.executable_basename != "dockerd");
        verify_no_additive_local_control_observation(
            &accepted_inventory,
            &missing_explicitly_removable_listener,
        )
        .unwrap();

        let mut missing_mixed_container_co_owner = accepted_observation();
        missing_mixed_container_co_owner
            .snapshot
            .unix_listeners
            .iter_mut()
            .find(|listener| {
                listener
                    .owners
                    .iter()
                    .any(|owner| owner.executable_basename == "dockerd")
            })
            .unwrap()
            .owners
            .retain(|owner| owner.executable_basename == "dockerd");
        assert_unreviewed_standard_reduction(
            &accepted_inventory,
            &missing_mixed_container_co_owner,
        );

        reduced.snapshot.tcp_listeners.push(TcpListener {
            family: InternetAddressFamily::Ipv4,
            bind_class: BindClass::Loopback,
            port: 2_376,
            owners: vec![systemd_owner()],
            ownership_complete: true,
            instances: 1,
        });
        assert_eq!(
            verify_no_additive_local_control_observation(&accepted_inventory, &reduced)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added)
        );
    }

    #[test]
    fn standard_lockdown_rejects_split_endpoint_instance_amplification() {
        let accepted_inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        let mut split = accepted_observation();
        let index = split
            .snapshot
            .unix_listeners
            .iter()
            .position(|listener| listener.owners.len() == 2)
            .unwrap();
        let original = split.snapshot.unix_listeners.remove(index);
        let mut first = original.clone();
        first.owners.truncate(1);
        let mut second = original;
        second.owners.remove(0);
        split.snapshot.unix_listeners.push(first);
        split.snapshot.unix_listeners.push(second);

        assert_eq!(
            verify_no_additive_local_control_observation(&accepted_inventory, &split)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::Drift(LocalControlDriftKind::Added)
        );
    }

    #[test]
    fn accepted_fingerprint_rejects_duplicate_endpoint_keys() {
        let mut inventory = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;
        inventory
            .tcp_listeners
            .push(inventory.tcp_listeners[0].clone());

        assert_eq!(
            accepted_local_control_snapshot(&inventory)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::InvalidAcceptedFingerprint
        );
    }

    #[test]
    fn accepted_fingerprint_rejects_invalid_standard_lockdown_removals() {
        let accepted = crate::hosted_runner::hosted_runner_fingerprint_requirement()
            .accepted
            .local_control_inventory;

        let mut non_container = accepted.clone();
        non_container.standard_lockdown_removable_unix_listener_name_sha256 =
            "caf0d5ac99f3b95f921556138b2adbf4ceb0e8d48c61ef23d5180aa480b45743";
        assert_eq!(
            accepted_local_control_snapshot(&non_container)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::InvalidAcceptedFingerprint
        );

        let mut unknown = accepted.clone();
        unknown.standard_lockdown_removable_unix_listener_name_sha256 =
            "0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(
            accepted_local_control_snapshot(&unknown).unwrap_err().kind,
            LocalControlVerificationErrorKind::InvalidAcceptedFingerprint
        );

        let mut malformed = accepted.clone();
        malformed.standard_lockdown_removable_unix_listener_name_sha256 = "";
        assert_eq!(
            accepted_local_control_snapshot(&malformed)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::InvalidAcceptedFingerprint
        );

        let mut non_mixed = accepted;
        let removable = non_mixed.standard_lockdown_removable_unix_listener_name_sha256;
        non_mixed
            .unix_listeners
            .iter_mut()
            .find(|listener| listener.name_sha256 == removable)
            .unwrap()
            .owners
            .retain(|owner| owner.executable_basename == "dockerd");
        assert_eq!(
            accepted_local_control_snapshot(&non_mixed)
                .unwrap_err()
                .kind,
            LocalControlVerificationErrorKind::InvalidAcceptedFingerprint
        );
    }
}
