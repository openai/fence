//! Diagnostic-only evidence. No observed strings cross this boundary.
use super::{BindClass, ParsedTcpListener, SERVICES};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Reason {
    UnreviewedExecutable,
    NotDirect,
    ManagerIdentity,
    PackageUnavailable,
    PackageUnsafe,
    FileMismatch,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Manager,
    Ssh,
    SshSession,
    CloudAgent,
    Container,
    RunnerProvisioner,
    ServiceAddon,
    SystemService,
    Other,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Listener {
    Ssh,
    Loopback,
    Other,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Mismatch(Listener, Role, Reason);

pub(super) type Rejection = (Role, Reason);
pub(super) const UNKNOWN: Rejection = (Role::Unknown, Reason::Unknown);

// A service association is a hint, never a verified identity. Don't match a basename.
pub(super) fn candidate(path: &[u8], reason: Reason) -> Rejection {
    let role = match path {
        p if p == SERVICES.common.systemd.executable.as_bytes() => Role::Manager,
        p if p == SERVICES.sshd.executable.as_bytes() => Role::Ssh,
        b"/usr/lib/openssh/sshd-session" | b"/usr/lib/openssh/sshd-auth" => Role::SshSession,
        b"/usr/lib/systemd/systemd-executor" => Role::SystemService,
        _ if reason != Reason::UnreviewedExecutable => Role::SystemService,
        p if p.starts_with(b"/opt/") => Role::ServiceAddon,
        _ => Role::Other,
    };
    (role, reason)
}

pub(super) fn with_unit(rejection: Rejection, unit: &str) -> Rejection {
    if !matches!(rejection.0, Role::Other | Role::ServiceAddon) {
        return rejection;
    }
    let role = match unit {
        "/system.slice/walinuxagent.service"
        | "/azure.slice/walinuxagent.service"
        | "/system.slice/waagent.service"
        | "/azure.slice/waagent.service"
        | "/system.slice/azurelinuxagent.service"
        | "/azure.slice/azurelinuxagent.service"
        | "/system.slice/azure-vm-agent.service"
        | "/azure.slice/azure-vm-agent.service" => Role::CloudAgent,
        unit if unit == SERVICES.common.dockerd.cgroup
            || unit == SERVICES.common.containerd.cgroup =>
        {
            Role::Container
        }
        "/system.slice/runner-provisioner.service" => Role::RunnerProvisioner,
        unit if unit == SERVICES.sshd.cgroup => Role::Ssh,
        unit if rejection.0 == Role::ServiceAddon
            && unit.starts_with("/system.slice/")
            && unit.ends_with(".service") =>
        {
            Role::ServiceAddon
        }
        _ => Role::Other,
    };
    (role, rejection.1)
}

impl Mismatch {
    const UNKNOWN: Self = Self(Listener::Unknown, Role::Unknown, Reason::Unknown);

    pub(super) fn record(slot: &mut Option<Self>, row: &ParsedTcpListener, rejection: Rejection) {
        let listener = match row.bind_class {
            BindClass::Wildcard if row.port == 22 => Listener::Ssh,
            BindClass::Loopback => Listener::Loopback,
            _ => Listener::Other,
        };
        let value = Self(listener, rejection.0, rejection.1);
        *slot = Some(
            if rejection == UNKNOWN || slot.is_some_and(|previous| previous != value) {
                Self::UNKNOWN
            } else {
                value
            },
        );
    }

    pub(super) fn reconcile(first: Option<Self>, second: Option<Self>) -> Option<Self> {
        if first == second {
            first
        } else {
            Some(Self::UNKNOWN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_control::InternetAddressFamily;
    use Reason::*;

    #[test]
    fn candidate_roles_require_exact_matches() {
        for (path, role) in [
            ("/usr/lib/systemd/systemd", Role::Manager),
            (SERVICES.sshd.executable, Role::Ssh),
            ("/usr/lib/openssh/sshd-session", Role::SshSession),
            ("/usr/lib/openssh/sshd-auth", Role::SshSession),
            ("/usr/lib/systemd/systemd-executor", Role::SystemService),
            ("/fixture/sshd", Role::Other),
        ] {
            let rejected = candidate(path.as_bytes(), UnreviewedExecutable);
            assert_eq!(rejected.0, role);
            assert_eq!(with_unit(rejected, "/fixture"), rejected);
        }
        assert_eq!(
            candidate(b"/usr/sbin/multipathd", PackageUnsafe).0,
            Role::SystemService
        );
        for (unit, role) in [
            ("/system.slice/walinuxagent.service", Role::CloudAgent),
            ("/azure.slice/waagent.service", Role::CloudAgent),
            ("/system.slice/azurelinuxagent.service", Role::CloudAgent),
            ("/azure.slice/azure-vm-agent.service", Role::CloudAgent),
            ("/system.slice/docker.service", Role::Container),
            ("/system.slice/containerd.service", Role::Container),
            (SERVICES.sshd.cgroup, Role::Ssh),
            ("/fixture/ssh.service", Role::Other),
        ] {
            assert_eq!(with_unit((Role::Other, UnreviewedExecutable), unit).0, role);
        }
    }

    #[test]
    fn service_hints_require_a_matching_unit_and_never_approve_a_binary() {
        let addon = candidate(b"/opt/fixture/bin/tool", UnreviewedExecutable);
        for (unit, role) in [
            (
                "/system.slice/runner-provisioner.service",
                Role::RunnerProvisioner,
            ),
            ("/system.slice/other.service", Role::ServiceAddon),
            ("/system.slice/docker.service", Role::Container),
            ("/init.scope", Role::Other),
        ] {
            assert_eq!(with_unit(addon, unit), (role, UnreviewedExecutable));
        }
        let other = candidate(b"/optional/fixture", UnreviewedExecutable);
        assert_eq!(
            with_unit(other, "/system.slice/other.service").0,
            Role::Other
        );
    }

    #[test]
    fn different_rejections_cannot_form_a_synthetic_match() {
        let mut row = ParsedTcpListener {
            address: std::net::Ipv6Addr::UNSPECIFIED.into(),
            cookie: 1,
            cgroup_id: None,
            inode: 42,
            socket_uid: 0,
            family: InternetAddressFamily::Ipv6,
            bind_class: BindClass::Wildcard,
            port: 22,
        };
        let mut slot = None;
        let rejection = (Role::Ssh, FileMismatch);
        Mismatch::record(&mut slot, &row, rejection);
        let original = slot;
        Mismatch::record(&mut slot, &row, rejection);
        assert_eq!(slot, original);
        assert_eq!(
            serde_json::to_value(slot).unwrap(),
            serde_json::json!(["ssh", "ssh", "file_mismatch"])
        );
        row.port += 1;
        Mismatch::record(&mut slot, &row, rejection);
        assert_eq!(slot, Some(Mismatch::UNKNOWN));
        Mismatch::record(&mut slot, &row, UNKNOWN);
        assert_eq!(slot, Some(Mismatch::UNKNOWN));
        assert_eq!(Mismatch::reconcile(original, slot), Some(Mismatch::UNKNOWN));
        assert_eq!(Mismatch::reconcile(original, original), original);
        assert_eq!(Mismatch::reconcile(None, None), None);
    }
}
