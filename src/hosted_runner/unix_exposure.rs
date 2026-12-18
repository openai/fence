//! Eligibility for a separate service. This never authorizes a connection.
//! The Linux collector must also prove the live owner, socket and backing file.

use super::{SERVICES, Service, hosted_runner_fingerprint_requirement, ubuntu26};
use std::collections::BTreeSet;
use std::sync::LazyLock;

// Keep the number of descriptor transfers bounded independently of the scan.
#[cfg(target_os = "linux")]
pub(crate) const MAX_ADDITIONAL: usize = 4;

static RESERVED: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    hosted_runner_fingerprint_requirement()
        .accepted
        .local_control_inventory
        .unix_listeners
        .into_iter()
        .map(|listener| listener.name_sha256)
        .chain(ubuntu26::CONTROL_SOCKETS.iter().map(|s| s.name_sha256))
        .collect()
});

fn direct(value: &str) -> bool {
    value.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._@+-".contains(&c))
    })
}

pub(crate) fn independent_path(path: &str, digest: &str) -> bool {
    let Some(relative) = path.strip_prefix("/run/") else {
        return false;
    };
    let first = relative.split('/').next().unwrap_or_default();
    direct(relative)
        && !RESERVED.contains(digest)
        && !matches!(
            first,
            "docker" | "docker.sock" | "containerd" | "user" | "fence" | "fence-launcher"
        )
}

fn protected_services() -> [Service; 14] {
    let common = &SERVICES.common;
    [
        common.containerd,
        common.dbus,
        common.dockerd,
        common.systemd,
        common.journald,
        common.networkd,
        common.resolved,
        common.udevd,
        common.multipathd,
        SERVICES.logind,
        SERVICES.sshd,
        SERVICES.snapd,
        SERVICES.uuidd,
        SERVICES.acpid,
    ]
}

pub(crate) fn independent_service(executable: &str, cgroup: &str) -> bool {
    let Some(name) = cgroup
        .strip_prefix("/system.slice/")
        .and_then(|name| name.strip_suffix(".service"))
    else {
        return false;
    };
    !name.contains('/')
        && !name.starts_with('.')
        && !name.starts_with("fence-")
        && direct(name)
        && !matches!(name, "egress-outbound-proxy" | "egress-dns-resolver")
        && ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/"]
            .iter()
            .any(|base| executable.strip_prefix(base).is_some_and(direct))
        && protected_services()
            .iter()
            .all(|s| cgroup != s.cgroup && executable.rsplit('/').next() != Some(s.basename()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosted_runner::tests::socket_digest;

    #[test]
    fn protected_names_stay_protected_on_both_layouts() {
        let mut accepted = hosted_runner_fingerprint_requirement().accepted;
        ubuntu26::extend_inventory(&mut accepted.local_control_inventory, 998, 997, 995);
        for row in accepted.local_control_inventory.unix_listeners {
            assert!(!independent_path("/run/example.sock", row.name_sha256));
        }
        for path in accepted
            .container_sockets
            .iter()
            .map(|s| s.path)
            .chain(ubuntu26::CONTROL_SOCKETS.iter().map(|s| s.path))
            .chain([
                super::super::ACPI_PATH,
                "/run/snapd.socket",
                "/run/uuidd/request",
            ])
        {
            assert!(!independent_path(path, &socket_digest(path)));
        }
    }

    #[test]
    fn only_direct_runtime_paths_can_be_candidates() {
        for path in ["/run/example.sock", "/run/example/service-1.socket"] {
            assert!(independent_path(path, &socket_digest(path)));
        }
        for path in [
            "",
            "relative",
            "/var/run/example.sock",
            "/run/",
            "/run/../run/a",
            "/run//a",
            "/run/./a",
            "/run/a\0b",
            "/run/ x",
            "/run/user/a",
            "/run/fence/a",
            "/run/fence-launcher/b",
            "/run/docker/a",
            "/run/containerd/a",
        ] {
            assert!(!independent_path(path, &socket_digest(path)));
        }
    }

    #[test]
    fn a_protected_service_cannot_change_roles_on_a_new_name() {
        let unit = "/system.slice/example.service";
        let program = "/usr/lib/example/service";
        assert!(independent_service(program, unit));
        for service in protected_services() {
            assert!(!independent_service(program, service.cgroup));
            assert!(!independent_service(service.executable, unit));
        }
        for group in [
            "",
            "/",
            "/init.scope",
            "/user.slice/example.service",
            "/system.slice/.service",
            "/system.slice/.bad.service",
            "/system.slice/a/b.service",
            "/system.slice/a b.service",
            "/system.slice/egress-outbound-proxy.service",
            "/system.slice/egress-dns-resolver.service",
            "/system.slice/fence-test.service",
        ] {
            assert!(!independent_service(program, group));
        }
        for invalid in [
            "/usr/sbin/../bin/a",
            "/opt/example",
            "/usr/bin/dockerd",
            "/usr/bin/a (deleted)",
        ] {
            assert!(!independent_service(invalid, unit));
        }
    }
}
