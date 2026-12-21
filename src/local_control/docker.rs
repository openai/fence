//! Verify individual published ports when the workflow keeps Docker access.
//! A publication is private evidence for one snapshot pair, never a baseline rule.
use super::{
    BindClass, DockerBindings, ParsedTcpListener, PrivateContainer, PrivateOwner, ProcessPin,
    SERVICES, domain_hash, hosted_pair,
};
use std::net::IpAddr;

pub(super) const PROXY: &str = "/usr/bin/docker-proxy";

pub(super) fn daemon_pin(processes: &[PrivateContainer]) -> Option<&ProcessPin> {
    let service = SERVICES.common.dockerd;
    let mut matching = processes
        .iter()
        .filter(|p| p.key.executable_basename == service.basename());
    let daemon = matching.next()?;
    (matching.next().is_none()
        && daemon.identity_complete
        && daemon.key.uid == 0
        && daemon.key.canonical_executable == service.executable
        && daemon.key.unified_cgroup == service.cgroup)
        .then_some(&daemon.process_pin)
}

pub(super) fn child_of(status: &[u8], daemon: u32) -> bool {
    let mut parents = status
        .split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"PPid:"));
    parents
        .next()
        .is_some_and(|pid| pid.trim_ascii() == daemon.to_string().as_bytes())
        && parents.next().is_none()
        && hosted_pair::root_uids(status)
}

pub(super) fn holder<'a>(
    row: &ParsedTcpListener,
    owners: &'a [PrivateOwner],
    complete: bool,
    bindings: DockerBindings,
    group: u64,
    package: (u64, u64),
) -> Option<&'a ProcessPin> {
    let [owner] = owners else { return None };
    let pin = owner.process_pins.first()?;
    (complete
        && row.socket_uid == 0
        && !matches!(row.port, 0 | 22 | 53)
        && (row.bind_class == BindClass::Loopback
            || (bindings == DockerBindings::LoopbackOrWildcard
                && row.bind_class == BindClass::Wildcard))
        && row.cgroup_id == Some(group)
        && !matches!(row.cookie, 0 | u64::MAX)
        && owner.process_pins.len() == 1
        && owner.key.uid == 0
        && owner.key.unified_cgroup == SERVICES.common.dockerd.cgroup
        && owner.key.executable_path_fingerprint
            == domain_hash(b"fence-executable-path-v1\0", PROXY.as_bytes())
        && (pin.executable_device, pin.executable_inode) == package)
        .then_some(pin)
}

// Check Docker's inherited listener, not just a process name or a port range.
pub(super) fn binding(row: &ParsedTcpListener, args: &[u8]) -> Option<(IpAddr, u16)> {
    let fields: Vec<_> = std::str::from_utf8(args)
        .ok()?
        .strip_suffix('\0')?
        .split('\0')
        .collect();
    let [
        PROXY,
        "-proto",
        "tcp",
        "-host-ip",
        host,
        "-host-port",
        port,
        "-container-ip",
        ip,
        "-container-port",
        target,
        "-use-listen-fd",
    ] = fields.as_slice()
    else {
        return None;
    };
    let ip: IpAddr = ip.parse().ok()?;
    let target: u16 = target.parse().ok()?;
    let private = match ip {
        IpAddr::V4(addr) => addr.is_private(),
        IpAddr::V6(addr) => addr.is_unique_local(),
    };
    (private
        && target != 0
        && host.parse::<IpAddr>().ok()? == row.address
        && port.parse::<u16>().ok()? == row.port)
        .then_some((ip, target))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{hosted_proxy, private_owner};
    use super::*;

    #[test]
    fn requires_one_reviewed_daemon_and_a_direct_root_child() {
        let mut owner = private_owner(0, true, &[14]);
        let service = SERVICES.common.dockerd;
        owner.key.executable_basename = service.basename().into();
        owner.key.canonical_executable = service.executable.into();
        owner.key.unified_cgroup = service.cgroup.into();
        let mut daemon = PrivateContainer {
            key: owner.key,
            identity_complete: true,
            process_pin: owner.process_pins.pop_first().unwrap(),
        };
        assert_eq!(
            daemon_pin(std::slice::from_ref(&daemon)),
            Some(&daemon.process_pin)
        );
        assert_eq!(daemon_pin(&[]), None);
        assert_eq!(daemon_pin(&[daemon.clone(), daemon.clone()]), None);
        let mut wrong_group = daemon.clone();
        wrong_group.key.unified_cgroup.clear();
        assert_eq!(daemon_pin(&[wrong_group]), None);
        daemon.identity_complete = false;
        assert_eq!(daemon_pin(&[daemon]), None);
        let status = b"PPid:\t14\nUid:\t0\t0\t0\t0\n";
        assert!(child_of(status, 14));
        assert!(!child_of(status, 41));
        assert!(!child_of(b"Uid: 0 0 0 0\n", 14));
        assert!(!child_of(b"PPid: 14\nUid: 0 1 0 0\n", 14));
        assert!(!child_of(b"PPid: 14\nPPid: 14\nUid: 0 0 0 0\n", 14));
    }

    fn proxy_owner() -> PrivateOwner {
        let mut proxy = private_owner(0, false, &[15]);
        proxy.key.unified_cgroup = SERVICES.common.dockerd.cgroup.into();
        proxy.key.executable_path_fingerprint =
            domain_hash(b"fence-executable-path-v1\0", PROXY.as_bytes());
        proxy
    }

    #[test]
    fn only_audit_accepts_a_wildcard_listener_with_a_matching_owner() {
        let row = ParsedTcpListener {
            address: "0.0.0.0".parse().unwrap(),
            bind_class: BindClass::Wildcard,
            ..hosted_proxy()
        };
        let owners = [proxy_owner()];
        let eligible = |scope| holder(&row, &owners, true, scope, 41, (7, 9)).is_some();
        assert!(!eligible(DockerBindings::LoopbackOnly));
        assert!(eligible(DockerBindings::LoopbackOrWildcard));
    }

    #[test]
    fn a_container_service_name_or_a_matching_port_is_insufficient() {
        for scope in [
            DockerBindings::LoopbackOnly,
            DockerBindings::LoopbackOrWildcard,
        ] {
            check_holder(scope);
        }
    }

    fn check_holder(scope: DockerBindings) {
        let row = hosted_proxy();
        let mut proxy = proxy_owner();
        let pins = std::slice::from_ref(&proxy);
        let eligible = |row: &ParsedTcpListener, owners: &[PrivateOwner]| {
            holder(row, owners, true, scope, 41, (7, 9)).is_some()
        };
        assert!(eligible(&row, pins));
        assert!(holder(&row, pins, false, scope, 41, (7, 9)).is_none());
        assert!(holder(&row, pins, true, scope, 41, (7, 10)).is_none());
        assert!(!eligible(&row, &[]));
        assert!(!eligible(&row, &[proxy.clone(), proxy.clone()]));
        for port in [0, 22, 53] {
            assert!(!eligible(
                &ParsedTcpListener {
                    port,
                    ..row.clone()
                },
                pins
            ));
        }
        for cookie in [0, u64::MAX] {
            assert!(!eligible(
                &ParsedTcpListener {
                    cookie,
                    ..row.clone()
                },
                pins
            ));
        }
        for invalid in [
            ParsedTcpListener {
                socket_uid: 1000,
                ..row.clone()
            },
            ParsedTcpListener {
                cgroup_id: None,
                ..row.clone()
            },
            ParsedTcpListener {
                cgroup_id: Some(42),
                ..row.clone()
            },
            ParsedTcpListener {
                bind_class: BindClass::OtherLocal,
                ..row.clone()
            },
        ] {
            assert!(!eligible(&invalid, pins));
        }
        let mut changed = proxy.clone();
        changed.process_pins.clear();
        assert!(!eligible(&row, &[changed]));
        let mut changed = proxy.clone();
        changed.key.unified_cgroup.clear();
        assert!(!eligible(&row, &[changed]));
        let mut changed = proxy.clone();
        changed.key.executable_path_fingerprint.clear();
        assert!(!eligible(&row, &[changed]));
        proxy
            .process_pins
            .extend(private_owner(0, false, &[16]).process_pins);
        assert!(!eligible(&row, &[proxy]));
    }

    #[test]
    fn arguments_must_match_the_inherited_tcp_listener() {
        let mut row = hosted_proxy();
        let args = format!("{PROXY} -proto tcp -host-ip 127.0.0.1 -host-port 8080 -container-ip 10.0.0.2 -container-port 80 -use-listen-fd ").replace(' ', "\0");
        assert_eq!(
            binding(&row, args.as_bytes()),
            Some(("10.0.0.2".parse().unwrap(), 80))
        );
        for (from, to) in [
            ("tcp", "udp"),
            ("8080", "8081"),
            ("8080", "65536"),
            ("127.0.0.1", "invalid"),
            ("127.0.0.1", "0.0.0.0"),
            ("10.0.0.2", "192.0.2.1"),
            ("10.0.0.2", "bad"),
            ("-use-listen-fd", ""),
            ("-use-listen-fd", "-use-listen-fd\0-extra"),
            ("80\0-use-listen-fd", "0\0-use-listen-fd"),
            ("80\0-use-listen-fd", "bad\0-use-listen-fd"),
        ] {
            assert!(binding(&row, args.replace(from, to).as_bytes()).is_none());
        }
        assert!(binding(&row, &[0xff, 0]).is_none());
        assert!(binding(&row, args.trim_end_matches('\0').as_bytes()).is_none());
        row.address = "::".parse().unwrap();
        row.bind_class = BindClass::Wildcard;
        row.family = super::super::InternetAddressFamily::Ipv6;
        let ipv6 = args
            .replace("127.0.0.1", "::")
            .replace("10.0.0.2", "fd00::2");
        assert_eq!(
            binding(&row, ipv6.as_bytes()),
            Some(("fd00::2".parse().unwrap(), 80))
        );
    }
}
