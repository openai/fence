//! Private DNS sockets for the verified hosted pair. Use the same bounded
//! kernel dumps and process walk as TCP; never infer ownership from a UID.
use super::{
    AcquisitionError, BindClass, BoundReason, CurrentFenceOwner, InetQuery, InternetAddressFamily,
    OwnershipDetail, ParsedTcpListener, PrivateOwnerKey, ProcessPin, ProcessScan, SERVICES,
    bounded_owners, exclusively_current_fence_owned, hosted_pair::HostedPair, hosted_socket,
    read_inet_listeners, socket_owner_enumeration_complete,
};
use std::collections::BTreeSet;
use std::time::Instant;

// inet_diag reports TCP_CLOSE for unconnected UDP. Check the actual
// endpoints too, independently of the kernel request's port filter.
pub(super) fn unconnected_dns(msg: &[u8; 72]) -> bool {
    msg[1] == 7
        && msg[4..6] == 53_u16.to_be_bytes()
        && msg[6..8] == [0; 2]
        && msg[24..40] == [0; 16]
}

pub(super) fn read(deadline: Instant) -> Result<Vec<ParsedTcpListener>, AcquisitionError> {
    let mut rows = Vec::new();
    for family in [InternetAddressFamily::Ipv4, InternetAddressFamily::Ipv6] {
        rows.extend(read_inet_listeners(family, deadline, InetQuery::UdpDns)?);
    }
    Ok(rows)
}

pub(super) fn verify(
    rows: &[ParsedTcpListener],
    scan: &ProcessScan,
    pair: &HostedPair,
    current_fence: &dyn CurrentFenceOwner,
    bounds: &mut BTreeSet<BoundReason>,
) -> Result<[Option<ParsedTcpListener>; 2], OwnershipDetail> {
    verify_with(rows, scan, current_fence, bounds, |pin, key| {
        pair.role(pin, &key.unified_cgroup, &key.executable_path_fingerprint)
    })
}

fn verify_with(
    rows: &[ParsedTcpListener],
    scan: &ProcessScan,
    current_fence: &dyn CurrentFenceOwner,
    bounds: &mut BTreeSet<BoundReason>,
    role: impl Fn(&ProcessPin, &PrivateOwnerKey) -> Option<usize>,
) -> Result<[Option<ParsedTcpListener>; 2], OwnershipDetail> {
    use OwnershipDetail::{
        HostedListenerDuplicate, HostedListenerMissing, HostedListenerUnverified,
    };
    let mut addresses = BTreeSet::new();
    let mut cookies = BTreeSet::new();
    let mut bindings = [None, None];
    let resolved = SERVICES.common.resolved;
    for row in rows {
        if row.port != 53
            || row.address.is_unspecified()
            || row.inode == 0
            || matches!(row.cookie, 0 | u64::MAX)
        {
            return Err(HostedListenerUnverified);
        }
        if !addresses.insert(row.address.to_canonical()) || !cookies.insert(row.cookie) {
            return Err(HostedListenerDuplicate);
        }
        let (owners, truncated) = bounded_owners(&scan.owners, row.inode, bounds);
        let [owner] = owners.as_slice() else {
            return Err(HostedListenerUnverified);
        };
        if owner.process_pins.len() != 1
            || !socket_owner_enumeration_complete(
                row.inode,
                &owners,
                truncated,
                &scan.unresolved_owner_inodes,
            )
        {
            return Err(HostedListenerUnverified);
        }
        // Fence also owns a non-loopback listener when Docker DNS is active.
        if exclusively_current_fence_owned(true, &owners, current_fence) {
            continue;
        }
        if row.bind_class != BindClass::Loopback {
            return Err(HostedListenerUnverified);
        }
        if owner.identity_complete
            && (1..1000).contains(&owner.key.uid)
            && row.socket_uid == owner.key.uid
            && owner.key.canonical_executable == resolved.executable
            && owner.key.unified_cgroup == resolved.cgroup
        {
            continue;
        }
        if hosted_socket(row, &owners, true, &role) != Some(1) {
            return Err(HostedListenerUnverified);
        }
        let slot = usize::from(row.family == InternetAddressFamily::Ipv6);
        if bindings[slot].replace(row.clone()).is_some() {
            return Err(HostedListenerDuplicate);
        }
    }
    if bindings.iter().all(Option::is_none) {
        return Err(HostedListenerMissing);
    }
    Ok(bindings)
}

#[cfg(test)]
mod tests {
    use super::super::{
        PinnedCurrentFenceOwner, inet_diag_request, parse_diag_listener, socket_cgroup,
        tests::private_owner,
    };
    use super::*;

    fn message(family: InternetAddressFamily) -> [u8; 72] {
        let mut row = [0; 72];
        row[0] = family.diag_family();
        row[1] = 7;
        row[4..6].copy_from_slice(&53_u16.to_be_bytes());
        match family {
            InternetAddressFamily::Ipv4 => row[8..12].copy_from_slice(&[127, 0, 0, 2]),
            InternetAddressFamily::Ipv6 => row[23] = 1,
        }
        row
    }

    #[test]
    fn dns_dump_includes_all_states_and_rejects_connected_or_wrong_port() {
        for family in [InternetAddressFamily::Ipv4, InternetAddressFamily::Ipv6] {
            let request = inet_diag_request(family, 42, InetQuery::UdpDns);
            assert_eq!(request[17], libc::IPPROTO_UDP as u8);
            assert_eq!(request[20..24], u32::MAX.to_ne_bytes());
            assert_eq!(request[24..26], 53_u16.to_be_bytes());
            assert_eq!(request[26..64], [0; 38]);
            let parse = |data: &[u8]| parse_diag_listener(data, family, InetQuery::UdpDns);
            let msg = message(family);
            assert_eq!(parse(&msg).unwrap().bind_class, BindClass::Loopback);
            assert!(parse(&msg[..71]).is_err());
            for index in [0, 1, 5, 6, 24, 39] {
                let mut invalid = msg;
                invalid[index] ^= 1;
                assert!(parse(&invalid).is_err());
            }
        }
    }

    #[test]
    fn socket_group_attributes_require_one_well_formed_native_value() {
        let group = [12, 0, 21, 0, 55, 0, 0, 0, 0, 0, 0, 0];
        let other = [5, 0, 8, 0, 0, 0, 0, 0];
        assert_eq!(socket_cgroup(&other), Ok(None));
        assert_eq!(socket_cgroup(&[&other[..], &group].concat()), Ok(Some(55)));
        for invalid in [
            [group, group].concat(),
            group[..11].to_vec(),
            vec![4, 0, 21, 0],
            vec![4, 0, 21, 128],
            vec![0; 4],
            vec![1],
        ] {
            assert!(socket_cgroup(&invalid).is_err());
        }
    }

    fn listener(family: InternetAddressFamily, inode: u64) -> ParsedTcpListener {
        let mut row = parse_diag_listener(&message(family), family, InetQuery::UdpDns).unwrap();
        row.cookie = inode + 100;
        row.cgroup_id = Some(55);
        row.inode = inode;
        row
    }

    #[test]
    fn udp_requires_one_exclusive_pinned_resolver_per_present_family() {
        let dns = private_owner(0, false, &[10]);
        let fence = private_owner(0, false, &[11]);
        let current = PinnedCurrentFenceOwner {
            pin: fence.process_pins.first().unwrap().clone(),
        };
        let mut resolved = private_owner(99, true, &[12]);
        resolved.key.canonical_executable = SERVICES.common.resolved.executable.to_owned();
        resolved.key.unified_cgroup = SERVICES.common.resolved.cgroup.to_owned();
        let mut scan = ProcessScan::default();
        for (inode, owner) in [
            (1, dns.clone()),
            (2, dns.clone()),
            (3, fence),
            (4, resolved),
            (5, dns.clone()),
        ] {
            scan.owners
                .entry(inode)
                .or_default()
                .insert(owner.key.clone(), owner);
        }
        let check = |rows: &[ParsedTcpListener], scan: &ProcessScan| {
            verify_with(rows, scan, &current, &mut BTreeSet::new(), |pin, _| {
                (pin.pid == 10).then_some(1)
            })
        };
        let v4 = listener(InternetAddressFamily::Ipv4, 1);
        let v6 = listener(InternetAddressFamily::Ipv6, 2);
        let mut rows = [
            v4.clone(),
            v6.clone(),
            listener(v4.family, 3),
            listener(v4.family, 4),
        ];
        rows[2].address = [127, 0, 0, 1].into();
        rows[3].address = [127, 0, 0, 53].into();
        assert!(check(&rows, &scan).is_err());
        rows[3].socket_uid = 99;
        assert_eq!(
            check(&rows, &scan),
            Ok([Some(v4.clone()), Some(v6.clone())])
        );
        assert!(check(&rows[1..], &scan).is_ok());
        assert_eq!(
            check(&rows[2..], &scan),
            Err(OwnershipDetail::HostedListenerMissing)
        );
        let mut alias = listener(v4.family, 5);
        for endpoint in [[127, 0, 0, 2], [127, 0, 0, 3], [0, 0, 0, 0]] {
            alias.address = endpoint.into();
            assert!(check(&[v4.clone(), alias.clone()], &scan).is_err());
        }
        let mut duplicate = v6;
        duplicate.cookie = v4.cookie;
        assert!(check(&[v4, duplicate], &scan).is_err());
        scan.unresolved_owner_inodes.insert(1);
        assert!(check(&rows, &scan).is_err());
        scan.unresolved_owner_inodes.clear();
        let foreign = private_owner(1000, false, &[13]);
        scan.owners
            .get_mut(&1)
            .unwrap()
            .insert(foreign.key.clone(), foreign);
        assert!(check(&rows, &scan).is_err());
        scan.owners.get_mut(&1).unwrap().remove(&dns.key);
        assert!(check(&rows, &scan).is_err());
        scan.owners.remove(&1);
        assert!(check(&rows, &scan).is_err());
    }
}
