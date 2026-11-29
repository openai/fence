use super::{MAX_UNIX_LISTENERS, SOCK_DIAG_BY_FAMILY, SOCKET_PROBE_TIMEOUT, TCP_LISTEN_STATE};
use netlink_sys::{Socket, SocketAddr, constants::NETLINK_SOCK_DIAG};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::time::Instant;

// Linux UNIX_DIAG_VFS exports a 32-bit inode. A match is a comparison of
// reported fields, never proof of identity, unlinking or runner access.
pub(super) fn classify(path: &str, inodes: &[u64]) -> &'static str {
    match matching_bindings(path, inodes) {
        Some(0) => "none_match",
        Some(1) => "one_matches",
        Some(_) => "multiple_match",
        None => "unverified",
    }
}

fn matching_bindings(path: &str, inodes: &[u64]) -> Option<usize> {
    if !(2..=MAX_UNIX_LISTENERS).contains(&inodes.len()) {
        return None;
    }
    let deadline = Instant::now() + SOCKET_PROBE_TIMEOUT;
    let pin = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let identity = |m: fs::Metadata| {
        (m.file_type().is_socket() && m.nlink() == 1 && m.ino() != 0)
            .then_some((u32::try_from(m.ino()).ok()?, m.dev()))
    };
    let visible = identity(pin.metadata().ok()?)?;
    let mut socket = Socket::new(NETLINK_SOCK_DIAG).ok()?;
    let port = socket.bind_auto().ok()?.port_number();
    let kernel = SocketAddr::new(0, 0);
    let mut seen = BTreeSet::new();
    let mut matches = 0;
    for &inode in inodes {
        let inode = u32::try_from(inode).ok()?;
        if inode == 0 || !seen.insert(inode) || Instant::now() >= deadline {
            return None;
        }
        // nlmsghdr + unix_diag_req. Ask only for this inode, never a dump.
        let mut request = [0; 40];
        request[..4].copy_from_slice(&40_u32.to_ne_bytes());
        request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        request[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        request[8..12].copy_from_slice(&inode.to_ne_bytes());
        request[12..16].copy_from_slice(&port.to_ne_bytes());
        request[16] = libc::AF_UNIX as u8;
        request[20..24].copy_from_slice(&(1_u32 << TCP_LISTEN_STATE).to_ne_bytes());
        request[24..28].copy_from_slice(&inode.to_ne_bytes());
        request[28..32].copy_from_slice(&3_u32.to_ne_bytes()); // UDIAG_SHOW_NAME | UDIAG_SHOW_VFS
        request[32..].fill(0xff); // No known cookie in the original inventory.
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
        let binding = parse_reply(buf.get(..len)?, port, inode, path)?;
        matches += usize::from(binding == visible);
    }
    (identity(fs::symlink_metadata(path).ok()?)? == visible && Instant::now() < deadline)
        .then_some(matches)
}

fn parse_reply(bytes: &[u8], port: u32, inode: u32, path: &str) -> Option<(u32, u64)> {
    let (hdr, mut attrs) = bytes.split_first_chunk::<32>()?;
    if hdr[..4] != (bytes.len() as u32).to_ne_bytes()
        || hdr[4..6] != SOCK_DIAG_BY_FAMILY.to_ne_bytes()
        || hdr[6..8] != [0; 2]
        || hdr[8..12] != inode.to_ne_bytes()
        || hdr[12..16] != port.to_ne_bytes()
        || hdr[16..20]
            != [
                libc::AF_UNIX as u8,
                libc::SOCK_STREAM as u8,
                TCP_LISTEN_STATE,
                0,
            ]
        || hdr[20..24] != inode.to_ne_bytes()
    {
        return None;
    }
    let mut named = false;
    let mut binding = None;
    let mut shutdown = false;
    while !attrs.is_empty() {
        let h = attrs.first_chunk::<4>()?;
        let len = u16::from_ne_bytes([h[0], h[1]]) as usize;
        let data = attrs.get(4..len)?;
        attrs = attrs.get(len.next_multiple_of(4)..)?;
        match u16::from_ne_bytes([h[2], h[3]]) {
            0 if !named && data.strip_suffix(&[0]).unwrap_or(data) == path.as_bytes() => {
                named = true
            }
            1 if binding.is_none() && data.len() == 8 => {
                let ino = u32::from_ne_bytes(data[..4].try_into().ok()?);
                let dev = u32::from_ne_bytes(data[4..].try_into().ok()?);
                if ino == 0 {
                    return None;
                }
                // Kernel s_dev is encoded differently from stat's dev_t.
                binding = Some((ino, libc::makedev(dev >> 20, dev & 0xfffff)));
            }
            6 if !shutdown && matches!(data, [0..=3]) => shutdown = true,
            _ => return None,
        }
    }
    binding.filter(|_| named && shutdown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;

    #[test]
    fn rebound_manager_name_matches_only_the_current_listener() {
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
    fn binding_requires_a_complete_exact_kernel_reply() {
        let mut msg = [0; 60];
        msg[..4].copy_from_slice(&60_u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg[8..12].copy_from_slice(&1_u32.to_ne_bytes());
        msg[12..16].copy_from_slice(&2_u32.to_ne_bytes());
        msg[16..19].copy_from_slice(&[
            libc::AF_UNIX as u8,
            libc::SOCK_STREAM as u8,
            TCP_LISTEN_STATE,
        ]);
        msg[20..24].copy_from_slice(&1_u32.to_ne_bytes());
        msg[32..34].copy_from_slice(&7_u16.to_ne_bytes());
        msg[36..38].copy_from_slice(b"/x");
        msg[40..42].copy_from_slice(&12_u16.to_ne_bytes());
        msg[42..44].copy_from_slice(&1_u16.to_ne_bytes());
        msg[44..48].copy_from_slice(&3_u32.to_ne_bytes());
        msg[48..52].copy_from_slice(&((8_u32 << 20) | 513).to_ne_bytes());
        msg[52..54].copy_from_slice(&5_u16.to_ne_bytes());
        msg[54..56].copy_from_slice(&6_u16.to_ne_bytes());
        let parse = |bytes: &[u8]| parse_reply(bytes, 2, 1, "/x");
        assert_eq!(parse(&msg), Some((3, libc::makedev(8, 513))));
        for i in [0, 4, 6, 8, 12, 16, 17, 18, 20, 32, 34, 36, 40, 42, 54] {
            let mut bad = msg;
            bad[i] ^= 0xff;
            assert!(parse(&bad).is_none());
        }
        for length in 4..msg.len() {
            let mut bad = msg;
            bad[..4].copy_from_slice(&(length as u32).to_ne_bytes());
            assert!(parse(&bad[..length]).is_none());
        }
        let mut duplicate = msg.to_vec();
        duplicate.extend_from_slice(&msg[40..52]);
        duplicate[..4].copy_from_slice(&72_u32.to_ne_bytes());
        assert!(parse(&duplicate).is_none());
    }
}
