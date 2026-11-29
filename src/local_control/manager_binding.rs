use super::{SOCK_DIAG_BY_FAMILY, TCP_LISTEN_STATE};

// Linux UNIX_DIAG_VFS exports a 32-bit inode. A match is a comparison of
// reported fields, never proof of identity, unlinking or runner access.
pub(super) fn classify(matches: Option<usize>) -> &'static str {
    match matches {
        Some(0) => "none_match",
        Some(1) => "one_matches",
        Some(_) => "multiple_match",
        None => "unverified",
    }
}

pub(super) fn request(port: u32, inode: u32) -> [u8; 40] {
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
    request
}

pub(super) fn parse_reply(bytes: &[u8], port: u32, inode: u32, path: &str) -> Option<(u32, u64)> {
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
            1 if binding.is_none() => {
                let ([ino, dev], []) = data.as_chunks::<4>() else {
                    return None;
                };
                let ino = u32::from_ne_bytes(*ino);
                let dev = u32::from_ne_bytes(*dev);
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

    #[test]
    fn binding_discloses_only_match_categories() {
        assert_eq!(classify(None), "unverified");
        assert_eq!(classify(Some(0)), "none_match");
        assert_eq!(classify(Some(1)), "one_matches");
        assert_eq!(classify(Some(2)), "multiple_match");
    }

    #[test]
    fn request_targets_one_socket_and_only_its_name_and_binding() {
        let msg = request(2, 1);
        assert_eq!(msg[6..8], (libc::NLM_F_REQUEST as u16).to_ne_bytes());
        assert_eq!(msg[24..28], 1_u32.to_ne_bytes());
        assert_eq!(msg[28..32], 3_u32.to_ne_bytes());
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
        for i in [0, 4, 6, 8, 12, 16, 17, 18, 20, 32, 34, 36, 40, 42, 54, 56] {
            let mut bad = msg;
            bad[i] ^= 0xff;
            assert!(parse(&bad).is_none());
        }
        for length in 4..msg.len() {
            let mut bad = msg;
            bad[..4].copy_from_slice(&(length as u32).to_ne_bytes());
            assert!(parse(&bad[..length]).is_none());
        }
        let mut bad = msg;
        bad[44..48].fill(0);
        assert!(parse(&bad).is_none());
        for length in [11_u16, 13] {
            let mut bad = msg;
            bad[40..42].copy_from_slice(&length.to_ne_bytes());
            assert!(parse(&bad).is_none());
        }
        for attr in [32..40, 40..52, 52..60] {
            let mut missing = msg.to_vec();
            missing.drain(attr.clone());
            let mut duplicate = msg.to_vec();
            duplicate.extend_from_slice(&msg[attr]);
            for mut bad in [missing, duplicate] {
                let length = bad.len() as u32;
                bad[..4].copy_from_slice(&length.to_ne_bytes());
                assert!(parse(&bad).is_none());
            }
        }
    }
}
