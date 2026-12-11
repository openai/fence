//! Enforce service isolation and handle failed loopback lookups without
//! granting additional outbound or DNS permissions, even for root.
use super::{TrustedExecutable, TrustedExecutableSet, UNITS};
use crate::nft_backend::{COMMAND_TIMEOUT, run_process_bounded};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TABLE: &str = "fence_hosted";
const CHAIN: &str = "type filter hook input priority -10; policy accept;";

pub(in crate::local_control) struct Relay {
    probe: Option<Mutex<Probe>>,
    groups: [File; 2],
    handles: [u64; 9],
    chain: String,
    audit: bool,
}

// Only the disposable test binary publishes these fixed counter changes.
// Nothing reads this evidence inside Fence or uses it to approve a listener.
struct Probe {
    file: File,
    previous: (u64, u64),
    samples: usize,
}

impl Probe {
    fn open() -> std::io::Result<Self> {
        let file = File::create_new("/run/fence-hosted-dns.check")?;
        file.set_permissions(std::fs::Permissions::from_mode(0o444))?;
        Ok(Self {
            file,
            previous: (0, 0),
            samples: 0,
        })
    }

    fn change(before: (u64, u64), now: (u64, u64)) -> u8 {
        // Fixed question: 32 bytes plus UDP and the IP header.
        match (now.0.checked_sub(before.0), now.1.checked_sub(before.1)) {
            (Some(0), Some(0)) => b'.',
            (Some(1), Some(60)) => b'4',
            (Some(1), Some(80)) => b'6',
            _ => b'?',
        }
    }

    fn record(&mut self, now: (u64, u64)) {
        if self.samples < 192 {
            let value = Self::change(self.previous, now);
            self.previous = now;
            self.samples += 1;
            if self.file.write_all(&[value]).is_err() {
                self.samples = 192;
            }
        }
    }
}

fn pin(unit: &str) -> Result<File, ()> {
    let file = File::open(format!("/sys/fs/cgroup/system.slice/{unit}")).map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    (meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.ino() != 0)
        .then_some(file)
        .ok_or(())
}

fn nft(
    tools: &TrustedExecutableSet,
    args: &[&str],
    input: &str,
    end: Option<Instant>,
) -> Result<String, ()> {
    let command = tools.command(TrustedExecutable::Nft).map_err(|_| ())?;
    let timeout = match end {
        None => COMMAND_TIMEOUT,
        Some(t) => t
            .checked_duration_since(Instant::now())
            .ok_or(())?
            .min(COMMAND_TIMEOUT),
    };
    let bytes =
        run_process_bounded(command, args, input.as_bytes(), timeout, 16384).map_err(|_| ())?;
    String::from_utf8(bytes).map_err(|_| ())
}

// A UDP packet must never count toward a TCP listener challenge.
fn tcp_rule(unit: &str) -> String {
    format!(
        "iifname \"lo\" meta l4proto tcp socket cgroupv2 level 2 \"system.slice/{unit}\" counter"
    )
}

fn rule(unit: &str) -> String {
    format!("iifname \"lo\" socket cgroupv2 level 2 \"system.slice/{unit}\" counter")
}

// Failed socket lookups skip the current rule. Require a positive match
// outside both hosted groups before skipping the fallback. Gate TCP opens
// without treating a half-open request socket as a new listener.
fn other_groups() -> String {
    let [a, b] = UNITS;
    format!(
        "iifname \"lo\" socket cgroupv2 level 2 != \"system.slice/{a}\" socket cgroupv2 level 2 != \"system.slice/{b}\" return"
    )
}

const OPEN: &str = "iifname \"lo\" tcp flags & syn == syn counter";
const DATAGRAM: &str = "iifname \"lo\" meta l4proto udp counter";
type Listing = ([u64; 9], [(u64, u64); 4]);

fn render(audit: bool, chain: &str) -> String {
    let verdict = if audit { "" } else { " drop" };
    let [tcp_proxy, tcp_dns] = UNITS.map(tcp_rule);
    let [proxy, dns] = UNITS.map(rule);
    let others = other_groups();
    format!(
        "create table inet {TABLE}\nadd chain inet {TABLE} {chain} {{ {CHAIN} }}\nadd rule inet {TABLE} {chain} {tcp_proxy}{verdict}\nadd rule inet {TABLE} {chain} {tcp_dns}{verdict}\nadd rule inet {TABLE} {chain} {proxy}{verdict}\nadd rule inet {TABLE} {chain} {dns}{verdict}\nadd rule inet {TABLE} {chain} {others}\nadd rule inet {TABLE} {chain} {OPEN}{verdict}\nadd rule inet {TABLE} {chain} {DATAGRAM}{verdict}\n"
    )
}

// Some installed nft JSON encoders omit the cgroup ancestor level. Match
// the complete numeric-priority listing, allowing only live counter changes.
fn parse(text: &str, audit: bool, chain: &str) -> Result<Listing, ()> {
    let mut rows = text.lines().map(str::trim).filter(|s| !s.is_empty());
    let mut handles = [0; 9];
    let mut packets = [(0, 0); 4];
    let mut owned = |line: &str, index: usize, expected: &str| {
        let (body, id) = line.rsplit_once("# handle ").ok_or(())?;
        handles[index] = id.parse::<u64>().map_err(|_| ())?;
        if handles[index] == 0 {
            return Err(());
        }
        if index < 2 || index == 6 {
            return (body.trim_end() == expected).then_some(()).ok_or(());
        }
        let suffix = body.strip_prefix(expected).ok_or(())?;
        let mut values = suffix.split_ascii_whitespace();
        if values.next() != Some("packets") {
            return Err(());
        }
        let count = values.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        if values.next() != Some("bytes") {
            return Err(());
        }
        let bytes = values.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        if let Some(slot) = packets.get_mut(index - 2) {
            *slot = (count, bytes);
        }
        if !audit && values.next() != Some("drop") {
            return Err(());
        }
        values.next().is_none().then_some(()).ok_or(())
    };
    owned(rows.next().ok_or(())?, 0, &format!("table inet {TABLE} {{"))?;
    owned(rows.next().ok_or(())?, 1, &format!("chain {chain} {{"))?;
    if rows.next() != Some(CHAIN) {
        return Err(());
    }
    for (i, body) in UNITS
        .map(tcp_rule)
        .into_iter()
        .chain(UNITS.map(rule))
        .enumerate()
    {
        owned(rows.next().ok_or(())?, i + 2, &body)?;
    }
    owned(rows.next().ok_or(())?, 6, &other_groups())?;
    let syn = rows.next().ok_or(())?;
    let normalized = syn.replace("tcp flags syn / syn ", "tcp flags & syn == syn ");
    owned(&normalized, 7, OPEN)?;
    owned(rows.next().ok_or(())?, 8, DATAGRAM)?;
    if !rows.eq(["}", "}"]) {
        return Err(());
    }
    Ok((handles, packets))
}

fn read(
    chain: &str,
    tools: &TrustedExecutableSet,
    audit: bool,
    end: Option<Instant>,
) -> Result<Listing, ()> {
    let text = nft(
        tools,
        &["-a", "-y", "list", "table", "inet", TABLE],
        "",
        end,
    )?;
    parse(&text, audit, chain)
}

impl Relay {
    pub(in crate::local_control) fn group_ids(&self) -> Result<[u64; 2], ()> {
        let [a, b] = self
            .groups
            .each_ref()
            .map(|file| file.metadata().map(|m| m.ino()).map_err(|_| ()));
        Ok([a?, b?])
    }

    pub(in crate::local_control) fn install(
        tools: &TrustedExecutableSet,
        audit: bool,
    ) -> Result<Self, &'static str> {
        let [a, b] = UNITS.map(pin);
        let groups = [
            a.map_err(|_| "hosted_group_unverified")?,
            b.map_err(|_| "hosted_group_unverified")?,
        ];
        // Bind a private, single-use identity to the atomic create. A lost
        // reply is never permission to retry, adopt a rule or delete by name.
        let mut bytes = [0; 16];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|_| "hosted_filter_unavailable")?;
        let chain = format!("isolated_{:032x}", u128::from_ne_bytes(bytes));
        let probe = if option_env!("FENCE_DISPOSABLE_RESOLVER_TEST") == Some("1") {
            Some(Mutex::new(
                Probe::open().map_err(|_| "hosted_filter_unavailable")?,
            ))
        } else {
            None
        };
        let applied = nft(tools, &["-f", "-"], &render(audit, &chain), None);
        let observed = read(&chain, tools, audit, None);
        let failed = applied.is_err() || observed.is_err();
        // A second read is for cleanup only. Never make a failed install ready.
        let (handles, _) = observed
            .or_else(|_| read(&chain, tools, audit, None))
            .map_err(|_| "hosted_filter_cleanup_unverified")?;
        let state = Self {
            probe,
            groups,
            handles,
            chain,
            audit,
        };
        if failed {
            state
                .rollback(tools)
                .map_err(|_| "hosted_filter_cleanup_unverified")?;
            return Err("hosted_filter_unverified");
        }
        Ok(state)
    }

    pub(in crate::local_control) fn verify(
        &self,
        tools: &TrustedExecutableSet,
        end: Option<Instant>,
    ) -> Result<[u64; 2], ()> {
        for (unit, held) in UNITS.into_iter().zip(&self.groups) {
            let before = held.metadata().map_err(|_| ())?;
            let after = pin(unit)?.metadata().map_err(|_| ())?;
            if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
                return Err(());
            }
        }
        let (handles, packets) = read(&self.chain, tools, self.audit, end)?;
        if handles != self.handles {
            return Err(());
        }
        if let Some(probe) = &self.probe
            && let Ok(mut sample) = probe.lock()
        {
            sample.record(packets[3]);
        }
        Ok([packets[0].0, packets[1].0])
    }

    // A timeout alone is not evidence of a deny. Test only reviewed, already
    // pinned sockets and never send application data.
    pub(in crate::local_control) fn challenge(
        &self,
        tools: &TrustedExecutableSet,
        index: usize,
        addr: SocketAddr,
    ) -> Result<(), ()> {
        if !addr.ip().is_loopback() || addr.port() == 0 || index >= 2 {
            return Err(());
        }
        let before = self.verify(tools, None)?[index];
        let result = TcpStream::connect_timeout(&addr, Duration::from_millis(300));
        let ok = if self.audit {
            result.is_ok()
        } else {
            result.is_err_and(|err| err.kind() == std::io::ErrorKind::TimedOut)
        };
        (ok && self.verify(tools, None)?[index] > before)
            .then_some(())
            .ok_or(())
    }

    pub(in crate::local_control) fn rollback(
        &self,
        tools: &TrustedExecutableSet,
    ) -> Result<(), ()> {
        self.verify(tools, None)?;
        nft(
            tools,
            &[
                "delete",
                "table",
                "inet",
                "handle",
                &self.handles[0].to_string(),
            ],
            "",
            None,
        )
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_probe_rejects_ambiguous_or_reset_counters() {
        assert_eq!(Probe::change((1, 60), (1, 60)), b'.');
        assert_eq!(Probe::change((1, 60), (2, 120)), b'4');
        assert_eq!(Probe::change((1, 60), (2, 140)), b'6');
        for now in [(2, 119), (0, 0), (2, 20), (3, 180)] {
            assert_eq!(Probe::change((1, 60), now), b'?');
        }
    }

    #[test]
    fn hosted_fixtures_match_the_actual_filter_in_both_modes() {
        let rules = include_str!("../../../tests/fixtures/hosted-listeners.nft");
        for audit in [false, true] {
            let expected = render(audit, "isolated")
                .replace(UNITS[0], "fence-fixture-proxy.service")
                .replace(UNITS[1], "fence-fixture-resolver.service");
            let actual = if audit {
                rules.replace(" counter drop", " counter")
            } else {
                rules.to_owned()
            };
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn hosted_relay_requires_both_exact_scopes_and_the_mode_verdict() {
        for audit in [true, false] {
            let chain = "isolated";
            let verdict = if audit { "" } else { " drop" };
            let [ta, tb] = UNITS.map(tcp_rule);
            let [a, b] = UNITS.map(rule);
            let text = format!(
                "table inet {TABLE} {{ # handle 4\nchain isolated {{ # handle 1\n{CHAIN}\n{ta} packets 1 bytes 60{verdict} # handle 8\n{tb} packets 0 bytes 0{verdict} # handle 9\n{a} packets 3 bytes 84{verdict} # handle 2\n{b} packets 13 bytes 780{verdict} # handle 3\n{} # handle 5\n{OPEN} packets 0 bytes 0{verdict} # handle 6\n{DATAGRAM} packets 0 bytes 0{verdict} # handle 7\n}}\n}}",
                other_groups()
            );
            assert_eq!(
                parse(&text, audit, chain),
                Ok((
                    [4, 1, 8, 9, 2, 3, 5, 6, 7],
                    [(1, 60), (0, 0), (3, 84), (13, 780)]
                ))
            );
            assert!(parse(&text, !audit, chain).is_err());
            assert!(parse(&text, audit, "foreign").is_err());
            for bad in [
                text.replace("meta l4proto tcp ", ""),
                text.replace(" != ", " == "),
                text.replace("return", "accept"),
                text.replace("l4proto udp", "l4proto tcp"),
                text.replace("syn == syn", "syn == ack"),
                text.replace(&other_groups(), ""),
                text.replace("level 2", "level 1"),
                text.replace(&a, &b),
                text.replace("input", "output"),
                text.replace("packets 3", "packets -1"),
                text.replace("lo\"", "lo*\""),
                format!("{text}\naccept"),
            ] {
                assert!(parse(&bad, audit, chain).is_err());
            }
        }
    }
}
