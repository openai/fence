//! Disposable prototype. Only filter the receiving sockets of the two pinned
//! services. No additional outbound or DNS permissions, even for root.
use super::{TrustedExecutable, TrustedExecutableSet, UNITS};
use crate::nft_backend::{COMMAND_TIMEOUT, run_process_bounded};
use std::fs::File;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

const TABLE: &str = "fence_hosted";
const CHAIN: &str = "type filter hook input priority -10; policy accept;";

pub(in crate::local_control) struct Relay {
    groups: [File; 2],
    handles: [u64; 4],
    audit: bool,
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

fn rule(unit: &str) -> String {
    format!("iifname \"lo\" socket cgroupv2 level 2 \"system.slice/{unit}\" counter")
}

fn render(audit: bool) -> String {
    let verdict = if audit { "" } else { " drop" };
    let [proxy, dns] = UNITS.map(rule);
    format!(
        "create table inet {TABLE}\nadd chain inet {TABLE} isolated {{ {CHAIN} }}\nadd rule inet {TABLE} isolated {proxy}{verdict}\nadd rule inet {TABLE} isolated {dns}{verdict}\n"
    )
}

// Some installed nft JSON encoders omit the cgroup ancestor level. Match
// the complete numeric-priority listing, allowing only live counter changes.
fn parse(text: &str, audit: bool) -> Result<([u64; 4], [u64; 2]), ()> {
    let mut rows = text.lines().map(str::trim).filter(|s| !s.is_empty());
    let mut handles = [0; 4];
    let mut packets = [0; 2];
    let mut owned = |line: &str, index: usize, expected: &str| {
        let (body, id) = line.rsplit_once("# handle ").ok_or(())?;
        handles[index] = id.parse::<u64>().map_err(|_| ())?;
        if handles[index] == 0 {
            return Err(());
        }
        if index < 2 {
            return (body.trim_end() == expected).then_some(()).ok_or(());
        }
        let suffix = body.strip_prefix(expected).ok_or(())?;
        let mut values = suffix.split_ascii_whitespace();
        if values.next() != Some("packets") {
            return Err(());
        }
        packets[index - 2] = values.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        if values.next() != Some("bytes") {
            return Err(());
        }
        values.next().ok_or(())?.parse::<u64>().map_err(|_| ())?;
        if !audit && values.next() != Some("drop") {
            return Err(());
        }
        values.next().is_none().then_some(()).ok_or(())
    };
    owned(rows.next().ok_or(())?, 0, &format!("table inet {TABLE} {{"))?;
    owned(rows.next().ok_or(())?, 1, "chain isolated {")?;
    if rows.next() != Some(CHAIN) {
        return Err(());
    }
    for (i, unit) in UNITS.into_iter().enumerate() {
        owned(rows.next().ok_or(())?, i + 2, &rule(unit))?;
    }
    if !rows.eq(["}", "}"]) {
        return Err(());
    }
    Ok((handles, packets))
}

fn read(
    tools: &TrustedExecutableSet,
    audit: bool,
    end: Option<Instant>,
) -> Result<([u64; 4], [u64; 2]), ()> {
    let text = nft(
        tools,
        &["-a", "-y", "list", "table", "inet", TABLE],
        "",
        end,
    )?;
    parse(&text, audit)
}

impl Relay {
    pub(in crate::local_control) fn install(
        tools: &TrustedExecutableSet,
        audit: bool,
    ) -> Result<Self, &'static str> {
        let [a, b] = UNITS.map(pin);
        let groups = [
            a.map_err(|_| "hosted_group_unverified")?,
            b.map_err(|_| "hosted_group_unverified")?,
        ];
        // Exclusive atomic creation. Never flush, replace or adopt a pre-existing table.
        nft(tools, &["-f", "-"], &render(audit), None).map_err(|_| "hosted_filter_unavailable")?;
        let (handles, _) = read(tools, audit, None).map_err(|_| "hosted_filter_unverified")?;
        Ok(Self {
            groups,
            handles,
            audit,
        })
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
        let (handles, packets) = read(tools, self.audit, end)?;
        (handles == self.handles).then_some(packets).ok_or(())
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
    fn hosted_relay_requires_both_exact_scopes_and_the_mode_verdict() {
        for audit in [true, false] {
            let verdict = if audit { "" } else { " drop" };
            let [a, b] = UNITS.map(rule);
            let text = format!(
                "table inet {TABLE} {{ # handle 4\nchain isolated {{ # handle 1\n{CHAIN}\n{a} packets 3 bytes 84{verdict} # handle 2\n{b} packets 0 bytes 0{verdict} # handle 3\n}}\n}}"
            );
            assert_eq!(parse(&text, audit), Ok(([4, 1, 2, 3], [3, 0])));
            assert!(parse(&text, !audit).is_err());
            for bad in [
                text.replace("level 2", "level 1"),
                text.replace(&a, &b),
                text.replace("input", "output"),
                text.replace("packets 3", "packets -1"),
                text.replace("lo\"", "lo*\""),
                format!("{text}\naccept"),
            ] {
                assert!(parse(&bad, audit).is_err());
            }
        }
    }
}
