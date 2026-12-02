#![cfg(target_os = "linux")]

use fence::cloud::Cloud;
use fence::config::{
    DestinationType, MAX_FINDINGS, MAX_REPORT_BYTES, Mode, Protocol, parse_and_normalize,
};
use fence::findings::FindingCollection;
use fence::lifecycle::run_resident_test_service;
use fence::nflog::NflogReader;
use fence::nft::{
    DNS_MEDIATOR_UPSTREAM_PORT, NFT_HOOK_PRIORITY, NetworkEvidenceCounters,
    expected_dns_mediated_owned_state, expected_dns_mediated_owned_state_for_cloud,
    expected_owned_state, render_dns_mediated_replacement_ruleset,
    render_dns_mediated_replacement_ruleset_for_cloud, render_dns_mediated_ruleset,
    render_dns_mediated_ruleset_for_cloud, render_ruleset, unapplied_test_evidence_model,
};
use fence::nft_backend::{
    BackendError, IP_BINARY_PATH, NativeNftBackend, NftExecutor, NftOperation, SystemNftExecutor,
    write_test_evidence,
};
use fence::plan::{EffectiveAllowance, build_plan};
use fence::platform_profile::{
    AZURE_INSTANCE_METADATA_ADDRESS, AZURE_WIRESERVER_ADDRESS, AZURE_WIRESERVER_TCP_PORTS,
};
use fence::resolver::{Resolution, ResolveError, Resolver};
use fence::runtime::{RESIDENT_EVIDENCE_STATUS, TEST_READY_STATUS};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static TEST_INDEX: AtomicUsize = AtomicUsize::new(0);
const PYTHON: &str = "/usr/bin/python3";
const PING: &str = "/usr/bin/ping";

struct NoResolver;

impl Resolver for NoResolver {
    fn resolve(&self, _hostname: &str, _timeout: Duration) -> Result<Resolution, ResolveError> {
        panic!("privileged fixtures contain concrete destinations only");
    }
}

struct PeerTopology {
    client: String,
    server: String,
}

impl PeerTopology {
    fn new() -> Self {
        let suffix = unique_suffix();
        let client = format!("fence-c-{suffix}");
        let server = format!("fence-s-{suffix}");
        let client_link = format!("fc{}", &suffix[suffix.len().saturating_sub(6)..]);
        let server_link = format!("fs{}", &suffix[suffix.len().saturating_sub(6)..]);
        ip(&["netns", "add", &client]);
        ip(&["netns", "add", &server]);
        ip(&[
            "link",
            "add",
            &client_link,
            "type",
            "veth",
            "peer",
            "name",
            &server_link,
        ]);
        ip(&["link", "set", &client_link, "netns", &client]);
        ip(&["link", "set", &server_link, "netns", &server]);
        ip(&["-n", &client, "link", "set", "lo", "up"]);
        ip(&["-n", &server, "link", "set", "lo", "up"]);
        ip(&["-n", &client, "link", "set", &client_link, "up"]);
        ip(&["-n", &server, "link", "set", &server_link, "up"]);
        ip(&[
            "-n",
            &client,
            "addr",
            "add",
            "192.0.2.1/24",
            "dev",
            &client_link,
        ]);
        ip(&[
            "-n",
            &server,
            "addr",
            "add",
            "192.0.2.2/24",
            "dev",
            &server_link,
        ]);
        ip(&[
            "-n",
            &client,
            "-6",
            "addr",
            "add",
            "2001:db8:1::1/64",
            "dev",
            &client_link,
            "nodad",
        ]);
        ip(&[
            "-n",
            &server,
            "-6",
            "addr",
            "add",
            "2001:db8:1::2/64",
            "dev",
            &server_link,
            "nodad",
        ]);
        Self { client, server }
    }
}

impl Drop for PeerTopology {
    fn drop(&mut self) {
        let _ = Command::new(IP_BINARY_PATH)
            .args(["netns", "del", &self.client])
            .status();
        let _ = Command::new(IP_BINARY_PATH)
            .args(["netns", "del", &self.server])
            .status();
    }
}

struct RoutedTopology {
    source: String,
    router: String,
    sink: String,
}

impl RoutedTopology {
    fn new() -> Self {
        let suffix = unique_suffix();
        let source = format!("fence-a-{suffix}");
        let router = format!("fence-r-{suffix}");
        let sink = format!("fence-b-{suffix}");
        for namespace in [&source, &router, &sink] {
            ip(&["netns", "add", namespace]);
            // This IPv4-only topology measures exact violation deltas. Disable IPv6
            // before adding links so unsolicited multicast reports cannot count as test traffic.
            in_namespace(
                namespace,
                "/usr/sbin/sysctl",
                &[
                    "-qw",
                    "net.ipv6.conf.all.disable_ipv6=1",
                    "net.ipv6.conf.default.disable_ipv6=1",
                ],
            );
            ip(&["-n", namespace, "link", "set", "lo", "up"]);
        }
        connect_namespaces(
            &source,
            "as0",
            &router,
            "ra0",
            "198.51.100.2/24",
            "198.51.100.1/24",
        );
        connect_namespaces(
            &router,
            "rb0",
            &sink,
            "bs0",
            "203.0.113.1/24",
            "203.0.113.2/24",
        );
        in_namespace(
            &source,
            "/usr/sbin/ip",
            &["route", "add", "203.0.113.0/24", "via", "198.51.100.1"],
        );
        in_namespace(
            &sink,
            "/usr/sbin/ip",
            &["route", "add", "198.51.100.0/24", "via", "203.0.113.1"],
        );
        in_namespace(
            &router,
            "/usr/sbin/sysctl",
            &["-qw", "net.ipv4.ip_forward=1"],
        );
        Self {
            source,
            router,
            sink,
        }
    }
}

impl Drop for RoutedTopology {
    fn drop(&mut self) {
        for namespace in [&self.source, &self.router, &self.sink] {
            let _ = Command::new(IP_BINARY_PATH)
                .args(["netns", "del", namespace])
                .status();
        }
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ServiceGuard {
    unit: String,
}

impl Drop for ServiceGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["stop", &self.unit])
            .status();
        let _ = Command::new("/usr/bin/systemctl")
            .args(["reset-failed", &self.unit])
            .status();
    }
}

#[test]
#[ignore = "executed as a helper inside a disposable network namespace"]
fn nflog_worker_collects_bounded_findings() {
    if std::env::var_os("FENCE_NFLOG_WORKER").is_none() {
        return;
    }
    let mode = match std::env::var("FENCE_NFLOG_MODE").unwrap().as_str() {
        "block" => Mode::Block,
        "audit" => Mode::Audit,
        other => panic!("invalid worker mode: {other}"),
    };
    let expected = std::env::var("FENCE_NFLOG_EXPECTED")
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let ready = PathBuf::from(std::env::var_os("FENCE_NFLOG_READY").unwrap());
    let output = PathBuf::from(std::env::var_os("FENCE_NFLOG_OUTPUT").unwrap());
    let reader = NflogReader::bind(mode).unwrap();
    fs::write(&ready, b"bound").unwrap();
    let mut collection = FindingCollection::empty();
    let deadline = Instant::now() + Duration::from_secs(30);
    while collection.sampled_total < expected && Instant::now() < deadline {
        if let Some(finding) = reader.next_finding(Duration::from_millis(100)).unwrap() {
            collection.record_finding(finding);
        }
    }
    assert!(
        collection.sampled_total >= expected,
        "expected {expected} NFLOG findings, received {}",
        collection.sampled_total
    );
    fs::write(output, serde_json::to_vec(&collection).unwrap()).unwrap();
}

#[test]
#[ignore = "executed as a transient systemd service in a disposable network namespace"]
fn resident_service_worker() {
    if std::env::var_os("FENCE_RESIDENT_WORKER").is_none() {
        return;
    }
    require_root();
    let invocation_id = std::env::var("FENCE_RESIDENT_INVOCATION").unwrap();
    let runtime_root = PathBuf::from(std::env::var_os("FENCE_RESIDENT_ROOT").unwrap());
    let unit = std::env::var("FENCE_RESIDENT_UNIT").unwrap();
    let config = format!(
        r#"{{"schema_version":1,"mode":"block","invocation_id":"{invocation_id}","allowlist":[]}}"#
    );
    let plan = build_plan(parse_and_normalize(config.as_bytes()).unwrap(), &NoResolver).unwrap();
    let expected = if std::env::var_os("FENCE_RESIDENT_INJECT_PRE_READY_FAILURE").is_some() {
        Some(expected_owned_state(Mode::Audit, &[]))
    } else {
        None
    };
    let result = run_resident_test_service(&unit, &runtime_root, &plan, expected);
    if std::env::var_os("FENCE_RESIDENT_INJECT_PRE_READY_FAILURE").is_some() {
        assert_eq!(result.unwrap_err().code, "owned_nft_state_mismatch");
    } else {
        result.unwrap();
    }
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn block_and_audit_output_paths_emit_only_test_evidence() {
    require_root();
    let topology = PeerTopology::new();
    let root = evidence_root();
    fs::create_dir_all(&root).unwrap();

    let block_allowances = vec![
        allowance("192.0.2.2", Protocol::Tcp, 18443),
        allowance("192.0.2.2", Protocol::Udp, 18444),
        allowance("2001:db8:1::2", Protocol::Tcp, 18443),
        allowance("2001:db8:1::2", Protocol::Udp, 18444),
    ];
    let (mut block_worker, block_findings_path) =
        start_nflog_worker(&topology.client, Mode::Block, "block-findings", 5);
    let mut block = backend(&topology.client);
    let expected_block = expected_owned_state(Mode::Block, &block_allowances);
    let block_program = render_ruleset(Mode::Block, &block_allowances);
    block.preflight(&block_program).unwrap();
    block.apply_provisional(&block_program).unwrap();
    block.verify_owned_state(&expected_block).unwrap();
    assert!(traffic_with_listener(&topology, "192.0.2.2", "tcp", 18443));
    assert!(traffic_with_listener(&topology, "192.0.2.2", "udp", 18444));
    assert!(traffic_with_listener(
        &topology,
        "2001:db8:1::2",
        "tcp",
        18443
    ));
    assert!(traffic_with_listener(
        &topology,
        "2001:db8:1::2",
        "udp",
        18444
    ));
    let marker = "fence-private-payload-marker";
    assert!(!traffic_with_listener_payload(
        &topology,
        "192.0.2.2",
        "udp",
        19444,
        marker
    ));
    assert!(!traffic_with_listener(&topology, "192.0.2.2", "tcp", 19443));
    assert!(!traffic_with_listener(
        &topology,
        "2001:db8:1::2",
        "tcp",
        19443
    ));
    assert!(!traffic_with_listener(
        &topology,
        "2001:db8:1::2",
        "udp",
        19444
    ));
    assert!(!in_namespace_status(
        &topology.client,
        PING,
        &["-6", "-c", "1", "-W", "1", "2001:db8:1::2"]
    ));
    let blocked = block.total_violation_packets().unwrap();
    assert!(blocked >= 5);
    let block_findings = finish_nflog_worker(&mut block_worker, &block_findings_path, Some(marker));
    assert!(block_findings.retained.iter().any(|finding| {
        finding.family == "ipv4" && finding.protocol == "udp" && finding.remote_port == Some(19444)
    }));
    assert!(block_findings.retained.iter().any(|finding| {
        finding.family == "ipv6" && finding.protocol == "tcp" && finding.remote_port == Some(19443)
    }));
    assert!(
        !serde_json::to_string(&block_findings)
            .unwrap()
            .contains(marker)
    );
    let planned = build_plan(
        parse_and_normalize(br#"{"schema_version":1,"mode":"block","invocation_id":"block-output","allowlist":[{"destination_type":"ip","destination":"192.0.2.2","protocol":"tcp","port":18443},{"destination_type":"ip","destination":"192.0.2.2","protocol":"udp","port":18444},{"destination_type":"ip","destination":"2001:db8:1::2","protocol":"tcp","port":18443},{"destination_type":"ip","destination":"2001:db8:1::2","protocol":"udp","port":18444}]}"#).unwrap(),
        &NoResolver,
    )
    .unwrap();
    assert_eq!(planned.effective_policy, block_allowances);
    let mut evidence =
        unapplied_test_evidence_model(Mode::Block, planned.policy_hash, planned.ruleset_hash);
    evidence.apply_status = "applied";
    evidence.verification_status = "verified";
    evidence.counters = NetworkEvidenceCounters {
        total_violations: blocked,
        sampled_violations: block_findings.sampled_total,
    };
    evidence.findings = block_findings.retained;
    evidence.findings_truncated = block_findings.truncated;
    let directory = write_test_evidence(&root, "block-output", &evidence, &expected_block).unwrap();
    assert_eq!(fs::metadata(directory.join("state.json")).unwrap().uid(), 0);
    assert_eq!(
        fs::metadata(directory.join("report.json")).unwrap().uid(),
        0
    );
    assert!(
        !String::from_utf8(fs::read(directory.join("state.json")).unwrap())
            .unwrap()
            .contains(marker)
    );
    assert!(
        !String::from_utf8(fs::read(directory.join("report.json")).unwrap())
            .unwrap()
            .contains(marker)
    );
    assert!(!directory.join("ready.json").exists());

    // Disable this table without removing any rules. The TCP probe blocked above
    // now reaches its listener, and the same verification must no longer succeed.
    nft_in_namespace(
        &topology.client,
        &["add", "table", "inet", "fence_v0", "{ flags dormant; }"],
    );
    assert!(traffic_with_listener(&topology, "192.0.2.2", "tcp", 19443));
    // Some nft versions emit invalid JSON for a single table flag. Either way,
    // verification must fail; the exact parser error isn't part of this contract.
    block
        .verify_owned_state(&expected_block)
        .expect_err("a dormant firewall table must not verify");
    assert!(block.rollback_pre_activation().unwrap());

    let audit_allowances = Vec::new();
    let (mut audit_worker, audit_findings_path) =
        start_nflog_worker(&topology.client, Mode::Audit, "audit-findings", 2);
    let mut audit = backend(&topology.client);
    let audit_program = render_ruleset(Mode::Audit, &audit_allowances);
    audit.preflight(&audit_program).unwrap();
    audit.apply_provisional(&audit_program).unwrap();
    audit
        .verify_owned_state(&expected_owned_state(Mode::Audit, &audit_allowances))
        .unwrap();
    assert!(traffic_with_listener(&topology, "192.0.2.2", "tcp", 20443));
    assert!(traffic_with_listener(
        &topology,
        "2001:db8:1::2",
        "udp",
        20444
    ));
    assert!(audit.total_violation_packets().unwrap() >= 2);
    let audit_findings = finish_nflog_worker(&mut audit_worker, &audit_findings_path, None);
    assert_eq!(audit_findings.sampled_total, 2);
    assert!(audit_findings.retained.iter().all(
        |finding| finding.classification == fence::findings::FindingClassification::WouldBlock
    ));
    assert!(audit.rollback_pre_activation().unwrap());
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn dns_mediator_guard_handles_conntrack_principal_transfer_by_mode() {
    require_root();

    for cloud in [Cloud::Azure, Cloud::Aws] {
        for mode in [Mode::Block, Mode::Audit] {
            run_dns_mediator_conntrack_reuse_scenario(mode, cloud);
        }
    }
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn wireserver_is_root_host_only_despite_overlapping_allowance_and_established_connection() {
    require_root();
    check_platform_tcp(
        Cloud::Azure,
        AZURE_WIRESERVER_ADDRESS,
        &AZURE_WIRESERVER_TCP_PORTS,
    );
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn aws_metadata_is_reserved_on_host_and_forward_even_with_overlapping_grants() {
    require_root();
    check_platform_tcp(Cloud::Aws, AZURE_INSTANCE_METADATA_ADDRESS, &[80]);
}

fn check_platform_tcp(cloud: Cloud, address: &str, ports: &[u16]) {
    let topology = RoutedTopology::new();
    // Every namespace has only veth routes, no default route. The fixed
    // platform address terminates at our mock, never at a cloud service.
    fs::create_dir_all(evidence_root()).unwrap();
    let prefix = format!("{address}/32");
    in_namespace(
        &topology.sink,
        IP_BINARY_PATH,
        &["addr", "add", &prefix, "dev", "lo"],
    );
    for (namespace, via) in [
        (&topology.router, "203.0.113.2"),
        (&topology.source, "198.51.100.1"),
    ] {
        in_namespace(
            namespace,
            IP_BINARY_PATH,
            &["route", "add", &prefix, "via", via],
        );
    }

    let mut nft = backend(&topology.router);
    for &port in ports {
        let received = evidence_root().join(format!("platform-{cloud:?}-{port}-received"));
        let _listener = start_platform_listener(&topology.sink, address, port, &received);
        wait_for_path(&received);

        let empty = render_dns_mediated_ruleset_for_cloud(Mode::Block, &[], cloud);
        nft.preflight(&empty).unwrap();
        nft.apply_provisional(&empty).unwrap();
        nft.verify_owned_state(&expected_dns_mediated_owned_state_for_cloud(
            Mode::Block,
            &[],
            cloud,
        ))
        .unwrap();
        let root_allowed = cloud == Cloud::Azure;
        assert_eq!(
            send_traffic(&topology.router, address, "tcp", port, "root"),
            root_allowed
        );
        let mut expected = String::from(if root_allowed { "root" } else { "" });

        // A covering CIDR must not grant local runner or forwarded access.
        let overlap = [EffectiveAllowance {
            destination_type: DestinationType::Cidr,
            destination: format!("{address}/31"),
            protocol: Protocol::Tcp,
            port,
        }];
        let replace = |nft: &mut NativeNftBackend<_>, mode| {
            nft.replace_owned_state(&render_dns_mediated_replacement_ruleset_for_cloud(
                mode, &overlap, cloud,
            ))
            .unwrap();
            nft.verify_owned_state(&expected_dns_mediated_owned_state_for_cloud(
                mode, &overlap, cloud,
            ))
            .unwrap();
        };
        replace(&mut nft, Mode::Audit);
        let mut probes = Vec::new();
        let mut clients = vec![(&topology.router, "runner"), (&topology.source, "root")];
        if !root_allowed {
            clients.push((&topology.router, "root"));
        }
        for (namespace, user) in clients {
            let before = nft.total_violation_packets().unwrap();
            let mut probe = start_platform_probe(namespace, address, port, user);
            let mut ready = BufReader::new(probe.0.stdout.take().unwrap()).lines();
            assert_eq!(ready.next().unwrap().unwrap(), "established in audit");
            assert!(nft.total_violation_packets().unwrap() > before);
            expected.push_str("audit");
            probes.push(probe);
        }

        // The acknowledged connections and their conntrack entries stay live
        // across the atomic replacement. Assert which bytes reached the sink.
        replace(&mut nft, Mode::Block);
        for mut probe in probes {
            let before = nft.total_violation_packets().unwrap();
            writeln!(probe.0.stdin.take().unwrap(), "block").unwrap();
            assert!(probe.0.wait().unwrap().success());
            assert!(nft.total_violation_packets().unwrap() > before);
        }
        assert_eq!(fs::read_to_string(&received).unwrap(), expected);
        assert!(nft.rollback_pre_activation().unwrap());
    }
}

fn start_platform_listener(
    namespace: &str,
    address: &str,
    port: u16,
    received: &Path,
) -> ChildGuard {
    let script = r#"
import pathlib, socketserver, sys
address, port, received = sys.argv[1:]
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(64):
            with open(received, "ab") as evidence:
                evidence.write(data)
            self.request.sendall(b"ok")
with socketserver.ThreadingTCPServer((address, int(port)), Handler) as server:
    pathlib.Path(received).touch(exist_ok=False)
    server.serve_forever()
"#;
    let mut command = Command::new(IP_BINARY_PATH);
    command.args(["netns", "exec", namespace, PYTHON, "-c", script, address]);
    ChildGuard(command.arg(port.to_string()).arg(received).spawn().unwrap())
}

fn start_platform_probe(namespace: &str, address: &str, port: u16, user: &str) -> ChildGuard {
    let script = r#"
import os, pwd, socket, sys
address, port, user = sys.argv[1:]
peer = (address, int(port))
account = pwd.getpwnam(user)
os.setgroups([])
os.setgid(account.pw_gid)
os.setuid(account.pw_uid)
with socket.create_connection(peer, timeout=3) as established:
    established.sendall(b"audit")
    assert established.recv(2) == b"ok"
    print("established in audit", flush=True)
    assert input() == "block"
    try:
        established.sendall(b"escaped-established")
        assert not established.recv(2), "established TCP escaped block"
    except (ConnectionError, TimeoutError):
        pass
try:
    with socket.create_connection(peer, timeout=3) as fresh:
        fresh.sendall(b"escaped-fresh")
        raise AssertionError("fresh TCP escaped block")
except (ConnectionError, TimeoutError):
    pass
"#;
    let mut command = Command::new(IP_BINARY_PATH);
    command.args(["netns", "exec", namespace, PYTHON, "-c", script, address]);
    ChildGuard(
        command
            .arg(port.to_string())
            .arg(user)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

#[test]
#[ignore = "requires Linux root, transient systemd services, namespaces, and native nftables"]
fn resident_systemd_service_reports_drift_without_restoring_post_ready_state() {
    require_root();
    let topology = PeerTopology::new();
    let invocation = format!("resident-{}", unique_suffix());
    let root = PathBuf::from(format!("/run/fence-resident-evidence-{invocation}"));
    let _service = start_resident_service(&topology.client, &root, &invocation, false);
    let directory = root.join(&invocation);
    wait_for_path(&directory.join("ready.json"));

    let ready = fs::read_to_string(directory.join("ready.json")).unwrap();
    assert!(ready.contains(TEST_READY_STATUS));
    assert!(ready.contains("\"protection_available\":false"));
    assert_eq!(fs::metadata(directory.join("ready.json")).unwrap().uid(), 0);
    assert_eq!(
        fs::metadata(directory.join("report.json")).unwrap().uid(),
        0
    );
    must_succeed(
        Command::new("/usr/bin/sudo")
            .args([
                "--non-interactive",
                "--user",
                "runner",
                "--",
                "/usr/bin/cat",
            ])
            .arg(directory.join("report.json"))
            .output()
            .unwrap(),
    );
    assert!(!Path::new(&format!("/run/fence/{invocation}/ready.json")).exists());

    nft_in_namespace(
        &topology.client,
        &[
            "add",
            "rule",
            "inet",
            "fence_v0",
            "fence_output",
            "counter",
            "comment",
            "\"fence:test_drift\"",
        ],
    );
    wait_for_report_value(&directory.join("report.json"), "resident_network_drift");
    let report = fs::read_to_string(directory.join("report.json")).unwrap();
    assert!(report.contains(RESIDENT_EVIDENCE_STATUS));
    assert!(report.contains("\"verification_status\":\"critical_drift\""));
    assert!(report.contains("\"readiness_status\":\"test_only_ready_no_protection\""));

    drop(_service);
    nft_in_namespace(&topology.client, &["list", "table", "inet", "fence_v0"]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires Linux root, transient systemd services, namespaces, and native nftables"]
fn resident_pre_ready_verification_failure_rolls_back_owned_state_without_ready() {
    require_root();
    let topology = PeerTopology::new();
    let invocation = format!("resident-fail-{}", unique_suffix());
    let root = PathBuf::from(format!("/run/fence-resident-evidence-{invocation}"));
    let _service = start_resident_service(&topology.client, &root, &invocation, true);
    let directory = root.join(&invocation);
    wait_for_report_value(&directory.join("report.json"), "rolled_back_pre_ready");
    assert!(!directory.join("ready.json").exists());
    assert!(!Path::new(&format!("/run/fence/{invocation}/ready.json")).exists());
    assert!(!in_namespace_status(
        &topology.client,
        "/usr/sbin/nft",
        &["list", "table", "inet", "fence_v0"]
    ));
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn conflict_preflight_and_rollback_are_confined_to_owned_namespace_state() {
    require_root();
    let topology = PeerTopology::new();
    let mut first = backend(&topology.client);
    let program = render_ruleset(Mode::Block, &[]);
    first.preflight(&program).unwrap();
    first.apply_provisional(&program).unwrap();
    let mut conflict = backend(&topology.client);
    assert!(conflict.apply_provisional(&program).is_err());
    assert_eq!(
        conflict.rollback_pre_activation().unwrap_err().code,
        "provisional_nft_state_unknown"
    );
    assert!(first.rollback_pre_activation().unwrap());

    let invalid =
        "create table inet fence_v0\nadd chain inet fence_v0 broken { type filter hook output;";
    let preflight = backend(&topology.client);
    assert!(preflight.preflight(invalid).is_err());

    nft_in_namespace(&topology.client, &["add", "table", "inet", "foreign_test"]);
    let mut applied = backend(&topology.client);
    applied.apply_provisional(&program).unwrap();
    assert!(
        applied
            .verify_owned_state(&expected_owned_state(Mode::Audit, &[]))
            .is_err()
    );
    assert!(applied.rollback_pre_activation().unwrap());
    nft_in_namespace(&topology.client, &["list", "table", "inet", "foreign_test"]);
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn an_error_reply_after_a_real_kernel_commit_cannot_claim_or_delete_the_table() {
    struct LoseApplyReply(SystemNftExecutor);
    impl NftExecutor for LoseApplyReply {
        fn execute(&self, operation: NftOperation, input: &[u8]) -> Result<Vec<u8>, BackendError> {
            let reply = self.0.execute(operation, input)?;
            if operation == NftOperation::ApplyProvisional {
                // Commit the actual batch, but return an ordinary diagnostic exit as if its
                // acknowledgement were lost. The second (-c) operation cannot change the table.
                return self
                    .0
                    .execute(NftOperation::Preflight, b"invalid nft command");
            }
            Ok(reply)
        }
    }

    require_root();
    let topology = PeerTopology::new();
    let nft = SystemNftExecutor::in_test_network_namespace(&topology.client).unwrap();
    let mut uncertain = NativeNftBackend::new(LoseApplyReply(nft));
    let program = render_ruleset(Mode::Block, &[]);
    assert_eq!(
        uncertain.apply_provisional(&program).unwrap_err().code,
        "nft_command_failed"
    );
    assert_eq!(
        uncertain.rollback_pre_activation().unwrap_err().code,
        "provisional_nft_state_unknown"
    );
    // Read-only proof that the real committed table survived. Dropping the namespace cleans up.
    uncertain
        .verify_owned_state(&expected_owned_state(Mode::Block, &[]))
        .unwrap();
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn nflog_retention_and_report_bounds_hold_for_privileged_evidence() {
    require_root();
    let topology = PeerTopology::new();
    let root = evidence_root();
    fs::create_dir_all(&root).unwrap();
    let event_count = MAX_FINDINGS as u64 + 1;
    let (mut worker, findings_path) = start_nflog_worker(
        &topology.client,
        Mode::Audit,
        "bounded-findings",
        event_count,
    );
    let allowances = Vec::new();
    let mut audit = backend(&topology.client);
    let program = render_ruleset(Mode::Audit, &allowances);
    audit.preflight(&program).unwrap();
    audit.apply_provisional(&program).unwrap();
    audit
        .verify_owned_state(&expected_owned_state(Mode::Audit, &allowances))
        .unwrap();

    emit_sampled_udp_traffic(&topology.client, "192.0.2.2", 30444, event_count);
    let findings = finish_nflog_worker(&mut worker, &findings_path, None);
    let total_violations = audit.total_violation_packets().unwrap();
    assert_eq!(findings.retained.len(), MAX_FINDINGS);
    assert!(findings.truncated);
    assert!(findings.sampled_total > MAX_FINDINGS as u64);
    assert!(total_violations >= findings.sampled_total);

    let mut evidence =
        unapplied_test_evidence_model(Mode::Audit, "policy".to_owned(), "ruleset".to_owned());
    evidence.apply_status = "applied";
    evidence.verification_status = "verified";
    evidence.counters = NetworkEvidenceCounters {
        total_violations,
        sampled_violations: findings.sampled_total,
    };
    evidence.findings = findings.retained;
    evidence.findings_truncated = findings.truncated;
    let directory = write_test_evidence(
        &root,
        "bounded-output",
        &evidence,
        &expected_owned_state(Mode::Audit, &allowances),
    )
    .unwrap();
    let report = fs::read(directory.join("report.json")).unwrap();
    assert!(report.len() <= MAX_REPORT_BYTES);
    assert!(
        String::from_utf8(report)
            .unwrap()
            .contains("\"findings_truncated\":true")
    );

    let mut oversized = evidence;
    oversized.findings[0].timestamp = "x".repeat(MAX_REPORT_BYTES);
    assert_eq!(
        write_test_evidence(
            &root,
            "oversized-output",
            &oversized,
            &expected_owned_state(Mode::Audit, &allowances)
        )
        .unwrap_err()
        .code,
        "evidence_report_too_large"
    );
    assert!(audit.rollback_pre_activation().unwrap());
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn forward_hook_proves_routed_block_and_audit_behavior_without_containment_claim() {
    require_root();
    let topology = RoutedTopology::new();
    let allowed = vec![allowance("203.0.113.2", Protocol::Tcp, 21443)];
    let mut block = backend(&topology.router);
    let program = render_ruleset(Mode::Block, &allowed);
    block.preflight(&program).unwrap();
    block.apply_provisional(&program).unwrap();
    block
        .verify_owned_state(&expected_owned_state(Mode::Block, &allowed))
        .unwrap();
    assert!(routed_traffic(&topology, 21443));
    assert!(!routed_traffic(&topology, 21444));
    assert!(block.total_violation_packets().unwrap() >= 1);
    assert!(block.rollback_pre_activation().unwrap());

    let mut audit = backend(&topology.router);
    let program = render_ruleset(Mode::Audit, &[]);
    audit.preflight(&program).unwrap();
    audit.apply_provisional(&program).unwrap();
    audit
        .verify_owned_state(&expected_owned_state(Mode::Audit, &[]))
        .unwrap();
    assert!(routed_traffic(&topology, 21445));
    assert!(audit.total_violation_packets().unwrap() >= 1);
    assert!(audit.rollback_pre_activation().unwrap());
}

#[test]
#[ignore = "requires Linux root network namespaces and native nftables"]
fn udp_tuple_reuse_after_grant_removal_obeys_current_host_and_forward_policy() {
    require_root();
    let topology = RoutedTopology::new();
    let firewall = &topology.router;
    let address = "203.0.113.2";
    let port = 21446;
    let grant = [allowance(address, Protocol::Udp, port)];
    let ready = evidence_root().join(format!("udp-grant-{}.ready", unique_suffix()));
    let _echo_server = start_listener(&topology.sink, address, "udp", port, &ready);
    wait_for_path(&ready);
    fs::remove_file(ready).unwrap();

    // This independent, counter-only table survives Fence's ruleset replacement.
    // Prove the rebound packet was actually established, not a new flow that would
    // have been classified even without the fix. Never flush conntrack or wait for expiry.
    let mut witness = String::from("add table inet test_udp; add counter inet test_udp seen;");
    let priority = NFT_HOOK_PRIORITY - 1;
    for hook in ["output", "forward"] {
        witness.push_str(&format!(
            "add chain inet test_udp {hook} {{ type filter hook {hook} priority {priority}; }}; \
             add rule inet test_udp {hook} ip daddr {address} udp dport {port} \
             ct direction original ct state established counter name seen;"
        ));
    }
    nft_in_namespace(firewall, &[&witness]);

    // Sending from the router exercises output; sending through it exercises
    // forward, including the reply (which has no reverse-direction allowance).
    for client in [firewall, &topology.source] {
        for mode in [Mode::Block, Mode::Audit] {
            let mut nft = backend(firewall);
            nft.apply_provisional(&render_dns_mediated_ruleset(mode, &grant))
                .unwrap();
            nft.verify_owned_state(&expected_dns_mediated_owned_state(mode, &grant))
                .unwrap();
            let destination = format!("{address}:{port}");
            let allowed_baseline = nft.total_violation_packets().unwrap();
            let endpoint = udp_socket_exchange(client, "0.0.0.0:0", &destination, "accepted");
            assert_eq!(
                nft.total_violation_packets().unwrap(),
                allowed_baseline,
                "allowed request and reply"
            );

            nft.replace_owned_state(&render_dns_mediated_replacement_ruleset(mode, &[]))
                .unwrap();
            nft.verify_owned_state(&expected_dns_mediated_owned_state(mode, &[]))
                .unwrap();
            let seen = established_original_udp_packets(firewall);
            // Replacing the owned table also replaces its violation counter.
            let revoked_baseline = nft.total_violation_packets().unwrap();
            let expect = if mode == Mode::Block {
                "rejected"
            } else {
                "accepted"
            };
            assert_eq!(
                udp_socket_exchange(client, &endpoint, &destination, expect),
                endpoint
            );
            assert_eq!(
                established_original_udp_packets(firewall),
                seen + 1,
                "reused established flow"
            );
            assert_eq!(
                nft.total_violation_packets().unwrap(),
                revoked_baseline + 1,
                "count the request, not its reply"
            );
            assert!(nft.rollback_pre_activation().unwrap());
        }
    }
}

fn established_original_udp_packets(namespace: &str) -> u64 {
    let output = run_output(
        IP_BINARY_PATH,
        &[
            "netns",
            "exec",
            namespace,
            "/usr/sbin/nft",
            "-j",
            "list",
            "counter",
            "inet",
            "test_udp",
            "seen",
        ],
    );
    assert!(output.status.success());
    let listing: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|item| item["counter"]["packets"].as_u64())
        .unwrap()
}

// One datagram per fresh socket. The first exchange returns the exact local endpoint
// for the second to bind; a timeout, unlike a reject, always fails the evidence.
fn udp_socket_exchange(namespace: &str, local: &str, destination: &str, expect: &str) -> String {
    let script = r#"
import socket, sys
def endpoint(arg):
    address, port = arg.split(":")
    return address, int(port)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.bind(endpoint(sys.argv[1]))
s.connect(endpoint(sys.argv[2]))
print("%s:%s" % s.getsockname())
try:
    s.send(b"x")
    reply = s.recv(2)
except (ConnectionRefusedError, PermissionError):
    if sys.argv[3] != "rejected":
        raise
else:
    assert sys.argv[3] == "accepted" and reply == b"ok"
"#;
    let output = run_output(
        IP_BINARY_PATH,
        &[
            "netns",
            "exec",
            namespace,
            PYTHON,
            "-c",
            script,
            local,
            destination,
            expect,
        ],
    );
    assert!(
        output.status.success(),
        "UDP exchange: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn backend(namespace: &str) -> NativeNftBackend<SystemNftExecutor> {
    NativeNftBackend::new(SystemNftExecutor::in_test_network_namespace(namespace).unwrap())
}

fn run_dns_mediator_conntrack_reuse_scenario(mode: Mode, cloud: Cloud) {
    let topology = PeerTopology::new();
    let label = match mode {
        Mode::Block => "block",
        Mode::Audit => "audit",
    };
    let address = cloud.dns_address();
    let resolver_prefix = format!("{address}/32");
    in_namespace(
        &topology.server,
        IP_BINARY_PATH,
        &["addr", "add", &resolver_prefix, "dev", "lo"],
    );
    in_namespace(
        &topology.client,
        IP_BINARY_PATH,
        &["route", "add", &resolver_prefix, "via", "192.0.2.2"],
    );

    let root = evidence_root();
    fs::create_dir_all(&root).unwrap();
    let ready = root.join(format!("dns-reuse-{cloud:?}-{label}-ready"));
    let received = root.join(format!("dns-reuse-{cloud:?}-{label}-received"));
    let mut listener = start_dns_reuse_listener(&topology.server, address, &ready, &received);
    wait_for_path(&ready);

    let mut nft = backend(&topology.client);
    // An explicit overlapping grant must not exempt a non-root socket on the
    // reserved UDP tuple, even when it inherits a root-owned conntrack flow.
    let overlap = [EffectiveAllowance {
        destination_type: DestinationType::Cidr,
        destination: match cloud {
            Cloud::Azure => "168.63.129.0/24",
            Cloud::Aws => "169.254.169.0/24",
        }
        .to_owned(),
        protocol: Protocol::Udp,
        port: DNS_MEDIATOR_UPSTREAM_PORT,
    }];
    let program = render_dns_mediated_ruleset_for_cloud(mode, &overlap, cloud);
    nft.preflight(&program).unwrap();
    nft.apply_provisional(&program).unwrap();
    nft.verify_owned_state(&expected_dns_mediated_owned_state_for_cloud(
        mode, &overlap, cloud,
    ))
    .unwrap();
    let violations_before = nft.total_violation_packets().unwrap();

    let (root_port, runner_port, outcome) = run_dns_reuse_client(&topology.client, address, mode);
    assert_eq!(root_port, runner_port);
    assert_eq!(
        outcome,
        match mode {
            Mode::Block => "blocked",
            Mode::Audit => "received",
        }
    );
    assert!(nft.total_violation_packets().unwrap() > violations_before);

    let status = listener.0.wait().unwrap();
    assert!(status.success());
    let received = fs::read_to_string(received).unwrap();
    assert_eq!(
        received,
        match mode {
            Mode::Block => "root",
            Mode::Audit => "root,runner",
        }
    );
    assert!(nft.rollback_pre_activation().unwrap());
}

fn start_dns_reuse_listener(
    namespace: &str,
    address: &str,
    ready: &Path,
    received: &Path,
) -> ChildGuard {
    let script = r#"
import pathlib, socket, sys
address, port, ready, received = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.bind((address, port))
ready.write_text("ready", encoding="ascii")
messages = []
data, peer = s.recvfrom(64)
assert data == b"root"
messages.append("root")
s.sendto(b"ok", peer)
try:
    data, peer = s.recvfrom(64)
except TimeoutError:
    pass
else:
    assert data == b"runner"
    messages.append("runner")
    s.sendto(b"ok", peer)
received.write_text(",".join(messages), encoding="ascii")
"#;
    let child = Command::new(IP_BINARY_PATH)
        .args([
            "netns",
            "exec",
            namespace,
            PYTHON,
            "-c",
            script,
            address,
            &DNS_MEDIATOR_UPSTREAM_PORT.to_string(),
            ready.to_str().unwrap(),
            received.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();
    ChildGuard(child)
}

fn run_dns_reuse_client(namespace: &str, address: &str, mode: Mode) -> (u16, u16, String) {
    let runner_uid = account_id("-u", "runner");
    let runner_gid = account_id("-g", "runner");
    let mode = match mode {
        Mode::Block => "block",
        Mode::Audit => "audit",
    };
    let script = r#"
import os, socket, sys
address, port, runner_uid, runner_gid, mode = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
root = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
root.settimeout(2)
root.connect((address, port))
root.send(b"root")
assert root.recv(2) == b"ok"
root_address, root_port = root.getsockname()
assert root_address == "192.0.2.1"
root.close()

os.setgroups([])
os.setgid(runner_gid)
os.setuid(runner_uid)
runner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
runner.settimeout(2)
runner.bind((root_address, root_port))
runner_port = runner.getsockname()[1]
assert runner_port == root_port
outcome = "received"
try:
    runner.connect((address, port))
    runner.send(b"runner")
    assert runner.recv(2) == b"ok"
except OSError:
    outcome = "blocked"
assert outcome == ("blocked" if mode == "block" else "received")
print(root_port, runner_port, outcome)
"#;
    let port = DNS_MEDIATOR_UPSTREAM_PORT.to_string();
    let uid = runner_uid.to_string();
    let gid = runner_gid.to_string();
    let args = [
        "netns", "exec", namespace, PYTHON, "-c", script, address, &port, &uid, &gid, mode,
    ];
    let output = run_output(IP_BINARY_PATH, &args);
    assert!(
        output.status.success(),
        "DNS conntrack-reuse client failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut fields = stdout.split_whitespace();
    let root_port = fields.next().unwrap().parse().unwrap();
    let runner_port = fields.next().unwrap().parse().unwrap();
    let outcome = fields.next().unwrap().to_owned();
    assert!(fields.next().is_none());
    (root_port, runner_port, outcome)
}

fn account_id(flag: &str, account: &str) -> u32 {
    let output = run_output("/usr/bin/id", &[flag, account]);
    assert!(
        output.status.success(),
        "required test account is unavailable"
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn allowance(destination: &str, protocol: Protocol, port: u16) -> EffectiveAllowance {
    EffectiveAllowance {
        destination_type: DestinationType::Ip,
        destination: destination.to_owned(),
        protocol,
        port,
    }
}

fn unique_suffix() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        TEST_INDEX.fetch_add(1, Ordering::Relaxed)
    )
}

fn evidence_root() -> PathBuf {
    PathBuf::from(
        std::env::var_os("FENCE_PRIVILEGED_TEST_ROOT")
            .expect("script/test-privileged must set FENCE_PRIVILEGED_TEST_ROOT"),
    )
}

fn require_root() {
    let output = run_output("/usr/bin/id", &["-u"]);
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "0");
}

fn ip(arguments: &[&str]) {
    must_succeed(run_output(IP_BINARY_PATH, arguments));
}

fn nft_in_namespace(namespace: &str, arguments: &[&str]) {
    let mut args = vec!["netns", "exec", namespace, "/usr/sbin/nft"];
    args.extend_from_slice(arguments);
    must_succeed(run_output(IP_BINARY_PATH, &args));
}

fn connect_namespaces(
    left: &str,
    left_link: &str,
    right: &str,
    right_link: &str,
    left_address: &str,
    right_address: &str,
) {
    ip(&[
        "link", "add", left_link, "type", "veth", "peer", "name", right_link,
    ]);
    ip(&["link", "set", left_link, "netns", left]);
    ip(&["link", "set", right_link, "netns", right]);
    ip(&["-n", left, "link", "set", left_link, "up"]);
    ip(&["-n", right, "link", "set", right_link, "up"]);
    ip(&["-n", left, "addr", "add", left_address, "dev", left_link]);
    ip(&["-n", right, "addr", "add", right_address, "dev", right_link]);
}

fn traffic_with_listener(
    topology: &PeerTopology,
    address: &str,
    protocol: &str,
    port: u16,
) -> bool {
    traffic_with_listener_payload(topology, address, protocol, port, "x")
}

fn traffic_with_listener_payload(
    topology: &PeerTopology,
    address: &str,
    protocol: &str,
    port: u16,
    payload: &str,
) -> bool {
    let ready = evidence_root().join(format!("ready-{protocol}-{port}"));
    let mut listener = start_listener(&topology.server, address, protocol, port, &ready);
    wait_for_path(&ready);
    let success = send_traffic(&topology.client, address, protocol, port, payload);
    let _ = listener.0.kill();
    let _ = listener.0.wait();
    let _ = fs::remove_file(ready);
    success
}

fn routed_traffic(topology: &RoutedTopology, port: u16) -> bool {
    let ready = evidence_root().join(format!("ready-forward-{port}"));
    let mut listener = start_listener(&topology.sink, "203.0.113.2", "tcp", port, &ready);
    wait_for_path(&ready);
    let success = send_traffic(&topology.source, "203.0.113.2", "tcp", port, "x");
    let _ = listener.0.kill();
    let _ = listener.0.wait();
    let _ = fs::remove_file(ready);
    success
}

fn start_listener(
    namespace: &str,
    address: &str,
    protocol: &str,
    port: u16,
    ready: &Path,
) -> ChildGuard {
    let script = r#"
import socket, sys
address, protocol, port, ready = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
family = socket.AF_INET6 if ":" in address else socket.AF_INET
kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
s = socket.socket(family, kind)
s.settimeout(5)
s.bind((address, port))
if protocol == "tcp":
    s.listen(1)
open(ready, "w").write("ready")
if protocol == "tcp":
    c, _ = s.accept()
    c.recv(1)
    c.send(b"ok")
else:
    # The parent owns this listener and may make more than one exchange.
    s.settimeout(None)
    while True:
        data, peer = s.recvfrom(8)
        s.sendto(b"ok", peer)
"#;
    let child = Command::new(IP_BINARY_PATH)
        .args([
            "netns",
            "exec",
            namespace,
            PYTHON,
            "-c",
            script,
            address,
            protocol,
            &port.to_string(),
            ready.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();
    ChildGuard(child)
}

fn send_traffic(namespace: &str, address: &str, protocol: &str, port: u16, payload: &str) -> bool {
    let script = r#"
import socket, sys
address, protocol, port, payload = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
family = socket.AF_INET6 if ":" in address else socket.AF_INET
kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
s = socket.socket(family, kind)
s.settimeout(2)
s.connect((address, port))
s.send(payload.encode("ascii"))
assert s.recv(2) == b"ok"
"#;
    in_namespace_status(
        namespace,
        PYTHON,
        &["-c", script, address, protocol, &port.to_string(), payload],
    )
}

fn emit_sampled_udp_traffic(namespace: &str, address: &str, port: u16, count: u64) {
    let script = r#"
import socket, sys, time
address, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(count):
    s.sendto(b"x", (address, port))
    time.sleep(0.0125)
"#;
    assert!(in_namespace_status(
        namespace,
        PYTHON,
        &["-c", script, address, &port.to_string(), &count.to_string()],
    ));
}

fn start_nflog_worker(
    namespace: &str,
    mode: Mode,
    label: &str,
    expected: u64,
) -> (ChildGuard, PathBuf) {
    let root = evidence_root();
    let ready = root.join(format!("{label}.ready"));
    let output = root.join(format!("{label}.json"));
    let mode_string = match mode {
        Mode::Block => "block",
        Mode::Audit => "audit",
    };
    let child = Command::new(IP_BINARY_PATH)
        .args(["netns", "exec", namespace])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "nflog_worker_collects_bounded_findings",
            "--nocapture",
        ])
        .env("FENCE_NFLOG_WORKER", "1")
        .env("FENCE_NFLOG_MODE", mode_string)
        .env("FENCE_NFLOG_EXPECTED", expected.to_string())
        .env("FENCE_NFLOG_READY", &ready)
        .env("FENCE_NFLOG_OUTPUT", &output)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_path(&ready);
    (ChildGuard(child), output)
}

fn start_resident_service(
    namespace: &str,
    root: &Path,
    invocation: &str,
    inject_pre_ready_failure: bool,
) -> ServiceGuard {
    let unit = format!("fence-evidence-{invocation}.service");
    let mut command = Command::new("/usr/bin/systemd-run");
    command.args([
        "--quiet",
        "--collect",
        "--property=Type=exec",
        "--unit",
        &unit,
        "--setenv=FENCE_RESIDENT_WORKER=1",
        &format!("--setenv=FENCE_RESIDENT_UNIT={unit}"),
        &format!("--setenv=FENCE_RESIDENT_INVOCATION={invocation}"),
        &format!("--setenv=FENCE_RESIDENT_ROOT={}", root.display()),
    ]);
    if inject_pre_ready_failure {
        command.arg("--setenv=FENCE_RESIDENT_INJECT_PRE_READY_FAILURE=1");
    }
    command
        .arg(IP_BINARY_PATH)
        .args(["netns", "exec", namespace])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "resident_service_worker",
            "--nocapture",
        ]);
    must_succeed(command.output().unwrap());
    ServiceGuard { unit }
}

fn finish_nflog_worker(
    worker: &mut ChildGuard,
    output: &Path,
    forbidden_marker: Option<&str>,
) -> FindingCollection {
    let status = worker.0.wait().unwrap();
    let mut stdout = String::new();
    let mut stderr = String::new();
    worker
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    worker
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(
        status.success(),
        "NFLOG worker did not complete successfully"
    );
    if let Some(marker) = forbidden_marker {
        assert!(!stdout.contains(marker));
        assert!(!stderr.contains(marker));
    }
    let serialized_findings = fs::read(output).unwrap();
    if let Some(marker) = forbidden_marker {
        assert!(!String::from_utf8_lossy(&serialized_findings).contains(marker));
    }
    serde_json::from_slice(&serialized_findings).unwrap()
}

fn wait_for_path(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "expected path did not become ready"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_report_value(path: &Path, value: &str) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if fs::read_to_string(path).is_ok_and(|report| report.contains(value)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "resident report did not contain expected value"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn in_namespace(namespace: &str, program: &str, arguments: &[&str]) {
    assert!(in_namespace_status(namespace, program, arguments));
}

fn in_namespace_status(namespace: &str, program: &str, arguments: &[&str]) -> bool {
    let mut args = vec!["netns", "exec", namespace, program];
    args.extend_from_slice(arguments);
    run_output(IP_BINARY_PATH, &args).status.success()
}

fn run_output(program: &str, arguments: &[&str]) -> Output {
    Command::new(program).args(arguments).output().unwrap()
}

fn must_succeed(output: Output) {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
