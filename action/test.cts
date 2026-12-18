"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const {
  ACTION_RUNTIME_FILES,
  LOCAL_CONTROL_SCAN_ATTEMPTS,
  MAX_CRITICAL_FINDINGS,
  MAX_REPORT_BYTES,
  MAX_STRUCTURED_CRITICAL_CODES,
  MAX_STRUCTURED_REPORT_BYTES,
  actionMountRecordFromMountInfo,
  actionPathGuardIdentities,
  actionRuntimeDigest,
  actionRuntimeFileDigests,
  allowlistYamlSnippet,
  correlateFindingsToDns,
  defaultInlineConfig,
  findingAttributionDebugLines,
  launcherIntegrityDocument,
  materializationRejectionReasons,
  materializationRequestRejections,
  materializationWarning,
  materializationWarningLines,
  mountIdFromFdInfo,
  renderNetworkReport,
  nativeInputsFromEnvironment,
  readJsonBounded,
  registeredActionPathGuardPaths,
  resultsStorageWarnings,
  runtimePaths,
  summaryLines,
  validateBundle,
  validatedActionRuntimeSnapshot,
  validateActionPathGuardMount,
  validateIsolationState,
  validateInlineConfig,
  validateLauncherIntegrity,
  validateProtectedActionRuntime,
  validateReadOnlyActionMount,
  validateDnsCloud,
  validateDnsEvidence,
  validateReady,
  validateReport,
  validateResidentHealth,
  validateResidentUnitStatus,
} = require("./lib.cts");
const actionLog = require("./log.cts");
const { postFailureDiagnostic, publishPostEvidence, validatePostEvidence, settleResidentReport, verifyFinalEvidence } = require("./post.cts");
const {
  dnsStartupDiagnosticFromJournal,
  emitCapturedServiceDiagnostics,
  emitError,
  fenceErrorCodeFromJournal,
  hostedListenerRecovered,
  launchResidentService,
  localControlDiagnosticFromJournal,
  lockdownCommandDiagnosticFromJournal,
  provisionalCleanupPreservationReason,
  residentServiceArgs,
  resolverLayoutDiagnosticFromJournal,
  run,
  terminalServiceStatus,
} = require("./main.cts");

function residentHealth(overrides: Record<string, unknown> = {}, dockerDns = false, mode = "block"): Record<string, unknown> {
  return {
    status: "healthy",
    resident_pid: 4242,
    verification_sequence: 9,
    last_successful_verification_unix_milliseconds: Date.now() - 1_000,
    verification_interval_seconds: 5,
    workers: [
      ...(dockerDns ? [
        { name: "docker_tcp_dns", status: "running" },
        { name: "docker_udp_dns", status: "running" },
      ] : []),
      { name: "host_checks", status: "running" },
      { name: "host_tcp_dns", status: "running" },
      { name: "host_udp_dns", status: "running" },
      { name: "host_udp_forward_1", status: "running" },
      { name: "host_udp_forward_2", status: "running" },
      ...(mode === "block" ? [{ name: "hostname_refresh", status: "running" }] : []),
      { name: "process_attribution", status: "running" },
    ],
    ...overrides,
  };
}

function networkReportLines(currentReport: any, dnsEvidence: any = undefined): string[] {
  return renderNetworkReport(currentReport, dnsEvidence).lines;
}

function structuredReportLine(currentReport: any, dnsEvidence: any = undefined): string {
  return renderNetworkReport(currentReport, dnsEvidence).record;
}

const report = {
  runtime_evidence_schema_version: 5,
  cloud: "azure",
  status: "protected_host_block",
  mode: "block",
  allow_github_artifacts: false,
  hosted_egress_active: false,
  additional_unix_sockets: false,
  readiness_status: "ready",
  platform_profile_id: "github_hosted_workflow_bootstrap_v5",
  profile_realization_id: "github_hosted_workflow_bootstrap_dns_provenance_v5",
  network_verification_status: "verified",
  setup_status: "resident_protected",
  protection_available: true,
  sudo_status: "disabled_verified",
  container_status: "disabled_verified",
  policy_hash_schema_version: 9,
  policy_hash: "a".repeat(64),
  base_ruleset_hash: "b".repeat(64),
  ruleset_hash: "c".repeat(64),
  critical_findings: [],
  critical_findings_truncated: false,
  resident_health: residentHealth(),
};

const auditReport = {
  ...report,
  status: "protected_host_audit_observation",
  mode: "audit",
  readiness_status: "ready_observation_only",
  setup_status: "resident_observation_only",
  protection_available: false,
  sudo_status: "preserved_verified",
  container_status: "preserved_verified",
  resident_health: residentHealth({}, false, "audit"),
};

const githubArtifactCompatibilityLimitations = [
  "github_artifact_compatibility_explicitly_enabled",
  "runner_owned_workflow_processes_can_authorize_bounded_results_storage",
  "github_artifact_uploads_remain_an_intentional_data_egress_channel",
];

function rejectionReasons(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    invalid_response: 0,
    authorization_changed: 0,
    capacity: 0,
    queue_unavailable: 0,
    firewall_update_failed: 0,
    ...overrides,
  };
}

function dnsEvidenceFor(
  currentReport: any = report,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    runtime_evidence_schema_version: 5,
    cloud: currentReport.cloud,
    status: currentReport.status,
    mode: currentReport.mode,
    allow_github_artifacts: currentReport.allow_github_artifacts,
    hosted_egress_active: currentReport.hosted_egress_active,
    platform_profile_id: currentReport.platform_profile_id,
    profile_realization_id: currentReport.profile_realization_id,
    protection_available: currentReport.protection_available,
    routing_status: "active",
    host_dns_routing: "direct_client_to_root_resident_mediator",
    docker_dns_routing: currentReport.status === "protected_host_block"
      ? "not_configured_standard_block"
      : currentReport.resident_health.workers.some((worker: any) => worker.name === "docker_udp_dns")
      ? "local_root_resident_mediator"
      : "not_present",
    answer_attribution_status: "bounded_reportable_hostname_answers_only",
    proxy_policy_status: currentReport.mode === "audit"
      ? "audit_forwards_while_simulating_name_authorization"
      : "block_forwards_exact_roots_bounded_user_wildcard_names_actions_suffix_names_githubapp_suffix_names_results_storage_and_bounded_cname_descendants",
    hostname_policy: {
      exact: [],
      user_wildcards: [],
      allow_dynamic_githubapp_suffix: true,
      allow_github_artifacts: currentReport.allow_github_artifacts,
    },
    observations: [],
    observations_truncated: false,
    materialization_request_rejections: 0,
    materialization_rejection_reasons: rejectionReasons(),
    bounded_user_wildcard_authorizations: [],
    bounded_user_wildcard_authorizations_truncated: false,
    user_wildcard_request_rejections: 0,
    runner_authorized_results_storage: [],
    runner_authorized_results_storage_truncated: false,
    results_storage_authorization_count: 0,
    results_storage_attribution_failures: 0,
    results_storage_request_rejections: 0,
    resident_health: currentReport.resident_health,
    limitations: currentReport.allow_github_artifacts
      ? [...githubArtifactCompatibilityLimitations]
      : [],
    ...overrides,
  };
}

function githubArtifactReport(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    ...report,
    allow_github_artifacts: true,
    limitations: [...githubArtifactCompatibilityLimitations],
    ...overrides,
  };
}

function readinessFor(currentReport: any): Record<string, unknown> {
  return {
    runtime_evidence_schema_version: 5,
    cloud: currentReport.cloud,
    status: currentReport.readiness_status,
    mode: currentReport.mode,
    allow_github_artifacts: currentReport.allow_github_artifacts,
    hosted_egress_active: currentReport.hosted_egress_active,
    additional_unix_sockets: currentReport.additional_unix_sockets,
    platform_profile_id: currentReport.platform_profile_id,
    profile_realization_id: currentReport.profile_realization_id,
    policy_hash_schema_version: currentReport.policy_hash_schema_version,
    policy_hash: currentReport.policy_hash,
    base_ruleset_hash: currentReport.base_ruleset_hash,
    ruleset_hash: currentReport.ruleset_hash,
    protection_available: currentReport.protection_available,
    resident_health: currentReport.resident_health,
    limitations: currentReport.limitations ?? [],
  };
}

function writeRootOwnedTestReadiness(t: any, file: string, initialReport: any): void {
  fs.writeFileSync(file, JSON.stringify(readinessFor(initialReport)));
  fs.chmodSync(file, 0o644);
  // Rootless tests use the real file, open flags, mode, and bytes; simulate only the resident's UID.
  const { ino } = fs.statSync(file);
  const fstat = fs.fstatSync;
  t.mock.method(fs, "fstatSync", (fd: number) => {
    const stat = fstat(fd);
    if (stat.ino === ino) stat.uid = 0;
    return stat;
  });
}

function manifestFor(binary: string, overrides = {}): Record<string, unknown> {
  const digest = crypto.createHash("sha256").update(fs.readFileSync(binary)).digest("hex");
  return {
    schema_version: 4,
    repository: "openai/fence",
    release_tag: "v0.1.0-alpha.3",
    release_channel: "prerelease",
    release_url: "https://github.com/openai/fence/releases/tag/v0.1.0-alpha.3",
    source_commit: "a".repeat(40),
    source_ref: "refs/heads/main",
    artifact_name: "fence_v0.1.0-alpha.3_linux-amd64",
    signer_digest: "a".repeat(40),
    signer_workflow: "openai/fence/.github/workflows/release.yml",
    bundle_path: "action/bin/fence",
    artifact_sha256: digest,
    ...overrides,
  };
}

function captureStdout(callback: () => void): string {
  const originalWrite = process.stdout.write;
  let output = "";
  process.stdout.write = ((chunk: unknown) => {
    output += String(chunk);
    return true;
  }) as typeof process.stdout.write;
  try {
    callback();
  } finally {
    process.stdout.write = originalWrite;
  }
  return output;
}

function captureStderr(callback: () => void): string {
  const originalWrite = process.stderr.write;
  let output = "";
  process.stderr.write = ((chunk: unknown) => {
    output += String(chunk);
    return true;
  }) as typeof process.stderr.write;
  try {
    callback();
  } finally {
    process.stderr.write = originalWrite;
  }
  return output;
}

function parsedStructuredNetworkReport(currentReport: any, dnsEvidence: any = undefined): any {
  const line = structuredReportLine(currentReport, dnsEvidence);
  assert.match(line, /^FENCE_REPORT_JSON=/);
  assert.ok(Buffer.byteLength(line, "utf8") <= MAX_STRUCTURED_REPORT_BYTES);
  assert.equal(captureStdout(() => actionLog.structuredRecord(line)), `${line}\n`);
  return JSON.parse(line.slice("FENCE_REPORT_JSON=".length));
}

function captureResultsStorageWarnings(dnsEvidence: any): string {
  return captureStdout(() => {
    for (const warning of resultsStorageWarnings(dnsEvidence)) {
      actionLog.warning(warning);
    }
  });
}

test("validates explicit and zero-input inline configurations", () => {
  const parsed = validateInlineConfig('{"schema_version":1,"mode":"block","invocation_id":"action-test","allowlist":[]}');
  assert.equal(parsed.invocationId, "action-test");
  assert.equal(parsed.usingDefault, false);

  const defaultConfig = defaultInlineConfig({ GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" });
  assert.equal(
    defaultConfig,
    '{"schema_version":1,"mode":"block","invocation_id":"fence-12345-2","allowlist":[]}',
  );
  assert.deepEqual(validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }), {
    invocationId: "fence-12345-2",
    raw: defaultConfig,
    usingDefault: true,
  });
  assert.deepEqual(validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, "audit"), {
    invocationId: "fence-12345-2",
    raw: '{"schema_version":1,"mode":"audit","invocation_id":"fence-12345-2","allowlist":[]}',
    usingDefault: true,
  });
  assert.equal(
    defaultInlineConfig({ GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, "block"),
    defaultConfig,
  );
  assert.equal(
    defaultInlineConfig({ GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, "audit"),
    '{"schema_version":1,"mode":"audit","invocation_id":"fence-12345-2","allowlist":[]}',
  );
  assert.equal(
    defaultInlineConfig({ GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, {
      invocationId: "custom-run",
      mode: "block",
      containerPolicy: "unsafe_preserve",
      platformProfile: "github_hosted_workflow_bootstrap_v5",
      disableBroadGithubDomains: "true",
      allowlist: [
        "# comments are ignored",
        "www.example.com",
        "api.example.com:8443",
        "tcp://upload.example.com:9443",
        "udp://dns.example.com:53",
        "hostname mirror.example.com tcp 443",
        "*.Docker.IO",
        "tcp://*.docker.io:443",
        "*.Docker.IO:8443",
        "tcp://*.*.Docker.IO:443",
        "udp://*.*.Example.COM:53",
        "hostname *.Mirror.Example.COM tcp 443",
        "ip 192.0.2.10 tcp 443",
        "cidr 192.0.2.0/24 udp 123",
        "cidr 2001:db8::/64 tcp 443",
      ].join("\n"),
    }),
    JSON.stringify({
      schema_version: 1,
      mode: "block",
      invocation_id: "custom-run",
      allowlist: [
        { destination_type: "hostname", destination: "www.example.com", protocol: "tcp", port: 443 },
        { destination_type: "hostname", destination: "api.example.com", protocol: "tcp", port: 8443 },
        { destination_type: "hostname", destination: "upload.example.com", protocol: "tcp", port: 9443 },
        { destination_type: "hostname", destination: "dns.example.com", protocol: "udp", port: 53 },
        { destination_type: "hostname", destination: "mirror.example.com", protocol: "tcp", port: 443 },
        { destination_type: "hostname", destination: "*.docker.io", protocol: "tcp", port: 443 },
        { destination_type: "hostname", destination: "*.docker.io", protocol: "tcp", port: 8443 },
        { destination_type: "hostname", destination: "*.*.docker.io", protocol: "tcp", port: 443 },
        { destination_type: "hostname", destination: "*.*.example.com", protocol: "udp", port: 53 },
        { destination_type: "hostname", destination: "*.mirror.example.com", protocol: "tcp", port: 443 },
        { destination_type: "ip", destination: "192.0.2.10", protocol: "tcp", port: 443 },
        { destination_type: "cidr", destination: "192.0.2.0/24", protocol: "udp", port: 123 },
        { destination_type: "cidr", destination: "2001:db8::/64", protocol: "tcp", port: 443 },
      ],
      container_policy: "unsafe_preserve",
      platform_profile: "github_hosted_workflow_bootstrap_v5",
      disable_broad_github_domains: true,
    }),
  );
  assert.equal(
    defaultInlineConfig({ GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, {
      disableBroadGithubDomains: "false",
    }),
    defaultConfig,
  );
  const rawWildcardConfig = '{"schema_version":1,"mode":"block","invocation_id":"raw-wildcard","allowlist":[{"destination_type":"hostname","destination":"*.*.docker.io","protocol":"udp","port":53}]}';
  assert.equal(validateInlineConfig(rawWildcardConfig).raw, rawWildcardConfig);
  assert.throws(
    () => validateInlineConfig(
      '{"schema_version":1,"mode":"block","invocation_id":"action-test","allowlist":[]}',
      {},
      { mode: "audit" },
    ),
    /cannot be combined/,
  );
  for (const nativeInput of [
    { invocationId: "native-run" },
    { containerPolicy: "disable" },
    { platformProfile: "github_hosted_workflow_bootstrap_v5" },
    { disableBroadGithubDomains: "true" },
    { allowlist: "example.com" },
  ]) {
    assert.throws(
      () => validateInlineConfig(
        '{"schema_version":1,"mode":"block","invocation_id":"action-test","allowlist":[]}',
        {},
        nativeInput,
      ),
      /cannot be combined/,
    );
  }
  assert.throws(
    () => validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, "observe"),
    /mode input/,
  );
  assert.throws(
    () => validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, { mode: "audit", containerPolicy: "disable" }),
    /container_policy input cannot be used with audit mode/,
  );
  assert.throws(
    () => validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, { containerPolicy: "keep" }),
    /container_policy input/,
  );
  assert.throws(
    () => validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, { platformProfile: "none" }),
    /platform_profile input/,
  );
  assert.throws(
    () => validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, { disableBroadGithubDomains: "TRUE" }),
    /disable_broad_github_domains input/,
  );
  for (const allowlist of [
    "https://example.com:443",
    "*",
    "*.com",
    "*.*.com",
    "*.*.*.docker.io",
    "foo*.docker.io",
    "docker.*.io",
    "*.foo.*.io",
    "*..docker.io",
    "*.-docker.io",
    "*.docker-.io",
    "*.docker.io.",
    "*.döcker.io",
    "*.127.0.0.1",
    "2130706433",
    "127.1",
    "0X7f000001",
    "0177.0.0.1",
    "tcp://*.docker.io:443/",
    "tcp://*.docker.io:443/path",
    "tcp://user@*.docker.io:443",
    "tcp://*.docker.io:443?query=1",
    "tcp://*.docker.io:443#fragment",
    "tcp://%65xample.com:443",
    "tcp://döcker.io:443",
    `*.${"a".repeat(64)}.example.com`,
    `*.${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(63)}.com`,
    "example.com:notaport",
    "example.com:0",
    "192.0.2.10",
    "192.0.2.0/24",
    "hostname 192.0.2.10 tcp 443",
    "ip example.com tcp 443",
    "cidr 192.0.2.0/33 tcp 443",
    "cidr 192.0.2.1/24 tcp 443",
    "cidr 192.0.2.1/0 tcp 443",
    "cidr 2001:db8::1/64 tcp 443",
    "cidr 2001:db8::1/0 tcp 443",
    "cidr fe80::%en0/64 tcp 443",
    "hostname example.com icmp 443",
    "hostname example.com tcp 65536",
    "hostname example.com tcp 443 extra",
  ]) {
    assert.throws(
      () => validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, { allowlist }),
      /allowlist line 1/,
    );
  }
  assert.throws(() => validateInlineConfig("", {}), /GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT/);
  assert.throws(
    () => validateInlineConfig("", { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" }, { invocationId: "Action_Test" }),
    /invocation_id input/,
  );
  for (const invocationId of ["Action_Test", "action--test"]) {
    assert.throws(
      () => validateInlineConfig(JSON.stringify({
        schema_version: 1,
        mode: "block",
        invocation_id: invocationId,
        allowlist: [],
      })),
      /slug grammar/,
    );
  }
  assert.throws(() => validateInlineConfig("[]"), /JSON object/);
  assert.throws(
    () => validateInlineConfig(JSON.stringify({ invocation_id: "x", padding: "x".repeat(256 * 1024) })),
    /256 KiB/,
  );
});

test("hosted isolation has no configuration switch", () => {
  const environment = { GITHUB_RUN_ID: "123", GITHUB_RUN_ATTEMPT: "1" };
  for (const mode of ["block", "audit"]) {
    const config = defaultInlineConfig(environment, { mode });
    for (const value of [true, false]) {
      const inputs = nativeInputsFromEnvironment({ INPUT_MODE: mode, INPUT_ALLOW_HOSTED_EGRESS: String(value) });
      assert.equal(defaultInlineConfig(environment, inputs), config);
      assert.throws(() => validateInlineConfig(JSON.stringify({
        ...JSON.parse(config), allow_hosted_egress: value,
      })), /only recognized fields/);
    }
  }
});

test("requires an explicit block-mode opt-in for bounded GitHub artifact uploads", () => {
  const environment = { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" };
  const strictConfig = defaultInlineConfig(environment);

  assert.equal(
    defaultInlineConfig(environment, { allowGithubArtifacts: "false" }),
    strictConfig,
  );
  assert.equal(
    defaultInlineConfig(environment, { allowGithubArtifacts: "  false  " }),
    strictConfig,
  );
  assert.deepEqual(
    JSON.parse(defaultInlineConfig(environment, { allowGithubArtifacts: "true" })),
    {
      schema_version: 1,
      mode: "block",
      invocation_id: "fence-12345-2",
      allowlist: [],
      allow_github_artifacts: true,
    },
  );
  assert.equal(
    nativeInputsFromEnvironment({ INPUT_ALLOW_GITHUB_ARTIFACTS: "true" })
      .allowGithubArtifacts,
    "true",
  );

  for (const value of ["TRUE", "False", "1", "yes", "enabled", true, 1]) {
    assert.throws(
      () => defaultInlineConfig(environment, { allowGithubArtifacts: value }),
      /allow_github_artifacts input must be (?:either true or false|a string)/,
    );
  }
  assert.throws(
    () => defaultInlineConfig(environment, {
      mode: "audit",
      allowGithubArtifacts: "true",
    }),
    /allow_github_artifacts input can only be used with block mode/,
  );

  const rawBlockConfig = JSON.stringify({
    schema_version: 1,
    mode: "block",
    invocation_id: "artifact-config",
    allowlist: [],
    allow_github_artifacts: true,
  });
  assert.equal(validateInlineConfig(rawBlockConfig).raw, rawBlockConfig);
  for (const value of ["true", "false"]) {
    assert.throws(
      () => validateInlineConfig(rawBlockConfig, {}, { allowGithubArtifacts: value }),
      /allow_github_artifacts input cannot be combined with config input/,
    );
  }
  assert.throws(
    () => validateInlineConfig(JSON.stringify({
      schema_version: 1,
      mode: "audit",
      invocation_id: "artifact-config",
      allowlist: [],
      allow_github_artifacts: true,
    })),
    /allow_github_artifacts can only be used with block mode/,
  );
  for (const value of ["true", 1, null]) {
    assert.throws(
      () => validateInlineConfig(JSON.stringify({
        schema_version: 1,
        mode: "block",
        invocation_id: "artifact-config",
        allowlist: [],
        allow_github_artifacts: value,
      })),
      /config allow_github_artifacts must be a boolean/,
    );
  }
});

test("normalizes canonical IPv4 and IPv6 allowlist networks", () => {
  for (const [input, expected] of [
    ["0.0.0.0/0", "0.0.0.0/0"],
    ["192.0.2.10/32", "192.0.2.10/32"],
    ["192.0.2.0/024", "192.0.2.0/24"],
    ["::/0", "::/0"],
    ["2001:0DB8:0000::/064", "2001:db8::/64"],
    ["2001:db8::1/128", "2001:db8::1/128"],
    ["::192.0.2.0/120", "::c000:200/120"],
    ["::c000:200/120", "::c000:200/120"],
    ["::ffff:192.0.2.0/120", "::ffff:192.0.2.0/120"],
    ["::ffff:c000:200/120", "::ffff:192.0.2.0/120"],
  ]) {
    const config = JSON.parse(defaultInlineConfig(
      { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" },
      { allowlist: `cidr ${input} tcp 443` },
    ));
    assert.equal(config.allowlist[0].destination, expected);
  }
});

test("canonicalizes literal IP addresses using the Rust agent's policy identity", () => {
  const environment = { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" };
  for (const [input, expected] of [
    ["192.0.2.10", "192.0.2.10"],
    ["2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"],
    ["2001:db8::1", "2001:db8::1"],
    ["::192.0.2.1", "::c000:201"],
    ["::c000:201", "::c000:201"],
    ["::ffff:192.0.2.1", "::ffff:192.0.2.1"],
    ["::FFFF:C000:0201", "::ffff:192.0.2.1"],
  ]) {
    const config = JSON.parse(defaultInlineConfig(environment, {
      allowlist: `ip ${input} tcp 443`,
    }));
    assert.equal(config.allowlist[0].destination, expected);
  }

  for (const scoped of ["fe80::1%eth0", "fe80::1%3"]) {
    assert.throws(
      () => defaultInlineConfig(environment, { allowlist: `ip ${scoped} tcp 443` }),
      /allowlist line 1: allowlist ip entries must be valid literal IP addresses/,
    );
  }
});

test("limits native allowlists to 64 unique canonical destinations", () => {
  const environment = { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" };
  const hostnames = Array.from({ length: 65 }, (_, index) => `host-${index}.example.com`);
  const allowlistLength = (lines: string[]): number => JSON.parse(
    defaultInlineConfig(environment, { allowlist: lines.join("\n") }),
  ).allowlist.length;

  assert.equal(allowlistLength(hostnames.slice(0, 64)), 64);
  assert.throws(
    () => allowlistLength(hostnames),
    /allowlist line 65: allowlist input must contain no more than 64 unique entries/,
  );
  assert.equal(allowlistLength([...hostnames.slice(0, 64), hostnames[0]]), 64);
  assert.equal(allowlistLength([
    ...hostnames.slice(0, 63),
    "EXAMPLE.COM",
    "hostname example.com tcp 443",
  ]), 64);
  assert.equal(allowlistLength([
    ...hostnames.slice(0, 63),
    "cidr 192.0.2.0/024 tcp 443",
    "cidr 192.0.2.0/24 tcp 443",
  ]), 64);
  assert.equal(allowlistLength([
    ...hostnames.slice(0, 63),
    "ip 2001:0DB8:0000:0000:0000:0000:0000:0001 tcp 443",
    "ip 2001:db8::1 tcp 443",
  ]), 64);
  assert.equal(allowlistLength([
    ...hostnames.slice(0, 63),
    "ip ::192.0.2.1 tcp 443",
    "ip ::c000:201 tcp 443",
  ]), 64);
  assert.equal(allowlistLength([
    ...hostnames.slice(0, 63),
    "ip ::ffff:c000:201 tcp 443",
    "ip ::ffff:192.0.2.1 tcp 443",
  ]), 64);
  assert.equal(allowlistLength([
    ...hostnames.slice(0, 64),
    "# comments do not consume allowlist entries",
    "",
    "   ",
  ]), 64);
  assert.throws(
    () => allowlistLength([
      ...hostnames.slice(0, 63),
      "hostname protocols.example.com tcp 443",
      "hostname protocols.example.com udp 443",
    ]),
    /allowlist line 65: allowlist input must contain no more than 64 unique entries/,
  );
  assert.throws(
    () => allowlistLength([
      ...hostnames.slice(0, 63),
      "hostname ports.example.com tcp 443",
      "hostname ports.example.com tcp 8443",
    ]),
    /allowlist line 65: allowlist input must contain no more than 64 unique entries/,
  );
});

test("rejects runner-authorized results storage before privileged setup", () => {
  const environment = { GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "2" };
  for (const allowlist of [
    "productionresultssa8.blob.core.windows.net",
    "hostname ProductionResultsSA8.Blob.Core.Windows.Net tcp 443",
    "tcp://productionresultssa8.blob.core.windows.net:443",
  ]) {
    assert.throws(
      () => defaultInlineConfig(environment, { allowlist }),
      /allowlist line 1: allowlist hostname entries must not target runner-authorized GitHub results storage/,
    );
  }

  assert.throws(
    () => validateInlineConfig(JSON.stringify({
      schema_version: 1,
      mode: "block",
      invocation_id: "restricted-storage",
      allowlist: [{
        destination_type: "hostname",
        destination: "ProductionResultsSA8.Blob.Core.Windows.Net",
        protocol: "tcp",
        port: 443,
      }],
    })),
    /runner-authorized GitHub results storage/,
  );

  for (const hostname of [
    "productionresultssa19.blob.core.windows.net",
    "productionresultssa13.blob.core.windows.net",
    "productionresultssa9.blob.core.windows.net",
    "productionresultssa15.blob.core.windows.net",
    "productionresultssa17.blob.core.windows.net",
    "productionresultssa100000.blob.core.windows.net",
    "*.blob.core.windows.net",
  ]) {
    const config = JSON.parse(defaultInlineConfig(environment, { allowlist: hostname }));
    assert.equal(config.allowlist[0].destination, hostname);
  }
});

test("validates advanced JSON against the complete Rust configuration contract", () => {
  const base: Record<string, unknown> = {
    schema_version: 1,
    mode: "block",
    invocation_id: "strict-config",
    allowlist: [],
  };

  for (const field of ["schema_version", "mode", "invocation_id", "allowlist"]) {
    const incomplete = { ...base };
    delete incomplete[field];
    assert.throws(
      () => validateInlineConfig(JSON.stringify(incomplete)),
      new RegExp(`missing required field: ${field}`),
    );
  }

  for (const [configuration, expected] of [
    [{ ...base, unexpected: true }, /only recognized fields/],
    [{ ...base, schema_version: 0 }, /schema_version/],
    [{ ...base, schema_version: "1" }, /schema_version/],
    [{ ...base, mode: "observe" }, /mode must be block or audit/],
    [{ ...base, mode: null }, /mode must be block or audit/],
    [{ ...base, platform_profile: "unsupported" }, /platform_profile/],
    [{ ...base, platform_profile: false }, /platform_profile/],
    [{ ...base, container_policy: "preserve" }, /container_policy/],
    [{ ...base, container_policy: false }, /container_policy/],
    [{ ...base, mode: "audit", container_policy: "disable" }, /container_policy cannot be used with audit mode/],
    [{ ...base, disable_broad_github_domains: null }, /disable_broad_github_domains must be a boolean/],
    [{ ...base, disable_broad_github_domains: "false" }, /disable_broad_github_domains must be a boolean/],
    [{ ...base, allow_github_artifacts: null }, /allow_github_artifacts must be a boolean/],
    [{ ...base, allow_github_artifacts: "false" }, /allow_github_artifacts must be a boolean/],
    [{ ...base, mode: "audit", allow_github_artifacts: true }, /allow_github_artifacts can only be used with block mode/],
    [{ ...base, allowlist: null }, /allowlist must be an array/],
    [{ ...base, allowlist: {} }, /allowlist must be an array/],
  ] as [Record<string, unknown>, RegExp][]) {
    assert.throws(() => validateInlineConfig(JSON.stringify(configuration)), expected);
  }

  for (const optional of [
    { platform_profile: null },
    { platform_profile: "github_hosted_workflow_bootstrap_v5" },
    { container_policy: null },
    { container_policy: "disable" },
    { container_policy: "unsafe_preserve" },
    { disable_broad_github_domains: false },
    { allow_github_artifacts: false },
  ]) {
    const raw = JSON.stringify({ ...base, ...optional });
    assert.equal(validateInlineConfig(raw).raw, raw);
  }

  const rawAudit = JSON.stringify({
    ...base,
    mode: "audit",
    platform_profile: null,
    container_policy: null,
  });
  assert.equal(validateInlineConfig(rawAudit).raw, rawAudit);

  const original = ' { "schema_version" : 1, "mode" : "block", "invocation_id" : "strict-config", "allowlist" : [] } ';
  assert.equal(validateInlineConfig(original).raw, original);
});

test("rejects duplicate JSON fields and noncanonical integer tokens", () => {
  for (const raw of [
    '{"schema_version":1,"mode":"block","mode":"audit","invocation_id":"strict-config","allowlist":[]}',
    '{"schema_version":1,"mode":"block","m\\u006fde":"audit","invocation_id":"strict-config","allowlist":[]}',
    '{"schema_version":1,"mode":"block","invocation_id":"strict-config","allowlist":[{"destination_type":"hostname","destination":"example.com","protocol":"tcp","port":443,"port":8443}]}',
    '{"schema_version":1,"mode":"block","invocation_id":"strict-config","allowlist":[{"destination_type":"hostname","destination":"example.com","protocol":"tcp","port":443,"p\\u006frt":8443}]}',
  ]) {
    assert.throws(() => validateInlineConfig(raw), /must not contain duplicate fields/);
  }

  for (const value of ["1.0", "1e0", "1E+0", "-0", "18446744073709551616"]) {
    const raw = `{"schema_version":${value},"mode":"block","invocation_id":"strict-config","allowlist":[]}`;
    assert.throws(() => validateInlineConfig(raw), /unsigned 64-bit JSON integers/);
  }

  for (const value of ["443.0", "443e0", "-0", "18446744073709551616"]) {
    const raw = `{"schema_version":1,"mode":"block","invocation_id":"strict-config","allowlist":[{"destination_type":"hostname","destination":"example.com","protocol":"tcp","port":${value}}]}`;
    assert.throws(() => validateInlineConfig(raw), /unsigned 64-bit JSON integers/);
  }

  const nested = `${"[".repeat(127)}0${"]".repeat(127)}`;
  const tooDeep = `{"schema_version":1,"mode":"block","invocation_id":"strict-config","allowlist":[],"unexpected":${nested}}`;
  assert.throws(() => validateInlineConfig(tooDeep), /supported nesting limit/);
});

test("validates every advanced allowlist field before privileged setup", () => {
  const base = {
    schema_version: 1,
    mode: "block",
    invocation_id: "strict-config",
  };
  const allowance: Record<string, unknown> = {
    destination_type: "hostname",
    destination: "example.com",
    protocol: "tcp",
    port: 443,
  };

  for (const field of ["destination_type", "destination", "protocol", "port"]) {
    const incomplete = { ...allowance };
    delete incomplete[field];
    assert.throws(
      () => validateInlineConfig(JSON.stringify({ ...base, allowlist: [incomplete] })),
      new RegExp(`missing required field: ${field}`),
    );
  }

  for (const [entry, expected] of [
    [null, /entry 1 must be an object/],
    [[], /entry 1 must be an object/],
    [{ ...allowance, unexpected: true }, /entry 1 contains an unrecognized field/],
    [{ ...allowance, destination_type: "domain" }, /declare hostname, ip, or cidr/],
    [{ ...allowance, destination: 123 }, /destination must be a string/],
    [{ ...allowance, destination: "*.com" }, /bounded wildcard patterns/],
    [{ ...allowance, destination_type: "ip", destination: "example.com" }, /valid literal IP addresses/],
    [{ ...allowance, destination_type: "ip", destination: "fe80::1%eth0" }, /valid literal IP addresses/],
    [{ ...allowance, destination_type: "cidr", destination: "192.0.2.1/24" }, /canonical IP network without host bits/],
    [{ ...allowance, destination_type: "cidr", destination: "192.0.2.0/+24" }, /literal IP network and prefix length/],
    [{ ...allowance, protocol: "icmp" }, /protocol must be tcp or udp/],
    [{ ...allowance, port: 0 }, /port must be between 1 and 65535/],
    [{ ...allowance, port: 65536 }, /port must be between 1 and 65535/],
    [{ ...allowance, port: "443" }, /port must be between 1 and 65535/],
  ] as [unknown, RegExp][]) {
    const raw = JSON.stringify({ ...base, allowlist: [entry] });
    assert.throws(() => validateInlineConfig(raw), expected);
  }
});

test("limits advanced JSON to 64 physically declared allowlist entries", () => {
  const allowance = {
    destination_type: "hostname",
    destination: "example.com",
    protocol: "tcp",
    port: 443,
  };
  const configuration = (count: number): string => JSON.stringify({
    schema_version: 1,
    mode: "block",
    invocation_id: "raw-allowlist-limit",
    allowlist: Array.from({ length: count }, () => allowance),
  });

  const exactly64 = configuration(64);
  assert.equal(validateInlineConfig(exactly64).raw, exactly64);
  assert.throws(
    () => validateInlineConfig(configuration(65)),
    /config allowlist must contain no more than 64 entries/,
  );
});

test("formats concise setup and ready logs without raw evidence fields", () => {
  const details = actionLog.configLogDetails(
    JSON.stringify({
      schema_version: 1,
      mode: "block",
      invocation_id: "fence-12345-1",
      allowlist: [
        { destination_type: "hostname", destination: "api.example.com", protocol: "tcp", port: 443 },
      ],
    }),
    true,
  );
  assert.equal(details.mode, "block");
  assert.equal(details.source, "native inputs");
  assert.equal(details.containerPolicy, "disable");
  assert.equal(details.platformProfile, "github_hosted_workflow_bootstrap_v5");
  assert.equal(details.disableBroadGithubDomains, false);
  assert.equal(details.allowGithubArtifacts, false);
  assert.equal(details.allowlistCount, 1);
  assert.deepEqual(details.allowlistDestinations, ["hostname:api.example.com:tcp:443"]);

  const lines = actionLog.setupLines({ release_tag: "v0.1.6" }, details).join("\n");
  assert.match(lines, /🛡️ Fence v0\.1\.6/);
  assert.match(lines, /🔒 Mode: block/);
  assert.match(lines, /🌐 Policy: GitHub workflow traffic \+ 1 allowlist entry/);
  assert.doesNotMatch(lines, /GitHub artifact uploads/);
  assert.doesNotMatch(lines, /policy_hash/);
  assert.doesNotMatch(lines, /runtime_evidence_schema_version/);

  assert.equal(
    captureStdout(() => actionLog.ready(report, { NO_COLOR: "1" })),
    "✅ Fence ready: network restrictions active; passwordless sudo and Docker/container access locked down\n",
  );
});

test("discloses opted-in GitHub artifact egress in setup logs", () => {
  const details = actionLog.configLogDetails(
    JSON.stringify({
      schema_version: 1,
      mode: "block",
      invocation_id: "fence-12345-1",
      allowlist: [],
      allow_github_artifacts: true,
    }),
    true,
  );

  assert.equal(details.allowGithubArtifacts, true);
  const lines = actionLog.setupLines({ release_tag: "v0.8.9" }, details).join("\n");
  assert.match(lines, /🔒 Mode: block/);
  assert.match(lines, /⚠️ GitHub artifact uploads: enabled/);
  assert.match(lines, /artifacts can send data outside the job/);
  assert.doesNotMatch(lines, /sig=|token=|https:\/\//i);
});

test("formats audit and degraded log wording accurately", () => {
  const auditDetails = actionLog.configLogDetails(
    '{"schema_version":1,"mode":"audit","invocation_id":"fence-12345-1","allowlist":[]}',
    true,
  );
  assert.equal(actionLog.setupLines({ release_tag: "v0.1.6" }, auditDetails).join("\n"), [
    "🛡️ Fence v0.1.6",
    "👀 Mode: audit",
    "🌐 Policy: observing GitHub workflow traffic + 0 allowlist entries",
  ].join("\n"));

  assert.equal(
    captureStdout(() => actionLog.ready(auditReport, { NO_COLOR: "1" })),
    "✅ Fence ready: audit mode is observing traffic, not blocking it\n",
  );
  assert.equal(
    actionLog.postEvidenceLine(auditReport),
    "👀 Audit complete; see the Fence report for network activity and allowlist suggestions",
  );

  const degraded = {
    ...report,
    status: "protected_host_block_degraded",
    readiness_status: "ready_degraded",
    setup_status: "resident_degraded",
    protection_available: false,
    container_status: "preserved_unsafe",
  };
  assert.equal(
    captureStdout(() => actionLog.ready(degraded)),
    "::warning::⚠️ Fence ready: network rules installed; passwordless sudo disabled; later steps can use Docker to bypass Fence\n",
  );
  assert.equal(
    actionLog.postEvidenceLine(degraded),
    "⚠️ Docker was kept available; later steps could use it to gain root access and bypass Fence",
  );
});

test("emits colored logs, respects NO_COLOR, and gates debug output", () => {
  const colored = captureStdout(() => actionLog.success("✅ Fence evidence verified", {}));
  assert.match(colored, /\u001b\[32m✅ Fence evidence verified\u001b\[0m/);

  const plain = captureStdout(() => actionLog.success("✅ Fence evidence verified", { NO_COLOR: "1" }));
  assert.equal(plain, "✅ Fence evidence verified\n");

  assert.equal(captureStdout(() => actionLog.debug("hidden", {})), "");
  assert.match(
    captureStdout(() => actionLog.debug("visible", { RUNNER_DEBUG: "1" })),
    /^::debug::visible\n$/,
  );
  assert.match(
    captureStdout(() => actionLog.debug("visible", { ACTIONS_STEP_DEBUG: "true" })),
    /^::debug::visible\n$/,
  );
});

test("escapes workflow commands and bounds debug diagnostics", () => {
  assert.equal(actionLog.workflowEscape("line one\nline two\r100%"), "line one line two 100%25");

  const debug = captureStdout(() => actionLog.debugGroup(
    "Fence debug: setup",
    [
      "normal line",
      "::warning::injection",
      "x".repeat(5000),
    ],
    { RUNNER_DEBUG: "1" },
  ));
  assert.match(debug, /^::group::Fence debug: setup\n/);
  assert.match(debug, /normal line/);
  assert.match(debug, /_::warning::injection/);
  assert.match(debug, /\.\.\.\[truncated\]/);
  assert.match(debug, /::endgroup::\n$/);

  assert.equal(
    captureStdout(() => actionLog.debugGroup("Fence debug: setup", ["hidden"], {})),
    "",
  );
});

test("emits bounded warning and error workflow commands", () => {
  assert.equal(
    captureStdout(() => actionLog.warning("Fence warning\n100%")),
    "::warning::Fence warning 100%25\n",
  );
  assert.equal(
    captureStderr(() => actionLog.error("Fence setup failed\n100%")),
    "::error::Fence setup failed 100%25\n",
  );
});

test("writes canonical structured reports without the ordinary log truncation", () => {
  const record = {
    schema_version: 1,
    message: "🔒".repeat(700),
  };
  const line = `FENCE_REPORT_JSON=${JSON.stringify(record)}`;

  assert.ok(Buffer.byteLength(line, "utf8") > 2048);
  assert.ok(Buffer.byteLength(line, "utf8") <= MAX_STRUCTURED_REPORT_BYTES);
  const output = captureStdout(() => actionLog.structuredRecord(line));
  assert.equal(output, `${line}\n`);
  assert.deepEqual(JSON.parse(output.slice("FENCE_REPORT_JSON=".length)), record);
  assert.doesNotMatch(output, /\.\.\.\[truncated\]/);
});

test("accepts the exact structured-report byte limit and rejects a larger record", () => {
  const prefix = "FENCE_REPORT_JSON=";
  const empty = `${prefix}${JSON.stringify({ schema_version: 1, padding: "" })}`;
  const padding = "x".repeat(MAX_STRUCTURED_REPORT_BYTES - Buffer.byteLength(empty, "utf8"));
  const exact = `${prefix}${JSON.stringify({ schema_version: 1, padding })}`;

  assert.equal(Buffer.byteLength(exact, "utf8"), MAX_STRUCTURED_REPORT_BYTES);
  assert.equal(captureStdout(() => actionLog.structuredRecord(exact)), `${exact}\n`);

  const oversized = `${prefix}${JSON.stringify({ schema_version: 1, padding: `${padding}x` })}`;
  const output = captureStdout(() => {
    assert.throws(() => actionLog.structuredRecord(oversized), /16 KiB limit/);
  });
  assert.equal(output, "");
});

test("rejects malformed and injectable structured report records without emitting them", () => {
  const prefix = "FENCE_REPORT_JSON=";
  const valid = `${prefix}${JSON.stringify({ schema_version: 1 })}`;
  const invalidRecords: [unknown, RegExp][] = [
    [undefined, /must start with/],
    [null, /must start with/],
    [{ schema_version: 1 }, /must start with/],
    ["::warning::forged report", /must start with/],
    ["PREFIX_FENCE_REPORT_JSON={\"schema_version\":1}", /must start with/],
    [`${prefix}`, /valid JSON/],
    [`${prefix}{`, /valid JSON/],
    [`${prefix}null`, /canonical schema-version-1 JSON/],
    [`${prefix}[]`, /canonical schema-version-1 JSON/],
    [`${prefix}${JSON.stringify({ schema_version: 2 })}`, /canonical schema-version-1 JSON/],
    [`${prefix}{"schema_version":1,"schema_version":1}`, /canonical schema-version-1 JSON/],
    [`${prefix}{ "schema_version": 1 }`, /canonical schema-version-1 JSON/],
    [`${valid}\n::error::injected`, /single line without control characters/],
    [`${valid}\r::warning::injected`, /single line without control characters/],
    [`${valid}\u0000`, /single line without control characters/],
    [`${valid}\u001b`, /single line without control characters/],
    [`${valid}\u007f`, /single line without control characters/],
    [`${valid}\u0085`, /single line without control characters/],
    [`${valid}\u2028`, /single line without control characters/],
    [`${valid}\u2029`, /single line without control characters/],
  ];

  for (const [record, expectedError] of invalidRecords) {
    const output = captureStdout(() => {
      assert.throws(() => actionLog.structuredRecord(record), expectedError);
    });
    assert.equal(output, "");
  }
});

test("recognizes terminal service state and only bounded structured Fence error codes", () => {
  assert.equal(
    terminalServiceStatus([
      "LoadState=loaded",
      "ActiveState=failed",
      "SubState=failed",
      "Result=exit-code",
      "ExecMainCode=exited",
      "ExecMainStatus=1",
      "MainPID=0",
    ].join("\n")),
    "LoadState=loaded; ActiveState=failed; SubState=failed; Result=exit-code; ExecMainCode=exited; ExecMainStatus=1; MainPID=0",
  );
  assert.equal(
    terminalServiceStatus("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4242\n"),
    undefined,
  );
  assert.equal(
    terminalServiceStatus("LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n"),
    "LoadState=not-found; ActiveState=inactive; SubState=dead; MainPID=0",
  );

  const structuredFailure = JSON.stringify({
    schema_version: 1,
    command: "run",
    status: "error",
    fence_version: "0.6.2",
    error: {
      code: "invalid_platform_profile",
      message: "protected lifecycle setup failed",
    },
  });
  assert.equal(
    fenceErrorCodeFromJournal(`systemd service message\n${structuredFailure}\n`),
    "invalid_platform_profile",
  );
  for (const invalid of [
    JSON.stringify({ schema_version: 1, command: "run", status: "success", error: { code: "unsafe" } }),
    JSON.stringify({ schema_version: 1, command: "other", status: "error", error: { code: "unsafe" } }),
    JSON.stringify({ schema_version: 1, command: "run", status: "error", error: { code: "INVALID" } }),
    `{${"x".repeat(4096)}}`,
    "not JSON",
  ]) {
    assert.equal(fenceErrorCodeFromJournal(invalid), undefined);
  }
});

test("failed launches permit cleanup only for a stopped resident with no readiness or DNS ownership marker", () => {
  const stopped = { error: false, status: 0, stdout: "ActiveState=failed\nSubState=failed\nMainPID=0\n" };
  const absent = () => undefined;
  assert.equal(provisionalCleanupPreservationReason(stopped, absent), undefined);

  // An incomplete or unreadable observation must not race marker publication.
  for (const status of [
    { ...stopped, error: true },
    { ...stopped, status: 1 },
    { ...stopped, stdout: stopped.stdout.replace("MainPID=0", "MainPID=4321") },
    { ...stopped, stdout: "ActiveState=active\nSubState=running\nMainPID=4321\n" },
    { ...stopped, stdout: "ActiveState=inactive\n" },
  ]) {
    assert.match(provisionalCleanupPreservationReason(status, () => {
      throw new Error("must establish the resident stopped before looking for readiness");
    }), /resident may still be running/);
  }

  const rootFile = { uid: 0, mode: 0o644, isFile: () => true };
  assert.match(provisionalCleanupPreservationReason(stopped, () => rootFile), /root-owned readiness marker/);
  assert.match(provisionalCleanupPreservationReason(stopped,
    (name: string) => name === "dns-routing-owned" ? rootFile : undefined), /provisional DNS or host-control rollback may be incomplete/);
  for (const untrusted of [
    () => ({ ...rootFile, uid: 1000 }),
    () => ({ ...rootFile, mode: 0o666 }),
    () => ({ ...rootFile, isFile: () => false }),
    () => { throw new Error("unable to inspect readiness"); },
  ]) {
    assert.match(provisionalCleanupPreservationReason(stopped, untrusted), /could not be safely determined/);
  }
});

test("an execution denial or unavailable preflight prevents any launch or journal query", (t: any) => {
  const paths = runtimePaths("action-denied");
  const spawn = t.mock.method(require("node:child_process"), "spawnSync", () => {});
  for (const [code, expected] of [
    ["EACCES", "protected agent execution denied"],
    ["ENOENT", "protected agent execution check unavailable"],
  ]) {
    const access = t.mock.method(fs, "accessSync", () => {
      throw Object.assign(new Error("private_fixture_value"), { code });
    });
    const error = captureStderr(() => assert.throws(() => launchResidentService(paths), (failure: unknown) => {
      emitError(failure, paths.unit);
      return true;
    }));
    assert.deepEqual(access.mock.calls[0].arguments, ["/fence-launcher/bin/fence", fs.constants.X_OK]);
    assert.ok(error.includes(`${expected}. No resident launch was attempted.`));
    assert.doesNotMatch(error, /private_fixture_value/);
    access.mock.restore();
  }
  assert.equal(spawn.mock.callCount(), 0);
});

test("an unconfirmed launch does not read or report a previous failure from the same unit", (t: any) => {
  const paths = runtimePaths("action-previously-failed");
  const previous = { schema_version: 1, command: "run", status: "error", error: { code: "dns_block_prehydration_failed" } };
  const calls: string[] = [];
  t.mock.method(fs, "accessSync", () => {});
  t.mock.method(require("node:child_process"), "spawnSync", (executable: string) => {
    calls.push(executable);
    if (executable === "/usr/bin/journalctl") return { status: 0, stdout: JSON.stringify(previous) };
    if (executable === "/usr/bin/systemctl") return { status: 0, stdout: "ActiveState=failed\nSubState=failed\nMainPID=0" };
    return { status: 1, stderr: "unit already exists: private_fixture_value" };
  });

  let error = "";
  const output = captureStdout(() => {
    error = captureStderr(() => assert.throws(() => launchResidentService(paths), (failure: unknown) => {
      emitError(failure, paths.unit);
      return true;
    }));
  });
  assert.deepEqual(calls, ["/usr/bin/sudo"], "a failed launch cannot identify a journal belonging to this attempt");
  assert.match(error, /^::error::Fence setup failed: could not confirm whether the resident started/);
  assert.doesNotMatch(error + output, /private_fixture_value|dns_block_prehydration_failed|Fence resident error code/);
});

test("setup puts the reported reason and safe next step in the error, without raw service output", () => {
  const sensitive = "private_fixture_value\n::error::injected";
  const status = {
    status: 0, error: false,
    stdout: `LoadState=loaded\nActiveState=failed\nResult=${sensitive}\nEnvironment=${sensitive}`,
  };
  const journal = {
    status: 0, error: false,
    stdout: [
      `arbitrary journal text ${sensitive}`,
      JSON.stringify({ schema_version: 1, command: "run", status: "error", error: { code: "dns_proxy_bind_failed", message: sensitive } }),
      JSON.stringify({ fence_dns_startup: { listener: "host", protocol: "udp", operation: "bind", reason: "address_in_use", detail: sensitive } }),
      JSON.stringify({ fence_resolver_layout: { reason: "target_changed", path: sensitive } }),
    ].join("\n"),
  };
  const previousDebug = process.env.RUNNER_DEBUG;
  process.env.RUNNER_DEBUG = "1";
  try {
    let error = "";
    const output = captureStdout(() => {
      error = captureStderr(() => emitCapturedServiceDiagnostics("fence-example.service", status, journal));
    });
    assert.match(error, /^::error::Fence could not verify readiness: a required DNS listener could not start/);
    assert.match(error, /host UDP bind: address already in use/);
    assert.match(error, /dns_proxy_bind_failed.*Keep this job failed.*runner compatibility issues/);
    assert.match(output, /Fence service state for fence-example\.service: LoadState=loaded; ActiveState=failed/);
    assert.match(output, /Fence debug: service diagnostics/);
    assert.match(output, /Fence resident error code: dns_proxy_bind_failed/);
    assert.doesNotMatch(error + output, /private_fixture_value|injected|target changed|FENCE_REPORT_JSON/);

    journal.stdout = journal.stdout.replace("dns_proxy_bind_failed", "unsupported_resolver_layout");
    const resolverOutput = captureStdout(() => {
      error = captureStderr(() => emitCapturedServiceDiagnostics("fence-example.service", status, journal));
    });
    assert.match(error, /the host DNS resolver did not pass verification: target changed \(unsupported_resolver_layout\)/);
    // Scheduled release-canary reporting also consumes this fixed warning.
    assert.match(resolverOutput, /^::warning::Fence resident error code: unsupported_resolver_layout$/m);
    assert.doesNotMatch(error + resolverOutput, /private_fixture_value|injected|host UDP|FENCE_REPORT_JSON/);
  } finally {
    if (previousDebug === undefined) delete process.env.RUNNER_DEBUG;
    else process.env.RUNNER_DEBUG = previousDebug;
  }
});

test("setup explains recognized failures without guessing at missing or unrelated details", () => {
  const status = { status: 0, error: false, stdout: "ActiveState=failed\nSubState=failed\nMainPID=0" };
  const failure = (code: string) => JSON.stringify({
    schema_version: 1, command: "run", status: "error", error: { code, message: "private_fixture_value\n::error::injected" },
  });
  const cases = [
    [failure("hosted_filter_cleanup_unverified"), /the hosted filter installation and cleanup could not be confirmed \(hosted_filter_cleanup_unverified\)/],
    [failure("hosted_filter_unavailable"), /the hosted isolation check could not be verified \(hosted_filter_unavailable\)/],
    [failure("hosted_group_unverified"), /the hosted isolation check could not be verified \(hosted_group_unverified\)/],
    [failure("hosted_filter_unverified"), /the hosted isolation check could not be verified \(hosted_filter_unverified\)/],
    [failure("hosted_challenge_failed"), /the hosted isolation check could not be verified \(hosted_challenge_failed\)/],
    [failure("hosted_egress_guard_unverified"), /the hosted service directory guards could not be verified \(hosted_egress_guard_unverified\)/],
    [failure("hosted_egress_unverified"), /the hosted networking service pair could not be verified \(hosted_egress_unverified\)/],
    [failure("trusted_executable_unavailable"), /required host commands could not be verified \(trusted_executable_unavailable\)/],
    [failure("dns_proxy_bind_failed"), /a required DNS listener could not start \(dns_proxy_bind_failed\)/],
    [JSON.stringify({ fence_resolver_layout: { reason: "private_fixture_value\n::error::injected" } }) + "\n" +
      failure("unsupported_resolver_layout"), /host DNS resolver did not pass verification \(unsupported_resolver_layout\)/],
    [JSON.stringify({ fence_local_control: { status: "unavailable", attempts: 3, unavailable_inputs: ["proc"], bounds_exceeded: [] } }) +
      "\n" + failure("local_control_inventory_unavailable"), /local services and their socket owners.*attempts=3; unavailable=proc/],
    [JSON.stringify({ fence_local_control: {
      status: "unavailable", attempts: 1, unavailable_inputs: ["socket_ownership"], bounds_exceeded: [],
      startup_check: "initial_host", ownership_detail: ["observed_ownership_incomplete"], path: "private_fixture_value",
    } }) + "\n" + failure("local_control_inventory_unavailable"),
      /startup_check=initial_host; ownership_detail=observed_ownership_incomplete \(local_control_inventory_unavailable\)\. Keep this job failed/],
    [JSON.stringify({ fence_lockdown_command: { executable: "getfacl", principal: "root", code: "lockdown_command_timeout", timeout_ms: 5000 } }) +
      "\n" + failure("lockdown_command_timeout"), /host verification command.*executable=getfacl; principal=root.*timeout_ms=5000/],
    [JSON.stringify({ fence_lockdown_command: { executable: "sudo", principal: "runner", code: "lockdown_command_timeout", timeout_ms: 5000 } }) +
      "\n" + failure("lockdown_command_timeout"), /host verification command.*executable=sudo; principal=runner.*timeout_ms=5000/],
    [failure("dns_block_prehydration_failed"), /DNS rules for required hostnames could not be prepared/],
    ...[
      "unsupported_host_fingerprint", "local_control_inventory_additive_drift", "local_control_inventory_unreviewed_reduction",
      "cloud_dns_unavailable", "cloud_identity_unverified", "cloud_identity_changed",
      "local_hostname_unverified", "local_hostname_conflict", "local_hostname_changed",
      "local_control_inventory_drift", "resident_worker_start_timeout", "resident_worker_start_failed", "resident_worker_unhealthy",
      "runner_worker_identity_unavailable", "runner_worker_identity_ambiguous",
    ].map((code) => [failure(code), new RegExp("\\(" + code + "\\)\\. Keep this job failed")] as const),
  ] as const;
  for (const [stdout, reason] of cases) {
    const error = captureStderr(() => captureStdout(() =>
      emitCapturedServiceDiagnostics("fence-example.service", status, { status: 0, error: false, stdout })));
    assert.match(error, reason);
    assert.equal(error.split("::error::").length, 2);
    assert.doesNotMatch(error, /private_fixture_value|injected|FENCE_REPORT_JSON/);
  }

  for (const journal of [
    { status: 1, error: false, stdout: failure("dns_proxy_bind_failed") },
    { status: null, error: true, stdout: "private_fixture_value" },
    { status: 0, error: false, stdout: failure("local_control_inventory_private_fixture_value") },
    { status: 0, error: false, stdout: '{"fence_resolver_layout":{"reason":"target_changed"}}\nnot JSON' },
  ]) {
    let error = "";
    const output = captureStdout(() => {
      error = captureStderr(() => emitCapturedServiceDiagnostics("fence-example.service", status, journal));
    });
    assert.match(error, /^::error::Fence could not verify readiness: no recognized startup reason was available/);
    assert.doesNotMatch(error + output, /dns_proxy_bind_failed|private_fixture_value|injected|target changed|FENCE_REPORT_JSON/);
  }
});

test("startup fingerprint and cloud diagnostics reject ambiguous or unrelated evidence", () => {
  const status = { status: 0, error: false, stdout: "" };
  const sensitive = "private_fixture_value\n::error::injected";
  const fingerprint = (value: unknown) => JSON.stringify({ fence_host_fingerprint: value });
  const cloud = (value: unknown) => JSON.stringify({ fence_cloud: value });
  const errorFor = (lines: string, code = "unsupported_host_fingerprint") => {
    const error = JSON.stringify({ schema_version: 1, command: "run", status: "error", error: { code, message: sensitive } });
    let message = "";
    const output = captureStdout(() => {
      message = captureStderr(() => emitCapturedServiceDiagnostics("fence-example.service", status,
        { ...status, stdout: `${lines}\n${error}` }));
    });
    assert.ok(message.includes(`(${code}). Keep this job failed.`));
    assert.ok(output.includes(`Fence resident error code: ${code}`));
    assert.doesNotMatch(message + output, /private_fixture_value|injected/);
    return message;
  };
  const record = { startup_check: "setup_host", fingerprint_check: "runner_access", fingerprint_detail: "unexpected_stderr" };
  const observed = { cloud: "aws", dns_probe: "pass" };
  const valid = fingerprint(record);
  const probe = cloud(observed);
  assert.match(errorFor(`${valid}\n${probe}`),
    /startup_check=setup_host; fingerprint_check=runner_access; fingerprint_detail=unexpected_stderr; cloud=aws; dns_probe=pass/);
  for (const [startup_check, fingerprint_check, fingerprint_detail] of [
    ["initial_host", "host_identity", "unverified"], ["initial_host", "trusted_executables", "unverified"],
    ["initial_host", "runner_identity", "unverified"], ["initial_host", "runner_groups", "missing_required"],
    ["initial_host", "runner_groups", "unreviewed"], ["docker_dns", "docker", "availability"],
    ["setup_host", "docker", "query_failed"], ["setup_host", "docker", "workloads_present"],
    ["sudo_verification", "sudo_policy", "changed"], ["container_verification", "control_sockets", "unverified"],
    ["setup_host", "runner_access", "unexpected_exit"], ["setup_host", "runner_access", "permission_mismatch"],
    ["setup_host", "runner_access", "identity_changed"], ["other", "other", "unverified"],
  ]) {
    const text = errorFor(fingerprint({ startup_check, fingerprint_check, fingerprint_detail }));
    assert.ok(text.includes(`startup_check=${startup_check}; fingerprint_check=${fingerprint_check}; fingerprint_detail=${fingerprint_detail}`));
  }
  const generic = errorFor("");
  for (const invalid of [
    fingerprint(null), fingerprint(sensitive), fingerprint({ ...record, startup_check: sensitive }),
    fingerprint({ ...record, fingerprint_check: "docker" }), fingerprint({ ...record, fingerprint_detail: sensitive }),
    fingerprint({ fingerprint_check: "runner_access", fingerprint_detail: "unexpected_stderr" }),
    fingerprint({ ...record, extra: sensitive }), JSON.stringify({ fence_host_fingerprint: record, extra: sensitive }),
    valid.replace('"startup_check"', '"startup_check":"initial_host","startup_check"'),
    valid.slice(0, -1), `${valid}\n${valid}`, `${valid}\n${valid.slice(0, -1)}`,
  ]) assert.equal(errorFor(invalid), generic);
  assert.equal(errorFor(valid, "dns_block_prehydration_failed"), errorFor("", "dns_block_prehydration_failed"));
  const unavailable = cloud({ cloud: "azure", dns_probe: "unavailable" });
  assert.match(errorFor(unavailable, "cloud_dns_unavailable"), /cloud=azure; dns_probe=unavailable/);
  assert.match(errorFor(probe, "dns_block_prehydration_failed"), /cloud=aws; dns_probe=pass/);
  assert.equal(errorFor(probe, "cloud_identity_unverified"), errorFor("", "cloud_identity_unverified"));
  assert.equal(errorFor(probe, "cloud_dns_unavailable"), errorFor("", "cloud_dns_unavailable"));
  for (const invalid of [
    unavailable, cloud(null), cloud({ cloud: "aws" }), cloud({ ...observed, cloud: "gcp" }),
    cloud({ ...observed, dns_probe: sensitive }), cloud({ ...observed, cloud: sensitive }), cloud({ ...observed, extra: sensitive }),
    probe.replace('"cloud"', '"cloud":"azure","cloud"'), probe.slice(0, -1), `${probe}\n${probe}`,
  ]) assert.equal(errorFor(invalid), generic);
});

test("startup socket diagnostics append only one fixed pair to a related fatal error", () => {
  const status = { status: 0, error: false, stdout: "" };
  const sensitive = "private_fixture_value\n::error::injected";
  const line = (record: unknown) => JSON.stringify({ fence_socket_failure: record });
  const errorFor = (lines: string, code = "unsupported_host_fingerprint") => {
    const error = JSON.stringify({ schema_version: 1, command: "run", status: "error", error: { code, message: sensitive } });
    const message = captureStderr(() => captureStdout(() =>
      emitCapturedServiceDiagnostics("fence-example.service", status, { ...status, stdout: `${lines}\n${error}` })));
    assert.ok(message.includes(`(${code}). Keep this job failed.`));
    assert.doesNotMatch(message, /private_fixture_value|injected/);
    return message;
  };
  const pair = { socket_check: "manager_helper", socket_detail: "listener_handle_denied" };
  const valid = line(pair);
  const drift = JSON.stringify({ fence_local_control_drift: {
    startup_check: "initial_inventory", drift_detail: ["inventory_unix_other"], unix_mismatch: [["manager", "instance_count"]],
    manager_owner: "reviewed_only", manager_binding: "unverified",
  } });
  assert.match(errorFor(`${drift}\n${valid}`, "local_control_inventory_additive_drift"),
    /manager_binding=unverified; manager_owner=reviewed_only; socket_check=manager_helper; socket_detail=listener_handle_denied/);
  for (const [socket_check, socket_detail, code] of [
    ["manager_inventory", "binding_changed", "local_control_inventory_drift"],
    ["manager_files", "cookie_invalid", "unsupported_host_fingerprint"],
    ["manager_restrict", "mount", "lockdown_command_timeout"],
    ["sockets_sealed", "acl", "lockdown_command_output_too_large"],
    ["sockets_sealed", "runner_access", "unsupported_host_fingerprint"],
  ]) assert.ok(errorFor(line({ socket_detail, socket_check }), code).includes(`socket_check=${socket_check}; socket_detail=${socket_detail}`));
  const generic = errorFor("");
  for (const invalid of [
    line(null), line(sensitive), line({ socket_check: pair.socket_check }), line({ socket_detail: pair.socket_detail }),
    line({ ...pair, socket_check: "manager_files" }), line({ ...pair, socket_detail: sensitive }),
    line({ socket_check: "manager_sealed", socket_detail: "acl" }),
    line({ socket_check: "manager_original", socket_detail: "namespace" }),
    line({ socket_check: "sockets_sealed", socket_detail: "extra_file" }),
    line({ socket_check: "sockets_restrict", socket_detail: "runner_access" }),
    line({ ...pair, extra: sensitive }), JSON.stringify({ fence_socket_failure: pair, extra: sensitive }),
    valid.replace('"socket_check"', '"socket_check":"manager_files","socket_check"'),
    valid.slice(0, -1), valid + "\n" + valid, valid + "\n" + valid.slice(0, -1),
  ]) assert.equal(errorFor(invalid), generic);
  assert.equal(errorFor(valid, "dns_proxy_bind_failed"), errorFor("", "dns_proxy_bind_failed"));
});

test("startup drift details require a single valid pair and the additive drift error", () => {
  const code = "local_control_inventory_additive_drift";
  const sensitive = "private_fixture_value\n::error::injected";
  const status = { status: 0, error: false, stdout: "" };
  const line = (record: unknown) => JSON.stringify({ fence_local_control_drift: record });
  const errorFor = (details: string, failure = code) => {
    const error = JSON.stringify({ schema_version: 1, command: "run", status: "error",
      error: { code: failure, message: sensitive } });
    let message = "";
    const output = captureStdout(() => {
      message = captureStderr(() => emitCapturedServiceDiagnostics("fence-example.service", status,
        { ...status, stdout: `systemd message\n${details}\n${error}\n` }));
    });
    assert.ok(message.includes(`(${failure}). Keep this job failed.`));
    assert.ok(output.includes(`Fence resident error code: ${failure}`));
    assert.doesNotMatch(message + output, /private_fixture_value|injected/);
    return message;
  };
  const baseline = "post_lockdown_baseline";
  for (const [startup_check, drift_detail] of [
    ["initial_inventory", ["inventory_container", "inventory_tcp", "inventory_unix_acpi", "inventory_unix_other"]],
    ["container_verification", ["inventory_unknown"]],
    [baseline, ["inventory_unix_other"]],
    [baseline, ["reachable_acpi", "reachable_other"]],
    [baseline, ["reachable_unknown"]],
  ] as const) {
    const message = errorFor(line({ drift_detail, startup_check }));
    assert.ok(message.includes(`startup_check=${startup_check}; drift_detail=${drift_detail.join(",")} (${code})`));
  }
  const record = { startup_check: baseline, drift_detail: ["reachable_acpi"] };
  const valid = line(record);
  const generic = errorFor("");
  for (const invalid of [
    line(null), line({ startup_check: baseline }), line({ ...record, extra: sensitive }),
    JSON.stringify({ fence_local_control_drift: record, extra: sensitive }),
    ...["initial_inventory", "final_readiness", sensitive].map((startup_check) => line({ ...record, startup_check })),
    ...[[], "reachable_acpi", [sensitive], ["reachable_acpi", "reachable_acpi"],
      ["reachable_other", "inventory_unix_acpi"], ["reachable_acpi", "reachable_unknown"],
      ["inventory_unknown", "inventory_tcp"], ["x".repeat(4096)]]
      .map((drift_detail) => line({ ...record, drift_detail })),
    valid.slice(0, -1), valid.replace('"startup_check"', '"startup_check":"initial_host","startup_check"'),
    valid + "\n" + valid, valid + "\n" + line({ ...record, drift_detail: ["reachable_other"] }),
    valid + "\n" + valid.slice(0, -1),
  ]) assert.equal(errorFor(invalid), generic);
  assert.doesNotMatch(errorFor(valid, "local_control_inventory_unavailable"), /startup_check|drift_detail/);

  const inventory = { startup_check: "initial_inventory", drift_detail: ["inventory_unix_other", "inventory_unix_acpi"] };
  const coarse = errorFor(line(inventory));
  const pair = ["system_bus", "missing_required_owner"];
  const single = line({ ...inventory, drift_detail: ["inventory_unix_other"], unix_mismatch: [pair] });
  assert.ok(errorFor(single).includes('drift_detail=inventory_unix_other; unix_mismatch=[["system_bus","missing_required_owner"]]'));
  const pairs = [
    pair, ["unknown", "unreviewed_key"], ["snapd_snap", "activation_rule"], ["uuidd", "instance_count"],
    ["managed_oom", "unreachable"], ["journal_stdout", "owner_set_mismatch"], ["docker", "unexpected_owner"],
    ["network_hook", "missing_required_owner"],
  ];
  const detailed = line({ ...inventory, unix_mismatch: pairs });
  assert.ok(errorFor(detailed).includes(
    `drift_detail=inventory_unix_other,inventory_unix_acpi; unix_mismatch=${JSON.stringify(pairs)} (${code})`));
  for (const unix_mismatch of [
    null, [], pair, [null], [{ label: pair[0], rule: pair[1] }], [[pair[0]]], [[...pair, sensitive]],
    [pair, pair], [pair, [pair[0], "unexpected_owner"]], [pair, [sensitive, "unreachable"]], [[pair[0], sensitive]],
    [["unknown", "unexpected_owner"]], [[pair[0], "unreviewed_key"]], [["acpi", "instance_count"]],
    [[pair[0], "activation_rule"]], [["snapd", "missing_required_owner"]], [["docker", "missing_required_owner"]],
    [...pairs, ["snapd", "activation_rule"]],
  ]) assert.equal(errorFor(line({ ...inventory, unix_mismatch })), coarse);
  for (const drift_detail of [["inventory_unix_acpi"], ["inventory_unknown"], ["reachable_other"]]) {
    const other = { ...record, drift_detail };
    assert.equal(errorFor(line({ ...other, unix_mismatch: pairs })), errorFor(line(other)));
  }
  for (const invalid of [
    line({ ...inventory, unix_mismatch: pairs, extra: sensitive }),
    line({ ...inventory, unix_mismatch: pairs, startup_check: "final_readiness" }),
    detailed.replace('"unix_mismatch"', '"unix_mismatch":[],"unix_mismatch"'),
    detailed + "\n" + line(inventory),
  ]) assert.equal(errorFor(invalid), generic);
  assert.doesNotMatch(errorFor(detailed, "local_control_inventory_unavailable"), /startup_check|drift_detail|unix_mismatch/);

  const manager = { ...inventory, unix_mismatch: [pair, ["manager", "instance_count"]] };
  const fields = { manager_binding: "one_matches", manager_owner: "reviewed_only" };
  const full = line({ ...manager, ...fields });
  for (const manager_binding of ["one_matches", "multiple_match", "none_match", "unverified"]) {
    for (const manager_owner of ["reviewed_only", "mismatch", "unverified"]) {
      assert.ok(errorFor(line({ ...manager, manager_binding, manager_owner })).includes(
        `unix_mismatch=${JSON.stringify(manager.unix_mismatch)}; manager_binding=${manager_binding}; manager_owner=${manager_owner} (${code})`));
    }
  }
  for (const invalid of [undefined, null, ["unverified"], sensitive]) {
    for (const key of Object.keys(fields)) {
      assert.equal(errorFor(line({ ...manager, ...fields, [key]: invalid })), errorFor(line(manager)));
    }
  }
  for (const other of [
    inventory, { ...record, unix_mismatch: manager.unix_mismatch },
    { ...inventory, unix_mismatch: [["manager", "unexpected_owner"], ["login", "instance_count"]] },
    { ...inventory, unix_mismatch: [...manager.unix_mismatch, [sensitive, "instance_count"]] },
  ]) assert.equal(errorFor(line({ ...other, ...fields })), errorFor(line(other)));
  assert.equal(errorFor(full.replace('"manager_owner"', '"manager_owner":"mismatch","manager_owner"')), generic);
  assert.equal(errorFor(line(manager) + "\n" + line(fields)), generic);
  assert.doesNotMatch(errorFor(full, "local_control_inventory_unavailable"), /manager_binding|manager_owner/);
});

test("post still fails without the protected mount and points to the setup step", () => {
  const paths = runtimePaths("action-missing-mount");
  const post = require("node:child_process").spawnSync(process.execPath, [path.join(__dirname, "post.cts")], {
    encoding: "utf8",
    env: {
      STATE_invocation_id: "action-missing-mount",
      STATE_report_path: paths.report,
      STATE_launcher_integrity_path: paths.launcherIntegrity,
    },
  });
  assert.equal(post.status, 1);
  assert.match(post.stderr, /Check the Fence setup step.*reported ready.*protected mount may have been removed/);
  assert.doesNotMatch(post.stdout, /FENCE_REPORT_JSON|Fence evidence verified/);
});

test("local control diagnostics expose only bounded fixed reason codes", () => {
  const diagnostic = {
    status: "unavailable", attempts: 2,
    unavailable_inputs: ["process_identity_drift", "socket_ownership"], bounds_exceeded: [],
  };
  const line = (value: unknown) => JSON.stringify({ fence_local_control: value });
  const expected = "status=unavailable; attempts=2; unavailable=process_identity_drift,socket_ownership; bounds=none";
  assert.equal(localControlDiagnosticFromJournal(`systemd message\n${line(diagnostic)}\n`), expected);
  assert.equal(localControlDiagnosticFromJournal(line({
    ...diagnostic, message: "::error::secret", path: "/private/process", token: "ghp_do_not_print",
  })), expected);
  assert.equal(localControlDiagnosticFromJournal(line({
    ...diagnostic, status: "bounds_exceeded", unavailable_inputs: [], bounds_exceeded: ["filesystem_probes", "total_fds"],
  })), "status=bounds_exceeded; attempts=2; unavailable=none; bounds=filesystem_probes,total_fds");
  assert.equal(localControlDiagnosticFromJournal(line({
    ...diagnostic, status: "unstable", unavailable_inputs: [],
  })), "status=unstable; attempts=2; unavailable=none; bounds=none");
  for (const invalid of [
    undefined, null, {}, { ...diagnostic, status: "stable" },
    { ...diagnostic, status: "unavailable\n::error::injected" },
    ...[0, -1, 1.5, 4, "2", null, Number.MAX_SAFE_INTEGER + 1].map((attempts) => ({ ...diagnostic, attempts })),
    ...[null, "proc", ["proc", "proc"], ["unknown"], ["proc\u0000"], ["::error::secret"],
      ["ghp_do_not_print"], ["/private/process"], Array(100).fill("proc")]
      .map((unavailable_inputs) => ({ ...diagnostic, unavailable_inputs })),
    { ...diagnostic, bounds_exceeded: ["unknown"] },
    { ...diagnostic, bounds_exceeded: ["total_fds", "total_fds"] },
  ]) {
    assert.equal(localControlDiagnosticFromJournal(line(invalid)), undefined);
  }
  assert.equal(localControlDiagnosticFromJournal(`${line(diagnostic)}\nnot JSON`), expected);
  assert.equal(localControlDiagnosticFromJournal(line({ ...diagnostic, extra: "x".repeat(4096) })), undefined);
});

test("startup and post expose only recognized socket probe failures for unavailable reachability", () => {
  const scan = {
    status: "unavailable", attempts: 2, unavailable_inputs: ["socket_ownership", "unix_reachability"], bounds_exceeded: [],
  };
  const line = (value: object) => JSON.stringify({ fence_local_control: value });
  const post = (value: object) => JSON.parse(postFailureDiagnostic({
    resident_health: { status: "critical" },
    critical_findings: [{ code: "local_control_inventory_unavailable" }],
    first_failed_local_control_scan: value,
  }, "resident").split(": ")[1]).first_failed_local_control_scan;
  const summary = localControlDiagnosticFromJournal(line(scan));
  for (const socket_probe_failure of [
    "probe_timeout", "scan_deadline", "launch", "invalid_result", "identity_unavailable", "identity_changed",
  ]) {
    const value = { ...scan, socket_probe_failure };
    assert.equal(localControlDiagnosticFromJournal(line(value)), `${summary}; socket_probe_failure=${socket_probe_failure}`);
    assert.deepEqual(post(value), value);
  }
  for (const socket_probe_failure of [null, 1, ["launch"], {}, "/private/path", "launch\n::error::injected"]) {
    const value = { ...scan, socket_probe_failure };
    assert.equal(localControlDiagnosticFromJournal(line(value)), summary);
    assert.deepEqual(post(value), scan);
  }
  for (const unavailable_inputs of [["socket_ownership"], ["unix_reachability"], ["proc_scan"]]) {
    const other = { ...scan, unavailable_inputs };
    const value = { ...other, socket_probe_failure: "launch" };
    assert.equal(localControlDiagnosticFromJournal(line(value)), localControlDiagnosticFromJournal(line(other)));
    assert.deepEqual(post(value), other);
  }
  const duplicate = line({ ...scan, socket_probe_failure: "launch" })
    .replace('"socket_probe_failure"', '"socket_probe_failure":"probe_timeout","socket_probe_failure"');
  assert.equal(localControlDiagnosticFromJournal(duplicate), summary);
});

test("startup socket ownership details require a recognized check and compatible reasons", () => {
  const scan = { status: "unavailable", attempts: 1, unavailable_inputs: ["socket_ownership"], bounds_exceeded: [] };
  const summary = "status=unavailable; attempts=1; unavailable=socket_ownership; bounds=none";
  const context = { startup_check: "post_lockdown_baseline", ownership_detail: ["no_owner_observed", "retry_inventory_mismatch"] };
  const line = (fields: object) => JSON.stringify({ fence_local_control: { ...scan, ...fields } });
  assert.equal(localControlDiagnosticFromJournal(line(context)),
    summary + "; startup_check=post_lockdown_baseline; ownership_detail=no_owner_observed,retry_inventory_mismatch");
  assert.equal(localControlDiagnosticFromJournal(line({
    startup_check: "final_readiness", ownership_detail: ["observed_ownership_incomplete", "identity_not_reviewed"],
  })), summary + "; startup_check=final_readiness; ownership_detail=observed_ownership_incomplete,identity_not_reviewed");
  const identityDetails = [
    "snapd_pin_conflict", "snap_socket_check_failed", "unix_socket_check_failed", "tcp_socket_check_failed",
    "executable_unverified", "cgroup_unverified",
  ];
  for (const details of [...identityDetails.map((reason) => [reason]), identityDetails]) {
    const ownership_detail = ["identity_not_reviewed", ...details];
    assert.equal(localControlDiagnosticFromJournal(line({
      startup_check: "initial_inventory", ownership_detail, path: "/private/process",
    })), summary + "; startup_check=initial_inventory; ownership_detail=" + ownership_detail.join(","));
    assert.equal(localControlDiagnosticFromJournal(line({ ...context, ownership_detail: details })), summary);
  }
  const exhausted = { attempts: LOCAL_CONTROL_SCAN_ATTEMPTS };
  const exhaustedSummary = localControlDiagnosticFromJournal(line(exhausted));
  assert.equal(localControlDiagnosticFromJournal(line({ ...context, ...exhausted })), exhaustedSummary);
  assert.equal(localControlDiagnosticFromJournal(line({ ...context, ...exhausted, ownership_detail: ["no_owner_observed"] })),
    exhaustedSummary + "; startup_check=post_lockdown_baseline; ownership_detail=no_owner_observed");
  for (const fields of [
    {}, { startup_check: context.startup_check }, { ownership_detail: context.ownership_detail },
    { ...context, startup_check: "initial_host\n::error::injected" },
    ...[[], null, "no_owner_observed", ["identity_not_reviewed", "identity_not_reviewed"],
      ["identity_not_reviewed", "snapd_pin_conflict", "snapd_pin_conflict"],
      ["identity_not_reviewed", "tcp_socket_check_failed", "/private/process"],
      ["no_owner_observed", "/private/process"], ["no_owner_observed"], ["retry_inventory_mismatch"]]
      .map((ownership_detail) => ({ ...context, ownership_detail })),
  ]) {
    assert.equal(localControlDiagnosticFromJournal(line(context) + "\n" + line(fields)), summary);
  }
  for (const otherScan of [
    { status: "unstable" }, { unavailable_inputs: ["proc", "socket_ownership"] }, { bounds_exceeded: ["total_fds"] },
  ]) {
    assert.equal(localControlDiagnosticFromJournal(line({ ...otherScan, ...context })), localControlDiagnosticFromJournal(line(otherScan)));
  }
});

test("startup ownership reports only the first fixed hosted reason with a valid phase", () => {
  const scan = { status: "unavailable", attempts: 1, unavailable_inputs: ["socket_ownership"], bounds_exceeded: [] };
  const line = (ownership_detail: string[], fields = {}) => JSON.stringify({
    fence_local_control: { ...scan, startup_check: "initial_inventory", ownership_detail, ...fields },
  });
  const summary = "status=unavailable; attempts=1; unavailable=socket_ownership; bounds=none";
  const reasons = [
    "hosted_absence_unverified", "hosted_pair_appeared", "hosted_pair_unverified", "hosted_pair_missing",
    "hosted_service_changed", "hosted_directory_guard_unverified", "hosted_filter_unverified", "hosted_listener_missing",
    "hosted_listener_duplicate", "hosted_listener_changed", "hosted_listener_unverified",
  ];
  for (const reason of reasons) {
    for (const details of [[reason], ["observed_ownership_incomplete", reason]]) {
      assert.equal(localControlDiagnosticFromJournal(line(details, { path: "private_fixture_value" })),
        summary + "; startup_check=initial_inventory; ownership_detail=" + details.join(","));
    }
  }
  const exhausted = { attempts: LOCAL_CONTROL_SCAN_ATTEMPTS };
  const last = summary.replace("attempts=1", `attempts=${LOCAL_CONTROL_SCAN_ATTEMPTS}`);
  const timeout = ["hosted_listener_timeout"];
  const original = last + "; startup_check=initial_inventory; ownership_detail=hosted_listener_timeout";
  const after = (value: unknown) => ({ ...exhausted, hosted_listener_after_timeout: value });
  for (const result of ["late_verified", "late_unconfirmed", "still_absent", "changed", "unverified"]) {
    assert.equal(localControlDiagnosticFromJournal(line(timeout, after(result))),
      original + "; hosted_listener_after_timeout=" + result);
  }
  for (const invalid of [null, false, ["late_verified"], {}, "late_verified\n::error::private_fixture_value", "unknown"]) {
    assert.equal(localControlDiagnosticFromJournal(line(timeout, after(invalid))), original);
  }
  const extra = after("late_verified");
  for (const reason of [...reasons, "hosted_listener_late"]) {
    assert.equal(localControlDiagnosticFromJournal(line([reason], extra)),
      localControlDiagnosticFromJournal(line([reason], exhausted)));
  }
  assert.equal(localControlDiagnosticFromJournal(line(timeout, { ...extra, attempts: 1 })), summary);
  assert.equal(localControlDiagnosticFromJournal(line(timeout, { ...extra, startup_check: "final_readiness" })), last);
  assert.equal(localControlDiagnosticFromJournal(line(timeout, extra)
    .replace('"hosted_listener_after_timeout"', '"hosted_listener_after_timeout":"changed","hosted_listener_after_timeout"')), last);
  for (const reason of ["hosted_listener_timeout", "hosted_listener_late"]) {
    assert.equal(localControlDiagnosticFromJournal(line([reason], exhausted)),
      last + "; startup_check=initial_inventory; ownership_detail=" + reason);
    assert.equal(localControlDiagnosticFromJournal(line([reason])), summary);
    assert.equal(localControlDiagnosticFromJournal(line([reason], { ...exhausted, startup_check: "final_readiness" })), last);
    assert.equal(localControlDiagnosticFromJournal(line([reason, "observed_ownership_incomplete"], exhausted)), last);
  }
  for (const bad of [
    line([reasons[0], reasons[1]]), line([reasons[0], reasons[0]]),
    line(["hosted_unknown"]), line(["hosted_listener_missing\n::error::injected"]),
    line([reasons[0]], { startup_check: undefined }), line([reasons[0]], { startup_check: "unknown" }),
    line([reasons[0]]).replace('"ownership_detail"', '"ownership_detail":[],"ownership_detail"'),
  ]) {
    assert.equal(localControlDiagnosticFromJournal(bad), summary);
  }
});

test("listener recovery is diagnostic only and requires the active Azure pair", () => {
  const report = { cloud: "azure", hosted_egress_active: true, hosted_listener_retried: true };
  assert.equal(hostedListenerRecovered(report), true);
  for (const change of [
    { cloud: "aws" }, { hosted_egress_active: false },
    { hosted_listener_retried: false }, { hosted_listener_retried: undefined }, { hosted_listener_retried: "private_fixture_value" },
  ]) assert.equal(hostedListenerRecovered({ ...report, ...change }), false);
});

test("startup TCP mismatch requires a complete, compatible tuple from the rejected scan", () => {
  const ownership_detail = ["observed_ownership_incomplete", "identity_not_reviewed", "tcp_socket_check_failed", "executable_unverified"];
  const scan = {
    status: "unavailable", attempts: 1, unavailable_inputs: ["socket_ownership"], bounds_exceeded: [],
    startup_check: "initial_inventory", ownership_detail,
  };
  const line = (tcp_mismatch?: unknown, fields = {}) =>
    JSON.stringify({ fence_local_control: { ...scan, ...fields, tcp_mismatch } });
  const summary = localControlDiagnosticFromJournal(line());
  const valid = ["ssh", "manager", "manager_identity"];
  for (const tuple of [
    valid, ["unknown", "unknown", "unknown"], ["loopback", "other", "unreviewed_executable"],
    ...["ssh", "ssh_session", "cloud_agent", "container", "runner_provisioner", "service_addon", "system_service", "other"]
      .map((owner) => ["other", owner, "unreviewed_executable"]),
    ...["manager", "ssh", "system_service"].flatMap((owner) =>
      ["not_direct", "package_unavailable", "package_unsafe", "file_mismatch"].map((reason) => ["ssh", owner, reason])),
  ]) {
    assert.equal(localControlDiagnosticFromJournal(line(tuple)), `${summary}; tcp_mismatch=${tuple.join("/")}`);
  }
  for (const invalid of [
    null, {}, valid.join("/"), [valid], valid.slice(1), [...valid, "extra"], [["ssh"], "manager", "manager_identity"],
    ["unknown", "ssh", "not_direct"], ["ssh", "unknown", "unknown"], ["other", "ssh", "manager_identity"],
    ["ssh", "manager", "unreviewed_executable"], ["ssh", "cloud_agent", "package_unsafe"],
    ["loopback", "runner_provisioner", "file_mismatch"], ["loopback", "service_addon", "manager_identity"],
    ...valid.map((_, i) => valid.with(i, "private_fixture_value\n::error::injected")),
  ]) {
    assert.equal(localControlDiagnosticFromJournal(line(invalid)), summary);
  }
  const duplicate = line(valid).replace('"tcp_mismatch"', '"tcp_mismatch":null,"tcp_mismatch"');
  assert.equal(localControlDiagnosticFromJournal(duplicate), summary);
  for (const fields of [
    { startup_check: "invalid" }, { unavailable_inputs: ["proc"] }, { bounds_exceeded: ["total_fds"] },
    ...ownership_detail.map((_, i) => ({ ownership_detail: ownership_detail.filter((_, j) => i !== j) })),
  ]) {
    assert.equal(localControlDiagnosticFromJournal(line(valid, fields)), localControlDiagnosticFromJournal(line(undefined, fields)));
  }
});

test("startup and resident owner evidence share one fixed vocabulary", () => {
  const scan = {
    status: "unavailable", attempts: 1, unavailable_inputs: ["socket_ownership"], bounds_exceeded: [],
    ownership_detail: ["observed_ownership_incomplete", "identity_not_reviewed", "unix_socket_check_failed", "executable_unverified"],
    unix_owner: ["container", "unreviewed_executable"],
  };
  const post = (value: unknown) => {
    const line = postFailureDiagnostic({
      resident_health: { status: "critical" },
      critical_findings: [{ code: "local_control_inventory_unavailable" }],
      first_failed_local_control_scan: value,
    }, "resident");
    return JSON.parse(line.split(": ")[1]).first_failed_local_control_scan;
  };
  const startup = (value: any) => localControlDiagnosticFromJournal(JSON.stringify({
    fence_local_control: { ...value, startup_check: "initial_inventory" },
  }));
  assert.deepEqual(post({ ...scan, path: "fixture_private" }), scan);
  assert.match(startup(scan), /; unix_owner=container\/unreviewed_executable$/);
  const service = { ...scan, unix_owner: ["other", "unreviewed_executable"] };
  for (const unix_service of [
    ["fixture", "timeout"], ["fixture", "host_view"], ["other", "eligibility"],
    ["other", "descriptor_changed"], ["other", "deadline"], ["unknown", "unknown"],
    ["unknown", "inventory"], ["unknown", "duplicate_binding"],
  ]) {
    const value = { ...service, unix_service };
    assert.ok(startup(value).endsWith(`; unix_service=${unix_service.join("/")}`));
    assert.deepEqual(post({ ...value, path: "fixture_private" }), value);
  }
  const rejectedService = { ...service, unix_service: ["fixture", "timeout"] };
  for (const overrides of [
    { unix_service: ["fixture_private", "timeout"] }, { unix_service: ["fixture", "fixture_private"] },
    { unix_service: ["fixture", "inventory"] }, { unix_service: ["unknown", "timeout"] },
    { unix_service: ["fixture", "timeout", "extra"] }, { unix_service: "fixture/timeout" },
    { unix_owner: undefined }, { unix_owner: scan.unix_owner }, { unix_owner: ["unknown", "unknown"] },
    { ownership_detail: scan.ownership_detail.with(2, "snap_socket_check_failed") },
    { ownership_detail: scan.ownership_detail.with(2, "tcp_socket_check_failed") },
    { status: "unstable" }, { bounds_exceeded: ["filesystem_probes"] },
    { unavailable_inputs: ["proc", "socket_ownership"] },
  ]) {
    const value = { ...rejectedService, ...overrides };
    assert.doesNotMatch(startup(value), /unix_service|fixture_private/);
    assert.doesNotMatch(JSON.stringify(post(value)), /unix_service|fixture_private/);
  }
  const duplicate = JSON.stringify({ fence_local_control: { ...rejectedService, startup_check: "initial_host" } })
    .replace('"unix_service":', '"unix_service":[],"unix_service":');
  assert.doesNotMatch(localControlDiagnosticFromJournal(duplicate), /unix_service/);
  const tcp = {
    ...scan, ownership_detail: scan.ownership_detail.with(2, "tcp_socket_check_failed"),
    tcp_mismatch: ["loopback", "container", "unreviewed_executable"],
  };
  assert.deepEqual(post(tcp).tcp_mismatch, tcp.tcp_mismatch);
  assert.equal(post(tcp).unix_owner, undefined);
  for (const fields of [
    { unix_owner: ["container", "file_mismatch"] }, { unix_owner: ["container", "fixture_private"] },
    { unix_owner: [...scan.unix_owner, "extra"] }, { ownership_detail: scan.ownership_detail.slice(1) },
    { ownership_detail: ["fixture_private"] }, { ownership_detail: [...scan.ownership_detail, "executable_unverified"] },
    { bounds_exceeded: ["filesystem_probes"] }, { unavailable_inputs: ["proc", "socket_ownership"] },
  ]) {
    const value = { ...scan, ...fields };
    assert.doesNotMatch(startup(value), /unix_owner|fixture_private/);
    assert.doesNotMatch(JSON.stringify(post(value)), /unix_owner|fixture_private/);
  }
  for (const reason of ["retry_inventory_mismatch", "hosted_listener_missing"]) {
    assert.equal(post({ ...scan, ownership_detail: [reason] }).ownership_detail, undefined);
  }
});

test("host command diagnostics exclude arbitrary data and accept only known programs, principals and bounds", () => {
  const diagnostic = {
    executable: "docker", principal: "runner", code: "lockdown_command_timeout", timeout_ms: 5000,
  };
  const line = (value: unknown) => JSON.stringify({ fence_lockdown_command: value });
  const expected = "executable=docker; principal=runner; timeout_ms=5000";
  assert.equal(lockdownCommandDiagnosticFromJournal(`unrelated\n${line(diagnostic)}\n`), expected);
  assert.equal(lockdownCommandDiagnosticFromJournal(line({
    ...diagnostic, message: "::error::secret", path: "/private/example", output: "do_not_print",
  })), expected);
  assert.equal(lockdownCommandDiagnosticFromJournal(line({
    executable: "systemd_run", principal: "root", code: "lockdown_command_output_too_large", timeout_ms: 30000,
  })), "executable=systemd_run; principal=root; timeout_ms=30000");
  for (const invalid of [
    undefined, null, {},
    ...["/usr/bin/docker", "unknown", "docker\n::error::injected", null, ["sudo"]].map((executable) => ({ ...diagnostic, executable })),
    ...["root\n::error::injected", "other", null].map((principal) => ({ ...diagnostic, principal })),
    ...["unsupported_host_fingerprint", "::error::secret", null].map((code) => ({ ...diagnostic, code })),
    ...[-1, 0.1, 30001, "5000", null, Number.MAX_SAFE_INTEGER + 1].map((timeout_ms) => ({ ...diagnostic, timeout_ms })),
    { ...diagnostic, extra: "x".repeat(4096) },
  ]) {
    assert.equal(lockdownCommandDiagnosticFromJournal(line(invalid)), undefined);
  }
  assert.equal(lockdownCommandDiagnosticFromJournal(`${line(diagnostic)}\nnot JSON`), expected);
});

test("DNS startup diagnostics accept fixed listener, operation and reason values", () => {
  const line = (value: unknown) => JSON.stringify({ fence_dns_startup: value });
  for (const listener of ["host", "docker"]) {
    for (const protocol of ["udp", "tcp"]) {
      for (const operation of ["bind", "configure"]) {
        for (const [reason, label] of [
          ["address_in_use", "address already in use"],
          ["address_unavailable", "address unavailable"],
          ["permission_denied", "permission denied"],
          ["other", "other system error"],
        ]) {
          assert.equal(
            dnsStartupDiagnosticFromJournal(line({ listener, protocol, operation, reason })),
            `${listener} ${protocol.toUpperCase()} ${operation}: ${label}`,
          );
        }
      }
    }
  }
  const earlier = { listener: "host", protocol: "udp", operation: "bind", reason: "address_in_use" };
  const last = { listener: "docker", protocol: "tcp", operation: "configure", reason: "other" };
  assert.equal(
    dnsStartupDiagnosticFromJournal(`${line(earlier)}\nnoise\n${line(last)}\nnot JSON`),
    "docker TCP configure: other system error",
  );
});

test("DNS startup diagnostics never forward arbitrary error details or injected journal values", () => {
  const d = { listener: "docker", protocol: "udp", operation: "bind", reason: "address_unavailable" };
  const line = (value: unknown) => JSON.stringify({ fence_dns_startup: value });
  assert.equal(dnsStartupDiagnosticFromJournal(line({
    ...d, message: "::error::do_not_print", path: "/private/example", token: "ghp_do_not_print",
  })), "docker UDP bind: address unavailable");
  for (const value of [undefined, null, {}, [], "not an object", 1]) {
    assert.equal(dnsStartupDiagnosticFromJournal(line(value)), undefined);
  }
  for (const field of Object.keys(d)) {
    for (const value of [
      undefined, null, 0, true, [], ["host"], {}, "__proto__", "constructor",
      "/private/example", "host\n::error::injected", "ghp_do_not_print", "bind\u0000", "unknown",
    ]) {
      assert.equal(dnsStartupDiagnosticFromJournal(line({ ...d, [field]: value })), undefined);
    }
  }
  assert.equal(dnsStartupDiagnosticFromJournal(line({ ...d, extra: "x".repeat(4096) })), undefined);
  assert.equal(dnsStartupDiagnosticFromJournal(`${line(d)}\n${line({ ...d, reason: "::error::secret" })}`),
    "docker UDP bind: address unavailable");
});

test("host resolver diagnostics show only a fixed failed check, never journal details", () => {
  const parse = resolverLayoutDiagnosticFromJournal;
  const line = (reason: unknown, detail: unknown = undefined) =>
    JSON.stringify({ fence_resolver_layout: { reason, detail } });
  for (const reason of ["link_unavailable", "target_changed", "directory_writable_by_runner", "service_pid_unavailable"]) {
    assert.equal(parse(line(reason, "secret path\n::error::injected")), reason.replaceAll("_", " "));
  }
  for (const reason of [undefined, null, {}, [], ["target_changed"], 1, "__proto__", "constructor", "target_changed\n::error::injected"]) {
    assert.equal(parse(line(reason)), undefined);
  }
  assert.equal(parse(line("target_changed", "x".repeat(4096))), undefined);
  assert.equal(parse(`${line("target_changed")}\nnoise\n${line("secret reason")}`), "target changed");
});

test("derives only bounded fixed runtime paths", () => {
  assert.deepEqual(runtimePaths("action-test"), {
    directory: "/run/fence/action-test",
    config: "/run/fence/action-test/config.json",
    ready: "/run/fence/action-test/ready.json",
    report: "/run/fence/action-test/report.json",
    dnsReport: "/run/fence/action-test/dns-report.json",
    unit: "fence-action-test.service",
    launcherHostClaim: "/run/fence-launcher/.active",
    launcherDirectory: "/run/fence-launcher/action-test",
    launcherActionDirectory: "/fence-launcher",
    launcherIntegrity: "/run/fence-launcher/action-test/integrity.json",
  });
  assert.throws(() => runtimePaths(".active"), /slug grammar/);
  assert.throws(() => runtimePaths("../action-test"), /slug grammar/);
  assert.throws(() => runtimePaths("action--test"), /slug grammar/);
});

test("launches only the protected root-owned agent copy", () => {
  const paths = runtimePaths("action-test");
  const args = residentServiceArgs(paths);
  assert.deepEqual(args, [
    "/usr/bin/systemd-run",
    "--quiet",
    "--property=Type=exec",
    "--unit",
    "fence-action-test.service",
    "/fence-launcher/bin/fence",
    "run",
    "--config",
    "/run/fence/action-test/config.json",
  ]);
  assert.equal(args.includes(path.join(__dirname, "bin", "fence")), false);
});

test("the mounted runtime must still be the protected copy under a trusted parent", (t: any) => {
  const registered = "/registered/action";
  const protectedRoot = runtimePaths("action-test").launcherActionDirectory;
  let parent = { uid: 0, mode: 0o755, isDirectory: () => true };
  let replaced = "";
  t.mock.method(fs, "lstatSync", (file: string) => {
    if (file === "/") return parent;
    const base = file.startsWith(registered) ? registered : protectedRoot;
    const relative = path.relative(base, file);
    const directory = relative === "" || relative === "bin";
    return {
      mode: directory || relative === "bin/fence" ? 0o555n : 0o444n,
      uid: 0n, dev: 1n, ino: file === replaced ? 2n : 1n,
      isSymbolicLink: () => false, isDirectory: () => directory, isFile: () => !directory,
    };
  });
  validateProtectedActionRuntime(registered);
  for (replaced of [protectedRoot, path.join(protectedRoot, "bin/fence")]) {
    assert.throws(() => validateProtectedActionRuntime(registered), /does not match the protected copy/);
  }
  for (const unsafe of [{ uid: 1000 }, { mode: 0o775 }, { mode: 0o757 }]) {
    parent = { uid: 0, mode: 0o755, isDirectory: () => true, ...unsafe };
    assert.throws(() => validateProtectedActionRuntime(protectedRoot), /parent is unsafe/);
  }
});

test("binds launcher integrity to the exact Action runtime file set", () => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-action-runtime-"));
  const protectedRoot = runtimePaths("action-test").launcherActionDirectory;
  try {
    fs.mkdirSync(path.join(temporary, "bin"));
    for (const relativePath of ACTION_RUNTIME_FILES) {
      const file = path.join(temporary, relativePath);
      fs.writeFileSync(file, `runtime:${relativePath}`, "utf8");
      fs.chmodSync(file, 0o644);
    }
    const files = actionRuntimeFileDigests(temporary);
    assert.equal(files.length, ACTION_RUNTIME_FILES.length);
    assert.match(actionRuntimeDigest(files), /^[0-9a-f]{64}$/);
    const pathGuards = [{
      path: "/opt/actions/fence",
      device: "1",
      inode: "2",
    }];
    const integrity = launcherIntegrityDocument(
      "action-test",
      "/opt/actions/fence/action",
      protectedRoot,
      files,
      pathGuards,
    );
    validateLauncherIntegrity(
      integrity,
      "action-test",
      "/opt/actions/fence/action",
      protectedRoot,
      files,
      pathGuards,
    );
    assert.throws(
      () => validateLauncherIntegrity(
        { ...integrity, runtime_digest: "0".repeat(64) },
        "action-test",
        "/opt/actions/fence/action",
        protectedRoot,
        files,
        pathGuards,
      ),
      /does not match/,
    );
    fs.writeFileSync(path.join(temporary, "post.cts"), "modified", "utf8");
    const modified = actionRuntimeFileDigests(temporary);
    assert.notEqual(actionRuntimeDigest(files), actionRuntimeDigest(modified));
    assert.throws(
      () => validateLauncherIntegrity(
        integrity,
        "action-test",
        "/opt/actions/fence/action",
        protectedRoot,
        modified,
        pathGuards,
      ),
      /does not match/,
    );
    assert.throws(
      () => validateLauncherIntegrity(
        integrity,
        "action-test",
        "/opt/actions/fence/action",
        protectedRoot,
        files,
        [{ ...pathGuards[0], inode: "3" }],
      ),
      /does not match/,
    );
    assert.throws(() => validateProtectedActionRuntime(temporary), /unsafe ownership or mode/);
    fs.renameSync(path.join(temporary, "bin"), path.join(temporary, "real-bin"));
    fs.symlinkSync(path.join(temporary, "real-bin"), path.join(temporary, "bin"));
    assert.throws(() => actionRuntimeFileDigests(temporary), /binary directory/);
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test("rejects an Action runtime that changes while its bundle is validated", () => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-action-snapshot-"));
  const originalReadFileSync = fs.readFileSync;
  try {
    fs.mkdirSync(path.join(temporary, "bin"));
    const binary = path.join(temporary, "bin", "fence");
    const manifest = path.join(temporary, "bundle-manifest.json");
    const post = path.join(temporary, "post.cts");
    for (const relativePath of ACTION_RUNTIME_FILES) {
      if (relativePath !== "bin/fence" && relativePath !== "bundle-manifest.json") {
        fs.writeFileSync(path.join(temporary, relativePath), `runtime:${relativePath}`, "utf8");
      }
    }
    fs.writeFileSync(binary, "fence-test-binary", "utf8");
    fs.writeFileSync(manifest, JSON.stringify(manifestFor(binary)), "utf8");

    const snapshot = validatedActionRuntimeSnapshot(temporary);
    assert.equal(snapshot.manifest.schema_version, 4);
    assert.equal(snapshot.files.length, ACTION_RUNTIME_FILES.length);

    let manifestReads = 0;
    fs.readFileSync = ((file: fs.PathOrFileDescriptor, ...args: any[]) => {
      if (String(file) === manifest && ++manifestReads === 2) {
        fs.writeFileSync(post, "changed-during-validation", "utf8");
      }
      return originalReadFileSync(file, ...args);
    }) as typeof fs.readFileSync;
    assert.throws(
      () => validatedActionRuntimeSnapshot(temporary),
      /changed while it was being validated/,
    );
  } finally {
    fs.readFileSync = originalReadFileSync;
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test("guards every renameable ancestor of the registered Action path", () => {
  const actionRoot = "/srv/runner/work/project/action";
  const renameable = new Set([
    "/srv/runner/work",
    "/srv/runner/work/project",
  ]);
  const guards = registeredActionPathGuardPaths(
    actionRoot,
    (candidate) => renameable.has(candidate),
  );
  assert.deepEqual(guards, [
    "/srv/runner/work",
    "/srv/runner/work/project",
  ]);
  assert.deepEqual(
    registeredActionPathGuardPaths(actionRoot, () => false),
    [],
  );
  assert.throws(
    () => registeredActionPathGuardPaths("relative/action", () => false),
    /normalized and absolute/,
  );
  const separatedRenameable = new Set([
    "/srv/runner/outer",
    "/srv/runner/outer/locked/project",
  ]);
  assert.deepEqual(
    registeredActionPathGuardPaths(
      "/srv/runner/outer/locked/project/action",
      (candidate) => separatedRenameable.has(candidate),
    ),
    [
      "/srv/runner/outer",
      "/srv/runner/outer/locked/project",
    ],
  );

  const temporary = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "fence-action-path-")));
  try {
    const stable = path.join(temporary, "stable");
    const outer = path.join(stable, "outer");
    const locked = path.join(outer, "locked");
    const project = path.join(locked, "project");
    const runtime = path.join(project, "action");
    fs.mkdirSync(runtime, { recursive: true });
    const identities = actionPathGuardIdentities(
      runtime,
      (candidate) => candidate === outer || candidate === project,
    );
    assert.deepEqual(identities.map((identity) => identity.path), [outer, project]);
    for (const identity of identities) {
      const metadata = fs.lstatSync(identity.path, { bigint: true });
      assert.equal(identity.device, metadata.dev.toString());
      assert.equal(identity.inode, metadata.ino.toString());
    }
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test("parses only one bounded active mount identity", () => {
  assert.equal(mountIdFromFdInfo("pos:\t0\nflags:\t0100000\nmnt_id:\t42\n"), "42");
  for (const fdInfo of [
    "",
    "mnt_id:\t0\n",
    "mnt_id:\t01\n",
    "mnt_id:\t1\nmnt_id:\t2\n",
    "x".repeat(4097),
  ]) {
    assert.throws(() => mountIdFromFdInfo(fdInfo), /active mount identity/);
  }
});

test("parses only the bounded active mount record", () => {
  const target = "/opt/actions/fence action";
  const mountInfo = "42 7 0:1 / /opt/actions/fence\\040action ro,nosuid,nodev shared:1 - ext4 /dev/root rw";
  assert.deepEqual(
    actionMountRecordFromMountInfo(mountInfo, target, "42"),
    { target, options: "ro,nosuid,nodev", id: "42" },
  );
  for (const invalid of [
    [mountInfo, target, "41"],
    [mountInfo, "/different", "42"],
    [mountInfo.replace("\\040", "\\777"), target, "42"],
    [mountInfo.replace(" - ", " "), target, "42"],
    [`${mountInfo}\n${mountInfo}`, target, "42"],
    ["x".repeat(16 * 1024 + 1), target, "42"],
  ]) {
    assert.throws(
      () => actionMountRecordFromMountInfo(invalid[0], invalid[1], invalid[2]),
      /active mount record/,
    );
  }
});

test("requires the active registered Action runtime mount to be read-only, nodev, and nosuid", () => {
  const target = "/opt/actions/fence/action";
  const mountId = "10";
  validateReadOnlyActionMount(JSON.stringify({
    filesystems: [{ target, options: "ro,nosuid,nodev,relatime", id: 10 }],
  }), target, mountId);
  const stacked = Array.from({ length: 24 }, (_, index) => ({
    target,
    options: index === 23 ? "ro,nosuid,nodev,relatime" : "rw,relatime",
    id: 10 + index,
  }));
  validateReadOnlyActionMount(JSON.stringify({ filesystems: stacked }), target, "33");

  for (const options of ["rw,nosuid,nodev", "ro,nodev", "ro,nosuid"]) {
    assert.throws(
      () => validateReadOnlyActionMount(JSON.stringify({
        filesystems: [{ target, options, id: 10 }],
      }), target, mountId),
      /missing/,
    );
  }
  for (const evidence of [
    { filesystems: [{ target: "/different", options: "ro,nosuid,nodev", id: 10 }] },
    { filesystems: [{ target, options: "ro,nosuid,nodev", id: 11 }] },
  ]) {
    assert.throws(
      () => validateReadOnlyActionMount(JSON.stringify(evidence), target, mountId),
      /does not match/,
    );
  }
  for (const filesystems of [
    [
      { target, options: "ro,nosuid,nodev", id: 10 },
      { target, options: "ro,nosuid,nodev", id: 10 },
    ],
    [{ target, options: "ro,nosuid,nodev", id: 10, parent: 1 }],
    [{ target, options: "ro,nosuid,nodev" }],
    [],
  ]) {
    assert.throws(
      () => validateReadOnlyActionMount(JSON.stringify({ filesystems }), target, mountId),
      /incomplete/,
    );
  }
  assert.throws(
    () => validateReadOnlyActionMount(JSON.stringify({
      filesystems: [
        { target, options: "ro,nosuid,nodev", id: 10 },
        { target, options: "rw,nosuid,nodev", id: 11 },
      ],
    }), target, "11"),
    /missing/,
  );
  assert.throws(
    () => validateReadOnlyActionMount(JSON.stringify({
      filesystems: [{ target, options: "ro,nosuid,nodev", id: 10 }],
    }), target, "01"),
    /incomplete/,
  );
  assert.throws(() => validateReadOnlyActionMount("not-json", target, mountId), /malformed/);
});

test("requires active registered Action path guards to remain exact writable mountpoints", () => {
  const target = "/srv/runner/work/project";
  const mountId = "10";
  validateActionPathGuardMount(JSON.stringify({
    filesystems: [{ target, options: "rw,nosuid,nodev,relatime", id: mountId }],
  }), target, mountId);
  validateActionPathGuardMount(JSON.stringify({
    filesystems: [
      { target, options: "ro,nosuid,nodev", id: 9 },
      { target, options: "rw,nosuid,nodev,relatime", id: 10 },
    ],
  }), target, mountId);
  for (const evidence of [
    { filesystems: [{ target, options: "ro,nosuid,nodev", id: 10 }] },
    { filesystems: [{ target, options: "rw,ro,nosuid,nodev", id: 10 }] },
    { filesystems: [{ target: "/different", options: "rw,nosuid,nodev", id: 10 }] },
    { filesystems: [{ target, options: "rw,nosuid,nodev", id: 11 }] },
    {
      filesystems: [
        { target, options: "rw,nosuid,nodev", id: 10 },
        { target, options: "rw,nosuid,nodev", id: 10 },
      ],
    },
    {
      filesystems: [
        { target, options: "rw,nosuid,nodev", id: 9 },
        { target, options: "ro,nosuid,nodev", id: 10 },
      ],
    },
    { filesystems: [{ target, options: "rw,nosuid,nodev", id: 10, parent: 1 }] },
    { filesystems: [{ target, options: "rw,nosuid,nodev" }] },
    { filesystems: [] },
  ]) {
    assert.throws(
      () => validateActionPathGuardMount(JSON.stringify(evidence), target, mountId),
      /guard mount/,
    );
  }
  assert.throws(
    () => validateActionPathGuardMount("not-json", target, mountId),
    /malformed/,
  );
});

test("settles queued network evidence in a fixed monotonic four-read window", () => {
  const initial = {
    ...report,
    counters: { total_violations: 0, sampled_violations: 0 },
  };
  const snapshots = Array.from({ length: 4 }, (_, index) => ({
    ...initial,
    counters: {
      total_violations: index + 1,
      sampled_violations: index + 1,
    },
  }));
  let elapsed = 0n;
  let reads = 0;
  const pauses: number[] = [];
  const serviceChecks: Array<[string, unknown]> = [];

  const settled = settleResidentReport(
    "/run/fence/action-test/report.json",
    "fence-action-test.service",
    initial,
    {
      now: () => elapsed,
      pause: (milliseconds: number) => {
        pauses.push(milliseconds);
        elapsed += BigInt(milliseconds) * 1_000_000n;
      },
      read: (file: string) => {
        assert.equal(file, "/run/fence/action-test/report.json");
        return snapshots[reads++];
      },
      verifyService: (unit: string, pid: unknown) => {
        serviceChecks.push([unit, pid]);
      },
    },
  );

  assert.equal(settled, snapshots[3]);
  assert.equal(reads, 4);
  assert.deepEqual(pauses, [40, 40, 40, 40]);
  assert.equal(elapsed, 160_000_000n);
  assert.deepEqual(serviceChecks, [
    ["fence-action-test.service", 4242],
    ["fence-action-test.service", 4242],
  ]);
});

test("settles bounded block, degraded-block, and audit evidence", () => {
  const variants = [
    report,
    {
      ...report,
      status: "protected_host_block_degraded",
      readiness_status: "ready_degraded",
      setup_status: "resident_degraded",
      protection_available: false,
      container_status: "preserved_unsafe",
    },
    auditReport,
  ];

  for (const variant of variants) {
    const initial = {
      ...variant,
      counters: { total_violations: 1, sampled_violations: 1 },
    };
    const latest = {
      ...initial,
      counters: { total_violations: 2, sampled_violations: 2 },
    };
    let elapsed = 0n;
    let reads = 0;
    let serviceChecks = 0;
    const settled = settleResidentReport("/run/fence/test/report.json", "fence-test.service", initial, {
      now: () => elapsed,
      pause: (milliseconds: number) => {
        elapsed += BigInt(milliseconds) * 1_000_000n;
      },
      read: () => {
        reads += 1;
        return latest;
      },
      verifyService: () => {
        serviceChecks += 1;
      },
    });

    assert.equal(settled, latest);
    assert.equal(reads, 4);
    assert.equal(serviceChecks, 2);
  }
});

test("settles verified block and degraded-block firewall counter epochs", () => {
  const variants = [
    report,
    {
      ...report,
      status: "protected_host_block_degraded",
      readiness_status: "ready_degraded",
      setup_status: "resident_degraded",
      protection_available: false,
      container_status: "preserved_unsafe",
    },
  ];

  for (const variant of variants) {
    const initial = {
      ...variant,
      counters: { total_violations: 9, sampled_violations: 4 },
    };
    const snapshots = [
      {
        ...initial,
        ruleset_hash: "d".repeat(64),
        counters: { total_violations: 1, sampled_violations: 5 },
      },
      {
        ...initial,
        ruleset_hash: "e".repeat(64),
        counters: { total_violations: 0, sampled_violations: 6 },
      },
      {
        ...initial,
        ruleset_hash: "e".repeat(64),
        counters: { total_violations: 2, sampled_violations: 7 },
      },
      {
        ...initial,
        ruleset_hash: "f".repeat(64),
        counters: { total_violations: 1, sampled_violations: 8 },
      },
    ];
    let elapsed = 0n;
    let reads = 0;
    let serviceChecks = 0;
    const settled = settleResidentReport(
      "/run/fence/test/report.json",
      "fence-test.service",
      initial,
      {
        now: () => elapsed,
        pause: (milliseconds: number) => {
          elapsed += BigInt(milliseconds) * 1_000_000n;
        },
        read: () => snapshots[reads++],
        verifyService: () => {
          serviceChecks += 1;
        },
      },
    );

    assert.equal(settled, snapshots[3]);
    assert.equal(reads, 4);
    assert.equal(elapsed, 160_000_000n);
    assert.equal(serviceChecks, 2);
  }
});

test("rejects audit firewall resets and sampled regressions across counter epochs", () => {
  const initialBlock = {
    ...report,
    counters: { total_violations: 4, sampled_violations: 3 },
  };
  const initialAudit = {
    ...auditReport,
    counters: { total_violations: 4, sampled_violations: 3 },
  };
  const invalidSnapshots = [
    {
      initial: initialBlock,
      next: {
        ...initialBlock,
        counters: { total_violations: 3, sampled_violations: 3 },
      },
    },
    {
      initial: initialAudit,
      next: {
        ...initialAudit,
        ruleset_hash: "d".repeat(64),
        counters: { total_violations: 3, sampled_violations: 3 },
      },
    },
    {
      initial: initialBlock,
      next: {
        ...initialBlock,
        ruleset_hash: "d".repeat(64),
        counters: { total_violations: 0, sampled_violations: 2 },
      },
    },
  ];

  for (const { initial, next } of invalidSnapshots) {
    let elapsed = 0n;
    assert.throws(() => settleResidentReport(
      "/run/fence/test/report.json",
      "fence-test.service",
      initial,
      {
        now: () => elapsed,
        pause: (milliseconds: number) => {
          elapsed += BigInt(milliseconds) * 1_000_000n;
        },
        read: () => next,
        verifyService: () => {},
      },
    ), /counters decreased/);
  }
});

test("rejects swapped or decreasing reports during bounded evidence settlement", () => {
  const initial = {
    ...report,
    counters: { total_violations: 4, sampled_violations: 3 },
  };
  const invalidSnapshots: Array<[any, RegExp]> = [
    [{ ...initial, cloud: "aws" }, /identity changed/],
    [{ ...initial, policy_hash: "d".repeat(64) }, /identity changed/],
    [{ ...initial, resident_health: residentHealth({ resident_pid: 9000 }) }, /identity changed/],
    [{ ...initial, counters: { total_violations: 3, sampled_violations: 3 } }, /counters decreased/],
    [{ ...initial, counters: { total_violations: 4, sampled_violations: 2 } }, /counters decreased/],
    [{ ...initial, counters: { total_violations: -1, sampled_violations: 3 } }, /bounded network counters/],
    [{ ...initial, counters: { total_violations: 4, sampled_violations: "3" } }, /bounded network counters/],
    [{ ...initial, runtime_evidence_schema_version: 4 }, /reviewed hosted-runner profile/],
  ];

  for (const [snapshot, expected] of invalidSnapshots) {
    let elapsed = 0n;
    assert.throws(() => settleResidentReport(
      "/run/fence/test/report.json",
      "fence-test.service",
      initial,
      {
        now: () => elapsed,
        pause: (milliseconds: number) => {
          elapsed += BigInt(milliseconds) * 1_000_000n;
        },
        read: () => snapshot,
        verifyService: () => {},
      },
    ), expected);
  }
});

test("preserves a validated critical report during final evidence settlement", () => {
  const initial = {
    ...report,
    counters: { total_violations: 1, sampled_violations: 1 },
  };
  const critical = {
    ...initial,
    network_verification_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: [{
      timestamp: "unix-ms:1",
      code: "dns_block_network_drift",
      message: "DNS-mediated owned nftables state drifted after readiness",
    }],
  };
  let elapsed = 0n;
  let reads = 0;
  let serviceChecks = 0;
  const settled = settleResidentReport("/run/fence/test/report.json", "fence-test.service", initial, {
    now: () => elapsed,
    pause: (milliseconds: number) => {
      elapsed += BigInt(milliseconds) * 1_000_000n;
    },
    read: () => {
      reads += 1;
      return critical;
    },
    verifyService: () => {
      serviceChecks += 1;
    },
  });

  assert.equal(settled, critical);
  assert.equal(reads, 1);
  assert.equal(serviceChecks, 2);
  assert.throws(() => validateReport(settled, true), /critical resident findings/);
});

test("preserves validated critical evidence across a block firewall counter epoch", () => {
  const initial = {
    ...report,
    counters: { total_violations: 4, sampled_violations: 3 },
  };
  const critical = {
    ...initial,
    ruleset_hash: "d".repeat(64),
    network_verification_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    counters: { total_violations: 0, sampled_violations: 4 },
    critical_findings: [{
      timestamp: "unix-ms:1",
      code: "dns_block_network_drift",
      message: "DNS-mediated owned nftables state drifted after readiness",
    }],
  };
  let elapsed = 0n;
  let reads = 0;
  let serviceChecks = 0;
  const settled = settleResidentReport(
    "/run/fence/test/report.json",
    "fence-test.service",
    initial,
    {
      now: () => elapsed,
      pause: (milliseconds: number) => {
        elapsed += BigInt(milliseconds) * 1_000_000n;
      },
      read: () => {
        reads += 1;
        return critical;
      },
      verifyService: () => {
        serviceChecks += 1;
      },
    },
  );

  assert.equal(settled, critical);
  assert.equal(reads, 1);
  assert.equal(serviceChecks, 2);
  assert.throws(() => validateReport(settled, true), /critical resident findings/);
});

test("does not delay or reread an already critical resident report", () => {
  const critical = {
    ...report,
    counters: { total_violations: 1, sampled_violations: 1 },
    network_verification_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: [{
      timestamp: "unix-ms:1",
      code: "dns_block_network_drift",
      message: "DNS-mediated owned nftables state drifted after readiness",
    }],
  };
  let serviceChecks = 0;
  const settled = settleResidentReport("/run/fence/test/report.json", "fence-test.service", critical, {
    now: () => {
      throw new Error("critical evidence must not start a settlement clock");
    },
    pause: () => {
      throw new Error("critical evidence must not be delayed");
    },
    read: () => {
      throw new Error("critical evidence must not be reread");
    },
    verifyService: () => {
      serviceChecks += 1;
    },
  });

  assert.equal(settled, critical);
  assert.equal(serviceChecks, 1);
});

test("rejects malformed initial critical counters without delaying settlement", () => {
  const critical = {
    ...report,
    network_verification_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: [{
      timestamp: "unix-ms:1",
      code: "dns_block_network_drift",
      message: "DNS-mediated owned nftables state drifted after readiness",
    }],
  };

  for (const counters of [
    undefined,
    null,
    [],
    { total_violations: -1, sampled_violations: 0 },
    { total_violations: Number.MAX_SAFE_INTEGER + 1, sampled_violations: 0 },
    { total_violations: 0, sampled_violations: "0" },
  ]) {
    let serviceChecks = 0;
    assert.throws(() => settleResidentReport(
      "/run/fence/test/report.json",
      "fence-test.service",
      { ...critical, counters },
      {
        now: () => {
          throw new Error("malformed critical evidence must not start a settlement clock");
        },
        pause: () => {
          throw new Error("malformed critical evidence must not be delayed");
        },
        read: () => {
          throw new Error("malformed critical evidence must not be reread");
        },
        verifyService: () => {
          serviceChecks += 1;
        },
      },
    ), /bounded network counters/);
    assert.equal(serviceChecks, 1);
  }
});

test("rejects malformed or decreasing newly critical counters before reporting", () => {
  const initial = {
    ...report,
    counters: { total_violations: 4, sampled_violations: 3 },
  };
  const critical = {
    ...initial,
    network_verification_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: [{
      timestamp: "unix-ms:1",
      code: "dns_block_network_drift",
      message: "DNS-mediated owned nftables state drifted after readiness",
    }],
  };
  const invalidSnapshots: Array<[any, RegExp]> = [
    [{ ...critical, counters: undefined }, /bounded network counters/],
    [{ ...critical, counters: null }, /bounded network counters/],
    [{ ...critical, counters: { total_violations: -1, sampled_violations: 3 } }, /bounded network counters/],
    [{ ...critical, counters: { total_violations: 4, sampled_violations: "3" } }, /bounded network counters/],
    [{ ...critical, counters: { total_violations: 3, sampled_violations: 3 } }, /counters decreased/],
    [{ ...critical, counters: { total_violations: 4, sampled_violations: 2 } }, /counters decreased/],
  ];

  for (const [snapshot, expected] of invalidSnapshots) {
    let elapsed = 0n;
    let reads = 0;
    let serviceChecks = 0;
    assert.throws(() => settleResidentReport(
      "/run/fence/test/report.json",
      "fence-test.service",
      initial,
      {
        now: () => elapsed,
        pause: (milliseconds: number) => {
          elapsed += BigInt(milliseconds) * 1_000_000n;
        },
        read: () => {
          reads += 1;
          return snapshot;
        },
        verifyService: () => {
          serviceChecks += 1;
        },
      },
    ), expected);
    assert.equal(reads, 1);
    assert.equal(serviceChecks, 1);
  }
});

test("rejects malformed initial counters and an unverifiable final resident service", () => {
  for (const counters of [
    undefined,
    null,
    [],
    { total_violations: 0, sampled_violations: -1 },
    { total_violations: Number.MAX_SAFE_INTEGER + 1, sampled_violations: 0 },
  ]) {
    assert.throws(() => settleResidentReport(
      "/run/fence/test/report.json",
      "fence-test.service",
      { ...report, counters },
      { verifyService: () => {} },
    ), /bounded network counters/);
  }

  let checks = 0;
  let elapsed = 0n;
  const initial = {
    ...report,
    counters: { total_violations: 0, sampled_violations: 0 },
  };
  assert.throws(() => settleResidentReport(
    "/run/fence/test/report.json",
    "fence-test.service",
    initial,
    {
      now: () => elapsed,
      pause: (milliseconds: number) => {
        elapsed += BigInt(milliseconds) * 1_000_000n;
      },
      read: () => initial,
      verifyService: () => {
        checks += 1;
        if (checks === 2) {
          throw new Error("resident service changed");
        }
      },
    },
  ), /resident service changed/);
  assert.equal(checks, 2);
});

test("never exceeds the fixed evidence reread count when a monotonic clock stalls", () => {
  const initial = {
    ...report,
    counters: { total_violations: 0, sampled_violations: 0 },
  };
  let reads = 0;
  let pauses = 0;

  const settled = settleResidentReport("/run/fence/test/report.json", "fence-test.service", initial, {
    now: () => 0n,
    pause: () => {
      pauses += 1;
    },
    read: () => {
      reads += 1;
      return initial;
    },
    verifyService: () => {},
  });

  assert.equal(settled, initial);
  assert.equal(reads, 4);
  assert.equal(pauses, 4);
});

test("setup and post require one reviewed cloud across readiness, resident and DNS evidence", () => {
  for (const base of [report, auditReport]) {
    for (const cloud of ["aws", "azure"]) {
      const current = { ...base, cloud };
      const ready = readinessFor(current);
      const dns = dnsEvidenceFor(current);
      assert.equal(validateReport(current), current);
      assert.equal(validateReady(ready, current), ready);
      assert.equal(validateReady(ready, current, "post"), ready);
      validateDnsCloud(dns, current);
      assert.equal(validateDnsEvidence(dns, current), dns);
      const wrongCloud = cloud === "aws" ? "azure" : "aws";
      for (const invalid of [undefined, null, "", "gcp", "AWS", ["aws"], "private_fixture_value\n::error::injected", wrongCloud]) {
        if (invalid !== wrongCloud) {
          assert.throws(() => validateReport({ ...current, cloud: invalid }), /reviewed hosted-runner profile/);
        }
        const mismatched = { ...ready, cloud: invalid };
        assert.throws(() => validateReady(mismatched, current), /readiness identity/);
        assert.throws(() => validateReady(mismatched, current, "post"), /readiness identity/);
        const invalidDns = { ...dns, cloud: invalid };
        assert.throws(() => validateDnsCloud(invalidDns, current), /DNS cloud does not match/);
        assert.throws(() => validateDnsEvidence(invalidDns, current), /DNS cloud does not match/);
      }
    }
  }
});

test("validates stable runtime evidence", () => {
  validateReport(report);
  const dnsEvidence = dnsEvidenceFor(report);
  validateDnsEvidence(dnsEvidence, report);
  validateReport(auditReport);
  validateDnsEvidence(dnsEvidenceFor(auditReport), auditReport);
  assert.throws(() => validateReport({ ...report, resident_health: auditReport.resident_health }), /worker set/);
  assert.throws(() => validateReport({ ...auditReport, resident_health: report.resident_health }), /worker set/);
  assert.throws(
    () => validateDnsEvidence({ ...dnsEvidence, docker_dns_routing: "not_present" }, report),
    /worker set/,
  );
  const degradedReport = {
    ...report,
    status: "protected_host_block_degraded",
    readiness_status: "ready_degraded",
    setup_status: "resident_degraded",
    protection_available: false,
    container_status: "preserved_unsafe",
  };
  assert.throws(
    () => validateDnsEvidence(dnsEvidenceFor(degradedReport, {
      docker_dns_routing: "not_present",
    }), degradedReport),
    /worker set/,
  );
  const dockerHealth = residentHealth({}, true);
  for (const preserved of [auditReport, degradedReport]) {
    const withDocker = { ...preserved, resident_health: residentHealth({}, true, preserved.mode) };
    validateDnsEvidence(dnsEvidenceFor(withDocker), withDocker);
  }
  const unexpectedDocker = { ...report, resident_health: dockerHealth };
  assert.throws(() => validateDnsEvidence(dnsEvidenceFor(unexpectedDocker), unexpectedDocker), /worker set/);
  assert.throws(() => validateDnsEvidence(dnsEvidenceFor(unexpectedDocker, {
    docker_dns_routing: "local_root_resident_mediator",
  }), unexpectedDocker), /worker set/);
  validateReady({
    runtime_evidence_schema_version: 5,
    cloud: report.cloud,
    status: "ready",
    mode: report.mode,
    allow_github_artifacts: false,
    hosted_egress_active: false,
    additional_unix_sockets: false,
    platform_profile_id: "github_hosted_workflow_bootstrap_v5",
    profile_realization_id: "github_hosted_workflow_bootstrap_dns_provenance_v5",
    policy_hash_schema_version: report.policy_hash_schema_version,
    policy_hash: report.policy_hash,
    base_ruleset_hash: report.base_ruleset_hash,
    ruleset_hash: report.ruleset_hash,
    protection_available: true,
    resident_health: report.resident_health,
  }, report);
  validateReady({
    runtime_evidence_schema_version: 5,
    cloud: report.cloud,
    status: "ready",
    mode: report.mode,
    allow_github_artifacts: false,
    hosted_egress_active: false,
    additional_unix_sockets: false,
    platform_profile_id: "github_hosted_workflow_bootstrap_v5",
    profile_realization_id: "github_hosted_workflow_bootstrap_dns_provenance_v5",
    policy_hash_schema_version: report.policy_hash_schema_version,
    policy_hash: report.policy_hash,
    base_ruleset_hash: report.base_ruleset_hash,
    ruleset_hash: "d".repeat(64),
    protection_available: true,
    resident_health: report.resident_health,
  }, report);
  assert.throws(() => validateReport({ ...report, critical_findings: [{}] }), /critical resident findings/);
  assert.throws(
    () => validateReport({ ...report, network_verification_status: "critical_drift", critical_findings: [{}] }),
    /critical resident findings/,
  );
  assert.throws(() => validateReport({ ...report, network_verification_status: "critical_drift" }), /verified network state/);
  assert.throws(() => validateReport({ ...report, critical_findings_truncated: true }), /bounded critical findings/);
  assert.throws(() => validateReport({ ...report, sudo_status: "preserved_verified" }), /inconsistent/);
  assert.throws(() => validateReport({ ...report, runtime_evidence_schema_version: 1 }), /profile/);
  assert.throws(() => validateReport({ ...report, policy_hash_schema_version: 3 }), /profile/);
  assert.throws(
    () => validateDnsEvidence({ ...dnsEvidence, runtime_evidence_schema_version: 1 }, report),
    /does not match/,
  );
  validateDnsEvidence({
    ...dnsEvidence,
    runner_authorized_results_storage: [{
      hostname: "productionresultssa8.blob.core.windows.net",
      authorization_origin: "pinned_runner_worker_dns",
    }],
    results_storage_authorization_count: 1,
  }, report);
  for (const hostname of [
    "productionresultssa19.blob.core.windows.net",
    "productionresultssa13.blob.core.windows.net",
    "productionresultssa9.blob.core.windows.net",
    "productionresultssa15.blob.core.windows.net",
    "productionresultssa17.blob.core.windows.net",
  ]) {
    assert.throws(
      () => validateDnsEvidence({
        ...dnsEvidence,
        runner_authorized_results_storage: [{
          hostname,
          authorization_origin: "pinned_runner_worker_dns",
        }],
        results_storage_authorization_count: 1,
      }, report),
      /invalid results-storage authorization/,
    );
  }
  const wildcardPolicy = {
    exact: [],
    user_wildcards: [
      {
        pattern: "*.*.docker.io",
        suffix: "docker.io",
        prefix_labels: 2,
        transports: [{ protocol: "udp", port: 53 }],
      },
      {
        pattern: "*.docker.io",
        suffix: "docker.io",
        prefix_labels: 1,
        transports: [
          { protocol: "tcp", port: 443 },
          { protocol: "udp", port: 53 },
        ],
      },
    ],
    allow_dynamic_githubapp_suffix: true,
    allow_github_artifacts: false,
  };
  validateDnsEvidence({
    ...dnsEvidence,
    hostname_policy: wildcardPolicy,
    bounded_user_wildcard_authorizations: ["auth.docker.io", "registry-1.docker.io"],
    observations: [{
      hostname: "auth.docker.io",
      policy_classification: "user_wildcard_allowlist",
    }],
  }, report);
  validateDnsEvidence({
    ...dnsEvidence,
    hostname_policy: wildcardPolicy,
    bounded_user_wildcard_authorizations: Array.from(
      { length: 8 },
      (_, index) => `host-${index}.docker.io`,
    ),
    bounded_user_wildcard_authorizations_truncated: true,
    user_wildcard_request_rejections: 1,
  }, report);
  for (const invalidWildcardEvidence of [
    {
      bounded_user_wildcard_authorizations: ["registry-1.docker.io", "auth.docker.io"],
    },
    {
      bounded_user_wildcard_authorizations: ["auth.docker.io", "auth.docker.io"],
    },
    {
      bounded_user_wildcard_authorizations: ["*.docker.io"],
    },
    {
      bounded_user_wildcard_authorizations: Array.from(
        { length: 9 },
        (_, index) => `host-${index}.docker.io`,
      ),
    },
    {
      bounded_user_wildcard_authorizations_truncated: true,
      user_wildcard_request_rejections: 0,
    },
    {
      bounded_user_wildcard_authorizations_truncated: false,
      user_wildcard_request_rejections: 1,
    },
    {
      observations: [{
        hostname: "*.docker.io",
        policy_classification: "user_wildcard_allowlist",
      }],
    },
    {
      observations: [{
        hostname: "auth.docker.io",
        policy_classification: "unreviewed",
      }],
    },
  ]) {
    assert.throws(
      () => validateDnsEvidence({ ...dnsEvidence, ...invalidWildcardEvidence }, report),
      /DNS evidence/,
    );
  }
  assert.throws(
    () => validateDnsEvidence({
      ...dnsEvidence,
      hostname_policy: {
        ...wildcardPolicy,
        user_wildcards: [{
          pattern: "*.*.*.docker.io",
          suffix: "docker.io",
          prefix_labels: 3,
          transports: [{ protocol: "tcp", port: 443 }],
        }],
      },
    }, report),
    /wildcard policy/,
  );
  assert.throws(
    () => validateDnsEvidence({
      ...dnsEvidence,
      runner_authorized_results_storage: [{
        hostname: "example.blob.core.windows.net",
        authorization_origin: "pinned_runner_worker_dns",
      }],
      results_storage_authorization_count: 1,
    }, report),
    /invalid results-storage authorization/,
  );
  assert.throws(
    () => validateDnsEvidence({
      ...dnsEvidence,
      runner_authorized_results_storage: [{
        hostname: "productionresultssa8.blob.core.windows.net",
        authorization_origin: "workflow_dns",
      }],
      results_storage_authorization_count: 1,
    }, report),
    /invalid results-storage authorization/,
  );
  assert.throws(
    () => validateDnsEvidence({ ...dnsEvidence, results_storage_authorization_count: 1 }, report),
    /bounded runner provenance/,
  );
  assert.throws(
    () => validateDnsEvidence({
      ...dnsEvidence,
      resident_health: residentHealth({ resident_pid: 7 }),
    }, report),
    /resident process/,
  );
  assert.throws(
    () => validateReady({ status: "ready" }, report),
    /does not declare the GitHub artifact compatibility policy/,
  );
});

test("validates bounded GitHub artifact authorizations against the opted-in policy", () => {
  const artifactReport = githubArtifactReport();
  const authorizations = [
    {
      hostname: "productionresultssa10.blob.core.windows.net",
      authorization_origin: "opt_in_github_artifact_dns",
    },
    {
      hostname: "productionresultssa11.blob.core.windows.net",
      authorization_origin: "opt_in_github_artifact_dns",
    },
    {
      hostname: "productionresultssa12.blob.core.windows.net",
      authorization_origin: "pinned_runner_worker_dns",
    },
    {
      hostname: "productionresultssa14.blob.core.windows.net",
      authorization_origin: "pinned_runner_worker_dns",
    },
  ];
  const artifactDns = dnsEvidenceFor(artifactReport, {
    runner_authorized_results_storage: authorizations,
    results_storage_authorization_count: authorizations.length,
    observations: [
      {
        hostname: authorizations[0].hostname,
        policy_classification: "artifact_authorized_results_storage",
      },
      {
        hostname: authorizations[1].hostname,
        policy_classification: "artifact_authorized_results_storage_cname_derived",
      },
    ],
  });

  assert.equal(validateReport(artifactReport), artifactReport);
  const ready = readinessFor(artifactReport);
  assert.equal(validateReady(ready, artifactReport), ready);
  assert.equal(validateDnsEvidence(artifactDns, artifactReport), artifactDns);
  assert.throws(
    () => validateDnsEvidence(dnsEvidenceFor(artifactReport, {
      runner_authorized_results_storage: [
        ...authorizations,
        {
          hostname: "productionresultssa16.blob.core.windows.net",
          authorization_origin: "opt_in_github_artifact_dns",
        },
      ],
      results_storage_authorization_count: 5,
    }), artifactReport),
    /bounded runner provenance/,
  );
});

test("additional socket evidence stays bound to the original mode across setup and post", () => {
  for (const baseline of [report, auditReport]) {
    for (const present of [false, true]) {
      const candidate = { ...baseline, additional_unix_sockets: present };
      validateReport(candidate);
      validateReady(readinessFor(candidate), candidate);
      validateIsolationState(candidate, String(candidate.hosted_egress_active), String(present));
      for (const value of [undefined, null, "private_fixture_value"]) {
        assert.throws(() => validateReport({ ...candidate, additional_unix_sockets: value }), /additional socket evidence/);
      }
      for (const value of [!present, undefined, "private_fixture_value"]) {
        assert.throws(() => validateReady({ ...readinessFor(candidate), additional_unix_sockets: value }, candidate), /readiness identity/);
        assert.throws(() => validateIsolationState(candidate, String(candidate.hosted_egress_active), String(value)), /additional socket evidence/);
      }
    }
  }
});

test("automatic isolation preserves the mode and binds activation across setup, DNS and post", () => {
  for (const baseline of [report, auditReport]) {
    const active = { ...baseline, hosted_egress_active: true };
    for (const candidate of [baseline, active, { ...baseline, cloud: "aws" }]) {
      validateReport(candidate);
      validateIsolationState(candidate, String(candidate.hosted_egress_active), "false");
      validateReady(readinessFor(candidate), candidate);
      validateDnsEvidence(dnsEvidenceFor(candidate), candidate);
      for (const state of [undefined, String(!candidate.hosted_egress_active), "TRUE"]) {
        assert.throws(() => validateIsolationState(candidate, state, "false"), /activity changed/);
      }
    }
    const wrongProtection = { protection_available: !active.protection_available };
    assert.throws(() => validateReport({ ...active, ...wrongProtection }), /mode and control status/);
    assert.throws(() => validateDnsCloud(dnsEvidenceFor(active, wrongProtection), active), /DNS evidence does not match/);
    assert.throws(() => validateDnsCloud(dnsEvidenceFor(baseline), active), /DNS hosted egress evidence/);
    assert.equal(parsedStructuredNetworkReport(active, dnsEvidenceFor(active)).result, "healthy");
    assert.match(summaryLines(active, dnsEvidenceFor(active)).join("\n"),
      active.mode === "audit" ? /Hosted networking .*Observed/ : /Hosted networking .*Isolated/);
    const critical = { ...active, resident_health: { ...active.resident_health, status: "critical" } };
    assert.match(summaryLines(critical, dnsEvidenceFor(critical)).join("\n"), /Hosted networking .*Unverified/);
    for (const change of [
      { cloud: "aws" },
      { allow_hosted_egress: true },
      { limitations: ["hosted_egress_compatibility_reduces_assurance"] },
      ...[undefined, "true", null].map(value => ({ hosted_egress_active: value })),
    ]) {
      assert.throws(() => validateReport({ ...active, ...change }), /hosted egress evidence/);
      assert.throws(() => validateReady({ ...readinessFor(active), ...change }, active), /hosted egress evidence/);
      assert.throws(() => validateDnsEvidence(dnsEvidenceFor(active, change), active), /hosted egress evidence|DNS cloud/);
    }
    for (const phase of ["setup", "post"]) {
      assert.throws(() => validateReady(readinessFor(baseline), active, phase), /readiness identity/);
      assert.throws(() => validateReady(readinessFor(active), baseline, phase), /readiness identity/);
    }
  }
});

test("audit requires DNS evidence even when the pair was absent", (t: any) => {
  t.mock.method(fs, "existsSync", () => false);
  const paths = runtimePaths("action-test");
  for (const active of [false, true]) {
    const audit = { ...auditReport, hosted_egress_active: active };
    const output = captureStdout(() => assert.throws(
      () => verifyFinalEvidence(audit, paths), /audit-mode DNS evidence is missing/,
    ));
    assert.doesNotMatch(output, /Fence evidence verified|FENCE_REPORT_JSON/);
  }
});

test("post rejects a hosted isolation change during settlement", () => {
  const paths = runtimePaths("action-test");
  for (const active of [false, true]) {
    const initial = {
      ...report,
      hosted_egress_active: active,
      counters: { total_violations: 0, sampled_violations: 0 },
    };
    assert.throws(() => settleResidentReport(paths.report, paths.unit, initial, {
      now: () => 0n,
      pause: () => {},
      read: () => ({ ...initial, hosted_egress_active: !active }),
      verifyService: () => {},
    }), /identity changed/);
  }
});

test("fails closed when GitHub artifact policy and resident evidence disagree", () => {
  const artifactReport = githubArtifactReport();
  const artifactDns = dnsEvidenceFor(artifactReport);
  const artifactReady = readinessFor(artifactReport);

  for (const invalidReport of [
    githubArtifactReport({ allow_github_artifacts: undefined }),
    githubArtifactReport({ allow_github_artifacts: "true" }),
    githubArtifactReport({ limitations: [] }),
    githubArtifactReport({ limitations: githubArtifactCompatibilityLimitations.slice(0, 2) }),
    githubArtifactReport({
      limitations: [
        ...githubArtifactCompatibilityLimitations,
        githubArtifactCompatibilityLimitations[0],
      ],
    }),
    {
      ...report,
      limitations: [...githubArtifactCompatibilityLimitations],
    },
  ]) {
    assert.throws(
      () => validateReport(invalidReport),
      /GitHub artifact (?:compatibility|data-egress) policy/,
    );
  }

  assert.throws(
    () => validateReport(githubArtifactReport({
      status: "protected_host_audit_observation",
      mode: "audit",
      readiness_status: "ready_observation_only",
      setup_status: "resident_observation_only",
      protection_available: false,
      sudo_status: "preserved_verified",
      container_status: "preserved_verified",
    })),
    /cannot enable GitHub artifact compatibility in audit mode/,
  );

  assert.throws(
    () => validateReady({
      ...artifactReady,
      allow_github_artifacts: false,
      limitations: [],
    }, artifactReport),
    /readiness identity/,
  );
  assert.throws(
    () => validateReady({ ...artifactReady, limitations: [] }, artifactReport),
    /does not disclose the GitHub artifact data-egress policy/,
  );

  assert.throws(
    () => validateDnsEvidence(dnsEvidenceFor(report), artifactReport),
    /does not match the resident report/,
  );
  assert.throws(
    () => validateDnsEvidence({ ...artifactDns, limitations: [] }, artifactReport),
    /does not disclose the GitHub artifact data-egress policy/,
  );
  assert.throws(
    () => validateDnsEvidence({
      ...artifactDns,
      hostname_policy: {
        ...(artifactDns.hostname_policy as Record<string, unknown>),
        allow_github_artifacts: false,
      },
    }, artifactReport),
    /bounded wildcard policy/,
  );
});

test("rejects artifact-origin storage access and classifications in strict mode", () => {
  const strictDns = dnsEvidenceFor(report);
  const unauthorizedAccount = {
    hostname: "productionresultssa10.blob.core.windows.net",
    authorization_origin: "opt_in_github_artifact_dns",
  };

  assert.throws(
    () => validateDnsEvidence({
      ...strictDns,
      runner_authorized_results_storage: [unauthorizedAccount],
      results_storage_authorization_count: 1,
    }, report),
    /invalid results-storage authorization/,
  );
  for (const classification of [
    "artifact_authorized_results_storage",
    "artifact_authorized_results_storage_cname_derived",
  ]) {
    assert.throws(
      () => validateDnsEvidence({
        ...strictDns,
        observations: [{
          hostname: unauthorizedAccount.hostname,
          policy_classification: classification,
        }],
      }, report),
      /invalid hostname observation/,
    );
  }
  for (const hostname of [
    "unrelated.blob.core.windows.net",
    "productionresultssa10.blob.core.windows.net.evil.example",
    "productionresultssa123456.blob.core.windows.net",
    "*.blob.core.windows.net",
  ]) {
    const artifactReport = githubArtifactReport();
    assert.throws(
      () => validateDnsEvidence(dnsEvidenceFor(artifactReport, {
        runner_authorized_results_storage: [{
          hostname,
          authorization_origin: "opt_in_github_artifact_dns",
        }],
        results_storage_authorization_count: 1,
      }), artifactReport),
      /invalid results-storage authorization/,
    );
  }
});

test("validates fresh resident worker and service identity evidence", () => {
  const now = 2_000_000;
  const health = {
    status: "healthy",
    resident_pid: 4242,
    verification_sequence: 9,
    last_successful_verification_unix_milliseconds: now - 5_000,
    verification_interval_seconds: 5,
    workers: [
      { name: "docker_tcp_dns", status: "running" },
      { name: "docker_udp_dns", status: "running" },
      { name: "host_checks", status: "running" },
      { name: "host_tcp_dns", status: "running" },
      { name: "host_udp_dns", status: "running" },
      { name: "host_udp_forward_1", status: "running" },
      { name: "host_udp_forward_2", status: "running" },
      { name: "hostname_refresh", status: "running" },
      { name: "process_attribution", status: "running" },
    ],
  };
  validateResidentHealth(health, now);
  validateResidentHealth({
    ...health,
    workers: health.workers.filter((worker) => !worker.name.startsWith("docker_")),
  }, now);
  validateResidentHealth({ ...health, status: "critical" }, now, true);
  const failedWorkerHealth = {
    ...health,
    status: "critical",
    workers: health.workers.map((worker) =>
      worker.name === "process_attribution" ? { ...worker, status: "failed" } : worker
    ),
  };
  validateResidentHealth(failedWorkerHealth, now, true);
  assert.throws(() => validateResidentHealth(failedWorkerHealth, now), /invalid or unhealthy/);
  validateResidentUnitStatus("ActiveState=active\nSubState=running\nMainPID=4242\n", 4242);
  assert.throws(
    () => validateResidentHealth({ ...health, status: "critical" }, now),
    /invalid or unhealthy/,
  );
  assert.throws(
    () => validateResidentHealth({ ...health, last_successful_verification_unix_milliseconds: now - 20_001 }, now),
    /stale/,
  );
  assert.throws(
    () => validateResidentHealth({ ...health, last_successful_verification_unix_milliseconds: now + 5_001 }, now),
    /stale/,
  );
  assert.throws(
    () => validateResidentHealth({ ...health, workers: health.workers.slice(1) }, now),
    /worker set/,
  );
  assert.throws(
    () => validateResidentHealth({
      ...health,
      workers: health.workers.map((worker) =>
        worker.name === "host_udp_dns" ? { ...worker, status: "failed" } : worker
      ),
    }, now),
    /worker health/,
  );
  for (const required of ["process_attribution", "host_checks", "host_udp_forward_1", "host_udp_forward_2"]) {
    assert.throws(
      () => validateResidentHealth({
        ...health,
        workers: health.workers.filter((worker) => worker.name !== required),
      }, now),
      /worker set/,
    );
  }
  assert.throws(
    () => validateResidentHealth({
      ...health,
      workers: health.workers.map((worker) =>
        worker.name === "process_attribution" ? { ...worker, status: "failed" } : worker
      ),
    }, now),
    /worker health/,
  );
  assert.throws(
    () => validateResidentUnitStatus("ActiveState=inactive\nSubState=dead\nMainPID=4242\n", 4242),
    /not active/,
  );
  assert.throws(
    () => validateResidentUnitStatus("ActiveState=active\nSubState=running\nMainPID=7\n", 4242),
    /not active/,
  );
  assert.throws(
    () => validateResidentUnitStatus("ActiveState=active\nSubState=running\n", 4242),
    /incomplete/,
  );
});

test("renders a canonical healthy structured network report from bounded evidence", () => {
  const currentReport = {
    ...report,
    findings: [
      {
        timestamp: "unix-ms:1",
        mode: "block",
        classification: "rejected",
        family: "ipv4",
        protocol: "tcp",
        remote_address: "192.0.2.44",
        remote_port: 443,
        rule_class: "undeclared_new_egress",
        local_attribution: {
          status: "attributed",
          actor_class: "runner",
          pid: 4242,
          executable_basename: "curl",
        },
      },
      {
        timestamp: "unix-ms:2",
        mode: "block",
        classification: "rejected",
        family: "ipv6",
        protocol: "udp",
        remote_address: "2001:db8::44",
        remote_port: 53,
        rule_class: "undeclared_new_egress",
      },
    ],
    findings_truncated: false,
  };
  const dnsEvidence = {
    observations: [
      {
        hostname: "github.com",
        query_type: "a",
        policy_classification: "platform_profile",
        occurrences: 2,
        resolved_addresses: ["192.0.2.1"],
      },
      {
        hostname: "blocked.example.com",
        query_type: "a",
        policy_classification: "outside_policy",
        occurrences: 1,
        resolved_addresses: ["192.0.2.44"],
      },
    ],
    observations_truncated: false,
    blocked_non_profile_query_count: 1,
  };

  const document = parsedStructuredNetworkReport(currentReport, dnsEvidence);
  assert.deepEqual(Object.keys(document), [
    "schema_version",
    "mode",
    "result",
    "controls",
    "network",
    "warnings",
    "omissions",
    "suggested_allowlist",
  ]);
  assert.equal(document.schema_version, 1);
  assert.equal(document.mode, "block");
  assert.equal(document.result, "healthy");
  assert.deepEqual(document.controls, {
    network: "verified",
    sudo: "disabled_verified",
    containers: "disabled_verified",
    protection_available: true,
    readiness: "ready",
    resident_health: "healthy",
  });

  const allowed = document.network.find((row: any) => row.destination === "github.com");
  assert.deepEqual(Object.keys(allowed), [
    "destination_kind",
    "destination",
    "decision",
    "activities",
    "actors",
    "count",
  ]);
  assert.equal(allowed.destination_kind, "hostname");
  assert.equal(allowed.decision, "allowed");
  assert.deepEqual(allowed.activities, [{ kind: "dns_query", query_type: "a", count: 2 }]);

  const blocked = document.network.find((row: any) => row.destination === "blocked.example.com");
  assert.equal(blocked.destination_kind, "hostname");
  assert.equal(blocked.decision, "blocked");
  assert.deepEqual(blocked.activities, [
    { kind: "dns_query", query_type: "a", count: 1 },
    { kind: "connection_attempt", protocol: "tcp", port: 443, count: 1 },
  ]);
  assert.deepEqual(blocked.actors, [{ label: "runner: curl (PID 4242)", count: 1 }]);

  const directIp = document.network.find((row: any) => row.destination === "2001:db8::44");
  assert.equal(directIp.destination_kind, "ip");
  assert.equal(directIp.decision, "blocked");
  assert.deepEqual(directIp.activities, [
    { kind: "connection_attempt", protocol: "udp", port: 53, count: 1 },
  ]);
  assert.deepEqual(document.suggested_allowlist, []);
  assert.equal(document.omissions.network_rows, 0);
  assert.equal(document.omissions.source_truncated, false);
  assert.equal(document.warnings.github_artifact_uploads_enabled, false);
  assert.equal(document.warnings.github_artifact_authorizations, 0);

  const humanReport = networkReportLines(currentReport, dnsEvidence).join("\n");
  assert.match(humanReport, /Fence network report: healthy/);
  assert.match(humanReport, /Decision \| Destination \| Activity \| Actor/);
  assert.match(humanReport, /github\.com/);
  assert.match(humanReport, /blocked\.example\.com/);
  assert.match(humanReport, /blocked \| blocked\.example\.com \| .* \| runner: curl \(PID 4242\)/);
  assert.match(humanReport, /2001:db8::44/);
  assert.doesNotMatch(humanReport, /intentional data-egress channel/);
});

test("keeps expected results-storage DNS refusals visible without warning", () => {
  const hostname = "productionresultssa8.blob.core.windows.net";
  const dnsEvidence = dnsEvidenceFor(report, {
    observations: [{
      hostname,
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 2,
      resolved_addresses: [],
    }],
    blocked_non_profile_query_count: 2,
    results_storage_request_rejections: 2,
  });

  validateDnsEvidence(dnsEvidence, report);
  assert.deepEqual(resultsStorageWarnings(dnsEvidence), []);
  const document = parsedStructuredNetworkReport(report, dnsEvidence);
  assert.equal(document.schema_version, 1);
  assert.equal(document.result, "healthy");
  assert.equal(document.warnings.results_storage_rejections, 2);
  assert.equal(document.warnings.results_storage_attribution_failures, 0);
  assert.equal(document.warnings.results_storage_authorizations_truncated, false);
  assert.deepEqual(document.network, [{
    destination_kind: "hostname",
    destination: hostname,
    decision: "blocked",
    activities: [{ kind: "dns_query", query_type: "a", count: 2 }],
    actors: [],
    count: 2,
  }]);

  const summary = summaryLines(report, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟢 Fence Summary/);
  assert.match(summary, /\| `productionresultssa8\.blob\.core\.windows\.net` \| ⛔ Blocked \| 2 A queries \|/);
  assert.doesNotMatch(summary, /### 🟡 Fence Summary|#### Warnings/);

  const humanReport = networkReportLines(report, dnsEvidence).join("\n");
  assert.match(humanReport, /^Fence network report: healthy/m);
  assert.match(humanReport, /blocked \| productionresultssa8\.blob\.core\.windows\.net \| 2 A queries \| -/);

  const line = structuredReportLine(report, dnsEvidence);
  const output = captureStdout(() => {
    for (const reportLine of networkReportLines(report, dnsEvidence)) {
      actionLog.info(reportLine);
    }
    actionLog.structuredRecord(line);
    for (const warning of resultsStorageWarnings(dnsEvidence)) {
      actionLog.warning(warning);
    }
  });
  assert.deepEqual(
    output.split("\n").filter((outputLine) => outputLine.startsWith("FENCE_REPORT_JSON=")),
    [line],
  );
  assert.doesNotMatch(output, /^::warning::/m);
  assert.equal(captureResultsStorageWarnings(dnsEvidence), "");
});

test("warns when results-storage caller attribution fails", () => {
  const dnsEvidence = dnsEvidenceFor(report, {
    observations: [{
      hostname: "productionresultssa8.blob.core.windows.net",
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 1,
      resolved_addresses: [],
    }],
    blocked_non_profile_query_count: 1,
    results_storage_attribution_failures: 1,
    results_storage_request_rejections: 1,
  });

  validateDnsEvidence(dnsEvidence, report);
  assert.deepEqual(resultsStorageWarnings(dnsEvidence), [
    "Fence could not attribute 1 GitHub results-storage DNS request(s)",
  ]);
  const document = parsedStructuredNetworkReport(report, dnsEvidence);
  assert.equal(document.result, "warning");
  assert.equal(document.warnings.results_storage_attribution_failures, 1);
  assert.equal(document.warnings.results_storage_rejections, 1);
  assert.equal(document.network[0].decision, "blocked");

  const summary = summaryLines(report, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟡 Fence Summary/);
  assert.match(summary, /GitHub results-storage requests could not be attributed \| `1`/);
  assert.match(summary, /GitHub results-storage requests were rejected \| `1`/);
  assert.equal(
    captureResultsStorageWarnings(dnsEvidence),
    "::warning::Fence could not attribute 1 GitHub results-storage DNS request(s)\n",
  );
});

test("warns when the results-storage authorization capacity is exhausted", () => {
  const authorizations = [8, 10, 11, 12].map((account) => ({
    hostname: `productionresultssa${account}.blob.core.windows.net`,
    authorization_origin: "pinned_runner_worker_dns",
  }));
  const capacityWarning =
    "Fence denied additional GitHub results-storage requests after reaching the 4-account authorization limit";

  for (const requestRejections of [0, 1]) {
    const dnsEvidence = dnsEvidenceFor(report, {
      runner_authorized_results_storage: authorizations,
      results_storage_authorization_count: authorizations.length,
      runner_authorized_results_storage_truncated: true,
      results_storage_request_rejections: requestRejections,
    });

    validateDnsEvidence(dnsEvidence, report);
    assert.deepEqual(resultsStorageWarnings(dnsEvidence), [capacityWarning]);
    const document = parsedStructuredNetworkReport(report, dnsEvidence);
    assert.equal(document.result, "warning");
    assert.equal(document.warnings.results_storage_attribution_failures, 0);
    assert.equal(document.warnings.results_storage_rejections, requestRejections);
    assert.equal(document.warnings.results_storage_authorizations_truncated, true);

    const summary = summaryLines(report, dnsEvidence).join("\n");
    assert.match(summary, /^### 🟡 Fence Summary/);
    assert.match(summary, /Additional results-storage accounts were denied after the authorization limit/);
    if (requestRejections > 0) {
      assert.match(summary, /GitHub results-storage requests were rejected \| `1`/);
    } else {
      assert.doesNotMatch(summary, /GitHub results-storage requests were rejected/);
    }
    assert.equal(
      captureResultsStorageWarnings(dnsEvidence),
      `::warning::${capacityWarning}\n`,
    );
  }
});

test("reports exhausted audit results-storage capacity without claiming a request was denied", () => {
  const authorizations = [8, 10, 11, 12].map((account) => ({
    hostname: `productionresultssa${account}.blob.core.windows.net`,
    authorization_origin: "pinned_runner_worker_dns",
  }));
  const hostname = "productionresultssa14.blob.core.windows.net";
  const dnsEvidence = dnsEvidenceFor(auditReport, {
    observations: [{
      hostname,
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 1,
      resolved_addresses: ["198.51.100.14"],
    }],
    runner_authorized_results_storage: authorizations,
    runner_authorized_results_storage_truncated: true,
    results_storage_authorization_count: authorizations.length,
    results_storage_request_rejections: 0,
  });
  const capacityWarning =
    "Fence observed additional GitHub results-storage requests that would exceed the 4-account authorization limit in block mode";

  validateReport(auditReport);
  validateDnsEvidence(dnsEvidence, auditReport);
  assert.deepEqual(resultsStorageWarnings(dnsEvidence), [capacityWarning]);

  const document = parsedStructuredNetworkReport(auditReport, dnsEvidence);
  assert.equal(document.schema_version, 1);
  assert.equal(document.mode, "audit");
  assert.equal(document.result, "warning");
  assert.equal(document.warnings.results_storage_attribution_failures, 0);
  assert.equal(document.warnings.results_storage_rejections, 0);
  assert.equal(document.warnings.results_storage_authorizations_truncated, true);
  assert.deepEqual(document.network, [{
    destination_kind: "hostname",
    destination: hostname,
    decision: "would_block",
    activities: [{ kind: "dns_query", query_type: "a", count: 1 }],
    actors: [],
    count: 1,
  }]);

  const summary = summaryLines(auditReport, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟡 Fence Summary/);
  assert.match(summary, /Additional results-storage accounts would exceed the authorization limit in block mode/);
  assert.doesNotMatch(summary, /results-storage accounts were denied|results-storage requests were rejected/i);

  const humanReport = networkReportLines(auditReport, dnsEvidence).join("\n");
  assert.match(humanReport, /Fence network report: warning/);
  assert.match(humanReport, /would_block \| productionresultssa14\.blob\.core\.windows\.net/);

  assert.equal(
    captureResultsStorageWarnings(dnsEvidence),
    `::warning::${capacityWarning}\n`,
  );
});

test("reports independent results-storage attribution and capacity warnings", () => {
  const authorizations = [8, 10, 11, 12].map((account) => ({
    hostname: `productionresultssa${account}.blob.core.windows.net`,
    authorization_origin: "pinned_runner_worker_dns",
  }));
  const dnsEvidence = dnsEvidenceFor(report, {
    runner_authorized_results_storage: authorizations,
    results_storage_authorization_count: authorizations.length,
    runner_authorized_results_storage_truncated: true,
    results_storage_attribution_failures: 2,
    results_storage_request_rejections: 3,
  });

  validateDnsEvidence(dnsEvidence, report);
  assert.deepEqual(resultsStorageWarnings(dnsEvidence), [
    "Fence could not attribute 2 GitHub results-storage DNS request(s)",
    "Fence denied additional GitHub results-storage requests after reaching the 4-account authorization limit",
  ]);
  const document = parsedStructuredNetworkReport(report, dnsEvidence);
  assert.equal(document.result, "warning");
  assert.equal(document.warnings.results_storage_attribution_failures, 2);
  assert.equal(document.warnings.results_storage_rejections, 3);
  assert.equal(document.warnings.results_storage_authorizations_truncated, true);

  const summary = summaryLines(report, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟡 Fence Summary/);
  assert.match(summary, /GitHub results-storage requests could not be attributed \| `2`/);
  assert.match(summary, /GitHub results-storage requests were rejected \| `3`/);
  assert.match(summary, /Additional results-storage accounts were denied after the authorization limit/);
  assert.equal(
    captureResultsStorageWarnings(dnsEvidence),
    "::warning::Fence could not attribute 2 GitHub results-storage DNS request(s)\n" +
      "::warning::Fence denied additional GitHub results-storage requests after reaching the 4-account authorization limit\n",
  );
});

test("reports GitHub artifact compatibility as intentionally reduced assurance", () => {
  const artifactReport = githubArtifactReport();
  const artifactHostname = "productionresultssa10.blob.core.windows.net";
  const pinnedHostname = "productionresultssa11.blob.core.windows.net";
  const authorizations = [
    { hostname: artifactHostname, authorization_origin: "opt_in_github_artifact_dns" },
    { hostname: pinnedHostname, authorization_origin: "pinned_runner_worker_dns" },
  ];
  const artifactDns = dnsEvidenceFor(artifactReport, {
    runner_authorized_results_storage: authorizations,
    results_storage_authorization_count: authorizations.length,
    observations: [{
      hostname: artifactHostname,
      query_type: "a",
      policy_classification: "artifact_authorized_results_storage",
      occurrences: 2,
      resolved_addresses: ["192.0.2.10"],
    }],
  });

  validateReport(artifactReport);
  validateDnsEvidence(artifactDns, artifactReport);
  const document = parsedStructuredNetworkReport(artifactReport, artifactDns);
  assert.equal(document.schema_version, 1);
  assert.equal(document.mode, "block");
  assert.equal(document.result, "warning");
  assert.equal(document.controls.protection_available, true);
  assert.equal(document.controls.network, "verified");
  assert.equal(document.controls.sudo, "disabled_verified");
  assert.equal(document.controls.containers, "disabled_verified");
  assert.equal(document.warnings.github_artifact_uploads_enabled, true);
  assert.equal(document.warnings.github_artifact_authorizations, 1);
  assert.equal(document.network.find((row: any) =>
    row.destination === artifactHostname
  ).decision, "allowed");

  const summary = summaryLines(artifactReport, artifactDns).join("\n");
  assert.match(summary, /^### 🟡 Fence Summary/);
  assert.doesNotMatch(summary, /^### 🟢 Fence Summary/m);
  assert.match(summary, /\| GitHub artifact uploads \| ⚠️ Enabled/);
  assert.match(summary, /intentional data-egress channel/);
  assert.match(summary, /1 of 4 storage accounts authorized/);
  assert.match(summary, /productionresultssa10\.blob\.core\.windows\.net/);

  const humanReport = networkReportLines(artifactReport, artifactDns).join("\n");
  assert.match(humanReport, /^Fence network report: warning/m);
  assert.match(humanReport, /GitHub artifact uploads: enabled; intentional data-egress channel/);
  assert.match(humanReport, /1 of 4 storage accounts authorized/);
  assert.match(humanReport, /allowed \| productionresultssa10\.blob\.core\.windows\.net/);
  assert.doesNotMatch(`${summary}\n${humanReport}`, /sig=|token=|https:\/\//i);

  const optedInWithoutUploads = parsedStructuredNetworkReport(
    artifactReport,
    dnsEvidenceFor(artifactReport),
  );
  assert.equal(optedInWithoutUploads.result, "warning");
  assert.equal(optedInWithoutUploads.warnings.github_artifact_uploads_enabled, true);
  assert.equal(optedInWithoutUploads.warnings.github_artifact_authorizations, 0);
  assert.match(
    summaryLines(artifactReport, dnsEvidenceFor(artifactReport)).join("\n"),
    /0 of 4 storage accounts authorized/,
  );
});

test("never reports artifact-only DNS classifications as allowed in strict mode", () => {
  for (const policyClassification of [
    "artifact_authorized_results_storage",
    "artifact_authorized_results_storage_cname_derived",
  ]) {
    const strictDocument = parsedStructuredNetworkReport(report, {
      observations: [{
        hostname: "productionresultssa10.blob.core.windows.net",
        query_type: "a",
        policy_classification: policyClassification,
        occurrences: 1,
        resolved_addresses: [],
      }],
      observations_truncated: false,
    });
    assert.equal(strictDocument.network[0].decision, "blocked");
  }
});

test("reports degraded and critical security states without claiming healthy protection", () => {
  const degraded = {
    ...report,
    status: "protected_host_block_degraded",
    readiness_status: "ready_degraded",
    setup_status: "resident_degraded",
    protection_available: false,
    container_status: "preserved_unsafe",
  };
  const degradedDocument = parsedStructuredNetworkReport(degraded, {
    observations: [],
    observations_truncated: false,
  });
  assert.equal(degradedDocument.mode, "block");
  assert.equal(degradedDocument.result, "warning");
  assert.equal(degradedDocument.controls.protection_available, false);
  assert.equal(degradedDocument.controls.containers, "preserved_unsafe");
  assert.match(networkReportLines(degraded).join("\n"), /Fence network report: warning/);

  const critical = {
    ...report,
    network_verification_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: [{
      timestamp: "unix-ms:1",
      code: "owned_nftables_state_missing",
      message: "Fence-owned network state changed after readiness.",
    }],
  };
  const criticalDocument = parsedStructuredNetworkReport(critical, {
    observations: [],
    observations_truncated: false,
  });
  assert.equal(criticalDocument.result, "critical");
  assert.equal(criticalDocument.controls.network, "critical_drift");
  assert.equal(criticalDocument.controls.resident_health, "critical");
  assert.equal(criticalDocument.warnings.critical_findings, 1);
  assert.deepEqual(criticalDocument.warnings.critical_codes, ["owned_nftables_state_missing"]);
  assert.match(networkReportLines(critical).join("\n"), /Fence network report: critical/);
  assert.throws(() => validateReport(critical, true), /critical resident findings/);
});

test("reports source-produced sudo and container drift in every runtime mode", () => {
  const modes = [
    report,
    {
      ...report,
      status: "protected_host_block_degraded",
      readiness_status: "ready_degraded",
      setup_status: "resident_degraded",
      protection_available: false,
      container_status: "preserved_unsafe",
    },
    auditReport,
  ];

  for (const currentMode of modes) {
    for (const controls of [
      ["sudo_status"],
      ["container_status"],
      ["sudo_status", "container_status"],
    ]) {
      const critical = {
        ...currentMode,
        ...Object.fromEntries(controls.map((control) => [control, "critical_drift"])),
        resident_health: residentHealth(
          { status: "critical" }, currentMode.status === "protected_host_block_degraded",
          currentMode.mode,
        ),
        critical_findings: controls.map((control, index) => ({
          timestamp: `unix-ms:${index + 1}`,
          code: `dns_${currentMode.mode === "audit" ? "audit" : "block"}_${
            control === "sudo_status" ? "sudo" : "container"
          }_drift`,
          message: "Resident control verification detected drift.",
        })),
      };

      assert.equal(validateReport(critical, false), critical);
      const dns = dnsEvidenceFor(critical);
      validateDnsEvidence(dns, critical);
      const document = parsedStructuredNetworkReport(critical, dns);
      assert.equal(document.mode, currentMode.mode);
      assert.equal(document.result, "critical");
      assert.equal(document.controls.resident_health, "critical");
      assert.equal(
        document.controls.sudo,
        controls.includes("sudo_status") ? "critical_drift" : currentMode.sudo_status,
      );
      assert.equal(
        document.controls.containers,
        controls.includes("container_status") ? "critical_drift" : currentMode.container_status,
      );
      assert.equal(document.warnings.critical_findings, controls.length);
      assert.match(networkReportLines(critical).join("\n"), /Fence network report: critical/);
      assert.throws(() => validateReport(critical, true), /critical resident findings/);
    }
  }
});

test("reports bounded source-truncated critical findings and still fails closed", () => {
  const critical = {
    ...report,
    sudo_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: Array.from({ length: 64 }, (_, index) => ({
      timestamp: `unix-ms:${index + 1}`,
      code: "dns_block_sudo_drift",
      message: "Resident sudo verification detected drift.",
    })),
    critical_findings_truncated: true,
  };

  assert.equal(validateReport(critical, false), critical);
  const document = parsedStructuredNetworkReport(critical, {
    observations: [],
    observations_truncated: false,
  });
  assert.equal(document.result, "critical");
  assert.equal(document.controls.sudo, "critical_drift");
  assert.equal(document.warnings.critical_findings, 64);
  assert.deepEqual(
    document.warnings.critical_codes,
    Array.from({ length: 5 }, () => "dns_block_sudo_drift"),
  );
  assert.equal(document.omissions.critical_codes, 59);
  assert.equal(document.omissions.source_truncated, true);
  assert.match(networkReportLines(critical).join("\n"), /truncated/i);
  assert.throws(() => validateReport(critical, true), /critical resident findings/);
});

test("rejects unbounded, inconsistent, and unsupported critical report evidence", () => {
  const finding = {
    timestamp: "unix-ms:1",
    code: "dns_block_sudo_drift",
    message: "Resident sudo verification detected drift.",
  };
  const critical = {
    ...report,
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: [finding],
  };
  const audit = {
    ...auditReport,
    resident_health: residentHealth({ status: "critical" }, false, "audit"),
    critical_findings: [finding],
  };

  for (const invalid of [
    { ...report, sudo_status: "critical_drift" },
    { ...report, container_status: "critical_drift" },
    { ...report, resident_health: residentHealth({ status: "critical" }) },
    { ...critical, resident_health: residentHealth() },
    {
      ...critical,
      resident_health: residentHealth({
        status: "critical",
        last_successful_verification_unix_milliseconds: Date.now() - 20_001,
      }),
    },
    { ...critical, critical_findings_truncated: "true" },
    { ...critical, critical_findings_truncated: true },
    {
      ...critical,
      critical_findings: Array.from({ length: 63 }, () => finding),
      critical_findings_truncated: true,
    },
    {
      ...critical,
      critical_findings: Array.from({ length: 65 }, () => finding),
    },
    { ...critical, network_verification_status: "critical_invented" },
    { ...critical, sudo_status: "preserved_verified" },
    { ...critical, container_status: "preserved_verified" },
    { ...audit, network_verification_status: "critical_dynamic_update_failed" },
  ]) {
    assert.throws(() => validateReport(invalid, false));
    assert.throws(() => structuredReportLine(invalid));
  }

  for (const currentMode of [
    critical,
    {
      ...critical,
      status: "protected_host_block_degraded",
      readiness_status: "ready_degraded",
      setup_status: "resident_degraded",
      protection_available: false,
      container_status: "preserved_unsafe",
    },
  ]) {
    const dynamicUpdateFailure = {
      ...currentMode,
      network_verification_status: "critical_dynamic_update_failed",
    };
    assert.equal(validateReport(dynamicUpdateFailure, false), dynamicUpdateFailure);
    assert.equal(parsedStructuredNetworkReport(dynamicUpdateFailure).result, "critical");
    assert.throws(() => validateReport(dynamicUpdateFailure, true), /critical resident findings/);
  }
});

test("renders audit network decisions and hostname and direct-IP allowlist suggestions", () => {
  const audit = {
    ...auditReport,
    findings: [
      {
        timestamp: "unix-ms:1",
        mode: "audit",
        classification: "would_block",
        family: "ipv4",
        protocol: "tcp",
        remote_address: "203.0.113.10",
        remote_port: 443,
        rule_class: "undeclared_new_egress",
      },
      {
        timestamp: "unix-ms:2",
        mode: "audit",
        classification: "would_block",
        family: "ipv6",
        protocol: "udp",
        remote_address: "2001:db8::10",
        remote_port: 53,
        rule_class: "undeclared_new_egress",
      },
    ],
    findings_truncated: false,
  };
  const dnsEvidence = {
    observations: [{
      hostname: "api.example.com",
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 1,
      resolved_addresses: ["203.0.113.10"],
    }],
    observations_truncated: false,
  };

  const document = parsedStructuredNetworkReport(audit, dnsEvidence);
  assert.equal(document.mode, "audit");
  assert.equal(document.controls.protection_available, false);
  assert.equal(document.controls.sudo, "preserved_verified");
  assert.equal(document.controls.containers, "preserved_verified");
  assert.equal(document.network.find((row: any) => row.destination === "api.example.com").decision, "would_block");
  assert.equal(document.network.find((row: any) => row.destination === "2001:db8::10").decision, "would_block");
  assert.deepEqual(document.suggested_allowlist, [
    "api.example.com",
    "ip 2001:db8::10 udp 53",
  ]);
  const matched = {
    ...audit.findings[0],
    rule_class: "matches_recent_hostname_policy",
  };
  const matchedReport = { ...audit, findings: [matched] };
  // A known outside-policy name still gets a narrow suggestion, even on a shared IP.
  const shared = parsedStructuredNetworkReport(matchedReport, dnsEvidence);
  assert.deepEqual(shared.suggested_allowlist, ["api.example.com"]);
  const allowedDns = { observations: dnsEvidence.observations.map((observation: any) => ({
    ...observation, policy_classification: "user_allowlist",
  })) };
  const covered = parsedStructuredNetworkReport(matchedReport, allowedDns);
  assert.deepEqual(covered.suggested_allowlist, []);
  const observed = covered.network.find((row: any) => row.destination === matched.remote_address);
  assert.equal(observed.decision, "would_block");
  assert.deepEqual(observed.activities, [{
    kind: "connection_attempt", protocol: matched.protocol, port: matched.remote_port, count: 1,
  }]);
  // The post hook must not infer coverage from DNS alone (or from a different finding for the same IP).
  const unmatched = parsedStructuredNetworkReport({ ...audit, findings: [matched, audit.findings[0]] }, allowedDns);
  assert.deepEqual(unmatched.suggested_allowlist, ["ip 203.0.113.10 tcp 443"]);
  const attempts = unmatched.network.find((row: any) => row.destination === matched.remote_address);
  assert.deepEqual(attempts.activities, [{
    kind: "connection_attempt", protocol: matched.protocol, port: matched.remote_port, count: 2,
  }]);
  const query = unmatched.network.find((row: any) => row.destination === "api.example.com");
  assert.deepEqual(query.activities, [{ kind: "dns_query", query_type: "a", count: 1 }]);
  const humanReport = networkReportLines(audit, dnsEvidence).join("\n");
  assert.match(humanReport, /would.block/i);
  assert.match(humanReport, /api\.example\.com/);
  assert.match(humanReport, /2001:db8::10/);
});

test("reports runner-authorized results storage without suggesting its hostname or a broader IP allowance", () => {
  const hostname = "productionresultssa8.blob.core.windows.net";
  const address = "198.51.100.8";
  const audit = {
    ...auditReport,
    findings: [{ classification: "would_block", protocol: "tcp", remote_address: address, remote_port: 443 }],
  };
  const observation = { hostname, query_type: "a", occurrences: 1, resolved_addresses: [address] };

  for (const policy_classification of ["outside_policy", "runner_authorized_results_storage"]) {
    const dns = { observations: [{ ...observation, policy_classification }] };
    const document = parsedStructuredNetworkReport(audit, dns);
    assert.deepEqual(document.suggested_allowlist, []);
    const summary = summaryLines(audit, dns).join("\n");
    assert.doesNotMatch(summary, /View allowlist example/);
    for (const destination of [hostname, address]) {
      assert.ok(document.network.some((row: any) => row.destination === destination));
      assert.ok(summary.includes(`\`${destination}\``));
    }
  }

  // A shared address can still yield a narrow, usable suggestion. An IP alone cannot identify results storage.
  const ordinary = "downloads.example.com";
  const observations = [hostname, ordinary].map((hostname) => ({
    ...observation, hostname, policy_classification: "outside_policy",
  }));
  const shared = parsedStructuredNetworkReport(audit, { observations });
  assert.deepEqual(shared.suggested_allowlist, [ordinary]);
  const unknown = parsedStructuredNetworkReport(audit, { observations: [] });
  assert.deepEqual(unknown.suggested_allowlist, [`ip ${address} tcp 443`]);
});

test("never suggests overrides for private cloud services or root-only DNS", () => {
  const ips = ["169.254.169.254", "169.254.169.253", "fd00:ec2::254", "fd00:ec2::253", "::ffff:169.254.169.254", "168.63.129.16"];
  const findings = ips.map((remote_address) => ({
    classification: "would_block", protocol: "udp", remote_port: 53, remote_address,
  }));
  const aws = { ...auditReport, cloud: "aws", findings };
  const dns = { observations: [{
    hostname: "reserved.example.com", query_type: "a", occurrences: 1, resolved_addresses: ips, policy_classification: "outside_policy",
  }] };
  assert.deepEqual(parsedStructuredNetworkReport(aws).suggested_allowlist, []);
  assert.deepEqual(parsedStructuredNetworkReport(aws, dns).suggested_allowlist, []);
  const azure = { ...auditReport, cloud: "azure", findings: [findings[5]] };
  assert.deepEqual(parsedStructuredNetworkReport(azure).suggested_allowlist, []);
  const unrelated = { ...aws, findings: [{ ...findings[0], remote_address: "192.0.2.77" }] };
  assert.deepEqual(parsedStructuredNetworkReport(unrelated).suggested_allowlist, ["ip 192.0.2.77 udp 53"]);
});

test("reports root-only WireServer attempts without suggesting an allowlist override", () => {
  const address = "168.63.129.16";
  const ports = [80, 32526];
  const wireServer = ports.map((remote_port) => ({
    classification: "would_block", protocol: "tcp", remote_address: address, remote_port,
  }));
  const audit = { ...auditReport, findings: wireServer };
  const document = parsedStructuredNetworkReport(audit);
  assert.deepEqual(document.suggested_allowlist, []);
  const observed = document.network.find((row: any) => row.destination === address);
  assert.equal(observed.decision, "would_block");
  assert.deepEqual(new Set(observed.activities.map((activity: any) => activity.port)), new Set(ports));
  const summary = summaryLines(audit).join("\n");
  assert.ok(summary.includes(`\`${address}\``));
  assert.doesNotMatch(summary, /View allowlist example/);

  // A DNS match cannot override those tuples either. Other protocols, ports and addresses stay eligible.
  const hostname = "platform.example.com";
  const dns = { observations: [{
    hostname, query_type: "a", occurrences: 1, resolved_addresses: [address], policy_classification: "outside_policy",
  }] };
  const findings = [
    ...wireServer,
    { ...wireServer[0], protocol: "udp" },
    { ...wireServer[0], remote_port: 8080 },
    { ...wireServer[0], remote_address: "192.0.2.16" },
  ];
  const nearby = parsedStructuredNetworkReport({ ...auditReport, findings }, dns);
  assert.deepEqual(nearby.suggested_allowlist, [
    `hostname ${hostname} udp 80`, "ip 192.0.2.16 tcp 80", `${hostname}:8080`,
  ]);
});

test("retains both final denied burst destinations in one bounded warning report", () => {
  const destinations = [
    "192.0.2.1",
    "192.0.2.2",
    ...Array.from({ length: 40 }, (_, index) => `192.0.2.${index + 10}`),
  ];
  const burst = {
    ...report,
    counters: { total_violations: 42, sampled_violations: 42 },
    findings: destinations.map((destination, index) => ({
      timestamp: `unix-ms:${index + 1}`,
      mode: "block",
      classification: "rejected",
      family: "ipv4",
      protocol: "udp",
      remote_address: destination,
      remote_port: 443,
      rule_class: "undeclared_new_egress",
    })),
    findings_truncated: false,
  };
  const document = parsedStructuredNetworkReport(burst, dnsEvidenceFor(burst));

  assert.equal(document.mode, "block");
  assert.equal(document.result, "warning");
  assert.equal(document.network.length, 20);
  assert.equal(document.omissions.network_rows, 22);
  assert.equal(document.omissions.byte_budget_exceeded, false);
  assert.equal(document.omissions.source_truncated, false);
  assert.equal(document.warnings.critical_findings, 0);
  assert.equal(document.warnings.github_artifact_uploads_enabled, false);
  for (const destination of ["192.0.2.1", "192.0.2.2"]) {
    const rows = document.network.filter((row: any) => row.destination === destination);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].destination_kind, "ip");
    assert.equal(rows[0].decision, "blocked");
    assert.deepEqual(rows[0].activities, [{
      kind: "connection_attempt",
      protocol: "udp",
      port: 443,
      count: 1,
    }]);
  }
});

test("caps structured network rows and explicitly reports omitted evidence", () => {
  const dnsEvidence = {
    observations: Array.from({ length: 27 }, (_, index) => ({
      hostname: `host-${String(index).padStart(2, "0")}.example.com`,
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 1,
      resolved_addresses: [],
    })),
    observations_truncated: true,
    blocked_non_profile_query_count: 27,
  };

  const document = parsedStructuredNetworkReport(report, dnsEvidence);
  assert.equal(document.network.length, 20);
  assert.equal(document.omissions.network_rows, 7);
  assert.equal(document.omissions.source_truncated, true);
  assert.ok(document.network.every((row: any) => row.decision === "blocked"));
  assert.match(networkReportLines(report, dnsEvidence).join("\n"), /omitt|truncat/i);
});

test("distinguishes typed DNS decisions and TCP and UDP connection attempts", () => {
  const currentReport = {
    ...report,
    findings: ["tcp", "udp"].map((protocol) => ({
      timestamp: "unix-ms:1",
      mode: "block",
      classification: "rejected",
      family: "ipv4",
      protocol,
      remote_address: "203.0.113.22",
      remote_port: 443,
      rule_class: "undeclared_new_egress",
    })),
    findings_truncated: false,
  };
  const dnsEvidence = {
    observations: [
      {
        hostname: "allowed.example.com",
        query_type: "a",
        policy_classification: "user_allowlist",
        occurrences: 2,
        resolved_addresses: ["192.0.2.20"],
      },
      {
        hostname: "allowed.example.com",
        query_type: "aaaa",
        policy_classification: "user_allowlist",
        occurrences: 1,
        resolved_addresses: ["2001:db8::20"],
      },
      {
        hostname: "allowed.example.com",
        query_type: "type_15",
        policy_classification: "user_allowlist",
        occurrences: 1,
        resolved_addresses: [],
      },
      {
        hostname: "blocked.example.com",
        query_type: "a",
        policy_classification: "outside_policy",
        occurrences: 1,
        resolved_addresses: ["203.0.113.22"],
      },
    ],
    observations_truncated: false,
    blocked_non_profile_query_count: 2,
  };

  const document = parsedStructuredNetworkReport(currentReport, dnsEvidence);
  const allowed = document.network.find((row: any) =>
    row.destination === "allowed.example.com" && row.decision === "allowed"
  );
  assert.deepEqual(allowed.activities, [
    { kind: "dns_query", query_type: "a", count: 2 },
    { kind: "dns_query", query_type: "aaaa", count: 1 },
  ]);

  const blockedType = document.network.find((row: any) =>
    row.destination === "allowed.example.com" && row.decision === "blocked"
  );
  assert.deepEqual(blockedType.activities, [
    { kind: "dns_query", query_type: "type_15", count: 1 },
  ]);

  const blocked = document.network.find((row: any) => row.destination === "blocked.example.com");
  assert.ok(blocked.activities.some((activity: any) =>
    activity.kind === "connection_attempt" && activity.protocol === "tcp" && activity.port === 443
  ));
  assert.ok(blocked.activities.some((activity: any) =>
    activity.kind === "connection_attempt" && activity.protocol === "udp" && activity.port === 443
  ));
});

test("reports bounded firewall, wildcard, and results-storage warning counters", () => {
  const dnsEvidence = {
    observations: [],
    observations_truncated: false,
    materialization_request_rejections: 2,
    materialization_rejection_reasons: rejectionReasons({ capacity: 2 }),
    user_wildcard_request_rejections: 3,
    bounded_user_wildcard_authorizations_truncated: true,
    results_storage_attribution_failures: 4,
    results_storage_request_rejections: 5,
    runner_authorized_results_storage_truncated: true,
  };

  const document = parsedStructuredNetworkReport(report, dnsEvidence);
  assert.equal(document.result, "warning");
  assert.equal(document.warnings.materialization_rejections, 2);
  assert.deepEqual(document.warnings.materialization_rejection_reasons, rejectionReasons({ capacity: 2 }));
  assert.equal(document.warnings.wildcard_rejections, 3);
  assert.equal(document.warnings.wildcard_authorizations_truncated, true);
  assert.equal(document.warnings.results_storage_attribution_failures, 4);
  assert.equal(document.warnings.results_storage_rejections, 5);
  assert.equal(document.warnings.results_storage_authorizations_truncated, true);
  assert.equal(document.warnings.critical_findings, 0);
  assert.match(networkReportLines(report, dnsEvidence).join("\n"), /Fence network report: warning/);
});

test("counts only fixed reasons for unmappable audit findings without changing decisions", () => {
  const nativeReasons = [
    "short_header",
    "invalid_ipv4_header",
    "ipv4_fragment",
    "unsupported_ipv4_protocol",
    "unsupported_ipv6_header",
    "unknown_ip_version",
  ];
  const unavailable = {
    mode: "audit",
    classification: "would_block",
    family: "ipv6",
    protocol: "unknown_or_unparsed",
    remote_address: null,
    remote_port: null,
    rule_class: "endpoint_unavailable_from_prefix",
  };
  const hostileReasons = [
    "::error::credential-example\n::set-env name=EXAMPLE::unsafe",
    "__proto__", "constructor", "toString",
    { ipv4_fragment: 999 }, null, undefined,
  ];
  const available = {
    ...unavailable,
    family: "ipv4",
    protocol: "tcp",
    remote_address: "192.0.2.10",
    remote_port: 443,
    // A reason on a usable tuple must not hide or reclassify it.
    unparsed_reason: "short_header",
  };
  const audit = {
    ...auditReport,
    findings: [
      ...nativeReasons.map((unparsed_reason) => ({ ...unavailable, unparsed_reason })),
      ...hostileReasons.map((unparsed_reason) => ({ ...unavailable, unparsed_reason })),
      { ...available, remote_port: 0 },
      available,
    ],
  };
  const dns = { observations: [], observations_truncated: false };
  const document = parsedStructuredNetworkReport(audit, dns);
  const reasons = document.omissions.unparsed_finding_reasons;
  assert.deepEqual(reasons, {
    ...Object.fromEntries(nativeReasons.map((reason) => [reason, 1])),
    invalid_port: 1,
    unrecognized: hostileReasons.length,
  });
  assert.equal(Object.values(reasons).reduce((sum: number, count: any) => sum + count, 0), document.omissions.unparsed_findings);
  assert.equal(document.result, "healthy");
  assert.deepEqual(document.suggested_allowlist, ["ip 192.0.2.10 tcp 443"]);
  assert.equal(document.network[0].decision, "would_block");
  assert.deepEqual(document.network[0].activities, [{ kind: "connection_attempt", protocol: "tcp", port: 443, count: 1 }]);

  const line = structuredReportLine(audit, dns);
  const human = networkReportLines(audit, dns).join("\n");
  const summary = summaryLines(audit, dns).join("\n");
  for (const text of [line, human, summary]) {
    assert.doesNotMatch(text, /credential-example|set-env|__proto__|constructor|toString|999/);
  }
  assert.match(human, /non-TCP\/UDP IPv4 packet: 1/);
  assert.match(human, /reason unavailable:/);
  for (const text of [human, summary]) {
    assert.match(text, /IPv6 traffic Fence could not map to a destination: 1/);
  }
  assert.equal(line, structuredReportLine(audit, dns));

  const onlyUnavailable = { ...audit, findings: [audit.findings[0]] };
  const emptySummary = summaryLines(onlyUnavailable, dns).join("\n");
  assert.match(emptySummary, /No reportable network activity/);
  assert.match(emptySummary, /could not be mapped to an endpoint.*short packet header: 1/);
  assert.doesNotMatch(emptySummary, /IPv4 fragment: 0|View allowlist example/);

  // The pre-existing count covers would-block observations only, even in degraded block.
  for (const standardBlock of [true, false]) {
    const block = {
      ...report,
      ...(standardBlock ? {} : {
        status: "protected_host_block_degraded",
        readiness_status: "ready_degraded",
        setup_status: "resident_degraded",
        container_status: "preserved_unsafe",
        protection_available: false,
      }),
      findings: audit.findings.map((finding) => ({ ...finding, mode: "block", classification: "rejected" })),
    };
    const result = parsedStructuredNetworkReport(block, dns);
    assert.equal(result.omissions.unparsed_findings, 0);
    assert.ok(Object.values(result.omissions.unparsed_finding_reasons).every((count) => count === 0));
    assert.equal(result.network[0].decision, "blocked");
    assert.doesNotMatch(networkReportLines(block, dns).join("\n"), /Unparsed network findings|packet header/);
  }
});

test("post requires the readiness commit even when the final resident report looks healthy", (t: any) => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-readiness-commit-"));
  const paths = { ...runtimePaths("action-test"), ready: path.join(temporary, "ready.json") };
  const current = { ...report, resident_health: residentHealth() };
  const publish = () => publishPostEvidence(current, { observations: [] }, paths);
  try {
    assert.equal(captureStdout(() => assert.throws(publish, /readiness commit marker/)), "");
    writeRootOwnedTestReadiness(t, paths.ready, current);
    fs.writeFileSync(paths.ready, "invalid private bytes");
    assert.equal(captureStdout(() => assert.throws(publish, /readiness commit marker/)), "");
    const marker = readinessFor(current);
    const health = current.resident_health;
    for (const [override, error] of [
      [{ base_ruleset_hash: "e".repeat(64) }, /readiness identity/],
      [{ resident_health: { ...health, verification_sequence: Number(health.verification_sequence) + 1 } }, /resident process/],
      [{ resident_health: { ...health, resident_pid: Number(health.resident_pid) + 1 } }, /resident process/],
    ] as [object, RegExp][]) {
      fs.writeFileSync(paths.ready, JSON.stringify({ ...marker, ...override }));
      assert.equal(captureStdout(() => assert.throws(publish, error)), "");
    }
    fs.writeFileSync(paths.ready, JSON.stringify(marker));
    fs.chmodSync(paths.ready, 0o666);
    assert.equal(captureStdout(() => assert.throws(publish, /readiness commit marker/)), "");
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test("post validates an old readiness commit with a fresh dynamic ruleset and reports later critical worker drift", (t: any) => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-post-summary-"));
  const summaryPath = path.join(temporary, "summary");
  fs.writeFileSync(summaryPath, "");
  const verifiedAt = 10_000_000;
  const currentReport = {
    ...report,
    resident_health: { ...report.resident_health, last_successful_verification_unix_milliseconds: verifiedAt },
  };
  let clockCalls = 0;
  t.mock.method(Date, "now", () => verifiedAt + (clockCalls++ === 0 ? 19_999 : 20_001));
  const previousSummaryPath = process.env.GITHUB_STEP_SUMMARY;
  process.env.GITHUB_STEP_SUMMARY = summaryPath;
  try {
    const paths = { ...runtimePaths("action-test"), ready: path.join(temporary, "ready.json") };
    writeRootOwnedTestReadiness(t, paths.ready, {
      ...currentReport,
      ruleset_hash: "d".repeat(64),
      resident_health: {
        ...currentReport.resident_health,
        verification_sequence: 1,
        last_successful_verification_unix_milliseconds: verifiedAt - 3_600_000,
      },
    });
    const output = captureStdout(() => publishPostEvidence(currentReport, { observations: [] }, paths));
    const records = output.split("\n").filter((line: string) => line.startsWith("FENCE_REPORT_JSON="));
    assert.equal(records.length, 1);
    const document = JSON.parse(records[0].slice("FENCE_REPORT_JSON=".length));
    assert.match(output, new RegExp(`Fence network report: ${document.result}`));
    assert.match(output, /Fence evidence verified/);
    assert.equal(clockCalls, 1);
    const healthySummary = summaryLines(currentReport, { observations: [] }).join("\n");
    assert.equal(fs.readFileSync(summaryPath, "utf8"), healthySummary);

    const staleOutput = captureStdout(() => {
      assert.throws(() => publishPostEvidence(currentReport, { observations: [] }, paths), /stale/);
    });
    assert.equal(staleOutput, "");
    assert.equal(fs.readFileSync(summaryPath, "utf8"), healthySummary);

    const criticalReport = {
      ...currentReport,
      resident_health: {
        ...currentReport.resident_health,
        status: "critical",
        last_successful_verification_unix_milliseconds: verifiedAt + 20_000,
        workers: (currentReport.resident_health.workers as any[]).map((worker, index) =>
          index === 0 ? { ...worker, status: "failed" } : worker
        ),
      },
      critical_findings: [{ code: "dns_tcp_listener_failed", message: "Verified worker drift" }],
    };
    const criticalOutput = captureStdout(() => {
      assert.throws(() => publishPostEvidence(criticalReport, { observations: [] }, paths), /critical resident findings/);
    });
    assert.match(criticalOutput, /FENCE_REPORT_JSON=.*"result":"critical"/);
    assert.doesNotMatch(criticalOutput, /Fence evidence verified/);
    assert.equal(fs.readFileSync(summaryPath, "utf8"), healthySummary + summaryLines(criticalReport, { observations: [] }).join("\n"));
  } finally {
    if (previousSummaryPath === undefined) delete process.env.GITHUB_STEP_SUMMARY;
    else process.env.GITHUB_STEP_SUMMARY = previousSummaryPath;
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test("keeps the verified job-log report available when the job summary cannot be written", (t: any) => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-post-summary-"));
  const summaryPath = path.join(temporary, "summary");
  const linkPath = path.join(temporary, "symlink");
  const previousSummaryPath = process.env.GITHUB_STEP_SUMMARY;
  const paths = { ...runtimePaths("action-test"), ready: path.join(temporary, "ready.json") };
  const currentReport = { ...report, resident_health: residentHealth() };
  try {
    writeRootOwnedTestReadiness(t, paths.ready, currentReport);
    fs.writeFileSync(summaryPath, "unchanged");
    fs.symlinkSync(summaryPath, linkPath);
    for (const unavailablePath of [path.join(temporary, "missing"), linkPath, "/dev/null"]) {
      process.env.GITHUB_STEP_SUMMARY = unavailablePath;
      const output = captureStdout(() => publishPostEvidence(currentReport, { observations: [] }, paths));
      assert.equal(output.split("\n").filter((line: string) => line.startsWith("FENCE_REPORT_JSON=")).length, 1);
      assert.match(output, /could not write the job summary; see the job log for the report/);
      assert.match(output, /Fence evidence verified/);
      assert.doesNotMatch(output, /ENOENT|ELOOP|\/dev\/null|fence-post-summary-/);
    }
    assert.equal(fs.readFileSync(summaryPath, "utf8"), "unchanged");

    process.env.GITHUB_STEP_SUMMARY = summaryPath;
    t.mock.method(fs, "appendFileSync", () => { throw new Error("sensitive filesystem detail"); });
    const criticalReport = {
      ...currentReport,
      network_verification_status: "critical_drift",
      resident_health: residentHealth({ status: "critical" }),
      critical_findings: [{ code: "owned_nftables_state_missing", message: "Verified drift" }],
    };
    const output = captureStdout(() => {
      assert.throws(() => publishPostEvidence(criticalReport, { observations: [] }, paths), /critical resident findings/);
    });
    assert.equal(output.split("\n").filter((line: string) => line.startsWith("FENCE_REPORT_JSON=")).length, 1);
    assert.match(output, /"result":"critical"/);
    assert.match(output, /could not write the job summary/);
    assert.doesNotMatch(output, /Fence evidence verified|sensitive filesystem detail/);
  } finally {
    if (previousSummaryPath === undefined) delete process.env.GITHUB_STEP_SUMMARY;
    else process.env.GITHUB_STEP_SUMMARY = previousSummaryPath;
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test("preserves the fixed byte budget by pruning whole network rows explicitly", () => {
  const hostnames = Array.from({ length: 20 }, (_, index) =>
    `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.host-${index}.example.com`
  );
  const dnsEvidence = {
    observations: hostnames.map((hostname, index) => ({
      hostname,
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 1,
      resolved_addresses: [`198.51.100.${index + 1}`],
    })),
    observations_truncated: false,
    blocked_non_profile_query_count: hostnames.length,
  };
  const currentReport = {
    ...report,
    findings: hostnames.flatMap((_, index) => Array.from({ length: 4 }, (_, actorIndex) => ({
      timestamp: "unix-ms:1",
      mode: "block",
      classification: "rejected",
      family: "ipv4",
      protocol: "tcp",
      remote_address: `198.51.100.${index + 1}`,
      remote_port: 443,
      rule_class: "undeclared_new_egress",
      local_attribution: {
        status: "attributed",
        actor_class: "runner",
        pid: 1000 + (index * 4) + actorIndex,
        executable_basename: `worker-${index}-${actorIndex}-${"x".repeat(108)}`,
      },
    }))),
    findings_truncated: false,
  };

  const line = structuredReportLine(currentReport, dnsEvidence);
  const document = parsedStructuredNetworkReport(currentReport, dnsEvidence);
  assert.ok(Buffer.byteLength(line, "utf8") <= MAX_STRUCTURED_REPORT_BYTES);
  assert.equal(document.result, "warning");
  assert.equal(document.omissions.byte_budget_exceeded, true);
  assert.ok(document.network.length < hostnames.length);
  assert.equal(document.omissions.network_rows, hostnames.length - document.network.length);
  assert.doesNotMatch(line, /\.\.\.\[truncated\]/);
  const humanReport = networkReportLines(currentReport, dnsEvidence).join("\n");
  assert.match(humanReport, /omitt/i);
  assert.match(humanReport, /truncat/i);

  const audit = {
    ...currentReport,
    ...auditReport,
    findings: [
      ...currentReport.findings.map((finding) => ({ ...finding, mode: "audit", classification: "would_block" })),
      { mode: "audit", classification: "would_block", unparsed_reason: "ipv4_fragment" },
    ],
  };
  const auditLine = structuredReportLine(audit, dnsEvidence);
  const bounded = parsedStructuredNetworkReport(audit, dnsEvidence);
  assert.ok(Buffer.byteLength(auditLine, "utf8") <= MAX_STRUCTURED_REPORT_BYTES);
  assert.equal(bounded.omissions.byte_budget_exceeded, true);
  assert.equal(bounded.omissions.unparsed_findings, 1);
  assert.equal(bounded.omissions.unparsed_finding_reasons.ipv4_fragment, 1);
  assert.equal(Object.values(bounded.omissions.unparsed_finding_reasons).reduce((sum: number, count: any) => sum + count, 0), bounded.omissions.unparsed_findings);
});

test("reports missing DNS evidence and unretained observations without inventing hostnames", () => {
  const audit = {
    ...auditReport,
    findings: [{
      timestamp: "unix-ms:1",
      mode: "audit",
      classification: "would_block",
      family: "ipv4",
      protocol: "udp",
      remote_address: "192.0.2.10",
      remote_port: 443,
      rule_class: "undeclared_new_egress",
    }],
    findings_truncated: false,
  };

  const missingDns = parsedStructuredNetworkReport(audit);
  assert.equal(missingDns.omissions.dns_evidence_missing, true);
  assert.equal(missingDns.network.find((row: any) => row.destination === "192.0.2.10").destination_kind, "ip");

  const unretained = parsedStructuredNetworkReport(audit, {
    observations: [],
    observations_truncated: false,
    excluded_unretained_query_count: 3,
  });
  const unretainedRow = unretained.network.find((row: any) => row.destination_kind === "unretained");
  assert.notEqual(unretainedRow, undefined);
  assert.equal(unretainedRow.destination, null);
  assert.equal(unretainedRow.decision, "would_block");
  assert.equal(unretainedRow.count, 3);
});

test("reports a blocked numeric-looking DNS name by count, never as a hostname or connection", () => {
  const dns = dnsEvidenceFor(report, { excluded_unretained_query_count: 1, blocked_non_profile_query_count: 1 });
  const validated = validateDnsEvidence(dns, report);
  const { network } = parsedStructuredNetworkReport(report, validated);
  assert.equal(network.length, 1);
  assert.equal(network[0].destination_kind, "unretained");
  assert.equal(network[0].destination, null);
  assert.equal(network[0].decision, "blocked");
  assert.deepEqual(network[0].activities, [{ kind: "dns_query", query_type: null, count: 1 }]);

  assert.throws(
    () => validateDnsEvidence({
      ...dns,
      observations: [{ hostname: "192.0.2.1", policy_classification: "outside_policy" }],
    }, report),
    /invalid hostname observation/,
  );
});

test("excludes payloads, command arguments, private paths, and unsafe actors from reports", () => {
  const marker = "sensitive-example-marker";
  const currentReport = {
    ...report,
    findings: [{
      timestamp: "unix-ms:1",
      mode: "block",
      classification: "rejected",
      family: "ipv4",
      protocol: "tcp",
      remote_address: "203.0.113.10",
      remote_port: 443,
      rule_class: "undeclared_new_egress",
      ignored_payload: marker,
      command_line: marker,
      local_attribution: {
        status: "attributed",
        actor_class: "runner",
        pid: 4242,
        executable_basename: "../../unsafe-executable",
        executable_path: `/example/private/${marker}`,
        command_line: marker,
        parent_executable_basenames: [marker],
      },
    }],
    findings_truncated: false,
  };
  const dnsEvidence = {
    observations: [{
      hostname: "example.com",
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 1,
      resolved_addresses: ["203.0.113.10"],
      ignored_payload: marker,
    }],
    observations_truncated: false,
  };

  const line = structuredReportLine(currentReport, dnsEvidence);
  const humanReport = networkReportLines(currentReport, dnsEvidence).join("\n");
  assert.doesNotMatch(line, new RegExp(marker));
  assert.doesNotMatch(line, /unsafe-executable|example\/private|command_line|ignored_payload/);
  assert.doesNotMatch(humanReport, new RegExp(marker));
  assert.doesNotMatch(humanReport, /unsafe-executable|example\/private|command_line|ignored_payload/);
  assert.doesNotMatch(line, /[\r\n\u0000-\u001f\u007f]/);
  assert.ok(Buffer.byteLength(line, "utf8") <= MAX_STRUCTURED_REPORT_BYTES);
});

test("renders a concise healthy block results table without raw evidence fields", () => {
  const dnsEvidence = {
    observations: [
      {
        hostname: "github.com",
        query_type: "a",
        policy_classification: "platform_profile",
        occurrences: 2,
        resolved_addresses: ["192.0.2.1"],
      },
      {
        hostname: "api.github.com",
        query_type: "aaaa",
        policy_classification: "platform_profile",
        occurrences: 1,
        resolved_addresses: ["2001:db8::1"],
      },
      {
        hostname: "productionresultssa8.blob.core.windows.net",
        query_type: "a",
        policy_classification: "runner_authorized_results_storage",
        occurrences: 1,
        resolved_addresses: ["192.0.2.8"],
      },
      {
        hostname: "result-storage-cname.example.net",
        query_type: "aaaa",
        policy_classification: "runner_authorized_results_storage_cname_derived",
        occurrences: 1,
        resolved_addresses: ["2001:db8::17"],
      },
      {
        hostname: "auth.docker.io",
        query_type: "a",
        policy_classification: "user_wildcard_allowlist",
        occurrences: 1,
        resolved_addresses: ["192.0.2.18"],
      },
      {
        hostname: "codeload.github.com",
        query_type: "a",
        policy_classification: "outside_policy",
        occurrences: 1,
        resolved_addresses: [],
      },
      {
        hostname: "github.com",
        query_type: "type_15",
        policy_classification: "platform_profile",
        occurrences: 1,
        resolved_addresses: [],
      },
    ],
    observations_truncated: false,
    blocked_non_profile_query_count: 2,
  };
  const summary = summaryLines(report, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟢 Fence Summary/);
  assert.match(summary, /#### Controls/);
  assert.match(summary, /\| Mode \| 🔒 Block \|/);
  assert.match(summary, /\| Outbound network \| ✅ Restricted \|/);
  assert.match(summary, /\| Passwordless sudo \| ✅ Disabled \|/);
  assert.match(summary, /\| Docker\/container access \| ✅ Disabled \|/);
  assert.match(summary, /#### Network activity/);
  assert.match(summary, /\| `github.com` \| ✅ Allowed \| 2 A queries \|/);
  assert.match(summary, /\| `github.com` \| ⛔ Blocked \| 1 TYPE15 query \|/);
  assert.match(summary, /\| `api.github.com` \| ✅ Allowed \| 1 AAAA query \|/);
  assert.match(summary, /\| `productionresultssa8.blob.core.windows.net` \| ✅ Allowed \| 1 A query \|/);
  assert.match(summary, /\| `result-storage-cname.example.net` \| ✅ Allowed \| 1 AAAA query \|/);
  assert.match(summary, /\| `auth.docker.io` \| ✅ Allowed \| 1 A query \|/);
  assert.match(summary, /\| `codeload.github.com` \| ⛔ Blocked \| 1 A query \|/);
  assert.equal(summary.match(/Fence Summary/g)?.length, 1);
  assert.doesNotMatch(summary, /Fence local evidence/);
  assert.doesNotMatch(summary, /critical findings/i);
  assert.doesNotMatch(summary, /platform profile/i);
  assert.doesNotMatch(summary, /readiness/i);
  assert.doesNotMatch(summary, /protected_host_block/);
  assert.doesNotMatch(summary, /Fence limited outbound traffic/);
  assert.doesNotMatch(summaryLines({ ...report, mode: "block\n| injected" }).join("\n"), /\n\| injected/);
});

test("renders degraded and critical summaries without a healthy signal", () => {
  const degraded = {
    ...report,
    status: "protected_host_block_degraded",
    readiness_status: "ready_degraded",
    setup_status: "resident_degraded",
    protection_available: false,
    container_status: "preserved_unsafe",
  };
  validateReport(degraded);
  const degradedSummary = summaryLines(degraded).join("\n");
  assert.match(degradedSummary, /^### 🟡 Fence Summary/);
  assert.doesNotMatch(degradedSummary, /🟢|🔒 Block|✅ Restricted/);
  assert.match(degradedSummary, /⚠️ Block with Docker available/);
  assert.match(degradedSummary, /⚠️ Host traffic filtered; Docker can bypass Fence/);
  assert.match(degradedSummary, /\| Passwordless sudo \| ✅ Disabled \|/);
  assert.match(degradedSummary, /\| Docker\/container access \| ⚠️ Available; later steps can use Docker to bypass Fence \|/);

  const critical = {
    ...report,
    network_verification_status: "critical_drift",
    resident_health: residentHealth({ status: "critical" }),
    critical_findings: [{
      timestamp: "unix-ms:1",
      code: "owned_nftables_state_missing",
      message: "Fence-owned network state changed after readiness.",
    }],
  };
  validateReport(critical, false);
  assert.throws(() => validateReport(critical, true), /critical resident findings/);
  const criticalSummary = summaryLines(critical).join("\n");
  assert.match(criticalSummary, /^### 🔴 Fence Summary/);
  assert.doesNotMatch(criticalSummary, /🟢/);
  assert.match(criticalSummary, /\| Outbound network \| ❌ Verification failed \|/);
  assert.match(criticalSummary, /#### Critical findings/);
  assert.match(criticalSummary, /\| ❌ Critical \|/);
  assert.match(criticalSummary, /`owned_nftables_state_missing`/);
  assert.match(criticalSummary, /Fence-owned network state changed after readiness/);
});

test("renders audit would-block findings with DNS-backed allowlist guidance", () => {
  const audit = {
    ...auditReport,
    findings: [
      {
        timestamp: "unix-ms:1",
        mode: "audit",
        classification: "would_block",
        family: "ipv4",
        protocol: "tcp",
        remote_address: "203.0.113.10",
        remote_port: 443,
        rule_class: "undeclared_new_egress",
        ignored_payload: "secret-payload-marker",
      },
      {
        timestamp: "unix-ms:2",
        mode: "audit",
        classification: "would_block",
        family: "ipv4",
        protocol: "tcp",
        remote_address: "203.0.113.10",
        remote_port: 443,
        rule_class: "undeclared_new_egress",
      },
      {
        timestamp: "unix-ms:3",
        mode: "audit",
        classification: "would_block",
        family: "ipv4",
        protocol: "udp",
        remote_address: "192.0.2.10",
        remote_port: 443,
        rule_class: "undeclared_new_egress",
      },
      {
        timestamp: "unix-ms:4",
        mode: "audit",
        classification: "would_block",
        family: "ipv6",
        protocol: "tcp",
        remote_address: "2001:db8::10",
        remote_port: 8443,
        rule_class: "undeclared_new_egress",
      },
    ],
    findings_truncated: false,
  };
  const dnsEvidence = {
    observations: [
      {
        hostname: "www.google.com",
        query_type: "a",
        policy_classification: "outside_policy",
        occurrences: 1,
        resolved_addresses: ["203.0.113.10"],
        minimum_observed_ttl_seconds: 60,
        addresses_truncated: false,
      },
      {
        hostname: "api.github.com",
        query_type: "a",
        policy_classification: "platform_profile",
        occurrences: 1,
        resolved_addresses: ["203.0.113.10"],
        minimum_observed_ttl_seconds: 60,
        addresses_truncated: false,
      },
    ],
    observations_truncated: false,
  };

  validateReport(audit);
  const correlation = correlateFindingsToDns(audit, dnsEvidence);
  assert.deepEqual(correlation.hostnameRows, [{
    destination: "www.google.com",
    destinationKind: "hostname",
    protocol: "tcp",
    port: 443,
    count: 2,
  }]);
  assert.deepEqual(correlation.ipRows, [
    {
      destination: "192.0.2.10",
      destinationKind: "ip",
      protocol: "udp",
      port: 443,
      count: 1,
    },
    {
      destination: "2001:db8::10",
      destinationKind: "ip",
      protocol: "tcp",
      port: 8443,
      count: 1,
    },
  ]);

  const summary = summaryLines(audit, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟢 Fence Summary/);
  assert.match(summary, /\| Mode \| 👀 Audit \|/);
  assert.match(summary, /\| Outbound network \| ⚠️ Observing only \|/);
  assert.match(summary, /\| Passwordless sudo \| ➖ Available in audit mode \|/);
  assert.match(summary, /\| Docker\/container access \| ➖ Available in audit mode \|/);
  assert.match(summary, /#### Network activity/);
  assert.match(summary, /\| `www.google.com` \| ⚠️ Would block \| 1 A query \|/);
  assert.match(summary, /\| `203.0.113.10` \| ⚠️ Would block \| 2 TCP\/443 attempts \|/);
  assert.match(summary, /\| `192.0.2.10` \| ⚠️ Would block \| 1 UDP\/443 attempt \|/);
  assert.match(summary, /\| `2001:db8::10` \| ⚠️ Would block \| 1 TCP\/8443 attempt \|/);
  assert.match(summary, /<summary>View allowlist example<\/summary>/);
  assert.match(summary, /```yaml/);
  assert.match(summary, /openai\/fence@<commit-sha>/);
  assert.match(summary, /allowlist: \|/);
  assert.match(summary, /      www.google.com/);
  assert.match(summary, /      ip 192\.0\.2\.10 udp 443/);
  assert.match(summary, /      ip 2001:db8::10 tcp 8443/);
  assert.doesNotMatch(summary, /invocation_id/);
  assert.doesNotMatch(summary, /config: >-/);
  assert.doesNotMatch(summary, /@main/);
  assert.doesNotMatch(summary, /secret-payload-marker/);
});

test("renders only bounded approved local attribution beside network findings", () => {
  const audit = {
    ...auditReport,
    findings: [{
      timestamp: "unix-ms:1",
      mode: "audit",
      classification: "would_block",
      family: "ipv4",
      protocol: "tcp",
      remote_address: "203.0.113.10",
      remote_port: 443,
      rule_class: "undeclared_new_egress",
      local_attribution: {
        status: "attributed",
        actor_class: "runner",
        pid: 4242,
        executable_basename: "curl",
        parent_executable_basenames: ["bash", "node"],
        executable_path: "/private/operator/path",
        command_line: "secret-payload-marker",
      },
    }],
    findings_truncated: false,
  };
  const dnsEvidence = {
    observations: [{
      hostname: "example.com",
      query_type: "a",
      policy_classification: "outside_policy",
      occurrences: 1,
      resolved_addresses: ["203.0.113.10"],
    }],
    observations_truncated: false,
  };

  const summary = summaryLines(audit, dnsEvidence).join("\n");
  assert.match(summary, /\| Destination \| Result \| Activity \| Actor \|/);
  assert.match(summary, /\| `example.com` \| ⚠️ Would block \| 1 A query \| ➖ \|/);
  assert.match(
    summary,
    /\| `203.0.113.10` \| ⚠️ Would block \| 1 TCP\/443 attempt \| runner: curl \(PID 4242\) \|/,
  );
  assert.doesNotMatch(summary, /secret-payload-marker/);
  assert.doesNotMatch(summary, /private\/operator/);
  assert.doesNotMatch(summary, /\bbash\b/);
  assert.doesNotMatch(summary, /\bnode\b/);

  const debugLines = findingAttributionDebugLines(audit);
  assert.deepEqual(debugLines, [
    "finding_attribution_1=tcp/443 203.0.113.10 runner: curl (PID 4242)",
  ]);
  assert.doesNotMatch(debugLines.join("\n"), /secret-payload-marker/);
  assert.doesNotMatch(debugLines.join("\n"), /private\/operator/);
  assert.deepEqual(
    findingAttributionDebugLines({
      findings: [{
        ...audit.findings[0],
        local_attribution: {
          status: "attributed",
          actor_class: "runner",
          pid: 4242,
          executable_basename: "../../private-tool",
        },
      }],
    }),
    [],
  );
});

test("renders audit IP-only and missing-DNS fallbacks safely", () => {
  const audit = {
    ...auditReport,
    findings: [
      {
        timestamp: "unix-ms:1",
        mode: "audit",
        classification: "would_block",
        family: "ipv4",
        protocol: "udp",
        remote_address: "192.0.2.10",
        remote_port: 443,
        rule_class: "undeclared_new_egress",
      },
      {
        timestamp: "unix-ms:2",
        mode: "audit",
        classification: "would_block",
        family: "ipv6",
        protocol: "unknown_or_unparsed",
        remote_address: null,
        remote_port: null,
        rule_class: "endpoint_unavailable_from_prefix",
      },
    ],
    findings_truncated: false,
  };
  const summary = summaryLines(audit).join("\n");
  assert.match(summary, /^### 🟡 Fence Summary/);
  assert.doesNotMatch(summary, /🟢/);
  assert.match(summary, /DNS evidence was unavailable; IP-level findings may require manual review/);
  assert.match(summary, /\| `192.0.2.10` \| ⚠️ Would block \| 1 UDP\/443 attempt \|/);
  assert.match(summary, /could not be mapped to an endpoint/);
  assert.match(summary, /View allowlist example/);
  assert.match(summary, /      ip 192\.0\.2\.10 udp 443/);
});

test("renders audit IP-only findings when DNS evidence excludes non-GitHub names", () => {
  const audit = {
    ...auditReport,
    findings: [
      {
        timestamp: "unix-ms:1",
        mode: "audit",
        classification: "would_block",
        family: "ipv4",
        protocol: "tcp",
        remote_address: "203.0.113.10",
        remote_port: 443,
        rule_class: "undeclared_new_egress",
      },
    ],
    findings_truncated: false,
  };
  const dnsEvidence = {
    observations: [],
    observations_truncated: false,
    excluded_unretained_query_count: 2,
  };

  const summary = summaryLines(audit, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟢 Fence Summary/);
  assert.match(summary, /\| `203.0.113.10` \| ⚠️ Would block \| 1 TCP\/443 attempt \|/);
  assert.doesNotMatch(summary, /DNS evidence was unavailable/);
  assert.match(summary, /View allowlist example/);
  assert.match(summary, /      ip 203\.0\.113\.10 tcp 443/);
});

test("renders DNS materialization request rejection evidence as a non-critical warning", () => {
  const dnsEvidence = {
    observations: [],
    observations_truncated: false,
    materialization_request_rejections: 2,
    materialization_rejection_reasons: rejectionReasons({
      invalid_response: 1,
      authorization_changed: 1,
    }),
  };
  const structured = parsedStructuredNetworkReport(report, dnsEvidence);
  assert.equal(structured.result, "warning");
  assert.equal(structured.warnings.materialization_rejections, 2);
  assert.deepEqual(structured.warnings.materialization_rejection_reasons, dnsEvidence.materialization_rejection_reasons);
  assert.equal(structured.warnings.critical_findings, 0);
  assert.equal(materializationRequestRejections(dnsEvidence), 2);
  assert.equal(materializationRequestRejections({ materialization_request_rejections: -1 }), 0);
  assert.equal(materializationRequestRejections({ materialization_request_rejections: "2" }), 0);
  assert.equal(materializationWarning(undefined), undefined);
  assert.equal(
    materializationWarning(dnsEvidence),
    "Fence withheld 2 DNS answer(s) after safety checks (invalid DNS reply: 1; expired or changed authorization: 1)",
  );
  assert.match(
    materializationWarningLines(dnsEvidence).join("\n"),
    /DNS answers withheld by safety checks .*invalid DNS reply: 1; expired or changed authorization: 1.* \| `2`/,
  );
  const summary = summaryLines(report, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟡 Fence Summary/);
  assert.doesNotMatch(summary, /🟢/);
  assert.match(summary, /#### Warnings/);
  assert.match(summary, /DNS answers withheld by safety checks/);
  assert.doesNotMatch(summary, /Critical findings/);
});

test("validates fixed DNS rejection reasons and preserves critical firewall failures", () => {
  const valid = dnsEvidenceFor(report, {
    materialization_request_rejections: 3,
    materialization_rejection_reasons: rejectionReasons({ invalid_response: 1, capacity: 2 }),
  });
  validateDnsEvidence(valid, report);
  for (const reasons of [
    undefined,
    null,
    [],
    {},
    rejectionReasons({ extra: 0 }),
    rejectionReasons({ invalid_response: -1 }),
    rejectionReasons({ invalid_response: "3" }),
    rejectionReasons({ invalid_response: true }),
    rejectionReasons({ invalid_response: Number.MAX_SAFE_INTEGER + 1 }),
  ]) {
    assert.throws(() => validateDnsEvidence({ ...valid, materialization_rejection_reasons: reasons }, report), /invalid rejection reasons/);
  }
  for (const [total, reasons] of [
    [2, rejectionReasons({ invalid_response: 3 })],
    [Number.MAX_SAFE_INTEGER, rejectionReasons({ invalid_response: Number.MAX_SAFE_INTEGER, capacity: 1 })],
  ]) {
    assert.throws(() => validateDnsEvidence({
      ...valid,
      materialization_request_rejections: total,
      materialization_rejection_reasons: reasons,
    }, report), /do not match the total/);
  }
  for (const total of [undefined, -1, "3", true, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => validateDnsEvidence({ ...valid, materialization_request_rejections: total }, report), /invalid rejection reasons/);
  }

  const reasons = rejectionReasons({ firewall_update_failed: 1 });
  assert.throws(() => validateDnsEvidence(dnsEvidenceFor(report, {
    materialization_request_rejections: 1,
    materialization_rejection_reasons: reasons,
  }), report), /missing its critical finding/);
  const critical = {
    ...report,
    network_verification_status: "critical_dynamic_update_failed",
    critical_findings: [{ code: "dns_block_dynamic_update_failed" }],
    resident_health: residentHealth({ status: "critical" }),
  };
  const criticalDns = dnsEvidenceFor(critical, {
    materialization_request_rejections: 1,
    materialization_rejection_reasons: reasons,
  });
  validateDnsEvidence(criticalDns, critical);
  const structured = parsedStructuredNetworkReport(critical, criticalDns);
  assert.equal(structured.result, "critical");
  assert.equal(structured.warnings.materialization_rejection_reasons.firewall_update_failed, 1);
  assert.throws(() => validateReport(critical), /critical resident findings/);

  const truncatedCritical = {
    ...critical,
    network_verification_status: "verified",
    critical_findings: Array.from({ length: 64 }, (_, index) => ({ code: `earlier_failure_${index}` })),
    critical_findings_truncated: true,
  };
  const truncatedDns = dnsEvidenceFor(truncatedCritical, {
    materialization_request_rejections: 1,
    materialization_rejection_reasons: reasons,
  });
  validateReport(truncatedCritical, false);
  validateDnsEvidence(truncatedDns, truncatedCritical);
  const truncated = parsedStructuredNetworkReport(truncatedCritical, truncatedDns);
  assert.equal(truncated.result, "critical");
  assert.equal(truncated.omissions.source_truncated, true);
  assert.equal(truncated.warnings.materialization_rejection_reasons.firewall_update_failed, 1);
  assert.throws(() => validateReport(truncatedCritical), /critical resident findings/);
});

test("never renders untrusted DNS rejection labels or values", () => {
  const injected = {
    materialization_request_rejections: 1,
    materialization_rejection_reasons: {
      ...rejectionReasons({ capacity: 1 }),
      invalid_response: "\n::warning::secret-value",
      "https://example.com/?token=secret-value": 1,
    },
  };
  assert.deepEqual(materializationRejectionReasons(injected), rejectionReasons({ capacity: 1 }));
  const output = [
    materializationWarning(injected),
    ...materializationWarningLines(injected),
    structuredReportLine(report, injected),
  ].join("\n");
  assert.match(output, /capacity limit reached: 1/);
  assert.doesNotMatch(output, /secret-value|::warning::|https:\/\//);
});

test("renders bounded results-storage provenance warnings without a healthy indicator", () => {
  const dnsEvidence = {
    observations: [],
    observations_truncated: false,
    materialization_request_rejections: 1,
    materialization_rejection_reasons: rejectionReasons({ invalid_response: 1 }),
    results_storage_attribution_failures: 2,
    results_storage_request_rejections: 3,
    runner_authorized_results_storage_truncated: true,
  };
  const summary = summaryLines(report, dnsEvidence).join("\n");
  assert.match(summary, /^### 🟡 Fence Summary/);
  assert.doesNotMatch(summary, /🟢/);
  assert.equal((summary.match(/#### Warnings/g) || []).length, 1);
  assert.match(summary, /GitHub results-storage requests could not be attributed \| `2`/);
  assert.match(summary, /GitHub results-storage requests were rejected \| `3`/);
  assert.match(summary, /Additional results-storage accounts were denied/);
});

test("post distinguishes blocked wildcard DNS requests from audit predictions", (t: any) => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-post-wildcard-"));
  const paths = { ...runtimePaths("action-test"), ready: path.join(temporary, "ready.json") };
  const summaryPath = path.join(temporary, "summary");
  const previousSummaryPath = process.env.GITHUB_STEP_SUMMARY;
  process.env.GITHUB_STEP_SUMMARY = summaryPath;
  t.after(() => {
    if (previousSummaryPath === undefined) delete process.env.GITHUB_STEP_SUMMARY;
    else process.env.GITHUB_STEP_SUMMARY = previousSummaryPath;
    fs.rmSync(temporary, { recursive: true, force: true });
  });

  const requests = 3;
  for (const [modeReport, decision] of [[report, "denied"], [auditReport, "would deny"]] as const) {
    const currentReport = { ...modeReport, resident_health: residentHealth({}, false, modeReport.mode) };
    const dnsEvidence = dnsEvidenceFor(currentReport, {
      bounded_user_wildcard_authorizations_truncated: true,
      user_wildcard_request_rejections: requests,
    });
    validateDnsEvidence(dnsEvidence, currentReport);
    writeRootOwnedTestReadiness(t, paths.ready, currentReport);
    fs.writeFileSync(summaryPath, "");

    const output = captureStdout(() => publishPostEvidence(currentReport, dnsEvidence, paths));
    assert.deepEqual(output.split("\n").filter((line) => line.startsWith("::warning::")), [
      `::warning::Fence ${decision} ${requests} DNS request(s) after the user wildcard hostname authorization budget was exhausted`,
    ]);
    const summary = fs.readFileSync(summaryPath, "utf8");
    assert.match(summary, /^### 🟡 Fence Summary/);
    assert.ok(summary.includes(`User wildcard hostname authorization budget exhausted | \`${requests}\` |`));
  }
});

test("renders bounded allowlist YAML snippets", () => {
  const snippet = allowlistYamlSnippet([
    {
      destination: "api.example.com",
      destinationKind: "hostname",
      protocol: "tcp",
      port: 443,
      count: 5,
    },
    {
      destination: "metrics.example.com",
      destinationKind: "hostname",
      protocol: "tcp",
      port: 8443,
      count: 2,
    },
    {
      destination: "dns.example.com",
      destinationKind: "hostname",
      protocol: "udp",
      port: 53,
      count: 1,
    },
    {
      destination: "192.0.2.10",
      destinationKind: "ip",
      protocol: "tcp",
      port: 443,
      count: 1,
    },
    {
      destination: "2001:db8::10",
      destinationKind: "ip",
      protocol: "udp",
      port: 53,
      count: 1,
    },
  ]).join("\n");
  assert.match(snippet.trimStart(), /^<details>/);
  assert.match(snippet, /<summary>View allowlist example<\/summary>/);
  assert.match(snippet, /```yaml/);
  assert.match(snippet, /openai\/fence@<commit-sha>/);
  assert.match(snippet, /allowlist: \|/);
  assert.match(snippet, /      api.example.com/);
  assert.match(snippet, /      metrics.example.com:8443/);
  assert.match(snippet, /      hostname dns.example.com udp 53/);
  assert.match(snippet, /      ip 192\.0\.2\.10 tcp 443/);
  assert.match(snippet, /      ip 2001:db8::10 udp 53/);
  assert.doesNotMatch(snippet, /invocation_id/);
  assert.doesNotMatch(snippet, /config: >-/);
  assert.doesNotMatch(snippet, /@main/);
});

test("rejects the retired status-only profile identity", () => {
  assert.throws(
    () => validateReport({
      ...report,
      platform_profile_id: "github_hosted_job_status_v1",
      profile_realization_id: "github_hosted_job_status_dns_mediation_v1",
    }),
    /profile/,
  );
  assert.throws(
    () => validateReport({
      ...report,
      profile_realization_id: "github_hosted_job_status_dns_mediation_v1",
    }),
    /profile/,
  );
});

test("validates generated release bundle metadata and binary identity", () => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-action-test-"));
  try {
    const binary = path.join(temporary, "fence");
    const binaryLink = path.join(temporary, "fence-link");
    const wrongBinary = path.join(temporary, "wrong-fence");
    const manifest = path.join(temporary, "bundle.json");
    const manifestLink = path.join(temporary, "bundle-link.json");
    fs.writeFileSync(binary, "fence-test-binary", "utf8");
    fs.writeFileSync(wrongBinary, "wrong-fence-test-binary", "utf8");
    fs.chmodSync(binary, 0o644);
    fs.chmodSync(wrongBinary, 0o644);

    const prereleaseManifest = manifestFor(binary);
    fs.writeFileSync(manifest, JSON.stringify(prereleaseManifest), "utf8");
    validateBundle(manifest, binary);
    const stableManifest = manifestFor(binary, {
      release_tag: "v0.1.0",
      release_channel: "stable",
      release_url: "https://github.com/openai/fence/releases/tag/v0.1.0",
      source_commit: "b".repeat(40),
      signer_digest: "b".repeat(40),
      artifact_name: "fence_v0.1.0_linux-amd64",
    });
    fs.writeFileSync(manifest, JSON.stringify(stableManifest), "utf8");
    validateBundle(manifest, binary);

    const missingRepository = { ...stableManifest };
    delete missingRepository.repository;
    const invalidReleaseIdentity = (version: string): Record<string, unknown> => ({
      ...stableManifest,
      release_tag: `v${version}`,
      release_channel: version.includes("-") ? "prerelease" : "stable",
      release_url: `https://github.com/openai/fence/releases/tag/v${version}`,
      artifact_name: `fence_v${version}_linux-amd64`,
    });
    const invalidManifests: Array<[string, Record<string, unknown>]> = [
      ["missing required field", missingRepository],
      ["unknown field", { ...stableManifest, action_commit: "c".repeat(40) }],
      ["retired self-reference", { ...stableManifest, release_tag_commit: "d".repeat(40) }],
      ["retired attestation assertion", { ...stableManifest, attestation_verified: true }],
      ["wrong schema", { ...stableManifest, schema_version: 3 }],
      ["wrong release channel", { ...stableManifest, release_channel: "prerelease" }],
      ["leading-zero major", invalidReleaseIdentity("01.2.3")],
      ["leading-zero minor", invalidReleaseIdentity("1.02.3")],
      ["leading-zero patch", invalidReleaseIdentity("1.2.03")],
      ["leading-zero numeric prerelease", invalidReleaseIdentity("1.2.3-01")],
      ["build metadata", invalidReleaseIdentity("1.2.3+build.1")],
      ["mismatched artifact version", { ...stableManifest, artifact_name: "fence_v9.9.9_linux-amd64" }],
      ["mismatched release URL", { ...stableManifest, release_url: "https://github.com/openai/fence/releases/tag/v9.9.9" }],
      ["malformed source commit", { ...stableManifest, source_commit: "B".repeat(40) }],
      ["wrong source ref", { ...stableManifest, source_ref: "refs/heads/topic" }],
      ["wrong signer digest", { ...stableManifest, signer_digest: "c".repeat(40) }],
      ["wrong signer workflow", { ...stableManifest, signer_workflow: "openai/fence/.github/workflows/other.yml" }],
      ["wrong bundle path", { ...stableManifest, bundle_path: "action/bin/other" }],
      ["malformed artifact digest", { ...stableManifest, artifact_sha256: "not-a-sha256" }],
    ];
    for (const [description, invalidManifest] of invalidManifests) {
      fs.writeFileSync(manifest, JSON.stringify(invalidManifest), "utf8");
      assert.throws(() => validateBundle(manifest, binary), /contract/, description);
    }

    fs.writeFileSync(manifest, JSON.stringify(stableManifest), "utf8");
    fs.symlinkSync(binary, binaryLink);
    fs.symlinkSync(manifest, manifestLink);
    assert.throws(() => validateBundle(manifest, wrongBinary), /checksum/);
    assert.throws(() => validateBundle(manifest, binaryLink), /regular file/);
    assert.throws(() => validateBundle(manifestLink, binary), /regular file/);
    fs.writeFileSync(manifest, "null", "utf8");
    assert.throws(() => validateBundle(manifest, binary), /contract/);
    fs.writeFileSync(manifest, "[]", "utf8");
    assert.throws(() => validateBundle(manifest, binary), /contract/);
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test("bounds fixed privileged child command execution", () => {
  assert.throws(() => run("/bin/sleep", ["1"], undefined, false, 1), /ETIMEDOUT|timed out/i);
});

test("reports stale critical evidence without accepting it", (t: any) => {
  const lines: string[] = [];
  const info = t.mock.method(actionLog, "info", (line: string) => lines.push(line));
  const stale = {
    ...report,
    resident_health: residentHealth({
      status: "critical",
      last_successful_verification_unix_milliseconds: Date.now() - 60_000,
    }),
    critical_findings: [
      { code: "local_control_inventory_drift", message: "not for logs" },
      { code: "not_a_recognized_code", message: "not for logs" },
    ],
  };
  assert.throws(() => validateReport(stale, false), /stale/);
  assert.throws(() => settleResidentReport("unused", "unused", stale), /stale/);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /unverified/);
  assert.match(lines[0], /"critical_codes":\["local_control_inventory_drift","unrecognized"\]/);
  assert.doesNotMatch(lines[0], /not_a_recognized_code|not for logs|FENCE_REPORT_JSON|verified protection/);
  const failure = new Error("original validation failure");
  assert.throws(() => validatePostEvidence(stale, "dns", () => { throw failure; }), (error: unknown) => error === failure);
  info.mock.mockImplementation(() => { throw new Error("logging failed"); });
  assert.throws(() => validatePostEvidence(stale, "resident", () => { throw failure; }), (error: unknown) => error === failure);
});

for (const base of [report, auditReport]) {
  test(`${base.mode} post explains local-control and socket failures on both sides of the freshness limit`, (t: any) => {
    const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "fence-failed-scan-"));
    const paths = {
      ready: path.join(temporary, "ready.json"), report: path.join(temporary, "report.json"),
      dnsReport: path.join(temporary, "dns-report.json"),
    };
    const previousSummary = process.env.GITHUB_STEP_SUMMARY;
    process.env.GITHUB_STEP_SUMMARY = path.join(temporary, "summary");
    fs.writeFileSync(process.env.GITHUB_STEP_SUMMARY, "");
    t.after(() => {
      if (previousSummary === undefined) delete process.env.GITHUB_STEP_SUMMARY;
      else process.env.GITHUB_STEP_SUMMARY = previousSummary;
      fs.rmSync(temporary, { recursive: true, force: true });
    });

    let now = 1_000_000;
    t.mock.method(Date, "now", () => now);
    const health = residentHealth({ last_successful_verification_unix_milliseconds: now - 20_000 }, false, base.mode);
    const healthy = { ...base, resident_health: health };
    writeRootOwnedTestReadiness(t, paths.ready, healthy);
    fs.writeFileSync(paths.dnsReport, JSON.stringify(dnsEvidenceFor(healthy)));
    assert.doesNotMatch(captureStdout(() => verifyFinalEvidence(healthy, paths)), /Fence failure diagnostic/);
    const scan = {
      status: "unavailable", attempts: 3, unavailable_inputs: ["proc_scan", "socket_ownership", "unix_reachability"],
      bounds_exceeded: [], socket_probe_failure: "probe_timeout",
    };
    const critical = {
      ...base,
      resident_health: { ...health, status: "critical" },
      counters: { total_violations: 0, sampled_violations: 0 },
      critical_findings: [{ code: "local_control_inventory_unavailable", message: "Local control inventory was unavailable." }],
    };
    const withScan = {
      ...critical,
      first_socket_failure: { socket_check: "manager_inventory", socket_detail: "listeners_changed" },
      first_failed_local_control_scan: {
        ...scan, process_name: "fixture_worker_sentinel", process_path: "/example/fixture_binary_sentinel",
        journal: "fixture_journal_first\n::error::fixture_journal_second",
      },
    };
    const rawDetails = /fixture_worker_sentinel|fixture_binary_sentinel|fixture_journal_first|fixture_journal_second/;
    const dns = dnsEvidenceFor(critical, { first_failed_local_control_scan: scan });
    fs.writeFileSync(paths.dnsReport, JSON.stringify(dns));
    const settle = (value: any = withScan) => settleResidentReport(paths.report, "unused", value, { verifyService: () => {} });
    const criticalError = { message: "Fence report contains critical resident findings" };
    const staleError = { message: "Fence resident health evidence is stale or has an invalid timestamp" };
    const fresh = captureStdout(() => assert.throws(() => verifyFinalEvidence(settle(), paths), criticalError));
    const records = fresh.split("\n").filter((line) => line.startsWith("FENCE_REPORT_JSON="));
    assert.deepEqual(records, [structuredReportLine(critical, dns)]);
    assert.match(records[0], /"result":"critical"/);
    const prefix = "Fence failure diagnostic (unverified): ";
    assert.ok(fresh.indexOf(records[0]) < fresh.indexOf(prefix));
    const socket = { socket_check: base.mode === "block" ? "manager_sealed" : "manager_original", socket_detail: "extra_file" };
    const ambiguousScan = JSON.stringify({ ...critical, first_failed_local_control_scan: scan })
      .replace('"socket_probe_failure"', '"socket_probe_failure":"fixture_binary_sentinel","socket_probe_failure"');
    fs.writeFileSync(paths.report, ambiguousScan);
    const ambiguous = readJsonBounded(paths.report, MAX_REPORT_BYTES, "Fence report");
    const suppressed = captureStdout(() => assert.throws(() => verifyFinalEvidence(settle(ambiguous), paths), criticalError));
    assert.match(suppressed, /first_failed_local_control_scan/);
    assert.doesNotMatch(suppressed, /socket_probe_failure|fixture_binary_sentinel/);
    const hostedScan = { ...scan, hosted_guard_failure: "hosted_filter_unverified" };
    const duplicate = JSON.stringify({ ...critical, hosted_egress_active: true, first_failed_local_control_scan: hostedScan })
      .replace('"hosted_guard_failure"', '"hosted_guard_failure":"fixture_binary_sentinel","hosted_guard_failure"');
    fs.writeFileSync(paths.report, duplicate);
    const parsed = readJsonBounded(paths.report, MAX_REPORT_BYTES, "Fence report");
    assert.equal(parsed.first_failed_local_control_scan.hosted_guard_failure, undefined);
    const socketOnly = JSON.stringify({ ...critical, first_socket_failure: socket });
    for (const raw of [
      socketOnly, socketOnly.replace('"socket_detail"', '"socket_detail":"fixture_binary_sentinel","socket_detail"'),
      socketOnly.replace('"first_socket_failure"', '"first_socket_failure":null,"first_socket_failure"'),
    ]) {
      fs.writeFileSync(paths.report, raw);
      const value = readJsonBounded(paths.report, MAX_REPORT_BYTES, "Fence report");
      const output = captureStdout(() => assert.throws(() => verifyFinalEvidence(settle(value), paths), criticalError));
      assert.equal(output.includes(`"first_socket_failure":${JSON.stringify(socket)}`), raw === socketOnly);
      assert.doesNotMatch(output, rawDetails);
    }
    for (const value of [critical, { ...critical, first_failed_local_control_scan: { ...scan, attempts: 4 } }]) {
      const fallback = captureStdout(() => {
        assert.throws(() => verifyFinalEvidence(settle(value), paths), criticalError);
        now += 1;
        assert.throws(() => settle(value), staleError);
        now -= 1;
      });
      assert.doesNotMatch(fallback, /first_failed_local_control_scan/);
    }
    fs.unlinkSync(paths.ready);
    const missingReady = captureStdout(() => assert.throws(() => verifyFinalEvidence(settle(), paths), /readiness commit marker/));
    const staleDns = captureStdout(() => {
      const settled = settle();
      now += 1;
      assert.throws(() => verifyFinalEvidence(settled, paths), /stale/);
    });
    const stale = captureStdout(() => assert.throws(settle, staleError));
    for (const [output, sources] of [
      [fresh, ["resident"]], [stale, ["resident"]], [missingReady, ["resident"]], [staleDns, ["dns", "resident"]],
    ] as const) {
      const diagnostics = output.split("\n").filter((line) => line.startsWith(prefix)).map((line) => JSON.parse(line.slice(prefix.length)));
      assert.deepEqual(diagnostics.map((d) => d.source), sources);
      assert.deepEqual(diagnostics.find((d) => d.source === "resident").first_failed_local_control_scan, scan);
      assert.deepEqual(diagnostics.find((d) => d.source === "resident").first_socket_failure, withScan.first_socket_failure);
      assert.equal(diagnostics.find((d) => d.source === "dns")?.first_failed_local_control_scan, undefined);
      assert.doesNotMatch(output, rawDetails);
      assert.doesNotMatch(output, /Fence evidence verified/);
    }
    assert.doesNotMatch(fs.readFileSync(process.env.GITHUB_STEP_SUMMARY, "utf8"), rawDetails);
    assert.doesNotMatch(stale + staleDns + missingReady, /FENCE_REPORT_JSON/);
    const readError = new Error("original evidence read failure");
    t.mock.method(fs, "existsSync", () => { throw readError; });
    t.mock.method(actionLog, "info", () => { throw new Error("logging failed"); });
    assert.throws(() => verifyFinalEvidence(withScan, paths), (error: unknown) => error === readError);
  });
}

test("projects only bounded scan fields from a matching or truncated critical resident report", () => {
  const scan = { status: "stable", attempts: 1, unavailable_inputs: [], bounds_exceeded: [] };
  const unrelated = { code: "dns_block_sudo_drift" };
  const evidence = {
    resident_health: { status: "critical" },
    critical_findings: [{ code: "local_control_inventory_drift" }],
    first_failed_local_control_scan: scan,
  };
  const detail = (value: any, source = "resident") => JSON.parse(postFailureDiagnostic(value, source).split(": ")[1]).first_failed_local_control_scan;
  assert.deepEqual(detail(evidence), scan);
  for (const status of ["unavailable", "unstable"]) {
    const mixed = { ...scan, status, unavailable_inputs: ["proc_scan"], bounds_exceeded: ["processes"] };
    assert.deepEqual(detail({ ...evidence, first_failed_local_control_scan: mixed }), mixed);
  }
  const full = Array(MAX_CRITICAL_FINDINGS).fill(unrelated);
  assert.deepEqual(detail({ ...evidence, critical_findings: full, critical_findings_truncated: true }), scan);
  assert.deepEqual(detail({ ...evidence, critical_findings: [...full.slice(1), ...evidence.critical_findings] }), scan);
  for (const value of [
    { ...evidence, resident_health: { status: "healthy" } },
    { ...evidence, critical_findings: full },
    { ...evidence, critical_findings: [unrelated], critical_findings_truncated: true },
    ...[undefined, null, {}, { ...scan, status: "private" }, { ...scan, attempts: 4 },
      { ...scan, unavailable_inputs: ["proc"] }, { ...scan, status: "unavailable" }, { ...scan, status: "bounds_exceeded" },
      { ...scan, status: "bounds_exceeded", unavailable_inputs: ["proc"], bounds_exceeded: ["processes"] },
      { ...scan, status: "unavailable", unavailable_inputs: ["/private/path"] },
      { ...scan, status: "unavailable", unavailable_inputs: ["proc", "proc"] },
      { ...scan, status: "bounds_exceeded", bounds_exceeded: ["::error::injected"] },
    ].map((first_failed_local_control_scan) => ({ ...evidence, first_failed_local_control_scan })),
  ]) assert.equal(detail(value), undefined);
  assert.equal(detail(evidence, "dns"), undefined);
});

test("post shows only matching Azure guard failures on rejected ownership scans", () => {
  const scan = { status: "unavailable", attempts: 1, unavailable_inputs: ["socket_ownership"], bounds_exceeded: [] };
  const evidence = {
    cloud: "azure", hosted_egress_active: true,
    resident_health: { status: "critical" },
    critical_findings: [{ code: "local_control_inventory_unavailable" }],
  };
  const detail = (hosted_guard_failure: unknown, overrides = {}, fields = {}, source = "resident") => {
    const value = { ...evidence, ...overrides, first_failed_local_control_scan: { ...scan, hosted_guard_failure, ...fields } };
    return JSON.parse(postFailureDiagnostic(value, source).split(": ")[1]).first_failed_local_control_scan?.hosted_guard_failure;
  };
  for (const reason of ["hosted_listener_changed", "hosted_service_changed", "hosted_filter_unverified",
    "hosted_directory_guard_unverified", "hosted_pair_unverified", "hosted_pair_missing", "hosted_listener_duplicate",
    "hosted_listener_missing", "hosted_listener_unverified"]) {
    assert.equal(detail(reason), reason);
    assert.equal(detail(reason, { hosted_egress_active: false }), undefined);
    assert.equal(detail(reason, { cloud: "aws" }), undefined);
    assert.equal(detail(reason, {}, { unavailable_inputs: ["proc_scan"] }), undefined);
    assert.equal(detail(reason, {}, {}, "dns"), undefined);
    assert.equal(detail(reason, { critical_findings: [{ code: "dns_block_sudo_drift" }] }), undefined);
    assert.equal(detail(reason, { resident_health: { status: "healthy" } }), undefined);
  }
  for (const reason of ["hosted_pair_appeared", "hosted_absence_unverified"]) {
    assert.equal(detail(reason, { hosted_egress_active: false }), reason);
    assert.equal(detail(reason), undefined);
  }
  for (const reason of [null, 1, ["hosted_listener_missing"], "hosted_listener_timeout", "hosted_listener_late",
    "private_fixture_value", "hosted_filter_unverified\n::error::injected"]) assert.equal(detail(reason), undefined);
});

test("post socket details require a fixed pair and a related critical resident finding", () => {
  const pair = { socket_check: "sockets_original", socket_detail: "mode" };
  const evidence = {
    resident_health: { status: "critical" }, critical_findings: [{ code: "dns_block_sudo_drift" }], first_socket_failure: pair,
  };
  const detail = (value: any, source = "resident") => JSON.parse(postFailureDiagnostic(value, source).split(": ")[1]).first_socket_failure;
  for (const code of ["dns_block_sudo_drift", "dns_block_container_drift", "dns_audit_container_drift"]) {
    assert.deepEqual(detail({ ...evidence, critical_findings: [{ code }] }), pair);
  }
  const unrelated = { code: "dns_audit_sudo_drift" };
  const full = Array(MAX_CRITICAL_FINDINGS).fill(unrelated);
  assert.deepEqual(detail({ ...evidence, critical_findings: full, critical_findings_truncated: true }), pair);
  for (const value of [
    { ...evidence, resident_health: { status: "healthy" } },
    { ...evidence, critical_findings: full },
    { ...evidence, critical_findings: [unrelated], critical_findings_truncated: true },
    { ...evidence, critical_findings: [{ code: "local_control_inventory_unknown" }] },
    ...[null, {}, [pair], { socket_check: pair.socket_check }, { ...pair, socket_check: "manager_helper" },
      { ...pair, extra: "private" }, { ...pair, socket_detail: "::error::injected" },
    ].map((first_socket_failure) => ({ ...evidence, first_socket_failure })),
  ]) assert.equal(detail(value), undefined);
  assert.equal(detail(evidence, "dns"), undefined);
});

test("bounds failure diagnostics and excludes arbitrary evidence", () => {
  const secret = "private_fixture_value";
  const input = {
    resident_health: { status: secret, verification_sequence: secret, last_successful_verification_unix_milliseconds: secret },
    critical_findings: Array.from({ length: MAX_CRITICAL_FINDINGS }, (_, i) => ({ code: i === 0 ? "dns_audit_network_drift" : secret, message: secret })),
    critical_findings_truncated: true,
    findings: [{ message: secret }],
  };
  const line = postFailureDiagnostic(input, "resident", 100_000);
  assert.ok(Buffer.byteLength(line) < 2048);
  assert.match(line, /dns_audit_network_drift/);
  const changedCloud = postFailureDiagnostic({ critical_findings: [{ code: "cloud_identity_changed", message: secret }] }, "resident", 100_000);
  assert.match(changedCloud, /cloud_identity_changed/);
  assert.doesNotMatch(changedCloud, /private_fixture_value/);
  const expired = postFailureDiagnostic({ critical_findings: [{ code: "resident_verification_timeout", message: secret }] }, "resident", 100_000);
  assert.match(expired, /resident_verification_timeout/);
  assert.doesNotMatch(expired, /private_fixture_value/);
  const diagnostic = JSON.parse(line.slice(line.indexOf(": ") + 2));
  assert.equal(diagnostic.critical_codes.length, MAX_STRUCTURED_CRITICAL_CODES);
  assert.equal(diagnostic.critical_codes_omitted, MAX_CRITICAL_FINDINGS - MAX_STRUCTURED_CRITICAL_CODES);
  assert.doesNotMatch(line, /private_fixture_value/);
  for (const malformed of [null, [], "bad", { resident_health: [] }, { critical_findings: [null, [], { code: "::error::injected\n" }] }, { critical_findings: Array(MAX_CRITICAL_FINDINGS + 1).fill({ code: secret }) }]) {
    const diagnostic = postFailureDiagnostic(malformed, "dns", 100_000);
    assert.ok(Buffer.byteLength(diagnostic) < 2048);
    assert.doesNotMatch(diagnostic, /private_fixture_value|::error::|injected|\n/);
  }
  const future = postFailureDiagnostic({ resident_health: residentHealth({ last_successful_verification_unix_milliseconds: 106_000 }) }, "resident", 100_000);
  assert.match(future, /"heartbeat_age_ms":-6000/);
});

test("successful evidence validation emits no failure diagnostic", (t: any) => {
  const lines: string[] = [];
  t.mock.method(actionLog, "info", (line: string) => lines.push(line));
  assert.equal(validatePostEvidence(report, "resident", (value: any) => validateReport(value, false)), report);
  assert.deepEqual(lines, []);
});

test("reports stale evidence encountered during settlement and DNS validation", (t: any) => {
  const lines: string[] = [];
  t.mock.method(actionLog, "info", (line: string) => lines.push(line));
  const staleHealth = residentHealth({ last_successful_verification_unix_milliseconds: Date.now() - 60_000 });
  const initial = { ...report, counters: { total_violations: 0, sampled_violations: 0 } };
  let elapsed = 0n;
  assert.throws(() => settleResidentReport("unused", "unused", initial, {
    now: () => elapsed,
    pause: (milliseconds: number) => { elapsed += BigInt(milliseconds) * 1_000_000n; },
    read: () => ({ ...initial, resident_health: staleHealth }),
    verifyService: () => {},
  }), /stale/);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /"source":"resident"/);
  const staleDns = { ...dnsEvidenceFor(report), resident_health: staleHealth };
  assert.throws(() => validatePostEvidence(staleDns, "dns", (value: any) => validateDnsEvidence(value, report)), /stale/);
  assert.equal(lines.length, 2);
  assert.match(lines[1], /"source":"dns"/);
});

test("retains supervised worker failure codes after the heartbeat becomes stale", (t: any) => {
  const lines: string[] = [];
  t.mock.method(actionLog, "info", (line: string) => lines.push(line));
  for (const code of [
    "attribution_request_channel_disconnected",
    "attribution_result_channel_failed",
    "dns_tcp_client_panicked",
    "dns_tcp_client_spawn_failed",
    "dns_tcp_listener_failed",
    "dns_udp_listener_failed",
    "runner_worker_identity_drift",
  ]) {
    const stale = {
      ...report,
      resident_health: residentHealth({
        status: "critical",
        last_successful_verification_unix_milliseconds: Date.now() - 60_000,
      }),
      critical_findings: [{ code }],
    };
    assert.throws(() => settleResidentReport("unused", "unused", stale), /stale/);
    assert.match(lines.pop(), new RegExp(code));
  }
});
