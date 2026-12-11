"use strict";

const fs = require("node:fs");
const path = require("node:path");
const childProcess = require("node:child_process");
const log = require("./log.cts");
const {
  ACTION_RUNTIME_FILES,
  LOCAL_CONTROL_SCAN_ATTEMPTS,
  MAX_REPORT_BYTES,
  activeActionMountEvidence,
  actionPathGuardIdentities,
  actionRuntimeDigest,
  actionRuntimeFileDigests,
  launcherIntegrityDocument,
  localControlScanDiagnostic,
  nativeInputsFromEnvironment,
  readJsonBounded,
  readReady,
  readLauncherIntegrity,
  runtimePaths,
  reviewedCloud,
  socketFailureDiagnostic,
  validateBundle,
  validatedActionRuntimeSnapshot,
  validateActionPathGuardMount,
  validateHostedEgressRequest,
  validateInlineConfig,
  validateLauncherIntegrity,
  validateLauncherParent,
  validateProtectedActionRuntime,
  validateReadOnlyActionMount,
  validateReady,
  validateReport,
  validateDnsCloud,
  validateResidentUnitStatus,
} = require("./lib.cts");

const ACTION_ROOT = __dirname;
const BINARY = path.join(ACTION_ROOT, "bin", "fence");
const MANIFEST = path.join(ACTION_ROOT, "bundle-manifest.json");
const READY_TIMEOUT_MS = 30 * 1000;
const CHILD_TIMEOUT_MS = 10 * 1000;
const POLL_INTERVAL_MS = 100;
const CHILD_ENV = {
  LANG: "C.UTF-8",
  LC_ALL: "C.UTF-8",
  PATH: "/usr/bin:/usr/sbin:/bin:/sbin",
};
const SERVICE_STATUS_PROPERTIES = new Map<string, RegExp>([
  ["LoadState", /^(?:loaded|not-found|masked|error|bad-setting)$/],
  ["ActiveState", /^(?:active|inactive|failed|activating|deactivating|reloading|maintenance)$/],
  ["SubState", /^(?:running|dead|failed|start|stop|auto-restart|exited)$/],
  ["Result", /^(?:success|exit-code|signal|core-dump|timeout|watchdog|resources|protocol|start-limit-hit|oom-kill)$/],
  ["ExecMainCode", /^(?:[0-9]{1,10}|exited|killed|dumped)$/],
  ["ExecMainStatus", /^[0-9]{1,10}$/],
  ["MainPID", /^[0-9]{1,10}$/],
]);

let serviceLaunchAttempted = false;
let launcherPaths: ReturnType<typeof runtimePaths> | undefined;
let protectedActionPathGuards: string[] = [];
let protectedActionMounted = false;
let readinessObserved = false;
let launcherHostClaimCreated = false;
let launcherMountUncertain = false;
let launcherDirectoryCreated = false;
let protectedCopyIdentity: { dev: bigint; ino: bigint } | undefined;
let runtimeDirectoryCreated = false;

class ResidentReadinessError extends Error {}

function emitError(error: unknown, unit: string | undefined): void {
  if (error instanceof ResidentReadinessError && unit) {
    emitServiceDiagnostics(unit, error.message);
    return;
  }
  const message = error instanceof Error ? error.message : String(error);
  log.error(log.PRIVATE_PROBE ? "Fence setup failed" : `Fence setup failed: ${message}`);
}

function run(
  executable: string,
  args: string[],
  input: string | undefined = undefined,
  ignoreStdout = false,
  timeout = CHILD_TIMEOUT_MS,
): void {
  const result = childProcess.spawnSync(executable, args, {
    encoding: "utf8",
    env: CHILD_ENV,
    input,
    killSignal: "SIGKILL",
    maxBuffer: 64 * 1024,
    stdio: ignoreStdout ? ["pipe", "ignore", "pipe"] : ["pipe", "pipe", "pipe"],
    timeout,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    const stderr = String(result.stderr || "").replace(/[\r\n%]/g, "_").slice(0, 512);
    throw new Error(`${path.basename(executable)} failed with exit ${result.status}: ${stderr}`);
  }
}

function capture(
  executable: string,
  args: string[],
  timeout = 2 * 1000,
): { status: number | null; stdout: string; error: boolean } {
  const result = childProcess.spawnSync(executable, args, {
    encoding: "utf8",
    env: CHILD_ENV,
    killSignal: "SIGKILL",
    maxBuffer: 32 * 1024,
    stdio: ["ignore", "pipe", "ignore"],
    timeout,
  });
  return {
    status: result.status,
    stdout: String(result.stdout || ""),
    error: Boolean(result.error),
  };
}

function parseServiceProperties(output: string): Record<string, string> {
  const properties: Record<string, string> = {};
  for (const line of output.split(/\r?\n/)) {
    const separator = line.indexOf("=");
    if (separator <= 0) {
      continue;
    }
    const name = line.slice(0, separator);
    const value = line.slice(separator + 1);
    if (name in properties || !SERVICE_STATUS_PROPERTIES.get(name)?.test(value)) {
      continue;
    }
    properties[name] = value;
  }
  return properties;
}

function formatServiceProperties(properties: Record<string, string>): string {
  return [...SERVICE_STATUS_PROPERTIES.keys()]
    .filter((name) => name in properties)
    .map((name) => `${name}=${properties[name]}`)
    .join("; ");
}

function terminalServiceStatus(output: string): string | undefined {
  const properties = parseServiceProperties(output);
  const terminal =
    (properties.ActiveState === "failed" && properties.SubState === "failed") ||
    (properties.ActiveState === "inactive" && properties.SubState === "dead");
  if (!terminal || properties.MainPID !== "0") {
    return undefined;
  }
  return formatServiceProperties(properties);
}

function fenceErrorCodeFromJournal(output: string): string | undefined {
  for (const line of output.split(/\r?\n/).reverse()) {
    if (line.length === 0 || line.length > 4096) {
      continue;
    }
    try {
      const document = JSON.parse(line);
      const code = document?.error?.code;
      if (
        document?.schema_version === 1 &&
        document?.command === "run" &&
        document?.status === "error" &&
        typeof code === "string" &&
        /^[a-z][a-z0-9_]{0,63}$/.test(code)
      ) {
        return code;
      }
    } catch {
      // Unit journals also contain systemd messages; only exact Fence JSON is accepted.
    }
  }
  return undefined;
}

const STARTUP_DRIFT_CHECKS = new Set([
  "initial_host", "initial_inventory", "setup_host", "container_disable", "container_verification",
  "post_lockdown_baseline", "docker_dns", "container_availability",
]);
const STARTUP_OWNERSHIP_CHECKS = new Set([...STARTUP_DRIFT_CHECKS, "final_readiness"]);
const INVENTORY_DRIFT_DETAILS = new Set([
  "inventory_container", "inventory_tcp", "inventory_unix_acpi", "inventory_unix_other",
]);
const REACHABLE_DRIFT_DETAILS = new Set(["reachable_acpi", "reachable_other"]);
const UNIX_LISTENER_RULES = ["instance_count", "unreachable"];
const UNIX_SUBSET_RULES = [...UNIX_LISTENER_RULES, "unexpected_owner", "owner_set_mismatch"];
const UNIX_MISMATCH_GROUPS = [
  { labels: ["unknown"], rules: ["unreviewed_key"] },
  { labels: ["snapd", "snapd_snap", "uuidd"], rules: [...UNIX_LISTENER_RULES, "activation_rule"] },
  {
    labels: ["multipath_abstract", "iscsi_abstract", "managed_oom", "docker", "journal_stdout", "dynamic_user"],
    rules: UNIX_SUBSET_RULES,
  },
  {
    labels: [
      "system_bus", "multipath", "network_hook", "resolver", "factory_reset", "journal_control", "hostname",
      "ssh_local", "manager", "ask_password", "credentials", "resolver_monitor", "polkit", "login", "network_control",
    ],
    rules: [...UNIX_SUBSET_RULES, "missing_required_owner"],
  },
];
const OWNERSHIP_IDENTITY_DETAILS = new Set([
  "snapd_pin_conflict", "snap_socket_check_failed", "unix_socket_check_failed", "tcp_socket_check_failed",
  "executable_unverified", "cgroup_unverified",
]);
const HOSTED_OWNERSHIP_DETAILS = new Set([
  "hosted_absence_unverified", "hosted_pair_appeared", "hosted_pair_unverified", "hosted_pair_missing",
  "hosted_service_changed", "hosted_directory_guard_unverified", "hosted_filter_unverified", "hosted_listener_missing",
  "hosted_listener_duplicate", "hosted_listener_changed", "hosted_listener_timeout", "hosted_listener_late",
  "hosted_listener_unverified",
]);
const OWNERSHIP_DETAILS = new Set([
  "no_owner_observed", "observed_ownership_incomplete", "identity_not_reviewed", "retry_inventory_mismatch",
  ...OWNERSHIP_IDENTITY_DETAILS, ...HOSTED_OWNERSHIP_DETAILS,
]);
const HOSTED_AFTER_TIMEOUT = new Set(["late_verified", "late_unconfirmed", "still_absent", "changed", "unverified"]);

function tcpMismatchSuffix(value: unknown, details: string[]): string {
  if (!Array.isArray(value) || value.length !== 3 ||
    !["observed_ownership_incomplete", "identity_not_reviewed", "tcp_socket_check_failed", "executable_unverified"]
      .every((detail) => details.includes(detail))) return "";
  const [listener, owner, reason] = value;
  if (value.every((label) => label === "unknown")) return "; tcp_mismatch=unknown/unknown/unknown";
  if (listener !== "ssh" && listener !== "loopback" && listener !== "other") return "";
  const valid = (reason === "manager_identity" && owner === "manager") ||
    (reason === "unreviewed_executable" &&
      ["ssh", "ssh_session", "cloud_agent", "container", "runner_provisioner", "service_addon", "system_service", "other"].includes(owner)) ||
    (["not_direct", "package_unavailable", "package_unsafe", "file_mismatch"].includes(reason) &&
      ["manager", "ssh", "system_service"].includes(owner));
  return valid ? `; tcp_mismatch=${listener}/${owner}/${reason}` : "";
}

function localControlDiagnosticFromJournal(output: string, expectedStatus?: string): string | undefined {
  for (const line of output.split(/\r?\n/).reverse()) {
    if (line.length === 0 || line.length > 4096) continue;
    try {
      const document = JSON.parse(line);
      const record = document?.fence_local_control;
      const diagnostic = localControlScanDiagnostic(record);
      if (!diagnostic || diagnostic.status === "stable" ||
        (expectedStatus !== undefined && diagnostic.status !== expectedStatus)) continue;
      const summary = `status=${diagnostic.status}; attempts=${diagnostic.attempts}; ` +
        `unavailable=${diagnostic.unavailable_inputs.join(",") || "none"}; ` +
        `bounds=${diagnostic.bounds_exceeded.join(",") || "none"}`;
      if (diagnostic.socket_probe_failure && JSON.stringify(document) === line) {
        return `${summary}; socket_probe_failure=${diagnostic.socket_probe_failure}`;
      }
      const { startup_check, ownership_detail } = record;
      if (
        diagnostic.status === "unavailable" && diagnostic.unavailable_inputs.length === 1 &&
        diagnostic.unavailable_inputs[0] === "socket_ownership" && diagnostic.bounds_exceeded.length === 0 &&
        STARTUP_OWNERSHIP_CHECKS.has(startup_check) && Array.isArray(ownership_detail) &&
        ownership_detail.length > 0 && ownership_detail.length <= OWNERSHIP_DETAILS.size &&
        ownership_detail.every((reason) => OWNERSHIP_DETAILS.has(reason)) &&
        new Set(ownership_detail).size === ownership_detail.length &&
        (ownership_detail.includes("identity_not_reviewed") ||
          !ownership_detail.some((reason) => OWNERSHIP_IDENTITY_DETAILS.has(reason))) &&
        ownership_detail.includes("retry_inventory_mismatch") ===
          (ownership_detail.includes("no_owner_observed") && diagnostic.attempts < LOCAL_CONTROL_SCAN_ATTEMPTS)
      ) {
        const hosted = ownership_detail.filter((reason) => HOSTED_OWNERSHIP_DETAILS.has(reason));
        const canonical = JSON.stringify(document) === line;
        if (hosted.length > 1 || (hosted.length === 1 && !canonical)) return summary;
        if (["hosted_listener_timeout", "hosted_listener_late"].includes(hosted[0]) &&
          (diagnostic.attempts !== LOCAL_CONTROL_SCAN_ATTEMPTS ||
          !["initial_inventory", "initial_host"].includes(startup_check) || ownership_detail.length !== 1)) return summary;
        const after = record.hosted_listener_after_timeout;
        const suffix = hosted[0] === "hosted_listener_timeout" && HOSTED_AFTER_TIMEOUT.has(after)
          ? `; hosted_listener_after_timeout=${after}`
          : canonical ? tcpMismatchSuffix(record.tcp_mismatch, ownership_detail) : "";
        return `${summary}; startup_check=${startup_check}; ownership_detail=${ownership_detail.join(",")}${suffix}`;
      }
      return summary;
    } catch {
      // Ignore other journal messages and never forward their contents.
    }
  }
  return undefined;
}

function unixMismatchSuffix(record: Record<string, unknown>): string {
  const { unix_mismatch: pairs, manager_binding, manager_owner } = record;
  if (!Array.isArray(pairs) || pairs.length === 0 || pairs.length > 8) return "";
  const seen = new Set<string>();
  for (const pair of pairs) {
    if (!Array.isArray(pair) || pair.length !== 2) return "";
    const [label, rule] = pair;
    if (seen.has(label) ||
      !UNIX_MISMATCH_GROUPS.some(({ labels, rules }) => labels.includes(label) && rules.includes(rule))) return "";
    seen.add(label);
  }
  const suffix = `; unix_mismatch=${JSON.stringify(pairs)}`;
  if (pairs.some(([label, rule]) => label === "manager" && rule === "instance_count") &&
    typeof manager_binding === "string" && ["one_matches", "multiple_match", "none_match", "unverified"].includes(manager_binding) &&
    typeof manager_owner === "string" && ["reviewed_only", "mismatch", "unverified"].includes(manager_owner)) {
    return `${suffix}; manager_binding=${manager_binding}; manager_owner=${manager_owner}`;
  }
  return suffix;
}

function compactJournalRecord(output: string, field: string) {
  const lines = output.split(/\r?\n/).filter((line) => line.includes(field));
  if (lines.length !== 1 || lines[0].length > 4096) return undefined;
  try {
    const document = JSON.parse(lines[0]);
    // The native record is compact JSON. Round-trip it to reject duplicate keys.
    if (Object.keys(document).length === 1 && JSON.stringify(document) === lines[0]) return document[field];
  } catch {
    // Missing or ambiguous evidence leaves the original fatal error intact.
  }
  return undefined;
}

function localControlDriftFromJournal(output: string): string | undefined {
  const record = compactJournalRecord(output, "fence_local_control_drift");
  if (record && Object.keys(record).every((key) =>
    ["startup_check", "drift_detail", "unix_mismatch", "manager_binding", "manager_owner"].includes(key))) {
    const { startup_check, drift_detail } = record;
    if (!STARTUP_DRIFT_CHECKS.has(startup_check) || !Array.isArray(drift_detail) ||
      drift_detail.length === 0 || drift_detail.length > INVENTORY_DRIFT_DETAILS.size ||
      new Set(drift_detail).size !== drift_detail.length) return undefined;
    const inventory = drift_detail.every((d) => INVENTORY_DRIFT_DETAILS.has(d)) ||
      (drift_detail.length === 1 && drift_detail[0] === "inventory_unknown");
    const reachable = startup_check === "post_lockdown_baseline" &&
      (drift_detail.every((d) => REACHABLE_DRIFT_DETAILS.has(d)) ||
        (drift_detail.length === 1 && drift_detail[0] === "reachable_unknown"));
    if (inventory || reachable) {
      const suffix = drift_detail.includes("inventory_unix_other") ? unixMismatchSuffix(record) : "";
      return `startup_check=${startup_check}; drift_detail=${drift_detail.join(",")}${suffix}`;
    }
  }
  return undefined;
}

function lockdownCommandDiagnosticFromJournal(output: string, expectedCode?: string): string | undefined {
  // Match only the native closed enums. Never render journal text or program arguments.
  const executables = new Set([
    "docker", "getfacl", "id", "mount", "nft", "stat", "sudo", "systemctl", "systemd_run",
    "test", "true", "umount", "visudo",
  ]);
  for (const line of output.split(/\r?\n/).reverse()) {
    if (line.length === 0 || line.length > 4096) continue;
    try {
      const d = JSON.parse(line)?.fence_lockdown_command;
      if (
        !d || !executables.has(d.executable) || !["root", "runner"].includes(d.principal) ||
        !["lockdown_command_timeout", "lockdown_command_output_too_large"].includes(d.code) ||
        (expectedCode !== undefined && d.code !== expectedCode) ||
        !Number.isSafeInteger(d.timeout_ms) || d.timeout_ms < 0 || d.timeout_ms > 30_000
      ) continue;
      return `executable=${d.executable}; principal=${d.principal}; timeout_ms=${d.timeout_ms}`;
    } catch {
      // Ignore unrelated or malformed entries without forwarding them.
    }
  }
  return undefined;
}

function dnsStartupDiagnosticFromJournal(output: string): string | undefined {
  const reasons = new Map([
    ["address_in_use", "address already in use"],
    ["address_unavailable", "address unavailable"],
    ["permission_denied", "permission denied"],
    ["other", "other system error"],
  ]);
  for (const line of output.split(/\r?\n/).reverse()) {
    if (line.length === 0 || line.length > 4096) continue;
    try {
      const d = JSON.parse(line)?.fence_dns_startup;
      if (
        !d || !["host", "docker"].includes(d.listener) || !["udp", "tcp"].includes(d.protocol) ||
        !["bind", "configure"].includes(d.operation) || !reasons.has(d.reason)
      ) continue;
      return `${d.listener} ${d.protocol.toUpperCase()} ${d.operation}: ${reasons.get(d.reason)}`;
    } catch {
      // Never forward journal text or unknown fields.
    }
  }
  return undefined;
}

function resolverLayoutDiagnosticFromJournal(output: string): string | undefined {
  // Match the native ResolverLayoutFailure enum, never observed resolver or process details.
  const reasons = new Set([
    "link_unavailable", "target_unavailable", "target_not_reviewed",
    "target_changed", "target_not_regular_file", "target_owner_not_reviewed",
    "target_permissions_unsafe", "target_writable_by_runner", "directory_unavailable",
    "directory_not_canonical", "directory_owner_not_reviewed", "directory_permissions_unsafe",
    "directory_writable_by_runner", "service_query_failed", "service_pid_unavailable",
    "service_process_unavailable", "service_owner_not_reviewed", "service_executable_unavailable",
    "service_executable_not_reviewed",
  ]);
  for (const line of output.split(/\r?\n/).reverse()) {
    if (line.length === 0 || line.length > 4096) continue;
    try {
      const reason = JSON.parse(line)?.fence_resolver_layout?.reason;
      if (reasons.has(reason)) return reason.replaceAll("_", " ");
    } catch {
      // Ignore unrelated journal messages and malformed diagnostics.
    }
  }
  return undefined;
}

function captureServiceStatus(unit: string): ReturnType<typeof capture> {
  return capture("/usr/bin/systemctl", [
    "show",
    unit,
    "--no-pager",
    ...[...SERVICE_STATUS_PROPERTIES.keys()].map((name) => `--property=${name}`),
  ]);
}

function captureServiceDiagnostics(unit: string) {
  const status = captureServiceStatus(unit);
  const journal = capture("/usr/bin/journalctl", [
    "--no-pager",
    "--unit",
    unit,
    "--lines",
    "20",
    "--output",
    "cat",
  ]);
  return { status, journal };
}

function emitServiceDiagnostics(unit: string, observation: string): void {
  const { status, journal } = captureServiceDiagnostics(unit);
  emitCapturedServiceDiagnostics(unit, status, journal);
  if (!log.PRIVATE_PROBE) log.info(observation);
}

const FINGERPRINT_PHASES = new Set([
  "initial_host", "setup_host", "docker_dns", "sudo_verification", "container_availability",
  "container_disable", "container_verification", "other",
]);
const FINGERPRINT_DETAILS = new Map<string, readonly string[]>([
  ["host_identity", ["unverified"]],
  ["trusted_executables", ["unverified"]],
  ["runner_identity", ["unverified"]],
  ["docker", ["availability", "query_failed", "workloads_present"]],
  ["runner_groups", ["unverified", "missing_required", "unreviewed"]],
  ["runner_access", [
    "unverified", "control_mismatch", "identity_changed", "permission_mismatch",
    "unexpected_stderr", "unexpected_stdout", "unexpected_exit",
  ]],
  ["sudo_policy", ["capture", "grant", "syntax", "changed"]],
  ["control_sockets", ["unverified"]],
  ["other", ["unverified"]],
]);

function fingerprintFromJournal(output: string): string | undefined {
  const record = compactJournalRecord(output, "fence_host_fingerprint");
  if (!record || Object.keys(record).length !== 3) return undefined;
  const { startup_check, fingerprint_check, fingerprint_detail } = record;
  if (!FINGERPRINT_PHASES.has(startup_check) || !FINGERPRINT_DETAILS.get(fingerprint_check)?.includes(fingerprint_detail)) {
    return undefined;
  }
  return `startup_check=${startup_check}; fingerprint_check=${fingerprint_check}; fingerprint_detail=${fingerprint_detail}`;
}

function cloudFromJournal(output: string, code: string): string | undefined {
  const record = compactJournalRecord(output, "fence_cloud");
  if (!record || Object.keys(record).length !== 2 || !reviewedCloud(record.cloud)) return undefined;
  // Reject inconsistent claims. An unverified provider must never be attributed.
  const expected = code === "cloud_dns_unavailable" ? "unavailable" : "pass";
  if (record.dns_probe !== expected || code === "cloud_identity_unverified") return undefined;
  return `cloud=${record.cloud}; dns_probe=${record.dns_probe}`;
}

function reportedStartupFailure(output: string): { code: string; reason: string } | undefined {
  const code = fenceErrorCodeFromJournal(output);
  let reason: string;
  let detail: string | undefined;
  switch (code) {
    case "trusted_executable_unavailable":
      reason = "required host commands could not be verified";
      break;
    case "unsupported_host_fingerprint":
      reason = "the runner did not meet the required host security checks";
      detail = fingerprintFromJournal(output);
      break;
    case "hosted_filter_cleanup_unverified":
      reason = "the hosted filter installation and cleanup could not be confirmed";
      break;
    case "hosted_group_unverified":
    case "hosted_filter_unavailable":
    case "hosted_filter_unverified":
    case "hosted_challenge_failed":
      reason = "the hosted isolation check could not be verified";
      break;
    case "hosted_egress_guard_unverified":
      reason = "the hosted service directory guards could not be verified";
      break;
    case "hosted_egress_unverified":
      reason = "the hosted networking service pair could not be verified";
      break;
    case "cloud_identity_unverified":
      reason = "the runner cloud could not be verified";
      break;
    case "cloud_dns_unavailable":
      reason = "the reviewed cloud resolver failed the startup check";
      break;
    case "cloud_identity_changed":
      reason = "the verified runner cloud changed during startup";
      break;
    case "local_hostname_unverified":
      reason = "the kernel host name could not be verified";
      break;
    case "local_hostname_conflict":
      reason = "the kernel host name overlaps the DNS policy";
      break;
    case "local_hostname_changed":
      reason = "the kernel host name changed during startup";
      break;
    case "dns_proxy_bind_failed":
      reason = "a required DNS listener could not start";
      detail = dnsStartupDiagnosticFromJournal(output);
      break;
    case "unsupported_resolver_layout":
      reason = "the host DNS resolver did not pass verification";
      detail = resolverLayoutDiagnosticFromJournal(output);
      break;
    case "local_control_inventory_unavailable":
    case "local_control_inventory_unstable":
    case "local_control_inventory_bounds_exceeded":
    case "local_control_inventory_incomplete":
      reason = "local services and their socket owners could not be verified";
      detail = localControlDiagnosticFromJournal(output, code.slice("local_control_inventory_".length));
      break;
    case "local_control_inventory_additive_drift":
      reason = "the runner exposed an unreviewed privileged service, endpoint, or owner";
      detail = localControlDriftFromJournal(output);
      break;
    case "local_control_inventory_unreviewed_reduction":
      reason = "an expected local service endpoint or owner was missing";
      break;
    case "local_control_inventory_drift":
      reason = "local services or their owners changed during setup";
      break;
    case "lockdown_command_timeout":
    case "lockdown_command_output_too_large":
      reason = code === "lockdown_command_timeout" ? "a host verification command timed out" :
        "a host verification command exceeded its output limit";
      detail = lockdownCommandDiagnosticFromJournal(output, code);
      break;
    case "dns_block_prehydration_failed":
      reason = "DNS rules for required hostnames could not be prepared";
      break;
    case "resident_worker_start_timeout":
      reason = "a required background worker did not start in time";
      break;
    case "resident_worker_start_failed":
      reason = "a required background worker could not start";
      break;
    case "resident_worker_unhealthy":
      reason = "a required background worker did not report healthy";
      break;
    case "runner_worker_identity_unavailable":
    case "runner_worker_identity_ambiguous":
      reason = "the GitHub runner process could not be identified";
      break;
    default:
      return undefined;
  }
  if (code.startsWith("local_control_inventory_") || code === "unsupported_host_fingerprint" ||
    code === "lockdown_command_timeout" || code === "lockdown_command_output_too_large") {
    const socket = socketFailureDiagnostic(compactJournalRecord(output, "fence_socket_failure"));
    if (socket) {
      detail = `${detail ? `${detail}; ` : ""}socket_check=${socket.socket_check}; socket_detail=${socket.socket_detail}`;
    }
  }
  const cloud = cloudFromJournal(output, code);
  if (cloud) detail = detail ? `${detail}; ${cloud}` : cloud;
  return { code, reason: `${reason}${detail ? `: ${detail}` : ""} (${code})` };
}

function emitCapturedServiceDiagnostics(
  unit: string,
  status: ReturnType<typeof capture>,
  journal: ReturnType<typeof capture>,
): void {
  // Journal diagnostics explain a failed readiness check; they never establish readiness or cleanup.
  const failure = !journal.error && journal.status === 0 ? reportedStartupFailure(journal.stdout) : undefined;
  const reason = failure?.reason ?? "no recognized startup reason was available from the resident service";
  log.error(`Fence could not verify readiness: ${reason}. Keep this job failed. Check runner compatibility issues and verified fixes: ` +
    "https://github.com/openai/fence/issues?q=is%3Aissue+in%3Atitle+%22Release+canary%22");

  // The release-canary reporter recognizes this fixed warning.
  if (failure) log.warning(`Fence resident error code: ${failure.code}`);
  const serviceStatus = !status.error && status.status === 0
    ? formatServiceProperties(parseServiceProperties(status.stdout))
    : "";
  if (serviceStatus && !log.PRIVATE_PROBE) log.info(`Fence service state for ${unit}: ${serviceStatus}`);
  log.debugGroup("Fence debug: service diagnostics", [
    `service_status_exit=${status.status ?? "unavailable"}`,
    `journal_exit=${journal.status ?? "unavailable"}`,
  ]);
}

function sleep(milliseconds: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
}

function assertRootDirectory(directory: string): void {
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== 0 || (stat.mode & 0o777) !== 0o755) {
    throw new Error(`unsafe root-owned runtime directory: ${directory}`);
  }
}

function pathEntryExists(entry: string): boolean {
  try {
    fs.lstatSync(entry);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return false;
    }
    throw error;
  }
}

function createOrValidateRootDirectory(directory: string): void {
  if (!pathEntryExists(directory)) {
    run("/usr/bin/sudo", [
      "/usr/bin/install",
      "-d",
      "-o",
      "root",
      "-g",
      "root",
      "-m",
      "0755",
      directory,
    ]);
  }
  assertRootDirectory(directory);
}

// Only a successful exclusive mkdir grants this launcher permission to remove the leaf.
function createInvocationDirectory(directory: string): void {
  run("/usr/bin/sudo", ["/usr/bin/mkdir", "--mode=0755", "--", directory]);
}

function bindLauncherMount(source: string, target: string): void {
  // A failed mount command may have taken effect. Never release the host claim on that ambiguity.
  launcherMountUncertain = true;
  run("/usr/bin/sudo", ["/usr/bin/mount", "--bind", source, target]);
  launcherMountUncertain = false;
}

function installProtectedActionRuntime(
  invocationId: string,
  paths: ReturnType<typeof runtimePaths>,
  sourceFiles: ReturnType<typeof actionRuntimeFileDigests>,
  sourceManifest: any,
): void {
  validateLauncherParent();
  createOrValidateRootDirectory(path.dirname(paths.launcherHostClaim));
  if (pathEntryExists(paths.launcherHostClaim)) {
    throw new Error("Fence already owns this runner; run Fence only once per job");
  }
  // Action, guard, and resolver mounts are host-wide, not isolated by invocation ID.
  createInvocationDirectory(paths.launcherHostClaim);
  launcherHostClaimCreated = true;
  if (pathEntryExists(paths.directory) || pathEntryExists(paths.launcherDirectory)) {
    throw new Error("Fence invocation directory already exists");
  }
  if (pathEntryExists(paths.launcherActionDirectory)) {
    throw new Error("Fence protected Action directory already exists");
  }
  createInvocationDirectory(paths.launcherDirectory);
  launcherDirectoryCreated = true;
  assertRootDirectory(paths.launcherDirectory);
  createInvocationDirectory(paths.launcherActionDirectory);
  assertRootDirectory(paths.launcherActionDirectory);
  protectedCopyIdentity = fs.lstatSync(paths.launcherActionDirectory, { bigint: true });
  run("/usr/bin/sudo", [
    "/usr/bin/install",
    "-d",
    "-o",
    "root",
    "-g",
    "root",
    "-m",
    "0755",
    path.join(paths.launcherActionDirectory, "bin"),
  ]);
  for (const relativePath of ACTION_RUNTIME_FILES) {
    const mode = relativePath === "bin/fence" ? "0555" : "0444";
    run("/usr/bin/sudo", [
      "/usr/bin/install",
      "-o",
      "root",
      "-g",
      "root",
      "-m",
      mode,
      path.join(ACTION_ROOT, relativePath),
      path.join(paths.launcherActionDirectory, relativePath),
    ]);
  }
  run("/usr/bin/sudo", [
    "/usr/bin/chmod",
    "0555",
    paths.launcherActionDirectory,
    path.join(paths.launcherActionDirectory, "bin"),
  ]);
  validateProtectedActionRuntime(paths.launcherActionDirectory);
  const protectedFiles = actionRuntimeFileDigests(paths.launcherActionDirectory);
  if (actionRuntimeDigest(sourceFiles) !== actionRuntimeDigest(protectedFiles)) {
    throw new Error("Fence protected Action copy does not match the registered runtime");
  }
  const protectedManifest = validateBundle(
    path.join(paths.launcherActionDirectory, "bundle-manifest.json"),
    path.join(paths.launcherActionDirectory, "bin", "fence"),
  );
  if (JSON.stringify(protectedManifest) !== JSON.stringify(sourceManifest)) {
    throw new Error("Fence protected Action manifest does not match the validated source runtime");
  }
  const pathGuards = actionPathGuardIdentities(ACTION_ROOT);
  const integrity = launcherIntegrityDocument(
    invocationId,
    ACTION_ROOT,
    paths.launcherActionDirectory,
    protectedFiles,
    pathGuards,
  );
  run("/usr/bin/sudo", [
    "/usr/bin/install",
    "-o",
    "root",
    "-g",
    "root",
    "-m",
    "0600",
    "/dev/null",
    paths.launcherIntegrity,
  ]);
  run("/usr/bin/sudo", ["/usr/bin/tee", paths.launcherIntegrity], JSON.stringify(integrity), true);
  run("/usr/bin/sudo", ["/usr/bin/chmod", "0444", paths.launcherIntegrity]);
  validateLauncherIntegrity(
    readLauncherIntegrity(paths.launcherIntegrity),
    invocationId,
    ACTION_ROOT,
    paths.launcherActionDirectory,
    protectedFiles,
    pathGuards,
  );

  for (const guard of pathGuards) {
    bindLauncherMount(guard.path, guard.path);
    protectedActionPathGuards.push(guard.path);
    const evidence = activeActionMountEvidence(guard.path);
    validateActionPathGuardMount(evidence.raw, guard.path, evidence.mountId);
  }

  bindLauncherMount(paths.launcherActionDirectory, ACTION_ROOT);
  protectedActionMounted = true;
  run("/usr/bin/sudo", [
    "/usr/bin/mount",
    "-o",
    "remount,bind,ro,nodev,nosuid",
    paths.launcherActionDirectory,
    ACTION_ROOT,
  ]);
  const actionMount = activeActionMountEvidence(ACTION_ROOT);
  validateReadOnlyActionMount(actionMount.raw, ACTION_ROOT, actionMount.mountId);
  validateProtectedActionRuntime(ACTION_ROOT);
  const mountedFiles = actionRuntimeFileDigests(ACTION_ROOT);
  const mountedPathGuards = actionPathGuardIdentities(ACTION_ROOT);
  validateLauncherIntegrity(
    readLauncherIntegrity(paths.launcherIntegrity),
    invocationId,
    ACTION_ROOT,
    paths.launcherActionDirectory,
    mountedFiles,
    mountedPathGuards,
  );
  for (const guard of mountedPathGuards) {
    const evidence = activeActionMountEvidence(guard.path);
    validateActionPathGuardMount(evidence.raw, guard.path, evidence.mountId);
  }
  validateBundle(MANIFEST, BINARY);
  log.debugGroup("Fence debug: protected Action runtime", [
    `registered_runtime=verified`,
    `protected_copy=verified`,
    `path_guard_count=${mountedPathGuards.length}`,
    `runtime_digest=${actionRuntimeDigest(mountedFiles)}`,
    `mount_options=ro,nodev,nosuid`,
  ]);
}

function residentServiceArgs(paths: ReturnType<typeof runtimePaths>): string[] {
  return [
    "/usr/bin/systemd-run",
    "--quiet",
    "--property=Type=exec",
    "--unit",
    paths.unit,
    path.join(paths.launcherActionDirectory, "bin", "fence"),
    "run",
    "--config",
    paths.config,
  ];
}

function launchResidentService(paths: ReturnType<typeof runtimePaths>): void {
  const protectedBinary = path.join(paths.launcherActionDirectory, "bin", "fence");
  try {
    // On Linux X_OK checks the effective mount's noexec flag as well as the mode.
    fs.accessSync(protectedBinary, fs.constants.X_OK);
  } catch (error) {
    const reason = (error as NodeJS.ErrnoException).code === "EACCES"
      ? "protected agent execution denied"
      : "protected agent execution check unavailable";
    throw new Error(`${reason}. No resident launch was attempted. Keep this job failed.`);
  }
  const args = residentServiceArgs(paths);
  log.info("🚀 Starting resident service");
  log.debugGroup("Fence debug: service launch", [
    `executable=/usr/bin/sudo`,
    `protected_binary=${protectedBinary}`,
    `args=${args.join(" ")}`,
    `child_timeout_ms=${CHILD_TIMEOUT_MS}`,
  ]);
  serviceLaunchAttempted = true;
  try {
    run("/usr/bin/sudo", args);
  } catch {
    // The service may have started, but this unit's journal could belong to a previous failed launch.
    throw new Error("could not confirm whether the resident started. Keep this job failed.");
  }
}

function provisionalCleanupPreservationReason(
  status: ReturnType<typeof capture>,
  inspect: (name: "ready.json" | "dns-routing-owned") => { uid: number; mode: number; isFile(): boolean } | undefined,
): string | undefined {
  // A timed-out systemd-run may still have launched the resident. Establish that
  // it stopped *before* looking for its marker, so readiness cannot race cleanup.
  if (status.error || status.status !== 0 || !terminalServiceStatus(status.stdout)) {
    return "the resident may still be running";
  }
  try {
    const marker = inspect("ready.json");
    if (marker !== undefined) {
      return marker.isFile() && marker.uid === 0 && (marker.mode & 0o7777) === 0o644
        ? "the resident created its root-owned readiness marker"
        : "readiness could not be safely determined";
    }
    // Root removes this marker only after host, Docker DNS, and any prior control rollback succeed.
    return inspect("dns-routing-owned") === undefined ? undefined : "provisional DNS or host-control rollback may be incomplete";
  } catch {
    // Only definite absence in the root-owned invocation directory permits removal.
    return "readiness and provisional DNS rollback could not be safely determined";
  }
}

function cleanupLauncherBeforeReadiness(): void {
  const paths = launcherPaths;
  if (!paths || !launcherHostClaimCreated || readinessObserved) {
    return;
  }
  if (launcherMountUncertain) {
    log.warning("Fence kept its host claim because a mount outcome is uncertain; runner teardown will remove it");
    return;
  }
  try {
    if (serviceLaunchAttempted) {
      const reason = provisionalCleanupPreservationReason(
        captureServiceStatus(paths.unit),
        (name) => fs.lstatSync(path.join(paths.directory, name), { throwIfNoEntry: false }),
      );
      if (reason) {
        log.warning(`Fence kept its runtime state because ${reason}; runner teardown will remove it`);
        return;
      }
    }
    if (protectedActionMounted) {
      run("/usr/bin/sudo", ["/usr/bin/umount", ACTION_ROOT]);
      protectedActionMounted = false;
    }
    for (const guard of [...protectedActionPathGuards].reverse()) {
      run("/usr/bin/sudo", ["/usr/bin/umount", guard]);
    }
    protectedActionPathGuards = [];
    if (protectedCopyIdentity) {
      validateLauncherParent();
      const current = fs.lstatSync(paths.launcherActionDirectory, { bigint: true });
      if (current.dev !== protectedCopyIdentity.dev || current.ino !== protectedCopyIdentity.ino) {
        throw new Error("Fence protected Action directory changed before cleanup");
      }
      run("/usr/bin/sudo", [
        "/usr/bin/rm", "--recursive", "--force", "--one-file-system", paths.launcherActionDirectory,
      ]);
      protectedCopyIdentity = undefined;
    }
    if (runtimeDirectoryCreated) {
      run("/usr/bin/sudo", [
        "/usr/bin/rm",
        "--recursive",
        "--force",
        "--one-file-system",
        paths.directory,
      ]);
      runtimeDirectoryCreated = false;
    }
    if (launcherDirectoryCreated) {
      run("/usr/bin/sudo", [
        "/usr/bin/rm",
        "--recursive",
        "--force",
        "--one-file-system",
        paths.launcherDirectory,
      ]);
      launcherDirectoryCreated = false;
    }
    // Last operation: no other launch can acquire the host while this cleanup is running.
    run("/usr/bin/sudo", ["/usr/bin/rmdir", "--", paths.launcherHostClaim]);
    launcherHostClaimCreated = false;
  } catch {
    log.warning("Fence could not remove its provisional launcher state; runner teardown will remove it");
  }
}

function appendState(name: string, value: string): void {
  const state = process.env.GITHUB_STATE;
  if (!state) {
    throw new Error("GITHUB_STATE is required");
  }
  fs.appendFileSync(state, `${name}=${value}\n`, { encoding: "utf8" });
}

function waitForReady(
  paths: { ready: string; report: string; dnsReport: string; unit: string },
  requestedHostedEgress: string,
): any {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  log.debugGroup("Fence debug: readiness", [
    `timeout_ms=${READY_TIMEOUT_MS}`,
    `poll_interval_ms=${POLL_INTERVAL_MS}`,
    `ready_path=${paths.ready}`,
    `report_path=${paths.report}`,
  ]);
  while (Date.now() < deadline) {
    if (fs.existsSync(paths.ready) && fs.existsSync(paths.report)) {
      const report = validateReport(
        readJsonBounded(paths.report, MAX_REPORT_BYTES, "Fence report"),
        true,
      );
      const ready = readReady(paths.ready);
      validateHostedEgressRequest(report, requestedHostedEgress);
      validateReady(ready, report);
      // DNS health can advance independently. Check the immutable host identity here.
      validateDnsCloud(readJsonBounded(paths.dnsReport, MAX_REPORT_BYTES, "Fence DNS report"), report);
      const service = capture("/usr/bin/systemctl", [
        "show",
        paths.unit,
        "--no-pager",
        "--property=ActiveState",
        "--property=MainPID",
        "--property=SubState",
      ]);
      if (service.error || service.status !== 0) {
        throw new Error("Fence resident service status is unavailable after readiness");
      }
      validateResidentUnitStatus(service.stdout, report.resident_health.resident_pid);
      log.debugGroup("Fence debug: readiness verified", [
        `mode=${report.mode}`,
        `status=${report.status}`,
        `readiness=${report.readiness_status}`,
        `network_verification=${report.network_verification_status}`,
        `sudo=${report.sudo_status}`,
        `containers=${report.container_status}`,
        `critical_findings=${Array.isArray(report.critical_findings) ? report.critical_findings.length : "unknown"}`,
      ]);
      return report;
    }
    const service = captureServiceStatus(paths.unit);
    if (!service.error && service.status === 0) {
      if (terminalServiceStatus(service.stdout) !== undefined) {
        throw new ResidentReadinessError("Fence resident service exited while the Action was waiting for readiness");
      }
    }
    sleep(POLL_INTERVAL_MS);
  }
  throw new ResidentReadinessError("Fence timed out waiting for readiness");
}

function hostedListenerRecovered(report: Record<string, unknown>): boolean {
  return report.cloud === "azure" && report.allow_hosted_egress === true &&
    report.hosted_egress_active === true && report.hosted_listener_retried === true;
}

function main(): void {
  if (process.platform !== "linux" || process.arch !== "x64") {
    throw new Error("Fence Action supports only Linux x64");
  }
  const sourceRuntime = validatedActionRuntimeSnapshot(ACTION_ROOT);
  const manifest = sourceRuntime.manifest;
  const config = validateInlineConfig(process.env.INPUT_CONFIG, process.env, nativeInputsFromEnvironment(process.env));
  const paths = runtimePaths(config.invocationId);
  launcherPaths = paths;
  const details = log.configLogDetails(config.raw, config.usingDefault);

  for (const line of log.setupLines(manifest, details)) {
    log.info(line);
  }
  if (config.allowHostedEgress) {
    log.warning(log.HOSTED_EGRESS_WARNING);
  }
  if (details.allowGithubArtifacts) {
    log.warning("Fence GitHub artifact compatibility is enabled; artifact uploads are an intentional data-egress channel");
  }
  log.debugGroup("Fence debug: setup inputs", [
    `mode=${details.mode}`,
    `invocation_id=${config.invocationId}`,
    `config_source=${details.source}`,
    `container_policy=${details.containerPolicy}`,
    `platform_profile=${details.platformProfile}`,
    `disable_broad_github_domains=${details.disableBroadGithubDomains}`,
    `allow_github_artifacts=${details.allowGithubArtifacts}`,
    `allowlist_count=${details.allowlistCount}`,
    ...details.allowlistDestinations.map((entry: string) => `allowlist=${entry}`),
    `bundle_release=${manifest.release_tag}`,
    `bundle_source_commit=${manifest.source_commit}`,
    `platform=${process.platform}`,
    `arch=${process.arch}`,
    `runtime_directory=${paths.directory}`,
    `unit=${paths.unit}`,
  ]);

  installProtectedActionRuntime(
    config.invocationId,
    paths,
    sourceRuntime.files,
    manifest,
  );
  createOrValidateRootDirectory("/run/fence");
  createInvocationDirectory(paths.directory);
  runtimeDirectoryCreated = true;
  assertRootDirectory(paths.directory);
  run("/usr/bin/sudo", ["/usr/bin/install", "-o", "root", "-g", "root", "-m", "0600", "/dev/null", paths.config]);
  run("/usr/bin/sudo", ["/usr/bin/tee", paths.config], config.raw, true);

  appendState("invocation_id", config.invocationId);
  appendState("allow_hosted_egress", String(config.allowHostedEgress));
  appendState("report_path", paths.report);
  appendState("dns_report_path", paths.dnsReport);
  appendState("ready_path", paths.ready);
  appendState("launcher_integrity_path", paths.launcherIntegrity);
  launchResidentService(paths);
  const report = waitForReady(paths, String(config.allowHostedEgress));
  readinessObserved = true;
  log.info(`Fence platform: cloud=${report.cloud}; dns_probe=pass`);
  if (config.allowHostedEgress) {
    log.info(`Fence hosted_egress_active=${report.hosted_egress_active}`);
    if (hostedListenerRecovered(report)) log.info("Fence hosted_listener_startup=verified_after_retry");
  }
  log.ready(report);
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    process.exitCode = 1;
    try {
      emitError(error, launcherPaths?.unit);
    } finally {
      cleanupLauncherBeforeReadiness();
    }
  }
}

module.exports = { captureServiceDiagnostics, dnsStartupDiagnosticFromJournal, emitCapturedServiceDiagnostics, emitError, fenceErrorCodeFromJournal, hostedListenerRecovered, launchResidentService, localControlDiagnosticFromJournal, lockdownCommandDiagnosticFromJournal, main, parseServiceProperties, provisionalCleanupPreservationReason, reportedStartupFailure, residentServiceArgs, resolverLayoutDiagnosticFromJournal, run, terminalServiceStatus };
