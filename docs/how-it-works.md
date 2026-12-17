# How Fence Works 🔧

Fence runs first in a GitHub Actions job, limits outbound network access, and keeps checking those restrictions until the job ends. Its Rust agent is bundled with the Action.

## Job Lifecycle

1. Fence checks the runner and its bundled agent.
2. It allows the connections GitHub Actions needs, plus the destinations in your `allowlist`.
3. Block mode blocks other outbound connections and disables passwordless `sudo` and Docker.
4. The agent checks its protections throughout the job.
5. A final step reports network activity and fails the job if a protection changed unexpectedly.

```mermaid
flowchart LR
    start["Verify runner"] --> policy["Apply network rules"]
    policy --> dns["Handle DNS and verify firewall updates"]
    policy --> checks["Check runner protections"]
    dns --> health["Verify both results"]
    checks --> health
    health --> report["Report activity"]
```

Fence does not turn network or privilege access back on. GitHub discards the runner after the job ends.

## Block And Audit Modes

Block mode is the default. It allows the runner's required connections and your allowlisted destinations, blocks other network access, and disables passwordless `sudo` and Docker.

Audit mode helps you find the destinations a job needs. It doesn't block traffic, disable `sudo` or Docker, or predict exactly what block mode would reject.

If a job needs Docker, use `container_policy: unsafe_preserve`. If it needs GitHub artifacts, Pages, or caches, use `allow_github_artifacts: true`. Both options make it easier for a job to send data or bypass isolation, so turn them on only when needed.

If Fence can verify a separate [Unix service](v0.md#additional-unix-services) at startup, block mode restricts its socket even when Docker is preserved. Audit warns and keeps the original access. Both modes continue checking for changes.

## Network Reports

Fence reports network activity in two places:

- The GitHub job summary shows a readable activity table.
- The post-job log includes the same activity and one machine-readable `FENCE_REPORT_JSON=` line.

The report lists allowed, blocked, or observed destinations, the status of Fence's protections, and any warnings. Audit reports also suggest allowlist entries. Reports include at most 20 destinations, stay under 16 KiB, and never contain secrets, environment variables, command arguments, or packet contents.

If Fence withholds a DNS answer, the warning explains why. The JSON report also includes fixed reason counts under `warnings.materialization_rejection_reasons`. An invalid reply, expired permission, or full queue does not by itself mean protection was lost. A failed firewall update is critical and fails the job.

In audit mode, some packets cannot be mapped to an allowlist entry. `omissions.unparsed_findings` counts those observations; `omissions.unparsed_finding_reasons` breaks the same total down by fixed reason. The summary and log show only reasons with nonzero counts. Missing or unknown reasons count as `unrecognized`; Fence never prints the original reason text or packet bytes. These omissions alone do not mean protection failed, but do not treat the observed destinations as a complete allowlist.

### Fetch A Report

First, find the job ID:

```bash
gh api repos/OWNER/REPO/actions/runs/RUN_ID/jobs \
  --jq '.jobs[] | {id, name}'
```

Then extract and pretty-print the report:

```bash
gh api repos/OWNER/REPO/actions/jobs/JOB_ID/logs \
  | sed -n 's/^.*FENCE_REPORT_JSON=//p' \
  | jq .
```

Reports are retrievable only while the job log exists; GitHub applies a retention window to workflow logs, so consumers that need a durable record should capture the report when they observe it rather than re-fetching it later.

The job log stores the report on one line. `jq` formats it like this:

```json
{
  "schema_version": 1,
  "mode": "audit",
  "result": "healthy",
  "controls": {
    "network": "verified",
    "sudo": "preserved_verified",
    "containers": "preserved_verified",
    "protection_available": false,
    "readiness": "ready_observation_only",
    "resident_health": "healthy"
  },
  "network": [
    {
      "destination_kind": "ip",
      "destination": "203.0.113.10",
      "decision": "would_block",
      "activities": [
        {
          "kind": "connection_attempt",
          "protocol": "tcp",
          "port": 443,
          "count": 2
        }
      ],
      "actors": [
        {
          "label": "runner: curl (PID 4242)",
          "count": 2
        }
      ],
      "count": 2
    },
    {
      "destination_kind": "hostname",
      "destination": "api.example.com",
      "decision": "would_block",
      "activities": [
        {
          "kind": "dns_query",
          "query_type": "a",
          "count": 1
        }
      ],
      "actors": [],
      "count": 1
    }
  ],
  "warnings": {
    "critical_findings": 0,
    "critical_codes": [],
    "materialization_rejections": 0,
    "materialization_rejection_reasons": {
      "invalid_response": 0,
      "authorization_changed": 0,
      "capacity": 0,
      "queue_unavailable": 0,
      "firewall_update_failed": 0
    },
    "wildcard_rejections": 0,
    "wildcard_authorizations_truncated": false,
    "results_storage_attribution_failures": 0,
    "results_storage_rejections": 0,
    "results_storage_authorizations_truncated": false,
    "github_artifact_uploads_enabled": false,
    "github_artifact_authorizations": 0
  },
  "omissions": {
    "network_rows": 0,
    "hostname_recommendations": 0,
    "ip_recommendations": 0,
    "actor_entries": 0,
    "activity_entries": 0,
    "critical_codes": 0,
    "unparsed_findings": 0,
    "unparsed_finding_reasons": {
      "short_header": 0,
      "invalid_ipv4_header": 0,
      "ipv4_fragment": 0,
      "unsupported_ipv4_protocol": 0,
      "unsupported_ipv6_header": 0,
      "unknown_ip_version": 0,
      "invalid_port": 0,
      "unrecognized": 0
    },
    "dns_evidence_missing": false,
    "source_truncated": false,
    "byte_budget_exceeded": false
  },
  "suggested_allowlist": [
    "api.example.com"
  ]
}
```

Anyone who can read the job log can read this report. In audit mode, `would_block` means Fence observed the request but didn't deny it. DNS rows show names; connection rows show the IP Fence actually saw.

Fence may skip suggesting an IP if recent allowed DNS activity matches the address, protocol, and port. It checks when it reads the connection, not when the packet was sent, and keeps DNS matches briefly past their advertised lifetime. Treat the suggestion as a starting point, not proof that the connection used that name or that block mode would allow it.

Fence doesn't suggest an allowlist entry for root-only Azure WireServer traffic (`168.63.129.16`, TCP ports `80` and `32526`) or for GitHub results-storage names that require runner authorization. If DNS links one of those storage names to an observed IP, Fence doesn't suggest allowing the IP instead. It still reports the activity and can suggest other names that share the address.

In block mode, blocking a request is normal and does not turn a healthy job into a warning.

For implementation details and the complete security contract, see the [v0 specification](v0.md), [threat model](threat-model.md), and [security guide](security.md).
