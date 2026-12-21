# Troubleshooting 🔍

Start with the Fence job summary. It lists network activity, blocked destinations, warnings, and whether the runner's protections remained in place.

## Fence Fails To Start

Open the Fence setup step and look for `Fence could not verify readiness`. That error names the check the resident reported, when recognized, or says no recognized reason was available. It does not mean protection never started or that cleanup succeeded. Keep the job failed; don't use `continue-on-error` or weaken the policy to get past this check.

If setup says `protected agent execution denied` or `protected agent execution check unavailable`, Fence stopped before requesting a service launch. The executable lives outside `/run`, which can stay mounted with `noexec`. Don't relax mount restrictions.

If setup says `could not confirm whether the resident started`, Fence requested a launch but could not verify the result. It won't try again or consult a journal that might belong to an earlier launch. Run Fence only once per job.

Check [current and resolved runner compatibility issues](https://github.com/openai/fence/issues?q=is%3Aissue+in%3Atitle+%22Release+canary%22) for the affected version and a verified replacement pin, if available. A green run on a different runner doesn't mean your issue is fixed. Share the Fence version, runner image version, and error code if needed, not private job logs.

Check that the job runs on a GitHub-hosted x64 runner with `ubuntu-24.04`, `ubuntu-26.04`, or `ubuntu-latest`. Self-hosted runners, container jobs, and other architectures are not supported.

Run Fence first. Checkout, setup actions, and other commands can change the runner before Fence checks it.

`local_control_inventory_additive_drift` stops setup. When available, `startup_check` names the phase and `drift_detail` lists the checks that failed.

- `inventory_container`, `inventory_tcp`, `inventory_unix_acpi` and `inventory_unix_other` mean the observed items did not match the inventory allowed at that phase.
- `reachable_acpi` and `reachable_other` mean a listener still appeared reachable after block mode restricted access.
- `inventory_unknown` and `reachable_unknown` identify the failed check without attributing it to a service.

Several categories can appear together. An ACPI category means that listener failed the check. Another category alone does not tell you whether ACPI was present. Share the fixed fields and image build without raw logs.

For `inventory_unix_other`, `unix_mismatch` can show up to eight distinct listener and rule pairs. For example, `[["login","missing_required_owner"]]` means the reviewed login listener lacked a required owner. `unexpected_owner` indicates an extra owner, and `owner_set_mismatch` covers other owner differences. `activation_rule`, `instance_count` and `unreachable` identify other failed checks. `["unknown","unreviewed_key"]` means no exact listener key matched the inventory allowed at that phase. It does not identify a service. If the list is missing, the broader failure still stands.

### Socket verification

Look for `socket_check` and `socket_detail` in the first Fence error. If Fence started and then failed, look for the same pair under `first_socket_failure` in the post hook. Both modes keep the first failure. A missing pair means the specific reason is unverified.

| `socket_check` | How to interpret `socket_detail` |
| --- | --- |
| `manager_inventory` | `members_unverified` means Fence couldn't verify the whole group and its sole owner. `unexpected_group` means extra listeners appeared outside the permitted startup conditions. `owner_changed`, `listeners_changed` and `binding_changed` identify what changed. `binding_unavailable` means the kernel comparison couldn't be completed. |
| `manager_helper` | `executable_unverified` means Fence couldn't verify the installed helper. `process_handle_denied`, `listener_handle_denied` and `backing_handle_denied` identify where the kernel denied access. The corresponding `_failed` values indicate another error. Other labels identify descriptor discovery or replacement, launch, timeout, copying or an invalid reply. |
| `manager_files` | Fence couldn't verify a visible or backing file, its owner, mode, identity or listener cookie. `extra_linked` means an extra file still had a directory entry. |
| `manager_original`, `manager_restrict`, `manager_sealed` | A manager file failed verification in its original state, during restriction or after restriction. The detail identifies the layout, visible file, extra file, mount or mode. |
| `sockets_original`, `sockets_restrict`, `sockets_sealed` | A host socket check failed at the indicated stage. For example, `acl` means Fence couldn't verify the full set of access control lists. It cannot attribute that failure to the manager. |

Share the job link, image build, mode, first failed step and fixed labels. A denied handle means Fence couldn't obtain proof. It doesn't tell you whether the workflow could connect. Keep the job failed and don't grant extra permissions to work around it.

For `["manager","instance_count"]`, two more labels can help explain the failure.

- `manager_binding` reports how many observed listeners match the visible socket after rejection. The values are `one_matches`, `multiple_match` and `none_match`. The kernel reports limited-width filesystem identifiers. A difference cannot prove that a listener was unlinked or is inaccessible.
- `manager_owner=reviewed_only` means every observed instance had the same sole, reviewed system manager as owner. `mismatch` means the observed owners failed that check.

Either label can be `unverified` when the evidence is insufficient. These labels cannot establish that the system manager restarted. Fence still stops setup regardless of the result.

### Incomplete socket inventory

In Fence's own CI, `Hosted runner inventory diagnostic` describes the preflight before Fence starts. Check `unavailable` and `bounds` in the observation step even if the next step reports a Snap failure. That step checks the entire saved inventory. When both samples match and only socket ownership is incomplete, `inventory_detail` identifies the affected class and the missing evidence. A `tcp_owner_hint` of `hosted_proxy` or `hosted_resolver` means the service group matched. It doesn't verify the executable or establish the cause.

If the native service already started, check `service_diagnostic` in the integration log. These tests use the Action's checks for recognized failure labels. Missing or ambiguous details leave the cause unverified and the job failed.

`hosted_egress_unverified` means Fence couldn't confirm the hosted service pair or its startup settings. `hosted_egress_guard_unverified` means Fence couldn't verify the startup files, existing references, immutable flags, read-only mounts or their cleanup. The hosted filter and challenge errors mean Fence couldn't verify isolation or clean up a provisional rule. A TCP rejection alone doesn't identify the pair. See [automatic isolation](security.md#hosted-networking). A successful setup logs `hosted_egress_active=true` only when Fence actually recognized the pair. `hosted_listener_startup=verified_after_retry` means the proxy was missing from an early scan and later passed two consecutive checks.

`local_control_inventory_unavailable` means Fence could not fully inspect local services and their socket owners. Fence retries read failures within a fixed limit. At startup, it can also retry if the only missing detail is who owns a known socket. It won't accept an unexpected owner or start with incomplete checks, even in audit mode. The setup error can include the scan status, attempt count, and fixed reason codes, without process names or paths. An allowlist change will not fix this error.

An audit warning about additional Unix sockets means the agent verified a [separate local service](v0.md#additional-unix-services) and preserved runner access. Block mode restricts that access. If Fence cannot verify the owner, match the backing file or prove the expected permissions, setup still fails.

If both `unix_reachability` and `socket_ownership` are unavailable, Fence couldn't verify runner access. That alone doesn't prove a timeout or an unexpected owner. Look for `socket_probe_failure` in the setup error or under `first_failed_local_control_scan` in the post hook.

- `probe_timeout` means the snapshot's two-second access budget ran out. `scan_deadline` means the observation's shared five-second cutoff applied first.
- `launch` means Fence couldn't prepare or start the access check. `invalid_result` means the check didn't produce a consistent, silent result.
- `identity_unavailable` means Fence couldn't establish the socket's identity. `identity_changed` means it couldn't confirm that the same file and permissions remained in place.

If the label is missing, the cause is unverified. The age of the last successful resident check doesn't measure how long a probe ran.

When only socket ownership fails on matching samples within the limits, `ownership_detail` can list several reasons. At startup, `startup_check` names the check that stopped setup. After readiness, look under `first_failed_local_control_scan`. A `filesystem_probes` limit means too many potential socket files needed checking. A `unix_listeners` limit means too many listeners remained after access checks.

- `no_owner_observed` means Fence found a listener but could not identify any owner.
- `observed_ownership_incomplete` means Fence found at least one owner but could not verify ownership completely.
- `identity_not_reviewed` means a listener owner or root container process did not match a reviewed identity.
- `snapd_pin_conflict` means Fence could not pin a single consistent Snap daemon identity.
- `snap_socket_check_failed`, `unix_socket_check_failed` and `tcp_socket_check_failed` identify failed checks for a Snap listener, another Unix listener or a TCP listener.
- `executable_unverified` and `cgroup_unverified` mean Fence could not verify an owner's executable or control group.
- `retry_inventory_mismatch` means that even after allowing for the missing owner, the inventory did not match what that startup check permits.

On Azure, the same list can include the first hosted check that failed. After readiness, `first_failed_local_control_scan.hosted_guard_failure` can identify the first failed hosted recheck when ownership is unavailable. A failed read alone doesn't prove a service appeared, disappeared or changed.

| Hosted reason | What Fence observed |
| --- | --- |
| `hosted_absence_unverified` | Both services were absent at startup. Fence couldn't confirm they were still absent. |
| `hosted_pair_appeared` | Both services appeared after the initial check. |
| `hosted_pair_unverified` | Fence couldn't reverify a previously active pair. |
| `hosted_pair_missing` | Both previously active services were absent. |
| `hosted_service_changed` | A service identity differed from the one Fence recorded at startup. |
| `hosted_directory_guard_unverified` | Fence couldn't verify the original file protections and read-only mounts. |
| `hosted_filter_unverified` | Fence couldn't verify the service groups, isolation rules or listener check. |
| `hosted_listener_missing` | A previously verified proxy listener disappeared. |
| `hosted_listener_timeout` | Fence never observed the required proxy listener within the startup scan budget. |
| `hosted_listener_late` | The proxy first matched on the final sample. Fence needed another complete pair to verify it. |
| `hosted_listener_unverified` | Fence couldn't establish that a missing proxy was the only gap eligible for a startup retry. |
| `hosted_listener_duplicate` | Multiple listeners matched one role, or both roles shared a listener identity. |
| `hosted_listener_changed` | The listeners differed from those recorded at startup. |

After `hosted_listener_timeout`, Fence waits two seconds if the original observation budget allows, then checks the same runner twice before cleanup. Setup still fails. The optional `hosted_listener_after_timeout` field describes those later samples.

| Result | What Fence observed |
| --- | --- |
| `late_verified` | The same verified proxy listener appeared in both samples. |
| `late_unconfirmed` | The listener appeared only in the second sample. |
| `still_absent` | Neither sample showed a qualifying proxy listener. It could still appear later. |
| `changed` | A service or binding changed or disappeared. |
| `unverified` | Time ran out or Fence couldn't verify the evidence. |

These fields omit socket and process identifiers. Reasons can come from different listeners in the same scan. They don't identify a particular process or grant a retry. When comparing jobs, check the cloud in the setup log as well as the runner image and build.

For an unverified TCP executable, `tcp_mismatch` groups three labels from the same rejection. For example, `ssh/manager/manager_identity` means the listener matched the SSH endpoint and a candidate manager failed the manager identity check. The middle label suggests a role based on the executable or service. It does not establish who owned the listener. `other` means there was no specific match. Conflicting evidence yields `unknown/unknown/unknown`.

For a retained Unix socket, `unix_owner` gives the candidate role and reason from the same failed executable check. Conflicting evidence yields `unknown/unknown`. These hints never authorize an owner.

`unix_service` helps distinguish a failure in Fence's disposable test service (`fixture`) from another listener (`other`). For example, `fixture/host_view` means Fence could not confirm the test service shared the host namespaces and filesystem root. `other/eligibility` means another rejected listener remained outside the separate service checks. `unknown/unknown` means the evidence was ambiguous.

The second label identifies the first failed check. `process`, `privileges`, `service` and `executable` cover owner checks. `binding`, `backing_file` and `recheck` cover the socket and its pinned identity. The file helper uses the same fixed reasons as the manager helper, including `timeout`. `deadline` means the overall observation budget expired during verification. `inventory` and `duplicate_binding` apply to the set and always use `unknown` for the service.

For a `loopback` listener, local clients may still reach the service. A `runner_provisioner` hint matches the exact provisioning unit. The broader `service_addon` hint means the executable was in the optional software tree and associated with a system service. Neither grants access or permits a retry.

- `unreviewed_executable` means the executable was outside the reviewed set.
- `not_direct` or `manager_identity` means a packaged candidate failed the direct executable or system manager check.
- `package_unavailable`, `package_unsafe` or `file_mismatch` means Fence could not read the package identity, found unsafe file or directory metadata, or saw a different running file.

Keep the first failure and compare jobs on the same image build. A successful retry on a fresh runner cannot establish the original owner's identity.

`dns_proxy_bind_failed` means Fence could not start a required DNS listener. For example, `docker UDP bind: address unavailable` means the required Docker address was not available. If only the error code is shown, the specific listener and reason aren't known. Changing the allowlist will not fix this error.

`unsupported_resolver_layout` means Fence could not verify `/etc/resolv.conf`. It can be a root-owned regular file or a symlink to a supported systemd-resolved file; you don't need to convert one to the other. The setup error can name the failed check, never observed paths, ownership, permissions, or process IDs. Changing the allowlist will not help.

`lockdown_command_timeout` means a trusted host command did not complete within its deadline. `lockdown_command_output_too_large` means the command produced more than 8 KiB total output. The setup error can identify the executable, whether it ran as root or runner, and its deadline in milliseconds; it never includes arguments, paths, or command output. An allowlist change will not fix either error.

For `executable=docker` and `principal=runner`, Fence runs `docker ps --quiet` to check container access. All startup checks share one retry. A probe that times out without producing output or an exit status can be retried once Fence confirms it stopped. Each attempt has five seconds. A timeout never establishes that Docker is disabled.

For more detail, set the `ACTIONS_STEP_DEBUG` repository secret to `true` and rerun the job. Fence does not include raw service journal text, even in debug logs.

## A Network Request Is Blocked

Switch to audit mode temporarily:

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
  with:
    mode: audit
```

Check the job summary, add the required hostname or IP address to your allowlist, and return to block mode. Allow only the destination, protocol, and port the job actually needs.

If the request still fails, check whether the service redirects to another hostname, uses a CDN or storage domain, or listens on a different port.

## Artifact Uploads Or Pages Fail

Artifact uploads, GitHub Pages, and caches may need access to GitHub Actions storage:

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
  with:
    allow_github_artifacts: true
```

Enable this only for jobs that need it. Do not allowlist all Azure Blob Storage or manually add GitHub storage domains that can change between runs.

## Docker Does Not Work

Fence disables Docker and containerd by default. If your job needs containers, keep them available explicitly:

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
  with:
    container_policy: unsafe_preserve
```

Keeping Docker available weakens runner isolation. Start containers after Fence is ready. In block mode, bind [published ports](v0.md#container-lockdown) to loopback explicitly. Fence rejects Docker listeners bound to all interfaces.

If an image pull fails before the container starts, check the registry, authentication, CDN and storage destinations against your allowlist. Add only the exact hosts the pull requires.

## The Job Reports Critical Drift

Critical drift means a required protection changed or a Fence component stopped working. Fence fails the job because it cannot confirm that the original protections still hold.

Check the job summary and debug logs to identify what changed. Expanding the allowlist will not fix a broken protection.

## Job Summary Unavailable

If Fence cannot write the job summary, look in the post-job log for the network report. A summary warning alone does not mean protection failed.

## Post-Job Evidence Validation Fails

If active Action mount evidence is missing, check the earlier Fence setup step first. If setup failed, use its error. If setup reported ready, the protected mount may have been removed. Fence cannot safely distinguish these cases from job-writable state, so post-job verification still fails.

A `Fence failure diagnostic (unverified)` line shows the evidence source, reported resident status, verification sequence, heartbeat age, and at most five recognized critical codes. Unknown values are omitted or marked unavailable; unknown codes appear as `unrecognized`. These details help explain rejected evidence and do not prove that protection remained healthy.

If Fence couldn't verify the runner's local services after setup, look for `first_failed_local_control_scan`. It shows how many attempts Fence made and which part of the scan it couldn't complete or which limit it hit. A `stable` scan means the samples matched each other; they can still differ from the approved state. Changing the network allowlist won't help.

`resident_verification_timeout` means a full round of checks missed the heartbeat deadline. Fence keeps the existing protections in place and fails the job. The code alone can't identify which check took too long.

A stale heartbeat can follow an earlier critical finding because failed verification does not advance the last successful timestamp. Check the diagnostic codes before treating staleness as a timing issue. Missing or unreadable evidence may leave only the original error. Fence still fails the job and leaves its controls in place.

## The Agent Cannot Run Directly

`fence check-support` and `fence render-plan` are inspection commands. Running `fence run` directly returns `trusted_launcher_required`; production protection must start through the GitHub Action.

See the [CLI reference](cli.md), [security guide](security.md), and [allowlist guide](allowlist.md) for more detail.
