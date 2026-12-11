# Working on Fence

Fence hardens disposable GitHub-hosted Ubuntu x64 runners. Start with the [v0 specification](docs/v0.md) for required behavior and schemas, the [threat model](docs/threat-model.md) for security claims and residual risks, and the [development guide](docs/development.md) for commands. The [implementation history](docs/history.md) is background only.

Treat every tracked file, fixture, log, issue and PR as public. Use placeholders in examples. Keep private infrastructure, local paths, secrets and raw runner evidence out of them. Report vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability). Adding telemetry, remote policy services or opaque downloads requires explicit design approval.

## Before running anything

- Use the repository scripts. After explicit toolchain preparation, normal builds, tests, lint, packaging and bundle validation must work offline. Keep network access out of [the shared environment](script/env). Checkout, toolchain preparation, artifact services and publication still use the network on hosted runners.
- **Run privileged and host-changing tests only on fresh, disposable GitHub-hosted Linux x64 runners.** This includes lockdown, protected and selected-profile runs, live cloud probes, service activation, CPU pressure, setup failure and tamper scenarios. They can remove access, change DNS and firewall state, and leave services running until teardown. Never bypass the guards or reuse a runner. Use the offline self-tests locally.
- Treat test evidence and runner observations as diagnostic only. Use non-production runtime roots for test-only evidence and label it as such. A classifier, a support check or a successful plan cannot establish protection or excuse skipped activation.

## Changing security boundaries

Read the linked contract for the area you touch. Keep the following decisions explicit in review.

### Launch and readiness

- The [Action](action.yml) is a thin, dependency-free TypeScript wrapper using Node's built-in type stripping and standard library. Keep policy decisions in Rust. Validate native inputs before privileged setup, preserve strict raw configuration, and never download an agent or policy at runtime.
- Follow the [trusted launch contract](docs/v0.md#transient-root-service). Keep the exclusive host claim, configuration and evidence under `/run`. Create the verified executable copy exclusively under the trusted filesystem root. Check the mounted copy against its protected source during setup and post. Preserve `noexec` and other mount restrictions.
- [Launch once](docs/v0.md#lifecycle-and-no-restore-rule). If launch is uncertain, fail without retrying or consulting a possibly stale journal. Before readiness, roll back only verified changes to pinned objects. Never infer cleanup from job-writable state or missing mounts.
- Publish the final healthy resident report before atomically committing readiness. Never overwrite a readiness marker. After that commit, never stop protection or restore access, even on errors. Critical drift stays critical. The post hook must verify both historical readiness and fresh evidence from the same resident.

### Runner and socket checks

- Preserve the [assurance modes](docs/v0.md#assurance-modes). Standard block must prove sudo and container access are disabled or absent. Preserving containers forfeits containment. Audit observes and preserves access but can still repair reviewed directory ownership. Fail closed in every mode without silently downgrading.
- Use the shared [Ubuntu layouts](src/hosted_runner/ubuntu_releases.json) and [release cases](tests/fixtures/ubuntu-os-release.json) in Rust and CI. Require both OS files to agree on the exact release. Never select a layout from a runner label.
- Verify [actual runner capabilities](docs/v0.md#hosted-runner-security-checks) on each runner. Keep executable, ancestor, mount, service and sudo-policy identity checks intact. Keep the [service fingerprints](src/hosted_runner/service_fingerprints.json) shared by the Rust agent and CI observer. Test both with the [same activation cases](tests/fixtures/socket-activation-owners.json). Reuse a completed [Docker probe](docs/v0.md#container-lockdown) only within one host check. Bound command time and combined output even after the direct child exits. Keep startup-only retries narrow and shared across callers.
- Require two complete, matching local-control snapshots. Preserve bounded acquisition and the startup-only exception for a missing owner. Never excuse an unexpected owner, malformed inventory or exceeded bound. In Rust and CI, request only listening TCP sockets from the kernel for both address families. Require complete dumps without filtering by owner. Use the shared [TCP](tests/fixtures/tcp-listeners.json) and [Unix](tests/fixtures/unix-socket-probes.json) cases. Count filesystem socket candidates against the limit before checking access as the runner. Batch only within one snapshot and preserve the shared deadline. Mode bits alone cannot establish access.
- Before changing listener handling, read the [activation rules](docs/v0.md#reviewed-socket-activation), [manager proof](docs/v0.md#rebound-system-manager-listener) and [ACPI contract](docs/v0.md#optional-acpi-event-listener). Pin every required owner and backing file. A hidden name does not prove inaccessibility. Verify restrictions before excluding endpoints from the block baseline and preserve the original inventory in audit.

Keep hosted isolation opt-in and limited to the verified Azure Ubuntu 24.04 or 26.04 service pair. Require direct startup commands, the host mount namespace, read-only service directory binds and private service-scoped loopback rules. Require each explicit file input to be in its service tree, match live arguments and verify runner write denial on every tree entry before readiness. Reject aliases and recheck the pinned tree during residency. Verify the mode verdict and a counter increase on each pinned TCP listener before readiness. Check the rules and pinned service groups throughout residency. Pin the pair and its loopback TCP listeners privately through residency. Only a never-observed proxy may use remaining initial scan attempts. Pin each UDP DNS listener and its exclusive resolver owner, including the original kernel socket group for all hosted sockets. Allow a TCP resolver to appear once only on a pinned UDP endpoint after two complete matching observations, a fresh challenge and service and filter rechecks. Block unidentified loopback TCP opens and UDP traffic. In audit count them. Exercise lookup failures and ordinary bidirectional localhost traffic on both IP families. Never retry a changed binding or a rejected owner. For the reviewed shared parent, guard only the direct service directories with verified bind mounts in both modes. Preserve existing permissions and contents. Never execute either binary or change the services. Report only the first failed hosted recheck in `ownership_detail` alongside `startup_check`. Keep these labels out of trust and retry decisions. An active pair must report reduced assurance and no containment claim.

After a hosted listener timeout, keep the failure latched. Use the remaining observation time only for diagnostics. Recheck the original pins without replacing them and report only a fixed `hosted_listener_after_timeout` value.

### DNS and firewall

- Only the trusted service may [select a cloud](src/cloud.rs) from reviewed system identity. Bind it to the policy and recheck it throughout the job. Never infer it from a label, workflow input, nameserver or successful lookup. Adding a provider requires reviewed identity, resolver, service and metadata rules, negative tests and hosted evidence.
- Follow the [DNS policy](docs/v0.md#effective-policy). Validate the selected resolver before changing DNS. Check every reply's source address and port without extending the deadline. Never fall back to another cloud. Keep local machine-name answers private and loopback-only. Neither those answers nor diagnostic probes can authorize traffic.
- Keep DNS attribution, alias lineage, capacity and expiry checks together. Require fresh proof of both ends of the TCP connection for restricted storage requests. Preserve the [artifact opt-in risk](docs/security.md#github-artifacts) and the shared authorization limit. Verify firewall changes before releasing an answer. Rejected additions must never defer expiry.
- Preserve [firewall rule ordering](docs/v0.md#native-nftables-architecture). Enforce cloud reservations and original-direction UDP policy ahead of generic established-flow acceptance. Connection tracking cannot identify the sending process. Verify that the owned rules are active and retain counters when the effective rules have not changed.

### Evidence and diagnostics

- Follow the [reporting contract](docs/v0.md#reporting). Publish resident and DNS evidence through the same exclusive, no-follow atomic replacement path. Clean up only pending files created by the failed attempt and preserve the original error.
- Preserve the first failure. Keep fixed native codes, wrapper allowlists, regression tests and [troubleshooting guidance](docs/troubleshooting.md) in sync. Only display validated combinations for the relevant failure. Never use diagnostics to decide whether to retry, trust a result, roll back or report readiness.
- Derive `tcp_mismatch` from the rejected owner on a retained TCP listener. Keep candidate roles separate from verified identities. Conflicting evidence must never name a candidate or influence snapshot matching.
- Derive preflight hints only from the failed observation. Reuse the Action's diagnostic validation in hosted integration tests and never dump the service journal.
- Keep debug output bounded, sanitized and gated by Actions debug mode. Never print raw inventories, process details, helper replies, packet contents, configuration, environment dumps or signed URLs. Keep audit observations distinct from policy recommendations. A DNS match alone cannot establish the destination of a connection.

## Development and review

- Keep first-party Rust free of unsafe code. Prefer small modules, narrow I/O boundaries and a stable public API. Treat Clippy warnings as errors. Review any essential build script as part of the supply chain. Keep Linux-only dependencies and the safe Rust netlink boundary narrow.
- For Bash entrypoints, use `set -euo pipefail` and source [script/env](script/env). Document exceptions. Keep orchestration and security checks visible. Reuse [shared helpers](script/lib/common.bash) for verification, scratch space and safe cleanup. Respect caller-provided temp roots. Use ignored paths under `target/` for local outputs and pass only disposable directories to `--dist-dir`.
- Follow the [dependency update procedure](docs/development.md#update-dependencies). Pin direct Cargo dependencies exactly. Git dependencies require justification and an immutable revision. Avoid path dependencies unless deliberately moving to a workspace. Keep governance tools pinned and offline or confined to the explicit update path.
- Add regression tests for behavior changes. Keep deterministic, parallel-safe unit tests beside the code, including pure logic inside privileged modules. Use integration tests under `tests/` for public behavior and `CARGO_BIN_EXE_<name>` for CLI tests. Avoid real network calls, sleeps and machine-specific fixtures.
- [script/test](script/test) owns the coverage thresholds and exclusions. Document any new exception in the same change and keep it narrow. For privileged paths, supply [hosted evidence](docs/v0.md#privileged-hosted-tests). Retain stable line, function and region checks without unstable branch coverage.
- Update user guidance and the relevant contract in the same PR as a behavior change. Keep the [lifecycle diagram](docs/how-it-works.md#job-lifecycle) aligned with the Action. Update the threat model when trust boundaries change and this guide when maintainer decisions change. Prefer links to enforced values over copies of pins, limits and fixture counts.

## Choosing validation

Start with the smallest checks that prove the change. Report any checks you could not run and why.

| Change | What to verify |
| --- | --- |
| Markdown, scripts or workflows | Run `git diff --check`. Verify links and references to changed headings. Run `script/validate-locks` for repository, documentation and workflow constraints. |
| Rust behavior | Run the [offline development commands](docs/development.md#get-started) with prepared inputs. For coverage, use `script/install-test-tools` then `script/test --coverage`. |
| Action wrapper | Run `script/test-action-wrapper`. Use `script/validate-action-bundle --allow-source` on source and require full validation on the [assembled bundle](docs/development.md#build-the-github-action). Verify setup failures and post-ready tampering on disposable runners. |
| Packaged CLI | Follow [package acceptance](.github/workflows/acceptance.yml) to verify the Linux x64 checksum and run `script/test-package-smoke <artifact>`. This proves the direct invocation boundary only. |
| Privileged controls | Use [integration](.github/workflows/integration.yml) and [Action acceptance](.github/workflows/action-acceptance.yml). Exercise safe and rejected cases, block and audit, pre-ready rollback and post-ready failure. Preserve direct resolver and non-executable launcher fixtures. |
| Release automation | Check the [release gate](docs/v0.md#release-gate) and run `script/test-action-release`. Keep decisions in the tested helpers and GitHub mutations explicit in the workflow. |

## CI and releases

- Preserve the [required checks and permissions](docs/repository-settings.md). Pin Actions to full commit SHAs, use least privilege and disable credential persistence unless explicitly needed. Cancel stale PR work without dropping distinct pushes to `main`.
- Every destructive job must verify its own runner. Retain the exact assembled candidate for failed-job reruns. Keep quiet finalization tests free of warm-up traffic. The [downstream verifier](script/verify-protected-finalization) must check terminal jobs, hooks and downloaded logs. Retry only transient acquisition failures. Never forward the bearer token across a log redirect or accept invalid evidence.
- A reviewed change with a matching [package version](Cargo.toml) and root lockfile bump merged to `main` authorizes publication. Keep `main` source-only. Let the [release workflow](.github/workflows/release.yml) serialize releases, build once from signed source and validate the exact signed distribution. Do not add manual dispatch, push tags by hand or advertise a pin before verification and cleanup.
- For interruptions, follow the [recovery rules](docs/v0.md#release-gate). Rerun **all jobs** together. Never move a conflicting ref, delete a recovery marker by hand or assume an API error means absence. If the first verification of the published release fails, treat the version as withdrawn. Preserve the candidate and release a corrected version.
- After publication, update the [first-step canary](.github/workflows/action-drift-canary.yml) in a separate PR using the [finalized pin](docs/release-provenance.md#pin-the-published-action). Release tests check out the candidate before activation. Only consumer-style jobs prove Fence ran before checkout. Keep the canary read-only and follow the [failure runbook](docs/development.md#when-the-release-canary-fails) for reporting and recovery.
