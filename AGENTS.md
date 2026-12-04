# AGENTS.md

This repository is the Rust implementation scaffold for Fence, a security agent intended to harden a narrowly supported CI runner class. The v0 protected target is GitHub-hosted Ubuntu LTS x64, selected through `ubuntu-24.04`, `ubuntu-26.04`, or `ubuntu-latest`, with a native Linux GNU agent artifact; see `docs/v0.md` for the normative behavior contract and `docs/threat-model.md` for security claims and residual risks. It is bootstrapped from a hermetic, reproducible, air-gapped-leaning Rust template. Treat it as public open source infrastructure: every file, comment, workflow, log line, and document change may be visible to anyone.

Keep the host claim, configuration and evidence under `/run`. Exclusively create the verified Action copy under the trusted filesystem root. Never loosen mount policy or retry an uncertain service launch. Check the mounted copy against its protected source during setup and post. Exercise non-executable launcher state in hosted block, audit and rollback tests.

Fence must pass the "airplane test": a normal developer or CI worker should be able to build, test, lint, and package the project without reaching the network after dependencies and toolchains have been explicitly prepared.

Local-control scans use the existing bounded attempts even when consecutive acquisition failures match. Only during agent startup may a scan retry solely because an otherwise valid listener has no observed owner. Partial or unreviewed owners, malformed rows, and exceeded bounds do not qualify. Success still requires two complete matching snapshots and all existing inventory checks. Request all IPv4 and IPv6 TCP listeners through bounded kernel socket-diagnostic dumps; never filter by socket UID, count unrelated connections, or accept an incomplete dump. Failed observations report status, attempt count, and fixed acquisition or bound reasons. When socket ownership alone is unavailable at startup, the journal may also include the caller's fixed `startup_check` and a deduplicated list of fixed `ownership_detail` values. Keep those fields out of verification and retry inputs. The Action displays them only as a validated pair. Never include raw inventory details in these diagnostics.

Batch Unix socket access checks only within one snapshot. Pin and recheck every present file, confirm absence, and require silent success for each final runner predicate. A clean false may split the batch under the same deadline. Preserve the two-second access budget per snapshot and five-second access cutoff across the observation, including existing attempts. Standalone ACPI and container socket access checks each get two seconds. Never infer access from mode bits or retry ambiguous results. Report `socket_probe_failure` only with both `unix_reachability` and `socket_ownership` unavailable. Keep the fixed native and Action labels in sync and out of trust and retry decisions.

For startup `local_control_inventory_additive_drift`, pair the calling `startup_check` with a deduplicated `drift_detail` list from the failed inventory comparison or reachability check. Attribute ACPI only when its exact listener failed the check. Use fixed unknown values for ambiguous evidence. Keep these fields out of approval, retry and resident checks. Validate the pair before display and preserve the fatal error on missing or invalid evidence. Only `inventory_unix_other` may include `unix_mismatch`. Use fixed listener and rule pairs from rejected rows in the same snapshot. Keep native labels and the Action allowlist in sync. Never print observed keys, hashes or owner details.

For multiple Ubuntu 26.04 manager listeners, require complete snapshots, identical verified PID 1 ownership, unique stable kernel cookies and distinct pinned files. Require exactly one matching visible file and only unlinked extras on the same mount. Use the verified system Perl helper only at initial capture. Close borrowed sockets immediately and keep all evidence private. Both block modes must restrict every original backing, verify root-only mode and ACL, and preserve all manager pins through residency. Audit verifies the unchanged files. Test denial and rollback through a disposable alias.

Retain the first failed manager proof or host socket restriction as a fixed `socket_check` and `socket_detail` pair. Keep native enums and the Action allowlist in sync. Show the pair only with a related fatal startup error or critical resident report. A shared check cannot identify one listener. Never use diagnostics for retry, readiness, rollback or access decisions, and never expose raw helper replies.

Only a startup `manager` / `instance_count` rejection may emit the binding diagnostic. Derive `manager_owner` from the rejected snapshot and `manager_binding` from private kernel comparisons. Validate both labels together. Never use them to discard a listener or approve a retry.

Select a cloud only in the trusted service using the reviewed sysfs DMI identity. Bind that identity to the activation descriptor, policy hash, upstream DNS, firewall and all reports. Recheck the private pin before readiness and during residency. Neither workflow inputs, provider hints, nameservers, nor a successful DNS query can choose the provider. Missing, conflicting or unsupported identity (including GCP) must stop activation. Never auto-probe other clouds in production. A new provider requires independent identity, DNS, service and metadata rules plus negative tests and hosted evidence.

Both modes must validate the selected resolver with a bounded required-root A query before changing DNS. No address from this diagnostic can grant egress. Fixed startup diagnostics may describe the cloud, probe result, phase and failing fingerprint check. Never expose DMI strings, machine names, endpoint details, raw errors or command output. Test the diagnostic and isolated DNS/sudo replay only on disposable runners. Private test observations never prove what happened on an earlier VM.

Check the sender IP and port of every upstream DNS datagram against the connected resolver. Ignore other senders without extending the deadline or delaying startup cancellation. Use fresh OS randomness for each probe, prehydration, refresh, and block-mode query ID. Preserve audit queries and restore the client's ID on replies.

An exact pinned short machine name may resolve only to loopback on the host DNS listener. Never forward, log, grant transport to, or derive authorizations from that local response. Do not restore search domains or relax any sudo output predicate. Block-mode AWS reservations for DNS and metadata (including IPv6) take precedence over overlapping allowances and established traffic. The Azure metadata and WireServer permissions apply only to the Azure profile.

DNS listener startup failures keep `dns_proxy_bind_failed` and report only fixed listener, protocol, operation, and reason values. Only an in-use host UDP DNS socket may be retried, within a short monotonic deadline and on the same exclusive address. All other errors still fail immediately; never use socket sharing, fall back to another address, or proceed without every required listener. Keep native values and the Action whitelist in sync; never include addresses or raw system errors.

Mount and roll back only the host resolver target Fence reviewed: a direct regular `/etc/resolv.conf` requires root ownership and safe ancestors, while a symlink requires a reviewed systemd-resolved target and service identity. Verify the live path, file identity, and visible read-only mount after mounting, immediately before readiness, and during resident checks. Publish the first successful heartbeat only after the final local-control and resolver checks pass. Never follow a changed target or restore access after readiness. Exercise the direct layout in hosted block, audit, and pre-readiness rollback tests. `unsupported_resolver_layout` startup diagnostics identify only the first failed check using fixed reasons shared with the Action whitelist, never observed host values. Resident drift remains critical without repeating the startup diagnostic.

Fixed host commands bound combined stdout/stderr capture while running and enforce the deadline even after the direct child exits. Timeout/overflow diagnostics carry only the trusted executable enum, principal, fixed code, and deadline; keep the Action whitelist in sync with native enums. Never infer successful pre-ready cleanup from job-writable state or skip post verification for missing mounts.

Share one retry of the runner's pinned `docker ps --quiet` across all startup checks. Retry only a silent timeout after confirming the first probe stopped. Preserve completed results, partial output, and every caller's workload, access, or absence checks. Resident verification stays single-attempt.

Resident and DNS evidence publication must share the same exclusive, no-follow atomic replacement path. After a failed write or rename, clean up only the pending file created by that attempt; preserve the original error and never clear a pre-existing pending path. Keep each report's existing write-synchronization behavior.

Publish the final resident report before atomically making the complete readiness marker visible. Never replace an existing marker. Successful marker publication is the no-restore boundary; pending-file cleanup cannot turn it into a pre-ready failure. The Action post hook must validate this historical commit and a fresh resident report; neither alone proves both readiness and current health.

Limit socket activation to the reviewed UUID and Snap filesystem listeners already present at baseline. The UUID listener at `/run/uuidd/request` requires exactly one unchanged root systemd owner in `/init.scope` and at most one non-root system UID owner of `/usr/sbin/uuidd` in exactly `/system.slice/uuidd.service`. For the two Snap listeners, pin each listener and its PID 1 owner. Only the verified root distro daemon in `snapd.service` may share them. Apply these rules after complete, stable acquisition. Keep live socket and process identifiers private. Exercise real service activation in hosted block and audit tests.

On either Ubuntu layout, require the optional ACPI filesystem stream to keep exactly the verified root system manager and packaged ACPI daemon in their reviewed units. Pin the kernel listener and both owners even after restricting runner access in either block posture. Verify the original filesystem identity and ACL in audit. Fail closed on a missing or unexpected owner, replacement, or a listener appearing after startup. Keep host inventory out of workflow logs.

On Ubuntu 26.04, classify only the exact reviewed additional endpoints and service identities. Both block postures must verify the host-visible socket restrictions before projecting those endpoints out of the post-lockdown baseline. Preserve the pinned networkd DHCP lease lookup and read-only non-root multipath query. Audit pins the unmodified inventory. Verify owned mounts and modes through readiness and residency. A pre-readiness rollback may restore only the pinned sockets and mounts that Fence changed.

Fence accepts reviewed even-year Ubuntu LTS versions from 24.04 through 40.04 and validates security-relevant runner capabilities instead of rejecting routine image changes. The root resident may restore root ownership only to the exact reviewed `/etc` and `/usr` directories before trusted executable capture. Sudo-policy capture follows sudo's own drop-in filename rules and accepts safe `Defaults` alongside reviewed runner grants. Both block modes must prove all runner sudo grants are removed; standard block must also prove container access is unavailable or absent before readiness. On Ubuntu 26.04, pin only the reviewed Rust coreutils, GNU true, and sudo alternatives chains. Use pinned classic sudo and GNU test for descriptor-backed runner probes, require both sudo providers to follow the captured policy, and reject alternate sudoers files or changes to trusted paths.

`Cargo.toml` is the source-agent version authority. The protected `main` branch is source-only and intentionally omits `action/bin/fence` and `action/bundle-manifest.json`. A published distribution commit adds those two generated files; its schema-`4` manifest is the bundled-agent version and provenance authority, so prose must not duplicate it as a current-version claim. The root `action.yml` wrapper exposes native Action inputs for the common configuration path and runs the bundled Linux x64 agent only from a checksum-validated, protected root-owned executable copy. `render-plan` emits a deterministic native `nftables` preview, `check-support` exposes an accepted hosted-runner fingerprint reference without claiming active protection, and ordinary direct `run` execution fails with `trusted_launcher_required` before reading configuration. On reviewed GitHub-hosted Ubuntu LTS x64 runners selected through `ubuntu-24.04`, `ubuntu-26.04`, or `ubuntu-latest`, Linux `run` accepts standard `block` mode with disabled container access, explicit degraded `unsafe_preserve` block mode with preserved container access, or `audit` observation mode with the selected `github_hosted_workflow_bootstrap_v5` descriptor when it executes as root inside the matching `fence-<invocation-id>.service` transient unit with pinned root-owned runtime input. Block paths apply the bounded DNS-mediated host-network policy, write production readiness only after required verification, remain resident, and never restore access after readiness. Standard block disables and verifies measured passwordless sudo plus container control paths or proves container access is already absent. Degraded `unsafe_preserve` disables passwordless sudo and reports that retained Docker/containerd access invalidates the ordinary containment claim. Audit applies owned non-blocking observation rules and local DNS mediation, preserves passwordless sudo and any existing container access, and emits observation-only readiness without a containment claim. Fingerprint schema `3` defines reviewed trusted executable references, their ancestors, allowed runner groups, and reviewed root-service identities. Both modes capture a bounded, root-owned sudo-policy inventory and pin its complete file contents. Both block modes additionally prove no runner sudo grants remain; standard block also proves container access is unavailable. Runner groups must be a subset of reviewed groups, and observed block-mode root services must be a subset of reviewed endpoint and owner identities. Each mode pins its actual post-setup inventory as the resident baseline. Every mode rechecks the post-mutation baseline before readiness and during five-second resident verification. Production runtime evidence uses schema version `5`, logical profile identifier `github_hosted_workflow_bootstrap_v5`, and stable realization identifier `github_hosted_workflow_bootstrap_dns_provenance_v5`. The checked-in wrapper validates that same contract for the binary identified by `action/bundle-manifest.json`. The wrapper selects strict standard block with an empty `allowlist` when no input is supplied, accepts `mode: audit` as a zero-config observation-only shortcut, accepts native `allowlist` entries including exact-depth one- and two-label hostname wildcards, accepts `container_policy`, `platform_profile`, `invocation_id`, and `disable_broad_github_domains` inputs, delegates policy validation and enforcement to the agent, and checks bounded local evidence without downloading an agent, fetching policy, stopping the service, or restoring access. The advanced `config` input remains available for raw strict JSON and must not be combined with native config inputs.

The compatibility research converged on a bounded model: fixed bootstrap roots remain explicit, previously unseen Actions-suffix names are limited to eight unique lifetime authorizations and at most two prefix labels, and broad-compatible single-label `*.githubapp.com` names are limited to eight unique lifetime authorizations. User hostname policy additionally accepts one- or two-label leading wildcard patterns with exact-depth matching and one shared eight-name lifetime authorization budget; wildcard names never prehydrate or delay readiness. Only `A` and `AAAA` questions are forwarded in block mode, outbound questions are rebuilt into a canonical lowercase form before forwarding upstream, and derived CNAME authorizations must form one acyclic response-local chain rooted at the echoed question, preserve that queried root's policy, and remain within the existing TTL, depth, and capacity bounds. Address records must match the echoed question family, and duplicate terminal endpoints use the minimum TTL. A rooted CNAME response with no address records is treated as address-family NODATA and retains no derived authorization. Host DNS bypasses `systemd-resolved` through a reviewed read-only resolver mount so Fence can attribute the original caller socket. Local UDP and TCP DNS clients both use the same root-only UDP upstream resolver path. On Azure the exact platform address `168.63.129.16` has separate structurally verified root-only rules for mediator UDP `53` and WireServer TCP `80` and `32526`; WireServer is not a workflow allowance. On Azure, IMDS at `169.254.169.254` is a separate structurally verified shared platform rule for TCP `80` only, available to host and forwarded traffic. The unique runner-owned `Runner.Worker` process is pinned by PID, start time, executable device/inode, and reviewed `Runner.Listener` ancestry. The five exact reviewed `productionresultssa19.blob.core.windows.net`, `productionresultssa13.blob.core.windows.net`, `productionresultssa9.blob.core.windows.net`, `productionresultssa15.blob.core.windows.net`, and `productionresultssa17.blob.core.windows.net` compatibility accounts are always available at TCP `443`; at most four other exact `productionresultssa<1-to-5-decimal-digits>.blob.core.windows.net` accounts may be authorized only for host DNS requests attributed to the pinned runner identity. Exact user entries for those non-static accounts are rejected before mutation, and user wildcards cannot bypass the provenance check or the four-account cap. Approved block-mode address answers are all-or-nothing: the single resident firewall owner rechecks queued transactions in order, applies and structurally verifies only accepted candidates, and then publishes authorization and active-materialization state before releasing the answer. Validation-time expiry is absolute and is not restarted by queue delay. An approved zero-TTL address uses a one-second materialization lifetime before the private address refresh overlap; a valid zero-TTL CNAME edge uses a one-second effective lineage lifetime with no overlap; malformed, incomplete, or response-lineage-invalid responses, incomplete coverage, attribution failure, materialization-capacity rejection, or backend failure receive a minimal retryable `SERVFAIL`, while names outside policy and over-budget user wildcard names receive a minimal `REFUSED` containing only the original question without forwarding. Two host DNS listener workers and one bounded local process-attribution worker always report startup and fatal exits through one resident channel; block mode also requires one exact-hostname refresh worker, and two additional Docker DNS workers are required only when Docker access is available. Readiness waits for all required workers, and the resident report advances a five-second verification sequence only after firewall, lockdown, local-control, worker, and local-evidence checks all succeed. Critical resident health never returns to healthy. By default the descriptor includes `github.com`, `api.github.com`, `release-assets.githubusercontent.com`, the exact optional watchdog endpoint, and the bounded `*.githubapp.com` class; `disable_broad_github_domains: true` removes those platform-origin broad channels and keeps core Actions status/finalization endpoints plus exact reporting compatibility names without removing an explicit user wildcard. Required exact platform roots and valid exact user hostnames prehydrate before readiness; startup retries only transient or addressless A/AAAA rounds, at most three attempts per required hostname within one shared ten-second deadline. Malformed, response-lineage-invalid, oversized, or otherwise integrity-invalid replies fail immediately, and post-ready refresh remains single-round. Wildcard user hostnames materialize only after matching runtime DNS queries. After required roots complete, the optional watchdog receives one bounded round; a transiently empty answer does not block readiness, but any later watchdog address is still released only after its TCP `443` rule is applied and verified. The required `integration` aggregate includes disposable-host healthy, worker-failure, and local-control-drift selected-profile evidence, packaged production-shaped standard block, broad-domain opt-out block, degraded block, bounded wildcard Docker compatibility, and audit observation scenarios, and three quiet finalization replicas with downstream job-log verification. The planner selects the versioned `github_hosted_workflow_bootstrap_v5` descriptor when `platform_profile` is omitted or explicitly supplied; every other profile value is rejected before mutation.

In block mode, reply to host UDP queries that require results-storage provenance with a question-only truncated response. Only a fresh check of both ends of the established DNS-over-TCP connection may authorize the account or a restricted alias. Match the accepted socket inode and recheck the unique client owner. Keep audit forwarding unchanged.

The block-only native Action input and strict JSON field `allow_github_artifacts` are optional and default to `false`. With the option disabled, non-static results-storage authorization remains exclusive to DNS requests from the pinned `Runner.Worker`. With the option explicitly enabled, the same shared four-account lifetime limit also admits a uniquely owned host DNS socket belonging to a bounded, runner-UID-matching descendant of the pinned `Runner.Worker`, recording origin `opt_in_github_artifact_dns`. This supports GitHub artifact, Pages, and cache actions without treating an action name, executable path, process ancestry, or signed URL as proof of an official uploader; it never permits general Azure Blob Storage, Docker-originated or ambiguously attributed requests, ports other than TCP `443`, or extra wildcard or CNAME capacity. The reviewed runner identity, descendant identity, DNS-answer validation, bounded TTL, structural firewall verification, sudo lockdown, container lockdown, and no-restore behavior remain required. Opt-in is an intentional reduced-assurance data-egress channel: the account-name grammar does not prove GitHub owns the account, and later workflow code can reuse approved addresses or upload source and secrets. Evidence must expose `allow_github_artifacts`, distinct opt-in authorization provenance, and an explicit warning; `audit` with the option enabled fails before mutation. The reusable Action acceptance matrix must exercise a pinned real artifact upload without changing the three strict quiet-finalization replicas.

Packets to the selected cloud's fixed upstream DNS tuple are dispatched through current-socket policy before generic established/related acceptance. Decide WireServer access before connection-state and allowlist rules: accept root-owned host sockets, and send all other host or forwarded packets through the normal block or audit verdict.

In host output and forwarding, original-direction UDP packets follow the current destination policy even for established flows; reply-direction packets keep normal connection-state handling. Connection tracking identifies a flow, not the socket that sent it.

Rejecting a DNS answer at the address limit must not postpone expiry. Verify the resulting firewall before recording removals; when the effective rules are unchanged, verify them without replacing the table or resetting its counters.

Production runtime intake accepts only `/run/fence/<invocation-id>/config.json`, requires pinned root-owned directories containing only a root-owned `0600` regular config file before activation, uses no-follow and close-on-exec config opens, and validates that production execution is the root `MainPID` of `fence-<invocation-id>.service`. The public worker composes DNS-mediated network policy, mode-specific lockdown or observation semantics, production readiness, resident verification, and no-restore operation onto those primitives.

## North-Star Principles

- Hermetic by default: routine build, test, lint, and run workflows must not need the network.
- Explicit inputs: dependency versions, toolchain versions, release helper versions, and GitHub Actions must be pinned.
- Vendored dependencies: Cargo resolves from `vendor/cache` through `.cargo/config.toml`.
- Script-first workflow: use `script/*` entrypoints instead of ad hoc command sequences.
- Testing excellence: first-party behavior should be designed for fast unit tests and near-total line, function, and region coverage.
- Public-safe maintenance: do not add private paths, secrets, organization context, or machine-specific assumptions to tracked files.
- Repo-scoped local artifacts: keep disposable build, install, and tool extraction outputs under the working tree when practical.
- Durable documentation: if behavior changes, update `README.md`, `AGENTS.md`, and any relevant docs in the same change.
- Avoid repeating incidental fixture counts and tuning values in prose or tests. Describe the behavior in docs and derive test expectations from shared fixtures or constants. Keep exact values where they define public contracts or deliberately test a boundary.

## Public Repository Hygiene

- This repository is public. Do not commit secrets, tokens, internal hostnames, private repo names, personal infrastructure details, or local absolute paths.
- Keep PR descriptions and comments generic enough for public readers.
- Prefer durable public URLs for policy references. Avoid links to private dashboards, local files, or transient logs.
- When adding examples, use placeholder names and domains instead of real private systems.
- Do not add telemetry, remote policy services, or opaque downloaded agents to Fence without explicit design approval.

## Release Publication Model

- A reviewed pull request containing the behavior change and matching `Cargo.toml`/root `Cargo.lock` version bump is the sole human release authorization. The protected `release` environment is restricted to protected `main` and has no required reviewer.
- The signed source merge commit `M` remains on `main`. Release automation builds and attests one Linux x64 artifact from `M`, then uses GitHub's commit API to create a signed one-parent distribution commit `D` on `release-candidate/vX.Y.Z` with `M` as its sole parent and exactly `action/bin/fence` plus `action/bundle-manifest.json` as its diff.
- The schema-`4` manifest records `repository`, `release_tag`, `release_channel`, `release_url`, `source_commit`, `source_ref`, `artifact_name`, `artifact_sha256`, `bundle_path`, `signer_workflow`, and `signer_digest`. Both `source_commit` and `signer_digest` identify `M`; `source_ref` is `refs/heads/main`. Live release properties and the self-referential distribution SHA are not embedded in the manifest.
- Action acceptance and block/audit drift-canary invocations on `ubuntu-24.04`, `ubuntu-26.04`, and `ubuntu-latest` must pass against exact `D` before publication. The immutable `vX.Y.Z` release tag targets `D`, and `action-release.json` maps the version, `M`, `D`, artifact name and digest, manifest schema version, signer workflow, and signer digest.
- Consumers must pin the full 40-character `action_commit` value from a finalized release; neither `main` nor the version tag is the consumption reference. First publish the immutable tag and assets as a non-latest prerelease marked "Not verified for use." Only after verification and temporary-ref cleanup may automation add `uses: openai/fence@<D> # pin@vX.Y.Z` to the release notes, mark a stable release Latest, and report the pin in that workflow attempt's summary. Releases through `v0.6.3` retain their historical tag semantics, and releases through `v0.8.3` retain their original pre-transfer provenance.
- No release path may download the agent or policy at Action runtime. Pull-request and ordinary `main` validation build an ephemeral production-shaped candidate from the current source; generated bundle files never land on `main`.

## Non-Negotiable Policy

- No network calls during `script/bootstrap`, `script/test`, `script/test-package-smoke`, `script/test-action-wrapper`, `script/assemble-action-bundle`, `script/validate-action-bundle`, `script/lint`, `script/build`, or `script/server`.
- `script/test-lockdown` is intentionally restricted to disposable GitHub-hosted Linux evidence jobs because its successful block and degraded scenarios disable host access without restore.
- `script/test-protected-run` is intentionally restricted to disposable GitHub-hosted Linux integration jobs because it launches a production lifecycle and leaves owned host network state plus DNS mediation resident without restore; standard block and standard broad-domain opt-out block also disable sudo/container controls, degraded block disables sudo while preserving containers, and audit preserves sudo/containers while applying non-blocking observation rules.
- `script/test-action-setup-failure` and `script/test-action-tamper` are intentionally restricted to disposable GitHub-hosted Linux Action-acceptance jobs. The former proves invalid wrapper input fails before mutation, an unreviewed socket owner stops startup with a sanitized diagnostic, and a required-host prehydration failure restores provisional DNS without applying firewall, sudo, or container lockdown. The failed transient unit remains available for diagnostics. The latter launches the bundled audit lifecycle, deletes owned network state after readiness, proves resident critical drift, invokes the post hook expecting failure, and never restores access.
- `script/update` is the only normal Cargo dependency update path and is intentionally online-only.
- `script/vendor-rust` is the only normal Rust distribution lock refresh path and is intentionally online-only.
- `script/prepare-rust` is the only normal Rust installation path. It is intentionally online, checksum-gated, and must validate `.cargo/tooling/rust-toolchain.lock.toml` before invoking `rustup`.
- `script/vendor-update-tools` is the only normal `cargo-audit` / `cargo-deny` lock refresh path and is intentionally online-only.
- `script/vendor-release-tools` is the only retained cross-build-tool refresh path and is intentionally online-only.
- `script/vendor-test-tools` is the only `cargo-llvm-cov` refresh path and is intentionally online-only.
- `script/assemble-action-bundle` is the only normal Action-bundle assembly path and is offline-only.
- `script/install-zig` must stay offline-only. It installs retained Zig and `cargo-zigbuild` tooling from committed artifacts under `vendor/release-tools`.
- `script/install-test-tools` must stay offline-only. It installs `cargo-llvm-cov` from committed artifacts under `vendor/test-tools`.
- Release build jobs must not run direct `curl`, `cargo install --version`, `rustup target add`, or Rust toolchain setup actions outside the repo scripts.
- Jobs that install retained cross-build tools must verify exact tool versions after installing from committed artifacts.
- Coverage jobs must install `cargo-llvm-cov` from committed artifacts and must not enable unstable branch coverage.
- Release workflows must not expose `workflow_dispatch`; releases are created only from `Cargo.toml` version bumps merged to `main`.
- All direct Cargo dependencies in `Cargo.toml` must use exact versions such as `=1.2.3`.
- `Cargo.lock` is committed and treated as source of truth.
- Vendored crates live in `vendor/cache` and are required for offline builds.
- Local non-CI scripts should prefer ignored repo-local temp roots such as `target/tmp` for Rust, Zig, Cargo, and prepared-tool scratch artifacts. Respect caller-provided `TMPDIR` and `RUNNER_TEMP`.
- Cleanup paths for generated directories should use shared helpers from `script/lib/common.bash` instead of open-coded `rm -rf`.
- `rust-toolchain.toml`, `.rust-version`, `Cargo.toml` `rust-version`, `.cargo/tooling/rust-toolchain.lock.toml`, `.cargo/tooling/zig-version`, `.cargo/tooling/cargo-zigbuild-version`, `.cargo/tooling/cargo-llvm-cov-version`, `.cargo/tooling/cargo-audit-version`, `.cargo/tooling/cargo-deny-version`, `.cargo/tooling/update-tools.lock.toml`, `.cargo/tooling/release-tools.lock.toml`, `.cargo/tooling/test-tools.lock.toml`, `vendor/release-tools/manifest.toml`, and `vendor/test-tools/manifest.toml` must stay consistent with actual supported tools.
- GitHub Actions must be pinned to full commit SHAs.
- Checkout steps should use `persist-credentials: false` unless a job explicitly needs credentials persisted.
- Rust distribution artifacts are not committed. `.cargo/tooling/rust-toolchain.lock.toml` pins the official Rust distribution URLs and SHA-256s that `script/prepare-rust` verifies before installing with `rustup`.

## Hermeticity Model

There are three different levels in this repository. Keep them distinct when editing docs or workflows.

1. Local project workflow: checksum-gated online Rust preparation with `script/prepare-rust` when needed, then offline Cargo validation through vendored sources. `script/bootstrap`, `script/test`, `script/test-package-smoke`, `script/test-action-wrapper`, `script/validate-action-bundle`, `script/lint`, `script/build`, and `script/server` enforce the offline phase.
2. GitHub-hosted validation: the individual `lint`, `test`, `build`, and `acceptance` jobs, bundled `action acceptance`, privileged `integration`, and release build jobs run the relevant prepared-input validation paths. Hosted runners are not air-gapped infrastructure because checkout, action loading, Rust preparation, and artifact services still use network access.
3. Egress-blocked build/package jobs: after checkout, action loading, and Rust preparation, native Linux x64 build/test/package scripts can run without third-party network access because application crates are committed. Retained cross-build-tool verification additionally installs committed tool artifacts offline within `acceptance`. Release publish/sign/verify jobs still need GitHub API access.

Do not describe GitHub-hosted runners as fully air-gapped. They can validate offline script behavior, but they are not an egress-blocked environment.

## Local Artifact Placement

Keep transient tool outputs close to the repo when reasonable.

- Outside CI, `script/env` defaults `RUNNER_TEMP` and `TMPDIR` to `target/tmp` when the caller has not already set them.
- Use ignored directories under `target/` for disposable Rust, Zig, Cargo, archive extraction, and prepared-tool build artifacts.
- Do not hard-code absolute machine-specific temp paths in scripts, docs, workflows, or examples.
- Do not commit generated temp files, extracted tool directories, build-script executables, or local cache contents.
- Preserve explicit caller or CI temp roots. GitHub Actions jobs should continue using the runner-provided environment where appropriate.
- Privileged hosted test-only lifecycle evidence that must prove runner-readable root-owned state may create fixed non-production directories under `/run/fence-*-evidence-*`; only `script/test-protected-run` may exercise production `/run/fence/` readiness, and only on a disposable hosted runner.
- If a future script needs a scratch directory, derive it from `TMPDIR`, `RUNNER_TEMP`, `target/`, or another ignored repo-local path instead of choosing an OS-global location by default.

## Bash Maintainability

Keep the Bash support layer DRY enough to audit.

- New `script/*` entrypoints should source `script/env` and use shared helpers from `script/lib` instead of copying hash, TOML, archive, temp-directory, fetch, version, or lockfile parsing logic.
- Put generic helpers in `script/lib/common.bash`; put Rust distribution, update-tool, and release-tool helpers in their domain-specific `script/lib/*.bash` files.
- Keep top-level scripts as orchestration: argument parsing, online/offline intent, command ordering, and script-specific policy checks should stay easy to read.
- Do not hide security-critical workflow guardrails behind opaque abstractions when the explicit pattern is easier to audit.
- DRY refactors must preserve hermeticity, offline defaults, path-safety checks, checksum checks, exact version checks, and the intentional online-only boundaries.
- Small script-local helpers are acceptable when generalizing them would make the script harder to understand or weaken reviewability.

## Script Contracts

All scripts live in `script/` and should use `set -euo pipefail` unless there is a documented reason not to.

- `script/env`
  - Shared environment and helper functions.
  - Sources `script/lib/common.bash`; domain-specific scripts may also source focused helpers under `script/lib/`.
  - Exports offline Cargo defaults and disables rustup proxy auto-installation.
  - Outside CI, defaults `RUNNER_TEMP` and `TMPDIR` to `target/tmp` unless the caller already set them.
  - In CI, defaults an unset `RUNNER_TEMP` to `TMPDIR` or `target/tmp` for tool installs and lookups.
  - Defines `DIR`, `VENDOR_DIR`, Rust toolchain checks, vendor checks, and common `die`/`warn` helpers.
  - Do not add network behavior here.

- `script/prepare-rust`
  - Explicit online Rust preparation path for local developers and hosted validation.
  - Runs `script/validate-rust-toolchain --ci` before installing anything.
  - Downloads the locked manifest and selected component archives, verifies every SHA-256, and exposes only that verified set to rustup through a temporary loopback mirror.
  - Ignores caller-provided Rust distribution, update-root, toolchain, and proxy overrides while rustup installs from the verified loopback mirror.
  - Replaces the fully qualified version-and-host toolchain only after the complete selected artifact set is locally verified, and disables rustup self-update during installation.
  - Installs the exact Rust toolchain from `rust-toolchain.toml` with the minimal profile plus `rustfmt` and `clippy`.
  - Installs extra target standard libraries only when `PREPARE_RUST_TARGETS` or `VERIFY_RUST_TARGETS` is set.
  - Does not run from offline project scripts.

- `script/test-rust-toolchain-preparation`
  - Offline-only regression coverage for the verified Rust distribution mirror.
  - Proves unlisted targets fail before fetch, modified archives fail checksum verification, and rustup replaces the selected toolchain from only the loopback mirror with source overrides removed and self-update disabled.

- `script/bootstrap`
  - Validates Rust and Cargo availability.
  - Verifies pinned Rust toolchain files and vendor cache presence.
  - Runs `cargo check --frozen`.
  - Must stay offline.

- `script/test`
  - Validates the release-tool lockfile and manifest before running tests.
  - Validates the test-tool lockfile and manifest before running tests.
  - Runs the offline Action release-state, release-canary reporting, protected-finalization, and blocked-event evidence regression suites before Rust tests.
  - Runs `cargo test --frozen` by default.
  - `--coverage`, `--cov`, or `-c` requires `cargo-llvm-cov` from `script/install-test-tools` and `llvm-tools-preview` from `script/prepare-rust`.
  - Coverage mode writes text, JSON, LCOV, and HTML reports under `coverage/`.
  - Coverage mode enforces 100% line, function, and region coverage for first-party code.
  - Coverage mode must not install tools, use the network, or enable unstable branch coverage.
  - `cargo test` itself does not emit coverage; coverage mode relies on stable Rust source-based coverage instrumentation through `cargo-llvm-cov`.
  - Rootless coverage intentionally excludes `src/attribution.rs`, `src/dns_mediator.rs`, `src/nft_backend.rs`, `src/nflog.rs`, `src/runtime.rs`, `src/lifecycle.rs`, `src/local_control.rs`, `src/trusted_executable.rs`, `src/trusted_executable/ubuntu26/descriptors.rs`, `src/lockdown.rs`, `src/lockdown/quiet_test.rs`, `src/lockdown/socket_probe.rs`, and `src/lockdown/socket_seals.rs`. Those Linux `/proc`, privileged kernel/socket, DNS-routing, trusted-descriptor, no-follow runtime-file, transient-service, and host-lockdown boundaries are proved through deterministic unit tests plus hosted privileged evidence on `ubuntu-24.04`.

- `script/test-privileged`
  - Linux x64-only privileged evidence entrypoint; it must not run on ordinary local or portable test paths.
  - Verifies `/usr/sbin/nft`, transient `systemd` service, namespace, IPv6, and NFLOG-rule prerequisites before invoking ignored backend tests.
  - Runs native apply/verify/rollback, bounded NFLOG collection, and resident transient-service evidence only inside disposable network namespaces and writes protected test-only lifecycle evidence below root-created non-production `/run/fence-resident-evidence-*` paths.
  - Proves that making the owned nftables table dormant allows previously blocked traffic and fails active-state verification, even though its rules are still listed.
  - Proves five-second resident verification emits a bounded critical finding on owned-network drift and that setup failures roll back before any test-only readiness is written.
  - NFLOG handling may inspect at most the configured 64-byte packet prefix transiently in memory and must serialize approved endpoint metadata only. Source tuples used for bounded `/proc` attribution remain internal; reports may contain only attribution status, actor class, PID, executable basename, and at most four parent executable basenames.
  - May write only explicitly labelled `test_only_ready_no_protection` readiness evidence below a root-created non-production runtime root; it must not invoke the public `run` command, write production `/run/fence` readiness, mutate host firewall rules, or make a protection claim.

- `script/test-lockdown`
  - Linux x64-only, GitHub-Actions-only hosted lockdown evidence entrypoint; do not run it on developer machines or reusable runners.
  - Executes exactly one `acl-reject`, `audit`, `local-control-reject`, `rollback`, `unsafe-preserve`, or `standard` scenario inside a root transient `systemd` service after verifying its security-relevant runner capabilities.
  - `acl-reject` proves a mode-preserving effective ACL grant is rejected by pinned sudo-to-test execution, and `local-control-reject` proves an unexpected root TCP listener fails before mutation or readiness.
  - Removes only the accepted runner sudo drop-in while retaining exact bounded rollback state in memory and runtime-masks only the accepted Docker/containerd units in the mutating scenarios; rollback proves the restored sudo bytes, mode, ownership, pinned digest, inventory, syntax, and uncached measured runner capability and permits only a bounded 30-second daemon restart deadline, while standard and degraded success paths intentionally do not restore before ephemeral VM teardown.
  - Emits root-owned, runner-readable `lockdown_evidence_test_only` reports below non-production `/run/fence-lockdown-evidence-*`, emits no readiness, does not apply host network policy, and cannot claim protection.

- `script/test-selected-profile-runtime`
  - Linux x64-only, GitHub-Actions-only destructive selected-profile runtime-evidence entrypoint; do not run it on developer machines or reusable runners.
  - Plans `github_hosted_workflow_bootstrap_v5` by omission, refuses any mismatched planning descriptor or user allowlist entry, and reports the schema-`9` logical policy hash plus base-ruleset hash separately from the active TTL-derived ruleset hash.
  - Routes host DNS through fixed local UDP and TCP listeners without setting up DNS for the Docker access it disables. It forwards both client transports through the same root-only UDP upstream resolver and permits exact bootstrap roots, exact reporting compatibility names, at most eight previously unseen Actions-suffix names with no more than two prefix labels, at most eight single-label `*.githubapp.com` names when broad compatibility is enabled, and bounded TTL-derived CNAME descendants returned by approved response chains; only `A` and `AAAA` questions are forwarded in block mode, each outbound question is rebuilt into a canonical lowercase form with a mediator-owned upstream identifier and without caller-controlled additional bytes, and upstream UDP DNS is permitted only from the root-resident mediator through an owned nftables rule.
  - Bounds each host and available Docker TCP DNS listener to four concurrent clients, at most 16 frames per client, and one monotonic two-second deadline per incoming frame; malformed, slow, or oversized client frames do not block other clients, and fatal provenance errors remain visible through the supervised resident workers.
  - Prehydrates every required exact platform hostname and every valid exact user hostname in bounded parallel batches of at most 32 before readiness. Exact user entries for non-static runner-authorized results-storage accounts are rejected before mutation, and bootstrap processing independently rejects any runner-gated materialization. Startup retries only transient or addressless A/AAAA rounds, at most three attempts per required hostname within one shared ten-second deadline; integrity-invalid replies immediately cancel sibling bootstrap work, and resident refresh remains single-round. Wildcard user hostnames remain lazy and do not delay readiness. After required roots complete, the optional `hosted-compute-watchdog-prod-eus-01.githubapp.com` endpoint receives one bounded round within the remaining shared deadline, but a transient empty answer does not block activation; a later answer still uses the completion-driven apply-and-verify gate. Platform roots refresh every five seconds; exact user roots refresh from bounded observed TTLs no later than sixty seconds. With `disable_broad_github_domains: true`, the active broad set excludes `github.com`, `api.github.com`, `release-assets.githubusercontent.com`, the watchdog endpoint, and new platform `*.githubapp.com` authorizations while retaining the four core Actions roots, exact reporting compatibility names, and any explicit user wildcard.
  - Refreshes one due exact hostname at a time on a supervised lookup-only worker. The firewall owner continues live transactions, expiry and required-coverage checks while a lookup is pending. Only a verified, committed live answer supersedes the same address family in an older successful refresh. A ready refresh gets its own transaction before queued live requests; a rejected request cannot postpone renewal, and an integrity failure is never suppressed. The platform-only watchdog remains optional.
  - Materializes every configured TCP/UDP transport from bounded prehydrated exact-root addresses, bounded A/AAAA answers, or bounded derived CNAME descendants, retains materialized rules for at most bounded observed TTL plus a fixed thirty-second refresh overlap, and atomically verifies each structured replacement; CNAME descendants inherit their source hostname transports.
  - Commits the verified address grants and CNAME authorizations together. When preparing a positive block-mode reply, caps its answer TTLs to their remaining lifetime, allowing for the bounded TCP write. Never advertises the private address refresh overlap, increases an upstream TTL, changes DNSSEC or EDNS fields, or rewrites audit and no-address replies. A later transaction can change a grant before a client's cache expires.
  - Wakes the resident firewall owner when approved materialization work arrives and returns an address-bearing answer only after every returned address and configured transport receives an explicit applied-and-verified result. Approved zero-TTL addresses use a one-second materialization lifetime before the private address refresh overlap; valid zero-TTL CNAME edges use a one-second effective lineage lifetime with no overlap. Partial coverage, queue rejection, or service disconnection returns retryable `SERVFAIL` and bounded warning evidence; backend update failures remain critical.
  - Runs separate hosted worker-failure and post-ready local-control-drift scenarios that prove a required listener failure or additive root listener becomes persistent critical resident health without restoring controls.
  - Routes host DNS directly through the mediator with a reviewed read-only resolver mount, pins and revalidates the unique runner-owned `Runner.Worker`, permits the five exact reviewed static results-storage compatibility roots, and permits at most four other exact results-storage accounts requested by that process. Workflow, Docker, ambiguous, drifted, or spoofed requesters cannot authorize the dynamic class, and response-local CNAME lineage cannot derive a non-static results-storage account from an otherwise approved hostname. Authorized results-storage addresses, bounded Actions/GitHub-app suffix DNS authorization, DNS query timing and count, approved HTTPS destinations, bounded CNAME delegation, and the root-resident resolver path remain egress limitations.
  - Disables and verifies measured sudo/container paths, leaves all controls resident until ephemeral teardown, writes only `selected_profile_runtime_test_only` evidence below `/run/fence-selected-profile-runtime-*`, and cannot establish a public protection or activation claim.

- `script/report-selected-profile-runtime`
  - Linux x64-only, GitHub-Actions-only late-report helper for the destructive selected-profile runtime evidence; do not run it on developer machines or reusable runners.
  - Emits a short bounded heartbeat window after the blocking step returns, then reads the existing runner-readable test-only report and emits capped sanitized DNS, derived-CNAME, counter, finding, and critical-finding summaries so late connection failures can be reviewed.
  - Does not use sudo, mutate policy, select a profile, write readiness, or establish a protection claim.

- `script/test-protected-run`
  - Linux x64-only, GitHub-Actions-only production-shaped lifecycle entrypoint; do not run it on developer machines or reusable runners.
  - Builds the packaged binary from prepared local inputs, creates one pinned root-owned `/run/fence/<invocation-id>/config.json`, launches the matching `fence-<invocation-id>.service`, and waits for production readiness.
  - Proves that omitted `platform_profile` selects `github_hosted_workflow_bootstrap_v5`, native host network policy applies and verifies, direct host DNS mediation remains resident, and late verification reports no critical findings.
  - Runs three independent standard-block replicas with immediate, zero-client-retry HTTPS probes for the broad default GitHub roots so first-connection races fail the stable `integration` gate; the opt-out scenario proves those same roots remain unavailable.
  - Runs `standard` to prove container paths are disabled without configuring Docker DNS or restarting Docker first, `standard-opt-out` to prove the broad GitHub roots are removed while core Actions roots remain active, and `unsafe-preserve` to prove container paths remain usable while the report denies containment.
  - Runs `wildcard-docker` with `unsafe_preserve` to prove exact-depth `*.docker.io` user policy authorizes concrete registry names lazily, retains Docker access, and emits bounded user-origin materialization evidence without claiming that every Docker layer CDN is covered.
  - Runs `malformed-wildcard` to prove a three-label wildcard is rejected by the source agent under the trusted launcher before Fence writes readiness or state, creates its nftables table, disables sudo, or changes Docker availability.
  - Runs `audit` to prove owned non-blocking observation rules emit bounded `would_block` findings with local process attribution when ownership remains observable, while passwordless sudo, Docker access, and arbitrary traffic remain available without a containment claim.
  - Runs three quiet `standard-finalization` replicas without artificial post-ready network warming. Each replica has an eight-minute job budget for checkout, runner observation, Rust preparation, and bootstrap; its protected activation step has a three-minute timeout. A downstream read-only verifier must prove successful terminal job completion, including post hooks, within 180 seconds of the protected activation step's start and verify a nonempty downloadable job-log archive.
  - Leaves applied state resident until ephemeral runner teardown. It must not restore access, intentionally initiate optional post-ready artifact/cache/API operations, or claim support beyond the reviewed paths.

- `script/verify-protected-finalization`
  - GitHub-Actions-only downstream verifier for either the quiet protected-run replicas plus broad-domain opt-out scenario or the quiet bundled-Action replicas selected by its fixed argument.
  - Uses a read-only Actions token to inspect only the current workflow run, requires each expected job and its exact protected activation step to succeed, verifies successful terminal job completion, including Action post hooks, within 180 seconds of that step's start, follows the job-log redirect without forwarding the bearer token, and verifies each bounded downloaded log payload is nonempty. Checkout and setup remain outside the 180-second security timer and inside the bounded eight-minute job budget. A naturally observed runner-authorized results-storage request is additional evidence rather than a required event because the runner may resolve or establish that path before Fence readiness or after the final readable report snapshot.
  - Require a complete job listing within the fixed single-page limit. If GitHub omits a job's steps or returns an empty list, only a successfully completed whole job within the same 180-second bound may substitute for step timing. Required preflight locks the mandatory workflow steps and exact Action `main`, `post`, and `post-if: always()` bindings. An unfinished selected step in a successfully completed job may be refetched within the existing metadata retry bound, but that job must then supply successful step records. A longer job still needs valid step records; a nonempty or malformed record is never bypassed. All job, log, and report checks remain required.
  - In Action mode, separately validate exactly one successful, prefix-aware zero-input standard job and its exact activation, bounded blocked-burst evidence step, and post hook. Its single schema-`1` structured report must preserve verified strict-block controls, disclose bounded row omissions as a warning, and contain the two final exact blocked test-only IPv4 destinations on UDP port `443`. The three quiet replicas must remain separate, retain healthy verified controls, and meet the unchanged 180-second deadline. Their reports may contain fully classified noncritical DNS refusals, but no other warnings or omissions.
  - Accepts only bounded HTTPS redirects to reviewed GitHub Actions, GitHub content, or Azure Blob host suffixes. Retry only transient acquisition failures within the existing log-download bound, acquiring and validating a fresh redirect on each attempt. Never retry invalid evidence or print signed URLs, query strings, tokens, archive contents, or unrelated job metadata.

- `script/observe-hosted-runner`
  - Linux x64-only, GitHub-Actions-only hosted-runner fingerprint candidate collector for the `integration` workflow.
  - Logs only the inventory status and retains under the runner-provided temporary root schema-`4` bounded JSON describing only the runner principal/group names; fixed command canonical targets, types, owner/group classifications, modes, device/inode identities, and runner writability; the same metadata for bounded sudo-policy sources; reviewed resolver path/type/mode/owner; fixed container-unit state; optional bounded root-owned Azure platform-agent diagnostics; fixed runtime socket state; aggregate Docker workload count; complete sudo-policy source digests plus reduced principal/group `NOPASSWD` marker classification; and a bounded closed local-control candidate inventory.
  - Serializes only reviewed Ubuntu LTS identity, runner principal, runner groups, fixed canonical targets, resolver target, sudo source identities, systemd states, and container-socket owner/group names. Unknown runner groups and sudo source names use domain-separated SHA-256 identities where uniqueness matters; other unreviewed values use fixed classifications. Raw runner group names remain private to the collector only for effective identity and sudo-marker classification, and every serialized dynamic string is printable ASCII.
  - Tries at most three times to obtain two matching security-relevant private local-control snapshots fifty milliseconds apart and reports stability, collection bounds, incomplete ownership or reachability, root `dockerd`/`containerd` identities, runner-reachable root Unix stream/seqpacket listeners, and root TCP listeners reduced to address family, wildcard/loopback/other-local class, and port. Evidence-only inaccessible Unix listener identities and counts do not affect stability, but unresolved listeners, acquisition failures, and all retained root process, reachable listener, and owner identities remain fail-closed; an excluded socket that becomes reachable enters the enforced inventory. Filesystem Unix reachability is tested after dropping to the full runner identity so ordinary mode bits and ACLs are both effective; abstract listeners owned by a resolved root process are treated as reachable. Unix names are emitted only as domain-separated SHA-256 values. Owner evidence is limited to UID, a sanitized executable basename, one exact source-reviewed canonical executable path or the `unreviewed_executable_path` classification, one exact reviewed unified-cgroup identity or the `unreviewed_cgroup` classification, and process count. An unavailable or unreviewed executable or cgroup identity makes ownership incomplete. Socket inode/UID, process PID/start-time/executable device/inode pins, and private executable-path and cgroup fingerprints for security-relevant entries participate only in private stability comparison; the public projection strips them and aggregates equivalent listeners and container processes with positive multiplicities.
  - Tests replacement capability only in the fixed `/`, `/etc`, `/etc/sudoers.d`, `/usr`, `/usr/bin`, and `/usr/sbin` ancestor directories by attempting to create and immediately delete one exclusive empty synthetic file as the runner. Root cleanup is mandatory after any partial probe. It must not probe arbitrary directories or modify commands or sudo policy.
  - Must not emit sudo policy contents, environment values, process arguments, raw Unix socket names, local listener addresses, unreviewed cgroup paths, WireServer request or response content, workload identifiers, credentials, or arbitrary host files.
  - Must not establish support, enable public enforcement, write readiness, or leave host state after its bounded synthetic probes and runner-temporary evidence. Schema-`4` observations remain evidence-only and are not themselves an authorization mechanism. The Action classifier validates the bounded complete envelope and supported runner identity, then lets the Rust resident verify privileged host security before readiness. Malformed or internally inconsistent evidence, truncated or oversized sudo enumeration, and incomplete or unstable local-control acquisition fail closed.

- `script/observe-wireserver-agent`
  - Linux x64-only, GitHub-Actions-only evidence helper for the disposable hosted `audit` scenario; it must not run on developer machines or reusable runners.
  - Optionally observes natural connect attempts from reviewed root-owned Azure platform-agent processes, retains matches only for the exact Azure platform address and TCP ports `80` and `32526`, and bounds process count, transient trace bytes, duration, and results. Missing agent diagnostics never block activation or weaken root-only WireServer firewall enforcement.
  - Retains only root-owned process PID, start time, executable basename/device/inode, and destination port. It must not generate traffic, persist the syscall stream, or inspect command lines, environment values, local tuples, HTTP paths, payloads, responses, VM identifiers, goal-state data, certificates, or arbitrary processes.
  - Writes runner-readable observation-only evidence under the runner-provided temporary root. It must not mutate policy, establish support, write readiness, or make a protection claim.

- `script/test-package-smoke`
  - Linux x64-only offline packaged-artifact acceptance entrypoint; it accepts exactly one already-built Fence binary path.
  - Uses only a literal-IP/CIDR policy fixture and Python standard-library JSON parsing; it must not resolve hostnames, install tools, or use network access.
  - Verifies versioned JSON output, deterministic `render-plan`, direct-invocation `trusted_launcher_required` failure before config read, no `inet fence_v0` table creation, and no `/run/fence/package-acceptance/` state creation.
  - Proves only the public trusted-launcher boundary of a packaged binary; production readiness and controls are proved separately by `script/test-protected-run`.

- `script/validate-action-bundle`
  - Offline-only validation for a production-shaped Action binary and provenance manifest. It accepts an optional `--root <candidate-root>` so CI can validate an ephemeral source-built candidate without changing the checkout; `--allow-source` accepts the both-files-absent source state while still rejecting half-present state.
  - Verifies manifest schema `4`, stable or prerelease channel agreement, Linux x64 artifact name, source commit, `refs/heads/main` source ref, signer workflow and digest, bundle path, and SHA-256 match. The manifest must not claim live release draft/immutability state, attestation verification, or the distribution commit's self-referential SHA.
  - Runs from `script/validate-locks` for distribution trees; it must not fetch releases, attestations, agents, or policy.

- `script/assemble-action-bundle`
  - Offline-only assembler invoked as `script/assemble-action-bundle --artifact <path> --version <X.Y.Z[-prerelease]> --source-commit <40-lowercase-hex> --output-root <path>`.
  - Requires an explicit already-built Linux x64 artifact, package version, source commit, and safe output root; verifies the Cargo version, artifact naming, digest, schema, source/signer identity, and output containment before writing `<root>/action/bin/fence` and `<root>/action/bundle-manifest.json`.
  - Writes deterministic canonical schema-`4` JSON and preserves the binary bytes as a mode-`0644` Git-compatible blob. The wrapper, not the assembler, installs the validated bytes as a root-owned mode-`0555` executable before launch.
  - Must never fetch a release, checksum, attestation, agent, policy, or other remote input and must never become an Action runtime step.

- `script/lib/action_release.py` and `script/test-action-release`
  - Dependency-free release decision helper plus offline regression suite for strict SemVer ordering, root Cargo version agreement, exact schema-`1` release mappings, new/candidate/tag/draft/complete/withdrawn rerun state classification, conflicting state rejection, interrupted-draft identity and asset validation, and signed one-parent two-file distribution commit metadata. Its `probe-release` subcommand is an explicitly online release-workflow boundary that uses bounded authenticated pagination and never treats an API failure as absence; offline tests exercise only its pure selection and validation logic.
  - The release workflow must use the helper for the decisions it tests; keep GitHub API mutation and publication orchestration explicit in the workflow.

- `script/test-action-wrapper`
  - Offline-only dependency-free TypeScript, Node built-in `node:test`, Python standard-library host-classifier checks, and synthetic `gh`-shim checks for the Action launcher, registered-path guard selection, protected-runtime integrity records, exact writable guard and read-only runtime mount evidence, report validation, compact control and network-activity summary tables, bounded finding attribution, hostname and IPv4/IPv6 audit allowlist guidance, critical-finding propagation, runtime-path derivation, and release/bundle provenance validation.
  - Before rendering either mode, revalidate the protected root-owned report and the same live resident service across at most four rereads in one monotonic 160-millisecond evidence-settlement window. Reject changed policy or process identity, malformed counters, any decrease in resident-lifetime sampled counters, and stale evidence. Accept a lower firewall counter only when a newly validated block-mode ruleset hash identifies the next firewall epoch; audit and unchanged-epoch firewall counters must never decrease. Preserve critical reports for emission before failing the job. Do not add DNS warming, a control socket, a writable handshake, or an extra resident worker.
  - Native CIDR allowlist entries must match the Rust agent's canonical-network validation and fail before privileged setup when host bits or an address scope are present.
  - Native Action allowlists must reject the 65th unique canonical destination before privileged setup while preserving duplicate lines, equivalent normalized destination forms, blank lines, and comments.
  - Audit recommendations must omit non-static results-storage names that require runner authorization and the root-only WireServer TCP endpoints. Keep the observations, never substitute an IP entry for a known runner-gated name, and preserve valid suggestions for other names on the same address.
  - Native `allow_github_artifacts` accepts only lowercase `true` or `false`, remains disabled when omitted, rejects audit-mode activation and mixed raw/native configuration before mutation, and requires matching opt-in status, bounded exact-account provenance, and explicit warning evidence from the source agent.
  - The wrapper uses Node 24 built-in type stripping and Node standard-library modules only. Do not add `npm`, `package.json`, `node_modules`, external Node packages, or a runtime compilation step.
  - Action logs should stay concise by default and may use emoji plus ANSI colors for human readability. After verifying protected post-job evidence, build the bounded human and JSON outputs from one validated evidence snapshot before writing either. Emit a bounded readable network table and exactly one deterministic schema-`1` `FENCE_REPORT_JSON=` line containing at most 20 safe network rows and at most 16 KiB. Emit critical reports before failing the job; reject unverified evidence and never truncate structured JSON. An unavailable optional job summary must not prevent log reporting or change the verified security result; warn without printing paths or raw errors.
  - `omissions.unparsed_finding_reasons` breaks down the existing unparsed finding total into fixed parser-reason counters. Unknown or missing reasons count as `unrecognized`; never render the original reason, payload, or arbitrary finding text. Show only nonzero counters in human output. Unparsed observations alone imply incomplete allowlist evidence, not critical drift; do not change firewall decisions or mode behavior.
  - DNS refusal warnings must report only the five fixed `materialization_rejection_reasons` counters: `invalid_response`, `authorization_changed`, `capacity`, `queue_unavailable`, and `firewall_update_failed`. Validate their bounded counts and total before rendering them. Do not describe every refused DNS answer as a firewall failure; actual firewall-update failures remain critical.
  - Retain DNS observation names only when the exact-hostname grammar accepts them. Count other parsed names, including numeric IPv4 forms, as unretained; this reporting boundary must not change DNS policy or forwarding.
  - Keep successfully blocked results-storage requests visible in human-readable activity and `warnings.results_storage_rejections` without marking verified protection as a warning. Preserve warnings for attribution failures, exhausted account capacity, weakened controls, missing or truncated evidence, and critical drift. In `audit` mode, describe an exhausted results-storage or user wildcard hostname limit as what block mode would deny, never as an actual denial.
  - Post-job failure diagnostics use shared report limits and a closed code allowlist. Update that allowlist and its regression coverage when adding resident failure codes. Retain the first failed post-ready local-control scan independently of the critical findings limit; only its status, attempt count, and fixed reason codes belong in unverified diagnostics. Never emit raw messages, claim verified protection from rejected evidence, or replace the original failure if logging fails.
  - If the resident launch is unconfirmed, say so without reading a journal that could belong to an earlier launch. If a confirmed launch exits or times out before the Action verifies readiness, put a recognized resident reason and safe next step in the setup error. Match only allowlisted codes and details, preserve the fixed error-code warning used by release-canary reporting, and never infer readiness or successful cleanup from diagnostics. Missing post-job mount evidence must still fail independently and point back to the setup step.
  - Debug logs are allowed only through GitHub Actions debug mode, must remain bounded and sanitized, and must not print raw config bodies, environment dumps, tokens, packet payloads, raw DNS packets, raw service journal text, unrelated system logs, or arbitrary report JSON. Public post-job reports must also exclude full paths, process arguments, parent process details, and signed URLs.

- `script/classify-action-bundle-host`
  - GitHub-Actions-only compatibility classifier for an ephemeral candidate or published distribution bundle before destructive activation.
  - Validates complete bounded schema-`4` observation evidence and reviewed Ubuntu LTS x64 runner identity, then delegates privileged security verification to the Rust resident.
  - Never skips Action activation for routine runner-image differences or source-known policy transitions; malformed, incomplete, or unsupported runner evidence fails closed.
  - Job summaries should prefer bounded result tables over explanatory prose: show mode, network, sudo, and container outcomes plus reportable destinations and decisions; show sanitized local attribution only beside actual findings, keep detailed evidence in local JSON, and keep bounded hostname plus literal IPv4/IPv6 audit allowlist guidance collapsed.
  - Report audit connections by sampled IP, never by an inferred DNS name. A matching, policy-validated transport at NFLOG dequeue time (including block's refresh overlap) may suppress an unnecessary IP suggestion. This is not packet-time policy evidence and must not change firewall behavior.
  - Proves that omitted Action input derives a bounded invocation identifier from GitHub run metadata and emits strict schema-`1` standard block with an empty `allowlist`; also proves native `mode`, `invocation_id`, `container_policy`, `platform_profile`, `disable_broad_github_domains`, and multiline `allowlist` inputs without requiring raw JSON config.
  - Keeps raw `config` as an advanced strict-JSON escape hatch and rejects any attempt to combine it with native config inputs.
  - The wrapper and hosted acceptance assertions must match the source agent contract; update wrapper schema/profile constants, tests, and the source version in the same reviewed PR. Release automation builds the matching bundle after merge. They require stable profile-realization fields, bounded results-storage evidence, a live matching systemd PID, fresh verification evidence, and the exact mode-specific worker set: host DNS and process attribution always, hostname refresh only in block mode, and Docker DNS only when available.

- `script/test-action-acceptance`
  - Linux x64-only, GitHub-Actions-only hosted acceptance entrypoint invoked after `uses: ./`.
  - Proves standard block, degraded `unsafe_preserve`, and audit behavior from the bundled release binary while controls remain resident until ephemeral teardown. Standard block also proves the root-owned Action runtime is mounted read-only, `nodev`, and `nosuid`, and that runner-user overwrite, unlink, chmod, rename, and replacement attempts fail for every executable wrapper file and the bundled agent. The registered pathname is protected separately by writable self-bind guards on every runner-renameable ancestor. Audit acceptance also exercises a non-profile public hostname so the Action summary has DNS-backed would-block evidence to turn into `allowlist` guidance.
  - Hosted DNS checks must prove their own allowed and denied requests, validate the bounded refusal reasons, and reject firewall-update failures. A safely refused background runner lookup must not fail the suite by itself. Wait for the exact audit probe evidence without resending or accepting partial results. Keep the quiet finalization replicas free of synthetic traffic.
  - Standard block also proves a bounded burst of denied direct-IP packets and its final probes appear in root-owned NFLOG evidence without retaining packet payloads. Allow a bounded wait for complete burst evidence, returning as soon as all events and counters are verified; never resend the burst or accept partial evidence. Timeout diagnostics may print only bounded counters and a short list of missing fixed test destinations. Keep this synthetic traffic outside the quiet finalization replicas and preserve the protected-finalization deadline. Fixture sizes and wait limits are defined in `script/lib/block_evidence.py`.
  - The `github-artifacts` scenario activates block mode with `allow_github_artifacts: true`, resolves one exact reviewed results-storage fixture as the runner user, uploads one small innocuous one-day-retained file through the full-SHA-pinned official artifact action, and verifies the resulting opt-in account provenance and unchanged firewall, sudo, and container controls.
  - Run `script/test-socket-pressure` only on disposable GitHub-hosted runners. Prove CPU work during block and audit startup and two subsequent successful resident checks. Bound worker lifetimes and stop them even on failure.
  - The `wildcard-docker` scenario builds a local scratch image without network access and repeatedly creates, starts, stops, and removes containers across at least three resident verification intervals without weakening local-control checks.
  - Must not stop the service, restore controls, download an agent, or fetch policy.

- `script/test-action-setup-failure`
  - Linux x64-only, GitHub-Actions-only hosted failure-path evidence entrypoint.
  - Invokes the dependency-free Action launcher with malformed invocation, wildcard, over-limit native allowlist, malformed artifact compatibility, audit-mode artifact compatibility, unsupported raw profile, duplicate raw JSON field, scoped IPv6, and restricted results-storage inputs; proves rejection occurs before Action state, runtime directories, transient services, or owned nftables state are created and before passwordless sudo is changed.
  - Holds a root-owned listener with an unreviewed owner and checks that the Action reports the failed startup check and ownership reason before readiness.
  - Uses a temporary listener owned by the system manager to check that an unexpected endpoint fails before readiness and reports only the fixed startup phase and drift category.
  - Passes one otherwise valid reserved `.invalid` hostname through the raw-config wrapper boundary, proves the agent reports `dns_block_prehydration_failed` before firewall, sudo, or container lockdown, and verifies the original resolver and mount are restored before the launcher releases its host claim. The failed transient unit remains available for diagnostics.

- `script/test-action-tamper`
  - Linux x64-only, GitHub-Actions-only hosted failure-path evidence entrypoint.
  - Proves overlapping audit launches, even with different invocation IDs, leave the original service, host claim, DNS ownership, readiness, integrity evidence, and mount intact. Then verifies the protected post hook and its guarded path resist replacement, deletes only the owned nftables table, and requires a critical post-job report without stopping the service or restoring access.

- `script/lint`
  - Runs format check, clippy, `cargo verify-project`, and docs.
  - Uses frozen Cargo commands for lint/doc generation.
  - `--auto-fix` may run `cargo fmt`; do not use it in CI.

- `script/build`
  - Builds release binaries by default.
  - `--release` enables dist artifact packaging and supports `--targets` and `--universal-darwin`.
  - Release artifact labels use an explicit `BUILD_VERSION` when supplied; otherwise they default to the checked-out `Cargo.toml` package version rather than a potentially stale local Git tag.
  - Cross builds require matching `zig` and `cargo-zigbuild`, normally installed by `script/install-zig` from committed release-tool artifacts.
  - Tool version mismatches must fail, not warn.
  - Uses `SOURCE_DATE_EPOCH` when provided for reproducible build metadata.
  - `--dist-dir` is for generated artifact directories; unsafe roots and unrelated source directories must be rejected.

- `script/server`
  - Runs the CLI/app through `cargo run --frozen`.
  - Must stay offline.

- `script/update`
  - Online-only dependency refresh path.
  - Temporarily moves `.cargo/config.toml` aside to allow Cargo registry access.
  - Runs `cargo update`, re-vendors with `cargo vendor --locked --versioned-dirs`, installs checksum-locked `cargo-audit` and `cargo-deny` from `.cargo/tooling/update-tools.lock.toml`, runs audit/deny checks, restores offline config, then verifies with offline scripts.
  - Dependency update PRs must include `Cargo.lock` and `vendor/cache` changes.

- `script/vendor-update-tools`
  - Online-only update-tool refresh path.
  - Fetches the locked `cargo-audit` and `cargo-deny` top-level crates from crates.io, verifies that each package includes `Cargo.lock`, and writes crate plus packaged-lockfile checksums to `.cargo/tooling/update-tools.lock.toml`.
  - Must be run intentionally and reviewed like any other supply-chain update.

- `script/validate-update-tools`
  - Offline validation for `.cargo/tooling/update-tools.lock.toml` schema, version-file consistency, crates.io URLs, and checksum formats.
  - With `--ci`, fetches the top-level crates and verifies crate SHA-256s plus packaged `Cargo.lock` SHA-256s before expensive CI work runs.

- `script/vendor-rust`
  - Online-only Rust distribution lock refresh path.
  - Fetches the official Rust channel manifest, verifies the manifest `.sha256`, and writes `.cargo/tooling/rust-toolchain.lock.toml`.
  - Locks upstream URLs and SHA-256s for `rustc`, `cargo`, `rustfmt`, `clippy`, and configured Rust target standard libraries.
  - Must be run intentionally and reviewed like any other supply-chain update.

- `script/validate-rust-toolchain`
  - Offline validation for Rust version-file consistency and lockfile coverage.
  - With `--ci`, fetches the official Rust channel metadata and fails if locked URLs or SHA-256s differ.

- `script/validate-locks`
  - Top-level fast lock gate for CI.
  - Runs Rust, update-tool, release-tool, Cargo/vendor, GitHub Actions SHA, and workflow image digest checks.
  - Accepts exactly two Action-tree states: source state with both `action/bin/fence` and `action/bundle-manifest.json` absent, or distribution state with both present and passing offline bundle validation. A half-present bundle always fails.
  - CI should run `script/validate-locks --ci` immediately after checkout.

- `script/install-zig`
  - Offline-only retained cross-build-tool installer.
  - Selects the host Zig tarball from `vendor/release-tools/manifest.toml`.
  - Verifies SHA-256 before extracting Zig under `${RUNNER_TEMP}`.
  - Verifies and expands committed `cargo-zigbuild` source/vendor archives under `${RUNNER_TEMP}`.
  - Installs `cargo-zigbuild` from expanded source and vendored dependencies with `cargo install --path --locked --offline`.
  - Must fail if installed versions do not match pinned version files.
  - Must not call `curl`, `rustup target add`, `cargo install --version`, or unset offline environment variables.

- `script/vendor-release-tools`
  - Online-only retained cross-build-tool refresh path.
  - Reads upstream release-tool URLs and checksums from `.cargo/tooling/release-tools.lock.toml`.
  - Fetches locked Zig host archives and the locked `cargo-zigbuild` crate.
  - Generates/preserves the `cargo-zigbuild` lockfile, commits a standalone reviewable lockfile copy, vendors its transitive crates, writes deterministic source/vendor `.tar.gz` archives, and writes `vendor/release-tools/manifest.toml`.
  - Must be run intentionally and reviewed like any other supply-chain update.

- `script/validate-release-tools`
  - Offline validation for committed retained cross-build-tool artifacts.
  - Verifies lockfile and manifest version consistency, lockfile/manifest agreement, artifact existence, SHA-256 checksums, archive path safety, standalone lockfile consistency, `cargo-zigbuild` source/lock/vendor archive state, and release workflow/install-script network guardrails.
  - Must fail if release-tool scripts contain embedded SHA-256 literals; expected upstream hashes belong in `.cargo/tooling/release-tools.lock.toml`.
  - Must fail if the release workflow exposes a manual `workflow_dispatch` trigger.

- `script/vendor-test-tools`
  - Online-only test-tool refresh path.
  - Reads upstream `cargo-llvm-cov` artifact and Apache-2.0/MIT license URLs and checksums from `.cargo/tooling/test-tools.lock.toml`.
  - Fetches locked Linux and macOS `cargo-llvm-cov` archives plus version-matched `LICENSE-APACHE` and `LICENSE-MIT` texts, then writes `vendor/test-tools/manifest.toml`.
  - Must be run intentionally and reviewed like any other supply-chain update.

- `script/validate-test-tools`
  - Offline validation for committed test-tool artifacts.
  - Verifies version-file, lockfile, and manifest consistency, artifact and retained-license existence, SHA-256 checksums, archive path safety, expected license names and paths, and workflow/install-script guardrails.
  - Must fail if `script/test` enables unstable branch coverage.
  - Must fail if test-tool scripts contain embedded SHA-256 literals; expected upstream hashes belong in `.cargo/tooling/test-tools.lock.toml`.

- `script/install-test-tools`
  - Offline-only coverage-tool installer.
  - Selects the host `cargo-llvm-cov` tarball from `vendor/test-tools/manifest.toml`.
  - Verifies SHA-256 before extracting under `${RUNNER_TEMP}`.
  - Installs `cargo-llvm-cov` under `${RUNNER_TEMP}` and verifies the exact pinned version.
  - Must not call `curl`, `cargo install --version`, or unset offline environment variables.

- `script/verify-release-toolchain`
  - Offline verification for jobs that install retained cross-build tools.
  - Confirms Rust, Zig, `cargo-zigbuild`, and optional `VERIFY_RUST_TARGETS`.
  - Use this after `script/install-zig` in the cross-build-tool smoke path or a future reviewed cross-target job.

## Dependency Policy

- Direct dependencies in `Cargo.toml` must be exact-pinned.
- Do not run `cargo add`, `cargo update`, `cargo vendor`, or `cargo install` manually as a tracked application workflow replacement. Use or update `script/update`.
- Do not edit vendored crates by hand.
- Do not add git dependencies unless the change is explicitly justified and pinned to an immutable revision.
- Do not add path dependencies unless Fence intentionally becomes a workspace.
- `vendor/cache` should be generated by Cargo, not manually curated.
- `.cargo/tooling/rust-toolchain.lock.toml` is the human-reviewed lock for upstream Rust distribution URLs and checksums.
- `.cargo/tooling/update-tools.lock.toml` is the human-reviewed lock for online update-path Cargo tool crate URLs, crate checksums, and packaged `Cargo.lock` checksums.
- `.cargo/tooling/release-tools.lock.toml` is the human-reviewed lock for upstream release-tool URLs and checksums.
- `.cargo/tooling/test-tools.lock.toml` is the human-reviewed lock for upstream test-tool artifact and license URLs and checksums.
- `vendor/release-tools` should be generated by `script/vendor-release-tools`, not manually curated. Review release-tool updates by checking pinned versions, upstream URLs, `.cargo/tooling/release-tools.lock.toml`, generated manifest checksums, archive regeneration behavior, and install/validation scripts; do not treat archived third-party tool contents as first-party Fence code.
- `vendor/test-tools` should be generated by `script/vendor-test-tools`, not manually curated. Review test-tool updates by checking pinned versions, upstream URLs, `.cargo/tooling/test-tools.lock.toml`, generated manifest checksums, retained upstream license texts, and install/validation scripts; do not treat archived third-party tool contents as first-party Fence code.
- New dependency governance tools must be pinned and either preinstalled for offline paths or limited to `script/update`.
- Fence uses exact-pinned, Linux-target-only `netlink-sys` for the privileged NFLOG socket boundary. Keep its default features disabled. Fence owns a narrow safe-Rust serializer for the three fixed NFLOG configuration messages and a bounded local parser because Linux netlink has no macOS equivalent.
- Fence uses exact-pinned, Linux-target-only `libc` constants for `O_NOFOLLOW`, `O_CLOEXEC`, and the NFLOG UAPI contract. Fence code still forbids first-party `unsafe_code`.
- The online dependency refresh path treats audit warnings as failures and applies unmaintained and unsound advisory policy across the full transitive graph.
- `cargo-vet`, SBOM generation, and auditable binaries are intended staged follow-ups. Do not quietly add online release downloads for those tools.

## Version Files

Keep these aligned:

- `rust-toolchain.toml`: exact Rust toolchain and components.
- `.rust-version`: same Rust version as `rust-toolchain.toml`.
- `Cargo.toml` `rust-version`: same enforced Rust version unless the repo intentionally adopts a separate MSRV policy with CI coverage.
- `.cargo/tooling/rust-toolchain.lock.toml`: upstream Rust distribution URL and checksum lock.
- `.cargo/tooling/zig-version`: Zig version retained for prepared future cross-target builds.
- `.cargo/tooling/cargo-zigbuild-version`: `cargo-zigbuild` version retained for prepared future cross-target builds.
- `.cargo/tooling/cargo-llvm-cov-version`: `cargo-llvm-cov` version required for coverage jobs.
- `.cargo/tooling/cargo-audit-version`: online update path `cargo-audit` version.
- `.cargo/tooling/cargo-deny-version`: online update path `cargo-deny` version.
- `.cargo/tooling/update-tools.lock.toml`: upstream update-tool crate URL, crate checksum, and packaged `Cargo.lock` checksum lock.
- `.cargo/tooling/release-tools.lock.toml`: upstream release-tool URL and checksum lock.
- `.cargo/tooling/test-tools.lock.toml`: upstream test-tool URL and checksum lock.
- `vendor/release-tools/manifest.toml`: committed release-tool artifact inventory and checksums.
- `vendor/test-tools/manifest.toml`: committed test-tool artifact inventory and checksums.

If any version file changes, update docs and verify the corresponding script behavior.

## CI Expectations

- The protected source-check set is exactly `lint`, `test`, `build`, `acceptance`, `action acceptance`, and `integration`. The four non-destructive workflows should each expose one same-named required job on fixed `ubuntu-24.04`.
- The `lint` job should validate locks, prepare Rust through the checksum-gated repository path, bootstrap offline inputs, and run `script/lint`.
- The `test` job should validate locks, prepare Rust through the checksum-gated repository path, install committed coverage tooling, bootstrap offline inputs, and run the complete all-features test suite through `script/test --coverage`.
- The `build` job should validate locks, prepare Rust through the checksum-gated repository path, bootstrap offline inputs, and prove the native Linux x64 GNU release build.
- The `acceptance` job should validate locks, prepare Rust, bootstrap offline inputs, install and verify the committed Zig/`cargo-zigbuild` tools, build one Linux x64 GNU package, verify its checksum, and invoke `script/test-package-smoke`. Retained-tool verification remains preparation for future investigation, not a supported cross-platform artifact claim.
- The four non-destructive workflows should cancel stale pull-request runs but retain every `main` push by using pull-request-number-or-commit-SHA concurrency keys.
- The `action acceptance` workflow should expose reusable execution for an explicit full Action SHA. Pull requests and ordinary `main` validation must build one source artifact and assemble and validate an ephemeral production-shaped candidate. Same-repository pull requests and `main` exercise that same bundle on `ubuntu-24.04`, `ubuntu-26.04`, and `ubuntu-latest` without committing it. Run the three quiet finalization replicas on fixed `ubuntu-24.04`. Release validation must check out exact distribution commit `D`, validate its committed schema-`4` bundle, and invoke the root wrapper through `uses: ./`. Across zero-input standard, broad-domain opt-out, degraded wildcard-Docker, nested-layout audit, setup-rejection, tamper, and three quiet-finalization cases, the workflow must prove every supported mode, registered-path ancestor rename denial, and post-ready critical-drift failure propagation without restore. Preserve the stable `action acceptance` aggregate name and fold the read-only downloadable-log verifier into that fail-closed aggregate.
- Retain the assembled source-candidate artifact for 30 days so an older failed-job rerun can reuse its exact verified bundle. Keep the small artifact-compatibility fixture at one day; do not change release-artifact retention or provenance checks.
- The optional `nightly` workflow also tests the exact `main` commit daily and by manual dispatch. It builds on `ubuntu-24.04` and runs the full Action suite, including three quiet finalization replicas, on `ubuntu-latest`.
- Keep the [released-Action canary](docs/v0.md#ci-and-release-contract) read-only. Test the published pin as a consumer's first step; keep that pin out of the release-candidate gate.
- Fence provides no pre-merge macOS validation assurance. macOS remains outside the protected runtime boundary; adding it requires an explicit implementation, test strategy, and public support decision.
- The `integration` workflow runs privileged scenarios on `ubuntu-24.04`. ACL rejection, pre-readiness rollback, local-control drift, and worker failure also run on `ubuntu-26.04` and `ubuntu-latest`. A lightweight `preflight` job must validate repository locks before any privileged matrix launches, while every destructive leaf must retain its own preparation, hosted-runner observation, classification, and authorization. Keep ACL rejection, local-control rejection, audit, rollback, degraded, and standard lockdown cases isolated on disposable runners; run namespace-contained `script/test-privileged` immediately before terminal standard lockdown in that standard matrix leg so the proof executes in the initial parallel fan-out; retain healthy and failure selected-profile scenarios, every production-shaped protected-run case, three first-connect replicas, and three quiet-finalization replicas. Fold the read-only protected-finalization log verifier into the fail-closed stable `integration` aggregate. Keep integration concurrency commit-scoped because a stranded host-block job may be unable to receive cancellation.
- `acceptance` and `integration` must remain separate evidence boundaries: the former exercises the packaged direct-invocation trusted-launcher boundary without mutation, while the latter observes the hosted shape, proves privileged kernel/network and transient-service behavior, and launches disposable production-shaped standard block, degraded block, and audit observation services.
- Hosted validation should rely on offline defaults from `script/env` after explicit preparation completes.
- Do not add Rust toolchain setup actions to hosted validation workflows; use `script/prepare-rust` so the preparation path stays explicit, checksum-gated, and repo-owned.
- The supported agent release build job should run on `ubuntu-24.04`, run `script/validate-locks --ci`, then `script/prepare-rust`, then `script/bootstrap`, then `script/build --release --targets "x86_64-unknown-linux-gnu"`.
- Supported v0 agent releases must contain no macOS or ARM agent artifact. A future cross-target release must be explicitly designed, documented, tested, and must fail if its required prepared tools or Rust targets are missing.
- Release publication should use a protected `release` environment restricted to protected `main` with no required reviewer; the reviewed version PR merge is the sole human authorization.
- Final release assets should be re-downloaded from GitHub Releases, checksum-verified, and attestation-verified.
- Job permissions should be least-privilege. Keep top-level workflow permissions empty where practical.
- Only the separate [release-canary reporter](docs/development.md#when-the-release-canary-fails) may write compatibility issues. It records trusted scheduled first attempts, publishes bounded diagnostics rather than raw logs, and never declares recovery from a later green run.
- It is acceptable for publish/sign/verify jobs to use GitHub API access. Do not claim those jobs are zero-network.
- Be explicit about CI time tradeoffs. Building `cargo-zigbuild` from committed source on PR runners is slower than downloading a binary or using a runner image, but it removes release-time crates.io/tool availability from the build path.

## Release Expectations

- `Cargo.toml` `version` is the release trigger.
- Merging one reviewed change plus version-bump PR to `main` creates the `vX.Y.Z` release through CI without a second bundle PR or separate approval.
- The release workflow is intentionally not manually dispatchable.
- Keep one repository-wide release concurrency group with `queue: max` and cancellation disabled so pending version releases are retained and processed serially instead of replacing one another.
- Do not create or push release tags manually unless the workflow is intentionally being recovered.
- The release workflow must wait for all required checks on source commit `M`, build the Linux x64 artifact exactly once, create and verify signed child distribution commit `D`, run complete Action acceptance and the block and audit drift canaries on all three Ubuntu labels against `D`, attest the final asset set against `M`, then publish one complete immutable release whose tag targets `D`.
- Protected release publication includes the Linux x64 binary, tarball, checksums, `action-release.json`, and artifact attestations; the narrow four-command agent CLI does not publish generated completion or man-page artifacts.
- Publication and reruns are fail-closed and idempotent: matching candidate/tag/release state may be reused only after complete re-verification, conflicting state is rejected, and no consumer SHA is emitted before final published-state verification succeeds. Publication, post-publication verification, cleanup, and final reporting must use release-state outputs produced in the same `github.run_attempt`; a partial “re-run failed jobs” attempt fails closed and instructs the operator to re-run all jobs so classification cannot be bypassed.
- Delete a temporary `release-candidate/vX.Y.Z` branch only through a server-side Git lease that still expects the source `M` after interrupted branch setup or the distribution `D` after candidate validation; never force-move or unconditionally delete an unexpected ref. After successful final verification, create a matching temporary `release-verified/vX.Y.Z` ref at `D` before deleting the candidate, then lease-delete the verification ref before emitting the consumer SHA. This marker and the exact prior `verify-release` job result make interrupted cleanup or marker creation resumable. If immutable publication occurs but its first final verification does not succeed, retain the candidate at `D` without a successful verification result as the durable withdrawal state so reruns reject the version and require a corrected new release. A matching interrupted draft may be removed and recreated only after its target, notes, channel, bot author, and every uploaded asset identity agree with the prepared release.
- Release timestamps should come from `SOURCE_DATE_EPOCH`, normally the commit timestamp.
- The first protected agent release artifact is `x86_64-unknown-linux-gnu` only and is supported only on the tested GitHub-hosted `ubuntu-24.04` x64 target.

## Rust Code Standards

- Keep `#![forbid(unsafe_code)]` in first-party crates.
- Prefer small modules and minimal public API.
- Avoid build scripts unless they are essential and reviewed as part of the supply-chain surface.
- Treat clippy warnings as errors.
- Keep example code simple, but avoid teaching unsafe or surprising production patterns.
- Preserve public API stability unless the task explicitly calls for a breaking Fence change.
- If changing CLI output or release archive layout, update README examples.
- Keep unsupported `run` modes fail-closed. Production readiness may be emitted only by reviewed trusted-launcher lifecycles after their mode-specific controls or observation state verify.
- Keep the root `action.yml` wrapper thin: it must use dependency-free TypeScript executed by Node 24 built-in type stripping, use Node standard-library modules only, use the committed attested Linux binary, delegate policy semantics to the agent, use immutable external references in documentation, and avoid runtime agent downloads, policy fetches, service stop operations, or access restoration.

## Testing Standards

Tests are a design requirement for Fence.

- Treat `script/test` as the primary test entrypoint. Do not ask maintainers or future agents to remember ad hoc Cargo command sequences.
- Prefer Rust-native, stdlib-first tests: `#[cfg(test)]`, `#[test]`, `assert_eq!`, `assert!`, `matches!`, `Result`-returning tests when useful, and explicit fixtures.
- Keep unit tests next to the implementation they exercise so they can test private helpers without widening the public API.
- Put integration tests under `tests/` when validating public APIs, binary behavior, CLI output, filesystem boundaries, process exit status, or downstream-consumer workflows.
- For the CLI binary, use Cargo's `CARGO_BIN_EXE_<name>` integration-test environment instead of shelling through a hard-coded `target/` path.
- Every behavior change must add or update tests before relying on `script/lint` or `script/build`.
- Keep tests fast, deterministic, parallel-safe, and offline. Avoid sleeps, real network calls, wall-clock dependence, and machine-specific paths.
- Prefer small pure functions and narrow IO boundaries so important behavior can be unit tested without process, filesystem, or network setup.
- Use integration tests for IO and process behavior, but do not substitute a few broad end-to-end tests for meaningful unit coverage.
- The default first-party target is 100% line, function, and region coverage through `script/test --coverage`.
- Document explicit coverage exceptions in the change that introduces them. Acceptable exceptions are narrow: unreachable defensive code, platform-specific code not runnable on the current CI host, generated code, or behavior proven by a separate higher-fidelity test harness.
- `src/attribution.rs`, `src/dns_mediator.rs`, `src/lifecycle.rs`, `src/local_control.rs`, `src/trusted_executable.rs`, `src/lockdown.rs`, `src/lockdown/quiet_test.rs`, `src/lockdown/socket_probe.rs`, `src/nft_backend.rs`, `src/nflog.rs`, and `src/runtime.rs` are explicit privileged-boundary exceptions. Their bounded `/proc` inspection, DNS-routing, trusted-descriptor execution, host-lockdown, kernel-state, netlink-socket, no-follow root-file, and transient-service execution paths are validated by hosted privileged evidence, while deterministic model, bounding, path-safety, scheduling, and prefix-to-metadata logic retain ordinary unit tests.
- Do not enable branch coverage with `cargo-llvm-cov` until that support is stable. Region coverage is the stable high-granularity gate for now.
- Do not add `cargo-tarpaulin` or another coverage tool just because it is locally installed; `cargo-llvm-cov` is the repo-owned coverage path.

## Documentation Requirements

Update docs in the same PR when changing:

- Script behavior or script arguments.
- Hermetic/offline guarantees.
- Dependency update process.
- Toolchain/version files.
- Test tooling, test strategy, or coverage guarantees.
- Release artifact layout or release verification.
- GitHub Actions permissions or release environment assumptions.
- Public Fence expectations for users and contributors.
- The Action, agent, trusted-launcher, policy, lockdown, resident-verification,
  report, or post-hook flow. Keep the Mermaid diagram in the `README.md`
  `How It Works` section aligned with the current user-facing lifecycle.

`README.md` is for users of Fence. `docs/v0.md` is the normative behavior and schema specification. `docs/threat-model.md` is the security-claim and residual-risk source and must change with any material trust-boundary change. `docs/security-review.md` records focused review findings, while `docs/history.md` contains non-normative implementation chronology. `AGENTS.md` is for maintainers and coding agents. `SECURITY.md` is for security policy and vulnerability reporting. `docs/repository-settings.md` is for settings that cannot be fully represented in tracked files.

## Validation Checklist

Use the smallest validation set that proves the change:

- Script/workflow/doc changes: `git diff --check`.
- Packaged Linux public-contract changes: build the Linux x64 artifact on `ubuntu-24.04`, verify its checksum, then run `script/test-package-smoke <artifact>`.
- Action-wrapper changes: run `script/validate-action-bundle` and `script/test-action-wrapper`, then rely on the disposable hosted `action acceptance` workflow for `uses: ./` lifecycle proof plus setup-failure and post-ready tamper evidence.
- Rust behavior changes: `script/bootstrap`, `script/test`, `script/lint`, and `script/build`.
- Coverage changes: `script/install-test-tools`, then `script/test --coverage`. Do not add a static coverage badge unless CI enforces and publishes the measured result.
- Dependency updates: `script/update`, then inspect `Cargo.lock` and `vendor/cache`, then rerun offline validation.
- Lock surface changes: run `script/validate-locks --ci`.
- Rust toolchain updates: run `script/vendor-rust`, inspect `.cargo/tooling/rust-toolchain.lock.toml`, then run `script/validate-rust-toolchain --ci` and `script/prepare-rust` on a supported host.
- Update-tool changes: run `script/vendor-update-tools`, inspect `.cargo/tooling/update-tools.lock.toml`, then run `script/validate-update-tools --ci`.
- Retained cross-build-tool updates: inspect `.cargo/tooling/release-tools.lock.toml`, run `script/vendor-release-tools`, then inspect `vendor/release-tools`, run `script/validate-release-tools`, and run `script/install-zig` on a supported host.
- Test-tool updates: inspect `.cargo/tooling/test-tools.lock.toml`, run `script/vendor-test-tools`, then inspect `vendor/test-tools`, run `script/validate-test-tools`, and run `script/install-test-tools` on a supported host.
- Release workflow changes: inspect YAML carefully and ensure release jobs still verify published release assets.

If local validation is blocked by missing tools or a local toolchain issue, report the exact blocker instead of implying the repo passed.
