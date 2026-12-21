# Local Development 🛠️

Prepare the toolchain once. The checked-in Rust dependencies let you build, test and lint offline.

> [!WARNING]
> Run lockdown, live probes and other host-changing tests only on disposable GitHub-hosted Linux x64 runners. They can remove access and leave DNS, firewall or service changes in place until teardown.

## Get Started

If you need the pinned toolchain, run [`script/prepare-rust`](../script/prepare-rust) with network access. It verifies the selected downloads against the [Rust lock](../.cargo/tooling/rust-toolchain.lock.toml) before replacing the matching local toolchain.

Run the remaining steps offline.

```console
script/bootstrap
script/test
script/lint
script/build
```

The hosted service checks in `src/local_control/hosted_pair.rs`, its `guard.rs` and `relay.rs` modules and `src/local_control/hosted_udp.rs` require a live system manager, privileged socket and firewall queries, and host mount privileges. Like `src/local_control.rs`, these files are excluded from the percentage gate in `script/test`. Their unit tests still run. The rollback jobs exercise existing and late listeners in a private network namespace. Test the default Action with no inputs and with only `mode: audit` on fresh Azure Ubuntu 24.04 and 26.04 runners. Check for `hosted_egress_active=true` and successful resident checks in each job. An inactive pair only exercises the ordinary path. A stable, bounded CI observation that lacks ownership only for the reviewed hosted service groups may proceed to native verification if the bundle advertises that capability. Keep the observation incomplete and require active Azure isolation in the Action report. Standalone lockdown and selected-profile tests use the same guard setup, challenges and pre-readiness cleanup as production.

The additional Unix service checks in `src/local_control/additional.rs` need live process descriptors and kernel socket diagnostics. They use the same coverage exclusion as `src/local_control.rs`. The portable eligibility rules stay in the percentage gate. On disposable hosted runners, `script/test-unix-isolation` verifies actual connections through two names for a synthetic service before and after activation. The rollback fixture also checks tampering and restoration. Never connect to an unfamiliar host service to test these rules.

The resident checks in `src/dns_mediator/verification.rs` use the same privileged host state as `src/dns_mediator.rs`. Both files have unit tests and are excluded from the percentage gate. On a disposable runner, `script/test-socket-pressure` checks that concurrent application lookups reach Fence and succeed while the agent verifies the host under CPU pressure. On disposable hosted runners, `script/test-compose` verifies Docker denial in standard block. In audit and `unsafe_preserve`, it builds local scratch images and verifies loopback publications and teardown across resident checks.

## Update Dependencies

Use the online refresh script for the input you are changing. Review the [tool locks](../.cargo/tooling), upstream sources, checksums and retained licenses before accepting new inputs. Never hand-edit vendored files or add network installers to builds or tests.

| Input | Online refresh | Review and verification |
| --- | --- | --- |
| Cargo dependencies | [`script/update`](../script/update) | Only this script may move the offline Cargo configuration aside. Check the audit and deny results, review `Cargo.lock` and `vendor/cache` together, then repeat the offline steps above. |
| Rust toolchain | [`script/vendor-rust`](../script/vendor-rust) | Check the selected hosts, targets and components. Run `script/validate-rust-toolchain --ci` before `script/prepare-rust`. Never commit Rust distribution archives. |
| Dependency audit tools | [`script/vendor-update-tools`](../script/vendor-update-tools) | Verify the upstream crates and their packaged lockfiles with `script/validate-update-tools --ci`. |
| Release tools | [`script/vendor-release-tools`](../script/vendor-release-tools) | Check the retained manifest with `script/validate-release-tools`. Run `script/install-zig` and `script/verify-release-toolchain` on the packaging host. |
| Coverage tools | [`script/vendor-test-tools`](../script/vendor-test-tools) | Run `script/validate-test-tools`, then `script/install-test-tools` and `script/test --coverage` on a supported host. |

Run [`script/validate-locks`](../script/validate-locks) offline to check consistency across the repository. Add `--ci` for online Rust and audit tool verification.

## Build The GitHub Action

On source-only `main`, run `script/validate-action-bundle --allow-source` and `script/test-action-wrapper`. Keep generated files out of the source tree.

Use [`script/assemble-action-bundle`](../script/assemble-action-bundle) with the existing agent artifact, version, source commit and an absolute output path under `target/`, `RUNNER_TEMP` or `TMPDIR`. From the checkout, run `script/validate-action-bundle --root <candidate-root>` without `--allow-source`. Both bundle scripts work offline.

## When The Release Canary Fails

Keep the [canary](../.github/workflows/action-drift-canary.yml) read-only. The separate [reporter](../.github/workflows/release-canary-report.yml) opens a compatibility issue when the first attempt of a scheduled run on `main` fails. It reports only bounded diagnostics.

On the first failure, check the report. Aim to give people a useful update the same working day, even if it's just "no safe workaround yet." Describe the failure without assuming every runner is affected. Report a possible security bypass [privately](../SECURITY.md).

Keep the issue open until we can explain the first failure. For a Fence fix, reproduce the runner condition, show that a safe variation works and an unsafe one is still rejected, then record the [verified release pin](release-provenance.md#pin-the-published-action). A green run elsewhere isn't that evidence, and publishing a fix doesn't update anyone's pin.

If reporting failed, rerun `release canary report` to recover the original result. If only the evidence was missing, record what happened and how you verified it. No release is needed.

After a month, count every scheduled first attempt, including refusals and missing results. Compare when we first saw the failure, when we gave useful guidance, and when a verified pin was available. Record downstream recovery only if someone volunteers it. These checks don't measure customer availability.

## Temporary Files

Local builds and tool preparation use `target/tmp` unless `TMPDIR` or `RUNNER_TEMP` is already set.

See [choosing validation](../AGENTS.md#choosing-validation) for checks by change type and the [offline build contract](v0.md#hermetic-repository-contract) for the full requirements.
