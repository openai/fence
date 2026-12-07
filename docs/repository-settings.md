# Required Repository Settings

Some security controls live in GitHub settings instead of repository files. Configure the following settings for this repository.

## Branch Protection For `main`

- Require a pull request before merging.
- Require CODEOWNER review.
- Require status checks before merge:
  - `lint`
  - `test`
  - `build`
  - `acceptance`
  - `action acceptance`
  - `integration`
- Require branches to be up to date before merging when that matches the repository's merge policy.
- Block force-pushes.
- Block branch deletion.
- Restrict who can dismiss reviews.

## Actions

- Set default `GITHUB_TOKEN` permissions to read-only.
- Require approval for first-time contributor workflows.
- Keep GitHub Actions pinned to full commit SHAs.
- Do not allow untrusted pull request workflows to receive write tokens.
- Fence has no pre-merge macOS validation assurance. Do not claim macOS protection without a separate implementation, tests, and support decision.
- Use GitHub-hosted Ubuntu x64 runners for protected packaging and releases. Publish only the `x86_64-unknown-linux-gnu` agent until another target is implemented and tested. Verifying cross-build tools does not establish platform support.
- Follow the [CI and release contract](v0.md#ci-and-release-contract) for required jobs and the [Action acceptance rules](v0.md#bundled-action-acceptance-tests) for fork restrictions. Keep [nightly acceptance](../.github/workflows/action-acceptance-ubuntu-latest.yml) and the read-only [drift canary](../.github/workflows/action-drift-canary.yml) separate from required PR checks. Only the [canary reporter](../.github/workflows/release-canary-report.yml) needs issue write access for compatibility reports.
- Apply egress blocking to build, test, and package jobs only after checkout and only when the compatibility profile supports it. Release publishing, signing, and verification still need the GitHub network.

## CODEOWNERS

Require review from the owners in [CODEOWNERS](../.github/CODEOWNERS). Update that file when adding or moving sensitive paths, including the rules that protect ownership and release automation.

## Releases

- Restrict the `release` environment to protected `main` with no extra reviewer. Merging a reviewed behavior change with its version bump authorizes publication. Do not enable manual release dispatch.
- Enable immutable releases. Keep `main` source-only. The [release workflow](../.github/workflows/release.yml) must validate the signed source and the exact distribution before publishing. Use the repository's verified toolchain preparation without additional online installers.
- Grant `contents: write` only to jobs that create the distribution commit, clean up temporary refs, or publish the release. Grant `id-token: write` and `attestations: write` only to the attestation job. Keep every other release job read-only and do not persist checkout credentials.
- Follow the [release gate](v0.md#release-gate) for publication and recovery. Keep the release marked unverified until the published assets and provenance pass verification and temporary refs are cleared. Only then advertise the [consumer pin](release-provenance.md#pin-the-published-action).
- On interruption, verify all existing state before rerunning **all jobs**. Stop on conflicts or API errors. Delete temporary branches only with a server-side lease. If the first verification fails after immutable publication, preserve the candidate as the withdrawal record and never reuse that version.
- Releases through `v0.6.3` retain their historical source-commit tag semantics. Do not rewrite old tags or consumer pins.

## Dependabot

Keep [update checks](../.github/dependabot.yml) aligned with the [dependency update procedure](development.md#update-dependencies). Finish Rust toolchain updates by regenerating the distribution lock. Enable Cargo version update PRs only when automation also regenerates `Cargo.lock` and `vendor/cache` together.
