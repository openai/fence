# Security Policy

## Supported Versions

Security fixes land on `main` and in the latest stable release.

Fence supports only GitHub-hosted Ubuntu x64 jobs that meet the [runner requirements](docs/security.md#supported-runners). Self-hosted runners and container jobs are unsupported.

Audit mode observes network activity without blocking it. `container_policy: unsafe_preserve` leaves Docker and containerd available, which weakens runner isolation.

See the [security guide](docs/security.md), [v0 specification](docs/v0.md), and [threat model](docs/threat-model.md) for the full security model.

## Reporting A Vulnerability

Report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/openai/fence/security/advisories/new). If it is unavailable, contact the repository maintainer directly.

> [!IMPORTANT]
> Do not open a public issue containing exploit details for an unresolved vulnerability.

## Dependency Policy

Pin direct Cargo dependencies to exact versions and commit `Cargo.lock` with `vendor/cache`. Use the [dependency update procedure](docs/development.md#update-dependencies) for changes to dependencies, toolchains and build tools.

## Offline Development

Routine builds and tests must run offline after [toolchain preparation](docs/development.md#get-started).

GitHub-hosted jobs are not completely air-gapped. Checkout, runner setup, artifact uploads, releases, and attestation verification still use GitHub's network services.

## Verify Release Artifacts

Verify a published release with its checksums and attestations:

```console
shasum -a 256 -c checksums.txt

gh attestation verify <artifact> \
  --repo openai/fence \
  --signer-workflow openai/fence/.github/workflows/release.yml
```

On Linux, use `sha256sum -c checksums.txt` if `shasum` is unavailable.

Releases through `v0.8.3` predate the repository transfer. Verify them against the repository and signer in their original attestations.

See [release provenance](docs/release-provenance.md) for the source commit, distribution commit, and published Action pin.
