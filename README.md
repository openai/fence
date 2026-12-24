# Fence 🛡️

[![lint](https://github.com/openai/fence/actions/workflows/lint.yml/badge.svg)](https://github.com/openai/fence/actions/workflows/lint.yml)
[![test](https://github.com/openai/fence/actions/workflows/test.yml/badge.svg)](https://github.com/openai/fence/actions/workflows/test.yml)
[![build](https://github.com/openai/fence/actions/workflows/build.yml/badge.svg)](https://github.com/openai/fence/actions/workflows/build.yml)
[![acceptance](https://github.com/openai/fence/actions/workflows/acceptance.yml/badge.svg)](https://github.com/openai/fence/actions/workflows/acceptance.yml)
[![action acceptance](https://github.com/openai/fence/actions/workflows/action-acceptance.yml/badge.svg)](https://github.com/openai/fence/actions/workflows/action-acceptance.yml)
[![released action canaries](https://github.com/openai/fence/actions/workflows/action-drift-canary.yml/badge.svg?branch=main&event=schedule)](https://github.com/openai/fence/actions/workflows/action-drift-canary.yml?query=branch%3Amain+event%3Aschedule)
[![main / ubuntu-latest](https://github.com/openai/fence/actions/workflows/action-acceptance-ubuntu-latest.yml/badge.svg?branch=main&event=schedule)](https://github.com/openai/fence/actions/workflows/action-acceptance-ubuntu-latest.yml?query=branch%3Amain+event%3Aschedule)
[![integration](https://github.com/openai/fence/actions/workflows/integration.yml/badge.svg)](https://github.com/openai/fence/actions/workflows/integration.yml)

A GitHub Action for egress filtering and runner lockdown.

![Fence](./docs/assets/fence.png)

## Quick Start ⚡

Add Fence as the first step in a GitHub-hosted Linux job:

```yaml
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: openai/fence@<commit-sha> # pin@vX.Y.Z
      - uses: actions/checkout@<checkout-commit-sha>
      - run: script/test
```

Copy the full commit SHA and version comment from the [latest verified release](https://github.com/openai/fence/releases/latest). Fence supports GitHub-hosted x64 runners on `ubuntu-24.04`, `ubuntu-26.04`, or `ubuntu-latest`. The scheduled canaries run the published pin before checkout in block and audit on all three labels. If Fence stops working on an unchanged workflow, check [current and resolved runner compatibility issues](https://github.com/openai/fence/issues?q=is%3Aissue+in%3Atitle+%22Release+canary%22).

By default, Fence:

- Blocks outbound connections unless the hosted runner needs them or you allow them.
- Turns off passwordless `sudo`.
- Turns off Docker and container access.
- Reports network activity in the job summary and logs.

See [Getting started](docs/getting-started.md) for a complete example.

## Allow A Destination 📝

Add destinations your workflow needs to the `allowlist`:

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
  with:
    allowlist: |
      api.example.com
      registry.example.com:8443
      udp://dns.example.com:53
      ip 192.0.2.10 tcp 443
      cidr 192.0.2.0/24 udp 123
```

Bare hostnames default to TCP port `443`. Fence also supports IPv6, custom ports, TCP, UDP, CIDR ranges, and one- or two-level hostname wildcards. An allowlist can contain up to 64 unique entries.

Allowlist the hostname, not every IP address it might use. In block mode, Fence refreshes exact hostnames in the background, verifies the firewall rules before returning a new address, and can shorten DNS cache lifetimes to match. If the policy fills up, Fence refuses new addresses and still removes expired ones.

See [allowlist syntax](docs/allowlist.md) for all supported formats.

## Try Audit Mode 🔍

Not sure what your workflow needs? Start with audit mode:

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
  with:
    mode: audit
```

Audit mode shows what Fence would block while leaving network, `sudo`, and Docker access available. For example, if DNS requests exceed the user wildcard hostname limit, audit forwards them and reports what block mode would deny. It may still restore root ownership of `/etc` and `/usr`. Use the job summary to build your allowlist, then switch back to block mode.

## GitHub Artifacts And Pages 📦

Artifact uploads, GitHub Pages, and caches sometimes need access to storage endpoints used by GitHub Actions:

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
  with:
    allow_github_artifacts: true
```

> [!IMPORTANT]
> This setting gives the job another way to send data off the runner. It is off by default; turn it on only when the job needs artifacts, Pages, or caches.

When Fence needs to verify which process requested a storage endpoint, it asks the host resolver to retry over TCP. DNS clients that only support UDP can't resolve those names in block mode.

## Hosted Networking

On Azure Ubuntu 24.04 and 26.04, Fence automatically checks for the [hosted proxy and DNS resolver](docs/security.md#hosted-networking). When both are present, Fence protects the original startup files as well as the paths used to open them. An independent log can grow during setup and later checks if its previous contents still match. When Docker access is preserved, Fence allows unrelated Docker network mounts outside the protected directories. Block mode drops traffic to and from the two services. Audit mode counts it. No extra input is needed.

> [!WARNING]
> If only one service is present or Fence can't verify isolation, setup fails. With both services present, block mode also drops new loopback TCP connections and UDP packets when it can't identify the receiver. A closed port can time out instead of immediately refusing the connection.

Fence checks for a late proxy during startup. If it can't verify the listener in time, setup fails. The [hosted diagnostics](docs/troubleshooting.md#incomplete-socket-inventory) describe what Fence could verify.

On Ubuntu 24.04 and 26.04, a new local service can pass startup if Fence can [verify its Unix socket](docs/v0.md#additional-unix-services). Block mode denies runner access to that socket. Audit mode warns once and leaves access unchanged. A missing owner, a new owner on a protected socket or a later change still fails the job. See [socket diagnostics](docs/troubleshooting.md#incomplete-socket-inventory) to identify the failed check without exposing runner details.

## Docker 🐳

Fence disables Docker by default. If your job needs containers, you can keep it available:

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
  with:
    container_policy: unsafe_preserve
```

> [!WARNING]
> Keeping Docker gives up containment. Later steps can use Docker to gain root access and bypass Fence's network rules.

## How It Works 🔧

Run Fence once per job, before checkout and before starting containers. Both block and audit reject running Docker workloads during setup. In block mode Fence verifies that the firewall and requested restrictions are active before reporting ready. Fence continues checking them throughout the [job lifecycle](docs/how-it-works.md#job-lifecycle) and never undoes lockdown after readiness. Leave the runner's `noexec` mount restrictions in place.

Start containers after Fence is ready. In block mode with `container_policy: unsafe_preserve`, publish TCP ports on loopback only, for example `127.0.0.1:8080:8080`. Allow the container's destination IP and TCP port separately so Docker can forward the connection. Audit also supports wildcard bindings. Fence [verifies each published port](docs/v0.md#container-lockdown) separately from host services. Standard block still disables Docker.

Fence keeps serving DNS while it checks the runner. In block mode, it still verifies the firewall rules for each allowed address before returning it to the job.

If [setup fails](docs/troubleshooting.md#fence-fails-to-start), start with that error even if the post hook also fails. For local service errors, check [socket verification](docs/troubleshooting.md#socket-verification) and [incomplete socket inventory](docs/troubleshooting.md#incomplete-socket-inventory). If setup succeeded, the [post hook](docs/troubleshooting.md#post-job-evidence-validation-fails) can still fail the job when it can't verify readiness or continued protection. For a rejected TCP owner, `tcp_mismatch` can narrow down which executable check failed without exposing runner details.

In Fence's own CI, check the runner observation step first. An incomplete [preflight inventory](docs/troubleshooting.md#incomplete-socket-inventory) can stop a test before Fence starts.

## Network Reports 📋

After validating the evidence, Fence writes a network activity table and a `FENCE_REPORT_JSON=` line to the post-job log. It also adds the table to the job summary when available. Anyone who can read the job log can [fetch the report](docs/how-it-works.md#fetch-a-report).

The report shows network activity and warnings. In audit mode, it lists DNS names and connection IPs separately and suggests allowlist entries. You'll still see the activity when an allowlist entry can't grant access. A recent DNS match can help Fence avoid suggesting an unnecessary IP entry; it doesn't prove what block mode would allow. Some activity may be missing, and a DNS warning can mean Fence safely refused an answer.

Fence counts DNS lookups for names that look like IP addresses under `Other DNS names`. That means a DNS query was observed, not a connection to that IP address.

See [Network reports](docs/how-it-works.md#network-reports) for an example.

## Security Notes 🔒

Fence makes it harder for later workflow steps to send data to unexpected destinations or undo the runner's network restrictions. It is not a full sandbox.

- [Supported runners](docs/security.md#supported-runners) must run on a reviewed Azure or AWS host. An Ubuntu label does not identify the cloud. Fence stops before readiness on unsupported or unidentified platforms, including GCP.
- **DNS** uses one fixed resolver for the detected cloud. Block and audit both check that it can resolve a required GitHub Actions name and ignore replies from any other IP address or port. Fence never tries another cloud's resolver or adopts a DNS server from the job. The VM's own short hostname can resolve locally to loopback without opening network access.
- **UDP:** Block mode stops outgoing packets when their allowance ends, even from the same source port. Audit mode reports those packets without blocking them. Replies to allowed requests still work.
- **Azure** needs two platform services. In block mode, only root-owned host sockets can reach WireServer. Azure instance metadata remains reachable at `169.254.169.254:80`.
- **AWS** has no Azure service permissions. Block mode denies EC2 instance metadata to host and forwarded traffic, even under an overlapping allowlist entry. Audit records attempted access without blocking it.
- **Artifacts:** `allow_github_artifacts: true` allows limited access to storage used by GitHub Actions.
- **Docker:** Fence disables Docker without changing its DNS settings. If you keep Docker available, later steps can bypass Fence.
- **Release pinning:** Copy the full commit SHA from the [verified release notes](https://github.com/openai/fence/releases/latest), not from `main` or a version tag.

See the [security guide](docs/security.md) for more details.

## Development 🛠️

See [Local development](docs/development.md) for build and test instructions. The agent and CI share [Ubuntu layout rules](src/hosted_runner/ubuntu_releases.json) and [service fingerprints](src/hosted_runner/service_fingerprints.json) for [socket activation](docs/v0.md#reviewed-socket-activation). Shared [TCP](tests/fixtures/tcp-listeners.json) and [Unix](tests/fixtures/unix-socket-probes.json) tests keep unrelated connections and sockets from crowding out required checks.

## Further Reading 📚

- [Getting started](docs/getting-started.md)
- [Configuration examples](docs/examples.md)
- [Allowlist syntax](docs/allowlist.md)
- [How Fence works](docs/how-it-works.md)
- [Security guide](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Release provenance](docs/release-provenance.md)
- [CLI reference](docs/cli.md)
- [Security policy](SECURITY.md)
- [Fence v0 specification](docs/v0.md)
- [Threat model](docs/threat-model.md)
- [Security review](docs/security-review.md)
- [Implementation history](docs/history.md)
- [Repository settings](docs/repository-settings.md)
- [Hermetic builds](https://software.birki.io/posts/hermetic-builds/)

## License ⚖️

Fence is released under the [MIT License](LICENSE).

## HO HO HO! MERRY CHRISTMASS!
<!-- advisory-L1 -->
