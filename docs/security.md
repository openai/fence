# Security Guide 🔒

Fence limits where a GitHub Actions job can send network traffic and removes common ways to undo those limits. It is not a sandbox.

## Supported Runners

Fence supports GitHub-hosted x64 jobs using `ubuntu-24.04`, `ubuntu-26.04`, or `ubuntu-latest`.

- Releases are tested on all three runner labels in block and audit mode.
- Fence checks the runner's security controls even when GitHub updates its images.
- Self-hosted runners, container jobs, other architectures, Windows, and macOS are not supported.

Fence may restore root ownership of `/etc` and `/usr`, including in audit mode. Setup fails if the runner's security controls do not meet Fence's requirements.

Run Fence before checkout and the other steps you want it to protect.

## Protection Modes

- **Block:** Allows required runner connections and your allowlist, blocks other outbound traffic, and disables passwordless `sudo` and Docker. This is the default.
- **Audit:** Shows what block mode would deny without blocking traffic or disabling `sudo` and Docker.
- **Preserved containers:** `container_policy: unsafe_preserve` keeps Docker and containerd available. Fence installs its network rules, but later steps can use Docker to gain root access and bypass them. Do not rely on containment in this mode.

Fence never switches to audit mode or preserved containers automatically.

## Built-In Network Access

GitHub-hosted jobs need some network access to run, report their status, and finish. Fence keeps the GitHub and Azure connections needed for those tasks available.

The default policy allows GitHub's website, API, release downloads, and job reporting. Set `disable_broad_github_domains: true` to remove optional GitHub destinations when your job does not need them. Job reporting still works.

Fence also allows the storage endpoints needed for job reporting without allowing all Azure Blob Storage. GitHub artifacts, Pages, and caches may need `allow_github_artifacts: true` for additional storage access.

> [!IMPORTANT]
> Any destination a job can reach can also receive its data. Keep your allowlist narrow and enable artifact access only when needed.

## Cloud platform services

Fence verifies the hosting platform inside the trusted service. Block and audit check one fixed DNS resolver for that cloud before changing the runner's DNS. An unsupported or uncertain cloud stops startup. Neither workflow settings nor a DNS response can select a different provider.

- **Azure** retains the existing shared instance metadata permission on TCP port 80. Only root-owned host sockets can use the reviewed WireServer ports or contact the fixed resolver over UDP port 53.
- **AWS** grants no shared metadata access. Block rejects traffic to the fixed IPv4 and IPv6 metadata and DNS addresses, including forwarded traffic. Only root-owned host sockets can query the reviewed IPv4 resolver on UDP port 53. An allowlist entry cannot override these reservations.
- **Audit** observes violations and preserves access on both clouds. Its reports omit allowlist suggestions for reserved services.

The local DNS listener can answer the runner's own short name with loopback so a local sudo check can run without search domains or an external lookup. This answer never creates a network grant.

## Hosted Networking

On verified Azure Ubuntu 24.04 and 26.04 hosts, Fence checks for both hosted services automatically. Both must be absent or both must pass verification. Fence never starts, stops or reconfigures them.

Fence verifies each service's unit, direct command, host root, mount namespace and network namespace. Any required environment file and explicit file arguments must stay inside the protected service directory. It mounts the service directories read-only and checks that the job user cannot write through those paths. A separate Docker network namespace may be mounted elsewhere. A mount over or inside a protected directory still fails verification. A program can already have a folder open when Fence starts. Fence also sets [Linux's immutable flag](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html) on the original directories and startup files so that older references cannot replace them. Ambiguous startup settings, links to other files and unexpected changes fail verification. Fence leaves the original file contents and permissions alone.

In block mode, separate input and output rules drop traffic matching either service group across interfaces, including established flows. The main outbound and DNS policies remain in force. Block also drops new loopback TCP connections and UDP packets when it cannot identify the receiver. Audit counts matches and preserves access. Fence verifies the resolver's UDP sockets and requires a fresh check before accepting a later TCP listener on the same endpoint.

Run Fence first. Fence checks existing handles and memory mappings before and after setting the flags. It rejects existing writers to startup files. A separate runner program can keep an existing write-only handle to a verified log outside the service inputs. Once Fence has recorded the log's contents, it accepts growth during setup and later checks only if the file, ownership and permissions stay the same and every previously observed byte still matches. Other changes fail verification. This check depends on a trusted initial runner. It cannot undo work performed before setup. Fence binds the observed service state to its startup, DNS and resident reports and rechecks service identities, files and rules after startup.

## GitHub Artifacts

`allow_github_artifacts: true` lets approved runner-owned processes reach a limited number of storage endpoints used by GitHub Actions over HTTPS. It is off by default.

Once Fence allows a storage endpoint, later workflow steps can reach it too. Fence cannot inspect encrypted uploads or prove that the account belongs to GitHub. Artifact uploads are an intentional way to send data out of the runner.

## Runtime Integrity

Fence verifies its bundled agent, runs it from a protected root-owned location, and keeps checking the runner's network and privilege settings.

If a required protection changes, Fence records the problem and fails the job. It does not restore network, `sudo`, or Docker access. GitHub discards the hosted runner when the job ends.

## Reports And Privacy

Fence does not upload telemetry. Job summaries and logs can include destination hostnames, IP addresses, process names, process IDs, protection status, and warnings.

Reports never include credentials, environment variables, full executable paths, command arguments, or packet contents. Anyone who can read the workflow job log can read its Fence report.

See [network reports](how-it-works.md#network-reports) for the report format and GitHub API example.

## Release Pinning

Pin the full `action_commit` SHA from the [latest verified release](https://github.com/openai/fence/releases/latest):

```yaml
- uses: openai/fence@<commit-sha> # pin@vX.Y.Z
```

Do not reference `main`; it contains source code rather than the production Action bundle. See [release provenance](release-provenance.md) for the signed source, bundled artifact, and verification model.

For the complete security contract, see the [v0 specification](v0.md), [threat model](threat-model.md), and [security review](security-review.md). Report vulnerabilities using the [security policy](../SECURITY.md).
