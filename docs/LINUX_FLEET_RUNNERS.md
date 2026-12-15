# Load-Balanced Linux Actions Fleet (`linux-fleet`)

Self-hosted Linux jobs use a pull-based, brokerless fleet behind the label set `["self-hosted", "Linux", "X64", "linux-fleet"]`. Each machine polls GitHub independently, checks its own CPU, memory, and disk headroom before admitting a job, and claims queued work after a tier-specific delay so primary compute runs first and spillover machines absorb overload or downtime.

## Routing Flow

```mermaid
flowchart LR
  Job["GitHub Actions Queue\n(linux-fleet)"] --> T0["Tier 0: Primary Linux Host\n0s delay · Rootless Podman\nload <= 80% · RAM >= 2 GiB · disk >= 36 GiB"]
  Job --> T1["Tier 1: Spillover Host\n35s delay · Resettable VM\nload <= 85% · disk >= 8 GiB"]
  T0 -->|Healthy & slot open| Run0["Ephemeral JIT Runner\n(up to 3 concurrent)"]
  T0 -.->|Overloaded / full / offline| Wait["Stays queued >= 35s"]
  Wait --> T1
  T1 -->|Healthy| Run1["Ephemeral JIT Runner\n(1 clean VM per job)"]
```

## Tier Roles & Admission Gates

| Tier | Sandbox | Poll | Spillover Delay | Concurrency | Pre-Admission Gate |
|---|---|---:|---:|---:|---|
| **Tier 0 (Primary VPS)** | Rootless Podman (`--cap-drop=ALL`, `no-new-privileges`, loopback blocked, pinned SHA-256 image) | 4–8s (ETag cached) | `0s` | Up to 3 containers (`MemoryMax=3500M` each) | 1m loadavg `<= 0.80 * cores`, `MemAvailable >= 2048 MiB`, free disk `>= 36 GiB` |
| **Tier 1 (Spillover Workstation)** | Resettable Ubuntu 24.04 VM (clean baseline disk clone before every job) | 15s | `35s` | 1 VM at a time | 1m loadavg `<= 0.85 * cores`, free disk `>= 8 GiB` |
| **Dedicated Docker-in-VM** | Same Tier 1 resettable VM (VM-only label) | 15s | `0s` | 1 VM at a time | Free disk `>= 8 GiB` |

- **Graceful deferral:** When a Tier 0 host trips its load, memory, or disk gate, the controller logs a rate-limited deferral and skips admission without crashing or restarting, preserving co-resident services while letting Tier 1 claim the queued job once the grace window elapses.
- **Approval-gate protection (`first_seen_queued`):** Spillover nodes measure wait time from both `job.created_at` and the timestamp the controller first observed `status == "queued"`. A job released from a manual environment approval gate still gives Tier 0 the full 35-second head start.
- **Single-use JIT runners:** Every job receives a freshly generated, repository-scoped `--jitconfig` token passed over stdin and unregistered immediately on exit. No host workspace, SSH agent, or long-lived GitHub credential enters any sandbox.

## Workflow Routing

Route trusted same-repository jobs to `linux-fleet` while keeping forks and untrusted actors on GitHub-hosted runners:

```yaml
runs-on: ${{ fromJSON(((github.actor != '<owner>' && github.actor != 'github-actions[bot]') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository)) && '["ubuntu-24.04"]' || '["self-hosted","Linux","X64","linux-fleet"]') }}
```

- **Use `linux-fleet`** for standard Linux X64 jobs (Node, Python, Ruby, Deno, CLI deploys, release verification, signing, static builds).
- **Use a VM-only label** for jobs that require a live Docker daemon (e.g. local containerized database stacks) or root/kernel capabilities disallowed in rootless containers.

## Container Image Requirements

Fleet containers run unprivileged (`--cap-drop=ALL`, no `sudo`), so base tooling must be baked into a digest-pinned image and `RUNNER_TOOL_CACHE` (`/opt/hostedtoolcache`) must be owned by the container user so `actions/setup-node`, `denoland/setup-deno`, and CLI setup actions can extract tools at runtime. Typical preinstalled packages include `git`, `curl`, `jq`, `gh`, `node`, `npm`, `python3`, `ruby`, `unzip`, `zip`, `tar`, `gzip`, `openssl`, and `postgresql-client`.

## Adding Fleet Nodes

1. Provision an ephemeral JIT controller watching the target repositories and matching exact label set `{"self-hosted", "Linux", "X64", "linux-fleet"}`.
2. Enforce the same trust checks (`actor`, `triggering_actor`, `head_repository == repository`, allowed events) and pre-admission CPU/RAM/disk headroom gate.
3. Choose the node's tier via `spillover_delay_seconds`:
   - `0` for peer primary VPS hosts (first responder wins via GitHub's single-use JIT assignment).
   - `35`, `70`, etc. for secondary spillover workstations.
4. If repositories verify signed release provenance by runner name pattern, allowlist the new controller's ephemeral naming prefix alongside existing single-use signers.

## Rollback

- **Primary controller:** Keep the previous release directory intact and point the service unit drop-in back to it, then reload and restart the service.
- **Spillover controller:** Restore the pre-fleet backup of the controller script and config, then restart the user agent once idle.
- **Workflows:** Revert the workflow label change from `linux-fleet` back to the dedicated host label if needed.
