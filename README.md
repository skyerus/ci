# Shared CI Guardrails

Reusable, zero-dependency GitHub Actions workflows and Python 3.12 guard scripts designed to run on self-hosted Linux runners (`sable-node-linux`).

## Reusable Workflows

- [`.github/workflows/guardrails.yml`](.github/workflows/guardrails.yml) — configurable PR/push guardrails:
  - Secret scanning, forbidden filenames, video/capture media blocking, immutable path protection, directory allowlists, and custom forbidden-pattern rules (`scripts/check_repo_hygiene.py`)
  - `AGENTS.md`, `.agents/skills/*/SKILL.md` frontmatter, broken symlink, and markdown link validation (`scripts/check_agent_guidance.py`)
  - Commit-trailer enforcement paired with design-doc changes (`scripts/check_design_review_trailer.py`)
  - Shared Supabase schema/function/bucket namespace isolation (`scripts/check_supabase_isolation.py`)
  - XcodeGen `.swift` vs `project.pbxproj` drift check (`scripts/check_xcodegen_sync.py`)
  - PR description policies (`Media:` links for labeled flagship PRs and optional UI screenshot checks) (`scripts/check_pr_policy.py`)
- [`.github/workflows/python-tests.yml`](.github/workflows/python-tests.yml) — runs zero-dependency `python3 -m unittest` suites on `sable-node-linux`.

## Runner Fleet Architecture

- [`docs/LINUX_FLEET_RUNNERS.md`](docs/LINUX_FLEET_RUNNERS.md) — tiered, load-gated `linux-fleet` self-hosted runner setup (VPS rootless Podman primary with automatic workstation VM spillover, admission thresholds, workflow routing, scaling to additional nodes, and rollback).

## Local Testing

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```
