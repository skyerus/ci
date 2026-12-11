# CI — agent guidance

This public repository holds reusable GitHub Actions workflows and generic Python 3.12 guard scripts shared across projects.

- Keep all scripts zero-dependency Python 3.12 stdlib so they run fast inside disposable self-hosted Linux containers without `pip`.
- Keep this repository 100% generic: never commit private repository names, internal URLs, credentials, or client-specific details. Pass project-specific rules via workflow inputs.
- Target self-hosted VPS runners (`["self-hosted", "Linux", "X64", "sable-node-linux"]`), not GitHub-hosted runners.
- Run `python3 -m unittest discover -s tests -p "test_*.py" -v` after any script change and keep all checks covered by tests.
