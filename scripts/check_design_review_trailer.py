#!/usr/bin/env python3
"""Enforce a design-review commit trailer on PR commits matching doc changes."""
from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys


def git(root: pathlib.Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True)


def check_commit(
    root: pathlib.Path,
    sha: str,
    *,
    trailer_key: str,
    doc_path: str,
) -> list[str]:
    message = git(root, "log", "-1", "--format=%B", sha)
    pattern = re.compile(rf"^{re.escape(trailer_key)}:\s*(updated|unchanged)\s*;\s*(\S.*)$", re.I)
    prefix_re = re.compile(rf"^{re.escape(trailer_key)}:", re.I)

    notes = [line.strip() for line in message.splitlines() if prefix_re.match(line.strip())]
    short = sha[:7]
    if len(notes) != 1:
        return [
            f"commit {short}: missing or duplicate '{trailer_key}: updated|unchanged; <reason>' line"
        ]
    match = pattern.match(notes[0])
    if not match:
        return [
            f"commit {short}: invalid '{trailer_key}' format "
            f"(expected '{trailer_key}: updated|unchanged; <summary>')"
        ]
    status = match.group(1).lower()
    changed = [
        line.strip()
        for line in git(root, "diff-tree", "--no-commit-id", "--name-only", "-r", sha).splitlines()
        if line.strip()
    ]
    doc_changed = doc_path in changed
    if status == "updated" and not doc_changed:
        return [
            f"commit {short}: says '{trailer_key}: updated' but {doc_path} was not changed in this commit"
        ]
    if status == "unchanged" and doc_changed:
        return [
            f"commit {short}: modifies {doc_path} but says '{trailer_key}: unchanged'"
        ]
    return []


def check_range(
    root: pathlib.Path,
    base_ref: str,
    head_ref: str,
    *,
    trailer_key: str,
    doc_path: str,
) -> list[str]:
    if base_ref:
        raw = git(root, "rev-list", "--no-merges", f"{base_ref}..{head_ref}")
    else:
        raw = git(root, "rev-list", "--no-merges", "-n", "1", head_ref)
    shas = [line.strip() for line in raw.splitlines() if line.strip()]
    violations: list[str] = []
    for sha in shas:
        violations.extend(check_commit(root, sha, trailer_key=trailer_key, doc_path=doc_path))
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify design-review trailers on commits.")
    parser.add_argument("--root", default=".")
    parser.add_argument("--base-ref", default="")
    parser.add_argument("--head-ref", default="HEAD")
    parser.add_argument("--trailer-key", default="Design-System")
    parser.add_argument("--doc-path", default="docs/DESIGN-SYSTEM.md")
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root).resolve()
    violations = check_range(
        root,
        args.base_ref,
        args.head_ref,
        trailer_key=args.trailer_key,
        doc_path=args.doc_path,
    )
    if violations:
        for item in violations:
            print(f"design-review: {item}", file=sys.stderr)
        return 1
    print("design-review: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
