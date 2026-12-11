#!/usr/bin/env python3
"""Enforce PR metadata policies (flagship media links, optional UI screenshot checks)."""
from __future__ import annotations

import argparse
import os
import re
import sys

MEDIA_LINE_RE = re.compile(r"(?im)^Media:\s*https?://\S+")
IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]+\)|<img\s+[^>]*src=|https://github\.com/user-attachments/")


def check_pr_policy(
    *,
    labels: set[str],
    body: str,
    changed_files: list[str],
    media_labels: set[str],
    ui_screenshot_paths: list[str],
    ui_screenshot_mode: str,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    if media_labels and (labels & media_labels):
        if not MEDIA_LINE_RE.search(body or ""):
            matched = ", ".join(sorted(labels & media_labels))
            errors.append(
                f"PR has label ({matched}) requiring a 'Media: <gdrive-or-asset-url>' line in the PR description"
            )

    if ui_screenshot_paths and changed_files:
        touched_ui = [
            f for f in changed_files
            if any(f.startswith(p.lstrip("./")) for p in ui_screenshot_paths)
        ]
        if touched_ui and not IMAGE_RE.search(body or ""):
            msg = (
                f"UI paths changed ({len(touched_ui)} file(s), e.g. {touched_ui[0]}) "
                "but PR description contains no embedded screenshot"
            )
            if ui_screenshot_mode == "fail":
                errors.append(msg)
            else:
                warnings.append(msg)

    return errors, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check PR description policies.")
    parser.add_argument("--media-labels", default="flagship,launch")
    parser.add_argument("--ui-screenshot-paths", default="")
    parser.add_argument("--ui-screenshot-mode", choices=("warn", "fail"), default="warn")
    parser.add_argument("--changed-files-file", default="")
    args = parser.parse_args(argv)

    labels = {l.strip().lower() for l in os.environ.get("PR_LABELS", "").split(",") if l.strip()}
    body = os.environ.get("PR_BODY", "")
    media_labels = {l.strip().lower() for l in args.media_labels.split(",") if l.strip()}
    ui_paths = [p.strip() for p in args.ui_screenshot_paths.split(",") if p.strip()]

    changed_files: list[str] = []
    if args.changed_files_file and os.path.isfile(args.changed_files_file):
        with open(args.changed_files_file, encoding="utf-8") as fh:
            changed_files = [line.strip() for line in fh if line.strip()]

    errors, warnings = check_pr_policy(
        labels=labels,
        body=body,
        changed_files=changed_files,
        media_labels=media_labels,
        ui_screenshot_paths=ui_paths,
        ui_screenshot_mode=args.ui_screenshot_mode,
    )
    for w in warnings:
        print(f"::warning::pr-policy: {w}")
    if errors:
        for e in errors:
            print(f"pr-policy: {e}", file=sys.stderr)
        return 1
    print("pr-policy: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
