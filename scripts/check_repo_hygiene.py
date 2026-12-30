#!/usr/bin/env python3
"""Repository hygiene guard: secrets, forbidden files, media, immutable paths, and patterns."""
from __future__ import annotations

import argparse
import fnmatch
import json
import pathlib
import re
import subprocess
import sys

DEFAULT_FORBIDDEN_FILES = [
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "*.pem",
    "*.p12",
    "*.key",
]

VIDEO_EXTENSIONS = {".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}

SECRET_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub classic/OAuth token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{32,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-api[0-9A-Za-z_-]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    (
        "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ),
    (
        "Supabase signed URL",
        re.compile(
            r"supabase\.co/storage/v1/object/(?:upload/)?sign/[^\s\"'<>]*[?&]token=eyJ[A-Za-z0-9_.-]{10,}"
        ),
    ),
    (
        "Google resumable upload session URI",
        re.compile(
            r"googleapis\.com/upload/[^\s\"'<>]*[?&]upload_id=[A-Za-z0-9_%~.-]{16,}"
        ),
    ),
    (
        "Meta/Instagram access token",
        re.compile(r"\b(?:IG(?:AA|Q)[A-Za-z0-9_-]{24,}|EAA[A-Za-z0-9]{24,})\b"),
    ),
    (
        "Raw Authorization Bearer token",
        re.compile(
            r"(?i)\bAuthorization:\s*Bearer\s+"
            r"(?!(?:YOUR_|EXAMPLE_|PLACEHOLDER|REDACTED|DUMMY_|FAKE_|TEST_TOKEN|REPLACE_ME|INSERT_)[A-Za-z0-9._-]*\b)"
            r"[A-Za-z0-9._~+/-]{20,}"
        ),
    ),
]


def git_tracked_files(root: pathlib.Path) -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-z"], text=False
    )
    return [item.decode("utf-8", errors="surrogateescape") for item in out.split(b"\0") if item]


def git_changed_files(root: pathlib.Path, base_ref: str, head_ref: str = "HEAD") -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(root), "diff", "--name-only", f"{base_ref}...{head_ref}"],
        text=True,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def parse_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def normalize_posix_path(raw: str) -> str:
    """Normalize a relative POSIX path while preserving leading dots on dotfiles/dotdirs."""
    value = raw.replace("\\", "/")
    while value.startswith("./") or value.startswith("/"):
        if value.startswith("./"):
            value = value[2:]
        else:
            value = value[1:]
    if not value or value == ".":
        return ""
    trailing_slash = value.endswith("/")
    norm = pathlib.PurePosixPath(value).as_posix()
    if norm == ".":
        return ""
    while norm.startswith("./"):
        norm = norm[2:]
    if trailing_slash and not norm.endswith("/"):
        norm += "/"
    return norm


def matches_any_prefix_or_glob(path: str, rules: list[str]) -> bool:
    norm = normalize_posix_path(path).rstrip("/")
    if not norm:
        return False
    basename = pathlib.PurePosixPath(norm).name
    for rule in rules:
        r = normalize_posix_path(rule.strip())
        if not r:
            continue
        if r.endswith("/"):
            if norm.startswith(r):
                return True
        elif any(ch in r for ch in "*?["):
            if fnmatch.fnmatch(norm, r) or fnmatch.fnmatch(basename, r):
                return True
        else:
            if norm == r or norm.startswith(r + "/") or basename == r:
                return True
    return False


def is_binary_bytes(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def check_forbidden_files(
    tracked: list[str], forbidden_globs: list[str], allow_globs: list[str]
) -> list[str]:
    violations: list[str] = []
    for rel in tracked:
        if matches_any_prefix_or_glob(rel, allow_globs):
            continue
        if matches_any_prefix_or_glob(rel, forbidden_globs):
            violations.append(f"forbidden tracked file: {rel}")
    return violations


def check_media_files(
    tracked: list[str],
    *,
    block_videos: bool,
    block_screenshots: bool,
    allow_media_paths: list[str],
) -> list[str]:
    violations: list[str] = []
    for rel in tracked:
        if matches_any_prefix_or_glob(rel, allow_media_paths):
            continue
        ext = pathlib.PurePosixPath(rel).suffix.lower()
        if block_videos and ext in VIDEO_EXTENSIONS:
            violations.append(
                f"committed video/recording outside allowlist: {rel} "
                "(upload marketing/capture media to Drive instead of Git)"
            )
        elif block_screenshots and ext in IMAGE_EXTENSIONS:
            violations.append(
                f"committed screenshot/image outside allowlist: {rel}"
            )
    return violations


def check_secrets(
    root: pathlib.Path, tracked: list[str], allowlist_paths: list[str]
) -> list[str]:
    violations: list[str] = []
    for rel in tracked:
        if matches_any_prefix_or_glob(rel, allowlist_paths):
            continue
        full = root / rel
        if not full.is_file() or full.is_symlink():
            continue
        try:
            data = full.read_bytes()
        except OSError:
            continue
        if is_binary_bytes(data) or len(data) > 2 * 1024 * 1024:
            continue
        text = data.decode("utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), start=1):
            if "ci:allow-secret" in line:
                continue
            for label, pattern in SECRET_RULES:
                if pattern.search(line):
                    violations.append(f"{rel}:{idx}: potential {label} detected")
    return violations


def check_immutable_paths(
    root: pathlib.Path, immutable_paths: list[str], base_ref: str, head_ref: str = "HEAD"
) -> list[str]:
    if not immutable_paths or not base_ref:
        return []
    changed = git_changed_files(root, base_ref, head_ref)
    violations: list[str] = []
    for rel in changed:
        if matches_any_prefix_or_glob(rel, immutable_paths):
            violations.append(f"immutable reference path modified: {rel}")
    return violations


def check_allowed_dir_entries(tracked: list[str], specs: list[str]) -> list[str]:
    """Validate specs like 'netlify/functions:realfour-proxy.mjs' or 'netlify/functions:'."""
    violations: list[str] = []
    for spec in specs:
        if ":" not in spec:
            raise ValueError(f"Invalid allowed-dir-entries spec (expected dir:a|b): {spec}")
        directory, allowed_raw = spec.split(":", 1)
        directory = normalize_posix_path(directory.strip()).rstrip("/")
        allowed = {item.strip() for item in allowed_raw.split("|") if item.strip()}
        prefix = directory + "/"
        for rel in tracked:
            if not rel.startswith(prefix):
                continue
            remainder = rel[len(prefix):]
            top_entry = remainder.split("/", 1)[0]
            if top_entry not in allowed and remainder not in allowed:
                if allowed:
                    violations.append(
                        f"disallowed entry in {directory}/: {rel} (allowed: {', '.join(sorted(allowed))})"
                    )
                else:
                    violations.append(f"directory {directory}/ is forbidden, found: {rel}")
    return violations


def check_forbidden_patterns(
    root: pathlib.Path, tracked: list[str], rules_raw: str
) -> list[str]:
    """Rules are JSON array of {glob, regex, message, exclude_glob?} or lines of glob::regex::message."""
    if not rules_raw.strip():
        return []
    rules: list[dict[str, str]] = []
    stripped = rules_raw.strip()
    if stripped.startswith("["):
        rules = json.loads(stripped)
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("::", 2)
            if len(parts) != 3:
                raise ValueError(f"Invalid forbidden pattern rule: {line}")
            rules.append({"glob": parts[0].strip(), "regex": parts[1].strip(), "message": parts[2].strip()})

    compiled = [
        (
            rule.get("glob", "*"),
            rule.get("exclude_glob", ""),
            re.compile(rule["regex"]),
            rule.get("message", "forbidden pattern matched"),
        )
        for rule in rules
    ]

    violations: list[str] = []
    for rel in tracked:
        applicable = [
            (rx, msg)
            for glob_expr, excl_expr, rx, msg in compiled
            if matches_any_prefix_or_glob(rel, parse_csv(glob_expr))
            and not (excl_expr and matches_any_prefix_or_glob(rel, parse_csv(excl_expr)))
        ]
        if not applicable:
            continue
        full = root / rel
        if not full.is_file() or full.is_symlink():
            continue
        data = full.read_bytes()
        if is_binary_bytes(data) or len(data) > 2 * 1024 * 1024:
            continue
        text = data.decode("utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), start=1):
            if "ci:allow-pattern" in line:
                continue
            for rx, msg in applicable:
                if rx.search(line):
                    violations.append(f"{rel}:{idx}: {msg}")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce repository hygiene rules.")
    parser.add_argument("--root", default=".", help="Repository root path")
    parser.add_argument("--check-secrets", action="store_true", default=True)
    parser.add_argument("--no-check-secrets", dest="check_secrets", action="store_false")
    parser.add_argument("--secret-allowlist-paths", default="")
    parser.add_argument("--forbidden-files", default="")
    parser.add_argument("--allow-files", default=".env.example")
    parser.add_argument("--block-videos", action="store_true", default=True)
    parser.add_argument("--no-block-videos", dest="block_videos", action="store_false")
    parser.add_argument("--block-screenshots", action="store_true", default=False)
    parser.add_argument("--allow-media-paths", default="")
    parser.add_argument("--immutable-paths", default="")
    parser.add_argument("--base-ref", default="")
    parser.add_argument("--head-ref", default="HEAD")
    parser.add_argument("--allowed-dir-entries", default="", help="Comma-separated dir:a|b specs")
    parser.add_argument("--forbidden-patterns", default="")
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root).resolve()
    tracked = git_tracked_files(root)

    violations: list[str] = []
    forbidden = list(DEFAULT_FORBIDDEN_FILES) + parse_csv(args.forbidden_files)
    violations.extend(check_forbidden_files(tracked, forbidden, parse_csv(args.allow_files)))
    violations.extend(
        check_media_files(
            tracked,
            block_videos=args.block_videos,
            block_screenshots=args.block_screenshots,
            allow_media_paths=parse_csv(args.allow_media_paths),
        )
    )
    if args.check_secrets:
        violations.extend(check_secrets(root, tracked, parse_csv(args.secret_allowlist_paths)))
    if args.immutable_paths and args.base_ref:
        violations.extend(
            check_immutable_paths(root, parse_csv(args.immutable_paths), args.base_ref, args.head_ref)
        )
    if args.allowed_dir_entries:
        violations.extend(check_allowed_dir_entries(tracked, parse_csv(args.allowed_dir_entries)))
    if args.forbidden_patterns:
        violations.extend(check_forbidden_patterns(root, tracked, args.forbidden_patterns))

    if violations:
        for item in violations:
            print(f"repo-hygiene: {item}", file=sys.stderr)
        return 1
    print(f"repo-hygiene: passed ({len(tracked)} tracked files checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
