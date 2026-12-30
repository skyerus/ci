#!/usr/bin/env python3
"""Verify XcodeGen project integrity (project.yml sources and optional tracked pbxproj sync)."""
from __future__ import annotations

import argparse
import fnmatch
import pathlib
import re
import subprocess
import sys

PBX_SWIFT_RE = re.compile(r"(?:path\s*=\s*\"?([^;\n\"]+\.swift)\"?|/\*\s*([^\s*]+\.swift)\s*\*/)")
YML_PATH_RE = re.compile(r"^\s*-\s*path:\s*['\"]?([^'\"\s#]+)['\"]?\s*$")


def git_tracked_files(root: pathlib.Path) -> list[str]:
    out = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"], text=False)
    return [item.decode("utf-8", errors="surrogateescape") for item in out.split(b"\0") if item]


def parse_pbxproj_swift_names(pbxproj_text: str) -> set[str]:
    names: set[str] = set()
    for match in PBX_SWIFT_RE.finditer(pbxproj_text):
        raw = match.group(1) or match.group(2)
        if raw:
            names.add(pathlib.PurePosixPath(raw).name)
            names.add(raw.lstrip("./"))
    return names


def check_forbid_tracked_xcodeproj(root: pathlib.Path) -> list[str]:
    violations: list[str] = []
    for rel in git_tracked_files(root):
        if ".xcodeproj/" in rel or rel.endswith(".xcodeproj"):
            violations.append(
                f"generated Xcode project file should not be tracked in Git: {rel}"
            )
    return violations


def check_project_yml(
    root: pathlib.Path,
    *,
    project_yml_rel: str,
    forbid_tracked_xcodeproj: bool,
) -> list[str]:
    violations: list[str] = []
    yml_path = root / project_yml_rel
    if not yml_path.is_file():
        violations.append(f"missing XcodeGen spec: {project_yml_rel}")
        if forbid_tracked_xcodeproj:
            violations.extend(check_forbid_tracked_xcodeproj(root))
        return violations

    in_sources = False
    sources_indent = -1
    for line in yml_path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if re.match(r"^sources:\s*\[([^\]]+)\]\s*$", stripped):
            items = stripped.split("[", 1)[1].rsplit("]", 1)[0].split(",")
            for item in items:
                rel = item.strip().strip("'\"")
                if rel and not (root / rel).exists():
                    violations.append(f"{project_yml_rel}: declared source path does not exist: {rel}")
            in_sources = False
            continue
        if stripped == "sources:":
            in_sources = True
            sources_indent = indent
            continue
        if in_sources:
            if indent <= sources_indent:
                in_sources = False
                continue
            m = YML_PATH_RE.match(line)
            if m:
                rel = m.group(1)
                if not (root / rel).exists():
                    violations.append(f"{project_yml_rel}: declared source path does not exist: {rel}")

    if forbid_tracked_xcodeproj:
        violations.extend(check_forbid_tracked_xcodeproj(root))
    return violations


def check_sync(
    root: pathlib.Path,
    *,
    pbxproj_rel: str,
    source_dirs: list[str],
    exclude_globs: list[str],
) -> list[str]:
    pbxproj = root / pbxproj_rel
    if not pbxproj.is_file():
        return [f"missing Xcode project file: {pbxproj_rel}"]

    referenced = parse_pbxproj_swift_names(pbxproj.read_text(encoding="utf-8", errors="replace"))
    tracked = git_tracked_files(root)
    prefixes = [d.strip().strip("/") + "/" for d in source_dirs if d.strip()]

    violations: list[str] = []
    for rel in tracked:
        if not rel.endswith(".swift"):
            continue
        if prefixes and not any(rel.startswith(p) for p in prefixes):
            continue
        if any(fnmatch.fnmatch(rel, g) for g in exclude_globs):
            continue
        basename = pathlib.PurePosixPath(rel).name
        if rel not in referenced and basename not in referenced:
            violations.append(
                f"{rel}: not referenced in {pbxproj_rel} (run `xcodegen generate`)"
            )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check XcodeGen spec and/or tracked project.pbxproj.")
    parser.add_argument("--root", default=".")
    parser.add_argument("--project-yml", default="", help="Relative path to XcodeGen project.yml")
    parser.add_argument("--forbid-tracked-xcodeproj", action="store_true", default=False)
    parser.add_argument("--pbxproj", default="", help="Relative path to tracked project.pbxproj")
    parser.add_argument("--source-dirs", default="", help="Comma-separated Swift source directories")
    parser.add_argument("--exclude-globs", default="")
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root).resolve()
    violations: list[str] = []
    if args.project_yml:
        violations.extend(
            check_project_yml(
                root,
                project_yml_rel=args.project_yml,
                forbid_tracked_xcodeproj=False,
            )
        )
    if args.forbid_tracked_xcodeproj:
        violations.extend(check_forbid_tracked_xcodeproj(root))
    if args.pbxproj:
        dirs = [d.strip() for d in args.source_dirs.split(",") if d.strip()]
        excludes = [g.strip() for g in args.exclude_globs.split(",") if g.strip()]
        violations.extend(
            check_sync(root, pbxproj_rel=args.pbxproj, source_dirs=dirs, exclude_globs=excludes)
        )

    if violations:
        for item in violations:
            print(f"xcodegen-sync: {item}", file=sys.stderr)
        return 1
    print("xcodegen-sync: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
