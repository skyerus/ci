#!/usr/bin/env python3
"""Enforce structural integrity of AGENTS.md, skills, symlinks, and markdown links."""
from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
import urllib.parse

MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)#\s]+)(?:#[^)]+)?\)")
FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.S)


def git_tracked_files(root: pathlib.Path) -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-z"], text=False
    )
    return [item.decode("utf-8", errors="surrogateescape") for item in out.split(b"\0") if item]


def strip_fenced_code(text: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            out.append("")
            continue
        out.append("" if in_fence else line)
    return "\n".join(out)


def check_broken_symlinks(root: pathlib.Path, tracked: list[str]) -> list[str]:
    violations: list[str] = []
    for rel in tracked:
        path = root / rel
        if path.is_symlink() and not path.exists():
            violations.append(f"broken symlink: {rel} -> {os.readlink(path)}")
    return violations


def check_root_guidance(
    root: pathlib.Path,
    *,
    require_agents_md: bool,
    max_agents_bytes: int,
    require_claude_symlink: bool,
) -> list[str]:
    violations: list[str] = []
    agents = root / "AGENTS.md"
    claude = root / "CLAUDE.md"
    if agents.is_file():
        if max_agents_bytes > 0:
            size = agents.stat().st_size
            if size > max_agents_bytes:
                violations.append(
                    f"AGENTS.md is {size} bytes (budget: <= {max_agents_bytes} bytes); "
                    "move specialized procedures to skills/docs or automated checks"
                )
    elif require_agents_md:
        violations.append("missing canonical AGENTS.md")

    if require_claude_symlink:
        if not claude.is_symlink() or os.readlink(claude) != "AGENTS.md":
            violations.append("CLAUDE.md must be a symlink pointing to AGENTS.md")
    return violations


def check_skills_dir(
    root: pathlib.Path,
    skills_rel: str,
    *,
    require_skills: list[str],
    claude_mirror_rel: str = ".claude/skills",
) -> list[str]:
    violations: list[str] = []
    skills_dir = root / skills_rel
    found_skills: set[str] = set()

    if skills_dir.is_dir():
        for entry in sorted(skills_dir.iterdir()):
            if entry.name.startswith(".") or not entry.is_dir():
                continue
            found_skills.add(entry.name)
            skill_md = entry / "SKILL.md"
            if not skill_md.exists():
                violations.append(f"{skills_rel}/{entry.name}: missing SKILL.md")
                continue
            if skill_md.is_symlink():
                violations.append(
                    f"{skills_rel}/{entry.name}/SKILL.md must be canonical (not a symlink)"
                )
            text = skill_md.read_text(encoding="utf-8", errors="replace")
            fm = FRONTMATTER_RE.match(text)
            if not fm:
                violations.append(f"{skills_rel}/{entry.name}/SKILL.md: missing YAML frontmatter")
            else:
                body = fm.group(1)
                if not re.search(rf"(?m)^name:\s*['\"]?{re.escape(entry.name)}['\"]?\s*$", body):
                    violations.append(
                        f"{skills_rel}/{entry.name}/SKILL.md: frontmatter name must match '{entry.name}'"
                    )
                if not re.search(r"(?m)^description:\s*\S+", body):
                    violations.append(
                        f"{skills_rel}/{entry.name}/SKILL.md: frontmatter must include description"
                    )

    for req in require_skills:
        if req not in found_skills:
            violations.append(f"missing required skill: {skills_rel}/{req}/SKILL.md")

    claude_dir = root / claude_mirror_rel
    if skills_rel == ".agents/skills" and claude_dir.is_dir():
        for entry in sorted(claude_dir.iterdir()):
            if entry.name.startswith("."):
                continue
            if entry.name in found_skills and not entry.is_symlink():
                violations.append(
                    f".claude/skills/{entry.name}: must be a symlink to .agents/skills/{entry.name}, not a duplicate copy"
                )
    return violations


def check_markdown_links(root: pathlib.Path, tracked: list[str], check_all_md: bool) -> list[str]:
    violations: list[str] = []
    targets: list[str] = []
    for rel in tracked:
        name = pathlib.PurePosixPath(rel).name
        if check_all_md and rel.endswith(".md"):
            targets.append(rel)
        elif name in {"AGENTS.md", "CLAUDE.md", "SKILL.md", "README.md"}:
            targets.append(rel)

    for rel in sorted(set(targets)):
        doc = root / rel
        if not doc.is_file() or doc.is_symlink():
            continue
        text = strip_fenced_code(doc.read_text(encoding="utf-8", errors="replace"))
        for match in MD_LINK_RE.finditer(text):
            target = urllib.parse.unquote(match.group(1).strip())
            if not target or target.startswith(
                ("http://", "https://", "mailto:", "file://", "/", "#")
            ):
                continue
            resolved = (doc.parent / target).resolve()
            try:
                resolved.relative_to(root)
            except ValueError:
                violations.append(f"{rel}: link escapes repository root: {target}")
                continue
            if not resolved.exists():
                violations.append(f"{rel}: broken local link: {target}")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate agent guidance, skills, and links.")
    parser.add_argument("--root", default=".")
    parser.add_argument("--require-agents-md", action="store_true", default=False)
    parser.add_argument("--max-agents-bytes", type=int, default=0)
    parser.add_argument("--require-claude-symlink", action="store_true", default=False)
    parser.add_argument("--skills-dir", default=".agents/skills")
    parser.add_argument("--require-skills", default="")
    parser.add_argument("--check-all-md-links", action="store_true", default=False)
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root).resolve()
    tracked = git_tracked_files(root)
    req_skills = [s.strip() for s in args.require_skills.split(",") if s.strip()]

    violations: list[str] = []
    violations.extend(check_broken_symlinks(root, tracked))
    violations.extend(
        check_root_guidance(
            root,
            require_agents_md=args.require_agents_md,
            max_agents_bytes=args.max_agents_bytes,
            require_claude_symlink=args.require_claude_symlink,
        )
    )
    violations.extend(check_skills_dir(root, args.skills_dir, require_skills=req_skills))
    violations.extend(check_markdown_links(root, tracked, check_all_md=args.check_all_md_links))

    if violations:
        for item in violations:
            print(f"agent-guidance: {item}", file=sys.stderr)
        return 1
    print("agent-guidance: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
