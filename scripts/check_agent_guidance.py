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

MD_LINK_RE = re.compile(r"!?\[((?:[^\[\]]|\[[^\]]*\])*)\]\(([^)\n]+)\)")
FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")
EXTERNAL_SCHEMES = (
    "http://",
    "https://",
    "mailto:",
    "tel:",
    "data:",
    "javascript:",
    "file://",
    "sidecar://",
)


def git_tracked_files(root: pathlib.Path) -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(root), "ls-files", "-z"], text=False
    )
    return [item.decode("utf-8", errors="surrogateescape") for item in out.split(b"\0") if item]


def strip_fenced_code(text: str) -> str:
    """Replace fenced code blocks with blank lines, matching fence char and length."""
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        match = FENCE_RE.match(line)
        if not in_fence:
            if match:
                in_fence = True
                fence_char = match.group(1)[0]
                fence_len = len(match.group(1))
                out.append("")
                continue
            out.append(line)
        else:
            if (
                match
                and match.group(1)[0] == fence_char
                and len(match.group(1)) >= fence_len
                and not match.group(2).strip()
            ):
                in_fence = False
            out.append("")
    return "\n".join(out)


def strip_inline_code(line: str) -> str:
    """Remove CommonMark inline code spans (`` `code` ``, `` ``code`` ``) in linear time."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            ticks = j - i
            k = j
            found = -1
            while k < n:
                if line[k] == "`":
                    m = k
                    while m < n and line[m] == "`":
                        m += 1
                    if m - k == ticks:
                        found = m
                        break
                    k = m
                else:
                    k += 1
            if found != -1:
                i = found
                continue
            out.append(line[i:j])
            i = j
        else:
            out.append(line[i])
            i += 1
    return "".join(out)


def parse_frontmatter(text: str) -> tuple[dict[str, str], list[str]]:
    """Parse SKILL.md YAML frontmatter supporting plain, quoted, > / | block scalars, and nested blocks."""
    errors: list[str] = []
    if not re.match(r"\A---[ \t]*\r?\n", text):
        return {}, ["missing YAML frontmatter"]

    lines = text.splitlines()
    close_idx: int | None = None
    for idx in range(1, len(lines)):
        if re.match(r"^---[ \t]*$", lines[idx]):
            close_idx = idx
            break
    if close_idx is None:
        return {}, ["frontmatter is missing closing '---'"]

    fm_lines = lines[1:close_idx]
    fields: dict[str, str] = {}
    i = 0
    key_re = re.compile(r"^([A-Za-z0-9_-]+):(?:[ \t]+(.*)|[ \t]*)$")
    block_header_re = re.compile(r"^([>|])([+-]?)(?:[ \t]+#.*)?$")

    while i < len(fm_lines):
        line = fm_lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        match = key_re.match(line)
        if not match:
            errors.append(f"malformed frontmatter line {i + 2}: {line!r}")
            i += 1
            continue

        key = match.group(1)
        raw_val = match.group(2) or ""
        stripped = raw_val.strip()

        block_match = block_header_re.match(stripped)
        if block_match:
            style = block_match.group(1)
            chomp = block_match.group(2)
            block_lines: list[str] = []
            i += 1
            while i < len(fm_lines):
                nxt = fm_lines[i]
                if not nxt.strip():
                    block_lines.append("")
                    i += 1
                    continue
                if nxt[0] in (" ", "\t"):
                    block_lines.append(nxt)
                    i += 1
                    continue
                break

            non_empty = [bl for bl in block_lines if bl.strip()]
            if non_empty:
                indent = min(len(bl) - len(bl.lstrip(" \t")) for bl in non_empty)
                dedented = [bl[indent:] if bl.strip() else "" for bl in block_lines]
            else:
                dedented = []

            while dedented and dedented[-1] == "":
                dedented.pop()

            if style == ">":
                paragraphs: list[str] = []
                buf: list[str] = []
                for dl in dedented:
                    if dl == "":
                        if buf:
                            paragraphs.append(" ".join(buf))
                            buf = []
                    else:
                        buf.append(dl.strip())
                if buf:
                    paragraphs.append(" ".join(buf))
                val = "\n\n".join(paragraphs)
            else:
                val = "\n".join(dedented)

            if chomp == "-":
                val = val.rstrip("\n")
            fields[key] = val
            continue

        if stripped.startswith((">", "|")):
            errors.append(f"malformed block scalar indicator for '{key}' on line {i + 2}: {stripped!r}")
            i += 1
            continue

        if stripped.startswith('"'):
            if len(stripped) < 2 or not stripped.endswith('"'):
                errors.append(f"unclosed double-quoted frontmatter value for '{key}'")
                fields[key] = stripped
            else:
                inner = stripped[1:-1]
                inner = (
                    inner.replace(r"\\", "\x00")
                    .replace(r"\"", '"')
                    .replace(r"\n", "\n")
                    .replace(r"\t", "\t")
                    .replace("\x00", "\\")
                )
                fields[key] = inner
            i += 1
            continue

        if stripped.startswith("'"):
            if len(stripped) < 2 or not stripped.endswith("'"):
                errors.append(f"unclosed single-quoted frontmatter value for '{key}'")
                fields[key] = stripped
            else:
                fields[key] = stripped[1:-1].replace("''", "'")
            i += 1
            continue

        # Handle nested YAML mappings/lists (e.g. `metadata:\n  version: 1.0`) or multiline plain scalars.
        if not stripped or stripped.startswith("#"):
            nested_lines: list[str] = []
            i += 1
            while i < len(fm_lines):
                nxt = fm_lines[i]
                if not nxt.strip():
                    i += 1
                    continue
                if nxt[0] in (" ", "\t"):
                    nested_lines.append(nxt.strip())
                    i += 1
                    continue
                break
            fields[key] = "\n".join(nested_lines)
            continue

        plain = re.sub(r"[ \t]+#.*$", "", stripped).strip()
        cont_parts = [plain]
        i += 1
        while i < len(fm_lines):
            nxt = fm_lines[i]
            if nxt and nxt[0] in (" ", "\t") and nxt.strip():
                cont_parts.append(nxt.strip())
                i += 1
                continue
            break
        fields[key] = " ".join(cont_parts)

    return fields, errors


def check_broken_symlinks(root: pathlib.Path, tracked: list[str]) -> list[str]:
    violations: list[str] = []
    root_resolved = root.resolve()
    for rel in tracked:
        path = root / rel
        if not path.is_symlink():
            continue
        raw_target = os.readlink(path)
        if not path.exists():
            violations.append(f"broken symlink: {rel} -> {raw_target}")
            continue
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(root_resolved)
        except ValueError:
            violations.append(f"symlink escapes repository root: {rel} -> {raw_target}")
        except OSError as exc:
            violations.append(f"unresolvable symlink: {rel} -> {raw_target} ({exc})")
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
    if agents.is_symlink():
        violations.append("AGENTS.md must be a canonical regular file, not a symlink")
    elif agents.is_file():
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
            fields, fm_errors = parse_frontmatter(text)
            if fm_errors:
                for err in fm_errors:
                    violations.append(f"{skills_rel}/{entry.name}/SKILL.md: {err}")
            if fields or not fm_errors:
                if fields.get("name", "").strip() != entry.name:
                    violations.append(
                        f"{skills_rel}/{entry.name}/SKILL.md: frontmatter name must match '{entry.name}'"
                    )
                if not fields.get("description", "").strip():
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


def _extract_link_targets(line: str) -> list[str]:
    targets: list[str] = []
    for match in MD_LINK_RE.finditer(line):
        label = match.group(1)
        if "![" in label:
            targets.extend(_extract_link_targets(label))
        raw = match.group(2).strip()
        if not raw:
            continue
        if raw.startswith("<") and ">" in raw:
            target = raw[1 : raw.index(">")].strip()
        else:
            target = raw.split()[0]
        targets.append(target)
    return targets


def check_markdown_links(root: pathlib.Path, tracked: list[str], check_all_md: bool) -> list[str]:
    violations: list[str] = []
    root_resolved = root.resolve()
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
        for raw_line in text.splitlines():
            clean_line = strip_inline_code(raw_line)
            for raw_target in _extract_link_targets(clean_line):
                path_part = raw_target.split("#", 1)[0].strip()
                target = urllib.parse.unquote(path_part)
                if not target:
                    continue
                lower = target.lower()
                if lower.startswith(EXTERNAL_SCHEMES) or target.startswith(("/", "#")):
                    continue
                resolved = (doc.parent / target).resolve()
                try:
                    resolved.relative_to(root_resolved)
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
