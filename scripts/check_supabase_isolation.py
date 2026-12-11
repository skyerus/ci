#!/usr/bin/env python3
"""Enforce Supabase namespace isolation for repositories sharing a Supabase project."""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

DDL_OBJECT_RE = re.compile(
    r"\b(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER|DROP)\s+"
    r"(?:TABLE|VIEW|MATERIALIZED\s+VIEW|FUNCTION|PROCEDURE|TYPE|SEQUENCE)\s+"
    r"(?:IF\s+(?:NOT\s+)?EXISTS\s+)?"
    r"([a-zA-Z_][a-zA-Z0-9_\".-]*)",
    re.I,
)
AUTH_DDL_RE = re.compile(
    r"\b(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER|DROP|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+"
    r"(?:TABLE\s+|FUNCTION\s+|TRIGGER\s+)?(?:IF\s+(?:NOT\s+)?EXISTS\s+)?auth\.[a-zA-Z0-9_\"]+",
    re.I,
)
BUCKET_INSERT_RE = re.compile(
    r"INSERT\s+INTO\s+storage\.buckets\b.*?VALUES\s*\(\s*'([^']+)'",
    re.I | re.S,
)


def strip_sql_comments(sql: str) -> str:
    sql = re.sub(r"/\*.*?\*/", "", sql, flags=re.S)
    sql = re.sub(r"--[^\n]*", "", sql)
    return sql


def check_functions(root: pathlib.Path, function_prefix: str) -> list[str]:
    if not function_prefix:
        return []
    fn_root = root / "supabase" / "functions"
    if not fn_root.is_dir():
        return []
    violations: list[str] = []
    for entry in sorted(fn_root.iterdir()):
        if not entry.is_dir() or entry.name.startswith(("_", ".")) or entry.name == "tests":
            continue
        if not entry.name.startswith(function_prefix):
            violations.append(
                f"supabase/functions/{entry.name}: function directory must start with '{function_prefix}'"
            )
    return violations


def check_migrations(
    root: pathlib.Path,
    *,
    object_prefix: str,
    allowed_buckets: set[str],
) -> list[str]:
    mig_root = root / "supabase" / "migrations"
    if not mig_root.is_dir():
        return []
    violations: list[str] = []
    for sql_file in sorted(mig_root.glob("*.sql")):
        rel = sql_file.relative_to(root).as_posix()
        cleaned = strip_sql_comments(sql_file.read_text(encoding="utf-8", errors="replace"))

        for match in AUTH_DDL_RE.finditer(cleaned):
            violations.append(f"{rel}: forbidden mutation of auth schema: {match.group(0).strip()}")

        if object_prefix:
            for match in DDL_OBJECT_RE.finditer(cleaned):
                raw_ident = match.group(1).replace('"', "").strip()
                parts = raw_ident.split(".")
                if len(parts) == 2:
                    schema, name = parts[0].lower(), parts[1]
                else:
                    schema, name = "public", parts[0]
                if schema == "public" and not name.startswith(object_prefix):
                    violations.append(
                        f"{rel}: public object '{raw_ident}' must start with '{object_prefix}'"
                    )
                elif schema not in {"public", "storage", "auth"}:
                    violations.append(
                        f"{rel}: unexpected schema mutation outside public: '{raw_ident}'"
                    )

        if allowed_buckets:
            for match in BUCKET_INSERT_RE.finditer(cleaned):
                bucket = match.group(1)
                if bucket not in allowed_buckets:
                    violations.append(
                        f"{rel}: storage bucket '{bucket}' not in allowed list {sorted(allowed_buckets)}"
                    )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Supabase namespace isolation.")
    parser.add_argument("--root", default=".")
    parser.add_argument("--object-prefix", default="")
    parser.add_argument("--function-prefix", default="")
    parser.add_argument("--allowed-buckets", default="")
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root).resolve()
    buckets = {b.strip() for b in args.allowed_buckets.split(",") if b.strip()}
    violations = []
    violations.extend(check_functions(root, args.function_prefix))
    violations.extend(
        check_migrations(root, object_prefix=args.object_prefix, allowed_buckets=buckets)
    )

    if violations:
        for item in violations:
            print(f"supabase-isolation: {item}", file=sys.stderr)
        return 1
    print("supabase-isolation: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
