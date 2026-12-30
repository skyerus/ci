#!/usr/bin/env python3
"""Enforce Supabase namespace isolation for repositories sharing a Supabase project."""
from __future__ import annotations

import argparse
import dataclasses
import pathlib
import re
import sys
import tomllib

DOLLAR_TAG_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
TWO_CHAR_OPS = {"||", "::", "!=", "<>", "<=", ">=", "->", "->>", "#>"}
DDL_OBJECT_KINDS = {
    "TABLE",
    "VIEW",
    "FUNCTION",
    "PROCEDURE",
    "TYPE",
    "SEQUENCE",
    "DOMAIN",
    "AGGREGATE",
}
CREATE_MODIFIERS = {
    "TEMP",
    "TEMPORARY",
    "GLOBAL",
    "LOCAL",
    "UNLOGGED",
    "FOREIGN",
    "RECURSIVE",
    "UNIQUE",
    "CONSTRAINT",
}
SELECT_CLAUSE_TERMINATORS = {
    "FROM",
    "WHERE",
    "GROUP",
    "HAVING",
    "WINDOW",
    "ORDER",
    "LIMIT",
    "OFFSET",
    "FETCH",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "ON",
    "RETURNING",
    "FOR",
}
CTE_MAIN_VERBS = {"SELECT", "VALUES", "TABLE", "INSERT", "UPDATE", "DELETE", "MERGE"}


@dataclasses.dataclass(frozen=True)
class Token:
    kind: str  # WORD, QIDENT, STRING, NUMBER, OP, PUNCT
    value: str
    raw: str


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_"


def _is_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _consume_single_quoted(sql: str, start: int, *, escape_backslash: bool) -> tuple[str, int]:
    """Consume a single-quoted SQL string starting at the opening quote."""
    n = len(sql)
    i = start + 1
    chars: list[str] = []
    escape_map = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "'": "'", "\\": "\\"}
    while i < n:
        ch = sql[i]
        if escape_backslash and ch == "\\" and i + 1 < n:
            nxt = sql[i + 1]
            chars.append(escape_map.get(nxt, nxt))
            i += 2
            continue
        if ch == "'":
            if i + 1 < n and sql[i + 1] == "'":
                chars.append("'")
                i += 2
                continue
            i += 1
            break
        chars.append(ch)
        i += 1
    return "".join(chars), i


def _consume_double_quoted(sql: str, start: int) -> tuple[str, int]:
    """Consume a double-quoted SQL identifier starting at the opening quote."""
    n = len(sql)
    i = start + 1
    chars: list[str] = []
    while i < n:
        ch = sql[i]
        if ch == '"':
            if i + 1 < n and sql[i + 1] == '"':
                chars.append('"')
                i += 2
                continue
            i += 1
            break
        chars.append(ch)
        i += 1
    return "".join(chars), i


def _consume_block_comment(sql: str, start: int) -> int:
    """Consume a PostgreSQL block comment (supporting nesting) starting at /*."""
    n = len(sql)
    i = start + 2
    depth = 1
    while i < n and depth > 0:
        if sql[i : i + 2] == "/*":
            depth += 1
            i += 2
        elif sql[i : i + 2] == "*/":
            depth -= 1
            i += 2
        else:
            i += 1
    return i


def strip_sql_comments(sql: str) -> str:
    """Strip SQL line and nested block comments only outside quoted literals/identifiers."""
    out: list[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        if ch in ("e", "E") and i + 1 < n and sql[i + 1] == "'" and (i == 0 or not _is_ident_part(sql[i - 1])):
            _, end = _consume_single_quoted(sql, i + 1, escape_backslash=True)
            out.append(sql[i:end])
            i = end
            continue
        if ch == "'":
            _, end = _consume_single_quoted(sql, i, escape_backslash=False)
            out.append(sql[i:end])
            i = end
            continue
        if ch == '"':
            _, end = _consume_double_quoted(sql, i)
            out.append(sql[i:end])
            i = end
            continue
        if ch == "$":
            match = DOLLAR_TAG_RE.match(sql, i)
            if match:
                tag = match.group(0)
                close = sql.find(tag, match.end())
                end = n if close == -1 else close + len(tag)
                out.append(sql[i:end])
                i = end
                continue
        if sql[i : i + 2] == "--":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            if i == n:
                out.append(" ")
            continue
        if sql[i : i + 2] == "/*":
            i = _consume_block_comment(sql, i)
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def tokenize_sql(sql: str) -> list[Token]:
    """Tokenize PostgreSQL SQL while respecting quotes, dollar quotes, and nested comments."""
    tokens: list[Token] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        if sql[i : i + 2] == "--":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        if sql[i : i + 2] == "/*":
            i = _consume_block_comment(sql, i)
            continue
        if ch in ("e", "E") and i + 1 < n and sql[i + 1] == "'" and (i == 0 or not _is_ident_part(sql[i - 1])):
            val, end = _consume_single_quoted(sql, i + 1, escape_backslash=True)
            tokens.append(Token("STRING", val, sql[i:end]))
            i = end
            continue
        if ch == "'":
            val, end = _consume_single_quoted(sql, i, escape_backslash=False)
            tokens.append(Token("STRING", val, sql[i:end]))
            i = end
            continue
        if ch == '"':
            val, end = _consume_double_quoted(sql, i)
            tokens.append(Token("QIDENT", val, sql[i:end]))
            i = end
            continue
        if ch == "$":
            match = DOLLAR_TAG_RE.match(sql, i)
            if match:
                tag = match.group(0)
                body_start = match.end()
                close = sql.find(tag, body_start)
                if close == -1:
                    val = sql[body_start:]
                    end = n
                else:
                    val = sql[body_start:close]
                    end = close + len(tag)
                tokens.append(Token("STRING", val, sql[i:end]))
                i = end
                continue
        if ch.isdigit():
            start = i
            i += 1
            while i < n and (sql[i].isdigit() or sql[i] == "."):
                i += 1
            raw = sql[start:i]
            tokens.append(Token("NUMBER", raw, raw))
            continue
        if _is_ident_start(ch):
            start = i
            i += 1
            while i < n and _is_ident_part(sql[i]):
                i += 1
            raw = sql[start:i]
            tokens.append(Token("WORD", raw, raw))
            continue
        if sql[i : i + 3] == "->>":
            tokens.append(Token("OP", "->>", "->>"))
            i += 3
            continue
        if sql[i : i + 2] in TWO_CHAR_OPS:
            op = sql[i : i + 2]
            tokens.append(Token("OP", op, op))
            i += 2
            continue
        tokens.append(Token("PUNCT", ch, ch))
        i += 1
    return tokens


def _is_kw(tok: Token, word: str) -> bool:
    return tok.kind == "WORD" and tok.value.upper() == word


def _is_punct(tok: Token, ch: str) -> bool:
    return tok.kind == "PUNCT" and tok.value == ch


def _is_op(tok: Token, op: str) -> bool:
    return tok.kind == "OP" and tok.value == op


def _is_ident(tok: Token) -> bool:
    return tok.kind in ("WORD", "QIDENT")


def _find_matching_paren(tokens: list[Token], open_idx: int) -> int:
    """Return index of the closing ')' matching tokens[open_idx], or len(tokens) if unclosed."""
    depth = 0
    for idx in range(open_idx, len(tokens)):
        if _is_punct(tokens[idx], "("):
            depth += 1
        elif _is_punct(tokens[idx], ")"):
            depth -= 1
            if depth == 0:
                return idx
    return len(tokens)


def _skip_balanced(tokens: list[Token], idx: int) -> int:
    if idx < len(tokens) and _is_punct(tokens[idx], "("):
        end = _find_matching_paren(tokens, idx)
        return min(end + 1, len(tokens))
    return idx


def _split_statements(tokens: list[Token]) -> list[list[Token]]:
    stmts: list[list[Token]] = []
    current: list[Token] = []
    paren_depth = 0
    for tok in tokens:
        if _is_punct(tok, "("):
            paren_depth += 1
            current.append(tok)
        elif _is_punct(tok, ")"):
            paren_depth = max(0, paren_depth - 1)
            current.append(tok)
        elif _is_punct(tok, ";") and paren_depth == 0:
            if current:
                stmts.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        stmts.append(current)
    return stmts


def _split_top_level_commas(tokens: list[Token]) -> list[list[Token]]:
    parts: list[list[Token]] = []
    current: list[Token] = []
    paren_depth = 0
    bracket_depth = 0
    for tok in tokens:
        if _is_punct(tok, "("):
            paren_depth += 1
            current.append(tok)
        elif _is_punct(tok, ")"):
            paren_depth = max(0, paren_depth - 1)
            current.append(tok)
        elif _is_punct(tok, "["):
            bracket_depth += 1
            current.append(tok)
        elif _is_punct(tok, "]"):
            bracket_depth = max(0, bracket_depth - 1)
            current.append(tok)
        elif _is_punct(tok, ",") and paren_depth == 0 and bracket_depth == 0:
            parts.append(current)
            current = []
        else:
            current.append(tok)
    if current or parts:
        parts.append(current)
    return parts


def _read_qualified_name(tokens: list[Token], idx: int) -> tuple[list[Token], int] | None:
    if idx >= len(tokens) or not _is_ident(tokens[idx]):
        return None
    parts = [tokens[idx]]
    idx += 1
    while idx + 1 < len(tokens) and _is_punct(tokens[idx], ".") and _is_ident(tokens[idx + 1]):
        parts.append(tokens[idx + 1])
        idx += 2
    return parts, idx


def _split_schema_and_name(ident_tokens: list[Token]) -> tuple[str, str, bool, str]:
    display = ".".join(tok.value for tok in ident_tokens)
    if len(ident_tokens) >= 2:
        schema = ident_tokens[-2].value.lower()
        name_tok = ident_tokens[-1]
    else:
        schema = "public"
        name_tok = ident_tokens[0]
    return schema, name_tok.value, name_tok.kind == "QIDENT", display


def _check_target(
    rel: str,
    ident_tokens: list[Token],
    *,
    object_prefix: str,
    action: str,
    allow_storage_policy: bool = False,
    check_public_prefix: bool = True,
) -> list[str]:
    schema, name, is_quoted, display = _split_schema_and_name(ident_tokens)
    if schema == "auth":
        return [f"{rel}: forbidden mutation of auth schema: {action} {display}"]
    if schema == "storage":
        if allow_storage_policy and name.lower() in {"objects", "buckets"}:
            return []
        return [f"{rel}: forbidden mutation of storage schema: {action} {display}"]
    if schema == "public":
        if object_prefix and check_public_prefix:
            matches = (
                name.startswith(object_prefix)
                if is_quoted
                else name.lower().startswith(object_prefix.lower())
            )
            if not matches:
                return [f"{rel}: public object '{display}' must start with '{object_prefix}'"]
        return []
    if object_prefix:
        return [f"{rel}: unexpected schema mutation outside public: '{display}'"]
    return []


def _check_schema_name(
    rel: str,
    schema_name: str,
    *,
    object_prefix: str,
    action: str,
) -> list[str]:
    lower = schema_name.lower()
    if lower == "auth":
        return [f"{rel}: forbidden mutation of auth schema: {action} {schema_name}"]
    if lower == "storage":
        return [f"{rel}: forbidden mutation of storage schema: {action} {schema_name}"]
    if lower == "public" and action.startswith(("DROP", "ALTER")):
        return [f"{rel}: forbidden mutation of public schema: {action} {schema_name}"]
    if lower != "public" and object_prefix:
        return [f"{rel}: unexpected schema mutation outside public: '{schema_name}'"]
    return []


def _eval_sql_string_expr(expr: list[Token]) -> str | None:
    """Statically evaluate literal SQL string expressions (including casts and ||)."""
    if not expr:
        return None
    while (
        len(expr) >= 2
        and _is_punct(expr[0], "(")
        and _find_matching_paren(expr, 0) == len(expr) - 1
    ):
        expr = expr[1:-1]
    if not expr:
        return None

    # Split on top-level || concatenation operator.
    concat_parts: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    for tok in expr:
        if _is_punct(tok, "("):
            depth += 1
            cur.append(tok)
        elif _is_punct(tok, ")"):
            depth = max(0, depth - 1)
            cur.append(tok)
        elif _is_op(tok, "||") and depth == 0:
            concat_parts.append(cur)
            cur = []
        else:
            cur.append(tok)
    if concat_parts:
        concat_parts.append(cur)
        resolved_parts: list[str] = []
        for part in concat_parts:
            val = _eval_sql_string_expr(part)
            if val is None:
                return None
            resolved_parts.append(val)
        return "".join(resolved_parts)

    # Strip top-level trailing ::type cast.
    depth = 0
    for idx, tok in enumerate(expr):
        if _is_punct(tok, "("):
            depth += 1
        elif _is_punct(tok, ")"):
            depth = max(0, depth - 1)
        elif _is_op(tok, "::") and depth == 0:
            return _eval_sql_string_expr(expr[:idx])

    # Unwrap CAST(<expr> AS <type>).
    if (
        len(expr) >= 4
        and _is_kw(expr[0], "CAST")
        and _is_punct(expr[1], "(")
        and _find_matching_paren(expr, 1) == len(expr) - 1
    ):
        inner = expr[2:-1]
        depth = 0
        for idx, tok in enumerate(inner):
            if _is_punct(tok, "("):
                depth += 1
            elif _is_punct(tok, ")"):
                depth = max(0, depth - 1)
            elif _is_kw(tok, "AS") and depth == 0:
                return _eval_sql_string_expr(inner[:idx])

    if all(tok.kind == "STRING" for tok in expr):
        return "".join(tok.value for tok in expr)
    return None


def _check_bucket_expr(
    rel: str,
    expr: list[Token],
    allowed_buckets: set[str],
) -> list[str]:
    bucket = _eval_sql_string_expr(expr)
    if bucket is None:
        raw_expr = " ".join(tok.raw for tok in expr).strip() or "<empty>"
        return [
            f"{rel}: storage.buckets insert uses non-literal bucket id '{raw_expr}' "
            f"(allowed: {sorted(allowed_buckets)})"
        ]
    if bucket not in allowed_buckets:
        return [f"{rel}: storage bucket '{bucket}' not in allowed list {sorted(allowed_buckets)}"]
    return []


def _check_storage_buckets_insert(
    rel: str,
    tokens: list[Token],
    idx: int,
    allowed_buckets: set[str],
) -> list[str]:
    if not allowed_buckets:
        return []

    # Optional table alias: INSERT INTO storage.buckets AS b (...)
    if idx + 1 < len(tokens) and _is_kw(tokens[idx], "AS") and _is_ident(tokens[idx + 1]):
        idx += 2

    columns: list[str] | None = None
    if idx < len(tokens) and _is_punct(tokens[idx], "("):
        end_col = _find_matching_paren(tokens, idx)
        col_groups = _split_top_level_commas(tokens[idx + 1 : end_col])
        columns = []
        for grp in col_groups:
            if grp and _is_ident(grp[0]):
                columns.append(grp[0].value.lower())
        idx = end_col + 1

    if columns is None:
        bucket_col_idx = 0
    elif "id" in columns:
        bucket_col_idx = columns.index("id")
    elif "name" in columns:
        bucket_col_idx = columns.index("name")
    else:
        return [f"{rel}: storage.buckets insert does not specify 'id' or 'name' column"]

    # Optional OVERRIDING { SYSTEM | USER } VALUE
    if (
        idx + 2 < len(tokens)
        and _is_kw(tokens[idx], "OVERRIDING")
        and (_is_kw(tokens[idx + 1], "SYSTEM") or _is_kw(tokens[idx + 1], "USER"))
        and _is_kw(tokens[idx + 2], "VALUE")
    ):
        idx += 3

    # Unwrap parenthesized VALUES/SELECT source if present.
    source_tokens = tokens[idx:]
    while (
        len(source_tokens) >= 2
        and _is_punct(source_tokens[0], "(")
        and _find_matching_paren(source_tokens, 0) == len(source_tokens) - 1
    ):
        source_tokens = source_tokens[1:-1]
    if not source_tokens:
        return [f"{rel}: unverifiable storage.buckets insert"]

    violations: list[str] = []
    if _is_kw(source_tokens[0], "VALUES"):
        pos = 1
        saw_tuple = False
        while pos < len(source_tokens) and _is_punct(source_tokens[pos], "("):
            saw_tuple = True
            end_tuple = _find_matching_paren(source_tokens, pos)
            exprs = _split_top_level_commas(source_tokens[pos + 1 : end_tuple])
            if bucket_col_idx >= len(exprs):
                violations.append(
                    f"{rel}: storage.buckets VALUES tuple is missing bucket id at position {bucket_col_idx}"
                )
            else:
                violations.extend(_check_bucket_expr(rel, exprs[bucket_col_idx], allowed_buckets))
            pos = end_tuple + 1
            if pos < len(source_tokens) and _is_punct(source_tokens[pos], ","):
                pos += 1
            else:
                break
        if not saw_tuple:
            violations.append(f"{rel}: unverifiable storage.buckets VALUES clause")
        return violations

    if _is_kw(source_tokens[0], "SELECT"):
        pos = 0
        while pos < len(source_tokens) and _is_kw(source_tokens[pos], "SELECT"):
            pos += 1
            if pos < len(source_tokens) and _is_kw(source_tokens[pos], "ALL"):
                pos += 1
            elif pos < len(source_tokens) and _is_kw(source_tokens[pos], "DISTINCT"):
                pos += 1
                if pos < len(source_tokens) and _is_kw(source_tokens[pos], "ON"):
                    pos = _skip_balanced(source_tokens, pos + 1)

            select_start = pos
            depth = 0
            while pos < len(source_tokens):
                tok = source_tokens[pos]
                if _is_punct(tok, "("):
                    depth += 1
                elif _is_punct(tok, ")"):
                    depth = max(0, depth - 1)
                elif depth == 0 and tok.kind == "WORD" and tok.value.upper() in SELECT_CLAUSE_TERMINATORS:
                    break
                pos += 1

            exprs = _split_top_level_commas(source_tokens[select_start:pos])
            if bucket_col_idx >= len(exprs):
                violations.append(
                    f"{rel}: storage.buckets SELECT list is missing bucket id at position {bucket_col_idx}"
                )
            else:
                # Strip optional trailing `AS alias` or bare alias on the select item.
                item = exprs[bucket_col_idx]
                item_clean = _strip_select_alias(item)
                violations.extend(_check_bucket_expr(rel, item_clean, allowed_buckets))

            # Advance to next UNION [ALL | DISTINCT] SELECT if any.
            depth = 0
            found_union = False
            while pos < len(source_tokens):
                tok = source_tokens[pos]
                if _is_punct(tok, "("):
                    depth += 1
                elif _is_punct(tok, ")"):
                    depth = max(0, depth - 1)
                elif depth == 0 and _is_kw(tok, "UNION"):
                    pos += 1
                    if pos < len(source_tokens) and (
                        _is_kw(source_tokens[pos], "ALL") or _is_kw(source_tokens[pos], "DISTINCT")
                    ):
                        pos += 1
                    found_union = True
                    break
                pos += 1
            if not found_union:
                break
        return violations

    return [f"{rel}: unverifiable storage.buckets insert source '{source_tokens[0].raw}'"]


def _strip_select_alias(item: list[Token]) -> list[Token]:
    if len(item) >= 3 and _is_kw(item[-2], "AS") and _is_ident(item[-1]):
        return item[:-2]
    if len(item) >= 2 and item[0].kind == "STRING" and _is_ident(item[-1]) and item[-2].kind != "OP":
        return item[:-1]
    return item


def _skip_if_exists_or_not_exists(tokens: list[Token], idx: int) -> int:
    if idx + 2 < len(tokens) and _is_kw(tokens[idx], "IF") and _is_kw(tokens[idx + 1], "NOT") and _is_kw(tokens[idx + 2], "EXISTS"):
        return idx + 3
    if idx + 1 < len(tokens) and _is_kw(tokens[idx], "IF") and _is_kw(tokens[idx + 1], "EXISTS"):
        return idx + 2
    return idx


def _find_top_level_kw(tokens: list[Token], start: int, keyword: str) -> int | None:
    depth = 0
    for idx in range(start, len(tokens)):
        tok = tokens[idx]
        if _is_punct(tok, "("):
            depth += 1
        elif _is_punct(tok, ")"):
            depth = max(0, depth - 1)
        elif depth == 0 and _is_kw(tok, keyword):
            return idx
    return None


def _analyze_statement(
    rel: str,
    tokens: list[Token],
    *,
    object_prefix: str,
    allowed_buckets: set[str],
) -> list[str]:
    if not tokens:
        return []
    violations: list[str] = []
    first = tokens[0]

    # WITH [RECURSIVE] cte_name AS (...) <main_stmt>
    if _is_kw(first, "WITH"):
        idx = 1
        if idx < len(tokens) and _is_kw(tokens[idx], "RECURSIVE"):
            idx += 1
        while idx < len(tokens):
            if not _is_ident(tokens[idx]):
                break
            idx += 1
            if idx < len(tokens) and _is_punct(tokens[idx], "("):
                idx = _skip_balanced(tokens, idx)
            if idx >= len(tokens) or not _is_kw(tokens[idx], "AS"):
                break
            idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "NOT"):
                idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "MATERIALIZED"):
                idx += 1
            if idx >= len(tokens) or not _is_punct(tokens[idx], "("):
                break
            end_idx = _find_matching_paren(tokens, idx)
            inner = tokens[idx + 1 : end_idx]
            if inner:
                violations.extend(
                    _analyze_statement(
                        rel,
                        inner,
                        object_prefix=object_prefix,
                        allowed_buckets=allowed_buckets,
                    )
                )
            idx = end_idx + 1
            while idx < len(tokens) and not _is_punct(tokens[idx], ",") and not (
                tokens[idx].kind == "WORD" and tokens[idx].value.upper() in CTE_MAIN_VERBS
            ):
                idx += 1
            if idx < len(tokens) and _is_punct(tokens[idx], ","):
                idx += 1
                continue
            break
        if idx < len(tokens):
            violations.extend(
                _analyze_statement(
                    rel,
                    tokens[idx:],
                    object_prefix=object_prefix,
                    allowed_buckets=allowed_buckets,
                )
            )
        return violations

    # CREATE ...
    if _is_kw(first, "CREATE"):
        idx = 1
        while idx < len(tokens):
            if _is_kw(tokens[idx], "OR") and idx + 1 < len(tokens) and _is_kw(tokens[idx + 1], "REPLACE"):
                idx += 2
                continue
            if tokens[idx].kind == "WORD" and tokens[idx].value.upper() in CREATE_MODIFIERS:
                idx += 1
                continue
            break
        if idx >= len(tokens):
            return []

        obj_word = tokens[idx].value.upper() if tokens[idx].kind == "WORD" else ""
        if obj_word == "MATERIALIZED" and idx + 1 < len(tokens) and _is_kw(tokens[idx + 1], "VIEW"):
            obj_type = "MATERIALIZED VIEW"
            idx += 2
        elif obj_word in DDL_OBJECT_KINDS:
            obj_type = obj_word
            idx += 1
        elif obj_word == "TRIGGER":
            idx += 1
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            on_idx = _find_top_level_kw(tokens, idx, "ON")
            if on_idx is not None:
                parsed = _read_qualified_name(tokens, on_idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(rel, parsed[0], object_prefix=object_prefix, action="CREATE TRIGGER")
                    )
            return violations
        elif obj_word == "POLICY":
            idx += 1
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "ON"):
                parsed = _read_qualified_name(tokens, idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(
                            rel,
                            parsed[0],
                            object_prefix=object_prefix,
                            action="CREATE POLICY",
                            allow_storage_policy=True,
                        )
                    )
            return violations
        elif obj_word == "INDEX":
            idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "CONCURRENTLY"):
                idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            if idx < len(tokens) and not _is_kw(tokens[idx], "ON") and _is_ident(tokens[idx]):
                idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "ON"):
                idx += 1
                if idx < len(tokens) and _is_kw(tokens[idx], "ONLY"):
                    idx += 1
                parsed = _read_qualified_name(tokens, idx)
                if parsed:
                    violations.extend(
                        _check_target(rel, parsed[0], object_prefix=object_prefix, action="CREATE INDEX")
                    )
            return violations
        elif obj_word == "RULE":
            idx += 1
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            to_idx = _find_top_level_kw(tokens, idx, "TO")
            if to_idx is not None:
                parsed = _read_qualified_name(tokens, to_idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(rel, parsed[0], object_prefix=object_prefix, action="CREATE RULE")
                    )
            return violations
        elif obj_word == "SCHEMA":
            idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            if idx < len(tokens) and _is_kw(tokens[idx], "AUTHORIZATION"):
                idx += 1
            if idx < len(tokens) and _is_ident(tokens[idx]):
                violations.extend(
                    _check_schema_name(
                        rel, tokens[idx].value, object_prefix=object_prefix, action="CREATE SCHEMA"
                    )
                )
            return violations
        else:
            return []

        idx = _skip_if_exists_or_not_exists(tokens, idx)
        parsed = _read_qualified_name(tokens, idx)
        if parsed:
            violations.extend(
                _check_target(rel, parsed[0], object_prefix=object_prefix, action=f"CREATE {obj_type}")
            )
        return violations

    # ALTER ...
    if _is_kw(first, "ALTER"):
        idx = 1
        if idx < len(tokens) and _is_kw(tokens[idx], "FOREIGN"):
            idx += 1
        if idx >= len(tokens):
            return []
        obj_word = tokens[idx].value.upper() if tokens[idx].kind == "WORD" else ""
        if obj_word == "MATERIALIZED" and idx + 1 < len(tokens) and _is_kw(tokens[idx + 1], "VIEW"):
            obj_type = "MATERIALIZED VIEW"
            idx += 2
        elif obj_word in DDL_OBJECT_KINDS:
            obj_type = obj_word
            idx += 1
        elif obj_word == "TRIGGER":
            idx += 1
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            on_idx = _find_top_level_kw(tokens, idx, "ON")
            if on_idx is not None:
                parsed = _read_qualified_name(tokens, on_idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(rel, parsed[0], object_prefix=object_prefix, action="ALTER TRIGGER")
                    )
            return violations
        elif obj_word == "POLICY":
            idx += 1
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "ON"):
                parsed = _read_qualified_name(tokens, idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(
                            rel,
                            parsed[0],
                            object_prefix=object_prefix,
                            action="ALTER POLICY",
                            allow_storage_policy=True,
                        )
                    )
            return violations
        elif obj_word == "INDEX":
            idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            parsed = _read_qualified_name(tokens, idx)
            if parsed:
                violations.extend(
                    _check_target(
                        rel,
                        parsed[0],
                        object_prefix=object_prefix,
                        action="ALTER INDEX",
                        check_public_prefix=False,
                    )
                )
            return violations
        elif obj_word == "SCHEMA":
            idx += 1
            if idx < len(tokens) and _is_ident(tokens[idx]):
                violations.extend(
                    _check_schema_name(
                        rel, tokens[idx].value, object_prefix=object_prefix, action="ALTER SCHEMA"
                    )
                )
            return violations
        else:
            return []

        # Skip optional IF EXISTS and/or ONLY (e.g., pg_dump's `ALTER TABLE ONLY public.<prefix>_...`).
        while idx < len(tokens):
            next_idx = _skip_if_exists_or_not_exists(tokens, idx)
            if next_idx != idx:
                idx = next_idx
                continue
            if _is_kw(tokens[idx], "ONLY"):
                idx += 1
                continue
            break

        parsed = _read_qualified_name(tokens, idx)
        if parsed:
            orig_tokens, rest_idx = parsed
            violations.extend(
                _check_target(rel, orig_tokens, object_prefix=object_prefix, action=f"ALTER {obj_type}")
            )
            orig_schema, orig_name, _, _ = _split_schema_and_name(orig_tokens)
            # Check RENAME TO <new_name> and SET SCHEMA <new_schema> at top level.
            depth = 0
            scan = rest_idx
            while scan < len(tokens):
                tok = tokens[scan]
                if _is_punct(tok, "("):
                    depth += 1
                elif _is_punct(tok, ")"):
                    depth = max(0, depth - 1)
                elif depth == 0 and _is_kw(tok, "RENAME") and scan + 2 < len(tokens) and _is_kw(tokens[scan + 1], "TO") and _is_ident(tokens[scan + 2]):
                    renamed_tokens = [Token("WORD", orig_schema, orig_schema), tokens[scan + 2]]
                    violations.extend(
                        _check_target(rel, renamed_tokens, object_prefix=object_prefix, action=f"ALTER {obj_type} RENAME TO")
                    )
                elif depth == 0 and _is_kw(tok, "SET") and scan + 2 < len(tokens) and _is_kw(tokens[scan + 1], "SCHEMA") and _is_ident(tokens[scan + 2]):
                    moved_tokens = [tokens[scan + 2], Token("WORD", orig_name, orig_name)]
                    violations.extend(
                        _check_target(rel, moved_tokens, object_prefix=object_prefix, action=f"ALTER {obj_type} SET SCHEMA")
                    )
                scan += 1
        return violations

    # DROP ...
    if _is_kw(first, "DROP"):
        idx = 1
        if idx < len(tokens) and _is_kw(tokens[idx], "FOREIGN"):
            idx += 1
        if idx >= len(tokens):
            return []
        obj_word = tokens[idx].value.upper() if tokens[idx].kind == "WORD" else ""
        if obj_word == "MATERIALIZED" and idx + 1 < len(tokens) and _is_kw(tokens[idx + 1], "VIEW"):
            obj_type = "MATERIALIZED VIEW"
            idx += 2
        elif obj_word in DDL_OBJECT_KINDS:
            obj_type = obj_word
            idx += 1
        elif obj_word == "TRIGGER":
            idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            on_idx = _find_top_level_kw(tokens, idx, "ON")
            if on_idx is not None:
                parsed = _read_qualified_name(tokens, on_idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(rel, parsed[0], object_prefix=object_prefix, action="DROP TRIGGER")
                    )
            return violations
        elif obj_word == "POLICY":
            idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "ON"):
                parsed = _read_qualified_name(tokens, idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(
                            rel,
                            parsed[0],
                            object_prefix=object_prefix,
                            action="DROP POLICY",
                            allow_storage_policy=True,
                        )
                    )
            return violations
        elif obj_word == "RULE":
            idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            if idx < len(tokens) and _is_ident(tokens[idx]):
                idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "ON"):
                parsed = _read_qualified_name(tokens, idx + 1)
                if parsed:
                    violations.extend(
                        _check_target(rel, parsed[0], object_prefix=object_prefix, action="DROP RULE")
                    )
            return violations
        elif obj_word == "INDEX":
            idx += 1
            if idx < len(tokens) and _is_kw(tokens[idx], "CONCURRENTLY"):
                idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            while idx < len(tokens):
                parsed = _read_qualified_name(tokens, idx)
                if not parsed:
                    break
                violations.extend(
                    _check_target(
                        rel,
                        parsed[0],
                        object_prefix=object_prefix,
                        action="DROP INDEX",
                        check_public_prefix=False,
                    )
                )
                idx = parsed[1]
                if idx < len(tokens) and _is_punct(tokens[idx], ","):
                    idx += 1
                    continue
                break
            return violations
        elif obj_word == "SCHEMA":
            idx += 1
            idx = _skip_if_exists_or_not_exists(tokens, idx)
            while idx < len(tokens) and _is_ident(tokens[idx]):
                if tokens[idx].kind == "WORD" and tokens[idx].value.upper() in {"CASCADE", "RESTRICT"}:
                    break
                violations.extend(
                    _check_schema_name(
                        rel, tokens[idx].value, object_prefix=object_prefix, action="DROP SCHEMA"
                    )
                )
                idx += 1
                if idx < len(tokens) and _is_punct(tokens[idx], ","):
                    idx += 1
                    continue
                break
            return violations
        else:
            return []

        idx = _skip_if_exists_or_not_exists(tokens, idx)
        while idx < len(tokens):
            if tokens[idx].kind == "WORD" and tokens[idx].value.upper() in {"CASCADE", "RESTRICT"}:
                break
            parsed = _read_qualified_name(tokens, idx)
            if not parsed:
                break
            violations.extend(
                _check_target(rel, parsed[0], object_prefix=object_prefix, action=f"DROP {obj_type}")
            )
            idx = parsed[1]
            if obj_type in {"FUNCTION", "PROCEDURE", "AGGREGATE"} and idx < len(tokens) and _is_punct(tokens[idx], "("):
                idx = _skip_balanced(tokens, idx)
            if idx < len(tokens) and _is_punct(tokens[idx], ","):
                idx += 1
                continue
            break
        return violations

    # REFRESH MATERIALIZED VIEW [CONCURRENTLY] <target>
    if (
        _is_kw(first, "REFRESH")
        and len(tokens) >= 4
        and _is_kw(tokens[1], "MATERIALIZED")
        and _is_kw(tokens[2], "VIEW")
    ):
        idx = 3
        if idx < len(tokens) and _is_kw(tokens[idx], "CONCURRENTLY"):
            idx += 1
        parsed = _read_qualified_name(tokens, idx)
        if parsed:
            violations.extend(
                _check_target(
                    rel, parsed[0], object_prefix=object_prefix, action="REFRESH MATERIALIZED VIEW"
                )
            )
        return violations

    # TRUNCATE [TABLE] [ONLY] <target> [, ...]
    if _is_kw(first, "TRUNCATE"):
        idx = 1
        if idx < len(tokens) and _is_kw(tokens[idx], "TABLE"):
            idx += 1
        while idx < len(tokens):
            if _is_kw(tokens[idx], "ONLY"):
                idx += 1
            if idx >= len(tokens) or (
                tokens[idx].kind == "WORD"
                and tokens[idx].value.upper() in {"RESTART", "CONTINUE", "CASCADE", "RESTRICT"}
            ):
                break
            parsed = _read_qualified_name(tokens, idx)
            if not parsed:
                break
            violations.extend(
                _check_target(rel, parsed[0], object_prefix=object_prefix, action="TRUNCATE")
            )
            idx = parsed[1]
            if idx < len(tokens) and _is_punct(tokens[idx], ","):
                idx += 1
                continue
            break
        return violations

    # INSERT INTO <target> ...
    if _is_kw(first, "INSERT") and len(tokens) >= 3 and _is_kw(tokens[1], "INTO"):
        parsed = _read_qualified_name(tokens, 2)
        if parsed:
            ident_tokens, after_idx = parsed
            schema, name, _, _ = _split_schema_and_name(ident_tokens)
            if schema == "storage" and name.lower() == "buckets":
                violations.extend(
                    _check_storage_buckets_insert(rel, tokens, after_idx, allowed_buckets)
                )
            else:
                violations.extend(
                    _check_target(rel, ident_tokens, object_prefix=object_prefix, action="INSERT INTO")
                )
        return violations

    # UPDATE [ONLY] <target> ...
    if _is_kw(first, "UPDATE"):
        idx = 1
        if idx < len(tokens) and _is_kw(tokens[idx], "ONLY"):
            idx += 1
        parsed = _read_qualified_name(tokens, idx)
        if parsed:
            violations.extend(
                _check_target(rel, parsed[0], object_prefix=object_prefix, action="UPDATE")
            )
        return violations

    # DELETE FROM [ONLY] <target> ...
    if _is_kw(first, "DELETE") and len(tokens) >= 3 and _is_kw(tokens[1], "FROM"):
        idx = 2
        if idx < len(tokens) and _is_kw(tokens[idx], "ONLY"):
            idx += 1
        parsed = _read_qualified_name(tokens, idx)
        if parsed:
            violations.extend(
                _check_target(rel, parsed[0], object_prefix=object_prefix, action="DELETE FROM")
            )
        return violations

    # MERGE INTO [ONLY] <target> ...
    if _is_kw(first, "MERGE") and len(tokens) >= 3 and _is_kw(tokens[1], "INTO"):
        idx = 2
        if idx < len(tokens) and _is_kw(tokens[idx], "ONLY"):
            idx += 1
        parsed = _read_qualified_name(tokens, idx)
        if parsed:
            violations.extend(
                _check_target(rel, parsed[0], object_prefix=object_prefix, action="MERGE INTO")
            )
        return violations

    return violations


def _collect_sql_files(root: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()

    def _add(path: pathlib.Path) -> None:
        resolved = path.resolve()
        if resolved not in seen and path.is_file():
            seen.add(resolved)
            found.append(path)

    mig_root = root / "supabase" / "migrations"
    if mig_root.is_dir():
        for entry in sorted(mig_root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
            if entry.is_file() and entry.suffix.lower() == ".sql":
                _add(entry)

    sb_root = root / "supabase"
    if sb_root.is_dir():
        for entry in sorted(sb_root.iterdir(), key=lambda p: p.relative_to(root).as_posix()):
            if entry.is_file() and entry.name.lower() == "seed.sql":
                _add(entry)

    return found


def _discover_function_dirs(root: pathlib.Path) -> list[str]:
    fn_root = root / "supabase" / "functions"
    if not fn_root.is_dir():
        return []
    return [
        entry.name
        for entry in sorted(fn_root.iterdir())
        if entry.is_dir() and not entry.name.startswith(("_", ".")) and entry.name != "tests"
    ]


def check_functions(root: pathlib.Path, function_prefix: str) -> list[str]:
    if not function_prefix:
        return []
    violations: list[str] = []
    for name in _discover_function_dirs(root):
        if not name.startswith(function_prefix):
            violations.append(
                f"supabase/functions/{name}: function directory must start with '{function_prefix}'"
            )
    return violations


def check_config_toml_parity(root: pathlib.Path, function_prefix: str = "") -> list[str]:
    """Verify every deployed edge function has a [functions.<name>] entry declaring verify_jwt."""
    fn_root = root / "supabase" / "functions"
    config_path = root / "supabase" / "config.toml"
    if not fn_root.is_dir() or not config_path.is_file():
        return []

    try:
        parsed = tomllib.loads(config_path.read_text(encoding="utf-8", errors="replace"))
    except tomllib.TOMLDecodeError as exc:
        return [f"supabase/config.toml: invalid TOML ({exc})"]

    functions_cfg = parsed.get("functions")
    if functions_cfg is None:
        functions_cfg = {}
    elif not isinstance(functions_cfg, dict):
        return ["supabase/config.toml: [functions] must be a table"]

    violations: list[str] = []
    for name in _discover_function_dirs(root):
        block = functions_cfg.get(name)
        if not isinstance(block, dict):
            violations.append(
                f"supabase/config.toml: missing [functions.{name}] block for supabase/functions/{name}"
            )
            continue
        if "verify_jwt" not in block or not isinstance(block["verify_jwt"], bool):
            violations.append(
                f"supabase/config.toml: [functions.{name}] must explicitly declare boolean verify_jwt"
            )

    if function_prefix:
        for cfg_name in sorted(functions_cfg):
            if not cfg_name.startswith(function_prefix):
                violations.append(
                    f"supabase/config.toml: [functions.{cfg_name}] must start with '{function_prefix}'"
                )

    return violations


def check_migrations(
    root: pathlib.Path,
    *,
    object_prefix: str,
    allowed_buckets: set[str],
) -> list[str]:
    sql_files = _collect_sql_files(root)
    if not sql_files:
        return []
    violations: list[str] = []
    for sql_file in sql_files:
        rel = sql_file.relative_to(root).as_posix()
        raw_sql = sql_file.read_text(encoding="utf-8", errors="replace")
        tokens = tokenize_sql(raw_sql)
        for stmt in _split_statements(tokens):
            violations.extend(
                _analyze_statement(
                    rel,
                    stmt,
                    object_prefix=object_prefix,
                    allowed_buckets=allowed_buckets,
                )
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
    violations.extend(check_config_toml_parity(root, function_prefix=args.function_prefix))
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
