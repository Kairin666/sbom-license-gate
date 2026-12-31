"""Recursive-descent SPDX license expression parser & policy evaluator."""

from __future__ import annotations

import re
from typing import Callable

TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+-]+")


def tokenize(expr: str) -> list[str]:
    return TOKEN_RE.findall(expr.strip())


def evaluate_spdx_expression(expr: str, is_allowed: Callable[[str], bool]) -> bool:
    """Evaluate boolean SPDX expressions such as '(MIT OR GPL-3.0-only) AND Apache-2.0'."""
    tokens = tokenize(expr)
    if not tokens:
        return False
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while peek() == "OR":
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_atom()
        while peek() == "AND":
            consume()
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        tok = peek()
        if tok is None:
            raise ValueError(f"Unexpected end of SPDX expression: {expr!r}")
        if tok == "(":
            consume()
            val = parse_or()
            if peek() != ")":
                raise ValueError(f"Unclosed parenthesis in SPDX expression: {expr!r}")
            consume()
            return val
        lic_id = consume()
        if peek() == "WITH":
            consume()
            if peek() is None:
                raise ValueError(f"Missing exception after WITH in SPDX expression: {expr!r}")
            exc_id = consume()
            return is_allowed(f"{lic_id} WITH {exc_id}") or is_allowed(lic_id)
        return is_allowed(lic_id)

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"Unexpected trailing tokens in SPDX expression: {expr!r}")
    return result
