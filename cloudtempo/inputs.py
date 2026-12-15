"""Read user and password lists with predictable, documented rules."""

from __future__ import annotations

import re
from typing import List, Tuple

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class InputError(ValueError):
    pass


def read_users(path: str, domain: str) -> Tuple[List[str], List[str]]:
    """Return (users, warnings).

    * blank lines and ``#`` comments are skipped, surrounding whitespace trimmed
    * names are lowercased (trevorspray lowercases them too, so results match)
    * bare names get ``@domain`` appended (when a domain is given)
    * exact duplicates are removed in first-seen order
    """
    domain = domain.strip().lower()
    users: List[str] = []
    seen = set()
    other_domains = set()
    with open(path, encoding="utf-8", errors="strict") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if any(ch.isspace() for ch in line) or ":" in line or _CONTROL.search(line):
                raise InputError(f"{path}:{lineno}: invalid username {line!r} (no spaces, ':' or control characters)")
            user = line.lower()
            if "@" not in user:
                if domain:   # with --okta and no -d, bare names stay as they are (Okta usernames needn't be emails)
                    user = f"{user}@{domain}"
            elif user.count("@") != 1 or user.startswith("@") or user.endswith("@"):
                raise InputError(f"{path}:{lineno}: invalid username {line!r}")
            elif domain and user.split("@", 1)[1] != domain:
                other_domains.add(user.split("@", 1)[1])
            if user not in seen:
                seen.add(user)
                users.append(user)
    warnings = []
    if other_domains:
        warnings.append(
            "users outside --domain " + domain + ": " + ", ".join(sorted(other_domains))
            + " (fine for multi-domain tenants; confirm they are in scope)"
        )
    if not users:
        raise InputError(f"{path}: no usernames found")
    return users, warnings


def read_passwords(path: str) -> List[str]:
    """Return passwords in file order.

    Whitespace is significant (only the line ending is removed).  Blank lines
    and lines starting with ``#`` are skipped; write ``\\#`` for a literal
    leading ``#``.  Exact duplicates are removed in first-seen order.
    """
    out: List[str] = []
    seen = set()
    with open(path, encoding="utf-8", errors="strict", newline="") as fh:
        data = fh.read()
    for lineno, raw in enumerate(data.split("\n"), 1):
        line = raw[:-1] if raw.endswith("\r") else raw
        if line == "" or line.startswith("#"):
            continue
        if line.startswith("\\#"):
            line = line[1:]
        if _CONTROL.search(line):
            raise InputError(f"{path}:{lineno}: password contains control characters")
        if line not in seen:
            seen.add(line)
            out.append(line)
    if not out:
        raise InputError(f"{path}: no passwords found")
    return out


def mask(secret: str) -> str:
    """Mask a password for webhooks and routine display."""
    if not secret:
        return "***"
    return secret[0] + "***"
