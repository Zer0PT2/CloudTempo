"""Email-format detection and statistically-likely username candidates.

Name lists come from insidetrust/statistically-likely-usernames (ordered most
likely first).  They are downloaded once and cached in
``~/.local/share/cloudtempo/slu`` (or read from ``--slu-dir`` for offline use).
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import web

SLU_BASE = "https://raw.githubusercontent.com/insidetrust/statistically-likely-usernames/master/"

# key -> (example, builder(first, last), dedicated SLU list or None = derive from john.smith.txt)
FORMATS: Dict[str, Tuple[str, Callable[[str, str], str], Optional[str]]] = {
    "first.last": ("john.smith", lambda f, s: f"{f}.{s}", "john.smith.txt"),
    "flast": ("jsmith", lambda f, s: f"{f[0]}{s}", "jsmith.txt"),
    "firstlast": ("johnsmith", lambda f, s: f"{f}{s}", "johnsmith.txt"),
    "lastf": ("smithj", lambda f, s: f"{s}{f[0]}", "smithj.txt"),
    "firstl": ("johns", lambda f, s: f"{f}{s[0]}", "johns.txt"),
    "first": ("john", lambda f, s: f, "john.txt"),
    "last": ("smith", lambda f, s: s, "smith.txt"),
    "f.last": ("j.smith", lambda f, s: f"{f[0]}.{s}", None),
    "first_last": ("john_smith", lambda f, s: f"{f}_{s}", None),
    "first-last": ("john-smith", lambda f, s: f"{f}-{s}", None),
    "last.first": ("smith.john", lambda f, s: f"{s}.{f}", None),
    "lastfirst": ("smithjohn", lambda f, s: f"{s}{f}", None),
}

HUNTER_PATTERNS = {
    "{first}.{last}": "first.last", "{f}{last}": "flast", "{first}{last}": "firstlast",
    "{last}{f}": "lastf", "{first}{l}": "firstl", "{first}": "first", "{last}": "last",
    "{f}.{last}": "f.last", "{first}_{last}": "first_last", "{first}-{last}": "first-last",
    "{last}.{first}": "last.first", "{last}{first}": "lastfirst",
}

ROLE_LOCALS = {
    "info", "sales", "support", "admin", "administrator", "contact", "contactus", "hello", "office", "hr",
    "careers", "career", "jobs", "marketing", "media", "press", "pr", "billing", "accounts", "accounting",
    "help", "helpdesk", "service", "services", "noreply", "no-reply", "donotreply", "do-not-reply",
    "webmaster", "postmaster", "hostmaster", "abuse", "privacy", "legal", "security", "it", "reception",
    "enquiries", "enquiry", "inquiries", "inquiry", "team", "events", "orders", "feedback", "news",
    "newsletter", "admissions", "recruiting", "recruitment", "payroll", "finance", "compliance", "ar", "ap",
    "customerservice", "customer.service", "customercare", "general", "mail", "email", "invoices",
    "invoice", "purchasing", "procurement", "partners", "investors", "ir", "membership", "members",
    "community", "donate", "donations", "giving", "development", "operations", "ops", "frontdesk",
    "scheduling", "appointments", "booking", "bookings", "talent", "people", "vendors", "quotes", "rfp",
    "web", "website", "social", "communications", "comms", "dpo", "gdpr", "safety", "facilities",
}


class SluError(RuntimeError):
    pass


def default_cache_dir() -> Path:
    env = os.environ.get("CLOUDTEMPO_SLU_DIR")
    if env:
        return Path(env)
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "share") / "cloudtempo" / "slu"


def load_slu(name: str, slu_dir: Optional[Path] = None, http=web.fetch) -> List[str]:
    """Return a statistically-likely-usernames list, downloading and caching it if needed."""
    d = Path(slu_dir) if slu_dir else default_cache_dir()
    path = d / name
    if not path.exists():
        res = http(SLU_BASE + name, timeout=60, max_bytes=20_000_000)
        if not res.ok or not res.body:
            raise SluError(f"could not download {name} ({res.status or res.error}); "
                           f"download it manually into {d}")
        d.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".part")
        tmp.write_bytes(res.body)
        tmp.replace(path)
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip().lower()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def is_role(local: str) -> bool:
    base = re.sub(r"[\d]+$", "", local.lower())
    return base in ROLE_LOCALS or base.replace("-", "").replace("_", "") in ROLE_LOCALS


def _clean_name(x: str) -> str:
    return re.sub(r"[^a-z]", "", x.lower())


def classify_local(local: str, firsts: Set[str], lasts: Set[str],
                   first: str = "", last: str = "") -> Dict[str, float]:
    """Votes for which format produced ``local``.  Known first/last names give exact evidence."""
    local = re.sub(r"\d+$", "", local.lower())
    f, s = _clean_name(first), _clean_name(last)
    if f and s:
        hits = [k for k, (_ex, build, _l) in FORMATS.items() if build(f, s) == local]
        if hits:
            return {k: 3.0 / len(hits) for k in hits}
    for sep, two_part in ((".", ("first.last", "last.first", "f.last")),
                          ("_", ("first_last",)), ("-", ("first-last",))):
        if sep in local:
            a, _, b = local.partition(sep)
            if not (a.isalpha() and b.isalpha()):
                return {}
            if sep == "." and len(a) == 1 and b in lasts:
                return {"f.last": 1.0}
            if sep == "." and a in lasts and b in firsts and not (a in firsts and b in lasts):
                return {"last.first": 1.0}
            if a in firsts or b in lasts:
                return {two_part[0]: 1.0}
            return {two_part[0]: 0.5} if len(a) > 1 and len(b) > 1 else {}
    if not local.isalpha() or len(local) < 2:
        return {}
    matches = []
    if len(local) > 3 and local[1:] in lasts:
        matches.append("flast")
    if any(local[:i] in firsts and local[i:] in lasts for i in range(2, len(local) - 1)):
        matches.append("firstlast")
    if len(local) > 3 and local[:-1] in lasts:
        matches.append("lastf")
    if len(local) > 3 and local[:-1] in firsts:
        matches.append("firstl")
    if local in firsts:
        matches.append("first")
    if local in lasts and local not in firsts:
        matches.append("last")
    return {m: 1.0 / len(matches) for m in matches}


def detect_format(emails: Iterable[Dict], firsts: Set[str], lasts: Set[str],
                  hunter_pattern: Optional[str] = None) -> Dict:
    """``emails``: dicts with ``email`` and optional ``first``/``last``.  Returns the detection report."""
    scores: Dict[str, float] = defaultdict(float)
    evidence: Dict[str, List[str]] = defaultdict(list)
    for e in emails:
        local = e["email"].split("@", 1)[0]
        if is_role(local):
            continue
        for fmt, w in classify_local(local, firsts, lasts, e.get("first", ""), e.get("last", "")).items():
            scores[fmt] += w
            if len(evidence[fmt]) < 5:
                evidence[fmt].append(e["email"])
    if hunter_pattern and hunter_pattern in HUNTER_PATTERNS:
        fmt = HUNTER_PATTERNS[hunter_pattern]
        scores[fmt] += 5.0
        evidence[fmt].insert(0, f"Hunter pattern {hunter_pattern}")
    if not scores:
        return {"format": None, "confidence": 0.0, "scores": {}, "evidence": {}}
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    total = sum(scores.values())
    best, val = ranked[0]
    return {"format": best, "confidence": round(val / total, 2),
            "scores": {k: round(v, 2) for k, v in ranked}, "evidence": dict(evidence)}


def format_candidates(fmt: str, top: int, slu_dir: Optional[Path] = None, http=web.fetch) -> List[str]:
    """Top ``top`` local parts for ``fmt`` in statistically likely order."""
    if fmt not in FORMATS:
        raise SluError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
    _ex, build, listname = FORMATS[fmt]
    out: List[str] = []
    seen: Set[str] = set()
    if listname:
        for local in load_slu(listname, slu_dir, http):
            if local not in seen:
                seen.add(local)
                out.append(local)
                if len(out) >= top:
                    break
        return out
    for pair in load_slu("john.smith.txt", slu_dir, http):
        first, _, last = pair.partition(".")
        if not first or not last:
            continue
        local = build(first, last)
        if local not in seen:
            seen.add(local)
            out.append(local)
            if len(out) >= top:
                break
    return out


def names_from_email(email: str, fmt: Optional[str]) -> Optional[Tuple[str, str]]:
    """Recover (first, last) from an address in a two-full-name format."""
    local = re.sub(r"\d+$", "", email.split("@", 1)[0].lower())
    seps = {"first.last": ".", "first_last": "_", "first-last": "-", "last.first": "."}
    if fmt in seps and seps[fmt] in local:
        a, _, b = local.partition(seps[fmt])
        if a.isalpha() and b.isalpha() and len(a) > 1 and len(b) > 1:
            return (b, a) if fmt == "last.first" else (a, b)
    return None


def build_address(first: str, last: str, fmt: str, domain: str) -> Optional[str]:
    f, s = _clean_name(first), _clean_name(last)
    if not f or not s or fmt not in FORMATS:
        return None
    return f"{FORMATS[fmt][1](f, s)}@{domain}"
