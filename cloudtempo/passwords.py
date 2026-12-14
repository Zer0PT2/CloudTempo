"""``cloudtempo passwords``: spray list from operator-reviewed company terms.

Uses AuthTempo's mutator rules (seasons, years, anchors, suffixes, leet,
common enterprise passwords) with the top terms from recon's terms.txt as
extra base words, then keeps only candidates that satisfy the default
AD / Entra ID complexity rule (8+ characters, 3 of 4 character classes)
because nothing else can be a real password.  Order = most likely first.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Optional, Tuple

from .mutator import PasswordMutator


LOCAL_HEADING = "# == local:"


def read_term_sections(path: Path) -> Tuple[List[str], List[str]]:
    """(company terms, local terms) from terms.txt, in file order, de-duplicated."""
    company: List[str] = []
    local: List[str] = []
    seen = set()
    target = company
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith(LOCAL_HEADING):
            target = local
            continue
        if not line or line.startswith("#"):
            continue
        term = line.split("\t", 1)[0].strip()
        if term and term.lower() not in seen:
            seen.add(term.lower())
            target.append(term)
    return company, local


def read_terms(path: Path, top: int) -> List[str]:
    return read_term_sections(path)[0][:top]


def meets_policy(pw: str, min_length: int = 8) -> bool:
    if len(pw) < min_length:
        return False
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 3


SEASONS = ["Winter", "Winter", "Spring", "Spring", "Spring", "Summer", "Summer", "Summer", "Fall", "Fall",
           "Fall", "Winter"]  # by month (Jan..Dec)
PREV_SEASON = {"Winter": "Fall", "Spring": "Winter", "Summer": "Spring", "Fall": "Summer"}
_LEET_BACK = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "!": "i", "0": "o", "5": "s", "$": "s",
                            "7": "t", "9": "g", "8": "b"})
# Preferred shapes for a term (T) and year (Y): most commonly chosen first.
TEMPLATE_ORDER = ["TY!", "TY", "T@Y", "TY#", "TY!!", "T123!", "T1!", "T!", "WelcomeTY!", "T#Y", "TY.", "TY@",
                  "T!Y", "TPassword123!", "PasswordTY!"]


def _norm(text: str) -> str:
    return text.lower().translate(_LEET_BACK)


def build_passwords(domain: str, org: str, terms: List[str], count: int, year: int,
                    min_length: int = 8, policy: bool = True, leet: bool = True,
                    wordlist_dir: Optional[str] = None, month: Optional[int] = None,
                    local_terms: Optional[List[str]] = None) -> Tuple[List[str], List[str]]:
    """Mutator candidates re-ranked breadth-first for a small spray budget:
    generic season/year passwords and each term (in the operator's order) take
    turns, so the first few passwords already cover every term."""
    import datetime as _dt
    all_terms = list(terms) + list(local_terms or [])
    numbers = [t for t in all_terms if t.isdigit()]          # area codes etc. become suffixes
    words = [t for t in terms if not t.isdigit()]
    local_words = [t for t in (local_terms or []) if not t.isdigit()]
    keywords = [t[:1].upper() + t[1:] for t in words]
    m = PasswordMutator(domain=domain, org=org, year=year, wordlist_dir=wordlist_dir, leet=leet,
                        keywords=keywords)
    # Local terms keep their CamelCase (NittanyLions, SteelCity): add them as bases directly.
    known = {n.lower() for _p, n, _a in m.base_names}
    for t in local_words:
        name = t[:1].upper() + t[1:]
        if name.lower() not in known:
            known.add(name.lower())
            m.base_names.append((1, name, False))
    keywords += [t[:1].upper() + t[1:] for t in local_words]
    bases_shown = [f"{n}{'*' if a else ''}" for _p, n, a in m.base_names]

    def ok(pw: str) -> bool:
        return meets_policy(pw, min_length) if policy else len(pw) >= min_length

    pool = [p for p in m.generate(20000) if ok(p)]
    # Bucket order: the operator's terms as listed, then the mutator's own org/domain bases.
    order: List[Tuple[str, bool]] = []
    seen = set()
    for t in keywords:
        if t.lower() not in seen:
            seen.add(t.lower())
            order.append((t, False))
    for _p, name, acro in m.base_names:
        if name.lower() not in seen:
            seen.add(name.lower())
            order.append((name, acro))
    # Match longer names first so "Riverbend" does not swallow "RiverbendLogistics".
    match_order = sorted(range(len(order)), key=lambda i: -len(order[i][0]))
    buckets: List[List[Tuple[tuple, str]]] = [[] for _ in order]
    generic: List[Tuple[tuple, str]] = []
    mon = month or _dt.date.today().month
    season = SEASONS[mon - 1]
    prev = PREV_SEASON[season]
    month_name = _dt.date(2000, mon, 1).strftime("%B")
    y = str(year)
    for idx, pw in enumerate(pool):
        home = None
        for i in match_order:
            name, acro = order[i]
            if (acro and name in pw) or (not acro and len(name) >= 3 and _norm(name) in _norm(pw)):
                home = i
                break
        if home is None:
            gen_rank = (0 if pw.startswith(season + y) else 1 if pw.startswith(prev + y)
                        else 2 if pw.startswith(month_name + y) else 3)
            generic.append(((gen_rank, 0 if pw.endswith("!") else 1, idx), pw))
            continue
        name, _acro = order[home]
        if name in pw:
            casing, shape = 0, pw.replace(name, "T", 1)
        elif name.upper() in pw or name.lower() in pw:
            casing, shape = 2, ""
        else:
            casing, shape = 1, ""  # leet form
        shape = shape.replace(y, "Y", 1)
        rank = TEMPLATE_ORDER.index(shape) if shape in TEMPLATE_ORDER else len(TEMPLATE_ORDER)
        buckets[home].append(((casing, rank, idx), pw))
    queues = [[pw for _k, pw in sorted(generic)]] + [[pw for _k, pw in sorted(b)] for b in buckets]
    weights = [2, 2] + [1] * (len(queues) - 2)  # generic and the top term get two turns per round
    if numbers:
        num_q = []
        for name, acro in [o for o in order if not o[1]][:4]:
            for n in numbers[:3]:
                for cand in (f"{name}{n}!", f"{name}{n}"):
                    if ok(cand):
                        num_q.append(cand)
        queues.append(num_q)
        weights.append(1)
    out: List[str] = []
    used = set()
    pos = [0] * len(queues)
    while len(out) < count and any(pos[i] < len(q) for i, q in enumerate(queues)):
        for i, q in enumerate(queues):
            for _ in range(weights[i] if i < len(weights) else 1):
                while pos[i] < len(q) and q[pos[i]] in used:
                    pos[i] += 1
                if pos[i] < len(q) and len(out) < count:
                    used.add(q[pos[i]])
                    out.append(q[pos[i]])
                    pos[i] += 1
    return out, bases_shown


def recon_defaults(recon_dir: Path) -> Tuple[str, str]:
    path = Path(recon_dir) / "recon.json"
    if not path.exists():
        return "", ""
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("domain", ""), data.get("organization") or ""
