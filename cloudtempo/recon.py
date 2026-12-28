"""``cloudtempo recon``: collect exposed emails, names and company terms.

Passive by default (third parties only):
  * Hunter.io domain search (HUNTER_API_KEY)
  * Wayback Machine archived copies of the client's pages
  * PGP keyserver (keyserver.ubuntu.com) user IDs
Active, only with ``--crawl URL``:
  * a polite same-site crawl of the client's live website (shows in their logs)

Outputs (in the recon directory, private permissions):
  emails.txt / emails.csv  personal addresses found verbatim, with sources
  role-emails.txt          shared/role mailboxes (info@, sales@ ...) kept apart
  names.csv                people with first/last names and where they came from
  format.json              detected address format, confidence and evidence
  terms.txt                ranked company terms for the password list - EDIT ME
  recon.json               everything above plus per-source status (incl. gaps)
  raw/                     raw responses per source
"""

from __future__ import annotations

import csv
import datetime as dt
import html
import io
import json
import math
import os
import re
import time
import urllib.parse
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from . import usernames as U
from . import web

# ---------------------------------------------------------------------------- text + emails
_OBFUSCATED_AT = re.compile(r"\s*[\[\(\{<]\s*(?:at|@)\s*[\]\)\}>]\s*", re.I)
_OBFUSCATED_DOT = re.compile(r"\s*[\[\(\{<]\s*(?:dot|\.)\s*[\]\)\}>]\s*", re.I)


def email_pattern(domains: Iterable[str]) -> re.Pattern:
    alts = "|".join(re.escape(d.lower()) for d in sorted(set(domains), key=len, reverse=True))
    return re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})@(" + alts + r")(?![A-Za-z0-9-]|\.[A-Za-z0-9])",
                      re.I)


def decode_cfemail(hexstr: str) -> str:
    """Cloudflare 'email protection' obfuscation (data-cfemail / /cdn-cgi/l/email-protection#...)."""
    try:
        data = bytes.fromhex(hexstr)
        key = data[0]
        return "".join(chr(b ^ key) for b in data[1:])
    except (ValueError, IndexError):
        return ""


def extract_emails(text: str, domains: Iterable[str]) -> List[str]:
    text = html.unescape(urllib.parse.unquote(text))
    text = _OBFUSCATED_DOT.sub(".", _OBFUSCATED_AT.sub("@", text))
    out = []
    for m in email_pattern(domains).finditer(text):
        local = m.group(1).strip(".").lower()
        if local:
            out.append(f"{local}@{m.group(2).lower()}")
    return out


class PageParser(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "template"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: List[str] = []
        self.title: List[str] = []
        self.links: List[str] = []
        self.extra: List[str] = []   # mailto targets, cfemail decodes, meta keywords/description
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in self.SKIP:
            self._skip += 1
        if tag == "title":
            self._in_title = True
        href = a.get("href") or ""
        if href:
            if href.lower().startswith("mailto:"):
                self.extra.append(href[7:].split("?")[0])
            elif "/cdn-cgi/l/email-protection#" in href:
                self.extra.append(decode_cfemail(href.rsplit("#", 1)[1]))
            else:
                self.links.append(href)
        if a.get("data-cfemail"):
            self.extra.append(decode_cfemail(a["data-cfemail"]))
        if tag == "meta" and (a.get("name") or "").lower() in ("keywords", "description", "author"):
            self.extra.append(a.get("content") or "")
            self.text.append(a.get("content") or "")
        if tag in ("br", "p", "div", "li", "td", "h1", "h2", "h3", "h4", "tr", "section"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_title:
            self.title.append(data)
        self.text.append(data)


def parse_page(body: str) -> PageParser:
    p = PageParser()
    try:
        p.feed(body)
        p.close()
    except Exception:
        pass
    return p


# ---------------------------------------------------------------------------- terms
_STOP = set("""
a about above across after again against all almost along also although always am among an and another any anyone
anything are around as at away back be became because become been before being below best better between both but
by can cannot could did do does doing done down during each either else enough even ever every few find first for
from further get gets getting give given go going got great had has have having he her here hers herself him himself
his how however i if in into is it its itself just keep know last least less let like likely made make makes making
many may me might more most much must my myself need needs never new next no nor not now of off often on once one
only or other others our ours ourselves out over own part per perhaps please put rather really right said same see
seem seen several shall she should show since so some something still such take than that the their theirs them
themselves then there these they thing things this those though through thus to together too toward under until up
upon us use used using very via want was way we well were what whatever when where whether which while who whom
whose why will with within without would yet you your yours yourself yourselves
home contact contacts privacy policy cookie cookies terms conditions copyright reserved rights menu search login
logout sign register account skip content main navigation footer header page pages click read more learn view
website site email phone call fax address follow share facebook twitter linkedin instagram youtube tiktok pinterest
blog news posted post posts comments comment reply submit send subscribe newsletter javascript enable browser
toggle close open download downloads pdf file files link links image images photo photos video videos gallery
services service solutions solution products product company companies team teams people careers career jobs job
apply about mission vision values history leadership management board directors staff office offices location
locations support help faq faqs resources resource events event today year years month months week day days time
monday tuesday wednesday thursday friday saturday sunday january february march april may june july august
september october november december inc llc ltd corp corporation group holdings www http https html com org net
info sales customer customers client clients business businesses industry industries quality professional
experience solutions request quote free online call schedule appointment hours open closed street suite road avenue
united states america usa state city county north south east west center centre program programs project projects
community member members partner partners information service details overview welcome thank thanks visit please
""".split())


class TermCollector:
    """Ranks distinctive words: frequent, often Capitalized (proper nouns), not common English/web boilerplate."""

    def __init__(self):
        self.count: Counter = Counter()
        self.caps: Counter = Counter()
        self.pages: Dict[str, Set[int]] = defaultdict(set)
        self.boost: Counter = Counter()
        self._page = 0

    def add(self, text: str, title: str = "") -> None:
        self._page += 1
        for weight, chunk in ((3, title), (1, text)):
            for m in re.finditer(r"[A-Za-z][A-Za-z'&-]{2,30}", chunk):
                raw = m.group(0).strip("'-&")
                if not (4 <= len(raw) <= 20) or not raw.isalpha():
                    continue
                low = raw.lower()
                if low in _STOP:
                    continue
                self.count[low] += weight
                self.pages[low].add(self._page)
                if raw[0].isupper() and not raw.isupper():
                    self.caps[low] += 1
                elif raw.isupper() and len(raw) <= 6:
                    self.caps[low] += 1  # acronyms

    def force(self, term: str, reason: str) -> None:
        for w in re.findall(r"[A-Za-z0-9]+", term):
            if len(w) >= 3:
                self.boost[w.lower()] += 1000
        joined = re.sub(r"[^A-Za-z0-9]", "", term)
        if len(joined) >= 3:
            self.boost[joined.lower()] += 1000

    def ranked(self, limit: int = 60) -> List[Tuple[str, float, int]]:
        scores = {}
        for term in set(self.count) | set(self.boost):
            n = self.count.get(term, 0)
            cap_ratio = self.caps.get(term, 0) / max(1, n)
            spread = len(self.pages.get(term, ()))
            # Lowercase-only words (ordinary English) rank well below Capitalized names, products, places.
            score = self.boost.get(term, 0) + (math.log1p(n) * (0.15 + 2 * cap_ratio) * math.log1p(spread))
            if score > 0:
                scores[term] = score
        ordered = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return [(t, round(s, 2), self.count.get(t, 0)) for t, s in ordered[:limit]]


# ---------------------------------------------------------------------------- results container
class Findings:
    def __init__(self, domain: str, domains: List[str]):
        self.domain = domain
        self.domains = domains
        self.emails: Dict[str, Dict] = {}
        self.names: Dict[Tuple[str, str], Dict] = {}
        self.terms = TermCollector()
        self.sources: Dict[str, Dict] = {}
        self.hunter_pattern: Optional[str] = None
        self.organization: Optional[str] = None
        self.vlog: Callable[[str], None] = lambda _m: None   # detail log (recon.log, and screen with -v)

    def add_email(self, email: str, source: str, where: str = "", first: str = "", last: str = "",
                  position: str = "", confidence: Optional[int] = None) -> None:
        email = email.strip().lower()
        if "@" not in email or email.split("@", 1)[1] not in self.domains:
            return
        if email not in self.emails:
            role = U.is_role(email.split("@", 1)[0])
            self.vlog(f"    + email {email}{' (role)' if role else ''}  [{source}{': ' + _short(where, 80) if where else ''}]")
        rec = self.emails.setdefault(email, {"email": email, "sources": [], "first": "", "last": "",
                                             "position": "", "confidence": None,
                                             "role": U.is_role(email.split("@", 1)[0])})
        tag = f"{source}:{where}" if where else source
        if tag not in rec["sources"] and len(rec["sources"]) < 10:
            rec["sources"].append(tag)
        rec["first"] = rec["first"] or (first or "").strip()
        rec["last"] = rec["last"] or (last or "").strip()
        rec["position"] = rec["position"] or (position or "").strip()
        if confidence is not None:
            rec["confidence"] = max(rec["confidence"] or 0, confidence)
        if first and last:
            self.add_name(first, last, source, email)

    def add_name(self, first: str, last: str, source: str, email: str = "") -> None:
        f, s = first.strip(), last.strip()
        if not (f and s) or not f.replace("-", "").isalpha() or not s.replace("-", "").replace("'", "").isalpha():
            return
        if (f.lower(), s.lower()) not in self.names:
            self.vlog(f"    + name  {f} {s}  [{source}]")
        rec = self.names.setdefault((f.lower(), s.lower()), {"first": f, "last": s, "sources": [], "email": ""})
        if source not in rec["sources"]:
            rec["sources"].append(source)
        rec["email"] = rec["email"] or email

    def ingest_page(self, body: str, source: str, url: str) -> None:
        page = parse_page(body)
        text = "".join(page.text)
        found = extract_emails(text + "\n" + "\n".join(page.extra), self.domains)
        title = " ".join("".join(page.title).split())[:80]
        self.vlog(f"    page \"{title or '(no title)'}\": {len(text.split())} words, "
                  f"{len(set(found))} address(es) for the domain")
        for e in found:
            self.add_email(e, source, url)
        self.terms.add(text, "".join(page.title))


# ---------------------------------------------------------------------------- sources
Log = Callable[[str], None]


def _save_raw(rawdir: Path, name: str, data: bytes) -> None:
    rawdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    (rawdir / name).write_bytes(data)


def source_hunter(f: Findings, key: Optional[str], rawdir: Path, log: Log, http=web.fetch,
                  max_results: int = 500) -> None:
    if not key:
        f.sources["hunter"] = {"status": "skipped", "detail": "HUNTER_API_KEY not set"}
        log("Hunter.io: skipped (set HUNTER_API_KEY to enable)")
        return
    offset, limit, got, pages = 0, 100, 0, 0
    while offset < max_results:
        q = urllib.parse.urlencode({"domain": f.domain, "limit": limit, "offset": offset})
        res = http(f"https://api.hunter.io/v2/domain-search?{q}", headers={"X-API-KEY": key, "Accept": "application/json"})
        _save_raw(rawdir, f"hunter-{offset}.json", res.body)
        if res.status == 400 and limit > 10 and b"pagination_error" in res.body:
            limit = 10  # free plan: at most 10 results in total
            continue
        if not res.ok:
            detail = {401: "invalid API key", 403: "rate limited", 429: "usage limit reached"}.get(
                res.status, res.error or f"HTTP {res.status}")
            if pages == 0:
                f.sources["hunter"] = {"status": "error", "detail": detail}
                log(f"Hunter.io: {detail}")
                return
            break
        pages += 1
        data = (res.json() or {}).get("data") or {}
        meta = (res.json() or {}).get("meta") or {}
        if data.get("domain") and data["domain"].lower() != f.domain:
            f.sources["hunter"] = {"status": "error",
                                   "detail": f"Hunter answered for {data['domain']}, not {f.domain}; ignored"}
            log(f"Hunter.io: response was for {data['domain']}, not {f.domain}; ignored")
            return
        f.hunter_pattern = f.hunter_pattern or data.get("pattern")
        f.organization = f.organization or data.get("organization")
        emails = data.get("emails") or []
        for e in emails:
            src = (e.get("sources") or [{}])[0].get("uri", "") if e.get("sources") else ""
            f.add_email(e.get("value", ""), "hunter", src, e.get("first_name") or "", e.get("last_name") or "",
                        e.get("position") or "", e.get("confidence"))
        got += len(emails)
        total = int(meta.get("results") or 0)
        offset += limit
        if not emails or offset >= total or limit == 10 and offset >= 10:
            break
    f.sources["hunter"] = {"status": "ok", "detail": f"{got} addresses, pattern {f.hunter_pattern or 'none'}"}
    log(f"Hunter.io: {got} addresses, pattern {f.hunter_pattern or 'none'}, org {f.organization or '-'}")


# Matched against the URL *path* only, at the start of a path segment (/team, /about-us, /our-people).
PRIORITY_URL = re.compile(r"/(team|staff|people|about|contact|leadership|management|board|director|executive|"
                          r"our-|who-we|bio|profile|author|news|press|media|career|job|department|faculty|"
                          r"directory|location|office|partner)", re.I)


def _junk_path(path: str) -> bool:
    """Archived URLs with huge or mostly percent-encoded paths are almost always garbage."""
    return len(path) > 150 or path.count("%") > 12


def _short(url: str, limit: int = 120) -> str:
    return url if len(url) <= limit else url[: limit - 3] + "..."
SKIP_URL = re.compile(r"\.(?:jpg|jpeg|png|gif|svg|css|js|ico|woff2?|ttf|eot|pdf|zip|mp4|mp3|xml|json|txt)(?:\?|$)",
                      re.I)


def _cdx(host_prefix: str, http, sleep, log: Log, tries: int = 3):
    """One CDX prefix query with retries: archive.org is slow and sometimes returns an empty body."""
    q = urllib.parse.urlencode({"url": f"{host_prefix}/*", "output": "json", "fl": "timestamp,original",
                                "filter": ["statuscode:200", "mimetype:text/html"], "collapse": "urlkey",
                                "limit": "3000"}, doseq=True)
    last = ""
    for attempt in range(tries):
        if attempt:
            sleep(10 * attempt)
        res = http(f"https://web.archive.org/cdx/search/cdx?{q}", timeout=120)
        if res.ok and res.body.strip():
            try:
                return res.json()[1:], res.body, ""
            except (ValueError, TypeError, IndexError):
                last = "unparseable response"
                continue
        # An unarchived site returns "[]"; a truly empty body is archive.org being flaky.
        last = "empty response" if res.ok else (res.error or f"HTTP {res.status}")
        log(f"Wayback: CDX query for {host_prefix} failed ({last}); retrying")
    return None, b"", last


def source_wayback(f: Findings, rawdir: Path, log: Log, http=web.fetch, pages: int = 60,
                   delay: float = 1.5, sleep=time.sleep) -> None:
    rows: List = []
    errors = []
    for prefix in (f.domain, "www." + f.domain):
        got, body, err = _cdx(prefix, http, sleep, log)
        _save_raw(rawdir, f"wayback-cdx-{prefix}.json", body)
        if got is None:
            errors.append(f"{prefix}: {err}")
        else:
            rows += got
    if errors and not rows:
        f.sources["wayback"] = {"status": "error", "detail": "; ".join(errors)}
        log(f"Wayback: CDX queries failed ({'; '.join(errors)}); re-run later or use --no-wayback")
        return
    newest: Dict[str, Tuple[str, str]] = {}
    for row in rows:
        if len(row) < 2:
            continue
        ts, original = row[0], row[1]
        if SKIP_URL.search(original):
            continue
        parsed = urllib.parse.urlparse(original)
        if _junk_path(parsed.path):
            continue
        # One entry per host+path: query-string variants are usually duplicates or junk.
        key = re.sub(r"^www\.", "", (parsed.hostname or "").lower()) + parsed.path.lower().rstrip("/")
        has_query = bool(parsed.query)
        old = newest.get(key)
        if old is None or (old[2], -int(old[0][:14] or 0)) > (has_query, -int(ts[:14] or 0)):
            newest[key] = (ts, original, has_query)

    def path_of(u: str) -> str:
        return urllib.parse.urlparse(u).path

    ranked = sorted(newest.values(), key=lambda v: (0 if PRIORITY_URL.search(path_of(v[1])) else 1, v[2],
                                                     len(path_of(v[1])), v[1]))
    chosen = [(ts, u) for ts, u, _q in ranked[:pages]]
    prio = sum(1 for _ts, u in chosen if PRIORITY_URL.search(path_of(u)))
    f.vlog(f"  Wayback: {len(rows)} archived URLs -> {len(newest)} unique pages; reading {len(chosen)} "
           f"({prio} team/about/contact-style pages first)")
    fetched = failed = 0
    for i, (ts, original) in enumerate(chosen):
        if i:
            sleep(delay)
        f.vlog(f"  Wayback [{i + 1}/{len(chosen)}] {_short(original)} (snapshot {ts[:8]})")
        snap = http(f"https://web.archive.org/web/{ts}id_/{original}", timeout=30)
        if snap.status == 429:
            log("Wayback: rate limited; backing off 30s")
            sleep(30)
            snap = http(f"https://web.archive.org/web/{ts}id_/{original}", timeout=30)
        if not snap.ok:
            failed += 1
            f.vlog(f"    skipped: {snap.error or 'HTTP ' + str(snap.status)}")
            continue
        fetched += 1
        f.ingest_page(snap.text(), "wayback", original)
    status = "partial" if errors else "ok"
    f.sources["wayback"] = {"status": status, "detail": f"{len(rows)} archived URLs, {fetched} pages read, "
                                                         f"{failed} failed" + (f"; {'; '.join(errors)}" if errors else "")}
    log(f"Wayback: {len(rows)} archived HTML URLs, read {fetched} (priority pages first), {failed} failed")


def source_pgp(f: Findings, rawdir: Path, log: Log, http=web.fetch) -> None:
    q = urllib.parse.urlencode({"search": f.domain, "op": "index", "options": "mr"})
    res = http(f"https://keyserver.ubuntu.com/pks/lookup?{q}", timeout=30)
    _save_raw(rawdir, "pgp-keyserver.txt", res.body)
    if res.status == 404:
        f.sources["pgp"] = {"status": "ok", "detail": "no keys"}
        log("PGP keyserver: no keys")
        return
    if not res.ok:
        f.sources["pgp"] = {"status": "error", "detail": res.error or f"HTTP {res.status}"}
        log(f"PGP keyserver: failed ({res.error or res.status})")
        return
    found = set()
    for line in res.text().splitlines():
        if not line.startswith("uid:"):
            continue
        uid = urllib.parse.unquote(line.split(":")[1])
        for e in extract_emails(uid, f.domains):
            name = re.sub(r"\(.*?\)", "", uid.split("<")[0]).strip().split()
            first, last = (name[0], name[-1]) if len(name) >= 2 else ("", "")
            f.add_email(e, "pgp", "", first, last)
            found.add(e)
    f.sources["pgp"] = {"status": "ok", "detail": f"{len(found)} unique addresses"}
    log(f"PGP keyserver: {len(found)} unique addresses")


def source_crawl(f: Findings, start: str, log: Log, http=web.fetch, pages: int = 100, delay: float = 1.0,
                 sleep=time.sleep) -> None:
    """ACTIVE: same-site breadth-first crawl of the client's live website."""
    start_host = urllib.parse.urlparse(start).hostname or ""
    root = start_host[4:] if start_host.startswith("www.") else start_host
    queue: List[str] = [start]
    seen: Set[str] = {start.rstrip("/")}
    fetched = 0
    while queue and fetched < pages:
        url = queue.pop(0)
        if fetched:
            sleep(delay)
        f.vlog(f"  Crawl [{fetched + 1}/{pages}] {_short(url)}  (queue {len(queue)})")
        res = http(url, timeout=20)
        fetched += 1
        if not res.ok or "html" not in res.headers.get("content-type", "html"):
            f.vlog(f"    skipped: {res.error or 'HTTP ' + str(res.status)} {res.headers.get('content-type', '')}")
            continue
        body = res.text()
        f.ingest_page(body, "crawl", url)
        for link in parse_page(body).links:
            nxt = urllib.parse.urljoin(url, link).split("#")[0]
            p = urllib.parse.urlparse(nxt)
            host = p.hostname or ""
            if p.scheme not in ("http", "https") or not (host == root or host.endswith("." + root)):
                continue
            if SKIP_URL.search(p.path) or _junk_path(p.path) or nxt.rstrip("/") in seen:
                continue
            seen.add(nxt.rstrip("/"))
            (queue.insert(0, nxt) if PRIORITY_URL.search(p.path) else queue.append(nxt))
    f.sources["crawl"] = {"status": "ok", "detail": f"{fetched} pages from {start} (ACTIVE)"}
    log(f"Crawl (active): {fetched} pages from {start}")


def source_manual(f: Findings, paths: Iterable[str], log: Log) -> None:
    """Addresses the operator found by hand (Google, LinkedIn, an email signature...).

    One per line: ``addr``, ``First Last <addr>`` or ``First Last, addr``.  Treated as
    verbatim finds: they drive format detection, names and the user list."""
    added, other = 0, []
    pattern = re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    for path in paths:
        tag = Path(path).name
        for raw in Path(path).read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            found = pattern.findall(line)
            if not found:
                continue
            email = found[0].lower()
            if email.split("@", 1)[1] not in f.domains:
                other.append(email)
                continue
            name = re.split(r"[<,;\t]", line.split(found[0])[0])[0].strip().strip('"').split()
            first, last = (name[0], name[-1]) if len(name) >= 2 else ("", "")
            before = len(f.emails)
            f.add_email(email, "manual", tag, first, last)
            added += len(f.emails) - before
    detail = f"{added} addresses from {', '.join(Path(p).name for p in paths)}"
    if other:
        detail += f"; {len(other)} ignored (not {'/'.join(f.domains)}: {', '.join(other[:5])})"
    f.sources["manual"] = {"status": "ok", "detail": detail}
    log(f"Manual list: {detail}")


# ---------------------------------------------------------------------------- orchestration
def _write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def run_recon(domain: str, outdir: Path, *, org: str = "", extra_domains: Iterable[str] = (),
              hunter_key: Optional[str] = None, use_wayback: bool = True, use_pgp: bool = True,
              wayback_pages: int = 60, crawl: Optional[str] = None, crawl_pages: int = 100,
              crawl_delay: float = 1.0, slu_dir: Optional[Path] = None, log: Log = print,
              http=web.fetch, sleep=time.sleep, verbose: bool = False,
              vprint: Callable[[str], None] = print, location: Optional[str] = None,
              radius: float = 50.0, use_wikidata: bool = True, wikidata_wait: float = 90.0,
              manual_emails: Iterable[str] = ()) -> Dict:
    domain = domain.lower().strip()
    domains = [domain] + [d.lower().strip() for d in extra_domains if d.strip()]
    outdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(outdir, 0o700)
    rawdir = outdir / "raw"
    f = Findings(domain, domains)
    logfile = outdir / "recon.log"
    _write(logfile, "")

    def vlog(msg: str) -> None:
        line = f"[{dt.datetime.now(dt.timezone.utc).strftime('%H:%M:%S')} UTC] {msg}"
        with open(logfile, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        if verbose:
            vprint(line)
    f.vlog = vlog

    screen_log = log

    def summary_log(msg: str) -> None:
        with open(logfile, "a", encoding="utf-8") as fh:
            fh.write(f"[{dt.datetime.now(dt.timezone.utc).strftime('%H:%M:%S')} UTC] {msg}\n")
        screen_log(msg)

    raw_http = http

    def http(url, **kw):  # noqa: F811 - logging wrapper around the real fetcher
        t0 = time.monotonic()
        res = raw_http(url, **kw)
        shown = _short(url, 140)
        result = res.error or f"HTTP {res.status}"
        vlog(f"    {kw.get('method', 'GET')} {shown} -> {result}, {len(res.body) / 1024:.1f} KB, "
             f"{time.monotonic() - t0:.1f}s")
        return res
    log = summary_log  # sources below log their summaries through recon.log too
    vlog(f"Recon {domain} (also: {', '.join(domains[1:]) or '-'}); sources: "
         f"hunter={'on' if hunter_key else 'off'}, wayback={'on' if use_wayback else 'off'}, "
         f"pgp={'on' if use_pgp else 'off'}, crawl={crawl or 'off'}")

    manual_emails = list(manual_emails)
    if manual_emails:
        source_manual(f, manual_emails, log)
    source_hunter(f, hunter_key, rawdir, log, http)
    if use_wayback:
        source_wayback(f, rawdir, log, http, pages=wayback_pages, sleep=sleep)
    else:
        f.sources["wayback"] = {"status": "skipped", "detail": "--no-wayback"}
    if use_pgp:
        source_pgp(f, rawdir, log, http)
    else:
        f.sources["pgp"] = {"status": "skipped", "detail": "--no-pgp"}
    if crawl:
        source_crawl(f, crawl, log, http, pages=crawl_pages, delay=crawl_delay, sleep=sleep)
    else:
        f.sources["crawl"] = {"status": "skipped", "detail": "passive run (use --crawl URL to add the live site)"}

    # Format detection needs the name lists.
    try:
        firsts = set(U.load_slu("john.txt", slu_dir, http))
        lasts = set(U.load_slu("smith.txt", slu_dir, http))
    except U.SluError as exc:
        log(f"[!] name lists unavailable ({exc}); format detection uses known names only")
        firsts, lasts = set(), set()
    personal = [e for e in f.emails.values() if not e["role"]]
    detection = U.detect_format(personal, firsts, lasts, f.hunter_pattern)
    fmt = detection["format"]
    for e in personal:  # recover names from first.last style addresses
        if not (e["first"] and e["last"]):
            names = U.names_from_email(e["email"], fmt)
            if names:
                f.add_name(names[0].title(), names[1].title(), "derived-from-email", e["email"])

    org_name = org or f.organization or ""
    if org_name:
        f.terms.force(org_name, "org")
    for d in domains:
        f.terms.force(d.split(".")[0], "domain")
    terms = f.terms.ranked(60)
    vlog(f"Format detection: {detection['format'] or 'none'} (scores {detection['scores']})")
    vlog("Top terms: " + ", ".join(f"{t} ({c}x)" for t, _s, c in terms[:20]))

    # ---- write outputs
    emails_sorted = sorted(f.emails.values(), key=lambda e: (e["role"], -(len(e["sources"])), e["email"]))
    _write(outdir / "emails.txt", "".join(e["email"] + "\n" for e in emails_sorted if not e["role"]))
    _write(outdir / "role-emails.txt", "".join(e["email"] + "\n" for e in emails_sorted if e["role"]))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["email", "role", "first", "last", "position", "hunter_confidence", "sources"])
    for e in emails_sorted:
        w.writerow([e["email"], "yes" if e["role"] else "", e["first"], e["last"], e["position"],
                    e["confidence"] or "", " | ".join(e["sources"])])
    _write(outdir / "emails.csv", buf.getvalue())
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["first", "last", "email", "sources"])
    for n in sorted(f.names.values(), key=lambda n: (n["last"].lower(), n["first"].lower())):
        w.writerow([n["first"], n["last"], n["email"], " | ".join(n["sources"])])
    _write(outdir / "names.csv", buf.getvalue())
    _write(outdir / "format.json", json.dumps(detection, indent=2) + "\n")
    lines = ["# Company terms ranked by how distinctive and frequent they are on the client's pages.",
             "# EDIT THIS FILE: delete anything that would not appear in a password (people's names,",
             "# generic words), reorder, or add terms (product names, mascot, street, city, founding year).",
             "# 'cloudtempo passwords' uses the first N terms (default 8). Format: term<TAB>score<TAB>count",
             ""]
    lines += [f"{t}\t{s}\t{c}" for t, s, c in terms]
    _write(outdir / "terms.txt", "\n".join(lines) + "\n")
    local = None
    if location:
        from .local import collect_local, write_local_section
        local = collect_local(location, radius, http=http, sleep=sleep, use_wikidata=use_wikidata,
                              wikidata_wait=wikidata_wait, cache_dir=outdir, vlog=vlog,
                              log=lambda m: log("Local: " + m))
        write_local_section(outdir / "terms.txt", local)
        _write(outdir / "local-terms.json", json.dumps(local, indent=1) + "\n")
        f.sources["local"] = {"status": "partial" if local["gaps"] else "ok",
                              "detail": local["summary"] + ("; " + "; ".join(local["gaps"]) if local["gaps"] else "")}

    report = {
        "domain": domain, "domains": domains, "organization": org_name,
        "collected": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "active": bool(crawl), "sources": f.sources, "hunter_pattern": f.hunter_pattern,
        "format": detection, "emails": emails_sorted, "names": list(f.names.values()),
        "terms": [{"term": t, "score": s, "count": c} for t, s, c in terms],
        "local": local,
    }
    _write(outdir / "recon.json", json.dumps(report, indent=1) + "\n")
    return report
