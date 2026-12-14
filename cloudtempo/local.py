"""Local password words for a place: teams, colleges, place names, landmarks.

``cloudtempo local --location "Pittsburgh, PA"`` (or ``recon --location``)

Built-in data (localdata.py) always works offline: major pro teams within
--radius, the well-known colleges of the state, state and city names, city
nicknames.  Wikidata (free, passive, no key) adds the place's county and area
codes plus nearby minor-league teams, smaller colleges and landmarks, ranked
by how well known they are (Wikipedia sitelinks).

Wikidata's query service rate-limits hard at times.  CloudTempo makes at most
two queries, honours Retry-After up to --wikidata-wait seconds, caches the
answer in the recon directory, and records a gap instead of failing.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import __version__
from . import localdata as D
from . import web

WDQS = "https://query.wikidata.org/sparql"
UA = f"CloudTempo/{__version__} (authorized security assessment tool)"
KM_PER_MILE = 1.609344
LOCAL_HEADING = "# == local:"


class WikidataUnavailable(RuntimeError):
    pass


@dataclass
class Place:
    query: str
    label: str
    state: Optional[str]
    lat: Optional[float] = None
    lon: Optional[float] = None
    county: str = ""
    area_codes: List[str] = field(default_factory=list)
    nicknames: List[str] = field(default_factory=list)
    source: str = ""


# ---------------------------------------------------------------------------- helpers
def miles(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 3958.8
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def camel(text: str) -> str:
    words = re.findall(r"[A-Za-z0-9]+", text.replace("'", ""))
    return "".join(w if (w.isupper() or any(c.isupper() for c in w[1:])) else w[:1].upper() + w[1:] for w in words)


def parse_location(text: str) -> Tuple[str, Optional[str]]:
    """'Pittsburgh, PA' / 'Pittsburgh, Pennsylvania' / 'Pittsburgh PA' -> ('Pittsburgh', 'PA')."""
    text = " ".join(text.strip().split())
    by_name = {v.lower(): k for k, v in D.STATES.items()}
    if "," in text:
        city, _, rest = text.partition(",")
        rest = rest.strip().rstrip(".").replace(" USA", "").replace(", USA", "").strip(", ")
        code = rest.upper() if rest.upper() in D.STATES else by_name.get(rest.lower())
        return city.strip(), code
    parts = text.rsplit(" ", 1)
    if len(parts) == 2 and parts[1].upper() in D.STATES:
        return parts[0], parts[1].upper()
    for name, code in by_name.items():
        if text.lower().endswith(" " + name):
            return text[: -len(name) - 1].strip(), code
    return text, None


def builtin_place(query: str, city: str, state: Optional[str]) -> Optional[Place]:
    c = city.lower()
    for code, (name, lat, lon, aliases) in D.METROS.items():
        if c in aliases:
            return Place(query, city, state, lat, lon, source=f"built-in metro {name}")
    return None


# ---------------------------------------------------------------------------- wikidata (QLever first)
QLEVER = "https://qlever.cs.uni-freiburg.de/api/wikidata"
ENDPOINTS = [("QLever", QLEVER), ("Wikidata", WDQS)]
PREFIXES = """PREFIX wd: <http://www.wikidata.org/entity/>
PREFIX wdt: <http://www.wikidata.org/prop/direct/>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX geof: <http://www.opengis.net/def/function/geosparql/>
PREFIX geo: <http://www.opengis.net/ont/geosparql#>
PREFIX wikibase: <http://wikiba.se/ontology#>
PREFIX bd: <http://www.bigdata.com/rdf#>
"""


class Wikidata:
    """Runs a query on QLever (fast Wikidata mirror), falling back to query.wikidata.org.

    ``build(endpoint_name)`` returns the query text for that endpoint, so each can
    use the location filter it is fastest at.
    """

    def __init__(self, http=web.fetch, sleep=time.sleep, vlog: Callable[[str], None] = lambda m: None,
                 max_wait: float = 90.0, endpoints=None):
        self.http, self.sleep, self.vlog, self.max_wait = http, sleep, vlog, max_wait
        self.endpoints = endpoints or ENDPOINTS

    def query(self, build: Callable[[str], str], what: str = "query") -> List[Dict[str, str]]:
        errors = []
        for name, base in self.endpoints:
            try:
                rows = self._one(name, base, PREFIXES + build(name))
                self.vlog(f"    {what}: {len(rows)} rows from {name}")
                return rows
            except WikidataUnavailable as exc:
                errors.append(f"{name}: {exc}")
                self.vlog(f"    {what}: {name} failed ({exc})")
        raise WikidataUnavailable("; ".join(errors))

    def _one(self, name: str, base: str, sparql: str) -> List[Dict[str, str]]:
        url = base + "?" + urllib.parse.urlencode({"query": sparql, "format": "json"})
        for attempt in range(2):
            res = self.http(url, headers={"User-Agent": UA, "Accept": "application/sparql-results+json"},
                            timeout=75, max_bytes=20_000_000)
            if res.ok:
                try:
                    rows = res.json()["results"]["bindings"]
                except (ValueError, KeyError, TypeError):
                    raise WikidataUnavailable("unparseable response") from None
                return [{k: v.get("value", "") for k, v in r.items()} for r in rows]
            if res.status == 429:
                try:
                    wait = float(res.headers.get("retry-after", "60"))
                except ValueError:
                    wait = 60.0
                if attempt == 0 and wait <= self.max_wait:
                    self.vlog(f"    {name} rate limit: waiting {wait:.0f}s as asked")
                    self.sleep(wait + 1)
                    continue
                raise WikidataUnavailable(f"rate limited (asked to wait {wait:.0f}s)")
            raise WikidataUnavailable(res.error or f"HTTP {res.status}")
        raise WikidataUnavailable("rate limited")


def _lit(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def wd_place(wd: Wikidata, query: str, city: str, state: Optional[str]) -> Optional[Place]:
    state_clause = f"?state wdt:P5086 {_lit(state)} . ?city wdt:P131+ ?state ." if state else ""
    body = f"""SELECT ?city ?coord ?pop
      (GROUP_CONCAT(DISTINCT ?countyName; SEPARATOR="|") AS ?counties)
      (GROUP_CONCAT(DISTINCT ?nick; SEPARATOR="|") AS ?nicks)
      (GROUP_CONCAT(DISTINCT ?ac; SEPARATOR="|") AS ?acs) WHERE {{
      ?city rdfs:label {_lit(city)}@en ; wdt:P625 ?coord .
      {state_clause}
      OPTIONAL {{ ?city wdt:P1082 ?pop }}
      OPTIONAL {{ ?city wdt:P131 ?c . ?c rdfs:label ?countyName .
                 FILTER(LANG(?countyName) = "en" && CONTAINS(?countyName, "County")) }}
      OPTIONAL {{ ?city wdt:P1449 ?nick . FILTER(LANG(?nick) = "en") }}
      OPTIONAL {{ ?city wdt:P473 ?ac }}
    }} GROUP BY ?city ?coord ?pop ORDER BY DESC(?pop) LIMIT 1"""
    rows = wd.query(lambda _name: body, "place lookup")
    if not rows:
        return None
    r = rows[0]
    m = re.match(r"(?i)point\(\s*([-0-9.eE]+)\s+([-0-9.eE]+)\s*\)", r.get("coord", ""))
    if not m:
        return None
    acs = [a for a in r.get("acs", "").split("|") if a.strip().isdigit()]
    return Place(query, city, state, float(m.group(2)), float(m.group(1)),
                 county=(r.get("counties", "").split("|")[0] or "").replace(" County", "").strip(),
                 area_codes=acs, nicknames=[n for n in r.get("nicks", "").split("|") if n],
                 source=f"Wikidata {r.get('city', '').rsplit('/', 1)[-1]}")


TEAM_CLASSES = "wd:Q12973014 wd:Q847017 wd:Q13027888 wd:Q13393265 wd:Q4498974 wd:Q17156793 wd:Q476028"
COLLEGE_CLASSES = "wd:Q3918 wd:Q875538 wd:Q902104 wd:Q189004 wd:Q2418495 wd:Q1336920 wd:Q15936437 wd:Q38723"
LANDMARK_CLASSES = ("wd:Q570116 wd:Q22698 wd:Q4022 wd:Q483110 wd:Q12280 wd:Q123705 wd:Q8502 wd:Q23397 "
                    "wd:Q33506 wd:Q194195 wd:Q43501")


def _near(endpoint: str, var: str, place: Place, km: float) -> str:
    """Location filter: the geo index service on Wikidata, a distance filter on QLever."""
    if endpoint == "Wikidata":
        return (f"SERVICE wikibase:around {{ {var} wdt:P625 ?loc . bd:serviceParam wikibase:center "
                f'"Point({place.lon} {place.lat})"^^geo:wktLiteral . bd:serviceParam wikibase:radius "{km:.0f}" . '
                f"bd:serviceParam wikibase:distance ?d . }}")
    return (f'{var} wdt:P625 ?loc . BIND(geof:distance(?loc, "POINT({place.lon} {place.lat})"^^geo:wktLiteral) '
            f"AS ?d) FILTER(?d < {km:.0f})")


def wd_nearby(wd: Wikidata, place: Place, radius_mi: float) -> Tuple[List[Dict[str, str]], List[str]]:
    """Teams (by home venue), colleges and landmarks near the place: three small queries."""
    km = radius_mi * KM_PER_MILE
    landmark_km = min(km, 30 * KM_PER_MILE)
    label = '?item rdfs:label ?itemLabel . FILTER(LANG(?itemLabel) = "en")'
    alive = "FILTER NOT EXISTS { ?item wdt:P576 ?gone }"
    links = "?item wikibase:sitelinks ?links . FILTER(?links >= 3)"
    queries = {
        "team": lambda e: f"""SELECT ?item ?itemLabel ?extraLabel ?links (MIN(?d) AS ?dist) WHERE {{
            VALUES ?cls {{ {TEAM_CLASSES} }} ?item wdt:P31 ?cls ; wdt:P115 ?venue .
            {_near(e, "?venue", place, km)} {alive} {label} {links}
            OPTIONAL {{ ?item wdt:P118 ?lg . ?lg rdfs:label ?extraLabel . FILTER(LANG(?extraLabel) = "en") }}
          }} GROUP BY ?item ?itemLabel ?extraLabel ?links ORDER BY DESC(?links) LIMIT 80""",
        "college": lambda e: f"""SELECT ?item ?itemLabel ?short ?links (MIN(?d) AS ?dist) WHERE {{
            VALUES ?cls {{ {COLLEGE_CLASSES} }} ?item wdt:P31 ?cls .
            {_near(e, "?item", place, km)} {alive} {label} {links}
            OPTIONAL {{ ?item wdt:P1813 ?short . FILTER(LANG(?short) = "en") }}
          }} GROUP BY ?item ?itemLabel ?short ?links ORDER BY DESC(?links) LIMIT 50""",
        "landmark": lambda e: f"""SELECT ?item ?itemLabel ?extraLabel ?links (MIN(?d) AS ?dist) WHERE {{
            VALUES ?cls {{ {LANDMARK_CLASSES} }} ?item wdt:P31 ?cls .
            {_near(e, "?item", place, landmark_km)} {alive} {label} {links}
            ?cls rdfs:label ?extraLabel . FILTER(LANG(?extraLabel) = "en")
          }} GROUP BY ?item ?itemLabel ?extraLabel ?links ORDER BY DESC(?links) LIMIT 50""",
    }
    rows: List[Dict[str, str]] = []
    errors: List[str] = []
    for kind, build in queries.items():
        try:
            for r in wd.query(build, f"nearby {kind}s"):
                r["kind"] = kind
                rows.append(r)
        except WikidataUnavailable as exc:
            errors.append(f"nearby {kind}s: {exc}")
    return rows, errors


# ---------------------------------------------------------------------------- words from labels
GENERIC = {"university", "college", "of", "the", "and", "at", "community", "institute", "school", "state", "park",
           "river", "bridge", "museum", "stadium", "lake", "mount", "mountain", "national", "historic", "district",
           "center", "centre", "field", "arena", "zoo", "fc", "sc", "f.c.", "s.c.", "club", "team", "football",
           "baseball", "basketball", "hockey", "soccer", "men's", "women's", "neighborhood", "county", "city"}


def college_words(label: str, short: str, links: int = 0) -> List[str]:
    """Core name always; short name / acronym only for well-known schools (CMU yes, SVC no)."""
    out = []
    words = [w for w in re.findall(r"[A-Za-z][A-Za-z'&.-]*", label)]
    core = [w for w in words if w.lower() not in GENERIC]
    if core:
        out.append(camel(" ".join(core)))
    if links >= 20:
        if short and 3 <= len(short) <= 12:
            out.insert(0, camel(short))
        sig = [w for w in words if w.lower() not in {"of", "the", "and", "at"}]
        if len(sig) >= 2:
            out.append("".join(w[0].upper() for w in sig))
    return out


def team_words(label: str, place_tokens: set) -> List[str]:
    words = [w for w in re.findall(r"[A-Za-z0-9][A-Za-z0-9'&.-]*", label)]
    words = [w for w in words if w.lower().strip(".") not in GENERIC]
    while words and words[0].lower() in place_tokens:
        words = words[1:]
    if len(words) >= 2:
        words = words[1:]  # "Altoona Curve" -> "Curve" (first word is usually a town)
    return [camel(" ".join(words))] if words else []


def landmark_words(label: str) -> List[str]:
    core = [w for w in re.findall(r"[A-Za-z][A-Za-z'&.-]*", label) if w.lower() not in GENERIC]
    return [camel(" ".join(core))] if core else []


# ---------------------------------------------------------------------------- collection
class Terms:
    def __init__(self):
        self.items: Dict[str, Dict] = {}

    def add(self, word: str, score: float, category: str, detail: str = "") -> None:
        word = word.strip()
        if len(word) < 3 or not re.fullmatch(r"[A-Za-z0-9]+", word):
            return
        key = word.lower()
        cur = self.items.get(key)
        if cur is None or score > cur["score"]:
            self.items[key] = {"term": word, "score": round(score, 1), "category": category, "detail": detail}

    def ranked(self, limit: int = 60) -> List[Dict]:
        return sorted(self.items.values(), key=lambda t: (-t["score"], t["term"].lower()))[:limit]


def collect_local(location: str, radius: float = 50.0, *, http=web.fetch, sleep=time.sleep,
                  use_wikidata: bool = True, wikidata_wait: float = 90.0, cache_dir: Optional[Path] = None,
                  refresh: bool = False, vlog: Callable[[str], None] = lambda m: None,
                  log: Callable[[str], None] = print) -> Dict:
    city, state = parse_location(location)
    vlog(f"Local terms for {location!r}: city {city!r}, state {state or '?'}, radius {radius:g} mi")
    gaps: List[str] = []
    wd = Wikidata(http, sleep, vlog, wikidata_wait)
    cache_file = None
    cached: Dict = {}
    if cache_dir:
        key = hashlib.sha256(f"{location.lower()}|{radius:g}".encode()).hexdigest()[:16]
        cache_file = Path(cache_dir) / "raw" / f"wikidata-local-{key}.json"
        if cache_file.exists() and not refresh:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            vlog(f"  using cached Wikidata results from {cache_file.name} (--refresh to re-query)")

    place: Optional[Place] = None
    if cached.get("place"):
        place = Place(**cached["place"])
    elif use_wikidata:
        try:
            place = wd_place(wd, location, city, state)
            vlog(f"  Wikidata place: {place.label if place else 'not found'}"
                 + (f" ({place.lat:.3f}, {place.lon:.3f}), county {place.county or '-'}, "
                    f"area codes {', '.join(place.area_codes) or '-'}" if place else ""))
        except WikidataUnavailable as exc:
            gaps.append(f"Wikidata place lookup: {exc}")
            log(f"Wikidata unavailable ({exc}); using built-in data only")
            use_wikidata = False
    if place is None:
        place = builtin_place(location, city, state)
        if place:
            vlog(f"  built-in place: {place.source}")
    if place is None:
        gaps.append(f"could not locate {location!r} (no coordinates): pro teams and Wikidata skipped")
        place = Place(location, city, state, source="unlocated")

    nearby = cached.get("nearby")
    if nearby is None and use_wikidata and place.lat is not None:
        nearby, errs = wd_nearby(wd, place, radius)
        for e in errs:
            gaps.append(f"Wikidata {e} - re-run 'cloudtempo local --refresh' later")
            log(f"Wikidata {e}")
        if errs and not nearby:
            nearby = None
    if cache_file and (place.source.startswith("Wikidata") or nearby is not None) and not gaps:
        cache_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        cache_file.write_text(json.dumps({"place": asdict(place) if place.source.startswith("Wikidata") else None,
                                          "nearby": nearby}), encoding="utf-8")

    t = Terms()
    # place words
    t.add(camel(place.label), 95, "place", "city")
    if state:
        t.add(camel(D.STATES[state]), 70, "place", "state")
    if place.county:
        t.add(camel(place.county), 55, "place", "county")
    for n in place.nicknames:
        t.add(camel(n), 88, "place", "city nickname (Wikidata)")
    for a in place.area_codes[:3]:
        t.add(a, 60, "area-code", "area code")
    metro_near = None
    if place.lat is not None:
        for code, (name, lat, lon, _al) in D.METROS.items():
            d = miles(place.lat, place.lon, lat, lon)
            if d <= 25 and (metro_near is None or d < metro_near[1]):
                metro_near = (code, d)
        if metro_near:
            for i, n in enumerate(D.CITY_NICKNAMES.get(metro_near[0], [])):
                t.add(camel(n), 87 - i * 3, "place", f"nickname for {D.METROS[metro_near[0]][0]}")
    # pro teams
    league_bonus = {"NFL": 4, "MLB": 2, "NBA": 2, "NHL": 2, "MLS": -4, "WNBA": -6}
    pro = 0
    if place.lat is not None:
        for metro, league, full, words in D.PRO_TEAMS:
            _n, lat, lon, _a = D.METROS[metro]
            d = miles(place.lat, place.lon, lat, lon)
            if d <= radius:
                pro += 1
                for i, w in enumerate(words):
                    t.add(w, 90 + league_bonus.get(league, 0) - d / 5 - i * 8, "pro-team",
                          f"{full} ({league}, {d:.0f} mi)")
    # state colleges
    for i, (school, words) in enumerate(D.COLLEGES.get(state or "", [])):
        for j, w in enumerate(words):
            t.add(w, 80 - i * 3 - j * 6, "college", f"{school} ({D.STATES[state]})")
    # wikidata long tail
    place_tokens = {w.lower() for w in re.findall(r"[A-Za-z]+", place.label + " " + (D.STATES.get(state or "", "")))}
    counts = {"team": 0, "college": 0, "landmark": 0}
    for r in nearby or []:
        kind, label, links = r.get("kind"), r.get("itemLabel", ""), int(r.get("links") or 0)
        if not label or re.fullmatch(r"Q\d+", label):
            continue
        dist_mi = float(r.get("dist") or 0) / KM_PER_MILE
        if kind == "team":
            if not r.get("extraLabel"):
                continue  # no league on Wikidata: almost always a defunct or one-off team
            for w in team_words(label, place_tokens):
                t.add(w, 45 + min(links, 40) / 2, "team", f"{label} ({r.get('extraLabel') or 'team'}, {dist_mi:.0f} mi)")
                counts["team"] += 1
        elif kind == "college":
            for j, w in enumerate(college_words(label, r.get("short", ""), links)):
                t.add(w, 40 + min(links, 60) / 3 - j * 3, "college", f"{label} ({dist_mi:.0f} mi)")
                counts["college"] += 1
        elif kind == "landmark":
            for w in landmark_words(label):
                t.add(w, 25 + min(links, 60) / 3, "landmark", f"{label} ({r.get('extraLabel', '')}, {dist_mi:.0f} mi)")
                counts["landmark"] += 1
    terms = t.ranked(60)
    summary = (f"{len(terms)} local terms: {pro} pro teams in range, "
               f"{len(D.COLLEGES.get(state or '', []))} state colleges, Wikidata "
               + (f"{counts['team']} team / {counts['college']} college / {counts['landmark']} landmark words"
                  if nearby is not None else "not used"))
    log(summary)
    return {"location": location, "radius": radius, "place": asdict(place), "terms": terms, "gaps": gaps,
            "summary": summary}


# ---------------------------------------------------------------------------- terms.txt section
def write_local_section(terms_path: Path, local: Dict) -> None:
    """Replace (or append) the local section of terms.txt, keeping the company section as edited."""
    import os
    head = ""
    if terms_path.exists():
        text = terms_path.read_text(encoding="utf-8")
        idx = text.find(LOCAL_HEADING)
        head = text[:idx] if idx >= 0 else text
    head = head.rstrip("\n") + "\n\n" if head.strip() else ""
    place = local["place"]
    lines = [f"{LOCAL_HEADING} {local['location']} ({local['radius']:g} mi; {place.get('source') or 'unlocated'}) ==",
             "# Local words people often put in passwords (teams, colleges, the city). Edit like the section above:",
             "# delete what doesn't fit, reorder, add your own. 'cloudtempo passwords' uses the first --local-top",
             "# (default 6) of these. Numbers (area codes) become suffixes, e.g. Steelers412!",
             "# Format: term<TAB>score<TAB>category: detail", ""]
    lines += [f"{x['term']}\t{x['score']}\t{x['category']}: {x['detail']}" for x in local["terms"]]
    fd = os.open(terms_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(head + "\n".join(lines) + "\n")
