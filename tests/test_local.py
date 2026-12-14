"""Offline tests for local terms (QLever / Wikidata are faked)."""

import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from cloudtempo import local as L
from cloudtempo.passwords import build_passwords, read_term_sections
from cloudtempo.web import HttpResult


def j(obj, status=200, headers=None):
    return HttpResult(status, json.dumps(obj).encode(), headers or {})


def b(**kw):
    return {k: {"value": str(v)} for k, v in kw.items()}


PLACE = {"results": {"bindings": [b(city="http://www.wikidata.org/entity/Q1342", coord="POINT(-80.0 40.4416)",
                                    pop=302971, counties="Allegheny County", nicks="", acs="412|878|724")]}}
TEAMS = {"results": {"bindings": [
    b(itemLabel="Pittsburgh Riverhounds SC", extraLabel="USL Championship", links=12, dist=3),
    b(itemLabel="Wheeling Nailers", extraLabel="ECHL", links=11, dist=74)]}}
COLLEGES = {"results": {"bindings": [
    b(itemLabel="Carnegie Mellon University", short="CMU", links=55, dist=4),
    b(itemLabel="Duquesne University", links=40, dist=1)]}}
LANDMARKS = {"results": {"bindings": [
    b(itemLabel="Monongahela River", extraLabel="river", links=33, dist=1),
    b(itemLabel="Q123456", extraLabel="park", links=5, dist=1)]}}


def kind_of(url):
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["query"][0]
    if "wdt:P1082" in q:
        return "place"
    if "wdt:P115" in q:
        return "team"
    if "wd:Q3918" in q:
        return "college"
    return "landmark"


class FakeWD:
    """routes: {(host, kind): [responses]}, host 'qlever' or 'wikidata'; unrouted -> HTTP 503."""

    def __init__(self, routes):
        self.routes = {k: list(v) for k, v in routes.items()}
        self.calls = []

    def __call__(self, url, **kw):
        assert kw["headers"]["User-Agent"].startswith("CloudTempo/")
        host = "qlever" if "qlever" in url else "wikidata"
        kind = kind_of(url)
        self.calls.append((host, kind))
        queue = self.routes.get((host, kind)) or self.routes.get((host, "*"))
        if not queue:
            return HttpResult(503, b"")
        return queue.pop(0) if len(queue) > 1 else queue[0]


ALL_QLEVER = {("qlever", "place"): [j(PLACE)], ("qlever", "team"): [j(TEAMS)],
              ("qlever", "college"): [j(COLLEGES)], ("qlever", "landmark"): [j(LANDMARKS)]}


class LocalTests(unittest.TestCase):
    def test_parse_location(self):
        self.assertEqual(L.parse_location("Pittsburgh, PA"), ("Pittsburgh", "PA"))
        self.assertEqual(L.parse_location("Pittsburgh, Pennsylvania"), ("Pittsburgh", "PA"))
        self.assertEqual(L.parse_location("Charlotte NC"), ("Charlotte", "NC"))
        self.assertEqual(L.parse_location("Salt Lake City, Utah, USA"), ("Salt Lake City", "UT"))
        self.assertEqual(L.parse_location("Toronto"), ("Toronto", None))

    def test_builtin_only(self):
        res = L.collect_local("Pittsburgh, PA", 50, use_wikidata=False, log=lambda m: None)
        terms = [t["term"] for t in res["terms"]]
        for w in ("Pittsburgh", "Steelers", "Penguins", "Pirates", "SteelCity", "PennState", "Pitt", "Pennsylvania"):
            self.assertIn(w, terms)
        self.assertNotIn("Eagles", terms)           # Philadelphia is ~250 miles away
        self.assertEqual(terms[0], "Pittsburgh")
        wide = [t["term"] for t in L.collect_local("Pittsburgh, PA", 300, use_wikidata=False,
                                                    log=lambda m: None)["terms"]]
        self.assertIn("Eagles", wide)

    def test_unlocated(self):
        res = L.collect_local("Smallville, KS", 50, use_wikidata=False, log=lambda m: None)
        self.assertIn("Jayhawks", [t["term"] for t in res["terms"]])    # state colleges still work
        self.assertTrue(res["gaps"])

    def test_qlever_and_cache(self):
        tmp = Path(tempfile.mkdtemp())
        web = FakeWD(ALL_QLEVER)
        res = L.collect_local("Pittsburgh, PA", 50, http=web, sleep=lambda s: self.fail("no wait"), cache_dir=tmp,
                              log=lambda m: None)
        self.assertEqual({h for h, _k in web.calls}, {"qlever"})
        terms = {t["term"]: t for t in res["terms"]}
        for w in ("Riverhounds", "Nailers", "CMU", "CarnegieMellon", "Duquesne", "Monongahela", "Allegheny", "412"):
            self.assertIn(w, terms)
        self.assertNotIn("Q123456", terms)
        self.assertEqual(res["gaps"], [])
        web2 = FakeWD({})
        res2 = L.collect_local("Pittsburgh, PA", 50, http=web2, cache_dir=tmp, log=lambda m: None)
        self.assertEqual(web2.calls, [])                     # served from the cache
        self.assertEqual([t["term"] for t in res2["terms"]], [t["term"] for t in res["terms"]])

    def test_fallback_to_wikidata_with_short_wait(self):
        web = FakeWD({("wikidata", "place"): [j({}, 429, {"retry-after": "5"}), j(PLACE)],
                      ("wikidata", "team"): [j(TEAMS)], ("wikidata", "college"): [j(COLLEGES)],
                      ("wikidata", "landmark"): [j(LANDMARKS)]})        # QLever answers 503 to everything
        slept = []
        res = L.collect_local("Pittsburgh, PA", 50, http=web, sleep=slept.append, log=lambda m: None)
        self.assertEqual(slept, [6.0])
        self.assertIn(("qlever", "place"), web.calls)
        self.assertIn("Riverhounds", [t["term"] for t in res["terms"]])
        self.assertEqual(res["gaps"], [])

    def test_partial_failure_is_a_gap_and_not_cached(self):
        tmp = Path(tempfile.mkdtemp())
        routes = dict(ALL_QLEVER)
        del routes[("qlever", "landmark")]
        res = L.collect_local("Pittsburgh, PA", 50, http=FakeWD(routes), cache_dir=tmp, log=lambda m: None)
        terms = [t["term"] for t in res["terms"]]
        self.assertIn("CMU", terms)
        self.assertNotIn("Monongahela", terms)
        self.assertTrue(any("landmark" in g for g in res["gaps"]))
        self.assertEqual(list(tmp.glob("raw/wikidata-local-*.json")), [])

    def test_long_rate_limit_is_a_gap(self):
        web = FakeWD({("wikidata", "*"): [j({}, 429, {"retry-after": "1000"})]})
        res = L.collect_local("Pittsburgh, PA", 50, http=web, sleep=lambda s: self.fail("should not wait"),
                              log=lambda m: None)
        self.assertIn("Steelers", [t["term"] for t in res["terms"]])    # built-in still works
        self.assertTrue(any("rate limited" in g for g in res["gaps"]))
        self.assertLessEqual(sum(1 for h, _k in web.calls if h == "wikidata"), 1)   # no hammering

    def test_terms_file_sections_and_passwords(self):
        tmp = Path(tempfile.mkdtemp())
        terms = tmp / "terms.txt"
        terms.write_text("# company\nriverbend\t9\t3\n# edited by hand\nhawks\n")
        res = L.collect_local("Pittsburgh, PA", 50, use_wikidata=False, log=lambda m: None)
        L.write_local_section(terms, res)
        L.write_local_section(terms, res)            # re-running replaces, never duplicates
        text = terms.read_text()
        self.assertEqual(text.count("# == local:"), 1)
        self.assertIn("# edited by hand", text)
        company, local = read_term_sections(terms)
        self.assertEqual(company, ["riverbend", "hawks"])
        self.assertEqual(local[0], "Pittsburgh")
        pws, bases = build_passwords("riverbend.example", "", company, 60, 2026, local_terms=["SteelCity", "412"],
                                     month=12)
        self.assertIn("SteelCity", bases)                         # CamelCase kept
        self.assertTrue(any(p.startswith("SteelCity2026") for p in pws))
        self.assertTrue(any("412" in p for p in pws))             # area code used as a suffix
        self.assertFalse(any(p.startswith("4122026") for p in pws))


if __name__ == "__main__":
    unittest.main()
