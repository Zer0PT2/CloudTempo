"""Offline tests for recon / users / passwords (all HTTP is faked)."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from cloudtempo import enum_users as EU
from cloudtempo import teams as T
from cloudtempo import usernames as U
from cloudtempo.cli import main as cli_main
from cloudtempo.passwords import build_passwords, meets_policy, read_terms
from cloudtempo.recon import decode_cfemail, extract_emails, run_recon
from cloudtempo.web import HttpResult

DOMAIN = "riverbend.example"
FIRSTS = ["john", "mary", "james", "linda", "robert", "susan", "david", "karen"]
LASTS = ["smith", "jones", "brown", "davis", "miller", "wilson", "moore", "taylor"]


def cf_encode(email: str, key: int = 0x42) -> str:
    return f"{key:02x}" + "".join(f"{ord(c) ^ key:02x}" for c in email)


def j(obj, status=200, headers=None):
    return HttpResult(status, json.dumps(obj).encode(), headers or {"content-type": "application/json"})


class FakeWeb:
    """Routes requests by URL substring; records every call."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, **kw):
        self.calls.append((url, kw))
        for key, resp in self.routes:
            if key in url:
                return resp(url, kw) if callable(resp) else resp
        return HttpResult(404, b"")


def slu_dir(tmp: Path) -> Path:
    d = tmp / "slu"
    d.mkdir()
    (d / "john.txt").write_text("\n".join(FIRSTS) + "\n")
    (d / "smith.txt").write_text("\n".join(LASTS) + "\n")
    pairs = [f"{f}.{s}" for s in LASTS for f in FIRSTS]
    (d / "john.smith.txt").write_text("\n".join(pairs) + "\n")
    (d / "jsmith.txt").write_text("\n".join(dict.fromkeys(p[0] + p.split(".")[1] for p in pairs)) + "\n")
    return d


PAGE = f"""<html><head><title>Riverbend Logistics - Our Team</title>
<meta name="description" content="Riverbend Logistics hauling across the Tri-County area"></head>
<body><script>var x="ignored@{DOMAIN}";</script>
<h1>Meet the Riverbend team</h1><p>Contact Linda Davis: linda.davis [at] {DOMAIN}</p>
<a href="mailto:robert.miller@{DOMAIN}?subject=hi">Robert</a>
<span class="__cf_email__" data-cfemail="{cf_encode('susan.moore@' + DOMAIN)}">[email protected]</span>
<p>Email info@{DOMAIN} or sales&#64;{DOMAIN}. Riverbend Hawks booster club. Hawks forever.</p>
<p>Partner: someone@otherdomain.com</p></body></html>"""


def recon_routes():
    def hunter(url, kw):
        assert kw["headers"]["X-API-KEY"] == "k"
        if "limit=100" in url:
            return j({"errors": [{"id": "pagination_error"}]}, 400)
        return j({"data": {"domain": DOMAIN, "pattern": "{first}.{last}", "organization": "Riverbend Logistics",
                           "emails": [{"value": f"john.smith@{DOMAIN}", "first_name": "John", "last_name": "Smith",
                                       "confidence": 94, "position": "CFO", "sources": [{"uri": "https://x"}]},
                                      {"value": f"mary.jones@{DOMAIN}", "first_name": "Mary", "last_name": "Jones",
                                       "confidence": 90, "sources": []}]},
                  "meta": {"results": 2}})
    cdx = [["timestamp", "original", "statuscode"],
           ["20240101000000", f"https://www.{DOMAIN}/our-team", "200"],
           ["20230101000000", f"https://www.{DOMAIN}/our-team", "200"],
           ["20240101000000", f"https://www.{DOMAIN}/logo.png", "200"],
           ["20240101000000", f"https://www.{DOMAIN}/?q=location.href", "200"],
           ["20240101000000", f"https://www.{DOMAIN}/our-team?utm=1", "200"]]
    pgp = f"info:1:1\npub:ABC:1:2048:1:\nuid:James%20Brown%20%3cjames.brown@{DOMAIN}%3e:1::\n".encode()
    cdx_calls = {"n": 0}

    def cdx_route(url, kw):  # first call returns an empty body (archive.org does this) -> retried
        cdx_calls["n"] += 1
        return HttpResult(200, b"") if cdx_calls["n"] == 1 else j(cdx)
    return [("api.hunter.io", hunter), ("/cdx/search/cdx", cdx_route),
            ("web.archive.org/web/20240101000000id_/", HttpResult(200, PAGE.encode(), {"content-type": "text/html"})),
            ("keyserver.ubuntu.com", HttpResult(200, pgp, {}))]


class ExtractionTests(unittest.TestCase):
    def test_emails(self):
        self.assertEqual(decode_cfemail(cf_encode("a.b@x.com")), "a.b@x.com")
        found = extract_emails("Mail Bob.Smith@Riverbend.Example, j (at) riverbend.example and "
                               "x%40riverbend.example; not bob@riverbend.example.evil.com", [DOMAIN])
        self.assertEqual(found, [f"bob.smith@{DOMAIN}", f"j@{DOMAIN}", f"x@{DOMAIN}"])

    def test_format_detection(self):
        firsts, lasts = set(FIRSTS), set(LASTS)
        emails = [{"email": f"linda.davis@{DOMAIN}"}, {"email": f"robert.miller@{DOMAIN}"}]
        self.assertEqual(U.detect_format(emails, firsts, lasts)["format"], "first.last")
        self.assertEqual(U.detect_format([{"email": f"jsmith@{DOMAIN}"}, {"email": f"mjones2@{DOMAIN}"},
                                          {"email": f"info@{DOMAIN}"}], firsts, lasts)["format"], "flast")
        # Hunter's pattern outweighs one ambiguous address
        r = U.detect_format([{"email": f"linda@{DOMAIN}"}], firsts, lasts, "{f}{last}")
        self.assertEqual(r["format"], "flast")
        # known names give exact evidence
        r = U.detect_format([{"email": f"smithj@{DOMAIN}", "first": "John", "last": "Smith"}], set(), set())
        self.assertEqual(r["format"], "lastf")
        self.assertIsNone(U.detect_format([], firsts, lasts)["format"])


class ReconTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.slu = slu_dir(self.tmp)

    def test_run_recon(self):
        web = FakeWeb(recon_routes())
        out = self.tmp / "recon"
        rep = run_recon(DOMAIN, out, org="", hunter_key="k", slu_dir=self.slu, log=lambda m: None,
                        http=web, sleep=lambda s: None)
        emails = (out / "emails.txt").read_text().split()
        for e in ("john.smith", "mary.jones", "linda.davis", "robert.miller", "susan.moore", "james.brown"):
            self.assertIn(f"{e}@{DOMAIN}", emails)
        self.assertNotIn(f"ignored@{DOMAIN}", emails)           # inside <script>
        self.assertNotIn(f"info@{DOMAIN}", emails)
        self.assertEqual(sorted((out / "role-emails.txt").read_text().split()), [f"info@{DOMAIN}", f"sales@{DOMAIN}"])
        self.assertEqual(rep["format"]["format"], "first.last")
        self.assertEqual(rep["organization"], "Riverbend Logistics")
        terms = [t["term"] for t in rep["terms"]]
        self.assertEqual(terms[0], "riverbend")
        self.assertIn("hawks", terms[:6])
        self.assertNotIn("team", terms)
        self.assertEqual(oct((out / "emails.csv").stat().st_mode & 0o777), "0o600")
        self.assertEqual(rep["sources"]["crawl"]["status"], "skipped")
        # only one (the newest) snapshot of the duplicate URL and no image fetched; nothing sent to the client
        snaps = [u for u, _ in web.calls if "/web/2" in u]
        self.assertEqual(snaps[0], f"https://web.archive.org/web/20240101000000id_/https://www.{DOMAIN}/our-team")
        self.assertEqual(len(snaps), 2)   # /our-team (query variant dropped) and the homepage
        self.assertFalse(any(u.startswith(f"https://www.{DOMAIN}") for u, _ in web.calls))
        names = (out / "names.csv").read_text()
        self.assertIn("Linda,Davis", names)                     # recovered from first.last address

    def test_hunter_other_domain_ignored(self):
        web = FakeWeb([("api.hunter.io", j({"data": {"domain": "piedpiper.com", "pattern": "{first}",
                                                       "organization": "Pied Piper", "emails": []}}))])
        rep = run_recon(DOMAIN, self.tmp / "r4", hunter_key="k", use_wayback=False, use_pgp=False,
                        slu_dir=self.slu, log=lambda m: None, http=web)
        self.assertIsNone(rep["hunter_pattern"])
        self.assertEqual(rep["organization"], "")

    def test_hunter_missing_key_is_a_gap(self):
        rep = run_recon(DOMAIN, self.tmp / "r2", hunter_key=None, use_wayback=False, use_pgp=False,
                        slu_dir=self.slu, log=lambda m: None, http=FakeWeb([]))
        self.assertEqual(rep["sources"]["hunter"]["status"], "skipped")

    def test_crawl_must_be_in_scope(self):
        rc = cli_main(["recon", "-d", DOMAIN, "-o", str(self.tmp / "r3"), "--crawl", "https://evil.example.org/"])
        self.assertEqual(rc, 1)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.slu = slu_dir(self.tmp)
        self.recon = self.tmp / "recon"
        run_recon(DOMAIN, self.recon, hunter_key="k", slu_dir=self.slu, log=lambda m: None,
                  http=FakeWeb(recon_routes()), sleep=lambda s: None)

    def test_order_and_dedupe(self):
        cands, info = EU.build_candidates(DOMAIN, self.recon, None, 10, ["karen.taylor", f"john.smith@{DOMAIN}"],
                                          self.slu)
        sources = [c["source"] for c in cands]
        self.assertEqual(info["format"], "first.last")
        self.assertEqual(sources[0], "scraped")
        self.assertLess(sources.index("operator-list"), sources.index("likely-username"))
        self.assertEqual(len({c["email"] for c in cands}), len(cands))
        self.assertNotIn(f"info@{DOMAIN}", [c["email"] for c in cands])
        self.assertIn(f"karen.taylor@{DOMAIN}", [c["email"] for c in cands])

    def test_derived_format_and_unknown(self):
        locs = U.format_candidates("f.last", 5, self.slu)
        self.assertEqual(locs[0], "j.smith")
        self.assertEqual(len(locs), len(set(locs)))
        self.assertEqual(U.format_candidates("flast", 3, self.slu), U.load_slu("jsmith.txt", self.slu)[:3])
        with self.assertRaises(EU.UsersError):
            EU.build_candidates(DOMAIN, None, None, 10, [], self.slu)


def teams_web(existing=(), blocked=(), status_for=None, throttle=0):
    state = {"throttled": 0}

    def search(url, kw):
        email = url.split("/users/")[1].split("/externalsearchv3")[0].replace("%40", "@")
        if status_for:
            return status_for(email)
        if state["throttled"] < throttle:
            state["throttled"] += 1
            return HttpResult(429, b"", {"retry-after": "1"})
        if email in existing:
            return j([{"displayName": email.split("@")[0].title(), "mri": "8:orgid:x"}])
        if email in blocked:
            return HttpResult(403, b"")
        return j([])
    return FakeWeb([("externalsearchv3", search)])


class TeamsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cands = [{"email": f"john.smith@{DOMAIN}", "source": "scraped"},
                      {"email": f"mary.jones@{DOMAIN}", "source": "scraped"},
                      {"email": f"linda.davis@{DOMAIN}", "source": "scraped"},
                      {"email": f"karen.taylor@{DOMAIN}", "source": "likely-username"},
                      {"email": f"susan.moore@{DOMAIN}", "source": "likely-username"}]
        self.msgs = []

    def run_(self, web, out="u"):
        run = EU.UsersRun.create(self.tmp / out, DOMAIN, self.cands, {}, say=self.msgs.append)
        client = T.TeamsClient("tok", http=web)
        return run, run.run_teams(client, delay=0, sleep=lambda s: None)

    def test_happy_path(self):
        web = teams_web(existing={f"john.smith@{DOMAIN}", f"karen.taylor@{DOMAIN}"},
                        blocked={f"mary.jones@{DOMAIN}"})
        run, rc = self.run_(web)
        self.assertEqual(rc, 0)
        valid = (run.dir / "valid-users.txt").read_text().split()
        self.assertEqual(valid, [f"john.smith@{DOMAIN}", f"mary.jones@{DOMAIN}", f"karen.taylor@{DOMAIN}"])
        self.assertIn(f"susan.moore@{DOMAIN}", (run.dir / "not-found.txt").read_text())
        self.assertTrue(web.calls[0][0].split("/users/")[1].startswith("ct"))    # canary first

    def test_canary_failure_stops_and_asks(self):
        run, rc = self.run_(teams_web(status_for=lambda e: HttpResult(403, b"")))
        self.assertEqual(rc, 2)
        self.assertEqual(run.data["status"], "needs_decision")
        self.assertIn("made-up address", run.data["decision"])
        self.assertTrue(any("--method onedrive" in m for m in self.msgs))
        self.assertEqual(len(run.results), 0)

    def test_exposed_addresses_not_found_stops(self):
        run, rc = self.run_(teams_web())
        self.assertEqual(rc, 2)
        self.assertIn("publicly exposed", run.data["decision"])
        self.assertEqual(len(run.results), 3)

    def test_throttling_stops_then_resume_none(self):
        run, rc = self.run_(teams_web(existing={f"john.smith@{DOMAIN}"}, throttle=99))
        self.assertEqual(rc, 2)
        self.assertIn("throttl", run.data["decision"])
        again = EU.UsersRun.load(run.dir, say=self.msgs.append)
        self.assertEqual(again.finish("none"), 0)
        self.assertEqual(len((again.dir / "unchecked.txt").read_text().split()), 5)

    def test_refresh_on_401(self):
        calls = {"n": 0}

        def status_for(email):
            calls["n"] += 1
            return HttpResult(401, b"") if calls["n"] == 1 else j([])
        web = teams_web(status_for=status_for)
        web.routes.insert(0, ("oauth2/v2.0/token", j({"access_token": "new", "refresh_token": "r2"})))
        client = T.TeamsClient("old", refresh_token="r1", http=web)
        self.assertEqual(client.lookup(f"x@{DOMAIN}").status, T.NOT_FOUND)
        self.assertEqual(client.access_token, "new")

    def test_device_login(self):
        polls = {"n": 0}

        def token(url, kw):
            polls["n"] += 1
            if polls["n"] < 2:
                return j({"error": "authorization_pending"}, 400)
            return j({"access_token": "ey.abc", "refresh_token": "r"})
        web = FakeWeb([("devicecode", j({"device_code": "d", "user_code": "U", "message": "go", "interval": 1,
                                         "expires_in": 60})), ("oauth2/v2.0/token", token)])
        said = []
        c = T.TeamsClient.device_login(http=web, say=said.append, sleep=lambda s: None)
        self.assertEqual(c.access_token, "ey.abc")
        self.assertIn("go", said)
        body = web.calls[0][1]["data"].decode()
        self.assertIn("1fec8e78-bce4-4aaf-ab1b-5451cc387264", body)


class PasswordTests(unittest.TestCase):
    def test_policy(self):
        self.assertTrue(meets_policy("Riverbend2026!"))
        self.assertFalse(meets_policy("riverbend2026"))
        self.assertFalse(meets_policy("Rb26!"))

    def test_build(self):
        pws, bases = build_passwords(DOMAIN, "Riverbend Logistics", ["hawks", "tricounty"], 40, 2026)
        self.assertEqual(len(pws), 40)
        self.assertEqual(len(set(pws)), 40)
        self.assertTrue(all(meets_policy(p) for p in pws))
        self.assertTrue(any("Hawks" in p for p in pws))
        self.assertTrue(any("Riverbend" in p for p in pws))
        self.assertIn("Hawks", bases)

    def test_cli_and_terms_file(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "recon.json").write_text(json.dumps({"domain": DOMAIN, "organization": "Riverbend Logistics"}))
        (tmp / "terms.txt").write_text("# header\nhawks\t9\t3\n\n# removed\ntricounty\t5\t2\nzzz\n")
        self.assertEqual(read_terms(tmp / "terms.txt", 2), ["hawks", "tricounty"])
        out = tmp / "pw.txt"
        self.assertEqual(cli_main(["passwords", "--recon", str(tmp), "-o", str(out), "--count", "25"]), 0)
        lines = out.read_text().splitlines()
        self.assertEqual(len(lines), 25)
        self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
        self.assertEqual(cli_main(["passwords", "--recon", str(tmp), "-o", str(out)]), 1)  # no overwrite


if __name__ == "__main__":
    unittest.main()


class ManualEmailTests(unittest.TestCase):
    def test_manual_list_drives_format_names_and_candidates(self):
        tmp = Path(tempfile.mkdtemp())
        found = tmp / "found.txt"
        found.write_text(f"# from google\nlinda.davis@{DOMAIN}\nRobert Miller <robert.miller@{DOMAIN}>\n"
                         f"Susan Moore, susan.moore@{DOMAIN}\ninfo@{DOMAIN}\nsomeone@gmail.com\n\n")
        out = tmp / "recon"
        rep = run_recon(DOMAIN, out, use_wayback=False, use_pgp=False, slu_dir=slu_dir(tmp), log=lambda m: None,
                        http=FakeWeb([]), manual_emails=[str(found)])
        self.assertEqual(rep["format"]["format"], "first.last")
        emails = (out / "emails.txt").read_text().split()
        self.assertEqual(sorted(emails), sorted(f"{x}@{DOMAIN}" for x in ("linda.davis", "robert.miller", "susan.moore")))
        self.assertIn(f"info@{DOMAIN}", (out / "role-emails.txt").read_text())
        self.assertIn("1 ignored", rep["sources"]["manual"]["detail"])
        self.assertIn("Robert,Miller", (out / "names.csv").read_text())
        self.assertIn("manual:found.txt", (out / "emails.csv").read_text())
        cands, info = EU.build_candidates(DOMAIN, out, None, 5, [], tmp / "slu")
        self.assertEqual(info["format"], "first.last")
        self.assertEqual({c["email"] for c in cands if c["source"] == "scraped"}, set(emails))
