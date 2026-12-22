"""End-to-end runs of the real CLI.

Dry runs use the built-in simulator on a virtual clock.  "Live" runs point
--trevorspray-path at a stub that runs the same simulator, so the real-clock
code path (process stop, control files, pace guard) is exercised without any
network traffic.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
USERS = [f"user{i}@contoso.com" for i in range(1, 7)]
PASSWORDS = ["Winter2026!", "Spring2026!", "Summer2026!", "Fall2026!", "Contoso1!", "Welcome1!", "Password1!"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ct-test-"))
        self.users = self.tmp / "users.txt"
        self.users.write_text("\n".join(USERS) + "\n")
        self.pw = self.tmp / "passwords.txt"
        self.pw.write_text("\n".join(PASSWORDS) + "\n")
        self.out = self.tmp / "out"
        self.env = dict(os.environ, CLOUDTEMPO_STATE_DIR=str(self.tmp / "state"),
                        PYTHONPATH=str(ROOT), NO_COLOR="1")
        self.stub = self.tmp / "trevorspray"
        self.stub.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(ROOT)!r})\n"
                             "from cloudtempo.simulator import main\nsys.exit(main())\n")
        self.stub.chmod(0o755)

    def args(self, *extra, live=False, out=None, users=True):
        a = [sys.executable, "-m", "cloudtempo", "run", "-o", str(out or self.out), "--yes"]
        if users:
            a += ["-u", str(self.users), "-p", str(self.pw), "-d", "contoso.com"]
        if live:
            a += ["--trevorspray-path", str(self.stub), "--direct", "--skip-tenant-check"]
        else:
            a += ["--dry-run"]
        return a + list(extra)

    def run_cli(self, *extra, scenario=None, sim_delay=0.0, live=False, out=None, users=True, timeout=120):
        env = dict(self.env, CLOUDTEMPO_SIM_SCENARIO=json.dumps(scenario or {}), CLOUDTEMPO_SIM_DELAY=str(sim_delay))
        return subprocess.run(self.args(*extra, live=live, out=out, users=users), env=env, cwd=self.tmp,
                              capture_output=True, text=True, timeout=timeout)

    def state(self, out=None):
        return json.loads(((out or self.out) / "cloudtempo.state.json").read_text())


class DryRunTests(Base):
    def test_pace_invariant(self):
        r = self.run_cli("--limit", "2", "--wait", "30")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["status"], "complete")
        self.assertEqual(st["counters"]["attempts"], len(USERS) * len(PASSWORDS))
        for user, pairs in st["pairs"].items():
            times = sorted(rec["ts"] for rec in pairs.values())
            for i, t in enumerate(times):
                in_window = [x for x in times if t <= x < t + 30 * 60]
                self.assertLessEqual(len(in_window), 2, f"{user} got >2 attempts in 30 min")
        self.assertEqual(r.stdout.count("waiting 30m"), 3)
        for name in ("results.json", "results.csv", "timeline.html"):
            self.assertTrue((self.out / name).exists())
        self.assertEqual(oct((self.out / "cloudtempo.state.json").stat().st_mode & 0o777), "0o600")
        self.assertEqual(oct(self.out.stat().st_mode & 0o777), "0o700")

    def test_findings_and_exclusions(self):
        scenario = {"user1:Spring2026!": "50076", "user2": "50034", "user3:Winter2026!": "50053",
                    "user4:Winter2026!": "77777", "user5:Summer2026!": "200"}
        r = self.run_cli(scenario=scenario)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual({f["user"] for f in st["findings"]}, {"user1@contoso.com", "user5@contoso.com"})
        self.assertEqual(st["excluded"]["user2@contoso.com"]["reason"], "nonexistent")
        self.assertEqual(st["excluded"]["user3@contoso.com"]["reason"], "locked")
        self.assertEqual(st["excluded"]["user4@contoso.com"]["reason"], "review")
        # nobody excluded is ever sprayed again
        for user, info in st["excluded"].items():
            later = [int(i) for i in st["pairs"][user]]
            self.assertEqual(max(later), min(later) if info["reason"] != "found" else max(later))
        self.assertEqual(len(st["pairs"]["user1@contoso.com"]), 2)  # stopped after the valid password
        creds = (self.out / "creds.txt").read_text()
        self.assertIn("user1@contoso.com:Spring2026!", creds)
        self.assertIn("NO MFA", creds)

    def test_report_anchors_and_combined_rounds(self):
        eng = self.tmp / "ACME"
        r1 = self.run_cli(out=eng / "round1", scenario={"user1:Spring2026!": "50076"})
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
        r2 = self.run_cli(out=eng / "round2", scenario={"user2:Fall2026!": "200", "user3:Winter2026!": "50053"})
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        page = (eng / "round1" / "timeline.html").read_text()
        for anchor in ("valid", "lockouts", "ip-blocked", "review", "passwords", "timeline"):
            self.assertIn(f'href="#{anchor}"', page)
            self.assertIn(f'id="{anchor}"', page)

        out = self.tmp / "final.html"
        r = subprocess.run([sys.executable, "-m", "cloudtempo", "combine", str(eng), "-o", str(out)],
                           env=self.env, cwd=self.tmp, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("2 rounds: round1, round2", r.stdout)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o600")
        page = out.read_text()
        self.assertIn("user1@contoso.com", page)
        self.assertIn("user2@contoso.com", page)
        self.assertIn('href="#round-2"', page)
        self.assertIn('id="round-2"', page)
        for anchor in ("rounds", "valid", "lockouts", "passwords"):
            self.assertIn(f'href="#{anchor}"', page)
        self.assertIn("<div class=k>Valid</div><div class=v>2</div>", page)

        # same result from the two run folders, to stdout
        r = subprocess.run([sys.executable, "-m", "cloudtempo", "combine", str(eng / "round2"),
                            str(eng / "round1"), "-o", "-"],
                           env=self.env, cwd=self.tmp, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(r.stdout.index("round1"), r.stdout.index("round2"))   # oldest round first
        bad = subprocess.run([sys.executable, "-m", "cloudtempo", "combine", str(self.tmp / "state")],
                             env=self.env, cwd=self.tmp, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(bad.returncode, 0)

    def test_lockout_streak_pauses_then_resumes(self):
        scenario = {f"user{i}:Winter2026!": "50053" for i in range(1, 7)}
        r = self.run_cli("--max-lockouts", "4", scenario=scenario, sim_delay=0.4)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual((st["status"], st["pause_reason"]), ("paused", "lockout_streak"))
        self.assertEqual(st["counters"]["locked"], 5)
        self.assertEqual(st["pairs"]["user6@contoso.com"]["0"]["status"], "uncertain")
        self.assertIn("SAFETY PAUSE", r.stdout)
        # resume: user6 is not retried with the same password; others are all quarantined
        r2 = self.run_cli("--resume", users=False)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        st = self.state()
        self.assertEqual(st["pairs"]["user6@contoso.com"]["0"]["status"], "uncertain")
        self.assertEqual(len(st["pairs"]["user6@contoso.com"]), len(PASSWORDS))
        self.assertEqual(len(st["pairs"]["user1@contoso.com"]), 1)

    def test_ip_block_pauses_without_quarantine(self):
        scenario = {"user3:Winter2026!": "50053IP"}
        r = self.run_cli("--wait", "0", scenario=scenario)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual((st["status"], st["pause_reason"]), ("paused", "ip_blocked"))
        self.assertEqual(st["counters"]["ip_blocked"], 1)
        self.assertEqual(st["counters"]["locked"], 0)
        self.assertNotIn("user3@contoso.com", st["excluded"])
        self.assertTrue((self.out / "ip-blocked.txt").exists())
        # Resume after "changing egress": the blocked pair is tried again.
        r2 = self.run_cli("--resume", "--wait", "0", users=False)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        st = self.state()
        self.assertEqual(st["pairs"]["user3@contoso.com"]["0"]["status"], "failed")
        self.assertEqual(st["counters"]["locked"], 0)

    def test_account_lock_and_undescribed_50053_quarantine(self):
        scenario = {"user2:Winter2026!": "50053", "user4:Winter2026!": "50053?"}
        r = self.run_cli("--wait", "0", scenario=scenario)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["counters"]["locked"], 2)
        self.assertEqual(st["excluded"]["user2@contoso.com"]["detail"], "Account locked (Smart Lockout)")
        self.assertIn("could not tell", st["excluded"]["user4@contoso.com"]["detail"])

    def test_user_budget_holds_users(self):
        r = self.run_cli("--limit", "2", "--wait", "30", "--user-budget", "4", "--budget-window", "24")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("User budget", r.stdout)
        st = self.state()
        self.assertEqual(st["counters"]["attempts"], len(USERS) * len(PASSWORDS))
        for user, pairs in st["pairs"].items():
            times = sorted(rec["ts"] for rec in pairs.values())
            for t in times:
                self.assertLessEqual(len([x for x in times if t <= x < t + 24 * 3600]), 4,
                                     f"{user} got >4 attempts in 24 h")

    def test_budget_smaller_than_limit_rejected(self):
        r = self.run_cli("--limit", "3", "--user-budget", "2")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--user-budget", r.stdout + r.stderr)

    def okta_args(self, *extra):
        return ("--okta", "contoso.okta.com", "--lockout-threshold", "6") + extra

    def test_okta_spray(self):
        scenario = {"user1:Spring2026!": "MFA_REQUIRED", "user2:Winter2026!": "LOCKED_OUT",
                    "user3:Winter2026!": "SUCCESS"}
        r = self.run_cli(*self.okta_args("--wait", "0"), scenario=scenario)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["tenant"], "contoso.okta.com")
        self.assertEqual(st["config"]["user_budget"], 4)
        self.assertEqual((st["counters"]["valid"], st["counters"]["locked"]), (2, 1))
        self.assertIn("user1@contoso.com:Spring2026!", (self.out / "creds.txt").read_text())
        for user, pairs in st["pairs"].items():
            times = sorted(rec["ts"] for rec in pairs.values())
            for t in times:
                self.assertLessEqual(len([x for x in times if t <= x < t + 24 * 3600]), 4, user)
        self.assertEqual(json.loads((self.out / "results.json").read_text())["summary"]["target"], "okta")

    def test_okta_rate_limit_and_ip_block_pause(self):
        r = self.run_cli(*self.okta_args("--wait", "0"), scenario={"user2:Winter2026!": "429"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.state()["pause_reason"], "throttled")
        out2 = self.tmp / "out2"
        r = self.run_cli(*self.okta_args("--wait", "0"), scenario={"user2:Winter2026!": "403"}, out=out2)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        st = self.state(out2)
        self.assertEqual(st["pause_reason"], "ip_blocked")
        self.assertNotIn("user2@contoso.com", st["excluded"])

    def test_okta_without_threshold_uses_normal_pace(self):
        r = self.run_cli("--okta", "contoso.okta.com", "--wait", "0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.state()["config"]["user_budget"], 0)

    def test_scattered_lockouts_trip_growth_guard(self):
        # Lockouts separated by normal failures never form a streak of 5 but still grow the history.
        scenario = {"user1:Winter2026!": "50053", "user3:Winter2026!": "50053", "user5:Winter2026!": "50053",
                    "user2:Spring2026!": "50053", "user4:Spring2026!": "50053", "user6:Summer2026!": "50053"}
        r = self.run_cli(scenario=scenario, sim_delay=0.3)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.state()["pause_reason"], "lockout_growth")

    def test_tenant_error_stops(self):
        r = self.run_cli(scenario={"*:Winter2026!": "50128"}, sim_delay=0.3)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.state()["status"], "error")

    def test_validate_users(self):
        r = self.run_cli("--validate-users", "onedrive", scenario={"enum:user2": False})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = self.state()
        self.assertNotIn("user2@contoso.com", st["pairs"])
        self.assertIn("user2@contoso.com", (self.out / "unconfirmed-users.txt").read_text())

    def test_window_wait(self):
        hour = time.localtime().tm_hour
        start = (hour + 3) % 24
        r = self.run_cli("--window", f"{start:02d}:00-{(start + 1) % 24:02d}:00")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Outside approved window", r.stdout)

    def test_resume_with_edited_password_list(self):
        # Pause part-way through password 2 (Spring2026!) on a lockout.
        r = self.run_cli("--max-lockouts", "0", "--wait", "0", scenario={"user3:Spring2026!": "50053"}, sim_delay=0.3)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["password_progress"][1]["status"], "in_progress")
        before_p1 = {u: p.get("0") for u, p in st["pairs"].items()}
        sprayed_p2 = {u for u, p in st["pairs"].items() if "1" in p}
        self.assertTrue(1 < len(sprayed_p2) < len(USERS))

        edited = self.tmp / "edited.txt"
        edited.write_text("Winter2026!\nSpring2026!\nNewOne2026!\nFall2026!\n")
        r = self.run_cli("--resume", "-p", str(edited), "--wait", "0", users=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("REPLACED from", r.stdout)
        self.assertNotIn("Pace guard", r.stdout)       # simulated clock continues from the saved run
        self.assertIn("1 already done (skipped), 1 partly done (continues), 3 to go (1 new), 4 removed", r.stdout)
        st = self.state()
        pw, prog = st["passwords"], st["password_progress"]
        self.assertEqual([pw[i] for i in st["order"]], ["Winter2026!", "Spring2026!", "NewOne2026!", "Fall2026!"])
        self.assertEqual({u: p.get("0") for u, p in st["pairs"].items()}, before_p1)     # password 1 not re-sprayed
        new_idx = pw.index("NewOne2026!")
        for name in ("Summer2026!", "Contoso1!", "Welcome1!", "Password1!"):
            i = pw.index(name)
            self.assertEqual(prog[i]["status"], "dropped")
            self.assertFalse(any(str(i) in p for p in st["pairs"].values()))           # never sprayed
        for i in (1, new_idx, pw.index("Fall2026!")):
            self.assertEqual(prog[i]["status"], "done")
        # password 2 finished only for users who had not had it (user3 is locked and quarantined)
        p2_users = {u for u, p in st["pairs"].items() if "1" in p}
        self.assertNotIn("user3@contoso.com", {u for u, p in st["pairs"].items() if str(new_idx) in p})
        self.assertEqual(len(p2_users), len(USERS))
        self.assertEqual(st["counters"]["attempts"], sum(1 for p in st["pairs"].values() for r in p.values()
                                                         if r["status"] != "skipped_prior"))
        events = (self.out / "events.jsonl").read_text()
        self.assertIn("password_list_replaced", events)
        # a list with nothing new left -> nothing to do
        done_only = self.tmp / "done.txt"
        done_only.write_text("Winter2026!\n")
        r = self.run_cli("--resume", "-p", str(done_only), users=False)
        self.assertEqual(r.returncode, 0)
        self.assertIn("nothing left to spray", r.stdout)
        # -d still refused on resume
        r = subprocess.run(self.args("--resume", "-d", "contoso.com", users=False), env=self.env, cwd=self.tmp,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)

    def test_plan_checks_and_sends_nothing(self):
        r = self.run_cli("--plan", "--limit", "3", "--engagement", "ACME")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        plan = json.loads(r.stdout)
        self.assertEqual(plan["output"], str(self.out.resolve()))
        self.assertFalse(plan["resume"])
        self.assertTrue(plan["needs_yes"])                                    # 3 per 30 min is faster
        self.assertTrue(any("faster" in n for n in plan["notes"]))
        self.assertIn(["Engagement", "ACME"], plan["rows"])
        self.assertFalse(self.out.exists())                                   # nothing created
        r = self.run_cli("--plan")
        self.assertFalse(json.loads(r.stdout)["needs_yes"])
        # errors go to stderr with exit code 1
        r = self.run_cli("--plan", "--limit", "0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--limit", r.stderr)
        # resume: the list change shows in the plan, and the run is left as it was
        r = self.run_cli("--max-lockouts", "0", "--wait", "0", scenario={"user3:Spring2026!": "50053"}, sim_delay=0.3)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        before = (self.out / "cloudtempo.state.json").read_text()
        edited = self.tmp / "edited-users.txt"
        edited.write_text("\n".join(USERS + ["newbie", "x@other.example"]) + "\n")
        r = self.run_cli("--resume", "-u", str(edited), "--plan", users=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        plan = json.loads(r.stdout)
        self.assertTrue(plan["resume"])
        self.assertTrue(any(k == "User list" and "2 new" in v for k, v in plan["rows"]))
        self.assertTrue(any("other.example" in w for w in plan["input_warnings"]))
        self.assertEqual((self.out / "cloudtempo.state.json").read_text(), before)

    def test_resume_with_edited_user_list(self):
        # Pause part-way through password 2 (Spring2026!) on a lockout of user3.
        r = self.run_cli("--max-lockouts", "0", "--wait", "0", scenario={"user3:Spring2026!": "50053"}, sim_delay=0.3)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["user_domain"], "contoso.com")
        before = {u: dict(p) for u, p in st["pairs"].items()}
        # Drop user6, keep the rest (user3 is locked), add two: one bare name, one full address.
        edited = self.tmp / "edited-users.txt"
        edited.write_text("\n".join(USERS[:5] + ["newbie", "other@contoso.com"]) + "\n")
        r = self.run_cli("--resume", "-u", str(edited), "--wait", "0", users=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("5 kept, 2 new (only the passwords not yet sprayed), 1 removed, 1 already excluded", r.stdout)
        st = self.state()
        self.assertIn("newbie@contoso.com", st["users"])
        for new in ("newbie@contoso.com", "other@contoso.com"):
            self.assertNotIn("0", st["pairs"][new])                                    # finished before: skipped
            self.assertEqual(set(st["pairs"][new]), {str(i) for i in range(1, len(PASSWORDS))})
        self.assertEqual(st["pairs"]["user6@contoso.com"], before["user6@contoso.com"])  # removed: history kept
        self.assertEqual(st["pairs"]["user3@contoso.com"], before["user3@contoso.com"])  # locked: still excluded
        self.assertIn("user_list_replaced", (self.out / "events.jsonl").read_text())
        self.assertEqual(st["user_changes"][-1]["added"], 2)

    def test_resume_user_list_validates_only_new_users(self):
        r = self.run_cli("--validate-users", "onedrive", "--max-lockouts", "0", "--wait", "0",
                         scenario={"enum:user2": False, "user3:Spring2026!": "50053"}, sim_delay=0.3)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        edited = self.tmp / "edited-users.txt"
        edited.write_text("\n".join(USERS + ["ghost", "newbie"]) + "\n")
        r = self.run_cli("--resume", "-u", str(edited), "--wait", "0", users=False,
                         scenario={"enum:ghost": False})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Validating 2 users", r.stdout)
        v = self.state()["validation"]
        self.assertTrue(v["complete"])
        self.assertEqual(set(v["unconfirmed"]), {"user2@contoso.com", "ghost@contoso.com"})
        self.assertIn("newbie@contoso.com", v["confirmed"])
        pairs = self.state()["pairs"]
        self.assertNotIn("ghost@contoso.com", pairs)
        self.assertIn("newbie@contoso.com", pairs)

    def test_refuses_without_confirmation_or_on_conflicts(self):
        a = [x for x in self.args() if x != "--yes"]
        r = subprocess.run(a, env=self.env, cwd=self.tmp, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 1)
        self.assertIn("--yes", r.stderr)
        self.assertFalse((self.out / "cloudtempo.state.json").exists())
        self.assertEqual(self.run_cli("--limit", "0").returncode, 1)
        self.assertEqual(self.run_cli("--proxy", "socks5://x:1", "--direct").returncode, 1)
        self.assertEqual(self.run_cli().returncode, 0)
        r = self.run_cli()  # existing output without --resume/--start-fresh
        self.assertEqual(r.returncode, 1)
        self.assertIn("--resume", r.stderr)
        r = self.run_cli("--resume")  # -u/-p/-d not allowed on resume
        self.assertEqual(r.returncode, 1)


class LiveStubTests(Base):
    def test_network_error_stops_retry_then_continues(self):
        # A transient error stops trevorspray at once (no repeat attempts on user2), backs off, and carries on.
        r = self.run_cli("--network-retry-wait", "0.2", "--delay", "0", "--wait", "0", live=True,
                         scenario={"user2:Winter2026!": "WEBERR"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["pairs"]["user2@contoso.com"]["0"]["status"], "uncertain")
        self.assertEqual(st["counters"]["attempts"], len(USERS) * len(PASSWORDS))
        self.assertIn("Network error 1/3", r.stdout)

    def test_persistent_network_errors_pause(self):
        r = self.run_cli("--network-retry-wait", "0.2", "--tool-error-limit", "2", live=True,
                         scenario={"*:Winter2026!": "WEBERR"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["pause_reason"], "network")
        # one uncertain user per failed invocation, never the same user twice
        self.assertEqual(st["counters"]["uncertain"], 3)

    def test_silence_timeout(self):
        r = self.run_cli("--silence-timeout", "2", live=True, scenario={"user3:Winter2026!": "HANG"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.state()["pause_reason"], "silence")

    def test_crash(self):
        r = self.run_cli(live=True, scenario={"user3:Winter2026!": "CRASH"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.state()["pause_reason"], "exit")

    def _start(self, *extra, sim_delay=0.3):
        env = dict(self.env, CLOUDTEMPO_SIM_SCENARIO="{}", CLOUDTEMPO_SIM_DELAY=str(sim_delay))
        return subprocess.Popen(self.args(*extra, live=True), env=env, cwd=self.tmp, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)

    def _wait_for(self, predicate, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            if predicate():
                return True
            time.sleep(0.1)
        return False

    def ctl(self, cmd):
        return subprocess.run([sys.executable, "-m", "cloudtempo", cmd, "-o", str(self.out)], env=self.env,
                              capture_output=True, text=True)

    def test_stop_file_and_resume(self):
        p = self._start("--delay", "0")
        self.assertTrue(self._wait_for(lambda: (self.out / "cloudtempo.state.json").exists()
                                       and self.state()["counters"]["attempts"] >= 2))
        self.assertEqual(self.ctl("stop").returncode, 0)
        out, _ = p.communicate(timeout=30)
        self.assertEqual(p.returncode, 2, out)
        st = self.state()
        self.assertEqual(st["status"], "stopped")
        done = st["counters"]["attempts"]
        self.assertLess(done, len(USERS))
        r = self.run_cli("--resume", "--wait", "0", "--delay", "0", live=True, users=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        st = self.state()
        self.assertEqual(st["status"], "complete")
        total = sum(len(p) for p in st["pairs"].values())
        self.assertEqual(total, len(USERS) * len(PASSWORDS))

    def test_pause_file_holds(self):
        p = self._start("--delay", "0", "--wait", "0")
        self.assertTrue(self._wait_for(lambda: (self.out / "cloudtempo.state.json").exists()))
        self.ctl("pause")
        self.assertTrue(self._wait_for(lambda: self.state()["status"] == "held"))
        n = self.state()["counters"]["attempts"]
        time.sleep(1.5)
        self.assertEqual(self.state()["counters"]["attempts"], n)
        self.assertIn("PAUSE=yes", self.ctl("status").stdout)
        self.ctl("unpause")
        out, _ = p.communicate(timeout=120)
        self.assertEqual(p.returncode, 0, out)

    def ctl_json(self, *args):
        r = subprocess.run([sys.executable, "-m", "cloudtempo", *args], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_list_and_status_json(self):
        p = self._start("--delay", "0", "--wait", "0", sim_delay=0.2)
        self.assertTrue(self._wait_for(lambda: (self.out / "cloudtempo.state.json").exists()))
        self.ctl("pause")
        self.assertTrue(self._wait_for(lambda: self.state()["status"] == "held"))
        runs = self.ctl_json("list", "--json", "--no-scan")
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["path"], str(self.out.resolve()))
        self.assertTrue(runs[0]["running"])
        st = self.ctl_json("status", "-o", str(self.out), "--json", "--events", "3")
        self.assertTrue(st["running"])
        self.assertTrue(st["control"]["pause"])
        self.assertLessEqual(len(st["events"]), 3)
        self.assertEqual(st["current"]["users_total"], len(USERS))
        self.assertEqual(st["users_left"], len(USERS))
        self.assertEqual(st["pace"]["max_lockouts"], 4)
        self.assertEqual(st["pace"]["jitter_seconds"], 0)
        self.assertEqual(st["pace"]["lockout_threshold"], 0)
        self.ctl("stop")
        p.communicate(timeout=60)
        runs = self.ctl_json("list", "--json", "--no-scan")
        self.assertFalse(runs[0]["running"])
        self.assertEqual(runs[0]["status"], "stopped")

    def test_cross_run_pace_guard(self):
        self.pw.write_text("Winter2026!\n")
        r = self.run_cli("--limit", "1", "--wait", "0.05", "--delay", "0", live=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # A new output folder against the same tenant must still respect the 3-second window.
        self.pw.write_text("Spring2026!\n")
        t0 = time.time()
        r2 = self.run_cli("--limit", "1", "--wait", "0.05", "--delay", "0", live=True, out=self.tmp / "second")
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertIn("Pace guard", r2.stdout)
        self.assertGreater(time.time() - t0, 1.5)

    def test_tenant_lock_blocks_concurrent_runs(self):
        p = self._start("--delay", "0", sim_delay=0.5)
        self.assertTrue(self._wait_for(lambda: (self.out / "cloudtempo.state.json").exists()))
        busy = self.run_cli("--delay", "0", live=True, out=self.tmp / "other")
        p.kill()
        p.communicate()
        self.assertEqual(busy.returncode, 1)
        self.assertIn("already spraying this tenant", busy.stderr)


if __name__ == "__main__":
    unittest.main()
