import datetime as dt
import os
import tempfile
import unittest
from pathlib import Path

from cloudtempo import classify as C
from cloudtempo.cli import DEFAULTS, aggressive, lockout_notes
from cloudtempo.inputs import InputError, read_passwords, read_users
from cloudtempo.ledger import TenantBusy, TenantLedger
from cloudtempo.runner import build_spray_command, estimate_seconds
from cloudtempo.schedule import Window, parse_days

ESC = "\x1b[1;38;5;"
USERS = {"alice@contoso.com", "bob@contoso.com"}


def tag(level):
    return f"{ESC}196m[{level}]\x1b[0m "


class ClassifyTests(unittest.TestCase):
    def parse(self, level, body, pw="Winter2026!"):
        return C.parse_spray_line(tag(level) + body, pw, USERS)

    def test_failed(self):
        p = self.parse("WARN", "alice@contoso.com:Winter2026! - AADSTS50126: Invalid email or password.")
        self.assertEqual((p.kind, p.user, p.outcome, p.code), ("result", "alice@contoso.com", C.FAILED, "AADSTS50126"))

    def test_lockout(self):
        p = self.parse("ERRR", "bob@contoso.com:Winter2026! - AADSTS50053: Account appears to be locked.")
        self.assertEqual(p.outcome, C.LOCKED)

    def test_lock_descriptions(self):
        acct = self.parse("DBUG", "AADSTS50053: The account is locked, you've tried to sign in too many times "
                                  "with an incorrect user ID or password. Trace ID: x")
        temp = self.parse("DBUG", "AADSTS50053: Your account is temporarily locked to prevent unauthorized use.")
        ip = self.parse("DBUG", "AADSTS50053: Sign-in was blocked because it came from an IP address with "
                                "malicious activity")
        self.assertEqual([x.kind for x in (acct, temp, ip)], ["lock_detail"] * 3)
        self.assertEqual([x.detail for x in (acct, temp, ip)], [C.LOCK_ACCOUNT, C.LOCK_ACCOUNT, C.LOCK_IP])
        self.assertEqual(self.parse("DBUG", "AADSTS50126: Error validating credentials").kind, "other")

    def test_refine_lock(self):
        line = "bob@contoso.com:Winter2026! - AADSTS50053: Account appears to be locked."
        self.assertEqual(C.refine_lock(self.parse("ERRR", line), C.LOCK_IP).outcome, C.IP_BLOCKED)
        self.assertEqual(C.refine_lock(self.parse("ERRR", line), C.LOCK_ACCOUNT).outcome, C.LOCKED)
        # Unknown or ambiguous stays a lockout (the safe mistake).
        self.assertEqual(C.refine_lock(self.parse("ERRR", line), C.LOCK_UNKNOWN).outcome, C.LOCKED)
        self.assertEqual(C.refine_lock(self.parse("ERRR", line), C.LOCK_IP, ambiguous=True).outcome, C.LOCKED)
        self.assertIn(C.IP_BLOCKED, C.RETRYABLE)

    def test_mfa_and_ca_are_valid(self):
        for code in ("50076", "50079", "50158", "53003", "50055", "530031", "90072", "50131"):
            p = self.parse("SUCC", f"alice@contoso.com:Winter2026! - AADSTS{code}: whatever")
            self.assertEqual(p.outcome, C.VALID, code)

    def test_token_issued(self):
        p = self.parse("SUCC", "alice@contoso.com:Winter2026! - ")
        self.assertEqual((p.outcome, p.code), (C.VALID, "HTTP200"))
        self.assertIn("NO MFA", p.detail)

    def test_unknown_code_is_review(self):
        p = self.parse("INFO", "alice@contoso.com:Winter2026! - HTTP 400: Got an error we haven't seen yet: "
                               "{'error_description': 'AADSTS7000218: something'}")
        self.assertEqual((p.outcome, p.code), (C.REVIEW, "AADSTS7000218"))

    def test_unknown_without_code_is_review(self):
        p = self.parse("INFO", "alice@contoso.com:Winter2026! - HTTP 502: Got an error we haven't seen yet: b''")
        self.assertEqual(p.outcome, C.REVIEW)

    def test_throttle_and_tenant(self):
        self.assertEqual(self.parse("INFO", "alice@contoso.com:Winter2026! - HTTP 429: Got an error").outcome,
                         C.THROTTLED)
        self.assertEqual(self.parse("INFO", "alice@contoso.com:Winter2026! - AADSTS50128: Tenant").outcome,
                         C.TENANT_ERROR)

    def test_drop_user_codes(self):
        self.assertEqual(self.parse("INFO", "alice@contoso.com:Winter2026! - AADSTS50034: x").outcome, C.NONEXISTENT)
        self.assertEqual(self.parse("WARN", "alice@contoso.com:Winter2026! - AADSTS50057: x").outcome, C.DISABLED)

    def test_password_with_separators(self):
        pw = "a:b - c"
        p = self.parse("WARN", f"alice@contoso.com:{pw} - AADSTS50126: Invalid", pw=pw)
        self.assertEqual((p.user, p.outcome), ("alice@contoso.com", C.FAILED))

    def test_wrong_password_or_user_not_a_result(self):
        self.assertEqual(self.parse("WARN", "alice@contoso.com:Other - AADSTS50126: x").kind, "other")
        self.assertEqual(self.parse("WARN", "zed@contoso.com:Winter2026! - AADSTS50126: x").kind, "other")

    def test_skipped_and_misc(self):
        p = self.parse("INFO", "Already tried alice@contoso.com:Winter2026!, skipping.")
        self.assertEqual((p.kind, p.outcome), ("skipped", C.SKIPPED_PRIOR))
        self.assertEqual(self.parse("ERRR", "Error in web request: boom").kind, "web_error")
        self.assertEqual(self.parse("INFO", "Spraying 2 users * 1 passwords against https://x at now").kind, "started")
        self.assertEqual(self.parse("INFO", "Finished spraying 2 users against x").kind, "finished")
        self.assertEqual(self.parse("ERRR", "Failed to initialize MSOL").kind, "init_failed")

    def test_enum(self):
        p = C.parse_enum_line(tag("WARN") + 'alice@contoso.com - Confirmed valid user via OneDrive! (200)', USERS)
        self.assertEqual(p.outcome, "confirmed")
        p = C.parse_enum_line(tag("INFO") + 'bob@contoso.com - Response code "404"', USERS)
        self.assertEqual(p.outcome, "unconfirmed")


class InputTests(unittest.TestCase):
    def write(self, text):
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "w", newline="") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_users(self):
        users, warnings = read_users(self.write("# c\nAlice\nalice@contoso.com\n\nbob@other.com\n"), "Contoso.com")
        self.assertEqual(users, ["alice@contoso.com", "bob@other.com"])
        self.assertTrue(warnings)
        with self.assertRaises(InputError):
            read_users(self.write("bad user\n"), "contoso.com")

    def test_passwords(self):
        pws = read_passwords(self.write("# comment\n Spaced \nWinter2026!\r\n\\#Hash\nWinter2026!\n\n"))
        self.assertEqual(pws, [" Spaced ", "Winter2026!", "#Hash"])


class ScheduleTests(unittest.TestCase):
    def ts(self, y, mo, d, h, mi, tz="America/New_York"):
        from zoneinfo import ZoneInfo
        return dt.datetime(y, mo, d, h, mi, tzinfo=ZoneInfo(tz)).timestamp()

    def test_window_daytime(self):
        w = Window("08:00-17:00", "America/New_York", "mon-fri")
        self.assertTrue(w.is_open(self.ts(2026, 12, 9, 10, 0)))       # Wednesday
        self.assertFalse(w.is_open(self.ts(2026, 12, 9, 17, 0)))
        self.assertFalse(w.is_open(self.ts(2026, 12, 12, 10, 0)))     # Saturday
        friday_evening = self.ts(2026, 12, 11, 18, 0)
        self.assertEqual(friday_evening + w.seconds_until_open(friday_evening), self.ts(2026, 12, 14, 8, 0))

    def test_window_overnight_and_presets(self):
        w = Window("22:00-06:00", "UTC")
        self.assertTrue(w.is_open(self.ts(2026, 12, 9, 23, 0, "UTC")))
        self.assertTrue(w.is_open(self.ts(2026, 12, 9, 5, 59, "UTC")))
        self.assertFalse(w.is_open(self.ts(2026, 12, 9, 12, 0, "UTC")))
        off = Window("off-hours", "UTC")
        self.assertTrue(off.is_open(self.ts(2026, 12, 12, 12, 0, "UTC")))
        self.assertFalse(off.is_open(self.ts(2026, 12, 9, 12, 0, "UTC")))
        self.assertEqual(parse_days("fri-mon"), {4, 5, 6, 0})
        with self.assertRaises(ValueError):
            Window("9-9")


class LedgerTests(unittest.TestCase):
    def test_ready_at_and_lock(self):
        with tempfile.TemporaryDirectory() as d:
            led = TenantLedger("contoso.com", state_dir=Path(d))
            led.record_attempt("a@contoso.com", 1000)
            self.assertEqual(led.ready_at("a@contoso.com", 2, 1800, 1100), 1100)
            led.record_attempt("a@contoso.com", 1050)
            self.assertEqual(led.ready_at("a@contoso.com", 2, 1800, 1100), 2800)
            self.assertEqual(led.ready_at("a@contoso.com", 2, 1800, 2900), 2900)
            led.acquire("one")
            other = TenantLedger("CONTOSO.com", state_dir=Path(d))
            with self.assertRaises(TenantBusy):
                other.acquire("two")
            led.release()
            other.acquire("two")
            other.release()
            self.assertNotIn("a@contoso.com", led.path.read_text() if led.path.exists() else "")


class CommandTests(unittest.TestCase):
    def test_always_no_loot_single_thread(self):
        cmd = build_spray_command(dict(DEFAULTS), ["trevorspray"], "u.txt", "p.txt")
        for flag in ("--no-loot", "--random-useragent", "--prefer-ipv6"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("--threads") + 1], "1")
        self.assertEqual(cmd[cmd.index("--delay") + 1], "9")
        self.assertEqual(cmd[cmd.index("--proxy") + 1], "socks5://127.0.0.1:1080")

    def test_verbose_always_on(self):
        self.assertIn("-v", build_spray_command(dict(DEFAULTS), ["trevorspray"], "u.txt", "p.txt"))

    def test_budget_estimate_and_note(self):
        cfg = dict(DEFAULTS)
        self.assertTrue(lockout_notes(cfg, 12))
        self.assertEqual(lockout_notes(cfg, 9), [])
        self.assertEqual(lockout_notes(dict(cfg, user_budget=5), 12), [])
        # 12 passwords at 5 per 24 h needs at least two full windows.
        self.assertGreaterEqual(estimate_seconds(dict(cfg, user_budget=5), 10, 12), 2 * 24 * 3600)

    def test_aggressive(self):
        self.assertEqual(aggressive(dict(DEFAULTS)), [])
        self.assertTrue(aggressive(dict(DEFAULTS, limit=3)))
        self.assertTrue(aggressive(dict(DEFAULTS, wait=20)))
        self.assertEqual(aggressive(dict(DEFAULTS, limit=1, wait=15)), [])
        self.assertTrue(aggressive(dict(DEFAULTS, delay=2)))


if __name__ == "__main__":
    unittest.main()


class ProxyCheckTests(unittest.TestCase):
    def serve(self, behaviour):
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        seen = {}

        def run():
            conn, _ = srv.accept()
            with conn:
                if behaviour == "http":
                    conn.recv(64)
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
                seen["greeting"] = conn.recv(3)
                conn.sendall(b"\x05\x00")
                req = conn.recv(300)
                seen["host"] = req[5:5 + req[4]].decode()
                code = 0 if behaviour == "ok" else 4
                conn.sendall(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))
                seen["closed_cleanly"] = conn.recv(10) == b""
            srv.close()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return f"socks5://127.0.0.1:{srv.getsockname()[1]}", seen, t

    def test_ok_sends_full_greeting_and_connect(self):
        from cloudtempo.runner import proxy_check
        url, seen, t = self.serve("ok")
        ok, detail = proxy_check(url)
        t.join(5)
        self.assertTrue(ok, detail)
        self.assertEqual(seen["greeting"], b"\x05\x01\x00")
        self.assertEqual(seen["host"], "prdv6a.aadg.msidentity.com")
        self.assertTrue(seen["closed_cleanly"])

    def test_unreachable_target_and_wrong_service(self):
        from cloudtempo.runner import proxy_check
        url, _seen, t = self.serve("refused")
        ok, detail = proxy_check(url)
        t.join(5)
        self.assertFalse(ok)
        self.assertIn("could not reach", detail)
        url, _seen, t = self.serve("http")
        ok, detail = proxy_check(url)
        t.join(5)
        self.assertFalse(ok)
        self.assertIn("not a SOCKS5 proxy", detail)
        self.assertFalse(proxy_check("socks5://127.0.0.1:1")[0])
