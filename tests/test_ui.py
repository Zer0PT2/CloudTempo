"""Rendering tests for the terminal UI (skipped when rich is not installed)."""

import io
import time
import unittest

from cloudtempo import ui as U
from cloudtempo.schedule import RealClock


class PlainTests(unittest.TestCase):
    def test_make_ui_falls_back_when_not_a_terminal(self):
        self.assertIsInstance(U.make_ui(RealClock()), U.PlainUI)          # stdout is not a tty under unittest
        self.assertFalse(U.make_ui(RealClock(), plain=True).rich)

    def test_theme_choice(self):
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, {"CLOUDTEMPO_THEME": "", "COLORFGBG": ""}):
            self.assertEqual(U.pick_theme(), "dark")
            self.assertEqual(U.pick_theme("light"), "light")
        with mock.patch.dict(os.environ, {"CLOUDTEMPO_THEME": "", "COLORFGBG": "0;15"}):
            self.assertEqual(U.pick_theme(), "light")
            self.assertEqual(U.pick_theme("dark"), "dark")                # --theme wins
        with mock.patch.dict(os.environ, {"CLOUDTEMPO_THEME": "light", "COLORFGBG": "15;0"}):
            self.assertEqual(U.pick_theme(), "light")                    # env var beats the terminal hint
        self.assertEqual(set(U.THEMES["dark"]), set(U.THEMES["light"]))   # every style exists in both

    def test_plain_colours_follow_theme(self):
        class Tty(io.StringIO):
            def isatty(self):
                return True
        out = Tty()
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, {"NO_COLOR": ""}):
            U.PlainUI(RealClock(), stream=out, theme="light").warn("x")
        self.assertIn("\033[38;5;94m", out.getvalue())

    def test_plain_celebrate_and_sad(self):
        out = io.StringIO()
        p = U.PlainUI(RealClock(), stream=out)
        p.celebrate("bob@example.com", "Winter2026!", "AADSTS50076", "MFA")
        p.final("Spray complete", [], [])
        p.final("Spray complete", [], [("bob@example.com", "x")])
        text = out.getvalue()
        self.assertIn("\\o/  VALID PASSWORD", text)
        self.assertEqual(text.count("No valid passwords found."), 1)

    def test_plain_summary_skips_spacers(self):
        out = io.StringIO()
        p = U.PlainUI(RealClock(), stream=out)
        p.summary("CloudTempo spray summary", [("Mode", "LIVE"), ("-", ""), ("Users", "10")], ["too fast"])
        text = out.getvalue()
        self.assertIn("Mode  : LIVE", text)
        self.assertNotIn(" - ", text.split("WARNING")[0])
        self.assertIn("too fast", text)


@unittest.skipUnless(U.HAVE_RICH, "rich not installed")
class RichTests(unittest.TestCase):
    def ui(self):
        from rich.console import Console
        con = Console(record=True, force_terminal=True, width=110, color_system=None)
        return U.RichUI(RealClock(), console=con), con

    def test_banner_summary_log_and_final(self):
        ui, con = self.ui()
        lines = []
        ui.sink = lines.append
        ui.banner("DRY RUN")
        ui.summary("CloudTempo spray summary", [("Mode", "DRY RUN - simulated"), ("-", ""),
                                                ("Tenant", "example.com  [Managed, Example]")], ["3 per 20 min"])
        ui.good("VALID bob@example.com:Winter2026! (AADSTS50076)")
        ui.lock("LOCKED carol@example.com")
        ui.final("Spray complete", [("Status", "complete"), ("Resume", "cloudtempo run --resume -o out")],
                 [("bob@example.com", "AADSTS50076 [MFA]")])
        text = con.export_text()
        self.assertIn("paced Microsoft 365 password spraying", text)
        self.assertIn("[Managed, Example]", text)           # square brackets are not eaten as markup
        self.assertIn("Faster or looser than the default pace", text)
        self.assertIn("✔ VALID bob@example.com", text)
        self.assertIn("AADSTS50076 [MFA]", text)
        self.assertTrue(lines[0].endswith("[+] VALID bob@example.com:Winter2026! (AADSTS50076)"))   # plain audit line

    def test_celebration_and_sad_cloud(self):
        ui, con = self.ui()
        ui.celebrate("bob@example.com", "Winter2026!", "AADSTS50076", "Valid password - MFA required")
        ui.celebrate("amy@example.com", "Spring2026!", "HTTP200", "Valid password - token issued (NO MFA)",
                     no_mfa=True)
        ui.final("Spray complete", [("Status", "complete")], [])
        ui.final("Spray stopped", [("Status", "stopped")], [])
        text = con.export_text()
        self.assertIn("VALID PASSWORD", text)
        self.assertIn("JACKPOT", text)
        self.assertIn("Winter2026!", text)
        self.assertEqual(text.count("No valid passwords found."), 1)     # only for a completed spray
        self.assertIn(";_;", text)

    def test_live_bar_states(self):
        ui, con = self.ui()
        st = ui.status
        st.started, st.password_total, st.passwords_done = time.time() - 65, 10, 3
        st.counters = {"valid": 2, "locked": 1, "review": 0, "attempts": 40}
        st.users_left, st.eta = 8, (lambda: time.time() + 3600)
        st.phase, st.password_pos, st.password_text, st.users_done, st.users_total = "spraying", 4, "Fall2026!", 3, 8
        con.print(U._Bar(ui))
        st.phase, st.wait_until, st.wait_reason = "waiting", time.time() + 125, "Pace"
        con.print(U._Bar(ui))
        st.phase = "held"
        con.print(U._Bar(ui))
        st.phase, st.passwords_done = "idle", 10
        con.print(U._Bar(ui))
        text = con.export_text()
        for want in ("Password 4/10 'Fall2026!'", "3/8 users", "3/10 passwords", "2 valid", "1 locked",
                     "8 users left", "40 attempts", "1m 5s elapsed", "ETA ", "02:0", "Pace", "Held by PAUSE file",
                     "All passwords done"):
            self.assertIn(want, text)


if __name__ == "__main__":
    unittest.main()
