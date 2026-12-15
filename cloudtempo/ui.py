"""Terminal output for ``cloudtempo run``.

RichUI (default in a terminal): banner, boxed summary, icons in the log, and a
live status bar pinned to the bottom that updates every second.
PlainUI: timestamped text lines.  Used when output is not a terminal (piped,
logged, run from a script), with ``--plain``, or if ``rich`` is not installed.

Both write the same plain lines to the audit log through ``sink``.

Colours come from a dark or a light palette (``--theme``, ``CLOUDTEMPO_THEME``,
or the terminal's ``COLORFGBG`` when it sets one).
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import __version__
from .schedule import fmt_duration, fmt_ts

try:  # rich is optional at runtime; installs pull it in
    from rich import box
    from rich.console import Console, Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.progress_bar import ProgressBar
    from rich.rule import Rule
    from rich.table import Table
    from rich.text import Text
    from rich.theme import Theme
    HAVE_RICH = True
except ImportError:  # pragma: no cover - exercised only without rich
    HAVE_RICH = False

CLOUD = [
    "    .--.     ",
    " .-(    ).   ",
    "(___.__)__)  ",
    "  ' ' ' '    ",
    " ' ' ' '     ",
]
TITLE = [
    "  ___ _             _ _____                    ",
    " / __| |___ _  _ __| |_   _|__ _ __  _ __  ___ ",
    "| (__| / _ \\ || / _` | | |/ -_) '  \\| '_ \\/ _ \\",
    " \\___|_\\___/\\_,_\\__,_| |_|\\___|_|_|_| .__/\\___/",
    "                                    |_|        ",
]

SAD_CLOUD = [
    "        .--.",
    "     .-( ;_; ).",
    "    (___.__)___)",
    "      ' ' ' ' '",
    "     ' ' ' ' '",
]
SAD_LINES = [
    "Not a single password. Their users are annoyingly sensible.",
    "Zero for everything. Somewhere, a password policy is feeling smug.",
    "Nothing. Not even Winter2026!. Who are these people?",
    "No luck this time. Good news for them, a long wait for you.",
    "The cloud is crying. The passwords held up.",
    "Every guess bounced. Tell them their users did well.",
]
CONFETTI = "*+·•✦✧°✶"

# Named styles, one palette for dark terminal backgrounds and one for light ones.
# Light colours are dark enough to read on white (no white, yellow or "dim" text).
THEMES = {
    "dark": {
        "ct.info": "cyan", "ct.good": "bold green", "ct.good.text": "green", "ct.warn": "yellow",
        "ct.warn.bold": "bold yellow", "ct.bad": "bold red", "ct.bad.text": "red", "ct.spray": "bold blue",
        "ct.dim": "dim", "ct.key": "bold cyan", "ct.cloud": "bold white", "ct.rain": "bold bright_cyan",
        "ct.title": "bold blue", "ct.dry": "bold magenta", "ct.user": "bold white", "ct.password": "bold bright_magenta",
        "ct.password.bar": "magenta", "ct.nomfa": "bright_yellow", "ct.nomfa.bold": "bold bright_yellow",
        "ct.found": "bold bright_green", "ct.found.border": "bright_green", "ct.border": "blue",
        "ct.border.bad": "red", "ct.border.ok": "green", "ct.border.warn": "yellow", "ct.bar": "blue",
        "ct.bar.overall": "cyan",
    },
    "light": {
        "ct.info": "#005f87", "ct.good": "bold #007700", "ct.good.text": "#007700", "ct.warn": "#875f00",
        "ct.warn.bold": "bold #875f00", "ct.bad": "bold #c00000", "ct.bad.text": "#c00000", "ct.spray": "bold #0040b0",
        "ct.dim": "#5f5f5f", "ct.key": "bold #005f87", "ct.cloud": "bold #4e4e4e", "ct.rain": "bold #0087af",
        "ct.title": "bold #0040b0", "ct.dry": "bold #8700af", "ct.user": "bold", "ct.password": "bold #8700af",
        "ct.password.bar": "#8700af", "ct.nomfa": "#875f00", "ct.nomfa.bold": "bold #875f00",
        "ct.found": "bold #007700", "ct.found.border": "#007700", "ct.border": "#0040b0",
        "ct.border.bad": "#c00000", "ct.border.ok": "#007700", "ct.border.warn": "#875f00", "ct.bar": "#0040b0",
        "ct.bar.overall": "#005f87",
    },
}
CONFETTI_COLORS = {
    "dark": ["bright_magenta", "bright_yellow", "bright_cyan", "bright_green", "bright_red", "bright_blue"],
    "light": ["#af005f", "#875f00", "#005f87", "#007700", "#c00000", "#0040b0"],
}
# ANSI codes for the plain output.
PLAIN_COLORS = {
    "dark": {"info": "36", "good": "1;32", "warn": "33", "bad": "1;31", "lock": "1;31", "wait": "36",
             "spray": "1;34", "dim": "2"},
    "light": {"info": "38;5;24", "good": "1;38;5;28", "warn": "38;5;94", "bad": "1;38;5;160", "lock": "1;38;5;160",
              "wait": "38;5;24", "spray": "1;38;5;25", "dim": "38;5;241"},
}


def pick_theme(choice: Optional[str] = None) -> str:
    """``dark`` or ``light``: --theme, then CLOUDTEMPO_THEME, then the terminal's COLORFGBG, then dark."""
    choice = (choice or os.environ.get("CLOUDTEMPO_THEME") or "auto").strip().lower()
    if choice in THEMES:
        return choice
    # COLORFGBG is "fg;bg" (some terminals add a middle field); 7 and 15 are light backgrounds.
    bg = os.environ.get("COLORFGBG", "").split(";")[-1]
    return "light" if bg in ("7", "15") else "dark"


# kind -> (plain symbol, icon, rich style)
KINDS = {
    "info": ("[*]", "•", "ct.info"),
    "good": ("[+]", "✔", "ct.good"),
    "warn": ("[!]", "⚠", "ct.warn"),
    "bad": ("[X]", "✖", "ct.bad"),
    "lock": ("[X]", "🔒", "ct.bad"),
    "wait": ("[*]", "⏳", "ct.info"),
    "spray": ("[*]", "▶", "ct.spray"),
    "dim": ("   ", " ", "ct.dim"),
}


@dataclass
class Status:
    """What the live bar shows.  The run loop updates it; the bar reads it every second."""
    phase: str = "starting"          # starting | spraying | waiting | held | done
    password_pos: int = 0
    password_total: int = 0
    password_text: str = ""
    passwords_done: int = 0
    users_done: int = 0
    users_total: int = 0
    users_left: int = 0
    wait_until: Optional[float] = None
    wait_reason: str = ""
    started: Optional[float] = None
    counters: Dict[str, int] = field(default_factory=dict)
    eta: Optional[Callable[[], Optional[float]]] = None


class PlainUI:
    rich = False

    def __init__(self, clock, tz=None, verbose: bool = False, stream=None, theme: Optional[str] = None):
        self.theme = pick_theme(theme)
        self.clock = clock
        self.tz = tz
        self.verbose = verbose
        self.stream = stream or sys.stdout
        self.color = self.stream.isatty() and not os.environ.get("NO_COLOR")
        self.sink: Optional[Callable[[str], None]] = None
        self.status = Status()

    @property
    def live_active(self) -> bool:
        return False

    # -- log lines -----------------------------------------------------------
    def _plain_line(self, kind: str, msg: str) -> str:
        return f"[{fmt_ts(self.clock.now(), self.tz, with_date=False)}] {KINDS[kind][0]} {msg}"

    def _emit(self, kind: str, msg: str) -> None:
        plain = self._plain_line(kind, msg)
        if self.sink:
            self.sink(plain)
        text = f"\033[{PLAIN_COLORS[self.theme][kind]}m{plain}\033[0m" if self.color else plain
        print(text, file=self.stream, flush=True)

    def info(self, msg): self._emit("info", msg)
    def good(self, msg): self._emit("good", msg)
    def warn(self, msg): self._emit("warn", msg)
    def bad(self, msg): self._emit("bad", msg)
    def lock(self, msg): self._emit("lock", msg)
    def waiting(self, msg): self._emit("wait", msg)
    def spray(self, msg): self._emit("spray", msg)

    def raw(self, line: str) -> None:
        if self.verbose:
            self._emit("dim", "trevorspray| " + line)

    # -- screens -------------------------------------------------------------
    def banner(self, mode: str = "") -> None:
        pass

    def summary(self, title: str, rows: List[Tuple[str, str]], warnings: List[str]) -> None:
        width = max(len(k) for k, _ in rows)
        print(f"\n{title}", file=self.stream)
        for k, v in rows:
            if k != "-":
                print(f"  {k.ljust(width)} : {v}", file=self.stream)
        print(file=self.stream)
        if warnings:
            print("WARNING - faster or looser than the default pace:", file=self.stream)
            for w in warnings:
                print(f"  - {w}", file=self.stream)
            print("Only continue if your written authorization allows this.", file=self.stream)

    def confirm(self, prompt: str) -> str:
        return input(prompt)

    def celebrate(self, user: str, password: str, code: str, detail: str, no_mfa: bool = False) -> None:
        tag = "JACKPOT - NO MFA" if no_mfa else "VALID PASSWORD"
        print(f"  \\o/  {tag}  \\o/  {user} : {password}  ({code} {detail})", file=self.stream, flush=True)

    def final(self, title: str, rows: List[Tuple[str, str]], findings: List[Tuple[str, str]]) -> None:
        if not findings and "complete" in title.lower():
            import random
            print(f"  :(  No valid passwords found. {random.choice(SAD_LINES)}", file=self.stream, flush=True)

    def start_live(self) -> None:
        pass

    def stop_live(self) -> None:
        pass


class RichUI(PlainUI):
    rich = True

    def __init__(self, clock, tz=None, verbose: bool = False, console: Optional["Console"] = None,
                 theme: Optional[str] = None):
        super().__init__(clock, tz, verbose, theme=theme)
        self.console = console or Console(highlight=False)
        self.console.push_theme(Theme(THEMES[self.theme]))
        self.live: Optional[Live] = None

    @property
    def live_active(self) -> bool:
        return self.live is not None

    def _emit(self, kind: str, msg: str) -> None:
        if self.sink:
            self.sink(self._plain_line(kind, msg))
        _sym, icon, style = KINDS[kind]
        line = Text()
        line.append(fmt_ts(self.clock.now(), self.tz, with_date=False), style="ct.dim")
        line.append(f"  {icon} ", style=style)
        line.append(msg, style=style if kind in ("good", "bad", "lock") else ("ct.dim" if kind == "dim" else ""))
        self.console.print(line)

    # -- screens -------------------------------------------------------------
    def banner(self, mode: str = "") -> None:
        art = Text()
        for cloud, title in zip(CLOUD, TITLE):
            for ch in cloud:
                art.append(ch, style="ct.rain" if ch == "'" else "ct.cloud")
            art.append(title + "\n", style="ct.title")
        art.append(f"  paced Microsoft 365 password spraying  ·  v{__version__}", style="ct.dim")
        if mode:
            art.append(f"  ·  {mode}", style="ct.dry" if mode == "DRY RUN" else "ct.good")
        self.console.print(art)
        self.console.print()

    def summary(self, title: str, rows: List[Tuple[str, str]], warnings: List[str]) -> None:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="ct.key", justify="right", no_wrap=True)
        grid.add_column()
        for k, v in rows:
            if k == "-":
                grid.add_row("", "")
                continue
            style = ""
            if k in ("Mode",):
                style = "ct.dry" if "DRY" in v else "ct.good"
            elif k in ("Last stop",):
                style = "ct.warn"
            elif k in ("Password list",):
                style = "ct.warn.bold"
            elif k == "Command":
                style = "ct.dim"
            grid.add_row(k, Text(v, style=style))
        self.console.print(Panel(grid, title=f"[bold]{title}[/bold]", title_align="left", border_style="ct.border",
                                 box=box.ROUNDED, padding=(1, 2)))
        if warnings:
            body = Text()
            for w in warnings:
                body.append("⚠ " + w + "\n", style="ct.warn")
            body.append("Only continue if your written authorization allows this.", style="bold")
            self.console.print(Panel(body, title="[ct.bad]Faster or looser than the default pace[/ct.bad]",
                                     border_style="ct.border.bad", box=box.HEAVY, padding=(0, 2)))

    def confirm(self, prompt: str) -> str:
        return self.console.input(Text(prompt, style="bold"))

    def celebrate(self, user: str, password: str, code: str, detail: str, no_mfa: bool = False) -> None:
        import random
        width = min(self.console.width - 4, 76)

        def confetti() -> Text:
            t = Text()
            for _ in range(width):
                if random.random() < 0.45:
                    t.append(random.choice(CONFETTI), style=random.choice(CONFETTI_COLORS[self.theme]))
                else:
                    t.append(" ")
            return t
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold", justify="right")
        grid.add_column()
        grid.add_row("User", Text(user, style="ct.user"))
        grid.add_row("Password", Text(password, style="ct.password"))
        grid.add_row("Result", Text(f"{code}  {detail}", style="ct.nomfa" if no_mfa else "ct.good.text"))
        if no_mfa:
            title = "[ct.nomfa.bold]💰  JACKPOT: valid password, no MFA  💰[/ct.nomfa.bold]"
            border = "ct.nomfa"
        else:
            title = "[ct.found]🎉  VALID PASSWORD  🎉[/ct.found]"
            border = "ct.found.border"
        self.console.print(Panel(Group(confetti(), Text(""), grid, Text(""), confetti()), title=title,
                                 border_style=border, box=box.DOUBLE, width=width + 4, padding=(0, 1)))

    def final(self, title: str, rows: List[Tuple[str, str]], findings: List[Tuple[str, str]]) -> None:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="ct.key", justify="right")
        grid.add_column()
        for k, v in rows:
            grid.add_row(k, Text(v, style="bold" if k == "Resume" else ""))
        parts = [grid]
        if findings:
            t = Table(box=box.SIMPLE_HEAD, show_edge=False, header_style="ct.good", padding=(0, 1))
            t.add_column("✔ Valid account")
            t.add_column("Result")
            for user, detail in findings:
                t.add_row(Text(user), Text(detail))
            parts += [Text(""), t]
        ok = "complete" in title.lower()
        sad = ok and not findings
        if sad:
            import random
            art = Text()
            for line in SAD_CLOUD:
                for ch in line:
                    art.append(ch, style="ct.rain" if ch == "'" else "ct.cloud")
                art.append("\n")
            art.append("\n  No valid passwords found.\n", style="bold")
            art.append(f"  {random.choice(SAD_LINES)}", style="italic")
            parts = [art, Text(""), grid]
        self.console.print(Panel(Group(*parts), title=f"[bold]{title}[/bold]", title_align="left",
                                 border_style="ct.border" if sad else ("ct.border.ok" if ok else "ct.border.warn"),
                                 box=box.ROUNDED, padding=(1, 2)))

    # -- live bar ------------------------------------------------------------
    def start_live(self) -> None:
        if self.live is None:
            self.live = Live(_Bar(self), console=self.console, refresh_per_second=2, transient=True,
                             redirect_stdout=False, redirect_stderr=False)
            self.live.start()

    def stop_live(self) -> None:
        if self.live is not None:
            self.live.stop()
            self.live = None


class _Bar:
    """Rendered by rich.Live on every refresh, so the countdown ticks on its own."""

    def __init__(self, ui: RichUI):
        self.ui = ui

    def __rich__(self):
        st = self.ui.status
        now = self.ui.clock.now()
        c = st.counters or {}
        width = max(20, min(40, self.ui.console.width // 4))

        top = Table.grid(padding=(0, 1))
        top.add_column(no_wrap=True)
        top.add_column(no_wrap=True)
        top.add_column(no_wrap=True)
        if st.phase == "spraying":
            label = Text.assemble(("▶ ", "ct.spray"), (f"Password {st.password_pos}/{st.password_total} ", "bold"),
                                  (repr(st.password_text) if st.password_text else "", "ct.password.bar"))
            top.add_row(label, ProgressBar(total=max(1, st.users_total), completed=st.users_done, width=width,
                                           complete_style="ct.bar", finished_style="ct.border.ok"),
                        Text(f"{st.users_done}/{st.users_total} users", style="bold"))
        elif st.phase in ("waiting", "held"):
            if st.phase == "held":
                label = Text.assemble(("⏸ ", "ct.warn.bold"), ("Held by PAUSE file", "ct.warn.bold"),
                                      ("  (cloudtempo unpause to continue)", "ct.dim"))
            else:
                left = max(0.0, (st.wait_until or now) - now)
                label = Text.assemble(("⏳ ", "ct.key"), (_clock(left), "ct.key"),
                                      (f"  {st.wait_reason}", "ct.info"),
                                      (f"  (until {fmt_ts(st.wait_until, self.ui.tz, with_date=False)})", "ct.dim"))
            top.add_row(label, "", "")
        elif st.password_total and st.passwords_done >= st.password_total:
            top.add_row(Text("🏁 All passwords done, finishing up", style="ct.good"), "", "")
        else:
            top.add_row(Text("▸ Preparing the next password", style="ct.dim"), "", "")

        overall = Table.grid(padding=(0, 1))
        overall.add_column(no_wrap=True)
        overall.add_column(no_wrap=True)
        overall.add_column(no_wrap=True)
        overall.add_row(Text("  Overall ", style="bold"),
                        ProgressBar(total=max(1, st.password_total), completed=st.passwords_done, width=width,
                                    complete_style="ct.bar.overall", finished_style="ct.border.ok"),
                        Text(f"{st.passwords_done}/{st.password_total} passwords", style="bold"))

        elapsed = now - st.started if st.started else 0
        eta = st.eta() if st.eta else None
        counts = Text.assemble(
            ("  ✔ ", "ct.good"), (f"{c.get('valid', 0)} valid", "ct.good.text"),
            ("   🔒 ", ""), (f"{c.get('locked', 0)} locked", "ct.bad.text" if c.get("locked") else ""),
        )
        if c.get("ip_blocked"):
            counts.append_text(Text.assemble(("   🚫 ", ""), (f"{c['ip_blocked']} IP-blocked", "ct.bad.text")))
        counts.append_text(Text.assemble(
            ("   ⚠ ", "ct.warn"), (f"{c.get('review', 0)} review", "ct.warn" if c.get("review") else ""),
            ("   👤 ", ""), (f"{st.users_left} users left", ""),
            ("   ↗ ", "ct.dim"), (f"{c.get('attempts', 0)} attempts", "ct.dim"),
        ))
        timing = Text.assemble(
            ("  ⏱ ", "ct.dim"), (f"{fmt_duration(elapsed)} elapsed", "ct.dim"),
            ("   🏁 ", "ct.dim"), (f"ETA {_when(eta, self.ui.tz)}" if eta else "ETA -", "ct.dim"),
            ("   ·   Ctrl-C to stop, 'cloudtempo pause' to hold", "ct.dim"),
        )
        counts.no_wrap = timing.no_wrap = True
        counts.overflow = timing.overflow = "ellipsis"
        return Group(Rule(style="ct.border"), top, overall, counts, timing)


def _when(ts: float, tz=None) -> str:
    import datetime as dt
    d = dt.datetime.fromtimestamp(ts, tz=tz) if tz else dt.datetime.fromtimestamp(ts)
    return d.strftime("%a %d %b %H:%M")


def _clock(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def make_ui(clock, tz=None, verbose: bool = False, plain: bool = False, theme: Optional[str] = None):
    """RichUI in an interactive terminal, PlainUI otherwise."""
    if plain or not HAVE_RICH or not sys.stdout.isatty() or os.environ.get("CLOUDTEMPO_PLAIN"):
        return PlainUI(clock, tz, verbose, theme=theme)
    return RichUI(clock, tz, verbose, theme=theme)
