"""Command line interface."""

from __future__ import annotations

import argparse
import copy
import json
import re
import time
import os
import shutil
import signal
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .inputs import InputError, read_passwords, read_users
from .ledger import RETENTION_SECONDS, TenantBusy, TenantLedger
from .notify import Notifier
from .reports import load_events, render_combined, write_private_text, write_reports
from .runner import (MSOL_HOST_V4, MSOL_HOST_V6, Campaign, build_spray_command, estimate_seconds,
                     proxy_check, tool_command_base)
from .ui import make_ui
from .schedule import RealClock, VirtualClock, Window, fmt_duration, fmt_ts
from .registry import describe, list_runs, register
from .state import ARTIFACTS, PAUSE_FILE, STOP_FILE, RunState, StateError
from . import enum_users as EU
from . import teams as T
from . import usernames as U
from .passwords import build_passwords, read_term_sections, recon_defaults
from .recon import run_recon

TEAM_LIMIT, TEAM_WAIT, TEAM_DELAY = 2, 30.0, 9.0
ENTRA_LOCKOUT_THRESHOLD = 10   # Entra Smart Lockout default (3 in US Government tenants)
LOCKOUT_MARGIN = 2             # failed sign-ins left for the users' own typos
DEFAULTS = {
    "limit": TEAM_LIMIT, "wait": TEAM_WAIT, "delay": TEAM_DELAY, "jitter": 0.0, "timeout": 10.0,
    "proxy": "socks5://127.0.0.1:1080", "subnet": None, "interface": None, "direct": False,
    "ipv6": True, "random_useragent": True, "max_lockouts": 4, "user_budget": 0, "budget_window": 24.0,
    "lockout_threshold": 0, "target": "msol", "okta_org": None,
    "window": None, "tz": None, "days": None,
    "validate_users": None, "validate_delay": 1.0,
    "webhook": None, "webhook_format": "slack", "webhook_secrets": False,
    "engagement": "", "trevorspray_path": "trevorspray",
    "tool_error_limit": 3, "network_retry_wait": 60.0, "silence_timeout": 180.0, "verbose": False, "dry_run": False,
}
# Settings an operator may change when resuming (e.g. the client changed the authorized pace).
RESUME_OVERRIDABLE = [
    "limit", "wait", "delay", "jitter", "timeout", "proxy", "subnet", "interface", "direct", "ipv6",
    "random_useragent", "max_lockouts", "user_budget", "budget_window", "lockout_threshold", "window", "tz", "days", "webhook", "webhook_format",
    "webhook_secrets", "engagement", "trevorspray_path", "tool_error_limit", "network_retry_wait", "silence_timeout", "verbose",
]

RUN_EPILOG = """examples:
  cloudtempo run -u users.txt -p passwords.txt -d contoso.com --dry-run
  cloudtempo run -u users.txt -p passwords.txt -d contoso.com --engagement ACME-EXT-2026
  cloudtempo run -u users.txt -p passwords.txt -d contoso.com --limit 1 --wait 60 \\
      --window 08:00-17:00 --tz America/New_York --days mon-fri
  cloudtempo run -u users.txt -p passwords.txt --okta contoso.okta.com --direct
  cloudtempo run --resume -o cloudtempo-out
  cloudtempo run --resume -o cloudtempo-out -p edited-passwords.txt   # swap in an edited list
  cloudtempo run --resume -o cloudtempo-out -u edited-users.txt       # new users get the passwords not yet sprayed
other commands: status | pause | unpause | stop | report   (each takes -o DIR)
  cloudtempo combine ~/engagement -o final.html   # one report for every round
"""


class CliError(Exception):
    pass


# ----------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cloudtempo", description="Paced, lockout-aware M365 password spraying "
                                "with trevorspray, for authorized external assessments.")
    p.add_argument("--version", action="version", version=f"cloudtempo {__version__}")
    sub = p.add_subparsers(dest="command")

    r = sub.add_parser("run", help="start or resume a spray", epilog=RUN_EPILOG,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    g = r.add_argument_group("inputs")
    g.add_argument("-u", "--users", help="usernames file (user@domain or bare names) "
                   "(with --resume: replaces the user list; new users get only the passwords not yet sprayed)")
    g.add_argument("-p", "--passwords", help="passwords file, one per line, sprayed in order "
                   "(with --resume: replaces the passwords not yet sprayed)")
    g.add_argument("-d", "--domain", help="tenant domain, e.g. contoso.com (with --okta: optional, "
                   "added to bare usernames)")
    g.add_argument("--okta", default=None, metavar="ORG",
                   help="spray this Okta org instead of Microsoft 365, e.g. contoso.okta.com")
    g.add_argument("--engagement", default=None, help="engagement label for reports and alerts")

    g = r.add_argument_group("pace (set to what the client authorized)")
    g.add_argument("--limit", type=int, default=None, help=f"passwords per group (default {TEAM_LIMIT})")
    g.add_argument("--wait", type=float, default=None, metavar="MINUTES",
                   help=f"minutes to wait after each group (default {TEAM_WAIT:g})")
    g.add_argument("--delay", type=float, default=None, metavar="SECONDS",
                   help=f"trevorspray delay between requests (default {TEAM_DELAY:g})")
    g.add_argument("--jitter", type=float, default=None, metavar="SECONDS", help="extra random delay")
    g.add_argument("--window", default=None, help="approved hours: HH:MM-HH:MM, business-hours, off-hours")
    g.add_argument("--tz", default=None, help="time zone for --window, e.g. America/New_York")
    g.add_argument("--days", default=None, help="approved days for --window, e.g. mon-fri")

    g = r.add_argument_group("safety")
    g.add_argument("--max-lockouts", type=int, default=None,
                   help="pause after more than N different users lock back-to-back (default 4)")
    g.add_argument("--user-budget", type=int, default=None, metavar="N",
                   help="at most N attempts per user in any --budget-window (default off; 0 turns it off)")
    g.add_argument("--budget-window", type=float, default=None, metavar="HOURS",
                   help="length of the --user-budget window in hours (default 24)")
    g.add_argument("--lockout-threshold", type=int, default=None, metavar="N",
                   help="the organization's lockout threshold (failed sign-ins before lockout); keeps --user-budget "
                        f"at most N-{LOCKOUT_MARGIN}")
    g.add_argument("--validate-users", choices=["onedrive", "seamless_sso", "teams_photo"], default=None,
                   help="confirm usernames with trevorspray enumeration first (no passwords sent)")
    g.add_argument("--dry-run", action="store_true", help="simulate the whole run; sends nothing")
    g.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")

    g = r.add_argument_group("egress")
    g.add_argument("--proxy", default=None, help="SOCKS/HTTP proxy for trevorspray "
                   "(default socks5://127.0.0.1:1080 = trevorproxy)")
    g.add_argument("--subnet", default=None, help="use trevorspray's built-in subnet proxy (needs root)")
    g.add_argument("--interface", default=None, help="interface for --subnet, e.g. eth0")
    g.add_argument("--direct", action="store_true", default=None, help="no proxy: spray from this host's IP")
    g.add_argument("--no-ipv6", dest="ipv6", action="store_false", default=None, help="do not pass -6")
    g.add_argument("--no-random-useragent", dest="random_useragent", action="store_false", default=None)

    g = r.add_argument_group("alerts")
    g.add_argument("--webhook", default=None, help="Slack/Teams incoming webhook URL")
    g.add_argument("--webhook-format", choices=["slack", "teams", "generic"], default=None)
    g.add_argument("--webhook-secrets", action="store_true", default=None,
                   help="include cleartext passwords in webhook alerts (masked by default)")

    g = r.add_argument_group("run control")
    g.add_argument("-o", "--output", default=None, help="output directory (default ./cloudtempo-out)")
    g.add_argument("--resume", action="store_true", help="continue the run in --output")
    g.add_argument("--start-fresh", action="store_true", help="replace CloudTempo files in --output")
    g.add_argument("--plan", action="store_true",
                   help="run every check, print the summary and warnings as JSON, then exit "
                        "(sends nothing and changes nothing; for scripts)")
    g.add_argument("--trevorspray-path", default=None, help="trevorspray executable")
    g.add_argument("--tool-error-limit", type=int, default=None,
                   help="network errors in a row (each stops trevorspray at once) before pausing (default 3)")
    g.add_argument("--network-retry-wait", type=float, default=None, metavar="SECONDS",
                   help="backoff before restarting after a network error, multiplied per failure (default 60)")
    g.add_argument("--silence-timeout", type=float, default=None, metavar="SECONDS",
                   help="pause if trevorspray is silent this long (default 180)")
    g.add_argument("--timeout", type=float, default=None, help="trevorspray HTTP timeout (default 10)")
    g.add_argument("--skip-tenant-check", action="store_true", help="skip the getuserrealm preflight")
    g.add_argument("-v", "--verbose", action="store_true", default=None, help="show raw trevorspray output")
    g.add_argument("--plain", action="store_true",
                   help="plain text output: no banner, colours or live status bar (automatic when not a terminal)")
    g.add_argument("--theme", choices=["auto", "dark", "light"], default=None,
                   help="colours for a dark or light terminal background (default: CLOUDTEMPO_THEME, else auto)")

    for name, help_text in [("status", "show progress for an output directory"),
                            ("pause", "hold the spray between attempts (creates PAUSE)"),
                            ("unpause", "continue a held spray (removes PAUSE)"),
                            ("stop", "stop the spray cleanly between attempts (creates STOP)"),
                            ("report", "rebuild results.json/csv and timeline.html")]:
        s = sub.add_parser(name, help=help_text)
        s.add_argument("-o", "--output", default="cloudtempo-out", help="output directory")
        if name == "status":
            s.add_argument("--json", action="store_true", help="machine-readable output")
            s.add_argument("--events", type=int, default=0, metavar="N",
                           help="with --json: include the last N events from events.jsonl")
    ls = sub.add_parser("list", help="list the sprays on this machine and which are running")
    ls.add_argument("--json", action="store_true", help="machine-readable output")
    ls.add_argument("--no-scan", action="store_true",
                    help="only show runs CloudTempo recorded (skip scanning the home folder)")
    cb = sub.add_parser("combine", help="one HTML report for every round of an engagement",
                        description="Build one HTML report from several runs. Each DIR is a run's output folder, "
                                    "or a folder whose subfolders are runs (e.g. the engagement folder).")
    cb.add_argument("dirs", nargs="+", metavar="DIR", help="run folder, or a folder holding run folders")
    cb.add_argument("-o", "--output", default="cloudtempo-combined.html",
                    help="HTML file to write, or - for stdout (default cloudtempo-combined.html)")
    add_recon_parsers(sub)
    return p


def add_local_args(p, required: bool) -> None:
    g = p.add_argument_group("local terms")
    g.add_argument("-l", "--location", required=required,
                   help='where employees live/work, e.g. "Pittsburgh, PA" (adds teams, colleges, city words)')
    g.add_argument("--radius", type=float, default=50.0, help="miles around --location (default 50)")
    g.add_argument("--no-wikidata", action="store_true", help="built-in data only (offline)")
    g.add_argument("--wikidata-wait", type=float, default=90.0,
                   help="longest Wikidata rate-limit wait to accept, seconds (default 90)")


RECON_EPILOG = """steps (each writes files you review before the next):
  1. cloudtempo recon -d contoso.com --org "Contoso Ltd" -l "Pittsburgh, PA"   # passive; --crawl URL adds the live site
  2. edit cloudtempo-recon/terms.txt                                 # keep only words that could be in a password
  3. cloudtempo users -d contoso.com --teams-user you@yourcompany.com   # candidates + Teams validation
  4. cloudtempo passwords --recon cloudtempo-recon -o passwords.txt  # spray list from your terms
  5. cloudtempo run -u cloudtempo-users/valid-users.txt -p passwords.txt -d contoso.com
"""


def add_recon_parsers(sub) -> None:
    r = sub.add_parser("recon", help="collect exposed emails, names and company terms (passive by default)",
                       epilog=RECON_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    r.add_argument("-d", "--domain", required=True, help="client email domain, e.g. contoso.com")
    r.add_argument("--org", default="", help="organization name (improves terms and passwords)")
    r.add_argument("--also-domain", action="append", default=[], metavar="DOMAIN",
                   help="additional email domains of the same client (repeatable)")
    r.add_argument("-o", "--output", default="cloudtempo-recon", help="output directory")
    r.add_argument("--emails", action="append", default=[], metavar="FILE",
                   help="addresses you found yourself (Google, LinkedIn...): one per line, optionally "
                        "'First Last <addr>' or 'First Last, addr'. Repeatable")
    r.add_argument("--wayback-pages", type=int, default=60, help="archived pages to read (default 60)")
    r.add_argument("--no-wayback", action="store_true", help="skip the Wayback Machine")
    r.add_argument("--no-pgp", action="store_true", help="skip the PGP keyserver")
    r.add_argument("--crawl", metavar="URL", help="ACTIVE: also crawl the client's live website from URL")
    r.add_argument("--crawl-pages", type=int, default=100, help="max pages for --crawl (default 100)")
    r.add_argument("--crawl-delay", type=float, default=1.0, help="seconds between --crawl requests (default 1)")
    r.add_argument("--slu-dir", help="directory with statistically-likely-usernames lists (offline use)")
    r.add_argument("-y", "--yes", action="store_true", help="do not ask before an active --crawl")
    r.add_argument("-v", "--verbose", action="store_true",
                   help="show every request, page and new email/name as it happens (always saved to recon.log)")
    add_local_args(r, required=False)

    lc = sub.add_parser("local", help="add local words (teams, colleges, city, landmarks) to terms.txt")
    add_local_args(lc, required=True)
    lc.add_argument("--recon", default="cloudtempo-recon", help="recon directory holding terms.txt")
    lc.add_argument("--refresh", action="store_true", help="re-query Wikidata instead of using the cache")
    lc.add_argument("-v", "--verbose", action="store_true", help="show Wikidata queries and decisions")

    u = sub.add_parser("users", help="build username candidates and confirm which exist (no passwords sent)",
                       epilog=RECON_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    u.add_argument("-d", "--domain", help="client email domain (default: from --recon)")
    u.add_argument("--recon", default=None, help="recon directory (default cloudtempo-recon if it exists)")
    u.add_argument("--format", help="address format, overrides detection: " + ", ".join(U.FORMATS))
    u.add_argument("--top", type=int, default=2000, help="statistically-likely usernames to add (default 2000)")
    u.add_argument("--extra", help="your own username/email list to include")
    u.add_argument("--include-roles", action="store_true", help="also test role addresses (info@, sales@ ...)")
    u.add_argument("--method", choices=["teams", "onedrive", "seamless_sso", "none"], default=None,
                   help="validation method (default teams)")
    u.add_argument("--teams-user", help="your own work account for the Teams sign-in (not one in the tenant you are testing)")
    u.add_argument("--teams-tenant", default="organizations", help="tenant for the sign-in (default organizations)")
    u.add_argument("--teams-region", default="emea", help="Teams API region (default emea)")
    u.add_argument("--delay", type=float, default=0.3, help="seconds between Teams lookups (default 0.3)")
    u.add_argument("-o", "--output", default="cloudtempo-users", help="output directory")
    u.add_argument("--resume", action="store_true", help="continue a stopped validation in --output")
    u.add_argument("--start-fresh", action="store_true", help="replace an existing users run in --output")
    u.add_argument("--slu-dir", help="directory with statistically-likely-usernames lists (offline use)")
    u.add_argument("--proxy", default=None, help="proxy for trevorspray methods (default socks5://127.0.0.1:1080)")
    u.add_argument("--direct", action="store_true", help="trevorspray methods without a proxy")
    u.add_argument("--trevorspray-path", default="trevorspray")
    u.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")

    w = sub.add_parser("passwords", help="build a spray password list from reviewed company terms")
    w.add_argument("--recon", default="cloudtempo-recon", help="recon directory (reads terms.txt, org, domain)")
    w.add_argument("--terms", help="terms file (default <recon>/terms.txt)")
    w.add_argument("--terms-top", type=int, default=8, help="company terms to use, from the top (default 8)")
    w.add_argument("--local-top", type=int, default=6, help="local terms to use, from the top (default 6)")
    w.add_argument("-d", "--domain", help="client domain (default from recon)")
    w.add_argument("--org", help="organization name (default from recon)")
    w.add_argument("--year", type=int, default=None, help="primary year (default: this year)")
    w.add_argument("--count", type=int, default=50, help="passwords to output (default 50)")
    w.add_argument("--min-length", type=int, default=8, help="minimum length (default 8)")
    w.add_argument("--no-policy", action="store_true",
                   help="keep candidates that fail the 3-of-4 character class rule")
    w.add_argument("--no-leet", action="store_true", help="no leetspeak forms")
    w.add_argument("--wordlist-dir", help="custom mutator building blocks (seasons.txt, suffixes.txt, ...)")
    w.add_argument("--limit", type=int, default=TEAM_LIMIT, help="pace used for the duration estimate")
    w.add_argument("--wait", type=float, default=TEAM_WAIT, help="pace used for the duration estimate")
    w.add_argument("-o", "--output", default="passwords.txt", help="output file (default passwords.txt)")
    w.add_argument("--force", action="store_true", help="overwrite an existing output file")


# ----------------------------------------------------------------------------- helpers
def resolve_config(args, base: Optional[Dict] = None) -> Dict:
    cfg = dict(DEFAULTS if base is None else base)
    keys = RESUME_OVERRIDABLE if base is not None else list(DEFAULTS)
    egress = {"proxy", "subnet", "interface", "direct"}
    for key in keys:
        val = getattr(args, key, None)
        if val is not None and key not in egress:
            cfg[key] = val
    if base is None:
        cfg["dry_run"] = bool(args.dry_run)
    # Choosing one egress mode clears the others.
    given = [x for x in (args.proxy, args.subnet, args.direct) if x]
    if len(given) > 1:
        raise CliError("choose only one of --proxy, --subnet, or --direct")
    if args.subnet:
        cfg.update(subnet=args.subnet, interface=args.interface, proxy=None, direct=False)
    elif args.direct:
        cfg.update(direct=True, proxy=None, subnet=None, interface=None)
    elif args.proxy:
        cfg.update(proxy=args.proxy, subnet=None, interface=None, direct=False)
    return cfg


def validate_config(cfg: Dict) -> Optional[Window]:
    if cfg["limit"] < 1:
        raise CliError("--limit must be at least 1")
    if cfg["wait"] < 0 or cfg["delay"] < 0 or cfg["jitter"] < 0:
        raise CliError("--wait, --delay and --jitter cannot be negative")
    if cfg["max_lockouts"] < 0:
        raise CliError("--max-lockouts cannot be negative")
    if cfg["tool_error_limit"] < 1 or cfg["silence_timeout"] <= 0 or cfg.get("network_retry_wait", 60) < 0:
        raise CliError("--tool-error-limit and --silence-timeout must be positive")
    if cfg.get("user_budget", 0) < 0:
        raise CliError("--user-budget cannot be negative")
    if not 0 < cfg.get("budget_window", 24) <= RETENTION_SECONDS / 3600:
        raise CliError(f"--budget-window must be between 0 and {RETENTION_SECONDS // 3600} hours")
    threshold = int(cfg.get("lockout_threshold") or 0)
    if threshold < 0:
        raise CliError("--lockout-threshold cannot be negative")
    if threshold:
        most = threshold - LOCKOUT_MARGIN
        if most < 1:
            raise CliError(f"--lockout-threshold {threshold} leaves no room: CloudTempo keeps {LOCKOUT_MARGIN} "
                           "failed sign-ins per user free for the users' own mistakes")
        if not cfg.get("user_budget"):
            cfg["user_budget"] = most
        elif cfg["user_budget"] > most:
            raise CliError(f"--user-budget {cfg['user_budget']} is too high for --lockout-threshold {threshold}: "
                           f"at most {most} (leaving {LOCKOUT_MARGIN} for the users' own mistakes)")
    if cfg.get("user_budget") and cfg["user_budget"] < cfg["limit"]:
        raise CliError(f"--user-budget {cfg['user_budget']} is smaller than --limit {cfg['limit']}; no group could "
                       "ever finish (lower --limit)")
    if cfg.get("target") == "okta" and cfg.get("validate_users"):
        raise CliError("--validate-users uses Microsoft services and doesn't work with --okta")
    modes = sum(bool(x) for x in (cfg.get("proxy") and not cfg.get("direct"), cfg.get("subnet"), cfg.get("direct")))
    if modes != 1:
        raise CliError("choose exactly one of --proxy, --subnet, or --direct")
    if cfg.get("subnet") and not cfg.get("interface"):
        raise CliError("--subnet needs --interface (e.g. eth0)")
    if cfg.get("webhook") and not cfg["webhook"].startswith("https://"):
        raise CliError("--webhook must be an https:// URL")
    if (cfg.get("tz") or cfg.get("days")) and not cfg.get("window"):
        raise CliError("--tz/--days only apply together with --window")
    if cfg.get("window"):
        try:
            return Window(cfg["window"], cfg.get("tz"), cfg.get("days"))
        except ValueError as exc:
            raise CliError(f"--window: {exc}") from None
    return None


def aggressive(cfg: Dict) -> List[str]:
    notes = []
    if cfg["limit"] * TEAM_WAIT > TEAM_LIMIT * cfg["wait"]:
        notes.append(f"{cfg['limit']} password(s) per {cfg['wait']:g} min is faster than the default "
                     f"({TEAM_LIMIT} per {TEAM_WAIT:g} min)")
    if cfg["delay"] < TEAM_DELAY:
        notes.append(f"--delay {cfg['delay']:g}s is shorter than the default {TEAM_DELAY:g}s")
    if cfg["max_lockouts"] > 4:
        notes.append(f"--max-lockouts {cfg['max_lockouts']} is looser than the default 4")
    if cfg.get("direct"):
        notes.append("--direct sprays from this host's own IP address (no proxy rotation)")
    return notes


def lockout_notes(cfg: Dict, remaining_passwords: int) -> List[str]:
    """Warn when the plan is likely to run into lockouts."""
    if cfg.get("target") == "okta":
        return ["Okta normally answers a locked account like a wrong password, so CloudTempo may not see lockouts. "
                "Check the pace against the organization's lockout policy"]
    if cfg.get("user_budget") or remaining_passwords < ENTRA_LOCKOUT_THRESHOLD:
        return []
    return [f"{remaining_passwords} passwords per user and no --user-budget: Entra Smart Lockout locks an "
            f"account after {ENTRA_LOCKOUT_THRESHOLD} failed sign-ins by default, whatever the source IP"]


def check_proxy(proxy: str, ipv6: bool = True, host: Optional[str] = None) -> str:
    parsed = urllib.parse.urlparse(proxy)
    if not parsed.hostname or not parsed.port:
        raise CliError(f"cannot parse proxy {proxy!r} (expected e.g. socks5://127.0.0.1:1080)")
    ok, detail = proxy_check(proxy, host or (MSOL_HOST_V6 if ipv6 else MSOL_HOST_V4))
    if not ok and host:
        raise CliError(f"proxy {proxy}: {detail}. Okta doesn't answer over IPv6, so an IPv6 trevorproxy can't reach "
                       "it. Use an IPv4 proxy with --proxy, or --direct.")
    if not ok:
        raise CliError(f"proxy {proxy}: {detail}. Start trevorproxy first, e.g.\n"
                       f"  sudo trevorproxy subnet -s <your-ipv6-range>/64 -i eth0\n"
                       f"or choose --subnet/--direct.")
    return detail


OKTA_ORG_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def okta_org(value: str) -> str:
    """Normalise --okta: accept a bare host or a URL, return the host."""
    v = value.strip().lower()
    if "://" in v:
        v = urllib.parse.urlparse(v).hostname or ""
    v = v.split("/")[0]
    if not OKTA_ORG_RE.match(v):
        raise CliError(f"--okta {value!r} does not look like an Okta org address (e.g. contoso.okta.com)")
    return v


def okta_pipeline(org: str) -> str:
    """Classic or Identity Engine, from the org's public metadata.  Okta answers this for any
    *.okta.com name, even one with no org behind it, so it can't confirm the org exists."""
    req = urllib.request.Request(f"https://{org}/.well-known/okta-organization", headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        info = json.loads(resp.read(65536).decode("utf-8", "replace"))
    return {"idx": "Identity Engine", "v1": "Classic Engine"}.get(info.get("pipeline"), "engine unknown")


def tenant_realm(domain: str) -> Dict:
    url = ("https://login.microsoftonline.com/getuserrealm.srf?json=1&login="
           + urllib.parse.quote(f"cloudtempo.preflight@{domain}"))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read(65536).decode("utf-8", "replace"))


def confirm(prompt: str, word: str, ui=None) -> bool:
    if not sys.stdin.isatty():
        raise CliError("confirmation needed but stdin is not a terminal; review the summary and re-run with --yes")
    try:
        answer = ui.confirm(prompt) if ui is not None else input(prompt)
    except EOFError:
        return False
    return answer.strip().lower() == word


def summary_rows(cfg: Dict, data: Dict, window: Optional[Window], realm: str, outdir: Path,
                 resume: bool, list_change: Optional[Dict] = None, proxy_note: str = "",
                 user_change: Optional[Dict] = None) -> List:
    users_total = len(data["users"])
    done, pw_total = RunState(outdir, data).progress_counts()
    excluded = sum(1 for u in data["users"] if u in data["excluded"])   # removed users don't count
    remaining_pw = pw_total - done
    to_spray = max(0, users_total - excluded)
    est = estimate_seconds(cfg, to_spray, remaining_pw)
    base = ["trevorspray"] if cfg.get("dry_run") else tool_command_base(cfg)[0]
    cmd = " ".join(build_spray_command(cfg, base, "<users>", "<password>"))
    if cfg.get("subnet"):
        egress = f"trevorspray --subnet {cfg['subnet']} on {cfg['interface']}"
    elif cfg.get("direct"):
        egress = "DIRECT from this host's IP"
    else:
        egress = cfg["proxy"]
    egress += " (IPv6 preferred)" if cfg.get("ipv6", True) else ""
    rows = [("Mode", "DRY RUN - simulated, nothing is sent" if cfg.get("dry_run") else "LIVE")]
    if resume and data.get("pause_detail"):
        rows.append(("Last stop", f"{data['status']}: {data['pause_detail']}"))
    rows += [
        ("Engagement", cfg.get("engagement") or "-"),
        ("Okta org" if cfg.get("target") == "okta" else "Tenant", f"{data['tenant']}  {realm}"),
        ("-", ""),
        ("Users", f"{users_total}" + (f" ({excluded} already excluded)" if excluded else "")),
        ("Passwords", f"{pw_total}" + (f" ({done} done, {remaining_pw} remaining)" if resume else "")),
    ]
    if user_change:
        c = user_change
        rows.append(("User list", f"REPLACED from {c['file']}: {c['kept']} kept, {c['added']} new (only the "
                                  f"passwords not yet sprayed), {c['removed']} removed"
                                  + (f", {c['excluded']} already excluded" if c["excluded"] else "")))
    if list_change:
        c = list_change
        to_go = c["kept_partial"] + c["kept_pending"] + c["added"]
        rows.append(("Password list", f"REPLACED from {c['file']}: {c['kept_done']} already done (skipped), "
                                      f"{c['kept_partial']} partly done (continues), {to_go} to go "
                                      f"({c['added']} new), {c['dropped']} removed"))
    rows += [
        ("-", ""),
        ("Pace", f"{cfg['limit']} password(s) per group, then wait {cfg['wait']:g} min"),
        ("Request delay", f"{cfg['delay']:g}s between requests" + (f" + up to {cfg['jitter']:g}s jitter"
                                                                   if cfg.get("jitter") else "")),
        ("User budget", f"at most {cfg['user_budget']} attempts per user in any {cfg['budget_window']:g} h"
         if cfg.get("user_budget") else "off"),
        ("Lockouts", f"quarantine each locked user; pause after {cfg['max_lockouts'] + 1} back-to-back; "
                     "pause on the first IP block"),
        ("Window", window.describe() if window else "none (any time)"),
        ("-", ""),
        ("Egress", egress),
    ]
    if proxy_note:
        rows.append(("Proxy check", "✔ " + proxy_note))
    rows += [
        ("Validate users", cfg.get("validate_users") or "off"),
        ("Webhook", (f"{cfg['webhook_format']} ({'passwords IN CLEAR' if cfg.get('webhook_secrets') else 'passwords masked'})")
         if cfg.get("webhook") else "off"),
        ("-", ""),
        ("Output", str(outdir)),
        ("Estimate", f"{fmt_duration(est)} of spraying+waiting (finish ~{fmt_ts(_now() + est)}"
                     f"{', plus time outside the window' if window else ''})"),
        ("Command", cmd),
    ]
    return rows


def _now() -> float:
    import time
    return time.time()


# ----------------------------------------------------------------------------- commands
def cmd_run(args) -> int:
    os.umask(0o077)
    dry = bool(args.dry_run)
    plan = bool(getattr(args, "plan", False))
    outdir = Path(args.output or ("cloudtempo-dry-run-out" if dry else "cloudtempo-out")).resolve()
    input_warnings: List[str] = []

    def warn(msg: str) -> None:
        if plan:
            input_warnings.append(msg)
        else:
            print(f"[!] {msg}")

    if args.resume and args.start_fresh:
        raise CliError("--resume and --start-fresh cannot be combined")

    list_change = user_change = None
    if args.resume:
        if args.domain or args.okta:
            raise CliError("--resume uses the domain saved in the output directory; do not pass -d/--okta "
                           "(-u and -p are allowed: they replace the user list and the passwords not yet sprayed)")
        try:
            state = RunState.load(outdir)
        except StateError as exc:
            raise CliError(str(exc)) from None
        if bool(state.data["config"].get("dry_run")) != dry:
            raise CliError("this output directory is a " + ("dry run" if state.data["config"].get("dry_run")
                                                             else "live run") + "; match --dry-run when resuming")
        data = state.data
        if args.passwords:
            try:
                new_pw = read_passwords(args.passwords)
            except (OSError, InputError, UnicodeDecodeError) as exc:
                raise CliError(str(exc)) from None
            preview = RunState(outdir, copy.deepcopy(state.data))   # applied only after confirmation
            list_change = preview.replace_passwords(new_pw, time.time())
            list_change["file"] = args.passwords
            data = preview.data
        if args.users:
            preview = RunState(outdir, copy.deepcopy(data))         # applied only after confirmation
            try:
                new_users, warnings = read_users(args.users, preview.user_domain())
            except (OSError, InputError, UnicodeDecodeError) as exc:
                raise CliError(str(exc)) from None
            if not new_users:
                raise CliError(f"{args.users} has no usernames")
            for w in warnings:
                warn(w)
            user_change = preview.replace_users(new_users, time.time())
            user_change["file"] = args.users
            data = preview.data
        if RunState(outdir, data).next_password_index() is None:
            msg = (f"Run in {outdir} has nothing left to spray"
                   + (" (every password in that list is already done)" if list_change else "")
                   + (" (new users only get passwords not yet sprayed)" if user_change else ""))
            if plan:
                print(json.dumps({"output": str(outdir), "resume": True, "nothing_left": True, "message": msg}))
            else:
                print(msg + f". See {outdir / 'timeline.html'}.")
            return 0
        cfg = resolve_config(args, base=state.data["config"])
        tenant = data["tenant"]
    else:
        if not (args.users and args.passwords and (args.domain or args.okta)):
            raise CliError("-u/--users, -p/--passwords and -d/--domain (or --okta) are required (or use --resume)")
        if RunState.exists(outdir) and not args.start_fresh:
            raise CliError(f"{outdir} already holds a CloudTempo run; use --resume, --start-fresh, or -o NEWDIR")
        cfg = resolve_config(args)
        user_domain = (args.domain or "").strip().lower().lstrip("@")
        if user_domain and ("." not in user_domain or "/" in user_domain):
            raise CliError(f"--domain {args.domain!r} does not look like a domain")
        if args.okta:
            cfg.update(target="okta", okta_org=okta_org(args.okta))
            tenant = cfg["okta_org"]
        else:
            tenant = user_domain
        try:
            users, warnings = read_users(args.users, user_domain)
            passwords = read_passwords(args.passwords)
        except (OSError, InputError, UnicodeDecodeError) as exc:
            raise CliError(str(exc)) from None
        for w in warnings:
            warn(w)
        data = {"users": users, "passwords": passwords, "tenant": tenant, "user_domain": user_domain,
                "password_progress":
                [{"status": "pending"} for _ in passwords], "excluded": {}, "status": "new"}
        state = None

    window = validate_config(cfg)
    # A resumed dry run continues its simulated clock from where it stopped (it runs ahead of real time).
    clock = VirtualClock(max(time.time(), float(data.get("updated") or 0))) if dry else RealClock()
    ui = make_ui(clock, tz=window.tz if window else None, verbose=bool(cfg.get("verbose")), plain=args.plain,
                 theme=args.theme)
    if not plan:
        ui.banner("DRY RUN" if dry else "LIVE")
    proxy_note = ""

    if not dry:
        path = shutil.which(cfg["trevorspray_path"]) or (cfg["trevorspray_path"]
                                                         if os.access(cfg["trevorspray_path"], os.X_OK) else None)
        if not path:
            raise CliError(f"trevorspray not found ({cfg['trevorspray_path']}); install with "
                           "'pipx install trevorspray' or pass --trevorspray-path")
        cfg["trevorspray_path"] = path
        if cfg.get("subnet") and os.geteuid() != 0:
            raise CliError("--subnet needs root (trevorspray manipulates iptables); run with sudo")
        if cfg.get("proxy") and not cfg.get("direct") and not cfg.get("subnet"):
            proxy_note = check_proxy(cfg["proxy"], cfg.get("ipv6", True), cfg.get("okta_org"))

    realm = ""
    if not dry and not args.skip_tenant_check and cfg.get("target") == "okta":
        try:
            realm = f"[{okta_pipeline(tenant)}; Okta can't confirm the org exists, so check the name]"
        except Exception as exc:
            realm = f"[Okta check failed: {type(exc).__name__}]"
    elif not dry and not args.skip_tenant_check:
        try:
            info = tenant_realm(tenant)
            ns = info.get("NameSpaceType", "Unknown")
            brand = info.get("FederationBrandName") or ""
            realm = f"[{ns}{', ' + brand if brand else ''}]"
            if ns == "Unknown":
                raise CliError(f"{tenant} does not appear to have an Entra ID / M365 tenant (NameSpaceType Unknown)")
            if ns == "Federated":
                realm += ("  WARNING: federated (ADFS/third-party IdP); msol results may not reflect the IdP"
                          " (if it's Okta, spray Okta with --okta)")
        except CliError:
            raise
        except Exception as exc:
            realm = f"[tenant check failed: {type(exc).__name__}]"
    elif dry:
        realm = "[not checked in dry run]"

    rows = summary_rows(cfg, data, window, realm, outdir, resume=bool(args.resume), list_change=list_change,
                        proxy_note=proxy_note, user_change=user_change)
    done, total = RunState(outdir, data).progress_counts()
    notes = aggressive(cfg) + lockout_notes(cfg, total - done)
    if plan:
        print(json.dumps({"output": str(outdir), "resume": bool(args.resume), "nothing_left": False,
                          "dry_run": dry, "tenant": tenant, "target": cfg.get("target", "msol"),
                          "rows": [[k, v] for k, v in rows if k != "-"], "notes": notes,
                          "needs_yes": bool(notes), "input_warnings": input_warnings}))
        return 0
    ui.summary("CloudTempo " + ("resume" if args.resume else "spray") + " summary", rows, notes)
    if not args.yes:
        ok = confirm("Type 'yes' to start: ", "yes", ui) if notes else confirm("Start? [y/N] ", "y", ui)
        if not ok:
            print("Aborted; nothing was sent.")
            return 1

    # Build or update state only after confirmation.
    if state is None:
        if args.start_fresh and outdir.exists():
            for name in ARTIFACTS + [STOP_FILE, PAUSE_FILE]:
                (outdir / name).unlink(missing_ok=True)
            if dry:
                shutil.rmtree(outdir / ".ledger", ignore_errors=True)
        state = RunState.create(outdir, config=cfg, tenant=tenant, users=data["users"],
                                passwords=data["passwords"], now=clock.now(), user_domain=data["user_domain"])
    else:
        if list_change or user_change:
            state.data = data
        state.data["config"] = cfg

    try:
        state.lock_dir()
    except StateError as exc:
        raise CliError(str(exc)) from None
    try:
        register(state.dir, tenant, cfg.get("engagement", ""), dry, clock.now())
    except OSError:
        pass  # the registry only helps 'cloudtempo list'; never block a spray on it
    # Dry runs keep their simulated history inside the output folder so they never
    # touch (or get confused by) the real per-tenant ledger.
    ledger = TenantLedger(tenant, dry_run=dry, state_dir=outdir / ".ledger" if dry else None)
    try:
        ledger.acquire(f"pid {os.getpid()} output {outdir}")
    except TenantBusy as exc:
        state.unlock_dir()
        raise CliError(str(exc)) from None

    ui.sink = state.log
    notifier = Notifier(cfg.get("webhook"), cfg.get("webhook_format", "slack"), cfg.get("engagement", ""),
                        tenant, log=ui.warn, dry_run=dry)
    stale = outdir / STOP_FILE
    if stale.exists():
        stale.unlink()
        ui.warn("Removed a STOP file left from an earlier stop")
    campaign = Campaign(state, ledger, ui, notifier, clock, window)

    def on_signal(signum, _frame):
        if not campaign.interrupted:
            campaign.interrupted = True
            ui.warn(f"{signal.Signals(signum).name} received - stopping cleanly between attempts...")

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, on_signal)

    if user_change:
        c = user_change
        state.event(clock.now(), "user_list_replaced",
                    f"User list replaced from {c['file']}: {c['kept']} kept, {c['added']} new, {c['removed']} removed",
                    **{k: v for k, v in c.items() if k != "file"})
    if list_change:
        c = list_change
        state.event(clock.now(), "password_list_replaced",
                    f"Password list replaced from {c['file']}: {c['kept_done']} already done, {c['kept_partial']} "
                    f"partly done, {c['kept_pending'] + c['added']} pending ({c['added']} new), {c['dropped']} removed",
                    **{k: v for k, v in c.items() if k != "file"})
    state.event(clock.now(), "start" if not args.resume else "resume",
                f"{'Resumed' if args.resume else 'Started'}: {len(state.users)} users, {len(state.passwords)} "
                f"passwords, {cfg['limit']} per {cfg['wait']:g} min", pace=[cfg["limit"], cfg["wait"], cfg["delay"]])
    ui.info(f"{'Resuming' if args.resume else 'Starting'} - stop any time with Ctrl-C or "
            f"'cloudtempo stop -o {outdir}'")
    notifier.send("start", f"{'resumed' if args.resume else 'started'}: {len(state.users)} users, "
                           f"{len(state.passwords)} passwords, pace {cfg['limit']} per {cfg['wait']:g} min")
    try:
        code = campaign.run()
        show_final(ui, state, clock)
        return code
    finally:
        notifier.close()
        ledger.release()
        state.unlock_dir()


def show_final(ui, state: RunState, clock) -> None:
    d = state.data
    c = d["counters"]
    status = d["status"]
    title = {"complete": "Spray complete", "paused": "Spray paused", "stopped": "Spray stopped",
             "error": "Spray stopped on error"}.get(status, f"Spray {status}")
    run = (d.get("runs") or [{}])[-1]
    elapsed = (run.get("ended") or clock.now()) - (run.get("started") or clock.now())
    done, total = state.progress_counts()
    rows = [("Status", status + (f" - {d['pause_detail']}" if d.get("pause_detail") else "")),
            ("Passwords", f"{done}/{total} done"),
            ("Results", f"{c['valid']} valid, {c['locked']} locked, {c.get('ip_blocked', 0)} IP-blocked, "
                        f"{c['review']} to review, "
                        f"{c['invalid']} invalid users, {c['attempts']} attempts"),
            ("This run", fmt_duration(elapsed)),
            ("Output", str(state.dir))]
    if d["findings"]:
        rows.append(("Credentials", str(state.dir / "creds.txt")))
    rows.append(("Report", str(state.dir / "timeline.html")))
    if status in ("paused", "stopped"):
        rows.append(("Resume", f"cloudtempo run --resume -o {state.dir}"))
    ui.final(title, rows, [(f["user"], f"{f['code']} {f['detail']}") for f in d["findings"]])


def _load(outdir: str) -> RunState:
    try:
        return RunState.load(Path(outdir))
    except StateError as exc:
        raise CliError(str(exc)) from None


def cmd_status(args) -> int:
    state = _load(args.output)
    d = state.data
    s = describe(state.dir, events=max(0, args.events))
    flags = s["control"]
    if args.json:
        print(json.dumps(s, indent=2))
        return 0
    c = s["counters"]
    print(f"CloudTempo {state.dir}")
    print(f"  Tenant     : {s['tenant']}  {('[' + s['engagement'] + ']') if s['engagement'] else ''}"
          f"{'  DRY RUN' if s['dry_run'] else ''}")
    reason = f" ({s['pause_reason']})" if s["pause_reason"] and s["status"] in ("paused", "error") else ""
    running = " (running)" if s["running"] else ""
    print(f"  Status     : {s['status']}{reason}{running}" + (f" - {s['pause_detail']}" if s["pause_detail"] else ""))
    if s["waiting_until"]:
        print(f"  Waiting    : {s['waiting_reason']} until {fmt_ts(s['waiting_until'])}")
    print(f"  Progress   : {s['passwords_done']}/{s['passwords']} passwords, {c['attempts']} attempts")
    print(f"  Pace       : {s['pace']['limit']} per {s['pace']['wait_minutes']:g} min, "
          f"{s['pace']['delay_seconds']:g}s delay")
    print(f"  Results    : {c['valid']} valid, {c['locked']} locked, {c.get('ip_blocked', 0)} IP-blocked, "
          f"{c['review']} review, "
          f"{c['invalid']} invalid users, {c['uncertain']} uncertain")
    print(f"  Control    : PAUSE={'yes' if flags['pause'] else 'no'} STOP={'yes' if flags['stop'] else 'no'}")
    for f in d["findings"]:
        print(f"  [+] {f['user']}  {f['code']}  {f['detail']}")
    for x in d["lockouts"]:
        print(f"  [X] locked {x['user']}  password #{x['password_index'] + 1}  {fmt_ts(x['ts'])}")
    return 0


def cmd_list(args) -> int:
    runs = list_runs(scan_home=not args.no_scan)
    if args.json:
        print(json.dumps(runs, indent=2))
        return 0
    if not runs:
        print("No CloudTempo runs found on this machine.")
        return 0
    print(f"{'RUNNING':<8} {'STATUS':<9} {'DOMAIN':<24} {'PROGRESS':<10} {'VALID':>5} {'LOCKED':>6}  PATH")
    for r in runs:
        c = r["counters"]
        prog = f"{r['passwords_done']}/{r['passwords']}"
        mark = "yes" if r["running"] else ""
        dom = r["tenant"] + (" (dry)" if r["dry_run"] else "")
        print(f"{mark:<8} {r['status']:<9} {dom:<24} {prog:<10} {c['valid']:>5} {c['locked']:>6}  {r['path']}")
    return 0


def cmd_flag(args, name: str, create: bool) -> int:
    state = _load(args.output)
    path = state.dir / name
    if create:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
        verb = "stop" if name == STOP_FILE else "hold"
        print(f"Created {path}; the spray will {verb} before its next attempt.")
    else:
        path.unlink(missing_ok=True)
        print(f"Removed {path}; a held spray will continue.")
    return 0


def cmd_report(args) -> int:
    state = _load(args.output)
    write_reports(state)
    print(f"Wrote results.json, results.csv and timeline.html in {state.dir}")
    return 0


def _round_dirs(paths: List[str]) -> List[Path]:
    found: List[Path] = []
    for raw in paths:
        d = Path(raw).expanduser()
        if RunState.exists(d):
            runs = [d]
        elif d.is_dir():
            runs = sorted(c for c in d.iterdir() if c.is_dir() and RunState.exists(c))
            if not runs:
                raise CliError(f"no CloudTempo runs in {d} or its subfolders")
        else:
            raise CliError(f"{d} is not a folder")
        for r in runs:
            if r.resolve() not in {f.resolve() for f in found}:
                found.append(r)
    return found


def cmd_combine(args) -> int:
    dirs = _round_dirs(args.dirs)
    names = [d.resolve().name for d in dirs]
    rounds = []
    for d in dirs:
        label = d.resolve().name
        if names.count(label) > 1:
            label = f"{d.resolve().parent.name}/{label}"
        rounds.append((label, _load(str(d)).data, load_events(d)))
    page = render_combined(rounds)
    if args.output == "-":
        sys.stdout.write(page)
        return 0
    out = Path(args.output).expanduser()
    write_private_text(out, page)
    print(f"Wrote {out} ({len(rounds)} round{'s' if len(rounds) != 1 else ''}: {', '.join(r[0] for r in rounds)})")
    return 0


def cmd_recon(args) -> int:
    os.umask(0o077)
    domain = args.domain.strip().lower().lstrip("@")
    outdir = Path(args.output).resolve()
    if args.crawl:
        host = (urllib.parse.urlparse(args.crawl).hostname or "").lower()
        if not host or not (host == domain or host.endswith("." + domain)
                            or any(host == d or host.endswith("." + d) for d in args.also_domain)):
            raise CliError(f"--crawl host {host or args.crawl!r} is not under {domain}; crawl only in-scope sites")
        print(f"[!] --crawl is ACTIVE: about {args.crawl_pages} requests to {host} will appear in the client's logs.")
        if not args.yes and not confirm("Crawl the live site? [y/N] ", "y"):
            print("Aborted; nothing was sent.")
            return 1
    for path in args.emails:
        if not Path(path).is_file():
            raise CliError(f"--emails file not found: {path}")
    key = os.environ.get("HUNTER_API_KEY", "").strip() or None
    print(f"[*] Recon for {domain} -> {outdir} ({'passive + active crawl' if args.crawl else 'passive only'})")
    report = run_recon(domain, outdir, org=args.org, extra_domains=args.also_domain, hunter_key=key,
                       use_wayback=not args.no_wayback, use_pgp=not args.no_pgp,
                       wayback_pages=args.wayback_pages, crawl=args.crawl, crawl_pages=args.crawl_pages,
                       crawl_delay=args.crawl_delay, slu_dir=Path(args.slu_dir) if args.slu_dir else None,
                       log=lambda m: print("[*] " + m), verbose=args.verbose, vprint=print,
                       location=args.location, radius=args.radius, use_wikidata=not args.no_wikidata,
                       wikidata_wait=args.wikidata_wait, manual_emails=args.emails)
    personal = [e for e in report["emails"] if not e["role"]]
    fmt = report["format"]
    print()
    print(f"[+] {len(personal)} personal addresses, {len(report['emails']) - len(personal)} role addresses, "
          f"{len(report['names'])} names")
    if fmt["format"]:
        ex = U.FORMATS[fmt["format"]][0]
        print(f"[+] Address format: {fmt['format']} (e.g. {ex}@{domain}), confidence {fmt['confidence']:.0%} "
              f"- evidence in format.json")
    else:
        print("[!] Address format: not detected - pass --format to 'cloudtempo users'")
    print(f"[+] Top terms: {', '.join(t['term'] for t in report['terms'][:10])}")
    if report.get("local"):
        print(f"[+] Top local terms: {', '.join(t['term'] for t in report['local']['terms'][:12])}")
    gaps = [f"{k}: {v['detail']}" for k, v in report["sources"].items()
            if v["status"] != "ok" and not (k == "crawl" and v["status"] == "skipped")]
    for g in gaps:
        print(f"[!] Gap - {g}")
    print(f"\nNext: edit {outdir / 'terms.txt'}, then 'cloudtempo users -d {domain} --recon {outdir} "
          f"--teams-user you@yourcompany.com'")
    return 0


def cmd_local(args) -> int:
    os.umask(0o077)
    from .local import collect_local, write_local_section
    import datetime as _dt
    outdir = Path(args.recon).resolve()
    outdir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def vlog(m: str) -> None:
        line = f"[{_dt.datetime.now().strftime('%H:%M:%S')}] {m}"
        with open(outdir / "recon.log", "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        if args.verbose:
            print(line)
    if args.radius <= 0:
        raise CliError("--radius must be positive")
    local = collect_local(args.location, args.radius, use_wikidata=not args.no_wikidata,
                          wikidata_wait=args.wikidata_wait, cache_dir=outdir, refresh=args.refresh, vlog=vlog,
                          log=lambda m: print("[*] " + m))
    write_local_section(outdir / "terms.txt", local)
    fd = os.open(outdir / "local-terms.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(local, indent=1) + "\n")
    print(f"[+] Place: {local['place']['label']} ({local['place']['source'] or 'unlocated'})")
    for t in local["terms"][:15]:
        print(f"    {t['term']:<16} {t['category']:<10} {t['detail']}")
    for g in local["gaps"]:
        print(f"[!] Gap - {g}")
    print(f"[+] Local section written to {outdir / 'terms.txt'} - review it, then run 'cloudtempo passwords'")
    return 0


def cmd_users(args) -> int:
    os.umask(0o077)
    outdir = Path(args.output).resolve()
    method = args.method or "teams"
    if args.resume:
        run = EU.UsersRun.load(outdir)
        if run.data.get("status") == "complete" and not args.method:
            print(f"Validation in {outdir} is complete; see valid-users.txt")
            return 0
        domain = run.data["domain"]
    else:
        if (outdir / EU.STATE).exists() and not args.start_fresh:
            raise CliError(f"{outdir} already holds a users run; use --resume or --start-fresh")
        recon_dir = Path(args.recon) if args.recon else (Path("cloudtempo-recon") if Path(
            "cloudtempo-recon/recon.json").exists() else None)
        domain = (args.domain or "").strip().lower()
        if not domain and recon_dir and (recon_dir / "recon.json").exists():
            domain = json.loads((recon_dir / "recon.json").read_text())["domain"]
        if not domain:
            raise CliError("-d/--domain is required (or --recon with a recon.json)")
        extra = []
        if args.extra:
            extra = [ln.strip() for ln in Path(args.extra).read_text().splitlines()
                     if ln.strip() and not ln.startswith("#")]
        try:
            candidates, info = EU.build_candidates(domain, recon_dir, args.format, args.top, extra,
                                                   Path(args.slu_dir) if args.slu_dir else None,
                                                   include_roles=args.include_roles)
        except (EU.UsersError, U.SluError) as exc:
            raise CliError(str(exc)) from None
        counts = ", ".join(f"{v} {k}" for k, v in info["counts"].items())
        print(f"[*] {len(candidates)} candidates for {domain} in format {info['format']} "
              f"({info['format_source']}): {counts}")
        if method != "none" and not args.yes:
            print(f"[*] Validation method: {method} - no passwords are sent")
            if not confirm("Continue? [y/N] ", "y"):
                print("Aborted.")
                return 1
        run = EU.UsersRun.create(outdir, domain, candidates, info)
        print(f"[*] Candidates written to {outdir / 'candidates.txt'}")

    def on_signal(_s, _f):
        run.interrupted = True
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    if method == "none":
        return run.finish("none (validation skipped)")
    if method == "teams":
        token = os.environ.get("CLOUDTEMPO_TEAMS_TOKEN", "").strip()
        try:
            if token:
                client = T.client_from_token(token, args.teams_region)
                print("[*] Using the Teams token from CLOUDTEMPO_TEAMS_TOKEN")
            else:
                if not sys.stdin.isatty() and not args.teams_user:
                    raise CliError("Teams sign-in needs a terminal (or set CLOUDTEMPO_TEAMS_TOKEN)")
                if args.teams_user and args.teams_user.split("@")[-1].lower() == domain:
                    raise CliError("--teams-user must be YOUR account, not an account in the client's tenant")
                client = T.TeamsClient.device_login(args.teams_tenant, args.teams_region,
                                                    say=lambda m: print("[*] " + m))
            print(f"[*] Signed in. Our account: {client.enrollment()}")
        except T.TeamsAuthError as exc:
            raise CliError(f"Teams sign-in failed: {exc}") from None
        return run.run_teams(client, delay=args.delay)
    cfg = dict(DEFAULTS, validate_delay=1.0)
    if args.direct:
        cfg.update(direct=True, proxy=None)
    elif args.proxy:
        cfg["proxy"] = args.proxy
    path = shutil.which(args.trevorspray_path)
    if not path:
        raise CliError(f"trevorspray not found ({args.trevorspray_path})")
    cfg["trevorspray_path"] = path
    if cfg.get("proxy") and not cfg.get("direct"):
        print(f"[*] Proxy check: {check_proxy(cfg['proxy'])}")
    return run.run_trevorspray(method, cfg)


def cmd_passwords(args) -> int:
    import datetime as _dt
    os.umask(0o077)
    recon_dir = Path(args.recon)
    rdomain, rorg = recon_defaults(recon_dir)
    domain = (args.domain or rdomain).strip().lower()
    org = args.org if args.org is not None else rorg
    if not domain:
        raise CliError("-d/--domain is required (no recon.json found)")
    terms_path = Path(args.terms) if args.terms else recon_dir / "terms.txt"
    company, local_all = read_term_sections(terms_path) if terms_path.exists() else ([], [])
    terms, local_terms = company[:args.terms_top], local_all[:args.local_top]
    if not terms_path.exists():
        print(f"[!] {terms_path} not found; using only the domain/org name")
    out = Path(args.output)
    if out.exists() and not args.force:
        raise CliError(f"{out} exists; pass --force to overwrite")
    if args.count < 1:
        raise CliError("--count must be at least 1")
    year = args.year or _dt.date.today().year
    pws, bases = build_passwords(domain, org, terms, args.count, year, args.min_length,
                                 policy=not args.no_policy, leet=not args.no_leet,
                                 wordlist_dir=args.wordlist_dir, local_terms=local_terms)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("".join(p + "\n" for p in pws))
    print(f"[*] Company terms used ({len(terms)}): {', '.join(terms) or '-'}")
    if local_terms:
        print(f"[*] Local terms used ({len(local_terms)}): {', '.join(local_terms)}")
    print(f"[*] Base words: {', '.join(bases)}")
    rule = "" if args.no_policy else f", {args.min_length}+ chars with 3 of 4 character classes"
    print(f"[+] {len(pws)} passwords -> {out} (most likely first{rule})")
    print("    First 10: " + ", ".join(pws[:10]))
    groups = -(-len(pws) // max(1, args.limit))
    print(f"[*] At {args.limit} per {args.wait:g} min this list takes about "
          f"{fmt_duration(max(0, groups - 1) * args.wait * 60)} of waiting plus spray time. "
          f"Review and trim it before 'cloudtempo run'.")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version"):
        argv.insert(0, "run")  # AuthTempo-style: cloudtempo -u ... works too
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return cmd_run(args)
        if args.command == "status":
            return cmd_status(args)
        if args.command == "list":
            return cmd_list(args)
        if args.command == "pause":
            return cmd_flag(args, PAUSE_FILE, True)
        if args.command == "unpause":
            return cmd_flag(args, PAUSE_FILE, False)
        if args.command == "stop":
            return cmd_flag(args, STOP_FILE, True)
        if args.command == "report":
            return cmd_report(args)
        if args.command == "combine":
            return cmd_combine(args)
        if args.command == "recon":
            return cmd_recon(args)
        if args.command == "users":
            return cmd_users(args)
        if args.command == "passwords":
            return cmd_passwords(args)
        if args.command == "local":
            return cmd_local(args)
        parser.print_help()
        return 1
    except CliError as exc:
        print(f"cloudtempo: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 1
