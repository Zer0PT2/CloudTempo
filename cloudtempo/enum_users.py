"""``cloudtempo users``: build username candidates and confirm which exist.

Candidate order (most to least trustworthy):
  1. personal addresses found verbatim by ``cloudtempo recon``
  2. addresses built from names recon found (pattern-derived)
  3. the operator's own list (``--extra``)
  4. the top N statistically-likely usernames in the detected format

Validation methods (no password is sent for any of them):
  teams         built-in Teams external search with our own work account (default)
  onedrive      trevorspray OneDrive enumeration (via the configured proxy)
  seamless_sso  trevorspray GetCredentialType enumeration
  none          stop validating; keep what has been confirmed

When Teams cannot be used reliably (canary check fails, exposed addresses are
not found, sustained throttling, token problems) progress is saved and the
command exits with code 2 so the operator can choose how to continue.
"""

from __future__ import annotations

import csv
import io
import json
import os
import secrets
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import teams as T
from . import usernames as U
from .classify import parse_enum_line, strip_ansi
from .engine import TIMEOUT, ToolProcess
from .runner import build_enum_command
from .state import append_private

STATE = "users.state.json"
EXIT_DONE, EXIT_ERROR, EXIT_DECIDE = 0, 1, 2
SEED_MIN = 3
MAX_THROTTLES = 3
MAX_ERRORS = 5


class UsersError(RuntimeError):
    pass


def _write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def _load_json(path: Path) -> Dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------- candidates
def build_candidates(domain: str, recon_dir: Optional[Path], fmt: Optional[str], top: int,
                     extra: List[str], slu_dir: Optional[Path] = None, include_roles: bool = False,
                     http=None) -> Tuple[List[Dict], Dict]:
    domain = domain.lower()
    out: List[Dict] = []
    seen = set()
    info = {"format": fmt, "format_source": "operator" if fmt else "", "counts": {}}

    def add(email: str, source: str) -> None:
        email = email.strip().lower()
        if "@" not in email:
            email = f"{email}@{domain}"
        if email and email not in seen:
            seen.add(email)
            out.append({"email": email, "source": source})
            info["counts"][source] = info["counts"].get(source, 0) + 1

    recon = {}
    if recon_dir:
        path = Path(recon_dir) / "recon.json"
        if not path.exists():
            raise UsersError(f"{path} not found; run 'cloudtempo recon' first or omit --recon")
        recon = _load_json(path)
        if not fmt and recon.get("format", {}).get("format"):
            fmt = recon["format"]["format"]
            info.update(format=fmt, format_source=f"recon (confidence {recon['format'].get('confidence')})")
    if not fmt:
        raise UsersError("the address format is unknown. Check recon's format.json and pass --format, "
                         f"one of: {', '.join(U.FORMATS)}")
    if fmt not in U.FORMATS:
        raise UsersError(f"unknown --format {fmt!r}; choose from {', '.join(U.FORMATS)}")

    for e in recon.get("emails", []):
        if (include_roles or not e.get("role")) and e["email"].endswith("@" + domain):
            add(e["email"], "scraped")
    for n in recon.get("names", []):
        addr = U.build_address(n.get("first", ""), n.get("last", ""), fmt, domain)
        if addr:
            add(addr, "name-derived")
    for x in extra:
        add(x, "operator-list")
    kwargs = {"http": http} if http else {}
    for local in U.format_candidates(fmt, top, slu_dir, **kwargs):
        add(f"{local}@{domain}", "likely-username")
    return out, info


# ---------------------------------------------------------------------------- session
class UsersRun:
    def __init__(self, outdir: Path, data: Dict, say: Callable[[str], None] = print):
        self.dir = Path(outdir)
        self.data = data
        self.say = say
        self.interrupted = False

    @classmethod
    def create(cls, outdir: Path, domain: str, candidates: List[Dict], info: Dict, say=print) -> "UsersRun":
        outdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(outdir, 0o700)
        data = {"tool": "cloudtempo-users", "domain": domain, "candidates": candidates, "info": info,
                "results": {}, "status": "new", "decision": "", "created": time.time()}
        run = cls(outdir, data, say)
        _write(outdir / "candidates.txt", "".join(c["email"] + "\n" for c in candidates))
        run.save()
        return run

    @classmethod
    def load(cls, outdir: Path, say=print) -> "UsersRun":
        path = Path(outdir) / STATE
        if not path.exists():
            raise UsersError(f"no users run in {outdir}")
        data = _load_json(path)
        if data.get("tool") != "cloudtempo-users":
            raise UsersError(f"{path} is not a CloudTempo users state file")
        return cls(Path(outdir), data, say)

    def save(self) -> None:
        from .ledger import atomic_write_json
        self.data["updated"] = time.time()
        atomic_write_json(self.dir / STATE, self.data)

    @property
    def results(self) -> Dict[str, Dict]:
        return self.data["results"]

    def pending(self) -> List[Dict]:
        return [c for c in self.data["candidates"] if c["email"] not in self.results]

    def record(self, email: str, status: str, method: str, display: str = "", detail: str = "") -> None:
        self.results[email] = {"status": status, "method": method, "display": display, "detail": detail,
                               "ts": time.time()}
        if status in T.VALID_STATUSES:
            append_private(self.dir / "found.log", f"{email}\t{status}\t{display}")

    # -------------------------------------------------------------- outputs
    def write_outputs(self) -> Dict[str, int]:
        valid, notfound, unchecked = [], [], []
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["email", "source", "status", "display_name", "method", "detail"])
        for c in self.data["candidates"]:
            r = self.results.get(c["email"])
            if r is None:
                unchecked.append(c["email"])
                w.writerow([c["email"], c["source"], "unchecked", "", "", ""])
                continue
            (valid if r["status"] in T.VALID_STATUSES else notfound).append(c["email"])
            w.writerow([c["email"], c["source"], r["status"], r.get("display", ""), r["method"], r.get("detail", "")])
        _write(self.dir / "users.csv", buf.getvalue())
        _write(self.dir / "valid-users.txt", "".join(e + "\n" for e in valid))
        _write(self.dir / "not-found.txt", "".join(e + "\n" for e in notfound))
        _write(self.dir / "unchecked.txt", "".join(e + "\n" for e in unchecked))
        return {"valid": len(valid), "not_found": len(notfound), "unchecked": len(unchecked)}

    def decide(self, reason: str) -> int:
        self.data["status"] = "needs_decision"
        self.data["decision"] = reason
        self.save()
        counts = self.write_outputs()
        d = self.dir
        self.say("")
        self.say(f"[?] User validation stopped: {reason}")
        self.say(f"    Progress saved: {counts['valid']} valid, {counts['not_found']} not found, "
                 f"{counts['unchecked']} unchecked. Choose how to continue:")
        self.say(f"      cloudtempo users -o {d} --resume                        # retry Teams (e.g. later / new token)")
        self.say(f"      cloudtempo users -o {d} --resume --method onedrive      # OneDrive via trevorspray; "
                 "no sign-in logs, misses users without OneDrive")
        self.say(f"      cloudtempo users -o {d} --resume --method seamless_sso  # GetCredentialType; "
                 "throttles and lies after heavy use")
        self.say(f"      cloudtempo users -o {d} --resume --method none          # stop; use valid-users.txt as is")
        return EXIT_DECIDE

    def finish(self, method: str) -> int:
        self.data["status"] = "complete"
        self.data["decision"] = ""
        self.save()
        counts = self.write_outputs()
        self.say(f"[+] Validation done ({method}): {counts['valid']} valid, {counts['not_found']} not found, "
                 f"{counts['unchecked']} unchecked")
        if counts["unchecked"]:
            self.say(f"[!] {counts['unchecked']} candidates were not validated (unchecked.txt). Spraying them sends "
                     "password attempts to addresses that may not exist; prefer validating them first.")
        if counts["valid"]:
            self.say(f"[+] Review {self.dir / 'users.csv'}, then spray with: cloudtempo run -u "
                     f"{self.dir / 'valid-users.txt'} -p passwords.txt -d {self.data['domain']}")
        else:
            self.say("[!] valid-users.txt is empty: no users have been confirmed yet.")
        return EXIT_DONE

    # -------------------------------------------------------------- teams
    def run_teams(self, client: T.TeamsClient, delay: float = 0.3, sleep=time.sleep) -> int:
        self.data["status"] = "running"
        self.data["method"] = "teams"
        domain = self.data["domain"]
        checks = self.data.setdefault("checks", {})

        def lookup(email: str) -> Optional[T.Lookup]:
            """Lookup with throttle handling; None means 'stop and ask' was triggered."""
            throttles = 0
            while True:
                r = client.lookup(email)
                if r.status != T.THROTTLED:
                    return r
                throttles += 1
                if throttles >= MAX_THROTTLES:
                    return None
                wait = min(max(r.retry_after, 5.0), 120.0) * throttles
                self.say(f"[!] Teams throttled ({r.detail}); waiting {wait:.0f}s")
                sleep(wait)

        # 1. Canary: a random address that cannot exist must come back "not found".
        if not checks.get("canary"):
            canary = f"ct{secrets.token_hex(4)}.zq{secrets.token_hex(3)}@{domain}"
            r = lookup(canary)
            if r is None:
                return self.decide("Teams kept throttling during the canary check")
            if r.status in (T.UNAUTHORIZED, T.ERROR):
                return self.decide(f"Teams lookups are failing ({r.status}: {r.detail})")
            if r.status != T.NOT_FOUND:
                return self.decide(f"a made-up address ({canary}) came back as '{r.status}', so Teams results "
                                   "for this tenant are unreliable")
            checks["canary"] = True
            self.say("[*] Canary check passed: made-up address reported as not found")
            self.save()

        pending = self.pending()
        total = len(self.data["candidates"])
        self.say(f"[*] Checking {len(pending)} of {total} candidates via Teams "
                 f"(~{len(pending) * (delay + 0.4) / 60:.0f} min)")
        errors = 0
        n = 0
        for c in pending:
            if self.interrupted:
                self.save()
                self.write_outputs()
                self.say(f"[!] Interrupted; resume with: cloudtempo users -o {self.dir} --resume")
                return EXIT_DECIDE
            if n:
                sleep(delay)
            n += 1
            r = lookup(c["email"])
            if r is None:
                return self.decide("Teams is throttling sustained lookups")
            if r.status == T.UNAUTHORIZED:
                return self.decide("the Teams token expired and could not be refreshed (sign in again)")
            if r.status == T.ERROR:
                errors += 1
                if errors >= MAX_ERRORS:
                    return self.decide(f"{errors} Teams errors in a row (last: {r.detail})")
                continue
            errors = 0
            self.record(c["email"], r.status, "teams", r.display, r.detail)
            if r.status in T.VALID_STATUSES:
                self.say(f"[+] {c['email']}  {r.display or r.detail}  ({c['source']})")
            # 2. Exposed addresses should mostly exist; if none of the first few do, stop and ask.
            if not checks.get("seeds"):
                seeds = [x for x in self.data["candidates"] if x["source"] == "scraped"]
                checked = [x for x in seeds if x["email"] in self.results]
                if len(checked) >= min(SEED_MIN, len(seeds)) and seeds:
                    found = [x for x in checked if self.results[x["email"]]["status"] in T.VALID_STATUSES]
                    if not found and len(checked) >= SEED_MIN:
                        return self.decide(f"none of the first {len(checked)} publicly exposed addresses were "
                                           "found via Teams (stale addresses, or Teams search does not work "
                                           "against this tenant)")
                    checks["seeds"] = True
            if n % 25 == 0:
                self.save()
            if n % 100 == 0:
                done = len(self.results)
                valid = sum(1 for v in self.results.values() if v["status"] in T.VALID_STATUSES)
                self.say(f"[*] {done}/{total} checked, {valid} valid")
        return self.finish("teams")

    # -------------------------------------------------------------- trevorspray methods
    def run_trevorspray(self, method: str, cfg: Dict, silence_timeout: float = 180.0) -> int:
        self.data["status"] = "running"
        self.data["method"] = method
        pending = self.pending()
        if not pending:
            return self.finish(method)
        emails = [c["email"] for c in pending]
        work = self.dir / ".work"
        work.mkdir(mode=0o700, exist_ok=True)
        ufile = work / "enum-users.txt"
        ufile.unlink(missing_ok=True)
        for e in emails:
            append_private(ufile, e)
        base = [cfg["trevorspray_path"]]
        cmd = build_enum_command(cfg, base, self.data["domain"], str(ufile))
        self.say(f"[*] Checking {len(emails)} candidates with trevorspray ({method})")
        users = set(emails)
        proc = ToolProcess(cmd, {"TREVOR_userenum_method": method})
        stopped = ""
        n = 0
        try:
            while True:
                line = proc.next_line(timeout=0.5)
                if line is None:
                    break
                if line is TIMEOUT:
                    if self.interrupted:
                        stopped = "interrupted"
                        break
                    if proc.silent_for() > silence_timeout:
                        stopped = f"trevorspray silent for {silence_timeout:g}s"
                        break
                    continue
                append_private(self.dir / "users.log", strip_ansi(line).strip())
                p = parse_enum_line(line, users)
                if p:
                    status = T.EXISTS if p.outcome == "confirmed" else T.NOT_FOUND
                    self.record(p.user, status, method, "", p.detail)
                    n += 1
                    if status == T.EXISTS:
                        self.say(f"[+] {p.user}  ({method})")
                    if n % 50 == 0:
                        self.save()
        finally:
            if proc.running():
                proc.stop()
            proc.drain()
            proc.wait(timeout=5)
            ufile.unlink(missing_ok=True)
        if stopped:
            return self.decide(f"{method} enumeration stopped: {stopped}")
        if self.pending():
            return self.decide(f"{method} enumeration reported {n}/{len(emails)} users; see users.log")
        return self.finish(method)
