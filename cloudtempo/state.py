"""Run state, findings files, and the event log for one output directory.

Everything a teammate (or the future web app) needs to see what a spray is
doing lives here: ``cloudtempo.state.json`` (atomic snapshot) and
``events.jsonl`` (append-only timeline).  All files are created 0600 inside a
0700 directory because they contain plaintext credentials.
"""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from .ledger import atomic_write_json

SCHEMA = 1
STATE_FILE = "cloudtempo.state.json"
EVENTS_FILE = "events.jsonl"
LOG_FILE = "cloudtempo.log"
STOP_FILE = "STOP"
PAUSE_FILE = "PAUSE"

ARTIFACTS = [
    STATE_FILE, EVENTS_FILE, LOG_FILE, "creds.txt", "locked-out.txt", "invalid-users.txt",
    "review.txt", "unconfirmed-users.txt", "results.json", "results.csv", "timeline.html",
]


class StateError(RuntimeError):
    pass


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def append_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(text if text.endswith("\n") else text + "\n")


class RunState:
    def __init__(self, outdir: Path, data: Dict):
        self.dir = Path(outdir)
        self.data = data
        self._dir_lock = None

    # -- construction -------------------------------------------------------
    @classmethod
    def path_for(cls, outdir: Path) -> Path:
        return Path(outdir) / STATE_FILE

    @classmethod
    def exists(cls, outdir: Path) -> bool:
        return cls.path_for(outdir).exists()

    @classmethod
    def create(cls, outdir: Path, *, config: Dict, tenant: str, users: List[str],
               passwords: List[str], now: float, user_domain: str = "") -> "RunState":
        ensure_private_dir(Path(outdir))
        data = {
            "schema": SCHEMA,
            "tool": "cloudtempo",
            "created": now,
            "updated": now,
            "status": "new",
            "pause_reason": "",
            "pause_detail": "",
            "config": config,
            "tenant": tenant,
            "user_domain": user_domain,
            "users": users,
            "passwords": passwords,
            "validation": None,
            "group": {"used": 0, "next_at": None},
            "password_progress": [{"status": "pending", "started": None, "finished": None} for _ in passwords],
            "pairs": {},
            "excluded": {},
            "counters": {"attempts": 0, "valid": 0, "locked": 0, "review": 0, "invalid": 0,
                         "uncertain": 0, "skipped_prior": 0, "throttled": 0, "ip_blocked": 0},
            "findings": [],
            "lockouts": [],
            "runs": [],
        }
        return cls(Path(outdir), data)

    @classmethod
    def load(cls, outdir: Path) -> "RunState":
        path = cls.path_for(outdir)
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            raise StateError(f"no CloudTempo state in {outdir}") from None
        except (OSError, json.JSONDecodeError) as exc:
            raise StateError(f"cannot read {path}: {exc}") from None
        if not isinstance(data, dict) or data.get("tool") != "cloudtempo" or data.get("schema") != SCHEMA:
            raise StateError(f"{path} is not a compatible CloudTempo state file")
        if len(data.get("password_progress", [])) != len(data.get("passwords", [])):
            raise StateError(f"{path} is inconsistent (password progress)")
        data.setdefault("counters", {}).setdefault("ip_blocked", 0)   # older runs lack it
        return cls(Path(outdir), data)

    # -- locking ------------------------------------------------------------
    def lock_dir(self) -> None:
        ensure_private_dir(self.dir)
        fh = open(self.dir / ".lock", "a+")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            raise StateError(f"another CloudTempo process is using {self.dir}") from None
        self._dir_lock = fh

    def unlock_dir(self) -> None:
        if self._dir_lock:
            fcntl.flock(self._dir_lock.fileno(), fcntl.LOCK_UN)
            self._dir_lock.close()
            self._dir_lock = None

    # -- persistence --------------------------------------------------------
    def save(self, now: Optional[float] = None) -> None:
        if now is not None:
            self.data["updated"] = now
        atomic_write_json(self.path_for(self.dir), self.data)

    def event(self, now: float, kind: str, message: str, **fields) -> None:
        rec = {"ts": round(now, 3), "type": kind, "message": message}
        rec.update(fields)
        append_private(self.dir / EVENTS_FILE, json.dumps(rec, sort_keys=True))

    def log(self, text: str) -> None:
        append_private(self.dir / LOG_FILE, text)

    def append(self, name: str, line: str) -> None:
        append_private(self.dir / name, line)

    # -- queries ------------------------------------------------------------
    @property
    def users(self) -> List[str]:
        return self.data["users"]

    @property
    def passwords(self) -> List[str]:
        return self.data["passwords"]

    def pair(self, user: str, idx: int) -> Optional[Dict]:
        return self.data["pairs"].get(user, {}).get(str(idx))

    def set_pair(self, user: str, idx: int, record: Dict) -> None:
        self.data["pairs"].setdefault(user, {})[str(idx)] = record

    def is_excluded(self, user: str) -> bool:
        return user in self.data["excluded"]

    def exclude(self, user: str, reason: str, detail: str, now: float) -> None:
        if user not in self.data["excluded"]:
            self.data["excluded"][user] = {"reason": reason, "detail": detail, "ts": now}

    def spray_users(self) -> List[str]:
        v = self.data.get("validation")
        if v and v.get("complete"):
            confirmed = set(v.get("confirmed", []))
            return [u for u in self.users if u in confirmed]
        return list(self.users)

    def eligible(self, idx: int, retryable) -> List[str]:
        out = []
        for user in self.spray_users():
            if self.is_excluded(user):
                continue
            rec = self.pair(user, idx)
            if rec is None or rec.get("status") in retryable:
                out.append(user)
        return out

    # -- password order ------------------------------------------------------
    # Password slots (indices into ``passwords``) never move, so every recorded
    # attempt keeps pointing at the right password.  ``order`` is the spray order;
    # passwords removed by ``replace_passwords`` are marked "dropped" and leave it.
    def order(self) -> List[int]:
        order = self.data.get("order")
        return list(order) if order is not None else list(range(len(self.passwords)))

    def next_password_index(self) -> Optional[int]:
        progress = self.data["password_progress"]
        for i in self.order():
            if progress[i]["status"] not in ("done", "dropped"):
                return i
        return None

    def position(self, idx: int) -> int:
        order = self.order()
        return order.index(idx) + 1 if idx in order else idx + 1

    def progress_counts(self) -> tuple:
        """(done, total) over the passwords still in the list."""
        progress = self.data["password_progress"]
        order = self.order()
        return sum(1 for i in order if progress[i]["status"] == "done"), len(order)

    def replace_passwords(self, new_list: List[str], now: float) -> Dict[str, int]:
        """Use ``new_list`` (in its order) for everything not yet sprayed.

        Exact-text matches keep their slot: finished passwords stay finished, a
        partly sprayed one continues with the users who have not had it.  New
        passwords get new slots.  Old passwords missing from the list are
        dropped (their past attempts stay in the record)."""
        passwords = self.data["passwords"]
        progress = self.data["password_progress"]
        slot = {pw: i for i, pw in enumerate(passwords)}
        order: List[int] = []
        stats = {"kept_done": 0, "kept_partial": 0, "kept_pending": 0, "added": 0, "dropped": 0}
        for pw in new_list:
            if pw in slot:
                i = slot[pw]
                st = progress[i]["status"]
                if st == "dropped":
                    progress[i]["status"] = "in_progress" if progress[i].get("started") else "pending"
                    st = progress[i]["status"]
                stats["kept_done" if st == "done" else "kept_partial" if st == "in_progress" else "kept_pending"] += 1
            else:
                passwords.append(pw)
                progress.append({"status": "pending", "started": None, "finished": None})
                i = len(passwords) - 1
                slot[pw] = i
                stats["added"] += 1
            order.append(i)
        keep = set(order)
        for i, p in enumerate(progress):
            if i not in keep and p["status"] != "done" and p["status"] != "dropped":
                p["status"] = "dropped"
                p["dropped"] = now
                stats["dropped"] += 1
        self.data["order"] = order
        self.data.setdefault("list_changes", []).append(dict(stats, ts=now, total=len(order)))
        return stats


    def user_domain(self) -> str:
        """The domain added to bare usernames.  Runs saved before it was recorded: the
        tenant for Microsoft 365; for Okta, the one domain every saved user has (if any)."""
        if "user_domain" in self.data:
            return self.data["user_domain"]
        if self.data["config"].get("target") != "okta":
            return self.data["tenant"]
        domains = {u.split("@", 1)[1] if "@" in u else "" for u in self.users}
        return domains.pop() if len(domains) == 1 else ""

    def replace_users(self, new_list: List[str], now: float) -> Dict[str, int]:
        """Spray ``new_list`` from now on.  New users only get the passwords not yet
        finished.  Removed users keep their past attempts in the record.  Users already
        excluded (valid, locked, ...) stay excluded if they are listed again."""
        old = set(self.users)
        new = set(new_list)
        stats = {"kept": len(old & new), "added": len(new - old), "removed": len(old - new),
                 "excluded": sum(1 for u in new_list if self.is_excluded(u))}
        self.data["users"] = list(new_list)
        v = self.data.get("validation")
        if v and v.get("complete") and stats["added"]:
            v["complete"] = False          # validate the new users before spraying them
        self.data.setdefault("user_changes", []).append(dict(stats, ts=now, total=len(new_list)))
        return stats


def control_flags(outdir: Path) -> Dict[str, bool]:
    return {"stop": (Path(outdir) / STOP_FILE).exists(), "pause": (Path(outdir) / PAUSE_FILE).exists()}
