"""Per-tenant safety ledger shared by every run on this host.

Lives outside the output directory (``~/.local/state/cloudtempo/tenants``) so
that starting a new output folder, or a second operator on the same Linode,
cannot reset the pacing history or hide earlier lockouts.  Usernames are
stored as salted SHA-256 keys, never in plaintext.

It also holds an exclusive lock per tenant, so two sprays against the same
tenant cannot run concurrently from this host.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

RETENTION_SECONDS = 14 * 86400


def default_state_dir() -> Path:
    env = os.environ.get("CLOUDTEMPO_STATE_DIR")
    if env:
        return Path(env)
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base / "cloudtempo"


class TenantBusy(RuntimeError):
    pass


def atomic_write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class TenantLedger:
    def __init__(self, tenant: str, dry_run: bool = False, state_dir: Optional[Path] = None):
        self.tenant = tenant.lower()
        root = (state_dir or default_state_dir()) / ("dry-run" if dry_run else "tenants")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        key = hashlib.sha256(("cloudtempo-tenant\0" + self.tenant).encode()).hexdigest()[:24]
        self.path = root / f"{key}.json"
        self.lock_path = root / f"{key}.lock"
        self._lock_fh = None
        self.data: Dict = {"schema": 1, "attempts": {}, "lockouts": {}}
        if self.path.exists():
            with open(self.path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict) and loaded.get("schema") == 1:
                self.data = loaded
                self.data.setdefault("attempts", {})
                self.data.setdefault("lockouts", {})

    # -- locking ------------------------------------------------------------
    def acquire(self, owner: str) -> None:
        fh = open(self.lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.seek(0)
            holder = fh.read().strip() or "another process"
            fh.close()
            raise TenantBusy(f"another CloudTempo run is already spraying this tenant ({holder})")
        fh.seek(0)
        fh.truncate()
        fh.write(owner)
        fh.flush()
        self._lock_fh = fh

    def release(self) -> None:
        if self._lock_fh is not None:
            try:
                self._lock_fh.seek(0)
                self._lock_fh.truncate()
                fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_fh.close()
                self._lock_fh = None

    # -- data ---------------------------------------------------------------
    def _key(self, user: str) -> str:
        return hashlib.sha256((self.tenant + "\0" + user.lower()).encode()).hexdigest()[:32]

    def record_attempt(self, user: str, ts: float) -> None:
        self.data["attempts"].setdefault(self._key(user), []).append(round(ts, 3))

    def attempts(self, user: str) -> List[float]:
        return list(self.data["attempts"].get(self._key(user), []))

    def ready_at(self, user: str, limit: int, window_seconds: float, now: float) -> float:
        """Earliest time ``user`` may receive another attempt without exceeding
        ``limit`` attempts inside any ``window_seconds`` sliding window."""
        recent = sorted(t for t in self.attempts(user) if t > now - window_seconds)
        if len(recent) < limit:
            return now
        # The (len - limit + 1)th oldest recent attempt must age out first.
        return recent[len(recent) - limit] + window_seconds

    def record_lockout(self, user: str, ts: float) -> bool:
        """Record a lockout; returns True if this user was not already known."""
        key = self._key(user)
        if key in self.data["lockouts"]:
            return False
        self.data["lockouts"][key] = round(ts, 3)
        return True

    def lockout_count(self) -> int:
        return len(self.data["lockouts"])

    def prune(self, now: float) -> None:
        cutoff = now - RETENTION_SECONDS
        attempts = self.data["attempts"]
        for key in list(attempts):
            kept = [t for t in attempts[key] if t >= cutoff]
            if kept:
                attempts[key] = kept
            else:
                del attempts[key]

    def save(self) -> None:
        atomic_write_json(self.path, self.data)
