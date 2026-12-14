"""Where sprays live on this machine, and which are running (``cloudtempo list``).

Every ``cloudtempo run`` records its output folder in
``~/.local/state/cloudtempo/runs.json``.  ``list`` reads that file and also scans
the home folder, so runs from before the registry existed are found too.  A run
is "running" while a CloudTempo process holds the lock on its output folder.
"""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from .ledger import atomic_write_json, default_state_dir
from .reports import load_events, summary
from .state import STATE_FILE, RunState, StateError, control_flags

SKIP_DIRS = {"node_modules", "__pycache__", "site-packages", "proc", "sys", "dev", "snap"}


def registry_path() -> Path:
    return default_state_dir() / "runs.json"


def register(outdir: Path, tenant: str, engagement: str, dry_run: bool, now: float) -> None:
    path = registry_path()
    try:
        runs = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    except (OSError, ValueError):
        runs = []
    key = str(Path(outdir).resolve())
    runs = [r for r in runs if r.get("path") != key]
    runs.append({"path": key, "tenant": tenant, "engagement": engagement, "dry_run": dry_run, "registered": now})
    atomic_write_json(path, runs[-500:])


def registered_paths() -> List[str]:
    path = registry_path()
    try:
        return [r["path"] for r in json.loads(path.read_text(encoding="utf-8")) if r.get("path")]
    except (OSError, ValueError, TypeError, KeyError):
        return []


def scan(root: Path, max_depth: int = 4) -> List[str]:
    """Folders under ``root`` (not hidden ones) that contain a CloudTempo state file."""
    found = []
    root = Path(root)
    base = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).parts) - base
        if STATE_FILE in filenames:
            found.append(str(Path(dirpath).resolve()))
        if depth >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS]
    return found


def is_running(outdir: Path) -> bool:
    lock = Path(outdir) / ".lock"
    if not lock.exists():
        return False
    try:
        fd = os.open(lock, os.O_RDONLY)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True            # someone holds it: a CloudTempo process is using this folder
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def current_progress(state: RunState) -> Optional[Dict[str, int]]:
    """The password being sprayed (or next up) and how many of its users are done."""
    idx = state.next_password_index()
    if idx is None:
        return None
    done = sum(1 for pairs in state.data["pairs"].values() if str(idx) in pairs)
    from .classify import RETRYABLE
    remaining = len(state.eligible(idx, RETRYABLE))
    return {"position": state.position(idx), "total": state.progress_counts()[1],
            "users_done": done, "users_total": done + remaining,
            "started": state.data["password_progress"][idx]["status"] == "in_progress"}


def describe(outdir: Path, events: int = 0) -> Dict:
    """``status --json`` content for one output folder."""
    state = RunState.load(Path(outdir))
    d = state.data
    s = summary(d)
    s["path"] = str(state.dir)
    s["running"] = is_running(state.dir)
    s["control"] = control_flags(state.dir)
    s["waiting_until"] = d.get("waiting_until")
    s["waiting_reason"] = d.get("waiting_reason", "")
    s["current"] = current_progress(state)
    s["users_left"] = sum(1 for u in state.spray_users() if not state.is_excluded(u))
    s["findings"] = [{k: f[k] for k in ("user", "code", "detail", "ts")} for f in d["findings"]]
    s["lockouts"] = d["lockouts"]
    if events:
        s["events"] = load_events(state.dir)[-events:]
    return s


def list_runs(scan_home: bool = True) -> List[Dict]:
    paths = list(dict.fromkeys(registered_paths() + (scan(Path.home()) if scan_home else [])))
    out = []
    for p in paths:
        if not (Path(p) / STATE_FILE).exists():
            continue
        try:
            out.append(describe(Path(p)))
        except StateError:
            continue
    out.sort(key=lambda r: (not r["running"], -(r.get("updated") or 0)))
    return out
