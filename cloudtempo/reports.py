"""results.json, results.csv and a self-contained timeline.html.

These contain plaintext credentials; they are written 0600 and should be
handled as engagement evidence.
"""

from __future__ import annotations

import csv
import html
import io
import json
import os
from pathlib import Path
from typing import Dict, List, Tuple

from .ledger import atomic_write_json
from .schedule import fmt_ts


def _cell(ts) -> str:
    """A table cell time: UTC, the column header says so."""
    return fmt_ts(ts, label=False)


def write_private_text(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    os.replace(tmp, path)


def load_events(outdir: Path) -> List[Dict]:
    path = Path(outdir) / "events.jsonl"
    events = []
    if path.exists():
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    return events


def pair_rows(data: Dict) -> List[Dict]:
    rows = []
    passwords = data["passwords"]
    for user, pairs in data["pairs"].items():
        for idx, rec in pairs.items():
            i = int(idx)
            rows.append({
                "user": user, "password_number": i + 1, "password": passwords[i],
                "status": rec.get("status", ""), "code": rec.get("code", ""),
                "detail": rec.get("detail", ""), "time": _cell(rec.get("ts")),
                "_ts": rec.get("ts") or 0,
            })
    rows.sort(key=lambda r: (r["_ts"], r["user"]))
    return rows


def summary(data: Dict) -> Dict:
    prog = data["password_progress"]
    order = data.get("order") or list(range(len(data["passwords"])))
    cfg = data["config"]
    return {
        "tenant": data["tenant"],
        "target": cfg.get("target", "msol"),
        "engagement": cfg.get("engagement", ""),
        "status": data["status"],
        "pause_reason": data.get("pause_reason", ""),
        "pause_detail": data.get("pause_detail", ""),
        "dry_run": bool(cfg.get("dry_run")),
        "users": len(data["users"]),
        "passwords": len(order),
        "passwords_done": sum(1 for i in order if prog[i]["status"] == "done"),
        "pace": {"limit": cfg["limit"], "wait_minutes": cfg["wait"], "delay_seconds": cfg["delay"],
                 "jitter_seconds": cfg.get("jitter", 0), "max_lockouts": cfg.get("max_lockouts", 4),
                 "user_budget": cfg.get("user_budget", 0), "budget_window_hours": cfg.get("budget_window", 24),
                 "lockout_threshold": cfg.get("lockout_threshold", 0)},
        "window": cfg.get("window"),
        "counters": data["counters"],
        "created": data["created"],
        "updated": data["updated"],
    }


def write_reports(state) -> None:
    data = state.data
    outdir = state.dir
    rows = pair_rows(data)
    report = {
        "summary": summary(data),
        "findings": data["findings"],
        "lockouts": data["lockouts"],
        "excluded": data["excluded"],
        "validation": data.get("validation"),
        "pairs": [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows],
    }
    atomic_write_json(outdir / "results.json", report)

    buf = io.StringIO()
    fields = ["time_utc", "user", "password_number", "password", "status", "code", "detail"]
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(dict(r, time_utc=r["time"]))
    write_private_text(outdir / "results.csv", buf.getvalue())
    write_private_text(outdir / "timeline.html", render_html(data, load_events(outdir)))


STYLE = """
body{font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:24px;color:#1d2330;background:#f7f8fa}
h1{font-size:20px} h2{font-size:16px;margin-top:28px} h2,h3{scroll-margin-top:12px} h3{font-size:14px}
h2 .top{font-size:11px;font-weight:normal;margin-left:8px;color:#5b6475}
.tiles{display:flex;flex-wrap:wrap;gap:10px} .tile{background:#fff;border:1px solid #dde1e8;border-radius:6px;padding:10px 14px;min-width:110px;color:inherit;text-decoration:none}
a.tile:hover{border-color:#3b6fd8} a.tile .k{text-decoration:underline dotted}
.k{font-size:11px;color:#5b6475;text-transform:uppercase} .v{font-size:18px;font-weight:600}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px} th,td{border:1px solid #dde1e8;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#eef1f5} .warn{background:#fff4e5;border:1px solid #f0b46c;padding:8px 12px;border-radius:6px}
.muted{color:#5b6475;font-size:12px} :target{outline:2px solid #3b6fd8;outline-offset:4px}
"""


def _table(headers, rows) -> str:
    e = html.escape
    head = "".join(f"<th>{e(str(h))}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{v.html if isinstance(v, _Raw) else e(str(v))}</td>" for v in r)
                   + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body or '<tr><td colspan=99>None</td></tr>'}</tbody></table>"


class _Raw:
    """Pre-escaped HTML for a table cell."""

    def __init__(self, html_text: str):
        self.html = html_text


def _tiles(stats) -> str:
    """stats: (label, value, anchor or "") -> tiles; a tile with an anchor links to its section."""
    e = html.escape
    out = []
    for k, v, anchor in stats:
        inner = f"<div class=k>{e(k)}</div><div class=v>{e(str(v))}</div>"
        out.append(f'<a class=tile href="#{anchor}">{inner}</a>' if anchor else f"<div class=tile>{inner}</div>")
    return "<div class=tiles>" + "".join(out) + "</div>"


def _section(anchor: str, title: str, body: str) -> str:
    return (f'<h2 id="{anchor}">{html.escape(title)}<a class=top href="#top">top</a></h2>{body}')


def _page(title: str, intro: str, body: str) -> str:
    e = html.escape
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{e(title)}</title>
<style>{STYLE}</style></head><body>
<h1 id="top">{e(title)}</h1>
{intro}{body}
</body></html>
"""


def _shown_order(data: Dict) -> List[int]:
    order = data.get("order") or list(range(len(data["passwords"])))
    seen = set(order)
    return order + [i for i in range(len(data["passwords"])) if i not in seen]


def _password_rows(data: Dict) -> List[tuple]:
    rows = []
    for i in _shown_order(data):
        p = data["password_progress"][i]
        statuses: Dict[str, int] = {}
        for pairs in data["pairs"].values():
            rec = pairs.get(str(i))
            if rec:
                statuses[rec["status"]] = statuses.get(rec["status"], 0) + 1
        rows.append((i + 1, data["passwords"][i], p["status"], _cell(p.get("started")), _cell(p.get("finished")),
                     ", ".join(f"{k} {v}" for k, v in sorted(statuses.items()))))
    return rows


def _pairs_with(data: Dict, status: str) -> List[Dict]:
    return [r for r in pair_rows(data) if r["status"] == status]


def _pace(cfg: Dict) -> str:
    return f"{cfg['limit']} per {cfg['wait']:g} min, {cfg['delay']:g}s delay"


def render_html(data: Dict, events: List[Dict]) -> str:
    e = html.escape
    s = summary(data)
    c = s["counters"]
    cfg = data["config"]
    title = f"CloudTempo - {s['tenant']}" + (f" - {s['engagement']}" if s["engagement"] else "")

    stats = [("Status", s["status"] + (f" ({s['pause_reason']})" if s["pause_reason"] else ""), "timeline"),
             ("Valid", c["valid"], "valid"), ("Locked", c["locked"], "lockouts"),
             ("IP blocked", c.get("ip_blocked", 0), "ip-blocked"), ("Review", c["review"], "review"),
             ("Attempts", c["attempts"], ""), ("Passwords", f"{s['passwords_done']}/{s['passwords']}", "passwords"),
             ("Users", s["users"], ""), ("Pace", _pace(cfg), "")]

    attempt_headers = ["Time (UTC)", "User", "Password", "Code", "Detail"]
    sections = [
        _section("valid", "Valid credentials", _table(
            attempt_headers, [(_cell(f["ts"]), f["user"], f["password"], f["code"], f["detail"])
                              for f in data["findings"]])),
        _section("lockouts", "Lockouts", _table(
            ["Time (UTC)", "User", "Password #", "Code"],
            [(_cell(x["ts"]), x["user"], x["password_index"] + 1, x["code"]) for x in data["lockouts"]])),
        _section("ip-blocked", "IP blocked", _table(
            attempt_headers, [(r["time"], r["user"], r["password"], r["code"], r["detail"])
                              for r in _pairs_with(data, "ip_blocked")])),
        _section("review", "To review", _table(
            attempt_headers, [(r["time"], r["user"], r["password"], r["code"], r["detail"])
                              for r in _pairs_with(data, "review")])),
        _section("passwords", "Passwords", _table(
            ["#", "Password", "Status", "Started (UTC)", "Finished (UTC)", "Outcomes"], _password_rows(data))),
        _section("timeline", "Timeline", _table(
            ["Time (UTC)", "Event", "Message"],
            [(_cell(ev.get("ts")), ev.get("type", ""), ev.get("message", "")) for ev in events])),
    ]
    banner = f"<p class=warn>{e(s['status'].upper())}: {e(s['pause_detail'])}</p>" if s["pause_detail"] else ""
    dry = "<p class=warn>DRY RUN - simulated results, no authentication was sent.</p>" if s["dry_run"] else ""
    intro = (f"<p class=muted>Generated {e(fmt_ts(data['updated'], seconds=False))}. Contains plaintext credentials - "
             f"handle as engagement evidence.</p>\n{dry}{banner}{_tiles(stats)}")
    return _page(title, intro, "\n".join(sections))


def render_combined(rounds: List[Tuple[str, Dict, List[Dict]]]) -> str:
    """One report for several runs (rounds) of an engagement. rounds: (label, state data, events)."""
    e = html.escape
    rounds = sorted(rounds, key=lambda r: (r[1].get("created") or 0, r[0]))
    sums = {"valid": 0, "locked": 0, "ip_blocked": 0, "review": 0, "attempts": 0}
    users, tenants, engagements = set(), [], []
    pw_done = pw_total = 0
    round_rows, valid, locks, blocked, review, passwords, timeline = [], [], [], [], [], [], []
    for n, (label, data, events) in enumerate(rounds, 1):
        s = summary(data)
        c = s["counters"]
        for k in sums:
            sums[k] += c.get(k, 0)
        users.update(data["users"])
        pw_done += s["passwords_done"]
        pw_total += s["passwords"]
        if s["tenant"] not in tenants:
            tenants.append(s["tenant"])
        if s["engagement"] and s["engagement"] not in engagements:
            engagements.append(s["engagement"])
        anchor = f"round-{n}"
        name = label + (" (dry run)" if s["dry_run"] else "")
        link = _Raw(f'<a href="#{anchor}">{e(name)}</a>')
        status = s["status"] + (f" ({s['pause_reason']})" if s["pause_reason"] else "")
        round_rows.append((link, s["tenant"], status, _cell(s["created"]), _cell(s["updated"]), c["valid"],
                           c["locked"], c.get("ip_blocked", 0), c["review"], c["attempts"],
                           f"{s['passwords_done']}/{s['passwords']}", s["users"], _pace(data["config"])))
        valid += [(label, _cell(f["ts"]), f["user"], f["password"], f["code"], f["detail"])
                  for f in data["findings"]]
        locks += [(label, _cell(x["ts"]), x["user"], data["passwords"][x["password_index"]]
                   if 0 <= x["password_index"] < len(data["passwords"]) else "", x["code"])
                  for x in data["lockouts"]]
        blocked += [(label, r["time"], r["user"], r["password"], r["code"], r["detail"])
                    for r in _pairs_with(data, "ip_blocked")]
        review += [(label, r["time"], r["user"], r["password"], r["code"], r["detail"])
                   for r in _pairs_with(data, "review")]
        passwords.append((anchor, name, _password_rows(data)))
        timeline += [(ev.get("ts") or 0, label, ev.get("type", ""), ev.get("message", "")) for ev in events]

    title = "CloudTempo - " + ", ".join(tenants) + (f" - {', '.join(engagements)}" if engagements else "")
    stats = [("Rounds", len(rounds), "rounds"), ("Valid", sums["valid"], "valid"),
             ("Locked", sums["locked"], "lockouts"), ("IP blocked", sums["ip_blocked"], "ip-blocked"),
             ("Review", sums["review"], "review"), ("Attempts", sums["attempts"], ""),
             ("Passwords", f"{pw_done}/{pw_total}", "passwords"), ("Users", len(users), "")]
    attempt_headers = ["Round", "Time (UTC)", "User", "Password", "Code", "Detail"]
    timeline.sort(key=lambda t: t[0])
    sections = [
        _section("rounds", "Rounds", _table(
            ["Round", "Tenant", "Status", "Started (UTC)", "Updated (UTC)", "Valid", "Locked", "IP blocked", "Review",
             "Attempts", "Passwords", "Users", "Pace"], round_rows)),
        _section("valid", "Valid credentials", _table(attempt_headers, valid)),
        _section("lockouts", "Lockouts", _table(["Round", "Time (UTC)", "User", "Password", "Code"], locks)),
        _section("ip-blocked", "IP blocked", _table(attempt_headers, blocked)),
        _section("review", "To review", _table(attempt_headers, review)),
        _section("passwords", "Passwords", "".join(
            f'<h3 id="{a}">{e(name)}</h3>' + _table(["#", "Password", "Status", "Started (UTC)", "Finished (UTC)", "Outcomes"],
                                                     rows)
            for a, name, rows in passwords)),
        _section("timeline", "Timeline", _table(
            ["Time (UTC)", "Round", "Event", "Message"], [(_cell(ts), lab, typ, msg) for ts, lab, typ, msg in timeline])),
    ]
    dry = ("<p class=warn>Includes dry runs - their results are simulated.</p>"
           if any(r[1]["config"].get("dry_run") for r in rounds) else "")
    newest = max((r[1].get("updated") or 0) for r in rounds) if rounds else None
    intro = (f"<p class=muted>Combined report of {len(rounds)} round{'s' if len(rounds) != 1 else ''}, "
             f"last updated {e(fmt_ts(newest, seconds=False))}. Contains plaintext credentials - handle as engagement evidence."
             f"</p>\n{dry}{_tiles(stats)}")
    return _page(title, intro, "\n".join(sections))
