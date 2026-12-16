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
from typing import Dict, List

from .ledger import atomic_write_json
from .schedule import fmt_ts


def _write_private_text(path: Path, text: str) -> None:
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
                "detail": rec.get("detail", ""), "time": fmt_ts(rec.get("ts")),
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
    fields = ["time", "user", "password_number", "password", "status", "code", "detail"]
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    _write_private_text(outdir / "results.csv", buf.getvalue())
    _write_private_text(outdir / "timeline.html", render_html(data, load_events(outdir)))


def render_html(data: Dict, events: List[Dict]) -> str:
    e = html.escape
    s = summary(data)
    c = s["counters"]
    cfg = data["config"]
    title = f"CloudTempo - {s['tenant']}" + (f" - {s['engagement']}" if s["engagement"] else "")

    def table(headers, rows):
        head = "".join(f"<th>{e(str(h))}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{e(str(v))}</td>" for v in r) + "</tr>" for r in rows)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body or '<tr><td colspan=99>None</td></tr>'}</tbody></table>"

    stats = [("Status", s["status"] + (f" ({s['pause_reason']})" if s["pause_reason"] else "")),
             ("Valid", c["valid"]), ("Locked", c["locked"]), ("IP blocked", c.get("ip_blocked", 0)),
             ("Review", c["review"]),
             ("Attempts", c["attempts"]), ("Passwords", f"{s['passwords_done']}/{s['passwords']}"),
             ("Users", s["users"]), ("Pace", f"{cfg['limit']} per {cfg['wait']:g} min, {cfg['delay']:g}s delay")]
    tiles = "".join(f"<div class=tile><div class=k>{e(k)}</div><div class=v>{e(str(v))}</div></div>"
                    for k, v in stats)

    findings = table(["Time", "User", "Password", "Code", "Detail"],
                     [(fmt_ts(f["ts"]), f["user"], f["password"], f["code"], f["detail"])
                      for f in data["findings"]])
    lockouts = table(["Time", "User", "Password #", "Code"],
                     [(fmt_ts(x["ts"]), x["user"], x["password_index"] + 1, x["code"]) for x in data["lockouts"]])
    per_pw = []
    order = data.get("order") or list(range(len(data["passwords"])))
    shown = order + [i for i in range(len(data["passwords"])) if i not in set(order)]
    for i in shown:
        pw = data["passwords"][i]
        p = data["password_progress"][i]
        statuses: Dict[str, int] = {}
        for pairs in data["pairs"].values():
            rec = pairs.get(str(i))
            if rec:
                statuses[rec["status"]] = statuses.get(rec["status"], 0) + 1
        per_pw.append((i + 1, pw, p["status"], fmt_ts(p.get("started")), fmt_ts(p.get("finished")),
                       ", ".join(f"{k} {v}" for k, v in sorted(statuses.items()))))
    passwords = table(["#", "Password", "Status", "Started", "Finished", "Outcomes"], per_pw)
    timeline = table(["Time", "Event", "Message"], [(fmt_ts(ev.get("ts")), ev.get("type", ""), ev.get("message", ""))
                                                    for ev in events])
    if s["pause_detail"]:
        banner = f"<p class=warn>{e(s['status'].upper())}: {e(s['pause_detail'])}</p>"
    else:
        banner = ""
    dry = "<p class=warn>DRY RUN - simulated results, no authentication was sent.</p>" if s["dry_run"] else ""
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{e(title)}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:24px;color:#1d2330;background:#f7f8fa}}
h1{{font-size:20px}} h2{{font-size:16px;margin-top:28px}}
.tiles{{display:flex;flex-wrap:wrap;gap:10px}} .tile{{background:#fff;border:1px solid #dde1e8;border-radius:6px;padding:10px 14px;min-width:110px}}
.k{{font-size:11px;color:#5b6475;text-transform:uppercase}} .v{{font-size:18px;font-weight:600}}
table{{border-collapse:collapse;width:100%;background:#fff;font-size:13px}} th,td{{border:1px solid #dde1e8;padding:5px 8px;text-align:left;vertical-align:top}}
th{{background:#eef1f5}} .warn{{background:#fff4e5;border:1px solid #f0b46c;padding:8px 12px;border-radius:6px}}
.muted{{color:#5b6475;font-size:12px}}
</style></head><body>
<h1>{e(title)}</h1>
<p class=muted>Generated {e(fmt_ts(data['updated']))}. Contains plaintext credentials - handle as engagement evidence.</p>
{dry}{banner}<div class=tiles>{tiles}</div>
<h2>Valid credentials</h2>{findings}
<h2>Lockouts</h2>{lockouts}
<h2>Passwords</h2>{passwords}
<h2>Timeline</h2>{timeline}
</body></html>
"""
