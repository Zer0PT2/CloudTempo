"""Optional Slack / Teams / generic JSON webhook alerts.

Nothing is sent unless ``--webhook`` is given.  Candidate passwords are masked
unless ``--webhook-secrets`` is set, because chat channels are not evidence
storage.  Delivery happens on a background thread so a slow webhook never
delays a safety stop.
"""

from __future__ import annotations

import json
import queue
import threading
import urllib.request
from typing import Callable, Optional


class Notifier:
    def __init__(self, url: Optional[str], fmt: str = "slack", engagement: str = "", tenant: str = "",
                 log: Optional[Callable[[str], None]] = None, dry_run: bool = False):
        self.url = url
        self.fmt = fmt
        self.engagement = engagement
        self.tenant = tenant
        self.log = log or (lambda _m: None)
        self.dry_run = dry_run
        self.q: "queue.Queue" = queue.Queue()
        self.thread = None
        if url and not dry_run:
            self.thread = threading.Thread(target=self._worker, daemon=True)
            self.thread.start()

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def _payload(self, kind: str, text: str) -> bytes:
        label = f"[{self.engagement}] " if self.engagement else ""
        line = f"CloudTempo {label}{self.tenant}: {text}"
        if self.fmt == "teams":
            body = {
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [{"type": "TextBlock", "text": line, "wrap": True}],
                    },
                }],
            }
        elif self.fmt == "generic":
            body = {"tool": "cloudtempo", "event": kind, "engagement": self.engagement,
                    "tenant": self.tenant, "text": text}
        else:
            body = {"text": line}
        return json.dumps(body).encode()

    def send(self, kind: str, text: str) -> None:
        if not self.url:
            return
        if self.dry_run:
            self.log(f"[dry-run] webhook not sent ({kind}): {text}")
            return
        self.q.put((kind, text))

    def _worker(self) -> None:
        while True:
            item = self.q.get()
            if item is None:
                self.q.task_done()
                return
            kind, text = item
            try:
                req = urllib.request.Request(self.url, data=self._payload(kind, text),
                                             headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp.read(256)
            except Exception as exc:  # never let alerting break the spray
                self.log(f"webhook delivery failed ({kind}): {type(exc).__name__}: {exc}")
            finally:
                self.q.task_done()

    def close(self, timeout: float = 15.0) -> None:
        if not self.thread:
            return
        self.q.put(None)
        self.thread.join(timeout)
