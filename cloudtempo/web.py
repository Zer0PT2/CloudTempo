"""Tiny stdlib HTTP helper shared by recon, Teams enumeration and downloads.

Every network call in the recon/users commands goes through ``fetch`` so tests
can substitute a fake and the tool stays dependency-free on a minimal Kali box.
"""

from __future__ import annotations

import gzip
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, Optional

BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0 Safari/537.36")


@dataclass
class HttpResult:
    status: int
    body: bytes = b""
    headers: Dict[str, str] = field(default_factory=dict)
    url: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self) -> str:
        ctype = self.headers.get("content-type", "")
        charset = "utf-8"
        if "charset=" in ctype:
            charset = ctype.split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, "replace")
        except LookupError:
            return self.body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.body.decode("utf-8", "replace") or "null")


def fetch(url: str, *, method: str = "GET", headers: Optional[Dict[str, str]] = None,
          data: Optional[bytes] = None, timeout: float = 20.0, max_bytes: int = 4_000_000) -> HttpResult:
    hdrs = {"User-Agent": BROWSER_UA, "Accept-Encoding": "gzip"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(max_bytes)
            rh = {k.lower(): v for k, v in resp.headers.items()}
            status = resp.status
            final = resp.geturl()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(max_bytes)
        except Exception:
            body = b""
        rh = {k.lower(): v for k, v in (exc.headers or {}).items()}
        status, final = exc.code, url
    except Exception as exc:  # DNS, TLS, timeouts, resets
        return HttpResult(0, url=url, error=f"{type(exc).__name__}: {exc}")
    if rh.get("content-encoding") == "gzip":
        try:
            body = gzip.decompress(body)
        except OSError:
            pass
    return HttpResult(status, body, rh, final)
