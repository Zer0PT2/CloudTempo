"""Built-in Microsoft Teams external-search user lookup (TeamsEnum technique).

Signs in with the tester's own *work* account (device code flow, so MFA on that
account works) using the Teams client and the ``api.spaces.skype.com`` scope,
then asks Teams' external search whether each candidate address exists:

  200 + non-empty list  -> exists (display name returned)
  200 + []              -> not found
  403                   -> exists, but the client or our tenant blocks external
                           communication (still a valid user for a corporate account)
  401                   -> token expired: refresh once
  429 / 503             -> throttled

No password is sent for the client's users and no sign-in happens in the
client's tenant.  Tokens live in memory only; nothing is written to disk.
Personal (outlook.com) accounts are not supported: they cannot tell
"does not exist" from "blocked".
"""

from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable

from . import web

TEAMS_CLIENT_ID = "1fec8e78-bce4-4aaf-ab1b-5451cc387264"
SCOPE = "https://api.spaces.skype.com/.default offline_access"
CLIENT_VERSION = "1415/1.0.0.2023031528"

EXISTS, EXISTS_BLOCKED, NOT_FOUND = "exists", "exists_blocked", "not_found"
THROTTLED, UNAUTHORIZED, ERROR = "throttled", "unauthorized", "error"
VALID_STATUSES = {EXISTS, EXISTS_BLOCKED}


class TeamsAuthError(RuntimeError):
    pass


@dataclass
class Lookup:
    status: str
    display: str = ""
    retry_after: float = 0.0
    detail: str = ""


def _post_form(http, url: str, form: dict) -> web.HttpResult:
    return http(url, method="POST", data=urllib.parse.urlencode(form).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})


class TeamsClient:
    def __init__(self, access_token: str, refresh_token: str = "", tenant: str = "organizations",
                 region: str = "emea", http=web.fetch):
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.tenant = tenant
        self.region = region
        self.http = http

    # -------------------------------------------------------------- auth
    @classmethod
    def device_login(cls, tenant: str = "organizations", region: str = "emea", http=web.fetch,
                     say: Callable[[str], None] = print, sleep=time.sleep, now=time.time) -> "TeamsClient":
        base = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0"
        res = _post_form(http, f"{base}/devicecode", {"client_id": TEAMS_CLIENT_ID, "scope": SCOPE})
        if not res.ok:
            raise TeamsAuthError(f"device code request failed: {res.status} {res.text()[:300] or res.error}")
        flow = res.json()
        say(flow.get("message") or f"Go to {flow.get('verification_uri')} and enter {flow.get('user_code')}")
        say("Sign in with your own work account, not an account in the tenant you are testing.")
        interval = float(flow.get("interval", 5))
        deadline = now() + float(flow.get("expires_in", 900))
        while now() < deadline:
            sleep(interval)
            tok = _post_form(http, f"{base}/token", {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": TEAMS_CLIENT_ID, "device_code": flow["device_code"]})
            body = tok.json() if tok.body else {}
            if tok.ok and body.get("access_token"):
                return cls(body["access_token"], body.get("refresh_token", ""), tenant, region, http)
            err = body.get("error", "")
            if err == "authorization_pending":
                continue
            if err == "slow_down":
                interval += 5
                continue
            raise TeamsAuthError(body.get("error_description") or err or f"HTTP {tok.status}")
        raise TeamsAuthError("device code expired before sign-in completed")

    def refresh(self) -> bool:
        if not self.refresh_token:
            return False
        res = _post_form(self.http, f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/token", {
            "grant_type": "refresh_token", "client_id": TEAMS_CLIENT_ID,
            "refresh_token": self.refresh_token, "scope": SCOPE})
        body = res.json() if res.body else {}
        if res.ok and body.get("access_token"):
            self.access_token = body["access_token"]
            self.refresh_token = body.get("refresh_token", self.refresh_token)
            return True
        return False

    def _headers(self) -> dict:
        return {"Authorization": "Bearer " + self.access_token, "X-Ms-Client-Version": CLIENT_VERSION,
                "Accept": "application/json"}

    def enrollment(self) -> str:
        """Describe whether our own account has Teams (affects detail, not existence checks)."""
        res = self.http(f"https://teams.microsoft.com/api/mt/{self.region}/beta/users/tenants", headers=self._headers())
        if res.status == 401:
            raise TeamsAuthError("token rejected by Teams (401); sign in again")
        if not res.ok:
            return f"unknown (HTTP {res.status or res.error})"
        try:
            data = res.json()
        except ValueError:
            return "unknown"
        if isinstance(data, list) and data and data[0].get("hasNoAccess"):
            return "no Teams license on our account (existence checks still work; no display names)"
        return "Teams-enabled"

    # -------------------------------------------------------------- lookup
    def lookup(self, email: str, _retry: bool = True) -> Lookup:
        url = (f"https://teams.microsoft.com/api/mt/{self.region}/beta/users/"
               f"{urllib.parse.quote(email)}/externalsearchv3?includeTFLUsers=true")
        res = self.http(url, headers=self._headers(), timeout=20)
        if res.status == 200:
            try:
                data = res.json()
            except ValueError:
                return Lookup(ERROR, detail="unparseable 200 response")
            if isinstance(data, list) and data:
                return Lookup(EXISTS, display=str(data[0].get("displayName") or ""))
            return Lookup(NOT_FOUND)
        if res.status == 403:
            return Lookup(EXISTS_BLOCKED, detail="exists; external communication blocked")
        if res.status == 401:
            if _retry and self.refresh():
                return self.lookup(email, _retry=False)
            return Lookup(UNAUTHORIZED, detail="token expired and could not be refreshed")
        if res.status in (429, 503):
            try:
                ra = float(res.headers.get("retry-after", "30"))
            except ValueError:
                ra = 30.0
            return Lookup(THROTTLED, retry_after=ra, detail=f"HTTP {res.status}")
        detail = res.error or f"HTTP {res.status}: {res.text()[:160]}"
        return Lookup(ERROR, detail=detail)


def client_from_token(token: str, region: str = "emea", http=web.fetch) -> TeamsClient:
    token = token.strip()
    if not token.startswith("ey"):
        raise TeamsAuthError("CLOUDTEMPO_TEAMS_TOKEN does not look like a work-account access token (JWT)")
    try:
        import base64
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if "api.spaces.skype.com" not in str(claims.get("aud", "")):
            raise TeamsAuthError(f"token audience is {claims.get('aud')!r}, expected https://api.spaces.skype.com")
    except (IndexError, ValueError):
        raise TeamsAuthError("could not decode the access token") from None
    return TeamsClient(token, region=region, http=http)
