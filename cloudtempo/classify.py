"""Parse trevorspray output and classify Entra ID / M365 and Okta responses.

trevorspray (msol module) prints one line per attempt in the form::

    [LEVEL] user@domain:password - AADSTS50126: Invalid email or password...

with ANSI colour codes around the level tag and a carriage-return progress
counter ("Sprayed 5 / 10 accounts\\r") that can precede the next log line on
the same physical line.  Everything here is pure and unit-tested so the safety
logic never depends on a regex that silently stopped matching.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
LEVEL_RE = re.compile(r"\[(SUCC|ERRR|WARN|INFO|VERB|DBUG|CRIT)\]\s?(.*)$")
AADSTS_RE = re.compile(r"\bAADSTS(\d{5,7})\b")
HTTP_RE = re.compile(r"^HTTP (\d{3}):")

# --- Outcomes ---------------------------------------------------------------
VALID = "valid"              # password is correct (MFA/CA/expired still count)
REVIEW = "review"            # unrecognized or ambiguous; quarantine + human review
FAILED = "failed"            # definitive wrong password (resets lockout streak)
LOCKED = "locked"            # AADSTS50053 Smart Lockout / locked account
NONEXISTENT = "nonexistent"  # user not in tenant
DISABLED = "disabled"        # account disabled
NO_PASSWORD = "no_password"  # account has no password in Entra ID
UNCERTAIN = "uncertain"      # may have been sent; result unknown
THROTTLED = "throttled"      # Microsoft is rate limiting the source
TENANT_ERROR = "tenant_error"  # wrong domain / no tenant: stop everything
SKIPPED_PRIOR = "skipped_prior"  # trevorspray refused: pair already tried earlier
IP_BLOCKED = "ip_blocked"    # AADSTS50053 for a flagged source IP, not an account lockout

DROP_USER_OUTCOMES = {NONEXISTENT, DISABLED, NO_PASSWORD}
# Outcomes that are not authentication attempts against the account.
NOT_AN_ATTEMPT = {SKIPPED_PRIOR}
# Pair outcomes that may be retried on a later invocation.
RETRYABLE = {THROTTLED, IP_BLOCKED}

# code -> (outcome, short description)
CODE_TABLE = {
    "50126": (FAILED, "Invalid username or password"),
    "50064": (FAILED, "Credential validation failed"),
    "50053": (LOCKED, "Account locked (Smart Lockout) or sign-in blocked"),
    "50034": (NONEXISTENT, "User does not exist in tenant"),
    "50057": (DISABLED, "Account is disabled"),
    "50056": (NO_PASSWORD, "Account has no password in Entra ID"),
    "80014": (UNCERTAIN, "Pass-through authentication timed out"),
    # Correct password; something after primary authentication stopped the token.
    "50076": (VALID, "Valid password - MFA required (Microsoft)"),
    "50079": (VALID, "Valid password - MFA registration required"),
    "50072": (VALID, "Valid password - MFA enrollment required"),
    "50074": (VALID, "Valid password - strong authentication required"),
    "50158": (VALID, "Valid password - external security challenge (third-party MFA/CA)"),
    "50097": (VALID, "Valid password - device authentication required"),
    "50105": (VALID, "Valid password - user not assigned to application"),
    "53000": (VALID, "Valid password - Conditional Access: device not compliant"),
    "53001": (VALID, "Valid password - Conditional Access: device not domain joined"),
    "53002": (VALID, "Valid password - Conditional Access: application not approved"),
    "53003": (VALID, "Valid password - blocked by Conditional Access"),
    "53004": (VALID, "Valid password - MFA proof-up blocked"),
    "530031": (VALID, "Valid password - access policy does not allow token issuance"),
    "65001": (VALID, "Valid password - consent required"),
    "90072": (VALID, "Valid password - account belongs to another tenant"),
    "50055": (VALID, "Valid password - password EXPIRED"),
    "50144": (VALID, "Valid password - on-prem AD password EXPIRED"),
    "50131": (VALID, "Valid password - sign-in blocked"),
    # Random client_id (--random-useragent) can yield this; verify by hand.
    "700016": (REVIEW, "Application not found (random client_id) - password may be valid, verify manually"),
    # Tenant / domain problems: nothing useful can happen until fixed.
    "50059": (TENANT_ERROR, "No tenant found for this domain"),
    "50128": (TENANT_ERROR, "Invalid domain name / tenant not found"),
    "900023": (TENANT_ERROR, "Invalid tenant name"),
    "90002": (TENANT_ERROR, "Tenant not found"),
    # Throttling.
    "50196": (THROTTLED, "Microsoft loop/abuse detection - requests throttled"),
}

EXPIRED_CODES = {"50055", "50144"}

# AADSTS50053 (IdsLocked) means one of two things.  trevorspray prints the same
# summary for both, but with -v it logs Microsoft's error_description first:
#   account:  "The account is locked, you've tried to sign in too many times..."
#             "Your account is temporarily locked to prevent unauthorized use..."
#   source:   "Sign-in was blocked because it came from an IP address with malicious activity"
LOCK_IP_RE = re.compile(r"IP address|malicious activity", re.I)
LOCK_ACCOUNT_RE = re.compile(r"\blocked\b|too many times", re.I)
LOCK_ACCOUNT, LOCK_IP, LOCK_UNKNOWN = "account", "ip", ""


def lock_kind(description: str) -> str:
    """Which AADSTS50053 this is, from Microsoft's error_description."""
    if LOCK_IP_RE.search(description):
        return LOCK_IP
    if LOCK_ACCOUNT_RE.search(description):
        return LOCK_ACCOUNT
    return LOCK_UNKNOWN


def refine_lock(p: "Parsed", kind: str, ambiguous: bool = False) -> "Parsed":
    """Turn a 50053 result into IP_BLOCKED or a described LOCKED.

    Anything unclear (no description, or two different 50053s queued at once)
    stays LOCKED: quarantining a user is the safe mistake.
    """
    if p.code != "AADSTS50053":
        return p
    if kind == LOCK_IP and not ambiguous:
        p.outcome = IP_BLOCKED
        p.detail = "Sign-in blocked: Microsoft flagged the source IP (not an account lockout)"
    elif kind == LOCK_ACCOUNT:
        p.detail = "Account locked (Smart Lockout)"
    else:
        p.detail = "Account locked or IP blocked (could not tell which; treated as a lockout)"
    return p


@dataclass
class Parsed:
    kind: str                 # result|skipped|lock_detail|web_error|started|finished|init_failed|tool_error|lockout_prompt|enum|other
    text: str                 # ANSI-stripped message
    level: str = ""
    user: str = ""
    outcome: str = ""
    code: str = ""
    detail: str = ""


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _split_level(line: str):
    clean = strip_ansi(line).strip()
    m = LEVEL_RE.search(clean)
    if not m:
        return "", clean
    return m.group(1), m.group(2).strip()


def classify_response(level: str, message: str):
    """Return (outcome, code, detail) for the message after ``user:pw - ``."""
    message = message.strip()
    m = AADSTS_RE.search(message)
    if m:
        code = m.group(1)
        if code in CODE_TABLE:
            outcome, desc = CODE_TABLE[code]
            return outcome, f"AADSTS{code}", desc
        # Unknown code: trust trevorspray's success level, otherwise review.
        if level == "SUCC":
            return VALID, f"AADSTS{code}", _short(message)
        return REVIEW, f"AADSTS{code}", "Unrecognized AADSTS code: " + _short(message)
    h = HTTP_RE.match(message)
    if h and h.group(1) == "429":
        return THROTTLED, "HTTP429", "HTTP 429 Too Many Requests"
    if level == "SUCC":
        # HTTP 200 from msol prints an empty message: a token was issued.
        return VALID, "HTTP200", "Valid password - token issued (NO MFA)"
    return REVIEW, ("HTTP" + h.group(1)) if h else "", "Unrecognized response: " + _short(message)


# --- Okta -----------------------------------------------------------------------
# trevorspray's okta module posts to https://ORG/api/v1/authn and prints
#   200 + status  -> "[SUCCESS] Valid credentials!" (or "[MFA_ENROLL] Valid credentials without MFA!")
#   200 LOCKED_OUT -> "[LOCKED_OUT] (Response code 200)"  (only if the org shows lockout failures)
#   errors        -> "[<errorSummary>] (Response code 401)"
# By default Okta answers a locked account with the same 401 as a wrong password.
OKTA_RE = re.compile(r"^\[(?P<status>[^\]]*)\]\s*(?:\(Response code (?P<http>\d{3})\)|(?P<rest>.*))$")
OKTA_VALID = {
    "SUCCESS": "Valid password - signed in (NO MFA)",
    "MFA_REQUIRED": "Valid password - MFA required",
    "MFA_CHALLENGE": "Valid password - MFA required",
    "MFA_ENROLL": "Valid password - no MFA enrolled yet",
    "MFA_ENROLL_ACTIVATE": "Valid password - MFA enrollment in progress",
    "PASSWORD_EXPIRED": "Valid password - password EXPIRED",
    "PASSWORD_WARN": "Valid password - password about to expire",
}


def classify_okta(level: str, message: str):
    """Return (outcome, code, detail) for trevorspray's okta message."""
    m = OKTA_RE.match(message.strip())
    if not m:
        return REVIEW, "", "Unrecognized Okta response: " + _short(message)
    status, http = m.group("status").strip(), m.group("http")
    code = "OKTA_" + re.sub(r"[^A-Za-z0-9]+", "_", status).strip("_").upper()[:40] if status else "OKTA"
    if status == "LOCKED_OUT":
        return LOCKED, "OKTA_LOCKED_OUT", "Account locked (Okta lockout)"
    if level == "SUCC" or (http is None and status in OKTA_VALID):
        return VALID, code, OKTA_VALID.get(status, f"Valid password - Okta status {status}")
    if http == "401" and status.lower().startswith("authentication failed"):
        return FAILED, "OKTA_401", "Authentication failed (wrong password, unknown user, or a hidden lockout)"
    if http == "429":
        return THROTTLED, "OKTA_429", "Okta rate limit"
    if http == "403":
        return IP_BLOCKED, "OKTA_403", "Okta refused the request (ThreatInsight or a network zone block?)"
    return REVIEW, code + (f"_{http}" if http else ""), "Unrecognized Okta response: " + _short(message)


def _short(text: str, limit: int = 240) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def parse_spray_line(line: str, password: str, users: Iterable[str], target: str = "msol") -> Parsed:
    """Parse one trevorspray output line produced while spraying ``password``."""
    level, text = _split_level(line)
    users = users if isinstance(users, (set, frozenset, dict)) else set(users)

    if level == "DBUG" and text.startswith("AADSTS50053"):
        # Microsoft's full error_description, logged just before the result line.
        return Parsed("lock_detail", text, level, code="AADSTS50053", detail=lock_kind(text))

    if text.startswith("Already tried ") and text.endswith(", skipping."):
        body = text[len("Already tried "): -len(", skipping.")]
        user, _, pw = body.partition(":")
        if user in users and pw == password:
            return Parsed("skipped", text, level, user=user, outcome=SKIPPED_PRIOR,
                          detail="trevorspray already tried this pair on this host")

    if level and ":" in text:
        user, _, rest = text.partition(":")
        prefix = password + " - "
        if user in users and (rest.startswith(prefix) or rest == password + " -" or rest == password):
            message = rest[len(prefix):] if rest.startswith(prefix) else ""
            classify_fn = classify_okta if target == "okta" else classify_response
            outcome, code, detail = classify_fn(level, message)
            return Parsed("result", text, level, user=user, outcome=outcome, code=code, detail=detail)

    # trevorspray 2.x: util.request() logs this and retries the SAME pair forever;
    # the older/SSH path logs "Error in web request".  Either way: stop now.
    if "Error in web request" in text or (text.startswith("Error requesting") and "retrying" in text):
        return Parsed("web_error", text, level)
    if text.startswith("Spraying ") and " against " in text:
        return Parsed("started", text, level)
    if text.startswith("Finished spraying"):
        return Parsed("finished", text, level)
    if text.startswith("Failed to initialize") or text.startswith("Failed to load sprayer"):
        return Parsed("init_failed", text, level)
    if "Multiple Account Lockouts Detected" in text:
        return Parsed("lockout_prompt", text, level)
    if level in ("ERRR", "CRIT") and (
        "Unhandled error" in text or "Encountered error" in text or "Please specify" in text
        or "Cannot specify" in text or "Please install" in text or text == "Interrupted"
    ):
        return Parsed("tool_error", text, level)
    return Parsed("other", text, level)


def parse_enum_line(line: str, users: Iterable[str]) -> Optional[Parsed]:
    """Parse a trevorspray user-enumeration line (``user - message``)."""
    level, text = _split_level(line)
    if not level or " - " not in text:
        return None
    user, _, msg = text.partition(" - ")
    users = users if isinstance(users, (set, frozenset, dict)) else set(users)
    if user not in users:
        return None
    confirmed = level == "WARN" and "Confirmed valid user" in msg
    return Parsed("enum", text, level, user=user, outcome="confirmed" if confirmed else "unconfirmed",
                  detail=_short(msg))
