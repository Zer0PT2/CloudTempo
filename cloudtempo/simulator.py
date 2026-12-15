"""Offline stand-in for trevorspray used by --dry-run and the test suite.

It accepts the subset of trevorspray's arguments CloudTempo passes and prints
output in trevorspray's exact format (ANSI level tags, CR progress counter).
It never touches the network.

Scenario (optional) comes from the CLOUDTEMPO_SIM_SCENARIO environment
variable as JSON, mapping ``"user:password"``, ``"user"`` or ``"*:password"``
to an AADSTS code (``"50076"``), ``"50053IP"`` for a blocked source IP,
``"50053?"`` for a 50053 without a description, ``"200"`` for a token, ``"WEBERR"`` for a
network error, ``"HANG"`` to go silent, or ``"CRASH"`` to exit abruptly.
Everything else returns AADSTS50126.  Enumeration uses ``"enum:user": false``.

With ``-m okta`` it prints the okta module's format instead.  Codes: an Okta
status (``"SUCCESS"``, ``"MFA_REQUIRED"``, ``"MFA_ENROLL"``, ``"PASSWORD_EXPIRED"``,
``"LOCKED_OUT"``) or an HTTP status (``"429"``, ``"403"``, ``"500"``); everything
else is a 401 "Authentication failed".
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

MESSAGES = {
    "50126": "AADSTS50126: Invalid email or password. Account could exist.",
    "50053": "AADSTS50053: Account appears to be locked.",
    "50034": "AADSTS50034: User does not exist.",
    "50057": "AADSTS50057: The account appears to be disabled.",
    "50076": "AADSTS50076: The response indicates MFA (Microsoft) is in use.",
    "50055": "AADSTS50055: The user's password is expired.",
    "53003": "AADSTS53003: Valid credential, but access blocked by Conditional Access policies.",
    "50128": "AADSTS50128: Tenant for account doesn't exist.",
}
# Microsoft's error_description, which trevorspray logs at DEBUG level with -v.
DESCRIPTIONS = {
    "50126": "AADSTS50126: Error validating credentials due to invalid username or password.",
    "50053": "AADSTS50053: The account is locked, you've tried to sign in too many times with an incorrect "
             "user ID or password.",
    "50053IP": "AADSTS50053: Sign-in was blocked because it came from an IP address with malicious activity",
}
LEVEL = {"DBUG": "\033[1;38;5;242m[DBUG]\033[0m", "SUCC": "\033[1;38;5;118m[SUCC]\033[0m", "ERRR": "\033[1;38;5;196m[ERRR]\033[0m",
         "WARN": "\033[1;38;5;208m[WARN]\033[0m", "INFO": "\033[1;38;5;69m[INFO]\033[0m"}
VALID_CODES = {"200", "50076", "50079", "50055", "53003", "50158", "50131", "90072", "530031"}


def out(level: str, msg: str) -> None:
    sys.stdout.write(f"{LEVEL[level]} {msg}\n")
    sys.stdout.flush()


OKTA_ERRORS = {"429": "API call exceeded rate limit due to too many requests.",
               "403": "You do not have permission to perform the requested action", "500": "Unknown"}


def okta_line(user: str, pw: str, code: str) -> None:
    if code in ("SUCCESS", "MFA_REQUIRED", "MFA_ENROLL", "PASSWORD_EXPIRED", "PASSWORD_WARN"):
        extra = " without MFA!" if code == "MFA_ENROLL" else "!"
        out("SUCC", f"{user}:{pw} - [{code}] Valid credentials{extra}")
        sys.stdout.write('{\n    "status": "' + code + '",\n    "stateToken": "sim"\n}\n')
    elif code == "LOCKED_OUT":
        out("ERRR", f"{user}:{pw} - [LOCKED_OUT] (Response code 200)")
    elif code in OKTA_ERRORS:
        out("INFO", f"{user}:{pw} - [{OKTA_ERRORS[code]}] (Response code {code})")
    else:
        out("INFO", f"{user}:{pw} - [Authentication failed] (Response code 401)")


def read_list(path: str):
    with open(path, encoding="utf-8") as fh:
        return [ln.strip("\r\n") for ln in fh if ln.strip("\r\n")]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("-m", "--module", default="msol")
    p.add_argument("-u", "--users", nargs="+", default=[])
    p.add_argument("-p", "--passwords", nargs="+", default=[])
    p.add_argument("-r", "--recon")
    p.add_argument("-d", "--delay", type=float, default=0)
    p.add_argument("-j", "--jitter", type=float, default=0)
    p.add_argument("-t", "--threads", type=int, default=1)
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--proxy")
    p.add_argument("--subnet")
    p.add_argument("--interface")
    p.add_argument("-nl", "--no-loot", action="store_true")
    p.add_argument("-6", "--prefer-ipv6", action="store_true")
    p.add_argument("--random-useragent", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    args, _unknown = p.parse_known_args(argv)

    scenario = json.loads(os.environ.get("CLOUDTEMPO_SIM_SCENARIO", "{}") or "{}")
    delay = float(os.environ.get("CLOUDTEMPO_SIM_DELAY", "0"))
    users = [u.lower() for f in args.users for u in read_list(f)]
    out("INFO", f"Command: trevorspray (simulated) {' '.join(argv or sys.argv[1:])}")

    if args.recon and not args.passwords:
        out("INFO", f"Enumerating {len(users):,} users against https://sim-my.sharepoint.com at {time.ctime()}")
        for user in users:
            if scenario.get("enum:" + user, scenario.get("enum:" + user.split("@", 1)[0], True)):
                out("WARN", f'{user} - Confirmed valid user via OneDrive! (Response code "200")')
            else:
                out("INFO", f'{user} - Response code "404"')
            time.sleep(delay)
        out("INFO", f"Enumerated users at {time.ctime()}")
        return 0

    passwords = [pw for f in args.passwords for pw in read_list(f)]
    okta = args.module == "okta"
    if okta and not os.environ.get("TREVOR_domain"):
        out("ERRR", "Encountered error (-v to debug): simulated okta module needs TREVOR_domain "
                    "(the real one would wait at a prompt)")
        return 1
    out("INFO", f"Spraying {len(users):,} users * {len(passwords):,} passwords against "
                f"https://login.microsoft.com/common/oauth2/token at {time.ctime()}")
    count = 0
    total = len(users) * len(passwords)
    try:
        for pw in passwords:
            for user in users:
                bare = user.split("@", 1)[0]
                code = (scenario.get(f"{user}:{pw}") or scenario.get(f"{bare}:{pw}") or scenario.get(user)
                        or scenario.get(bare) or scenario.get(f"*:{pw}") or "50126")
                code = str(code)
                if code == "HANG":
                    time.sleep(3600)
                if code == "CRASH":
                    out("ERRR", "Encountered error (-v to debug): simulated crash")
                    return 1
                if code == "WEBERR":
                    while True:  # trevorspray retries the same pair forever
                        out("WARN", 'Error requesting "https://login.microsoft.com/common/oauth2/token", retrying...')
                        time.sleep(0.1)
                count += 1
                if okta:
                    okta_line(user, pw, code)
                elif code == "200":
                    out("SUCC", f"{user}:{pw} - ")
                elif code in VALID_CODES:
                    out("SUCC", f"{user}:{pw} - {MESSAGES.get(code, 'AADSTS' + code + ': valid')}")
                elif code in ("50053", "50053IP", "50053?"):
                    if args.verbose and code in DESCRIPTIONS:
                        out("DBUG", DESCRIPTIONS[code] + " Trace ID: 00000000-0000-0000-0000-000000000000")
                    out("ERRR", f"{user}:{pw} - {MESSAGES['50053']}")
                elif code in ("50034", "50128"):
                    out("INFO", f"{user}:{pw} - {MESSAGES[code]}")
                elif code == "50126" or code == "50057":
                    if args.verbose and code in DESCRIPTIONS:
                        out("DBUG", DESCRIPTIONS[code])
                    out("WARN", f"{user}:{pw} - {MESSAGES[code]}")
                else:
                    out("INFO", f"{user}:{pw} - HTTP 400: Got an error we haven't seen yet: "
                                f"{{'error_description': 'AADSTS{code}: simulated'}}")
                sys.stdout.write(f"       Sprayed {count:,} / {total:,} accounts\r")
                sys.stdout.flush()
                time.sleep(delay)
    except KeyboardInterrupt:
        out("ERRR", "Interrupted")
        return 1
    out("INFO", f"Finished spraying {count:,} users at {time.ctime()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
