# CloudTempo

CloudTempo runs slow, controlled password sprays against Microsoft 365 (Entra ID) accounts. It uses
[trevorspray](https://github.com/blacklanternsecurity/TREVORspray) to send the login attempts and adds:

- a fixed pace (for example, 2 passwords every 30 minutes) so accounts don't get locked out
- automatic pausing when accounts start locking
- a record of every attempt, so a stopped spray can be resumed without repeating anything
- tools to build the user list and password list

CloudTempo is based on [AuthTempo](https://github.com/0x42eau/AuthTempo) by
[0x42eau](https://github.com/0x42eau), a pacing and lockout-safety tool for internal Active Directory password
audits. CloudTempo brings the same approach to Microsoft 365 and includes AuthTempo's password mutator. Thanks to
0x42eau for the original tool.

![CloudTempo running a spray](docs/images/cloudtempo-run.svg)

> **Only use CloudTempo against an organization that has given you written permission to test it, and only at the
> pace that permission allows.** Password spraying without permission is illegal in most countries.

## Contents

1. [How it works](#how-it-works)
2. [What you need](#what-you-need)
3. [Install](#install)
4. [Set up the IPv6 proxy](#set-up-the-ipv6-proxy)
5. [Your first spray](#your-first-spray)
6. [Choosing the pace](#choosing-the-pace)
7. [Long sprays and Smart Lockout](#long-sprays-and-smart-lockout)
8. [Spraying Okta](#spraying-okta)
9. [Checking, pausing and stopping](#checking-pausing-and-stopping)
10. [Resuming a spray](#resuming-a-spray)
11. [Building the user list](#building-the-user-list)
12. [Building the password list](#building-the-password-list)
13. [Files CloudTempo creates](#files-cloudtempo-creates)
14. [What each Microsoft response means](#what-each-microsoft-response-means)
15. [Troubleshooting](#troubleshooting)
16. [Limits](#limits)
17. [Credits](#credits)

## How it works

A password spray tries one password against many accounts, waits, then tries the next password. Trying many
passwords against one account would lock it out. Spraying keeps the number of guesses per account low.

CloudTempo:

1. Tries the first password against every user, one user at a time, with a delay between each attempt.
2. Moves to the next password. After `--limit` passwords (default 2) it waits `--wait` minutes (default 30).
3. Repeats until every password has been tried.

While it runs, it reads each result as it arrives:

- **Valid password**: saved to `creds.txt` straight away. That user is not tried again.
- **Account locked**: that user is not tried again. If several different users lock in a row, the spray pauses.
- **User doesn't exist**: that user is removed from the list.
- **Anything unexpected** (network errors, unknown responses, Microsoft rate limiting): the spray pauses so you can
  check.

Everything is saved after every attempt, so you can stop and resume at any time.

## What you need

- **A Linux machine to run the spray from.** The examples use a Kali Linux cloud server (VPS). Any Debian-based
  Linux works. Python 3.10 or newer is required (Kali already has it).
- **An IPv6 /64 range routed to that server** (recommended). Your attempts then come from a different IPv6 address
  each time, which makes them much less likely to be blocked. Many VPS providers will add a /64 for free. On Linode
  (Akamai): open the server, go to **Network**, and choose **Add an IP Address → IPv6 /64**.
- **Written permission** from the organization you're testing, including the pace you're allowed to use.
- **A list of usernames** (email addresses), or use the [recon tools](#building-the-user-list) to build one.

Run the spray inside `tmux` so it keeps going if your SSH connection drops.

## Install

Run these on the spray server.

1. Install `pipx`, `git` and `tmux`. pipx installs Python tools into their own folders, so they don't conflict
   with the system Python:

   ```bash
   sudo apt update
   sudo apt install -y pipx git tmux
   pipx ensurepath
   ```

   Close and reopen your terminal (or run `source ~/.zshrc`, or `source ~/.bashrc` on bash) so the new commands are
   found.

2. Install trevorspray. `--include-deps` also installs the `trevorproxy` command, which you'll need for IPv6:

   ```bash
   pipx install trevorspray --include-deps
   ```

3. Download CloudTempo into your home folder (this creates `~/CloudTempo`) and install it:

   ```bash
   git clone https://github.com/Zer0PT2/CloudTempo.git ~/CloudTempo
   pipx install ~/CloudTempo
   ```

   Keep the `~/CloudTempo` folder: you update from it later.

4. Check that everything is found:

   ```bash
   which trevorspray trevorproxy cloudtempo
   cloudtempo --version
   ```

   All three paths should print, usually under `~/.local/bin`.

To update CloudTempo later:

```bash
cd ~/CloudTempo && git pull && pipx install --force ~/CloudTempo
```

CloudTempo needs one Python package, [rich](https://github.com/Textualize/rich), for its screen output. pipx
installs it automatically. You can also run CloudTempo without installing it: from the `~/CloudTempo` folder, run
`python3 -m cloudtempo ...`. If rich isn't installed, you get plain text output instead.

## Set up the IPv6 proxy

trevorproxy sends each request from a random address in your IPv6 range. Start it in its own tmux window and leave
it running for the whole spray.

1. Start a tmux session:

   ```bash
   tmux new -s spray
   ```

2. Find your IPv6 /64 range. It's shown in your VPS provider's control panel (on Linode: **Network → IP Addresses**,
   the line marked "Range"). It looks like `2001:db8:1234:5678::/64`.

3. Start trevorproxy with your range and network interface (usually `eth0`):

   ```bash
   sudo trevorproxy subnet -s 2001:db8:1234:5678::/64 -i eth0
   ```

   You should see `Listening on socks5://127.0.0.1:1080`. Leave this window open.

4. Open a second tmux window for CloudTempo: press `Ctrl-b` then `c`. Switch between windows with `Ctrl-b` then the
   window number (`0`, `1`).

CloudTempo uses `socks5://127.0.0.1:1080` by default, so you don't need any proxy option. Before each spray it
checks that the proxy is running and can reach Microsoft.

If you don't have an IPv6 range, add `--direct` to spray from the server's own address. Microsoft is then more likely
to block the attempts.

Microsoft can also block a source IP address it thinks is attacking. Every attempt from that address then fails with
code `50053`, the same code as a locked account. CloudTempo tells the two apart (see
[What each Microsoft response means](#what-each-microsoft-response-means)) and pauses when your IP is blocked.

## Your first spray

1. **Make a users file**, one email address per line:

   ```text
   alice@example.com
   bob@example.com
   ```

   Lines without an `@` get your domain added (`alice` becomes `alice@example.com`).

2. **Make a passwords file**, one password per line, in the order you want them tried. Spaces count as part of the
   password. Lines starting with `#` are ignored; to start a password with `#`, write `\#`.

3. **Do a dry run.** This simulates the whole spray without sending anything, and shows how long the real one will
   take:

   ```bash
   cloudtempo run -u users.txt -p passwords.txt -d example.com --dry-run
   ```

4. **Start the real spray** in your second tmux window:

   ```bash
   cloudtempo run -u users.txt -p passwords.txt -d example.com --engagement "Example Corp"
   ```

   CloudTempo first shows a summary: the organization name Microsoft reports for the domain (check that it's the
   right one), the number of users and passwords, the pace, and the estimated finish time. Type `y` to start. If the
   pace is faster than the default, you have to type `yes`.

5. **Leave it running.** You can detach from tmux with `Ctrl-b` then `d`, and come back later with
   `tmux attach -t spray`. Found passwords appear on screen and in `cloudtempo-out/creds.txt`.

**Display options.** In a terminal, CloudTempo uses a colorful display with a live status bar that shows progress,
results and the time to the next password, plus a few surprises along the way. If you'd rather have simple text
(or the colorful display looks wrong in your terminal), add `--plain`. Plain text is also used automatically when
the output isn't a terminal, for example when you redirect it to a file.

**Light terminal backgrounds.** If your terminal has a light background and the colors are hard to read, add
`--theme light`, or put `export CLOUDTEMPO_THEME=light` in `~/.bashrc` (or `~/.zshrc`) on the server. Some
terminals tell CloudTempo their background color so it picks the right colors on its own, but that usually doesn't
reach the server over SSH.

## Choosing the pace

| Option | What it controls | Default |
|---|---|---|
| `--limit N` | Passwords tried in a row before waiting | `2` |
| `--wait MINUTES` | How long to wait after each group of passwords | `30` |
| `--delay SECONDS` | Pause between individual login attempts | `9` |
| `--jitter SECONDS` | Random extra pause added to each delay, so the timing isn't regular | `0` |
| `--max-lockouts N` | Pause the spray after more than N different users lock in a row | `4` |
| `--user-budget N` | Never try a user more than N times within `--budget-window` | off |
| `--budget-window HOURS` | The time span for `--user-budget` (up to 336 hours) | `24` |
| `--lockout-threshold N` | The organization's lockout threshold. Sets `--user-budget` to N-2 if you didn't set it, and refuses a higher one | none |
| `--window 08:00-17:00` | Only spray between these times (`business-hours` and `off-hours` also work) | any time |
| `--tz America/New_York` | Time zone for `--window` (cloud servers usually run on UTC) | server time |
| `--days mon-fri` | Only spray on these days | every day |

How to pick values:

- **Stay below what you're allowed.** If the organization allows 2 guesses per 30 minutes, a safe choice is
  `--limit 1 --wait 20`: one guess per user about every 27 minutes. Real users also mistype their passwords, and
  those failures count toward lockout too, so leave room for them.
- **Small organizations:** use a lower `--max-lockouts`. With 10 users, `--max-lockouts 0` pauses on the first
  lockout.
- **`--delay` and `--jitter`** spread the attempts out. They don't change how often each user is tried. For a small
  user list, `--delay 30 --jitter 30` is reasonable.

Example for a 10-user organization over several days:

```bash
cloudtempo run -u users.txt -p passwords.txt -d example.com \
  --limit 1 --wait 20 --delay 30 --jitter 30 --max-lockouts 0
```

CloudTempo also keeps a history of attempts for each domain, outside the output folder
(`~/.local/state/cloudtempo/`). It refuses to try any user more than `--limit` times within `--wait` minutes, even
across separate runs on the same server, and it won't run two sprays against the same domain at once on that
server. `--user-budget` uses the same history.

## Long sprays and Smart Lockout

Microsoft Entra Smart Lockout locks an account after 10 failed sign-ins by default (3 in US Government tenants). The
organization can set a lower number. What Microsoft documents:

- The count is per account. Changing your IP address doesn't reset it.
- The lock lasts 60 seconds at first and gets longer each time it happens again.
- Once an account has been locked, each further failed sign-in locks it again.
- Trying the same wrong password again doesn't add to the count.
- Microsoft doesn't say whether, or after how long, the failed count goes back to zero.

So with the default pace, expect lockouts somewhere after the 10th password for each user. The summary warns you
when a run has 10 or more passwords left and no `--user-budget`.

`--user-budget` holds each user once they've had N attempts within `--budget-window` hours, then continues when the
oldest attempt is older than the window. For example, at most 5 attempts per user per day:

```bash
cloudtempo run -u users.txt -p passwords.txt -d example.com --user-budget 5 --budget-window 24
```

This only keeps a long spray going if Microsoft's count goes down over time, which Microsoft doesn't document.

## Spraying Okta

Add `--okta` with the organization's Okta address to spray Okta instead of Microsoft 365. Everything else works the
same way: pace, windows, pausing, resuming, reports.

```bash
cloudtempo run -u users.txt -p passwords.txt --okta example.okta.com -d example.com --direct
```

- `--okta`: the address of their Okta sign-in page, for example `example.okta.com` or a custom domain like
  `login.example.com`. Get it from the organization.
- `-d` is optional with Okta. If you give it, usernames without `@` get `@domain` added. Without it, usernames are
  used exactly as written, since Okta usernames don't have to be email addresses.

Things that are different with Okta:

- **Okta usually hides lockouts.** By default it answers a locked account with the same "Authentication failed" as
  a wrong password. CloudTempo only sees lockouts if the organization turned on "Show lock out failures" in its
  password policy, and even then it may not on newer (Identity Engine) orgs. So the pace is what keeps accounts
  from locking: set `--limit` and `--wait` from the organization's lockout policy. `--user-budget` and
  `--lockout-threshold` work here too if you want a hard cap.
- **Okta doesn't answer over IPv6,** so trevorproxy's IPv6 range can't reach it. Use `--direct`, or an IPv4 proxy
  with `--proxy`. CloudTempo checks this before starting.
- **Okta can block your IP.** Okta ThreatInsight can refuse sign-ins from addresses it doesn't trust. CloudTempo
  treats HTTP 403 as an IP block: it pauses and tries those attempts again after you resume. The organization can
  exclude your address from ThreatInsight.
- **`--validate-users` doesn't work** (it uses Microsoft services). Build the user list from recon and confirmed
  addresses, without the Teams check.
- **Classic or Identity Engine.** The summary shows which one Okta reports. Okta reports this for any
  `*.okta.com` name, even one with no organization behind it, so it can't tell you the address is right.
- If the organization's Microsoft 365 sign-in sends users to Okta, the summary for a normal spray shows a
  "federated" warning. Spray Okta directly with `--okta` instead.

Okta responses:

| Okta answer | Meaning | What CloudTempo does |
|---|---|---|
| `SUCCESS` | Correct password, no multi-factor authentication | Saves the password |
| `MFA_REQUIRED`, `MFA_ENROLL`, `PASSWORD_EXPIRED`, `PASSWORD_WARN` | Correct password | Saves the password |
| `LOCKED_OUT` | Account locked (only shown if the organization allows it) | Stops trying that user; counts toward `--max-lockouts` |
| 401 "Authentication failed" | Wrong password, unknown user, or a hidden lockout | Continues |
| 429 | Rate limited | Pauses |
| 403 | Okta refused the source IP address | Pauses; tries the attempt again after you resume |
| Anything else | Unknown | Stops trying that user and lists it in `review.txt` |

## Checking, pausing and stopping

You can do these from any terminal on the server. You don't need the tmux window the spray is running in.

```bash
cloudtempo status  -o cloudtempo-out   # progress, found passwords, lockouts, current wait
cloudtempo pause   -o cloudtempo-out   # hold the spray; it keeps running but sends nothing
cloudtempo unpause -o cloudtempo-out   # continue a held spray
cloudtempo stop    -o cloudtempo-out   # stop the spray; continue later with --resume
cloudtempo list                        # every spray on this server, and which are running
```

`cloudtempo status` and `cloudtempo list` both accept `--json` for use in scripts. `status --json --events 20` also
includes the last 20 events.

`cloudtempo run ... --plan` runs every check a real start would, then prints the summary and warnings as JSON and
exits. It sends nothing and creates nothing. It works with `--resume` too, to preview a list change. Errors go to
stderr with exit code 1. `needs_yes` is true when the summary has warnings, the same case where `run` asks you to
type `yes`.

`Ctrl-c` in the spray window also stops it cleanly.

To get alerts in Slack or Microsoft Teams, add `--webhook <incoming webhook URL>` (with `--webhook-format teams` for
Teams). You'll get a message when the spray starts, finds a password, sees a lockout, pauses or finishes. Passwords
are hidden in these messages unless you add `--webhook-secrets`.

## Resuming a spray

### 1. Check why it stopped

```bash
cloudtempo status -o cloudtempo-out
```

| Status | What happened | What to do before resuming |
|---|---|---|
| `stopped` | Someone stopped it, or the session closed | Nothing |
| `paused (lockout_streak)` or `paused (lockout_growth)` | Accounts locked (listed in `locked-out.txt`) | Tell your contact at the organization. Consider a slower pace or a lower `--max-lockouts` |
| `paused (unrecognized)` | Microsoft sent responses CloudTempo doesn't know | Look at the codes in `review.txt` |
| `paused (throttled)` | Microsoft is rate limiting you | Wait at least an hour, then resume more slowly |
| `paused (ip_blocked)` | Microsoft blocked the IP address you spray from. The accounts are fine | Change the address, for example a new IPv6 range for trevorproxy. The blocked attempts are tried again |
| `paused (network)`, `(silence)` or `(exit)` | Problem with the proxy or trevorspray | Check the trevorproxy window and `cloudtempo-out/cloudtempo.log` |
| `error` | Wrong domain, or no Microsoft 365 tenant | Fix the domain and start a new run |
| `complete` | All passwords tried | Nothing, or add passwords (below) |

### 2. Resume

```bash
cloudtempo run --resume -o cloudtempo-out
```

You'll see the summary again, with the reason it stopped. Type `y` to continue.

You can change these when resuming: `--limit`, `--wait`, `--delay`, `--jitter`, `--window`, `--tz`, `--days`,
`--max-lockouts`, `--user-budget`, `--budget-window`, `--lockout-threshold`, the proxy options, and the webhook
options. For example, to slow down:

```bash
cloudtempo run --resume -o cloudtempo-out --limit 1 --wait 30
```

You can also swap in an edited user list (`-u`) or password list (`-p`), described below. You can't change the domain
(`-d`) or the Okta org (`--okta`). For those, start a new run in a new folder.

### Using an edited password list

`--resume` uses the password list saved when the spray started. Editing your passwords file does nothing on its
own. To use the edited file, add `-p`:

```bash
cloudtempo run --resume -o cloudtempo-out -p passwords.txt
```

Passwords are matched by their exact text:

- Passwords already finished are skipped.
- A password that was partway through continues with the users who haven't had it yet.
- New passwords are tried in the order they appear in your file.
- Passwords you removed are not tried again. Attempts already made with them stay in the results.

The summary shows what will change before you confirm. If you fixed a typo in a password, the old spelling counts as
removed and the new spelling as new.

### Using an edited user list

The same goes for users: `--resume` uses the user list saved when the spray started. To use an edited file, add `-u`:

```bash
cloudtempo run --resume -o cloudtempo-out -u users.txt
```

- New users only get the passwords not yet sprayed. Passwords already finished aren't tried against them.
- Users you removed are not tried again. Their attempts stay in the results.
- Users already locked, found, or otherwise excluded stay excluded, even if they're still in the file.
- Bare names get the same domain as when the spray started.
- If the run used `--validate-users`, only the new users are validated before they're sprayed.

You can use `-u` and `-p` together. The summary shows what will change before you confirm.

### What resuming guarantees

- A user and password that Microsoft has already answered is never sent again. (Attempts Microsoft refused because
  of rate limiting are tried again later, because Microsoft never checked them.)
- Stopping and resuming never gives you extra guesses. The wait between groups continues where it left off.
- Users who were locked, found, or removed stay excluded.
- If a request might have been in progress when the spray stopped, that user and password count as tried and are not
  repeated (shown as `uncertain` in the results).

### Starting a new run instead

To change the domain or the Okta org, start a new run with a new output folder, for example `-o cloudtempo-out-2`.
The per-domain attempt history still applies, so the pace stays safe. Don't use `--start-fresh` on a folder you
want to keep: it deletes that folder's results.

## Building the user list

These commands collect likely usernames and check which ones exist. None of them sends a password.

```bash
cloudtempo recon -d example.com --org "Example Corp"    # 1. collect emails, names and words
cloudtempo users -d example.com --teams-user you@yourcompany.com   # 2. build and check the user list
```

### Step 1: `cloudtempo recon`

Recon collects email addresses, people's names and common words from these sources:

| Source | How to use it | Notes |
|---|---|---|
| Hunter.io | Set `HUNTER_API_KEY` | Emails, names and the address format Hunter has seen. The free plan returns 10 results. |
| Wayback Machine | On by default | Reads archived copies of the organization's website (team, about and contact pages first). |
| PGP keyservers | On by default | Email addresses published with PGP keys. |
| Your own list | `--emails found.txt` | Addresses you found yourself (search engines, LinkedIn, email signatures). One per line: `addr`, `First Last <addr>` or `First Last, addr`. |
| The live website | `--crawl https://www.example.com` | Reads the organization's current website. **This sends requests to their server and appears in their logs.** It asks before starting. Use `--crawl-delay` (seconds between pages, default 1) and `--crawl-pages` (default 100). |

Recon doesn't search the open web. If a quick search engine search finds addresses recon missed, save them in a
file and add `--emails found.txt`.

Add `-v` to see every request as it happens. The same detail is always saved to `cloudtempo-recon/recon.log`.

Recon writes these files to `cloudtempo-recon/`:

- `emails.txt`: personal email addresses found
- `role-emails.txt`: shared addresses such as `info@` and `sales@` (not used as users)
- `names.csv`: people's names and where they were found
- `format.json`: the email format recon thinks the organization uses (for example `first.last`), and why
- `terms.txt`: words from the website that might appear in passwords (see [Building the password list](#building-the-password-list))

### Step 2: `cloudtempo users`

`users` builds a list of possible addresses, then checks which ones exist. The list is made in this order:

1. addresses recon found
2. addresses made from names recon found, in the detected format
3. your own list, if you add `--extra myusers.txt`
4. the most common names in the detected format, from
   [statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames)
   (`--top 2000` by default)

If recon couldn't detect the format, add `--format`. For `john.smith@` use `first.last`; for `jsmith@` use
`flast`. Run `cloudtempo users --help` to see all formats.

**Checking which users exist.** By default this uses Microsoft Teams: CloudTempo signs in as **your own** work
account and asks Teams whether each address exists. It doesn't send passwords or sign-ins to the organization you're
testing. You sign in once with a code:

1. CloudTempo shows a message like "go to https://microsoft.com/devicelogin and enter ABC123".
2. Open that page in a browser, enter the code, and sign in with your own work account. Multi-factor sign-in works.

This works with work or school accounts that have Teams. Personal accounts (outlook.com, hotmail.com) don't work. You
can also give a ready-made access token in the `CLOUDTEMPO_TEAMS_TOKEN` environment variable.

CloudTempo checks that the results are trustworthy. It looks up a made-up address first, which should come back
"not found". It also checks that at least some of the addresses recon found really exist. If a check fails, or
Teams keeps refusing requests, it saves its progress and stops with a list of choices:

```bash
cloudtempo users -o cloudtempo-users --resume                        # try Teams again
cloudtempo users -o cloudtempo-users --resume --method onedrive      # use OneDrive instead (needs the proxy)
cloudtempo users -o cloudtempo-users --resume --method seamless_sso  # use Microsoft's login page check instead
cloudtempo users -o cloudtempo-users --resume --method none          # stop checking
```

The OneDrive check only finds users who have a OneDrive set up. The login page check gets unreliable after many
lookups.

The results are in `cloudtempo-users/`. `valid-users.txt` is the list to spray:

```bash
cloudtempo run -u cloudtempo-users/valid-users.txt -p passwords.txt -d example.com
```

## Building the password list

### Step 1: review `terms.txt`

Open `cloudtempo-recon/terms.txt` in a text editor. It lists words that appeared often on the organization's
website, most likely first. Delete anything that wouldn't be part of a password (people's names, ordinary words),
and add anything you know: product names, the street or city, a sports team, the year the company was founded.

### Step 2 (optional): add local words

People often use local sports teams, colleges or their city in passwords (`Steelers2026!`). To add these, give
the organization's location:

```bash
cloudtempo local -l "Pittsburgh, PA"
```

You can also add `-l "Pittsburgh, PA"` to the `recon` command instead. This adds a separate section to the end of
`terms.txt` with:

- **Built in:** professional sports teams within `--radius` miles (default 50), with the nicknames fans use (Pens,
  Bucs); the well-known colleges of that state and their mascots (Pitt, PennState, NittanyLions); the state and city
  names; and city nicknames (SteelCity, Burgh).
- **From [Wikidata](https://www.wikidata.org)** (looked up through the [QLever](https://qlever.cs.uni-freiburg.de)
  mirror, falling back to Wikidata itself): the county, area codes, smaller sports teams, nearby colleges, and
  well-known landmarks.

Review this section like the rest of the file. If Wikidata is busy, CloudTempo uses only the built-in data and says
so; run `cloudtempo local` again later to fill in the rest. Use `--no-wikidata` to stay offline. Running `local`
again replaces only the local section, so your edits to the rest of the file are kept.

### Step 3: generate the passwords

```bash
cloudtempo passwords --recon cloudtempo-recon -o passwords.txt
```

This combines your top words (`--terms-top 8`, plus `--local-top 6` local words) with common password patterns:
seasons and years (`Winter2026!`), symbols, number endings, and simple letter swaps (`P@ssw0rd`). The patterns
come from [AuthTempo](https://github.com/0x42eau/AuthTempo)'s password mutator, and you can edit them in
`cloudtempo/wordlists/`. Area codes are used as endings (`Steelers412!`).

The list is ordered so the first few passwords already cover every word:

```text
Winter2026!, Winter2026, Example2026!, Steelers2026!, Fall2026!, Example@2026, ...
```

Only passwords that meet the default Microsoft and Active Directory rules are kept: at least 8 characters and 3 of
the 4 character types (uppercase, lowercase, number, symbol). Change this with `--min-length` or `--no-policy`.
`--count 50` sets how many passwords to make. The command prints how long the list will take at the default pace.

## Files CloudTempo creates

The spray writes to `cloudtempo-out/` (change it with `-o`). These files contain real passwords and personal data.
They're readable only by your user; store and delete them according to your agreement with the organization.

| File | Contents |
|---|---|
| `creds.txt` | Valid passwords found, with Microsoft's reason code |
| `locked-out.txt` | Users that reported a lockout |
| `ip-blocked.txt` | Attempts Microsoft refused because of the source IP address (these are tried again) |
| `invalid-users.txt` | Users that don't exist, are disabled, or have no password |
| `review.txt` | Responses CloudTempo didn't recognize |
| `results.csv`, `results.json` | Every user and password tried, and the result |
| `timeline.html` | A summary page you can open in a browser: findings, lockouts and a timeline. Click a count at the top to jump to its list |
| `cloudtempo.log` | Every trevorspray command and its full output |
| `cloudtempo.state.json` | Saved progress, used by `--resume` and `status` |
| `events.jsonl` | Timeline of events, one per line |

`cloudtempo report -o cloudtempo-out` rebuilds `results.*` and `timeline.html`.

All times CloudTempo prints, logs or writes to a report are UTC. A `--window` still follows its `--tz`; waits for it show both (`until 2026-12-29 07:00 UTC, 02:00 EST`).

If you sprayed in several rounds (one output folder each), `cloudtempo combine` builds one page for all of them: totals, a table of rounds, and every valid password, lockout and event marked with its round. Give it the run folders, or a folder that holds them:

```
cloudtempo combine ~/acme -o acme-final.html
cloudtempo combine round1 round2 round3 -o final.html
```

CloudTempo exits with code `0` when finished, `2` when stopped or paused (resumable), and `1` on errors.

## What each Microsoft response means

Microsoft answers each login attempt with an `AADSTS` code. CloudTempo treats them like this:

`50053` has two meanings. CloudTempo runs trevorspray with `-v` so that Microsoft's full error message is logged, and
uses it to tell them apart. If the message is missing or unclear, CloudTempo treats it as a locked account.

| Code | Meaning | What CloudTempo does |
|---|---|---|
| `50126`, `50064` | Wrong password | Continues |
| `50053`, account locked | Smart Lockout locked the account | Stops trying that user; counts toward `--max-lockouts` |
| `50053`, IP blocked | Microsoft blocked the source IP address, not the account | Keeps the user, pauses the spray, tries the attempt again after you resume |
| `50076`, `50079`, `50072`, `50074`, `50158` | Correct password; multi-factor authentication required | Saves the password |
| `53000` to `53004`, `530031`, `50097`, `50105`, `65001`, `90072`, `50131` | Correct password; blocked by an access policy | Saves the password |
| `50055`, `50144` | Correct password, but it has expired | Saves the password |
| No error (a login token was issued) | Correct password, no multi-factor authentication | Saves the password |
| `50034`, `50057`, `50056` | User doesn't exist, is disabled, or has no password | Removes the user |
| `50196`, HTTP 429 | Microsoft is rate limiting | Pauses |
| `50059`, `50128`, `900023`, `90002` | No Microsoft 365 tenant for that domain | Stops |
| `80014` | On-premises sign-in timed out | Counts as tried, not repeated |
| `700016` or any other code | Unknown | Stops trying that user and lists it in `review.txt` |

## Troubleshooting

**`error: externally-managed-environment` when running `pip install`.** Kali and recent Debian don't let pip
install into the system Python. Use `pipx install` as shown in [Install](#install).

**`trevorspray not found`.** Run `which trevorspray`. If it prints nothing, run `pipx ensurepath` and open a new
terminal. If trevorspray is installed somewhere else, add `--trevorspray-path /path/to/trevorspray`.

**`proxy socks5://127.0.0.1:1080: not reachable`.** trevorproxy isn't running. Start it as shown in
[Set up the IPv6 proxy](#set-up-the-ipv6-proxy).

**`proxy could not reach prdv6a.aadg.msidentity.com:443`.** trevorproxy is running but can't get out over IPv6.
Check that the /64 range is added to the server, and that the range and interface in the trevorproxy command are
right.

**The summary says `tenant check failed`.** The server couldn't reach Microsoft to look up the domain, so the summary
can't show the organization's name. CloudTempo still runs. Check the server's internet connection, and make sure
the domain is spelled correctly before you type `y`. `--skip-tenant-check` skips this lookup.

**`confirmation needed but stdin is not a terminal`.** You started CloudTempo from a script. Check the summary with
`--dry-run`, then add `--yes`.

**The colorful display looks garbled, or shows boxes or question marks.** Your terminal or font doesn't support
some of the characters. Add `--plain`. In tmux, starting it with `tmux -u` turns on UTF-8 support.

**Recon found no users.** See [Step 1: cloudtempo recon](#step-1-cloudtempo-recon). Add addresses you find
yourself with `--emails`.

**The Teams check stops with "a made-up address came back as..."** Teams results can't be trusted for this
organization. Use `--resume --method onedrive`.

## Limits

- Microsoft doesn't publish exactly how Smart Lockout counts attempts, and the organization's own lockout settings
  may also apply. If they use pass-through authentication or federation (ADFS or another sign-in provider), their
  on-premises lockout policy applies as well. Ask them which applies, and keep the pace well below their limit.
- For federated domains, the summary shows a warning. Results may not reflect the other sign-in provider.
- trevorspray keeps its own list of attempts already made on the server (`~/.trevorspray/tried_logins.txt`) and
  skips them. CloudTempo records these as `skipped_prior`.
- The built-in sports team and college lists (`cloudtempo/localdata.py`) were last updated in December 2026.
  Teams move and rename; update the file when they do.
- The Teams user check uses an unofficial Microsoft endpoint, which may change without notice.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

The tests don't use the network. They use a built-in stand-in for trevorspray.

## Credits

- [trevorspray and trevorproxy](https://github.com/blacklanternsecurity/TREVORspray) by Black Lantern Security send
  the login attempts and rotate the IPv6 addresses.
- [AuthTempo](https://github.com/0x42eau/AuthTempo) provides the password mutator and the pacing approach.
- [TeamsEnum](https://github.com/lucidra-security/TeamsEnum) by Lucidra Security showed how Teams can confirm which
  users exist.
- [statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames) provides the
  common-name lists.
- Local data comes from [Wikidata](https://www.wikidata.org), queried through
  [QLever](https://qlever.cs.uni-freiburg.de) at the University of Freiburg.
