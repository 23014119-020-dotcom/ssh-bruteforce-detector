#!/usr/bin/env python3
"""Find password attacks in Linux SSH logs and map them to MITRE ATT&CK.

The program works in three steps:
  1. parse   - turn each useful log line into a Login (time, IP, user, success)
  2. detect  - slide a time window over the logins and raise Alerts
  3. report  - print the alerts, or write them as JSON or a Markdown report

It only reads a log file. It never connects to anything and never blocks anyone.
"""

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------- 1. parse

# Two log styles: "2026-12-23T20:50:08.323146+00:00 host sshd[1]: ..." (new Ubuntu)
# and "Dec 23 20:50:08 host sshd[1]: ..." (older systems, no year).
# OpenSSH 9.8 and newer log as "sshd-session" instead of "sshd".
LINE = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) "
    r"\S+ sshd(?:-session)?\[(?P<pid>\d+)\]: (?P<message>.*)$"
)
# rsyslog can squash identical lines into one.
REPEATED = re.compile(r"^message repeated (?P<times>\d+) times: \[ (?P<message>.*)\]$")
# The username is typed by the attacker, so it can contain anything, even a fake
# " from 8.8.8.8 port 22 ssh2". The greedy ".*" plus the "$" at the end make sure
# we take the LAST address on the line, which is the one sshd wrote itself.
LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+) ssh2$"
)
PASSWORD_METHODS = {"password", "keyboard-interactive/pam"}
# A server that accepts only SSH keys never writes "Failed password". An attack on it
# shows up as "Invalid user bob from ..." when the account does not exist, and as
# "Connection closed by authenticating user root ..." when it does.
KEY_ONLY = [
    re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)$"),
    re.compile(
        r"^(?:Connection (?:closed|reset) by|Disconnected from) authenticating user "
        r"(?P<user>.*) (?P<ip>\S+) port (?P<port>\d+) \[preauth\]$"
    ),
]


@dataclass(frozen=True)
class Login:
    time: datetime
    ip: str
    user: str
    success: bool


def parse_time(text, as_of):
    """Return an aware datetime. Old syslog has no year, so we take the most
    recent year that does not put the event in the future."""
    if text[0].isdigit():
        time = datetime.fromisoformat(text)
        return time if time.tzinfo else time.replace(tzinfo=timezone.utc)
    for year in range(as_of.year, as_of.year - 9, -1):
        try:
            time = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:  # 29 February in a year that is not a leap year
            continue
        time = time.replace(tzinfo=timezone.utc)
        if time <= as_of + timedelta(days=1):
            return time
    raise ValueError(f"cannot read time: {text!r}")


def parse(lines, as_of):
    """Return login attempts sorted by time. All other lines are ignored."""
    logins, maybe, password_tried = [], [], set()
    for line in lines:
        outer = LINE.match(line.rstrip("\r\n"))
        if not outer:
            continue
        message, times = outer["message"], 1
        repeated = REPEATED.match(message)
        if repeated:
            message, times = repeated["message"], int(repeated["times"])
        found = LOGIN.match(message)
        if found and found["method"] not in PASSWORD_METHODS:
            continue
        key_only = None if found else next(filter(None, (p.match(message) for p in KEY_ONLY)), None)
        match = found or key_only
        if not match:
            continue
        try:
            time = parse_time(outer["time"], as_of)
            ip = str(ipaddress.ip_address(match["ip"]))
        except ValueError:
            continue
        connection = (outer["pid"], ip, match["port"])
        if found:
            password_tried.add(connection)
            logins += [Login(time, ip, found["user"], found["result"] == "Accepted")] * times
        else:
            maybe.append((connection, Login(time, ip, key_only["user"], False)))
    # A password server writes these lines too, next to "Failed password" for the same
    # connection. Those guesses are already counted, so do not count them twice.
    logins += [login for connection, login in maybe if connection not in password_tried]
    return sorted(logins, key=lambda login: login.time)


# --------------------------------------------------------------- 2. detect

RULES = {
    "brute-force": {
        "title": "Brute force: one address guessing one account",
        "severity": "medium",
        "mitre": ["T1110.001 Password Guessing"],
        "action": "Block the address and check that the account has a strong password.",
    },
    "password-spray": {
        "title": "Password spraying: one address trying many accounts",
        "severity": "medium",
        "mitre": ["T1110.003 Password Spraying"],
        "action": "Block the address and look for a later success on any of these accounts.",
    },
    "distributed": {
        "title": "Distributed attack: many addresses trying one account",
        "severity": "high",
        "mitre": ["T1110 Brute Force"],
        "action": "Blocking one address is not enough. Turn on SSH keys or MFA for the account.",
    },
    "compromise": {
        "title": "Login succeeded right after an attack",
        "severity": "critical",
        "mitre": ["T1110 Brute Force", "T1078 Valid Accounts"],
        "action": "Call the account owner. If it was not them: end the session, reset the "
        "password, and check what was run after the login.",
    },
}
SEVERITY_ORDER = ["critical", "high", "medium"]


@dataclass
class Alert:
    rule: str
    first_seen: datetime
    last_seen: datetime
    ips: set
    users: set
    failures: int


class Burst:
    """Watches failed logins that share a key (an IP, a user, or both).

    It keeps only failures from the last `window` and counts how many different
    `item`s they have (for example different usernames). At the threshold it opens
    one Alert, and keeps updating that same Alert while the attack goes on, so
    5,000 guesses give one alert and not 5,000.
    """

    def __init__(self, rule, window, threshold, item):
        self.rule, self.window = rule, window
        self.threshold, self.item = threshold, item
        self.recent, self.counts, self.alert = deque(), Counter(), None

    def add(self, login):
        """Add one failure. Return an Alert only when a new one opens."""
        self.recent.append(login)
        self.counts[self.item(login)] += 1
        while login.time - self.recent[0].time > self.window:
            old = self.item(self.recent.popleft())
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        # item None means "count every failure", otherwise count different items.
        count = len(self.recent) if None in self.counts else len(self.counts)
        if count < self.threshold:
            self.alert = None
            return None
        if self.alert:
            self.alert.last_seen = login.time
            self.alert.ips.add(login.ip)
            self.alert.users.add(login.user)
            self.alert.failures += 1
            return None
        self.alert = make_alert(self.rule, self.recent, login.time)
        return self.alert


def make_alert(rule, failures, last_seen):
    return Alert(
        rule,
        failures[0].time,
        last_seen,
        {f.ip for f in failures},
        {f.user for f in failures},
        len(failures),
    )


def detect(logins, window=timedelta(minutes=10), threshold=5, allow=()):
    """Return alerts, most serious first. `allow` is a list of trusted networks."""
    rules = [
        # rule name, what the failures must share, what we count (None = every failure)
        ("brute-force", lambda f: (f.ip, f.user), lambda f: None),
        ("password-spray", lambda f: f.ip, lambda f: f.user),
        ("distributed", lambda f: f.user, lambda f: f.ip),
    ]
    bursts, alerts = {}, []
    failures_by_ip, failures_by_user = defaultdict(deque), defaultdict(deque)

    for login in logins:
        if any(ipaddress.ip_address(login.ip) in network for network in allow):
            continue
        by_ip, by_user = failures_by_ip[login.ip], failures_by_user[login.user]
        for recent in (by_ip, by_user):
            while recent and login.time - recent[0].time > window:
                recent.popleft()

        if not login.success:
            by_ip.append(login)
            by_user.append(login)
            for name, key, item in rules:
                burst = bursts.setdefault(
                    (name, key(login)), Burst(name, window, threshold, item)
                )
                alert = burst.add(login)
                if alert:
                    alerts.append(alert)
            continue

        # A success is suspicious if this address just failed many times, or if it
        # is one of many addresses that were just attacking this account.
        attackers = {f.ip for f in by_user}
        evidence = None
        if len(by_ip) >= threshold:
            evidence = by_ip
        elif login.ip in attackers and len(attackers) >= threshold:
            evidence = by_user
        if evidence:
            alert = make_alert("compromise", evidence, login.time)
            alert.ips, alert.users = {login.ip}, {login.user}
            alerts.append(alert)
            by_ip.clear()  # one break-in gives one alert, not one per later login

    return sorted(
        alerts, key=lambda a: (SEVERITY_ORDER.index(RULES[a.rule]["severity"]), a.first_seen)
    )


# --------------------------------------------------------------- 3. report


def to_dict(alert):
    return {
        "rule": alert.rule,
        **RULES[alert.rule],
        "first_seen": alert.first_seen.isoformat(),
        "last_seen": alert.last_seen.isoformat(),
        "ips": sorted(alert.ips),
        "users": sorted(alert.users),
        "failed_logins": alert.failures,
    }


def safe(text):
    """Usernames come from the attacker. Keep them from changing the look of the
    terminal or adding links and HTML to the report."""
    return re.sub(r"[^\w.:@+-]", "?", text)[:40]


def short_list(values, quote="", limit=8):
    shown = ", ".join(quote + safe(v) + quote for v in values[:limit])
    return shown + (f" and {len(values) - limit} more" if len(values) > limit else "")


def to_text(alerts, total):
    lines = [f"{total} login attempts read, {len(alerts)} alerts"]
    for a in map(to_dict, alerts):
        lines += [
            "",
            f"[{a['severity'].upper()}] {a['title']}",
            f"  time    {a['first_seen'][:19]} to {a['last_seen'][:19]}",
            f"  from    {short_list(a['ips'])}",
            f"  account {short_list(a['users'])}",
            f"  failed  {a['failed_logins']}",
            f"  ATT&CK  {', '.join(a['mitre'])}",
            f"  do now  {a['action']}",
        ]
    return "\n".join(lines) + "\n"


def to_markdown(alerts, total):
    lines = ["# SSH attack report", "", f"Login attempts read: {total}. Alerts: {len(alerts)}.", ""]
    if not alerts:
        lines.append("No attack pattern was found.")
    for number, a in enumerate(map(to_dict, alerts), 1):
        lines += [
            f"## {number}. {a['title']}",
            "",
            f"- Severity: **{a['severity']}**",
            f"- Time: {a['first_seen'][:19]} to {a['last_seen'][:19]}",
            f"- From: {short_list(a['ips'], '`')}",
            f"- Account: {short_list(a['users'], '`')}",
            f"- Failed logins: {a['failed_logins']}",
            f"- MITRE ATT&CK: {', '.join(a['mitre'])}",
            f"- What to do: {a['action']}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def to_json(alerts, total):
    return json.dumps({"logins_read": total, "alerts": [to_dict(a) for a in alerts]}, indent=2) + "\n"


FORMATS = {"text": to_text, "markdown": to_markdown, "json": to_json}


def positive(text):
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def main(argv=None):
    cli = argparse.ArgumentParser(description="Find password attacks in Linux SSH logs.")
    cli.add_argument("log", help="path to auth.log, or - to read from standard input")
    cli.add_argument("--window", type=positive, default=10, help="minutes to look back (default 10)")
    cli.add_argument("--threshold", type=positive, default=5, help="how many is too many (default 5)")
    cli.add_argument("--allow", type=ipaddress.ip_network, action="append", default=[],
                     help="trusted address or network to ignore, can be repeated")
    cli.add_argument("--format", choices=FORMATS, default="text")
    cli.add_argument("--as-of", type=datetime.fromisoformat, default=None,
                     help="date the log was taken, for old logs without a year (default today)")
    args = cli.parse_args(argv)

    as_of = args.as_of or datetime.now(timezone.utc)
    if not as_of.tzinfo:
        as_of = as_of.replace(tzinfo=timezone.utc)
    try:
        if args.log == "-":
            logins = parse(sys.stdin, as_of)
        else:
            with open(args.log, encoding="utf-8", errors="replace") as file:
                logins = parse(file, as_of)
    except OSError as error:
        print(f"Cannot read the log: {error}", file=sys.stderr)
        return 2

    alerts = detect(logins, timedelta(minutes=args.window), args.threshold, args.allow)
    sys.stdout.write(FORMATS[args.format](alerts, len(logins)))
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
