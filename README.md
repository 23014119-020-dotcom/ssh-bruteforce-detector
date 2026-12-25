# SSH Brute Force Detector

A small SOC tool that reads a Linux SSH log and answers three questions:

1. Is someone guessing passwords on this server?
2. Did any of them get in?
3. What should I do now?

Every alert is mapped to MITRE ATT&CK. It is one Python file with no packages to install.

## The problem

A server with SSH open to the internet collects failed logins all day. Nobody reads
thousands of lines by hand, so the one line that matters is easy to miss: a **successful**
login that comes right after many failed ones. This tool puts that line at the top.

## Try it

You need Python 3.11 or newer.

```bash
python ssh_detector.py samples/lab-auth.log
```

```text
25 login attempts read, 4 alerts

[CRITICAL] Login succeeded right after an attack
  time    2026-12-23T20:50:14 to 2026-12-23T20:50:37
  from    127.0.0.66
  account labadmin
  failed  8
  ATT&CK  T1110 Brute Force, T1078 Valid Accounts
  do now  Call the account owner. If it was not them: end the session, ...
```

The full report for this sample is in [samples/lab-report.md](samples/lab-report.md).

On your own server:

```bash
sudo python3 ssh_detector.py /var/log/auth.log --format markdown > report.md
```

Debian 12 and Fedora do not write that file by default. Read the journal instead:

```bash
sudo journalctl -t sshd -t sshd-session -o short-iso | python3 ssh_detector.py -
```

| Option | Meaning |
| --- | --- |
| `--threshold 5` | how many failures (or accounts, or addresses) is too many |
| `--window 10` | how many minutes to look back |
| `--allow 10.0.0.0/8` | trusted address or network to ignore |
| `--format text`, `markdown` or `json` | output style |
| `--as-of 2025-06-01` | for old logs that have no year in the date |

Exit code: 0 no alerts, 1 alerts found, 2 the log could not be read.

## What it detects

| Alert | How it is recognised (within 10 minutes) | MITRE ATT&CK | Severity |
| --- | --- | --- | --- |
| Brute force | one address fails 5 times on one account | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | medium |
| Password spraying | one address fails on 5 different accounts | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | medium |
| Distributed attack | 5 different addresses fail on one account | [T1110](https://attack.mitre.org/techniques/T1110/) | high |
| Possible break-in | a password login works right after any of these | T1110 + [T1078](https://attack.mitre.org/techniques/T1078/) | critical |

One long attack gives one alert, not thousands.

## Where the sample log comes from

`samples/lab-auth.log` was written by a real OpenSSH server on Ubuntu 24.04, in a throwaway
lab machine. The attacks were simulated by [lab/run_lab.sh](lab/run_lab.sh) against that same
machine, over loopback only. The lab also has two normal users, and one of them mistypes the
password twice. The tests check that neither of them causes an alert.

It has not been used on a company network.

## Limits

- A slow attacker, for example one guess every 5 minutes, stays under the threshold.
- A real user who mistypes 5 times and then gets in looks the same as a break-in. An analyst
  has to check. Use `--allow` for trusted networks.
- On a server that accepts only SSH keys, sshd never writes "Failed password". The tool counts
  "Invalid user" and "Connection closed by authenticating user" lines there instead. A person
  who connects and gives up looks the same in those lines. Successful key logins are not read,
  so a break-in with a stolen key is not reported.
- It reads a saved log. It is not live, and it does not block anyone.
- Dates without a time zone are treated as UTC.

## Tests

```bash
pip install pytest
python -m pytest
```

The tests include an attacker who puts a fake IP address inside the username to blame
someone else, and one who puts HTML in it to attack the report.

## How it was built

Built with help from an AI assistant (Claude).

## Thanks

A reader on LinkedIn reported that attacks on key-only servers were missed.

## Copyright

Copyright 2026 Muhammad Qasim Imtiaz. All rights reserved.
