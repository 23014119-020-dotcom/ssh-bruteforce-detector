import json
import sys
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import ssh_detector as sd  # noqa: E402

AS_OF = datetime(2026, 12, 23, tzinfo=timezone.utc)
START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
SAMPLE = ROOT / "samples" / "lab-auth.log"


def login(seconds, ip="203.0.113.5", user="root", ok=False):
    return sd.Login(START + timedelta(seconds=seconds), ip, user, ok)


def rules(alerts):
    return sorted(a.rule for a in alerts)


def line(message, time="2026-12-01T09:00:00+00:00", program="sshd"):
    return f"{time} server {program}[10]: {message}"


FAILED = "Failed password for root from 203.0.113.5 port 4000 ssh2"


# --- reading the log

def test_reads_failed_accepted_and_invalid_user():
    logins = sd.parse([
        line(FAILED),
        line("Failed password for invalid user bob from 2001:db8::1 port 1 ssh2"),
        line("Accepted password for ali from 198.51.100.7 port 2 ssh2"),
    ], AS_OF)
    assert [(x.user, x.ip, x.success) for x in logins] == [
        ("root", "203.0.113.5", False),
        ("bob", "2001:db8::1", False),
        ("ali", "198.51.100.7", True),
    ]


def test_new_openssh_program_name():
    assert len(sd.parse([line(FAILED, program="sshd-session")], AS_OF)) == 1


def test_ignores_other_programs_key_logins_and_junk():
    assert sd.parse([
        line(FAILED, program="fake"),
        line("Accepted publickey for ali from 198.51.100.7 port 2 ssh2: RSA SHA256:x"),
        "", "not a log line", line("Connection closed by 203.0.113.5 port 4000 [preauth]"),
    ], AS_OF) == []


def key_only_log(users, valid=()):
    """What sshd writes with PasswordAuthentication no: never a "Failed password"."""
    lines = []
    for i, user in enumerate(users):
        end = f"203.0.113.5 port {4000 + i}"
        state = "authenticating" if user in valid else "invalid"
        if user not in valid:
            lines.append(line(f"Invalid user {user} from {end}"))
        lines.append(line(f"Connection closed by {state} user {user} {end} [preauth]"))
    return lines


def test_key_only_server_is_not_quiet():
    logins = sd.parse(key_only_log(["alice", "bob", "deploy", "test", "oracle"]), AS_OF)
    assert [x.user for x in logins] == ["alice", "bob", "deploy", "test", "oracle"]
    assert rules(sd.detect(logins)) == ["password-spray"]


def test_key_only_server_attack_on_a_real_account():
    logins = sd.parse(key_only_log(["root"] * 5, valid=["root"]), AS_OF)
    assert rules(sd.detect(logins)) == ["brute-force"]


def test_password_server_guess_is_not_counted_twice():
    assert len(sd.parse([
        line("Invalid user bob from 203.0.113.5 port 4000"),
        line("Failed password for invalid user bob from 203.0.113.5 port 4000 ssh2"),
        line("Connection closed by invalid user bob 203.0.113.5 port 4000 [preauth]"),
        line(FAILED.replace("4000", "4001")),
        line("Connection closed by authenticating user root 203.0.113.5 port 4001 [preauth]"),
    ], AS_OF)) == 2


def test_attacker_cannot_fake_the_address_on_a_key_only_server():
    [found] = sd.parse(
        [line("Invalid user x from 8.8.8.8 port 22 from 203.0.113.5 port 9")], AS_OF)
    assert found.ip == "203.0.113.5"


def test_journalctl_output_from_a_pipe(monkeypatch, capsys):
    """Debian 12 and Fedora have no auth.log: people pipe journalctl into "-"."""
    default = "Dec 01 09:00:0{} server sshd[10]: "
    short_iso = "2026-12-01T09:00:0{}+0000 server sshd-session[10]: "
    newer_short_iso = "2026-12-01T09:00:0{}+00:00 server sshd-session[10]: "
    for start in (default, short_iso, newer_short_iso):
        log = ["-- Boot 0123456789abcdef0123456789abcdef --\n"] + [
            start.format(i) + f"Invalid user bob from 203.0.113.5 port {4000 + i}\n"
            for i in range(5)
        ]
        monkeypatch.setattr(sys, "stdin", log)
        assert sd.main(["-", "--as-of", "2026-12-23", "--format", "json"]) == 1
        [alert] = json.loads(capsys.readouterr().out)["alerts"]
        assert (alert["rule"], alert["failed_logins"]) == ("brute-force", 5)


def test_repeated_message_counts_every_time():
    assert len(sd.parse([line(f"message repeated 3 times: [ {FAILED}]")], AS_OF)) == 3


def test_attacker_cannot_fake_the_address_with_a_username():
    trick = "x from 8.8.8.8 port 22 ssh2"
    [found] = sd.parse(
        [line(f"Failed password for invalid user {trick} from 203.0.113.5 port 9 ssh2")], AS_OF)
    assert (found.ip, found.user) == ("203.0.113.5", trick)


def test_old_log_without_year_uses_the_latest_past_year():
    new_year = datetime(2027, 1, 2, tzinfo=timezone.utc)
    times = [x.time for x in sd.parse(
        [line(FAILED, "Dec 31 23:59:00"), line(FAILED, "Jan  1 00:01:00")], new_year)]
    assert [t.year for t in times] == [2026, 2027]
    assert times[1] - times[0] == timedelta(minutes=2)


def test_29_february_goes_back_to_the_leap_year():
    [found] = sd.parse([line(FAILED, "Feb 29 10:00:00")], AS_OF)
    assert found.time.year == 2024


# --- finding attacks

def test_brute_force_alerts_at_the_threshold_not_before():
    assert sd.detect([login(i) for i in range(4)]) == []
    assert rules(sd.detect([login(i) for i in range(5)])) == ["brute-force"]


def test_slow_failures_outside_the_window_do_not_alert():
    assert sd.detect([login(i * 180) for i in range(20)]) == []


def test_long_attack_is_one_alert_with_the_full_count():
    [alert] = sd.detect([login(i) for i in range(2000)])
    assert alert.failures == 2000
    assert alert.last_seen - alert.first_seen == timedelta(seconds=1999)


def test_two_separate_attacks_are_two_alerts():
    assert len(sd.detect([login(i) for i in range(5)] + [login(7200 + i) for i in range(5)])) == 2


def test_spray_and_distributed():
    spray = [login(i, user=f"user{i}") for i in range(5)]
    many = [login(i, ip=f"203.0.113.{i}") for i in range(5)]
    assert rules(sd.detect(spray)) == ["password-spray"]
    assert rules(sd.detect(many)) == ["distributed"]


def test_success_after_attack_is_critical_and_listed_first():
    alerts = sd.detect([login(i) for i in range(6)] + [login(7, ok=True), login(8, ok=True)])
    assert [a.rule for a in alerts] == ["compromise", "brute-force"]
    assert alerts[0].failures == 6


def test_success_during_distributed_attack():
    many = [login(i, ip=f"203.0.113.{i}") for i in range(5)]
    assert "compromise" in rules(sd.detect(many + [login(9, ip="203.0.113.2", ok=True)]))
    # The real owner, from an address that never failed, is not blamed.
    assert "compromise" not in rules(sd.detect(many + [login(9, ip="198.51.100.7", ok=True)]))


def test_normal_mistyping_does_not_alert():
    assert sd.detect([login(0), login(5), login(10, ok=True)]) == []


def test_success_long_after_the_attack_does_not_count():
    assert rules(sd.detect([login(i) for i in range(5)] + [login(3600, ok=True)])) == ["brute-force"]


def test_allow_list():
    assert sd.detect([login(i) for i in range(9)], allow=[ip_network("203.0.113.0/24")]) == []


# --- the real lab log, and the command line

def test_lab_log_finds_the_three_attacks_and_nothing_else(capsys):
    assert sd.main([str(SAMPLE), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert [(a["rule"], len(a["ips"]), a["failed_logins"]) for a in data["alerts"]] == [
        ("compromise", 1, 8), ("distributed", 6, 6),
        ("brute-force", 1, 8), ("password-spray", 1, 6),
    ]
    seen = {ip for a in data["alerts"] for ip in a["ips"]}
    assert not seen & {"127.0.0.10", "127.0.0.11"}  # the two normal users


def test_report_neutralises_hostile_usernames():
    evil = "\x1b[31m`<img src=x>`[click](http://evil)"
    alerts = sd.detect([login(i, user=evil) for i in range(5)])
    for write in (sd.to_text, sd.to_markdown):
        out = write(alerts, 5)
        assert "\x1b" not in out and "<img" not in out and "](" not in out


def test_quiet_log_and_missing_file(tmp_path, capsys):
    quiet = tmp_path / "auth.log"
    quiet.write_text(line("Accepted password for ali from 198.51.100.7 port 2 ssh2") + "\n")
    assert sd.main([str(quiet)]) == 0
    assert sd.main([str(tmp_path / "missing.log")]) == 2
    assert "Cannot read the log" in capsys.readouterr().err
