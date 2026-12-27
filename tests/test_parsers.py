from datetime import datetime, timezone

import pytest

from src.generator import generate_logs
from src.models import DetectionRule
from src.parsers import (
    LogEvent,
    RuleMatch,
    apply_rules,
    compute_log_stats,
    load_log_file,
    parse_auth_line,
    parse_nginx_line,
    parse_ufw_line,
    parse_auth_log,
    parse_nginx_log,
    parse_ufw_log,
)


def test_auth_parser_normalizes_failed_login_and_sudo_lines():
    failed = parse_auth_line(
        "Jan 15 09:00:00 lab-server sshd[1234]: Failed password for root "
        "from 203.0.113.8 port 43210 ssh2"
    )
    sudo = parse_auth_line(
        "Jan 15 09:01:00 lab-server sudo: deploy : TTY=pts/0 ; "
        "PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/id"
    )

    assert isinstance(failed, LogEvent)
    assert failed.timestamp == datetime(2000, 1, 15, 9, 0, tzinfo=timezone.utc)
    assert failed.log_type == "auth"
    assert failed.source_ip == "203.0.113.8"
    assert failed.severity_hint == "high"
    assert sudo is not None
    assert sudo.source_ip is None
    assert sudo.severity_hint == "medium"


def test_nginx_parser_handles_combined_access_log():
    event = parse_nginx_line(
        '198.51.100.4 - - [15/Jan/2025:09:00:00 +0000] '
        '"GET /?id=1%20UNION%20SELECT HTTP/1.1" 403 215 "-" "sqlmap/1.7"'
    )

    assert event is not None
    assert event.timestamp == datetime(2025, 1, 15, 9, 0, tzinfo=timezone.utc)
    assert event.log_type == "nginx"
    assert event.source_ip == "198.51.100.4"
    assert event.severity_hint == "medium"


def test_ufw_parser_extracts_source_and_severity():
    event = parse_ufw_line(
        "Jan 15 09:00:00 lab-firewall kernel: [UFW BLOCK] IN=eth0 OUT= "
        "SRC=198.51.100.7 DST=192.0.2.10 LEN=60 PROTO=TCP SPT=40000 DPT=22"
    )

    assert event is not None
    assert event.log_type == "ufw"
    assert event.source_ip == "198.51.100.7"
    assert event.severity_hint == "medium"


@pytest.mark.parametrize(
    ("parser", "line"),
    [
        (parse_auth_line, "not an auth log"),
        (parse_nginx_line, '198.51.100.1 - - [bad-date] "GET / HTTP/1.1" 200 1'),
        (parse_ufw_line, "Jan 15 09:00:00 host kernel: [UFW BLOCK] SRC=bad"),
        (parse_auth_line, None),
        (parse_nginx_line, b"binary"),
        (parse_ufw_line, 42),
    ],
)
def test_line_parsers_ignore_malformed_input(parser, line):
    assert parser(line) is None


@pytest.mark.parametrize(
    ("scenario", "parser", "expected_type"),
    [
        ("ssh_bruteforce", parse_auth_log, "auth"),
        ("port_scan", parse_ufw_log, "ufw"),
        ("web_attack", parse_nginx_log, "nginx"),
    ],
)
def test_log_parsers_accept_generated_scenarios(scenario, parser, expected_type):
    lines, _ = generate_logs(scenario, seed=41)
    events = parser(lines)

    assert events
    assert all(event.log_type == expected_type for event in events)
    assert all(event.raw_line in lines for event in events)


def test_batch_parser_accepts_log_text():
    text = (
        "Jan 15 09:00:00 host sshd[1]: Failed password for root from "
        "203.0.113.10 port 22 ssh2\ninvalid\n"
    )

    events = parse_auth_log(text)
    assert len(events) == 1
    assert events[0].source_ip == "203.0.113.10"


def test_load_log_file_handles_missing_binary_and_text_files(tmp_path):
    missing = tmp_path / "missing.log"
    binary = tmp_path / "binary.log"
    text = tmp_path / "auth.log"
    binary.write_bytes(b"\x00\x01\x02")
    text.write_bytes(b"line one\nline two\n")

    assert load_log_file(missing) == []
    assert load_log_file(binary) == []
    assert load_log_file(text) == ["line one", "line two"]


def test_apply_rules_returns_matches_with_rule_name_and_severity():
    events = parse_auth_log(
        [
            "Jan 15 09:00:00 host sshd[1]: Failed password for root from "
            "203.0.113.10 port 22 ssh2",
            "Jan 15 09:00:10 host sshd[2]: Accepted publickey for learner from "
            "192.0.2.10 port 22 ssh2",
        ]
    )
    rules = [
        DetectionRule("SSH failures", "auth", r"Failed password", "high"),
        DetectionRule("All logins", "all", r"sshd", "low"),
        DetectionRule("Nginx only", "nginx", r".*", "critical"),
    ]

    matches = apply_rules(events, rules)

    assert len(matches) == 3
    assert all(isinstance(match, RuleMatch) for match in matches)
    assert [(match.rule_name, match.severity) for match in matches] == [
        ("SSH failures", "high"),
        ("All logins", "low"),
        ("All logins", "low"),
    ]
    assert matches[0].event is events[0]


def test_compute_log_stats_counts_events_matches_and_minute_buckets():
    lines, metadata = generate_logs("ssh_bruteforce", seed=7)
    events = parse_auth_log(lines)
    rules = [DetectionRule("SSH failures", "auth", r"Failed password", "high")]
    matches = apply_rules(events, rules)

    stats = compute_log_stats(events, matches)

    assert stats["counts_by_log_type"] == {"auth": len(events), "nginx": 0, "ufw": 0}
    assert stats["top_source_ips"][metadata["attacker_ip"]] == metadata["failed_count"] + 1
    assert sum(stats["severity_distribution"].values()) == len(matches)
    assert all(key.endswith("+00:00") for key in stats["timeline_buckets"])
    assert sum(stats["timeline_buckets"].values()) == len(events)