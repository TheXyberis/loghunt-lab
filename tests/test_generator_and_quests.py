import re

import pytest

from src.generator import generate_logs
from src.parsers import parse_auth_log, parse_nginx_log, parse_ufw_log
from src.quests import (
    BUILT_IN_QUESTS,
    build_quest_debrief,
    check_quest_answer,
    derive_imported_quest_data,
    get_quest,
    quest_is_available,
)


@pytest.mark.parametrize(
    ("scenario", "parser"),
    [
        ("ssh_bruteforce", parse_auth_log),
        ("port_scan", parse_ufw_log),
        ("web_attack", parse_nginx_log),
    ],
)
def test_generated_log_evidence_verifies_its_scenario_quests(scenario, parser):
    lines, ground_truth = generate_logs(scenario, seed=2026)
    events = parser(lines)

    assert len(events) == len(lines)

    if scenario == "ssh_bruteforce":
        failed_events = [event for event in events if "Failed password" in event.raw_line]
        successful_events = [
            event for event in events if "Accepted password" in event.raw_line
        ]
        assert len(failed_events) == ground_truth["failed_count"]
        assert len(successful_events) == 1
        assert successful_events[0].source_ip == ground_truth["attacker_ip"]
        assert ground_truth["first_success_time"] in successful_events[0].raw_line
        assert check_quest_answer(
            "ssh-first-success-time", ground_truth["first_success_time"], ground_truth
        )[0]
        assert check_quest_answer(
            "ssh-failed-count", len(failed_events), ground_truth
        )[0]
    elif scenario == "port_scan":
        blocked_ports = {
            int(match.group(1))
            for event in events
            if "[UFW BLOCK]" in event.raw_line
            for match in [re.search(r"\bDPT=(\d+)\b", event.raw_line)]
            if match
        }
        assert blocked_ports == set(ground_truth["scanned_ports"])
        assert check_quest_answer(
            "port-scan-count", len(blocked_ports), ground_truth
        )[0]
        assert check_quest_answer(
            "port-scan-attacker-ip", ground_truth["attacker_ip"], ground_truth
        )[0]
    else:
        attacker_events = [
            event for event in events if event.source_ip == ground_truth["attacker_ip"]
        ]
        assert len(attacker_events) == ground_truth["attack_count"]
        assert check_quest_answer(
            "web-probe-ip", ground_truth["attacker_ip"], ground_truth
        )[0]


@pytest.mark.parametrize(
    ("scenario", "quest_id", "wrong_answer"),
    [
        ("ssh_bruteforce", "ssh-failed-count", "0"),
        ("port_scan", "port-scan-count", "0"),
        ("web_attack", "web-probe-ip", "192.0.2.1"),
    ],
)
def test_scenario_quests_reject_incorrect_answers(scenario, quest_id, wrong_answer):
    _lines, ground_truth = generate_logs(scenario, seed=2026)

    is_correct, feedback = check_quest_answer(quest_id, wrong_answer, ground_truth)

    assert is_correct is False
    assert "Not quite" in feedback


@pytest.mark.parametrize(
    ("scenario", "quest_ids"),
    [
        (
            "sudo_activity",
            ("suspicious-sudo-user", "suspicious-sudo-command"),
        ),
        (
            "cron_errors",
            ("cron-failed-user", "cron-failed-command", "cron-failed-reason"),
        ),
    ],
)
def test_new_syslog_scenarios_parse_and_verify_quest_evidence(scenario, quest_ids):
    lines, ground_truth = generate_logs(scenario, seed=207)
    events = parse_auth_log(lines)

    assert len(events) == len(lines)
    for quest_id in quest_ids:
        quest = get_quest(quest_id)
        answer = ground_truth[quest.ground_truth_key]
        assert check_quest_answer(quest, answer, ground_truth)[0]
        review = build_quest_debrief(quest, ground_truth, lines)
        assert "Evidence in source log" in review


@pytest.mark.parametrize(
    ("scenario", "parser", "quest_answers"),
    [
        (
            "ssh_bruteforce",
            parse_auth_log,
            {
                "ssh-attacker-ip": "attacker_ip",
                "ssh-failed-count": "failed_count",
                "ssh-first-success-time": "first_success_time",
                "ssh-sudo-command": "sudo_command",
                "suspicious-sudo-user": "suspicious_user",
                "suspicious-sudo-command": "suspicious_command",
            },
        ),
        (
            "port_scan",
            parse_ufw_log,
            {
                "port-scan-count": "scanned_ports",
                "port-scan-attacker-ip": "attacker_ip",
                "port-scan-duration": "scan_duration_seconds",
            },
        ),
        (
            "web_attack",
            parse_nginx_log,
            {
                "web-probe-ip": "attacker_ip",
                "web-sqli-status": "sql_injection_status",
            },
        ),
        (
            "sudo_activity",
            parse_auth_log,
            {
                "suspicious-sudo-user": "suspicious_user",
                "suspicious-sudo-command": "suspicious_command",
            },
        ),
        (
            "cron_errors",
            parse_auth_log,
            {
                "cron-failed-user": "failed_user",
                "cron-failed-command": "failed_command",
                "cron-failed-reason": "error_reason",
            },
        ),
    ],
)
def test_imported_logs_derive_quest_answers_and_evidence(
    scenario, parser, quest_answers
):
    lines, _generated_truth = generate_logs(scenario, seed=103)
    events = parser(lines)

    imported_truth = derive_imported_quest_data(events)

    assert "scenario" not in imported_truth
    assert {
        quest.id for quest in BUILT_IN_QUESTS if quest_is_available(quest, imported_truth)
    } == set(quest_answers)
    for quest_id, answer_key in quest_answers.items():
        answer = imported_truth[answer_key]
        if quest_id == "port-scan-count":
            answer = len(set(answer))
        quest = get_quest(quest_id)
        assert check_quest_answer(quest, answer, imported_truth)[0]
        assert "Evidence in source log" in build_quest_debrief(
            quest, imported_truth, lines
        )


def test_imported_logs_without_attack_evidence_do_not_invent_quest_answers():
    lines = [
        "Jan 15 09:00:00 host sshd[1234]: Accepted publickey for learner "
        "from 192.0.2.10 port 54321 ssh2"
    ]

    imported_truth = derive_imported_quest_data(parse_auth_log(lines))

    assert imported_truth == {}