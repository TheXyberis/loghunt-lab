import pytest

from src.generator import generate_logs
from src.quests import (
    BUILT_IN_QUESTS,
    build_quest_debrief,
    check_quest_answer,
    get_quest,
    get_quests,
    quest_difficulty_label,
)


def test_builtin_quests_cover_all_generated_scenarios():
    assert len(BUILT_IN_QUESTS) >= 14
    assert {quest.scenario for quest in BUILT_IN_QUESTS} == {
        "ssh_bruteforce",
        "port_scan",
        "web_attack",
        "sudo_activity",
        "cron_errors",
    }
    assert get_quests("port_scan") == [
        quest for quest in BUILT_IN_QUESTS if quest.scenario == "port_scan"
    ]
    assert get_quest("ssh-attacker-ip") is not None
    assert get_quest("not-a-quest") is None


def test_builtin_quests_have_progressive_difficulty_levels():
    assert {quest.difficulty for quest in BUILT_IN_QUESTS} == {1, 2, 3}
    assert quest_difficulty_label(get_quest("ssh-attacker-ip")) == (
        "Level 1/3 — Beginner"
    )
    assert quest_difficulty_label(get_quest("ssh-first-success-time")) == (
        "Level 3/3 — Advanced"
    )


@pytest.mark.parametrize(
    ("quest_id", "scenario", "seed", "answer"),
    [
        ("ssh-attacker-ip", "ssh_bruteforce", 1, "attacker_ip"),
        ("ssh-failed-count", "ssh_bruteforce", 2, "failed_count"),
        ("ssh-first-success-time", "ssh_bruteforce", 3, "first_success_time"),
        ("port-scan-count", "port_scan", 4, "scanned_ports"),
        ("port-scan-attacker-ip", "port_scan", 5, "attacker_ip"),
        ("web-probe-ip", "web_attack", 6, "attacker_ip"),
        ("ssh-sudo-command", "ssh_bruteforce", 7, "sudo_command"),
        ("port-scan-duration", "port_scan", 8, "scan_duration_seconds"),
        ("web-sqli-status", "web_attack", 9, "sql_injection_status"),
        ("suspicious-sudo-user", "sudo_activity", 10, "suspicious_user"),
        ("suspicious-sudo-command", "sudo_activity", 11, "suspicious_command"),
        ("cron-failed-user", "cron_errors", 12, "failed_user"),
        ("cron-failed-command", "cron_errors", 13, "failed_command"),
        ("cron-failed-reason", "cron_errors", 14, "error_reason"),
    ],
)
def test_quest_answers_match_generated_ground_truth(quest_id, scenario, seed, answer):
    _, ground_truth = generate_logs(scenario, seed=seed)
    expected_answer = ground_truth[answer]
    if quest_id == "port-scan-count":
        expected_answer = len(set(expected_answer))

    is_correct, feedback = check_quest_answer(quest_id, expected_answer, ground_truth)

    assert is_correct is True
    assert "Correct" in feedback


@pytest.mark.parametrize(
    ("quest_id", "scenario", "wrong_answer", "hint_part"),
    [
        ("ssh-attacker-ip", "ssh_bruteforce", "192.0.2.1", "Failed password"),
        ("ssh-failed-count", "ssh_bruteforce", "1", "Count only"),
        ("port-scan-count", "port_scan", "1", "distinct DPT"),
        ("web-probe-ip", "web_attack", "192.0.2.1", "SQL injection"),
    ],
)
def test_incorrect_answers_return_helpful_hints(
    quest_id, scenario, wrong_answer, hint_part
):
    _, ground_truth = generate_logs(scenario, seed=19)

    is_correct, feedback = check_quest_answer(quest_id, wrong_answer, ground_truth)

    assert is_correct is False
    assert hint_part in feedback


def test_answer_checking_normalizes_text_and_handles_missing_data():
    _, ground_truth = generate_logs("ssh_bruteforce", seed=21)
    timestamp = ground_truth["first_success_time"]

    assert check_quest_answer(
        "ssh-first-success-time", f"  {timestamp}  ", ground_truth
    )[0] is True
    assert check_quest_answer(
        "ssh-first-success-time", timestamp.split()[-1], ground_truth
    )[0] is True
    assert check_quest_answer("missing-quest", "anything", ground_truth)[0] is False
    is_correct, feedback = check_quest_answer("ssh-attacker-ip", "anything", {})
    assert is_correct is False
    assert "missing from the scenario data" in feedback


def test_wrong_timestamp_answer_feedback_explains_expected_format():
    _, ground_truth = generate_logs("ssh_bruteforce", seed=22)

    is_correct, feedback = check_quest_answer(
        "ssh-first-success-time", "22:17:12", ground_truth
    )

    assert is_correct is False
    assert "Expected format" in feedback
    assert "Jan 15 09:00:12" in feedback
    assert "time only" in feedback


@pytest.mark.parametrize(
    ("quest_id", "scenario", "seed", "line_marker"),
    [
        ("ssh-attacker-ip", "ssh_bruteforce", 31, "Failed password"),
        ("ssh-failed-count", "ssh_bruteforce", 32, "Failed password"),
        ("ssh-first-success-time", "ssh_bruteforce", 33, "Accepted password"),
        ("port-scan-count", "port_scan", 34, "[UFW BLOCK]"),
        ("port-scan-attacker-ip", "port_scan", 35, "[UFW BLOCK]"),
        ("web-probe-ip", "web_attack", 36, "UNION"),
    ],
)
def test_quest_debrief_includes_answer_and_exact_source_line_references(
    quest_id, scenario, seed, line_marker
):
    lines, ground_truth = generate_logs(scenario, seed=seed)

    review = build_quest_debrief(quest_id, ground_truth, lines)

    assert "Correct answer:" in review
    assert "Reasoning:" in review
    assert "Evidence in source log (line numbers start at 1):" in review
    attacker_ip = ground_truth["attacker_ip"]

    def is_evidence(line):
        if quest_id == "web-probe-ip":
            return any(path in line for path in ground_truth["attack_paths"])
        if quest_id == "ssh-first-success-time":
            return attacker_ip in line and "Accepted password" in line
        if quest_id.startswith("port-scan-"):
            return attacker_ip in line and "[UFW BLOCK]" in line
        return attacker_ip in line and "Failed password" in line

    evidence_lines = [
        line_number
        for line_number, line in enumerate(lines, start=1)
        if is_evidence(line)
    ]
    example_line = next(
        line_number
        for line_number, line in enumerate(lines, start=1)
        if line_marker in line
    )
    assert evidence_lines
    reference_line = next(
        line
        for line in review.splitlines()
        if line.startswith("Evidence in source log")
    )
    assert reference_line.endswith(", ".join(map(str, evidence_lines)))
    assert f"Line {example_line}:" in review


def test_quest_debrief_does_not_reveal_answer_without_ground_truth():
    review = build_quest_debrief("ssh-attacker-ip", {}, [])

    assert review.startswith("Review unavailable.")
    assert "203.0.113." not in review


@pytest.mark.parametrize(
    ("quest_id", "scenario", "seed", "evidence_marker"),
    [
        ("ssh-sudo-command", "ssh_bruteforce", 51, "COMMAND=/usr/bin/cat /etc/shadow"),
        ("port-scan-duration", "port_scan", 52, "[UFW BLOCK]"),
        ("web-sqli-status", "web_attack", 53, "UNION"),
        ("suspicious-sudo-user", "sudo_activity", 54, "sudo: operator"),
        ("suspicious-sudo-command", "sudo_activity", 55, "COMMAND=/usr/bin/cat /etc/shadow"),
        ("cron-failed-user", "cron_errors", 56, "(backup) CMDOUT"),
        ("cron-failed-command", "cron_errors", 57, "(backup) CMD ("),
        ("cron-failed-reason", "cron_errors", 58, "No space left on device"),
    ],
)
def test_added_quests_check_answers_and_cite_source_evidence(
    quest_id, scenario, seed, evidence_marker
):
    lines, ground_truth = generate_logs(scenario, seed=seed)
    expected_answer = ground_truth[get_quest(quest_id).ground_truth_key]

    is_correct, feedback = check_quest_answer(quest_id, expected_answer, ground_truth)
    review = build_quest_debrief(quest_id, ground_truth, lines)

    assert is_correct is True
    assert "Correct" in feedback
    assert "Correct answer:" in review
    assert "Evidence in source log" in review
    example_number = next(
        index for index, line in enumerate(lines, start=1) if evidence_marker in line
    )
    assert f"Line {example_number}:" in review


def test_quest_answer_and_debrief_reject_a_different_scenario():
    _lines, ground_truth = generate_logs("port_scan", seed=41)

    is_correct, feedback = check_quest_answer(
        "ssh-attacker-ip", ground_truth["attacker_ip"], ground_truth
    )
    review = build_quest_debrief("ssh-attacker-ip", ground_truth, _lines)

    assert is_correct is False
    assert "requires the ssh_bruteforce scenario" in feedback
    assert review.startswith("Review unavailable.")