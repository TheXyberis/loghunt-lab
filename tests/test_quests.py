import pytest

from src.generator import generate_logs
from src.quests import BUILT_IN_QUESTS, check_quest_answer, get_quest, get_quests


def test_builtin_quests_cover_all_generated_scenarios():
    assert len(BUILT_IN_QUESTS) >= 5
    assert {quest.scenario for quest in BUILT_IN_QUESTS} == {
        "ssh_bruteforce",
        "port_scan",
        "web_attack",
    }
    assert get_quests("port_scan") == [
        quest for quest in BUILT_IN_QUESTS if quest.scenario == "port_scan"
    ]
    assert get_quest("ssh-attacker-ip") is not None
    assert get_quest("not-a-quest") is None


@pytest.mark.parametrize(
    ("quest_id", "scenario", "seed", "answer"),
    [
        ("ssh-attacker-ip", "ssh_bruteforce", 1, "attacker_ip"),
        ("ssh-failed-count", "ssh_bruteforce", 2, "failed_count"),
        ("ssh-first-success-time", "ssh_bruteforce", 3, "first_success_time"),
        ("port-scan-count", "port_scan", 4, "scanned_ports"),
        ("port-scan-attacker-ip", "port_scan", 5, "attacker_ip"),
        ("web-probe-ip", "web_attack", 6, "attacker_ip"),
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
    assert check_quest_answer("missing-quest", "anything", ground_truth)[0] is False
    is_correct, feedback = check_quest_answer("ssh-attacker-ip", "anything", {})
    assert is_correct is False
    assert "missing from the scenario data" in feedback