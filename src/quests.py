"""Built-in log investigation quests and answer checking."""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass(frozen=True)
class Quest:
    """An investigation question tied to one generated log scenario."""

    id: str
    scenario: str
    title: str
    question: str
    ground_truth_key: str
    hint: str
    answer_type: str = "text"


BUILT_IN_QUESTS = (
    Quest(
        id="ssh-attacker-ip",
        scenario="ssh_bruteforce",
        title="Find the SSH attacker",
        question="Which IP address generated the failed SSH logins?",
        ground_truth_key="attacker_ip",
        hint="Compare the source IPs on the repeated 'Failed password' entries.",
        answer_type="ip",
    ),
    Quest(
        id="ssh-failed-count",
        scenario="ssh_bruteforce",
        title="Count failed SSH logins",
        question="How many failed SSH login attempts came from the attacker?",
        ground_truth_key="failed_count",
        hint="Count only the 'Failed password' entries; do not include the later success.",
        answer_type="integer",
    ),
    Quest(
        id="ssh-first-success-time",
        scenario="ssh_bruteforce",
        title="Find the first successful breach time",
        question="At what timestamp did the suspicious successful SSH login occur?",
        ground_truth_key="first_success_time",
        hint="Look for the attacker's first 'Accepted password' entry after the failures.",
        answer_type="text",
    ),
    Quest(
        id="port-scan-count",
        scenario="port_scan",
        title="Count unique scanned ports",
        question="How many unique destination ports did the scanner probe?",
        ground_truth_key="scanned_ports",
        hint="Count the distinct DPT values on the blocked UFW entries, not the normal allowed traffic.",
        answer_type="unique_count",
    ),
    Quest(
        id="port-scan-attacker-ip",
        scenario="port_scan",
        title="Identify the port scanner",
        question="Which source IP scanned the firewall's ports?",
        ground_truth_key="attacker_ip",
        hint="Find the source IP repeated across the UFW BLOCK entries.",
        answer_type="ip",
    ),
    Quest(
        id="web-probe-ip",
        scenario="web_attack",
        title="Identify the web probe source",
        question="Which IP sent the suspicious web probes?",
        ground_truth_key="attacker_ip",
        hint="Compare the client IPs on the SQL injection and path-traversal requests.",
        answer_type="ip",
    ),
)

_QUESTS_BY_ID = {quest.id: quest for quest in BUILT_IN_QUESTS}


def get_quests(scenario: Optional[str] = None) -> List[Quest]:
    """Return all built-in quests, optionally filtered by scenario name."""
    if scenario is None:
        return list(BUILT_IN_QUESTS)
    return [quest for quest in BUILT_IN_QUESTS if quest.scenario == scenario]


def get_quest(quest_id: str) -> Optional[Quest]:
    """Return the built-in quest with this ID, or ``None`` if it is unknown."""
    return _QUESTS_BY_ID.get(quest_id)


def _expected_answer(quest: Quest, ground_truth: Dict[str, Any]) -> Any:
    value = ground_truth.get(quest.ground_truth_key)
    if quest.answer_type == "unique_count":
        try:
            return len(set(value))
        except (TypeError, ValueError):
            return None
    return value


def _answers_match(answer_type: str, user_answer: Any, expected: Any) -> bool:
    if expected is None or user_answer is None:
        return False
    if answer_type in {"integer", "unique_count"}:
        if isinstance(user_answer, bool):
            return False
        try:
            parsed_answer = int(str(user_answer).strip())
        except (TypeError, ValueError):
            return False
        return parsed_answer == expected
    if not isinstance(user_answer, str):
        user_answer = str(user_answer)
    expected_text = str(expected).strip()
    answer_text = user_answer.strip()
    if answer_type == "ip":
        return answer_text.casefold() == expected_text.casefold()
    return " ".join(answer_text.split()).casefold() == " ".join(
        expected_text.split()
    ).casefold()


def check_quest_answer(
    quest: Union[Quest, str], user_answer: Any, ground_truth: Dict[str, Any]
) -> Tuple[bool, str]:
    """Check an answer against scenario metadata and provide learner feedback.

    ``quest`` may be a :class:`Quest` or the ID of a built-in quest. Ground truth
    is the metadata dictionary returned by :func:`src.generator.generate_logs`.
    """
    resolved_quest = get_quest(quest) if isinstance(quest, str) else quest
    if not isinstance(resolved_quest, Quest):
        return False, "This quest is not recognized. Choose a built-in quest and try again."
    if not isinstance(ground_truth, dict):
        return False, f"{resolved_quest.hint} The expected scenario data is unavailable."

    expected = _expected_answer(resolved_quest, ground_truth)
    if expected is None:
        return False, f"{resolved_quest.hint} The needed answer is missing from the scenario data."
    if _answers_match(resolved_quest.answer_type, user_answer, expected):
        return True, "Correct! You found the answer from the log evidence."
    return False, f"Not quite. {resolved_quest.hint}"