"""Built-in log investigation quests and answer checking."""

import re
from collections import Counter, defaultdict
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
    difficulty: int = 1


BUILT_IN_QUESTS = (
    Quest(
        id="ssh-attacker-ip",
        scenario="ssh_bruteforce",
        title="Find the SSH attacker",
        question="Which IP address generated the failed SSH logins?",
        ground_truth_key="attacker_ip",
        hint="Compare the source IPs on the repeated 'Failed password' entries.",
        answer_type="ip",
        difficulty=1,
    ),
    Quest(
        id="ssh-failed-count",
        scenario="ssh_bruteforce",
        title="Count failed SSH logins",
        question="How many failed SSH login attempts came from the attacker?",
        ground_truth_key="failed_count",
        hint="Count only the 'Failed password' entries; do not include the later success.",
        answer_type="integer",
        difficulty=1,
    ),
    Quest(
        id="ssh-first-success-time",
        scenario="ssh_bruteforce",
        title="Find the first successful breach time",
        question="At what timestamp did the suspicious successful SSH login occur?",
        ground_truth_key="first_success_time",
        hint="Look for the attacker's first 'Accepted password' entry after the failures.",
        answer_type="timestamp",
        difficulty=3,
    ),
    Quest(
        id="port-scan-count",
        scenario="port_scan",
        title="Count unique scanned ports",
        question="How many unique destination ports did the scanner probe?",
        ground_truth_key="scanned_ports",
        hint="Count the distinct DPT values on the blocked UFW entries, not the normal allowed traffic.",
        answer_type="unique_count",
        difficulty=2,
    ),
    Quest(
        id="port-scan-attacker-ip",
        scenario="port_scan",
        title="Identify the port scanner",
        question="Which source IP scanned the firewall's ports?",
        ground_truth_key="attacker_ip",
        hint="Find the source IP repeated across the UFW BLOCK entries.",
        answer_type="ip",
        difficulty=1,
    ),
    Quest(
        id="web-probe-ip",
        scenario="web_attack",
        title="Identify the web probe source",
        question="Which IP sent the suspicious web probes?",
        ground_truth_key="attacker_ip",
        hint="Compare the client IPs on the SQL injection and path-traversal requests.",
        answer_type="ip",
        difficulty=2,
    ),
    Quest(
        id="ssh-sudo-command",
        scenario="ssh_bruteforce",
        title="Find the privileged SSH follow-up",
        question="Which privileged command appears after the suspicious SSH login?",
        ground_truth_key="sudo_command",
        hint="Check the COMMAND field on the sudo record following the suspicious login.",
        answer_type="text",
        difficulty=2,
    ),
    Quest(
        id="port-scan-duration",
        scenario="port_scan",
        title="Measure the port scan window",
        question="How many seconds elapsed between the first and last blocked scan records?",
        ground_truth_key="scan_duration_seconds",
        hint="Compare the timestamps on the first and last UFW BLOCK records.",
        answer_type="integer",
        difficulty=3,
    ),
    Quest(
        id="web-sqli-status",
        scenario="web_attack",
        title="Check the SQL probe response",
        question="What HTTP status code did the SQL-injection probe receive?",
        ground_truth_key="sql_injection_status",
        hint="Find the request containing UNION and read its HTTP status code.",
        answer_type="integer",
        difficulty=2,
    ),
    Quest(
        id="suspicious-sudo-user",
        scenario="sudo_activity",
        title="Identify the sudo account",
        question="Which account ran the command that accessed the shadow-file path?",
        ground_truth_key="suspicious_user",
        hint="Compare the account name and COMMAND field on the sudo records.",
        answer_type="text",
        difficulty=1,
    ),
    Quest(
        id="suspicious-sudo-command",
        scenario="sudo_activity",
        title="Read the suspicious sudo command",
        question="What exact command appears in the suspicious sudo record?",
        ground_truth_key="suspicious_command",
        hint="Copy the full value after COMMAND= on the record that accessed the shadow-file path.",
        answer_type="text",
        difficulty=2,
    ),
    Quest(
        id="cron-failed-user",
        scenario="cron_errors",
        title="Find the failing cron account",
        question="Which account's scheduled backup job produced the error output?",
        ground_truth_key="failed_user",
        hint="Look for the account repeated on the backup CMD and CMDOUT records.",
        answer_type="text",
        difficulty=1,
    ),
    Quest(
        id="cron-failed-command",
        scenario="cron_errors",
        title="Find the failing cron command",
        question="What exact command did the failing scheduled backup run?",
        ground_truth_key="failed_command",
        hint="Read the command inside the backup account's CROND CMD record.",
        answer_type="text",
        difficulty=2,
    ),
    Quest(
        id="cron-failed-reason",
        scenario="cron_errors",
        title="Explain the cron failure",
        question="What error message explains why the backup could not finish?",
        ground_truth_key="error_reason",
        hint="Inspect the backup job's CMDOUT lines for the storage-related error.",
        answer_type="text",
        difficulty=3,
    ),
)

_QUESTS_BY_ID = {quest.id: quest for quest in BUILT_IN_QUESTS}
_DIFFICULTY_NAMES = {1: "Beginner", 2: "Intermediate", 3: "Advanced"}
_EXPLANATIONS = {
    "ssh-attacker-ip": (
        "Repeated failed-password records share this source IP. Compare it with "
        "other client addresses before attributing the activity."
    ),
    "ssh-failed-count": (
        "Count each failed-password record from the attacker once, and exclude "
        "the later successful login."
    ),
    "ssh-first-success-time": (
        "Choose the earliest accepted-password record from the attacker after "
        "the failures; the normal user's public-key login is not the breach."
    ),
    "port-scan-count": (
        "Read DPT (destination port) from the scanner's blocked UFW records and "
        "count each distinct port once; ignore allowed traffic."
    ),
    "port-scan-attacker-ip": (
        "The scanner's address repeats as SRC in UFW BLOCK records; distinguish "
        "it from the destination server and allowed client."
    ),
    "web-probe-ip": (
        "The suspicious client sent the SQL-injection and path-traversal probes; "
        "compare those requests with normal successful page requests."
    ),
    "ssh-sudo-command": (
        "The sudo record after the accepted SSH login contains the privileged "
        "command in its COMMAND field."
    ),
    "port-scan-duration": (
        "Subtract the timestamp of the first blocked probe from the last; do not "
        "include the normal allowed traffic."
    ),
    "web-sqli-status": (
        "The SQL-injection request is the access-log line containing UNION; its "
        "three-digit response code follows the request."
    ),
    "suspicious-sudo-user": (
        "The sudo account is the name immediately before the colon on the same "
        "record as the shadow-file command."
    ),
    "suspicious-sudo-command": (
        "The unusual command is recorded after COMMAND= on the sudo entry; "
        "routine service-status activity is a useful comparison."
    ),
    "cron-failed-user": (
        "The same account appears on the failed backup CMD and its CMDOUT error "
        "records; ignore the unrelated learner report."
    ),
    "cron-failed-command": (
        "Read the full command inside the backup account's CROND CMD record and "
        "match it to the later error output."
    ),
    "cron-failed-reason": (
        "The backup CMDOUT message identifies the storage problem; the separate "
        "weekly-report output is unrelated."
    ),
}


def get_quests(scenario: Optional[str] = None) -> List[Quest]:
    """Return all built-in quests, optionally filtered by scenario name."""
    if scenario is None:
        return list(BUILT_IN_QUESTS)
    return [quest for quest in BUILT_IN_QUESTS if quest.scenario == scenario]


def get_quest(quest_id: str) -> Optional[Quest]:
    """Return the built-in quest with this ID, or ``None`` if it is unknown."""
    return _QUESTS_BY_ID.get(quest_id)


def quest_difficulty_label(quest: Quest) -> str:
    """Return the learner-facing level for a built-in quest."""
    level_name = _DIFFICULTY_NAMES.get(quest.difficulty, "Custom")
    return f"Level {quest.difficulty}/3 — {level_name}"


def _expected_answer(quest: Quest, ground_truth: Dict[str, Any]) -> Any:
    value = ground_truth.get(quest.ground_truth_key)
    if quest.answer_type == "unique_count":
        try:
            return len(set(value))
        except (TypeError, ValueError):
            return None
    return value


def quest_is_available(quest: Quest, ground_truth: Dict[str, Any]) -> bool:
    """Return whether the supplied log data contains this quest's answer."""
    if not isinstance(ground_truth, dict):
        return False
    scenario = ground_truth.get("scenario")
    if scenario is None and quest.id not in ground_truth.get("available_quests", ()):
        return False
    return (
        (scenario is None or scenario == quest.scenario)
        and _expected_answer(quest, ground_truth) is not None
    )


def derive_imported_quest_data(events: List[Any]) -> Dict[str, Any]:
    """Derive only answers supported by evidence in an imported log file."""
    truth: Dict[str, Any] = {}
    available_quests = set()
    event_positions = {id(event): index for index, event in enumerate(events)}
    auth_events = [event for event in events if getattr(event, "log_type", None) == "auth"]
    ufw_events = [event for event in events if getattr(event, "log_type", None) == "ufw"]
    nginx_events = [event for event in events if getattr(event, "log_type", None) == "nginx"]

    failed_by_ip = Counter(
        event.source_ip
        for event in auth_events
        if event.source_ip and "failed password" in event.raw_line.casefold()
    )
    if failed_by_ip:
        attacker_ip, failed_count = failed_by_ip.most_common(1)[0]
        truth.update(attacker_ip=attacker_ip, failed_count=failed_count)
        available_quests.update(("ssh-attacker-ip", "ssh-failed-count"))
        accepted = [
            event
            for event in auth_events
            if event.source_ip == attacker_ip
            and "accepted password" in event.raw_line.casefold()
        ]
        for event in accepted:
            timestamp = re.match(
                r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})",
                event.raw_line,
            )
            if timestamp:
                truth["first_success_time"] = timestamp.group(1)
                available_quests.add("ssh-first-success-time")
                break

    suspicious_sudo_records = []
    for event in auth_events:
        line = event.raw_line
        if "sudo:" not in line.casefold() or "command=" not in line.casefold():
            continue
        command_match = re.search(r"\bCOMMAND=(.*)$", line, re.IGNORECASE)
        command = command_match.group(1).strip() if command_match else ""
        if "/etc/shadow" not in command.casefold():
            continue
        user_match = re.search(r"\bsudo:\s*(\S+)\s*:", line, re.IGNORECASE)
        if user_match and command:
            suspicious_sudo_records.append((user_match.group(1), command, event))
    if suspicious_sudo_records:
        user, command, _event = suspicious_sudo_records[0]
        truth.update(
            suspicious_user=user,
            suspicious_command=command,
        )
        available_quests.update(("suspicious-sudo-user", "suspicious-sudo-command"))
        successful_logins = [
            event
            for event in auth_events
            if event.source_ip == truth.get("attacker_ip")
            and "accepted password" in event.raw_line.casefold()
        ]
        if successful_logins:
            first_success_position = min(
                event_positions[id(event)] for event in successful_logins
            )
            following_sudo = next(
                (
                    record
                    for record in suspicious_sudo_records
                    if event_positions[id(record[2])] > first_success_position
                ),
                None,
            )
            if following_sudo is not None:
                truth["sudo_command"] = following_sudo[1]
                available_quests.add("ssh-sudo-command")

    cron_commands = defaultdict(list)
    cron_output = defaultdict(list)
    for event in auth_events:
        line = event.raw_line
        command_match = re.search(r"\(([^)]+)\)\s+CMD\s+\((.*)\)\s*$", line)
        output_match = re.search(r"\(([^)]+)\)\s+CMDOUT\s+\((.*)\)\s*$", line)
        if command_match:
            cron_commands[command_match.group(1)].append(command_match.group(2))
        elif output_match:
            cron_output[output_match.group(1)].append(output_match.group(2))
    error_markers = (
        "no space left",
        "permission denied",
        "not found",
        "error",
        "failed",
        "cannot",
        "unable",
        "denied",
    )
    for user, outputs in cron_output.items():
        error = next(
            (line for line in outputs if any(marker in line.casefold() for marker in error_markers)),
            None,
        )
        if error and cron_commands.get(user):
            truth.update(
                failed_user=user,
                failed_command=cron_commands[user][0],
                error_reason=error,
            )
            available_quests.update(
                ("cron-failed-user", "cron-failed-command", "cron-failed-reason")
            )
            break

    blocked_by_ip = Counter(
        event.source_ip
        for event in ufw_events
        if event.source_ip and "[ufw block]" in event.raw_line.casefold()
    )
    if blocked_by_ip:
        scanner_ip, _blocked_count = blocked_by_ip.most_common(1)[0]
        blocked = [
            event
            for event in ufw_events
            if event.source_ip == scanner_ip
            and "[ufw block]" in event.raw_line.casefold()
        ]
        ports = {
            int(match.group(1))
            for event in blocked
            for match in [re.search(r"\bDPT=(\d+)\b", event.raw_line)]
            if match
        }
        if ports:
            truth.update(attacker_ip=scanner_ip, scanned_ports=sorted(ports))
            available_quests.update(("port-scan-count", "port-scan-attacker-ip"))
        timestamps = [event.timestamp for event in blocked if event.timestamp is not None]
        if timestamps:
            truth["scan_duration_seconds"] = int(
                (max(timestamps) - min(timestamps)).total_seconds()
            )
            available_quests.add("port-scan-duration")

    suspicious_web = []
    for event in nginx_events:
        line = event.raw_line
        if not re.search(r"\bUNION\b|%20union|%27|\.\./|%2e%2e", line, re.IGNORECASE):
            continue
        request = re.search(r'"[A-Z]+\s+(\S+)(?:\s+HTTP/[^" ]+)?"', line)
        status = re.search(r'"\s+(\d{3})\s+', line)
        if event.source_ip and request:
            suspicious_web.append(
                (event.source_ip, request.group(1), int(status.group(1)) if status else None,
                 bool(re.search(r"\bUNION\b|%20union|%27", request.group(1), re.IGNORECASE)))
            )
    if suspicious_web:
        web_ip_counts = Counter(item[0] for item in suspicious_web)
        attacker_ip, _attack_count = web_ip_counts.most_common(1)[0]
        attacker_probes = [item for item in suspicious_web if item[0] == attacker_ip]
        sql_probes = [item for item in attacker_probes if item[3]]
        ordered_probes = sql_probes + [item for item in attacker_probes if not item[3]]
        truth["attacker_ip"] = attacker_ip
        truth["attack_paths"] = [item[1] for item in ordered_probes]
        available_quests.add("web-probe-ip")
        if sql_probes and sql_probes[0][2] is not None:
            truth["sql_injection_status"] = sql_probes[0][2]
            available_quests.add("web-sqli-status")

    if available_quests:
        truth["available_quests"] = [
            quest.id for quest in BUILT_IN_QUESTS if quest.id in available_quests
        ]
    return truth


def expected_answer_format(quest: Quest) -> str:
    """Return a short format example for the selected quest's answer."""
    if quest.answer_type == "timestamp":
        return "Syslog timestamp, e.g. Jan 15 09:00:12; time only (09:00:12) is also accepted."
    if quest.answer_type == "ip":
        return "IPv4 address, e.g. 203.0.113.42."
    if quest.answer_type in {"integer", "unique_count"}:
        return "Whole number, e.g. 8."
    return "Text matching the value shown in the logs."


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
    if answer_type == "timestamp":
        normalized_answer = " ".join(answer_text.split()).casefold()
        normalized_expected = " ".join(expected_text.split()).casefold()
        expected_parts = normalized_expected.split()
        return normalized_answer == normalized_expected or (
            bool(expected_parts) and normalized_answer == expected_parts[-1]
        )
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
    scenario = ground_truth.get("scenario")
    if scenario is not None and scenario != resolved_quest.scenario:
        return (
            False,
            f"This quest requires the {resolved_quest.scenario} scenario. "
            "Generate it to load the matching evidence.",
        )

    expected = _expected_answer(resolved_quest, ground_truth)
    if expected is None:
        return False, f"{resolved_quest.hint} The needed answer is missing from the scenario data."
    if _answers_match(resolved_quest.answer_type, user_answer, expected):
        return True, "Correct! You found the answer from the log evidence."
    return (
        False,
        f"Not quite. {resolved_quest.hint} Expected format: "
        f"{expected_answer_format(resolved_quest)}",
    )


def _is_evidence_line(quest: Quest, line: str, ground_truth: Dict[str, Any]) -> bool:
    lowered = line.casefold()
    if quest.id == "ssh-sudo-command":
        command = ground_truth.get("sudo_command")
        return isinstance(command, str) and command in line and "sudo:" in lowered
    if quest.id in {"suspicious-sudo-user", "suspicious-sudo-command"}:
        user = ground_truth.get("suspicious_user")
        command = ground_truth.get("suspicious_command")
        return (
            isinstance(user, str)
            and isinstance(command, str)
            and f"sudo: {user} :".casefold() in lowered
            and command in line
        )
    if quest.id == "cron-failed-user":
        user = ground_truth.get("failed_user")
        return (
            isinstance(user, str)
            and f"({user}) cmdout".casefold() in lowered
        )
    if quest.id == "cron-failed-command":
        command = ground_truth.get("failed_command")
        return isinstance(command, str) and command in line and " cmd (" in lowered
    if quest.id == "cron-failed-reason":
        reason = ground_truth.get("error_reason")
        return isinstance(reason, str) and reason.casefold() in lowered
    if quest.id == "web-sqli-status":
        attack_paths = ground_truth.get("attack_paths", [])
        return (
            isinstance(attack_paths, list)
            and bool(attack_paths)
            and isinstance(attack_paths[0], str)
            and attack_paths[0] in line
        )

    attacker_ip = ground_truth.get("attacker_ip")
    if not isinstance(attacker_ip, str) or attacker_ip not in line:
        return False

    if quest.id in {"ssh-attacker-ip", "ssh-failed-count"}:
        return "failed password" in lowered
    if quest.id == "ssh-first-success-time":
        return "accepted password" in lowered
    if quest.id in {"port-scan-count", "port-scan-attacker-ip", "port-scan-duration"}:
        return "[ufw block]" in lowered
    if quest.id == "web-probe-ip":
        attack_paths = ground_truth.get("attack_paths", [])
        return isinstance(attack_paths, list) and any(
            isinstance(path, str) and path in line for path in attack_paths
        )
    return False


def build_quest_debrief(
    quest: Union[Quest, str],
    ground_truth: Dict[str, Any],
    raw_lines: List[str],
) -> str:
    """Explain a quest answer and cite matching 1-based source log lines."""
    resolved_quest = get_quest(quest) if isinstance(quest, str) else quest
    if not isinstance(resolved_quest, Quest) or not isinstance(ground_truth, dict):
        return "Review unavailable. Generate the matching scenario to load its answer and evidence."
    scenario = ground_truth.get("scenario")
    if scenario is not None and scenario != resolved_quest.scenario:
        return "Review unavailable. Generate the matching scenario to load its answer and evidence."

    expected = _expected_answer(resolved_quest, ground_truth)
    if expected is None:
        return "Review unavailable. Generate the matching scenario to load its answer and evidence."

    evidence = [
        (line_number, line.strip())
        for line_number, line in enumerate(raw_lines, start=1)
        if isinstance(line, str) and _is_evidence_line(resolved_quest, line, ground_truth)
    ]
    explanation = _EXPLANATIONS.get(
        resolved_quest.id, "Review the matching log evidence."
    )
    if not evidence:
        return (
            f"Correct answer: {expected}\n"
            f"Reasoning: {explanation}\n"
            "No matching evidence lines were found in the loaded log. Generate the matching scenario to review the evidence."
        )

    line_numbers = ", ".join(str(line_number) for line_number, _line in evidence)
    review_lines = [
        f"Correct answer: {expected}",
        f"Reasoning: {explanation}",
        f"Evidence in source log (line numbers start at 1): {line_numbers}",
        "Examples:",
    ]
    for line_number, line in evidence[:3]:
        excerpt = " ".join(line.split())
        if len(excerpt) > 180:
            excerpt = excerpt[:177].rstrip() + "..."
        review_lines.append(f"Line {line_number}: {excerpt}")
    if len(evidence) > 3:
        review_lines.append(
            f"{len(evidence) - 3} more matching line(s); see the Logs tab."
        )
    return "\n".join(review_lines)