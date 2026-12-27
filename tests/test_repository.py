from datetime import datetime, timezone

import pytest

from src import db, repository
from src.models import DetectionRule, Investigation, QuestProgress, ValidationError
from src.parsers import LogEvent, RuleMatch


@pytest.fixture
def initialized_database(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DATABASE_PATH", tmp_path / "loghunt.db")
    assert db.init_db() is True


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"name": "  "}, "name"),
        ({"name": "x" * 81}, "80"),
        ({"log_type": "syslog"}, "log_type"),
        ({"log_type": []}, "log_type"),
        ({"severity": "urgent"}, "severity"),
        ({"severity": []}, "severity"),
        ({"pattern": "("}, "regular expression"),
    ],
)
def test_detection_rule_validation(kwargs, message):
    values = {
        "name": "SSH brute force",
        "log_type": "auth",
        "pattern": r"Failed password",
        "severity": "high",
    }
    values.update(kwargs)

    with pytest.raises(ValidationError, match=message):
        DetectionRule(**values)


def test_detection_rule_crud_and_filters(initialized_database):
    failed_logins = DetectionRule(
        name="Failed SSH logins",
        log_type="auth",
        pattern=r"Failed password",
        severity="high",
        description="Repeated SSH authentication failures",
    )
    rule_id = repository.add_rule(failed_logins)
    repository.add_rule("Nginx errors", "nginx", r" 5\d\d ", "medium")

    assert isinstance(rule_id, int)
    assert repository.get_rule_by_id(rule_id) == DetectionRule(
        id=rule_id,
        name="Failed SSH logins",
        log_type="auth",
        pattern=r"Failed password",
        severity="high",
        description="Repeated SSH authentication failures",
        created_at=repository.get_rule_by_id(rule_id).created_at,
    )
    assert [rule.name for rule in repository.get_rules(search="SSH")] == [
        "Failed SSH logins"
    ]
    assert [rule.name for rule in repository.get_rules(log_type="nginx")] == [
        "Nginx errors"
    ]
    assert [rule.name for rule in repository.get_rules(severity="high")] == [
        "Failed SSH logins"
    ]

    assert repository.update_rule(
        rule_id,
        name="SSH authentication failures",
        log_type="auth",
        pattern=r"Failed password",
        severity="critical",
        description="Updated rule",
    ) is True
    updated = repository.get_rule_by_id(rule_id)
    assert updated.name == "SSH authentication failures"
    assert updated.severity == "critical"
    assert updated.description == "Updated rule"

    assert repository.delete_rule(rule_id) is True
    assert repository.get_rule_by_id(rule_id) is None
    assert repository.delete_rule(rule_id) is False


def test_rule_queries_treat_search_text_as_data(initialized_database):
    repository.add_rule("Ordinary rule", "auth", ".*", "low")

    assert repository.get_rules(search="' OR 1=1 --") == []
    assert repository.get_rules(search="Ordinary")


def test_investigations_and_quest_progress_round_trip(initialized_database):
    investigation_id = repository.save_investigation(
        "SSH incident", "auth.log", 3, "Several failed logins followed by success"
    )
    investigations = repository.get_investigations()

    assert isinstance(investigation_id, int)
    assert len(investigations) == 1
    assert isinstance(investigations[0], Investigation)
    assert investigations[0].id == investigation_id
    assert investigations[0].title == "SSH incident"
    assert investigations[0].findings_count == 3

    assert repository.record_quest_attempt("ssh-bruteforce", False, "203.0.113.8")
    assert repository.record_quest_attempt("ssh-bruteforce", True, "203.0.113.8")
    assert repository.record_quest_attempt("ssh-bruteforce", False, "wrong answer")
    progress = repository.get_quest_progress("ssh-bruteforce")

    assert isinstance(progress, QuestProgress)
    assert progress.completed is True
    assert progress.attempts == 0
    assert progress.best_answer == "203.0.113.8"
    assert progress.completed_at is not None
    assert repository.get_quest_progress("missing-quest") is None


def test_quest_attempts_reset_after_correct_answer(initialized_database):
    repository.record_quest_attempt("ssh-bruteforce", False, "wrong")
    repository.record_quest_attempt("ssh-bruteforce", False, "still wrong")

    assert repository.get_quest_progress("ssh-bruteforce").attempts == 2
    assert repository.record_quest_attempt("ssh-bruteforce", True, "correct")

    progress = repository.get_quest_progress("ssh-bruteforce")
    assert progress.attempts == 0
    assert progress.completed is True
    assert progress.best_answer == "correct"


def test_reset_quest_attempts_preserves_completion(initialized_database):
    repository.record_quest_attempt("ssh-bruteforce", False, "wrong")
    repository.record_quest_attempt("ssh-bruteforce", True, "correct")
    repository.record_quest_attempt("port-scan-count", False, "wrong")

    assert repository.reset_quest_attempts() is True

    ssh_progress = repository.get_quest_progress("ssh-bruteforce")
    port_progress = repository.get_quest_progress("port-scan-count")
    assert ssh_progress.attempts == 0
    assert ssh_progress.completed is True
    assert ssh_progress.best_answer == "correct"
    assert port_progress.attempts == 0
    assert port_progress.completed is False


def test_reset_quest_progress_clears_completion_and_answer(initialized_database):
    repository.record_quest_attempt("ssh-bruteforce", True, "203.0.113.8")
    repository.record_quest_attempt("port-scan-count", False, "wrong")

    assert repository.reset_quest_progress() is True

    ssh_progress = repository.get_quest_progress("ssh-bruteforce")
    port_progress = repository.get_quest_progress("port-scan-count")
    assert ssh_progress.completed is False
    assert ssh_progress.attempts == 0
    assert ssh_progress.best_answer is None
    assert ssh_progress.completed_at is None
    assert port_progress.completed is False
    assert port_progress.attempts == 0


def test_investigations_are_listed_newest_first(initialized_database):
    older_id = repository.save_investigation(
        "First review", "auth.log", 1, "One finding."
    )
    newer_id = repository.save_investigation(
        "Second review", "nginx.log", 2, "Two findings."
    )

    investigations = repository.get_investigations()

    assert [item.id for item in investigations] == [newer_id, older_id]
    assert investigations[0].title == "Second review"
    assert investigations[0].source_name == "nginx.log"
    assert investigations[0].findings_count == 2
    assert investigations[0].summary_note == "Two findings."


def test_delete_investigation_removes_only_the_selected_record(initialized_database):
    deleted_id = repository.save_investigation("Remove me", "auth.log", 1)
    remaining_id = repository.save_investigation("Keep me", "nginx.log", 2)

    assert repository.delete_investigation(deleted_id) is True
    assert repository.delete_investigation(deleted_id) is False
    assert [item.id for item in repository.get_investigations()] == [remaining_id]


def test_investigation_report_snapshot_round_trips_events_and_matches(
    initialized_database,
):
    event = LogEvent(
        datetime(2026, 12, 27, 19, 20, tzinfo=timezone.utc),
        "auth",
        "198.51.100.20",
        "high",
        "Failed password for invalid user analyst from 198.51.100.20 port 22 ssh2",
    )
    match = RuleMatch(event, "SSH failures", "critical")
    report_data = {
        "events_count": 1,
        "events": [event],
        "matched_rules": [match],
        "top_source_ips": {"198.51.100.20": 1},
    }

    investigation_id = repository.save_investigation(
        "SSH incident", "auth.log", 1, "One critical match.", report_data
    )
    loaded = repository.get_investigations()[0]

    assert loaded.id == investigation_id
    assert loaded.report_data["events_count"] == 1
    assert loaded.report_data["events"][0]["timestamp"] == (
        "2026-12-27T19:20:00+00:00"
    )
    assert loaded.report_data["events"][0]["raw_line"] == event.raw_line
    assert loaded.report_data["matched_rules"][0]["rule_name"] == "SSH failures"
    assert loaded.report_data["matched_rules"][0]["event"]["source_ip"] == (
        "198.51.100.20"
    )