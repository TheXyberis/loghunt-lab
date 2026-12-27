import pytest

from src import db, repository
from src.models import DetectionRule, Investigation, QuestProgress, ValidationError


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
    assert progress.attempts == 3
    assert progress.best_answer == "203.0.113.8"
    assert progress.completed_at is not None
    assert repository.get_quest_progress("missing-quest") is None