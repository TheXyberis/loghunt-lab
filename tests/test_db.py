import sqlite3

import pytest

from src import db


def test_init_db_creates_schema(tmp_path, monkeypatch):
    database_path = tmp_path / "data" / "loghunt.db"
    monkeypatch.setattr(db, "DATABASE_PATH", database_path)

    assert db.init_db() is True
    assert database_path.is_file()

    connection = db.get_connection()
    assert connection is not None
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {
            "detection_rules",
            "investigations",
            "quest_progress",
            "settings",
        } <= tables

        rule_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(detection_rules)")
        }
        assert rule_columns == {
            "id",
            "name",
            "log_type",
            "pattern",
            "severity",
            "description",
            "created_at",
        }

        invalid_rule = (
            "INSERT INTO detection_rules (name, log_type, pattern, severity) "
            "VALUES (?, ?, ?, ?)"
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(invalid_rule, ("Invalid type", "other", ".*", "low"))
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                invalid_rule, ("Invalid severity", "auth", ".*", "urgent")
            )
    finally:
        connection.close()


def test_settings_support_defaults_and_updating_values(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DATABASE_PATH", tmp_path / "loghunt.db")
    assert db.init_db() is True

    assert db.get_setting("theme", "dark") == "dark"
    assert db.set_setting("theme", "light") is True
    assert db.get_setting("theme") == "light"
    assert db.set_setting("theme", "dark") is True
    assert db.get_setting("theme") == "dark"


def test_database_errors_are_handled_gracefully(monkeypatch):
    def fail_connect(*args, **kwargs):
        raise sqlite3.OperationalError("database unavailable")

    monkeypatch.setattr(db.sqlite3, "connect", fail_connect)

    assert db.get_connection() is None
    assert db.init_db() is False
    assert db.get_setting("theme", "dark") == "dark"
    assert db.set_setting("theme", "light") is False