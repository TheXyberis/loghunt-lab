import sqlite3
from pathlib import Path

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


def test_init_db_migrates_existing_investigations_table(tmp_path, monkeypatch):
    database_path = tmp_path / "loghunt.db"
    connection = sqlite3.connect(database_path)
    connection.execute(
        """
        CREATE TABLE investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            source_name TEXT NOT NULL,
            findings_count INTEGER NOT NULL DEFAULT 0,
            summary_note TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    connection.execute(
        "INSERT INTO investigations (title, source_name) VALUES (?, ?)",
        ("Old report", "auth.log"),
    )
    connection.commit()
    connection.close()
    monkeypatch.setattr(db, "DATABASE_PATH", database_path)

    assert db.init_db() is True

    connection = db.get_connection()
    assert connection is not None
    try:
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(investigations)")
        }
        saved_row = connection.execute(
            "SELECT title, source_name, report_json FROM investigations"
        ).fetchone()
        assert "report_json" in columns
        assert saved_row == ("Old report", "auth.log", None)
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


def test_default_database_path_uses_windows_appdata(tmp_path):
    roaming_data = tmp_path / "Roaming"

    assert db._default_database_path(
        platform_name="win32", app_data=str(roaming_data), home=tmp_path
    ) == roaming_data / "LogHunt Lab" / "loghunt.db"


def test_default_database_path_falls_back_to_windows_profile(tmp_path):
    assert db._default_database_path(
        platform_name="win32", app_data="", home=tmp_path
    ) == tmp_path / "AppData" / "Roaming" / "LogHunt Lab" / "loghunt.db"


def test_default_database_path_keeps_linux_database_in_project(tmp_path):
    expected = Path(db.__file__).resolve().parent.parent / "data" / "loghunt.db"

    assert db._default_database_path(platform_name="linux", home=tmp_path) == expected