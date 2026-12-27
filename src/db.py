"""Database connection and initialization responsibilities."""

import os
import sqlite3
import sys
from pathlib import Path
from typing import Optional


def _default_database_path(
    platform_name: Optional[str] = None,
    app_data: Optional[str] = None,
    home: Optional[Path] = None,
) -> Path:
    """Choose a writable per-user database path on Windows."""
    if platform_name is None:
        platform_name = sys.platform
    if platform_name == "win32":
        roaming_data = (
            app_data if app_data is not None else os.environ.get("APPDATA", "")
        )
        if roaming_data:
            return Path(roaming_data) / "LogHunt Lab" / "loghunt.db"
        user_home = Path.home() if home is None else Path(home)
        return user_home / "AppData" / "Roaming" / "LogHunt Lab" / "loghunt.db"
    return Path(__file__).resolve().parent.parent / "data" / "loghunt.db"


DATABASE_PATH = _default_database_path()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    log_type TEXT NOT NULL CHECK (log_type IN ('auth', 'nginx', 'ufw', 'all')),
    pattern TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    description TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    source_name TEXT NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0,
    summary_note TEXT,
    report_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS quest_progress (
    quest_id TEXT PRIMARY KEY,
    completed INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
    attempts INTEGER NOT NULL DEFAULT 0,
    best_answer TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def get_connection() -> Optional[sqlite3.Connection]:
    """Return a connection, creating the database directory and file as needed."""
    try:
        database_path = Path(DATABASE_PATH)
        database_path.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(database_path)
    except (OSError, sqlite3.Error):
        return None


def init_db() -> bool:
    """Create the application tables if they do not already exist."""
    connection = get_connection()
    if connection is None:
        return False

    try:
        connection.executescript(_SCHEMA)
        investigation_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(investigations)")
        }
        if "report_json" not in investigation_columns:
            connection.execute(
                "ALTER TABLE investigations ADD COLUMN report_json TEXT"
            )
        connection.commit()
        return True
    except sqlite3.Error:
        return False
    finally:
        try:
            connection.close()
        except sqlite3.Error:
            pass


def get_setting(key: str, default=None):
    """Return a setting value, or ``default`` when it is unavailable."""
    connection = get_connection()
    if connection is None:
        return default

    try:
        row = connection.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
        return row[0] if row is not None else default
    except sqlite3.Error:
        return default
    finally:
        try:
            connection.close()
        except sqlite3.Error:
            pass


def set_setting(key: str, value: str) -> bool:
    """Insert or update a setting, returning whether the write succeeded."""
    connection = get_connection()
    if connection is None:
        return False

    try:
        connection.execute(
            """
            INSERT INTO settings (key, value)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        connection.commit()
        return True
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return False
    finally:
        try:
            connection.close()
        except sqlite3.Error:
            pass