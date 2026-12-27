"""Persistence operations for application data."""

import json
import sqlite3
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from typing import Any, Dict, List, Optional, Union

from src import db
from src.models import DetectionRule, Investigation, QuestProgress


def _get_connection() -> Optional[sqlite3.Connection]:
    """Initialize the schema and return a database connection if available."""
    if not db.init_db():
        return None
    return db.get_connection()


def _close_connection(connection: sqlite3.Connection) -> None:
    try:
        connection.close()
    except sqlite3.Error:
        pass


def _rule_from_row(row: tuple) -> DetectionRule:
    return DetectionRule(
        id=row[0],
        name=row[1],
        log_type=row[2],
        pattern=row[3],
        severity=row[4],
        description=row[5],
        created_at=row[6],
    )


def _investigation_from_row(row: tuple) -> Investigation:
    try:
        report_data = json.loads(row[6]) if row[6] else None
    except (TypeError, ValueError):
        report_data = None
    if not isinstance(report_data, dict):
        report_data = None
    return Investigation(
        id=row[0],
        title=row[1],
        source_name=row[2],
        findings_count=row[3],
        summary_note=row[4],
        created_at=row[5],
        report_data=report_data,
    )


def _json_default(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    raise TypeError(f"Unsupported report value: {type(value).__name__}")


def _progress_from_row(row: tuple) -> QuestProgress:
    return QuestProgress(
        quest_id=row[0],
        completed=bool(row[1]),
        attempts=row[2],
        best_answer=row[3],
        completed_at=row[4],
    )


def _make_rule(
    rule: Union[DetectionRule, str],
    log_type: Optional[str],
    pattern: Optional[str],
    severity: Optional[str],
    description: Optional[str],
) -> DetectionRule:
    if isinstance(rule, DetectionRule):
        return rule
    return DetectionRule(
        name=rule,
        log_type=log_type,
        pattern=pattern,
        severity=severity,
        description=description,
    )


def add_rule(
    name: Union[DetectionRule, str],
    log_type: Optional[str] = None,
    pattern: Optional[str] = None,
    severity: Optional[str] = None,
    description: Optional[str] = None,
) -> Optional[int]:
    """Validate and save a detection rule, returning its database ID."""
    rule = _make_rule(name, log_type, pattern, severity, description)
    connection = _get_connection()
    if connection is None:
        return None

    try:
        cursor = connection.execute(
            """
            INSERT INTO detection_rules (name, log_type, pattern, severity, description)
            VALUES (?, ?, ?, ?, ?)
            """,
            (rule.name, rule.log_type, rule.pattern, rule.severity, rule.description),
        )
        connection.commit()
        return cursor.lastrowid
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return None
    finally:
        _close_connection(connection)


def get_rules(
    search: str = "", log_type: Optional[str] = None, severity: Optional[str] = None
) -> List[DetectionRule]:
    """Return rules matching the optional search text and filters."""
    connection = _get_connection()
    if connection is None:
        return []

    clauses = []
    parameters = []
    if search:
        search_pattern = f"%{search}%"
        clauses.append(
            "(name LIKE ? COLLATE NOCASE OR pattern LIKE ? COLLATE NOCASE "
            "OR COALESCE(description, '') LIKE ? COLLATE NOCASE)"
        )
        parameters.extend((search_pattern, search_pattern, search_pattern))
    if log_type is not None:
        clauses.append("log_type = ?")
        parameters.append(log_type)
    if severity is not None:
        clauses.append("severity = ?")
        parameters.append(severity)

    query = "SELECT id, name, log_type, pattern, severity, description, created_at "
    query += "FROM detection_rules"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id"

    try:
        rows = connection.execute(query, parameters).fetchall()
        return [_rule_from_row(row) for row in rows]
    except sqlite3.Error:
        return []
    finally:
        _close_connection(connection)


def get_rule_by_id(rule_id: int) -> Optional[DetectionRule]:
    """Return a rule by ID, or ``None`` if it does not exist."""
    connection = _get_connection()
    if connection is None:
        return None

    try:
        row = connection.execute(
            """
            SELECT id, name, log_type, pattern, severity, description, created_at
            FROM detection_rules WHERE id = ?
            """,
            (rule_id,),
        ).fetchone()
        return _rule_from_row(row) if row is not None else None
    except sqlite3.Error:
        return None
    finally:
        _close_connection(connection)


def update_rule(
    rule_id: Union[int, DetectionRule],
    name: Optional[Union[DetectionRule, str]] = None,
    log_type: Optional[str] = None,
    pattern: Optional[str] = None,
    severity: Optional[str] = None,
    description: Optional[str] = None,
) -> bool:
    """Update a rule using its ID and validated fields, or a rule model."""
    if isinstance(rule_id, DetectionRule):
        rule = rule_id
        target_id = rule.id
    elif isinstance(name, DetectionRule):
        rule = name
        target_id = rule_id
    else:
        rule = _make_rule(name, log_type, pattern, severity, description)
        target_id = rule_id

    if target_id is None:
        return False

    connection = _get_connection()
    if connection is None:
        return False

    try:
        cursor = connection.execute(
            """
            UPDATE detection_rules
            SET name = ?, log_type = ?, pattern = ?, severity = ?, description = ?
            WHERE id = ?
            """,
            (
                rule.name,
                rule.log_type,
                rule.pattern,
                rule.severity,
                rule.description,
                target_id,
            ),
        )
        connection.commit()
        return cursor.rowcount > 0
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return False
    finally:
        _close_connection(connection)


def delete_rule(rule_id: int) -> bool:
    """Delete a rule and report whether a row was removed."""
    connection = _get_connection()
    if connection is None:
        return False

    try:
        cursor = connection.execute(
            "DELETE FROM detection_rules WHERE id = ?", (rule_id,)
        )
        connection.commit()
        return cursor.rowcount > 0
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return False
    finally:
        _close_connection(connection)


def save_investigation(
    investigation: Union[Investigation, str],
    source_name: Optional[str] = None,
    findings_count: int = 0,
    summary_note: Optional[str] = None,
    report_data: Optional[Dict[str, Any]] = None,
) -> Optional[int]:
    """Save an investigation and return its database ID."""
    if isinstance(investigation, Investigation):
        record = investigation
    else:
        record = Investigation(
            title=investigation,
            source_name=source_name,
            findings_count=findings_count,
            summary_note=summary_note,
            report_data=report_data,
        )

    try:
        report_json = (
            json.dumps(record.report_data, default=_json_default, ensure_ascii=False)
            if record.report_data is not None
            else None
        )
    except (TypeError, ValueError):
        return None

    connection = _get_connection()
    if connection is None:
        return None

    try:
        cursor = connection.execute(
            """
            INSERT INTO investigations
                (title, source_name, findings_count, summary_note, report_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                record.title,
                record.source_name,
                record.findings_count,
                record.summary_note,
                report_json,
            ),
        )
        connection.commit()
        return cursor.lastrowid
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return None
    finally:
        _close_connection(connection)


def get_investigations() -> List[Investigation]:
    """Return saved investigations, newest first."""
    connection = _get_connection()
    if connection is None:
        return []

    try:
        rows = connection.execute(
            """
            SELECT id, title, source_name, findings_count, summary_note, created_at,
                   report_json
            FROM investigations ORDER BY id DESC
            """
        ).fetchall()
        return [_investigation_from_row(row) for row in rows]
    except sqlite3.Error:
        return []
    finally:
        _close_connection(connection)


def delete_investigation(investigation_id: int) -> bool:
    """Delete a saved investigation and report whether a row was removed."""
    connection = _get_connection()
    if connection is None:
        return False

    try:
        cursor = connection.execute(
            "DELETE FROM investigations WHERE id = ?", (investigation_id,)
        )
        connection.commit()
        return cursor.rowcount > 0
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return False
    finally:
        _close_connection(connection)


def record_quest_attempt(
    quest_id: str, completed: bool, answer: Optional[str] = None
) -> bool:
    """Record an attempt, resetting the count when the answer is correct."""
    connection = _get_connection()
    if connection is None:
        return False

    try:
        connection.execute(
            """
            INSERT INTO quest_progress
                (quest_id, completed, attempts, best_answer, completed_at)
            VALUES (?, ?, CASE WHEN ? THEN 0 ELSE 1 END,
                    CASE WHEN ? THEN ? ELSE NULL END,
                    CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE NULL END)
            ON CONFLICT(quest_id) DO UPDATE SET
                completed = MAX(quest_progress.completed, excluded.completed),
                attempts = CASE
                    WHEN excluded.completed = 1 THEN 0
                    ELSE quest_progress.attempts + 1
                END,
                best_answer = CASE
                    WHEN excluded.completed = 1
                        THEN COALESCE(quest_progress.best_answer, excluded.best_answer)
                    ELSE quest_progress.best_answer
                END,
                completed_at = CASE
                    WHEN excluded.completed = 1
                        THEN COALESCE(quest_progress.completed_at, CURRENT_TIMESTAMP)
                    ELSE quest_progress.completed_at
                END
            WHERE quest_progress.completed = 0
            """,
            (
                quest_id,
                bool(completed),
                bool(completed),
                bool(completed),
                answer,
                bool(completed),
            ),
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
        _close_connection(connection)


def reset_quest_attempts() -> bool:
    """Reset saved attempt counters without clearing quest completion data."""
    connection = _get_connection()
    if connection is None:
        return False

    try:
        connection.execute("UPDATE quest_progress SET attempts = 0")
        connection.commit()
        return True
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
        return False
    finally:
        _close_connection(connection)


def reset_quest_progress() -> bool:
    """Clear saved quest completions and attempts for a fresh application session."""
    connection = _get_connection()
    if connection is None:
        return False

    try:
        connection.execute(
            """
            UPDATE quest_progress
            SET completed = 0, attempts = 0, best_answer = NULL, completed_at = NULL
            """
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
        _close_connection(connection)


def get_quest_progress(quest_id: str) -> Optional[QuestProgress]:
    """Return the saved progress for one quest, or ``None`` if not found."""
    connection = _get_connection()
    if connection is None:
        return None

    try:
        row = connection.execute(
            """
            SELECT quest_id, completed, attempts, best_answer, completed_at
            FROM quest_progress WHERE quest_id = ?
            """,
            (quest_id,),
        ).fetchone()
        return _progress_from_row(row) if row is not None else None
    except sqlite3.Error:
        return None
    finally:
        _close_connection(connection)