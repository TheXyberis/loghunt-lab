"""Data models shared by LogHunt Lab components."""

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional


class ValidationError(ValueError):
    """Raised when application data does not meet its validation rules."""


@dataclass
class DetectionRule:
    """A validated search rule for a supported log type."""

    name: str
    log_type: str
    pattern: str
    severity: str
    description: Optional[str] = None
    id: Optional[int] = None
    created_at: Optional[str] = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValidationError("Rule name cannot be empty.")
        self.name = self.name.strip()
        if len(self.name) > 80:
            raise ValidationError("Rule name cannot exceed 80 characters.")
        if not isinstance(self.log_type, str) or self.log_type not in {
            "auth",
            "nginx",
            "ufw",
            "all",
        }:
            raise ValidationError("Rule log_type must be auth, nginx, ufw, or all.")
        if not isinstance(self.severity, str) or self.severity not in {
            "low",
            "medium",
            "high",
            "critical",
        }:
            raise ValidationError(
                "Rule severity must be low, medium, high, or critical."
            )
        if not isinstance(self.pattern, str):
            raise ValidationError("Rule pattern must be a valid regular expression.")
        try:
            re.compile(self.pattern)
        except re.error as error:
            raise ValidationError(
                f"Pattern must be a valid regular expression: {error}."
            ) from error


@dataclass
class Investigation:
    """A saved summary and optional report snapshot of a log investigation."""

    title: str
    source_name: str
    findings_count: int = 0
    summary_note: Optional[str] = None
    id: Optional[int] = None
    created_at: Optional[str] = None
    report_data: Optional[Dict[str, Any]] = None


@dataclass
class QuestProgress:
    """The saved completion state and attempts for a training quest."""

    quest_id: str
    completed: bool = False
    attempts: int = 0
    best_answer: Optional[str] = None
    completed_at: Optional[str] = None