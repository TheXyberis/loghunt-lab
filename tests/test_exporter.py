import csv
import json
from datetime import datetime, timezone

from src.exporter import (
    export_matches_csv,
    export_report_pdf,
    export_report_json,
    export_report_markdown,
    export_rules_json,
    import_rules_json,
)
from src.models import DetectionRule
from src.parsers import LogEvent, RuleMatch


def _sample_match():
    event = LogEvent(
        timestamp=datetime(2025, 1, 15, 9, 0, tzinfo=timezone.utc),
        log_type="auth",
        source_ip="203.0.113.8",
        severity_hint="high",
        raw_line="Failed password for root from 203.0.113.8",
    )
    return RuleMatch(event, "SSH failures", "critical")


def test_export_matches_csv_writes_match_and_event_fields(tmp_path):
    filepath = tmp_path / "matches.csv"

    message = export_matches_csv([_sample_match()], filepath)

    with filepath.open(encoding="utf-8", newline="") as exported_file:
        rows = list(csv.DictReader(exported_file))
    assert "exported" in message.lower()
    assert rows == [
        {
            "timestamp": "2025-01-15T09:00:00+00:00",
            "log_type": "auth",
            "source_ip": "203.0.113.8",
            "severity_hint": "high",
            "rule_name": "SSH failures",
            "severity": "critical",
            "raw_line": "Failed password for root from 203.0.113.8",
        }
    ]


def test_export_report_json_serializes_datetime_and_markdown_sections(tmp_path):
    report = {
        "title": "SSH investigation",
        "source_name": "auth.log",
        "created_at": datetime(2025, 1, 15, 9, 0, tzinfo=timezone.utc),
        "summary": "Repeated failures followed by a successful login.",
        "top_source_ips": {"203.0.113.8": 9},
        "matched_rules": [_sample_match()],
        "timeline_notes": ["Successful login observed at 09:02 UTC."],
    }
    json_path = tmp_path / "report.json"
    markdown_path = tmp_path / "report.md"

    json_message = export_report_json(report, json_path)
    markdown_message = export_report_markdown(report, markdown_path)

    exported_report = json.loads(json_path.read_text(encoding="utf-8"))
    markdown = markdown_path.read_text(encoding="utf-8")
    assert "exported" in json_message.lower()
    assert exported_report["created_at"] == "2025-01-15T09:00:00+00:00"
    assert "SSH investigation" in markdown
    assert "Repeated failures followed by a successful login." in markdown
    assert "203.0.113.8" in markdown
    assert "SSH failures" in markdown
    assert "Successful login observed at 09:02 UTC." in markdown
    assert "## Summary" in markdown
    assert "## Top Source IPs" in markdown
    assert "## Matched Rules" in markdown
    assert "## Timeline Notes" in markdown


def test_export_report_pdf_creates_a_readable_multipage_pdf(tmp_path):
    report = {
        "title": "SSH investigation",
        "source_name": "auth.log",
        "summary": "Repeated failures followed by a successful login.",
        "events_count": 2,
        "findings_count": 1,
        "top_source_ips": {"203.0.113.8": 9},
        "matched_rules": [_sample_match()],
        "timeline_notes": [
            {"timestamp": f"2025-01-15T09:{minute:02d}:00", "note": "activity"}
            for minute in range(90)
        ],
    }
    filepath = tmp_path / "report.pdf"

    message = export_report_pdf(report, filepath)

    pdf = filepath.read_bytes()
    assert "exported" in message.lower()
    assert pdf.startswith(b"%PDF-")
    assert b"/Type /Page" in pdf
    assert len(pdf) > 1000


def test_export_report_pdf_returns_a_clear_file_error(tmp_path):
    missing_parent = tmp_path / "missing" / "report.pdf"

    assert "could not export" in export_report_pdf({}, missing_parent).lower()


def test_export_and_import_rules_json_round_trip_complete_schema(tmp_path):
    rules = [
        DetectionRule(
            name="SSH failures",
            log_type="auth",
            pattern=r"Failed password from (\d+\.\d+\.\d+\.\d+)",
            severity="high",
            description="Repeated SSH failures",
            id=7,
            created_at="2025-01-15 09:00:00",
        ),
        DetectionRule(
            name="Any event",
            log_type="all",
            pattern=".*",
            severity="low",
        ),
    ]
    filepath = tmp_path / "rules.json"

    export_message = export_rules_json(rules, filepath)
    imported_rules, import_message = import_rules_json(filepath)

    serialized = json.loads(filepath.read_text(encoding="utf-8"))
    assert "exported" in export_message.lower()
    assert set(serialized["rules"][0]) == {
        "id",
        "name",
        "log_type",
        "pattern",
        "severity",
        "description",
        "created_at",
    }
    assert imported_rules == rules
    assert "imported" in import_message.lower()


def test_import_rules_json_reports_invalid_json_and_invalid_rule_schema(tmp_path):
    filepath = tmp_path / "rules.json"
    filepath.write_text("{not valid json", encoding="utf-8")

    rules, message = import_rules_json(filepath)

    assert rules == []
    assert "invalid json" in message.lower()

    filepath.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "name": "Broken regex",
                        "log_type": "auth",
                        "pattern": "(",
                        "severity": "high",
                        "description": None,
                        "id": None,
                        "created_at": None,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    rules, message = import_rules_json(filepath)

    assert rules == []
    assert "regular expression" in message.lower()


def test_exporters_and_importer_return_clear_file_error_messages(tmp_path):
    missing_parent = tmp_path / "missing" / "file.csv"

    assert "could not export" in export_matches_csv([], missing_parent).lower()
    assert "could not export" in export_report_json({}, missing_parent).lower()
    assert "could not export" in export_report_markdown({}, missing_parent).lower()
    assert "could not export" in export_rules_json([], missing_parent).lower()

    rules, message = import_rules_json(tmp_path / "missing.json")
    assert rules == []
    assert "could not import" in message.lower()
