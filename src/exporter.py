"""Export investigation findings and detection rules."""

import csv
import json
from collections import Counter
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from datetime import date, datetime
from pathlib import Path
import textwrap
from typing import Any, Dict, Iterable, List, Tuple

from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.figure import Figure

from src.models import DetectionRule, ValidationError


_MATCH_FIELDS = (
    "timestamp",
    "log_type",
    "source_ip",
    "severity_hint",
    "rule_name",
    "severity",
    "raw_line",
)
_RULE_FIELDS = {
    "name",
    "log_type",
    "pattern",
    "severity",
    "description",
    "id",
    "created_at",
}
_REQUIRED_RULE_FIELDS = {"name", "log_type", "pattern", "severity"}


def _items(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (Mapping, str, bytes)) or is_dataclass(value):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(key, default)
    return getattr(item, key, default)


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def _json_value(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value):
        return {
            field.name: _json_value(getattr(value, field.name))
            for field in fields(value)
        }
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_value(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _report_mapping(report_data: Any) -> Dict[str, Any]:
    if isinstance(report_data, Mapping):
        return dict(report_data)
    if is_dataclass(report_data):
        return {
            field.name: getattr(report_data, field.name) for field in fields(report_data)
        }
    raise TypeError("report_data must be a mapping or dataclass.")


def _error_message(format_name: str, error: Exception) -> str:
    return f"Could not export {format_name}: {error}."


def export_matches_csv(matches: Iterable[Any], filepath: Any) -> str:
    """Write rule matches as CSV and return a clear status message."""
    try:
        rows = []
        for match in _items(matches):
            event = _value(match, "event", {})
            timestamp = _value(event, "timestamp")
            rows.append(
                {
                    "timestamp": _text(timestamp),
                    "log_type": _text(_value(event, "log_type")),
                    "source_ip": _text(_value(event, "source_ip")),
                    "severity_hint": _text(_value(event, "severity_hint")),
                    "rule_name": _text(_value(match, "rule_name")),
                    "severity": _text(_value(match, "severity")),
                    "raw_line": _text(_value(event, "raw_line")),
                }
            )

        path = Path(filepath)
        with path.open("w", encoding="utf-8", newline="") as output_file:
            writer = csv.DictWriter(output_file, fieldnames=_MATCH_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        return f"CSV matches exported successfully: {len(rows)} written to {path}."
    except (OSError, TypeError, ValueError) as error:
        return _error_message("CSV matches", error)


def export_report_json(report_data: Any, filepath: Any) -> str:
    """Write report data as UTF-8 JSON, converting dates and dataclasses."""
    try:
        report = _json_value(report_data)
        path = Path(filepath)
        with path.open("w", encoding="utf-8") as output_file:
            json.dump(report, output_file, ensure_ascii=False, indent=2)
            output_file.write("\n")
        return f"JSON report exported successfully to {path}."
    except (OSError, TypeError, ValueError) as error:
        return _error_message("JSON report", error)


def _markdown_cell(value: Any) -> str:
    return (
        _text(value)
        .replace("|", "\\|")
        .replace("\r", "")
        .replace("\n", "<br>")
    )


def _top_ip_rows(top_ips: Any) -> List[Tuple[str, str]]:
    if isinstance(top_ips, Mapping):
        return [(_text(ip), _text(count)) for ip, count in top_ips.items()]

    rows = []
    for item in _items(top_ips):
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            rows.append((_text(item[0]), _text(item[1])))
        elif isinstance(item, str):
            rows.append((item, ""))
        else:
            ip = _value(item, "source_ip", _value(item, "ip", ""))
            count = _value(item, "count", _value(item, "events", ""))
            rows.append((_text(ip), _text(count)))
    return rows


def _matched_rule_rows(matched_rules: Any) -> List[Tuple[str, str, str]]:
    rule_counts = Counter()
    if isinstance(matched_rules, Mapping):
        entries = []
        for name, details in matched_rules.items():
            if isinstance(details, Mapping):
                entry = dict(details)
                entry.setdefault("rule_name", name)
            elif isinstance(details, (int, float)) and not isinstance(details, bool):
                entry = {"rule_name": name, "count": details}
            else:
                entry = details
            entries.append(entry)
    else:
        entries = _items(matched_rules)

    for entry in entries:
        name = _value(entry, "rule_name", _value(entry, "name"))
        if name is None:
            continue
        severity = _value(entry, "severity", "")
        count = _value(entry, "count", 1)
        try:
            count = max(0, int(count))
        except (TypeError, ValueError):
            count = 1
        rule_counts[(_text(name), _text(severity))] += count
    return [
        (name, severity, str(count))
        for (name, severity), count in sorted(rule_counts.items())
    ]


def _timeline_lines(report: Mapping[str, Any]) -> List[str]:
    notes = report.get("timeline_notes", report.get("timeline"))
    if notes is not None:
        if isinstance(notes, str):
            notes = [notes]
        lines = []
        for note in _items(notes):
            if isinstance(note, Mapping):
                timestamp = note.get("timestamp", note.get("time", ""))
                text = note.get("note", note.get("count", ""))
                if timestamp and text:
                    lines.append(f"- {_text(timestamp)} — {_text(text)}")
                else:
                    lines.append(f"- {_text(timestamp or text)}")
            else:
                lines.append(f"- {_text(note)}")
        return lines

    buckets = report.get("timeline_buckets", {})
    if isinstance(buckets, Mapping):
        return [
            f"- {_text(timestamp)} — {_text(count)} event(s)"
            for timestamp, count in sorted(buckets.items(), key=lambda item: str(item[0]))
        ]
    return []


def export_report_markdown(report_data: Any, filepath: Any) -> str:
    """Write a readable incident report with summary, IPs, rules, and timeline."""
    try:
        report = _report_mapping(report_data)
        title = _text(report.get("title") or "Incident Report")
        lines = [f"# {_markdown_cell(title)}", ""]
        source_name = report.get("source_name")
        created_at = report.get("created_at")
        if source_name is not None:
            lines.extend((f"**Source:** {_markdown_cell(source_name)}", ""))
        if created_at is not None:
            lines.extend((f"**Created:** {_markdown_cell(created_at)}", ""))

        summary = report.get("summary", report.get("summary_note"))
        lines.extend(
            ("## Summary", "", _markdown_cell(summary or "No summary provided."), "")
        )

        top_ips = report.get("top_source_ips", report.get("top_ips", {}))
        lines.extend(("## Top Source IPs", ""))
        ip_rows = _top_ip_rows(top_ips)
        if ip_rows:
            lines.extend(("| IP address | Events |", "| --- | ---: |"))
            lines.extend(
                f"| {_markdown_cell(ip)} | {_markdown_cell(count)} |"
                for ip, count in ip_rows
            )
        else:
            lines.append("None recorded.")
        lines.append("")

        matched_rules = report.get("matched_rules", report.get("matches", []))
        lines.extend(("## Matched Rules", ""))
        rule_rows = _matched_rule_rows(matched_rules)
        if rule_rows:
            lines.extend(("| Rule | Severity | Matches |", "| --- | --- | ---: |"))
            lines.extend(
                "| {} | {} | {} |".format(
                    _markdown_cell(name),
                    _markdown_cell(severity),
                    _markdown_cell(count),
                )
                for name, severity, count in rule_rows
            )
        else:
            lines.append("None recorded.")
        lines.append("")

        lines.extend(("## Timeline Notes", ""))
        timeline_lines = _timeline_lines(report)
        lines.extend(timeline_lines or ["No timeline notes recorded."])
        lines.append("")

        path = Path(filepath)
        with path.open("w", encoding="utf-8") as output_file:
            output_file.write("\n".join(lines))
        return f"Markdown incident report exported successfully to {path}."
    except (OSError, TypeError, ValueError) as error:
        return _error_message("Markdown report", error)


def _pdf_report_lines(report_data: Any) -> List[str]:
    report = _report_mapping(report_data)
    title = _text(report.get("title") or "Incident Report")
    lines = [title, "=" * min(len(title), 80), ""]
    source_name = report.get("source_name")
    if source_name is not None:
        lines.append(f"Source: {_text(source_name)}")
    created_at = report.get("created_at")
    if created_at is not None:
        lines.append(f"Created: {_text(created_at)}")
    lines.extend(("", "Summary", "-------"))
    summary = report.get("summary", report.get("summary_note"))
    lines.extend(textwrap.wrap(_text(summary or "No summary provided."), 100) or [""])
    lines.extend(("", f"Events analyzed: {_text(report.get('events_count', ''))}"))
    lines.append(f"Rule findings: {_text(report.get('findings_count', ''))}")

    counts_by_type = report.get("counts_by_log_type", {})
    if isinstance(counts_by_type, Mapping) and counts_by_type:
        lines.extend(("", "Events by log type", "------------------"))
        lines.extend(f"{_text(log_type)}: {_text(count)}" for log_type, count in counts_by_type.items())

    lines.extend(("", "Top Source IPs", "---------------"))
    ip_rows = _top_ip_rows(report.get("top_source_ips", report.get("top_ips", {})))
    lines.extend(
        (f"{ip}: {count}" for ip, count in ip_rows)
        if ip_rows
        else ("None recorded.",)
    )

    lines.extend(("", "Matched Rules", "-------------"))
    matches = _items(report.get("matched_rules", report.get("matches", [])))
    if not matches:
        lines.append("None recorded.")
    for match in matches:
        event = _value(match, "event", {})
        timestamp = _text(_value(event, "timestamp"))
        source_ip = _text(_value(event, "source_ip"))
        details = " | ".join(
            value
            for value in (
                _text(_value(match, "severity")),
                _text(_value(match, "rule_name")),
                timestamp,
                source_ip,
            )
            if value
        )
        lines.extend(textwrap.wrap(f"- {details}", 100) or ["-"])
        raw_line = _text(_value(event, "raw_line"))
        if raw_line:
            lines.extend(textwrap.wrap(f"  {raw_line}", 96) or ["  "])

    lines.extend(("", "Timeline Notes", "--------------"))
    lines.extend(_timeline_lines(report) or ["No timeline notes recorded."])
    return [wrapped for line in lines for wrapped in (textwrap.wrap(line, 100) or [""])]


def export_report_pdf(report_data: Any, filepath: Any) -> str:
    """Write a paginated, printable incident report as a PDF document."""
    try:
        lines = _pdf_report_lines(report_data)
        path = Path(filepath)
        page_line_count = 48
        with PdfPages(path) as pdf:
            for start in range(0, max(1, len(lines)), page_line_count):
                page_lines = lines[start : start + page_line_count]
                figure = Figure(figsize=(8.27, 11.69), facecolor="white")
                axis = figure.add_axes((0.08, 0.06, 0.84, 0.88))
                axis.set_axis_off()
                axis.text(
                    0,
                    1,
                    "\n".join(page_lines),
                    va="top",
                    ha="left",
                    fontsize=8.5,
                    family="DejaVu Sans",
                    color="#172033",
                    linespacing=1.35,
                    wrap=True,
                )
                axis.text(
                    1,
                    -0.035,
                    f"Page {start // page_line_count + 1}",
                    va="bottom",
                    ha="right",
                    fontsize=8,
                    color="#64748b",
                )
                pdf.savefig(figure)
                figure.clear()
        return f"PDF incident report exported successfully to {path}."
    except (OSError, TypeError, ValueError, RuntimeError) as error:
        return _error_message("PDF report", error)


def _normalize_rule(rule_data: Any, index: int) -> DetectionRule:
    if isinstance(rule_data, DetectionRule):
        values = {
            field.name: getattr(rule_data, field.name) for field in fields(rule_data)
        }
    elif isinstance(rule_data, Mapping):
        unknown = set(rule_data) - _RULE_FIELDS
        missing = _REQUIRED_RULE_FIELDS - set(rule_data)
        if unknown:
            raise ValueError(
                f"Rule {index} has unknown fields: {', '.join(sorted(unknown))}."
            )
        if missing:
            raise ValueError(
                f"Rule {index} is missing required fields: {', '.join(sorted(missing))}."
            )
        values = dict(rule_data)
    else:
        raise ValueError(f"Rule {index} must be an object with the complete rule schema.")

    description = values.get("description")
    rule_id = values.get("id")
    created_at = values.get("created_at")
    if description is not None and not isinstance(description, str):
        raise ValueError(f"Rule {index} description must be a string or null.")
    if rule_id is not None and (
        isinstance(rule_id, bool) or not isinstance(rule_id, int)
    ):
        raise ValueError(f"Rule {index} id must be an integer or null.")
    if created_at is not None and not isinstance(created_at, str):
        raise ValueError(f"Rule {index} created_at must be a string or null.")

    try:
        return DetectionRule(
            name=values.get("name"),
            log_type=values.get("log_type"),
            pattern=values.get("pattern"),
            severity=values.get("severity"),
            description=description,
            id=rule_id,
            created_at=created_at,
        )
    except ValidationError as error:
        raise ValueError(f"Rule {index}: {error}") from error


def _rule_payload(rules: Iterable[Any]) -> List[Dict[str, Any]]:
    payload = []
    for index, rule in enumerate(_items(rules), start=1):
        normalized = _normalize_rule(rule, index)
        payload.append(
            {
                "id": normalized.id,
                "name": normalized.name,
                "log_type": normalized.log_type,
                "pattern": normalized.pattern,
                "severity": normalized.severity,
                "description": normalized.description,
                "created_at": normalized.created_at,
            }
        )
    return payload


def export_rules_json(rules: Iterable[Any], filepath: Any) -> str:
    """Export validated detection rules, including every schema field."""
    try:
        payload = {"rules": _rule_payload(rules)}
        path = Path(filepath)
        with path.open("w", encoding="utf-8") as output_file:
            json.dump(payload, output_file, ensure_ascii=False, indent=2)
            output_file.write("\n")
        return f"Detection rules exported successfully to {path}."
    except (OSError, TypeError, ValueError) as error:
        return _error_message("detection rules", error)


def import_rules_json(filepath: Any) -> Tuple[List[DetectionRule], str]:
    """Load and validate a complete rules JSON file without partial imports.

    Returns ``(rules, message)``. On an error, ``rules`` is an empty list and
    the message explains why the import could not be completed.
    """
    try:
        path = Path(filepath)
        content = path.read_text(encoding="utf-8")
    except UnicodeError as error:
        return [], f"Could not import rules: file is not valid UTF-8 ({error})."
    except (OSError, TypeError, ValueError) as error:
        return [], f"Could not import rules: {error}."

    try:
        decoded = json.loads(content)
    except json.JSONDecodeError as error:
        return [], (
            "Could not import rules: invalid JSON at "
            f"line {error.lineno}, column {error.colno}."
        )

    if isinstance(decoded, list):
        rule_data = decoded
    elif isinstance(decoded, Mapping) and set(decoded) == {"rules"}:
        rule_data = decoded["rules"]
    else:
        return [], (
            "Could not import rules: expected a JSON list or an object "
            "containing 'rules'."
        )
    if not isinstance(rule_data, list):
        return [], "Could not import rules: 'rules' must be a JSON list."

    try:
        rules = [
            _normalize_rule(rule, index)
            for index, rule in enumerate(rule_data, start=1)
        ]
    except (TypeError, ValueError) as error:
        return [], f"Could not import rules: {error}"
    return rules, f"Imported {len(rules)} detection rule(s) successfully from {path}."