"""CustomTkinter desktop interface for LogHunt Lab."""

import re
from datetime import datetime
from math import isfinite
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from tkinter import filedialog, messagebox

from src import db, exporter, generator, notifier, repository
from src.charts import SEVERITY_COLORS, create_stats_figure
from src.models import DetectionRule, Investigation, ValidationError
from src.parsers import (
    LogEvent,
    RuleMatch,
    apply_rules,
    compute_log_stats,
    load_log_file,
    parse_auth_log,
    parse_nginx_log,
    parse_ufw_log,
)
from src.quests import (
    BUILT_IN_QUESTS,
    build_quest_debrief,
    check_quest_answer,
    derive_imported_quest_data,
    expected_answer_format,
    quest_difficulty_label,
    quest_is_available,
)


_SCENARIO_LABELS = {
    "ssh_bruteforce": "SSH Brute Force",
    "port_scan": "Port Scan",
    "web_attack": "Web Attack",
    "sudo_activity": "Sudo Activity",
    "cron_errors": "Cron Errors",
}
_SCENARIOS_BY_LABEL = {label: scenario for scenario, label in _SCENARIO_LABELS.items()}
_LOG_TYPES = ("auth", "nginx", "ufw", "all")
_SEVERITIES = ("low", "medium", "high", "critical")
_MIN_TEXT_SCALE = 0.8
_MAX_TEXT_SCALE = 1.6
_TEXT_SCALE_STEP = 0.1
_LOG_PAGE_SIZE = 500
_LOG_SEARCH_DELAY_MS = 180


def _parse_log_lines(lines: List[str]) -> Tuple[Optional[str], List[LogEvent]]:
    """Detect the supported format with the most valid parsed entries."""
    parsers = {
        "auth": parse_auth_log,
        "nginx": parse_nginx_log,
        "ufw": parse_ufw_log,
    }
    parsed = {log_type: parser(lines) for log_type, parser in parsers.items()}
    parsed["auth"] = [
        event
        for event in parsed["auth"]
        if not re.search(r"\bUFW\s+(?:BLOCK|ALLOW|REJECT|AUDIT)\b", event.raw_line, re.I)
    ]
    log_type = max(parsed, key=lambda candidate: len(parsed[candidate]))
    events = parsed[log_type]
    return (log_type, events) if events else (None, [])


def _normalize_text_scale(value: object) -> float:
    try:
        scale = float(value)
    except (TypeError, ValueError):
        return 1.0
    if not isfinite(scale):
        return 1.0
    return round(min(_MAX_TEXT_SCALE, max(_MIN_TEXT_SCALE, scale)), 1)


def _quest_completion_summary(completed_states: List[bool]) -> Tuple[float, int, int]:
    total = len(completed_states)
    completed = sum(completed_states)
    return (completed / total if total else 0.0, completed, total)


def _log_page_bounds(
    item_count: int, page_index: int, page_size: int = _LOG_PAGE_SIZE
) -> Tuple[int, int, int, int]:
    """Return the clamped slice bounds, page count, and selected page."""
    item_count = max(0, item_count)
    page_size = max(1, page_size)
    page_count = max(1, (item_count + page_size - 1) // page_size)
    page_index = min(max(0, page_index), page_count - 1)
    start = min(item_count, page_index * page_size)
    return start, min(item_count, start + page_size), page_count, page_index


def _event_source_line_numbers(
    events: List[LogEvent], raw_lines: List[str]
) -> Dict[int, int]:
    """Map parsed events to their 1-based positions in the original log."""
    line_numbers = {}
    raw_index = 0
    for event in events:
        while raw_index < len(raw_lines):
            line = raw_lines[raw_index]
            raw_index += 1
            if isinstance(line, str) and line.rstrip("\r\n") == event.raw_line:
                line_numbers[id(event)] = raw_index
                break
    return line_numbers


def _match_severities(matches: List[RuleMatch]) -> Dict[int, str]:
    severity_rank = {severity: rank for rank, severity in enumerate(_SEVERITIES)}
    event_severities: Dict[int, str] = {}
    for match in matches:
        event = getattr(match, "event", None)
        severity = getattr(match, "severity", None)
        if event is None or severity not in severity_rank:
            continue
        event_id = id(event)
        current = event_severities.get(event_id)
        if current is None or severity_rank[severity] > severity_rank[current]:
            event_severities[event_id] = severity
    return event_severities


def _relative_luminance(color: str) -> float:
    channels = [int(color[index : index + 2], 16) / 255 for index in (1, 3, 5)]
    linear_channels = [
        channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4
        for channel in channels
    ]
    return sum(
        weight * channel
        for weight, channel in zip((0.2126, 0.7152, 0.0722), linear_channels)
    )


def _contrast_text_color(background: str) -> str:
    background_luminance = _relative_luminance(background)
    dark_luminance = _relative_luminance("#111827")
    dark_contrast = (background_luminance + 0.05) / (dark_luminance + 0.05)
    light_contrast = 1.05 / (background_luminance + 0.05)
    return "#111827" if dark_contrast >= light_contrast else "#ffffff"


def _severity_tag_styles(dark_mode: bool) -> Dict[str, Tuple[str, str]]:
    theme = "dark" if dark_mode else "light"
    return {
        severity: (background, _contrast_text_color(background))
        for severity, background in SEVERITY_COLORS[theme].items()
    }


def _filter_rules(
    rules: List[DetectionRule],
    search: str = "",
    log_type: Optional[str] = None,
    severity: Optional[str] = None,
) -> List[DetectionRule]:
    query = search.casefold()
    return [
        rule
        for rule in rules
        if (
            not query
            or any(
                query in value.casefold()
                for value in (rule.name, rule.pattern, rule.description or "")
            )
        )
        and (log_type is None or rule.log_type == log_type)
        and (severity is None or rule.severity == severity)
    ]


def _investigation_list_label(investigation: Investigation) -> str:
    saved_at = investigation.created_at or "Date unavailable"
    return (
        f"{investigation.title}  |  {saved_at}  |  {investigation.source_name}  |  "
        f"{investigation.findings_count} finding(s)"
    )


def _investigation_details_text(investigation: Investigation) -> str:
    details = [
        f"Investigation: {investigation.title}",
        f"Saved: {investigation.created_at or 'Date unavailable'}",
        f"Source: {investigation.source_name}",
        f"Rule matches: {investigation.findings_count}",
        "Summary:",
        investigation.summary_note or "No summary was saved.",
    ]
    report_data = investigation.report_data or {}
    saved_events = report_data.get("events") if isinstance(report_data, dict) else None
    if isinstance(saved_events, list):
        details.append(f"Saved log events: {len(saved_events)}")
    else:
        details.append(
            "This older investigation only saved its summary; raw log events were "
            "not stored, so it cannot be opened in Logs. New investigations save "
            "events and can be reopened."
        )
    return "\n".join(details)


def _event_from_report(data: object) -> Optional[LogEvent]:
    if not isinstance(data, dict):
        return None
    raw_line = data.get("raw_line")
    log_type = data.get("log_type")
    if not isinstance(raw_line, str) or not isinstance(log_type, str):
        return None
    timestamp = data.get("timestamp")
    if isinstance(timestamp, str):
        try:
            timestamp = datetime.fromisoformat(timestamp)
        except ValueError:
            timestamp = None
    elif not isinstance(timestamp, datetime):
        timestamp = None
    source_ip = data.get("source_ip")
    severity_hint = data.get("severity_hint", "low")
    return LogEvent(
        timestamp=timestamp,
        log_type=log_type,
        source_ip=source_ip if isinstance(source_ip, str) else None,
        severity_hint=severity_hint if isinstance(severity_hint, str) else "low",
        raw_line=raw_line,
    )


def _report_event_key(event: LogEvent) -> tuple:
    return (
        event.timestamp.isoformat() if event.timestamp else None,
        event.log_type,
        event.source_ip,
        event.severity_hint,
        event.raw_line,
    )


def _restore_report_events(report_data: object) -> Tuple[List[LogEvent], List[RuleMatch]]:
    if not isinstance(report_data, dict):
        return [], []
    raw_events = report_data.get("events", [])
    events = []
    if isinstance(raw_events, list):
        for item in raw_events:
            event = _event_from_report(item)
            if event is not None:
                events.append(event)
    event_by_key = {_report_event_key(event): event for event in events}
    matches = []
    raw_matches = report_data.get("matched_rules", [])
    if isinstance(raw_matches, list):
        for item in raw_matches:
            if not isinstance(item, dict):
                continue
            event = _event_from_report(item.get("event"))
            rule_name = item.get("rule_name")
            severity = item.get("severity")
            if (
                event is None
                or not isinstance(rule_name, str)
                or not isinstance(severity, str)
            ):
                continue
            event = event_by_key.get(_report_event_key(event), event)
            matches.append(RuleMatch(event, rule_name, severity))
    return events, matches


class LogHuntApp(ctk.CTk):
    """Main application window and UI actions."""

    def __init__(self) -> None:
        super().__init__()
        self.title("LogHunt Lab")
        self.geometry("1250x820")
        self.minsize(1000, 680)

        self.dark_mode = db.get_setting("theme", "dark") != "light"
        self.text_scale = _normalize_text_scale(db.get_setting("text_scale", "1.0"))
        ctk.set_widget_scaling(self.text_scale)
        ctk.set_appearance_mode("dark" if self.dark_mode else "light")

        self.events: List[LogEvent] = []
        self.matches: List[RuleMatch] = []
        self.raw_lines: List[str] = []
        self.stats: Dict[str, object] = compute_log_stats([], [])
        self.source_name = "No log loaded"
        self.ground_truth: Dict[str, object] = {}
        self.current_scenario: Optional[str] = None
        self._chart_canvas: Optional[FigureCanvasTkAgg] = None
        self._rules_cache: List[DetectionRule] = []
        self._rule_search_after_id = None
        self._log_search_after_id = None
        self._log_page_index = 0
        self._event_line_numbers: Dict[int, int] = {}

        if not db.init_db():
            messagebox.showwarning(
                "Database Unavailable",
                "The local database could not be initialized. Some settings and saved progress may be unavailable.",
                parent=self,
            )
        else:
            repository.reset_quest_progress()

        self._build_interface()
        self._refresh_rules()
        self._refresh_logs()
        self._refresh_analytics()
        self._refresh_investigations()
        self._refresh_quest_view()

    def _build_interface(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        top_bar = ctk.CTkFrame(self, corner_radius=0)
        top_bar.grid(row=0, column=0, sticky="ew")
        top_bar.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            top_bar, text="LogHunt Lab", font=ctk.CTkFont(size=22, weight="bold")
        ).grid(row=0, column=0, padx=18, pady=12, sticky="w")

        actions = ctk.CTkFrame(top_bar, fg_color="transparent")
        actions.grid(row=0, column=1, padx=12, pady=8, sticky="e")
        ctk.CTkButton(actions, text="Import Log", command=self._import_log).pack(
            side="left", padx=4
        )
        self.scenario_menu = ctk.CTkOptionMenu(
            actions,
            values=list(_SCENARIOS_BY_LABEL),
            width=160,
        )
        self.scenario_menu.set("SSH Brute Force")
        self.scenario_menu.pack(side="left", padx=4)
        ctk.CTkButton(
            actions, text="Generate Scenario", command=self._generate_scenario
        ).pack(side="left", padx=4)
        ctk.CTkButton(actions, text="Run Rules", command=self._run_rules).pack(
            side="left", padx=4
        )
        self.theme_button = ctk.CTkButton(
            actions, command=self._toggle_theme, width=145
        )
        self.theme_button.pack(side="left", padx=4)
        self._update_theme_button()
        text_controls = ctk.CTkFrame(top_bar, fg_color="transparent")
        text_controls.grid(row=1, column=1, padx=16, pady=(0, 8), sticky="e")
        self.text_scale_label = ctk.CTkLabel(
            text_controls, text=self._text_scale_text()
        )
        self.text_scale_label.pack(side="left", padx=(8, 2))
        ctk.CTkButton(
            text_controls,
            text="A−",
            width=38,
            command=lambda: self._adjust_text_scale(-_TEXT_SCALE_STEP),
        ).pack(side="left", padx=2)
        ctk.CTkButton(
            text_controls,
            text="A+",
            width=38,
            command=lambda: self._adjust_text_scale(_TEXT_SCALE_STEP),
        ).pack(side="left", padx=2)

        self.tabs = ctk.CTkTabview(self)
        self.tabs.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.logs_tab = self.tabs.add("Logs")
        self.rules_tab = self.tabs.add("Detection Rules")
        self.quests_tab = self.tabs.add("Quests")
        self.analytics_tab = self.tabs.add("Analytics & Report")
        self.investigations_tab = self.tabs.add("Saved Investigations")
        self._build_logs_tab()
        self._build_rules_tab()
        self._build_quests_tab()
        self._build_analytics_tab()
        self._build_saved_investigations_tab()

    def _build_logs_tab(self) -> None:
        self.logs_tab.grid_columnconfigure(0, weight=1)
        self.logs_tab.grid_rowconfigure(1, weight=1)
        search_row = ctk.CTkFrame(self.logs_tab, fg_color="transparent")
        search_row.grid(row=0, column=0, sticky="ew", padx=8, pady=8)
        search_row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(search_row, text="Search logs:").grid(
            row=0, column=0, padx=(0, 8)
        )
        self.log_search = ctk.CTkEntry(
            search_row, placeholder_text="Search text, IP address, or event"
        )
        self.log_search.grid(row=0, column=1, sticky="ew")
        self.log_search.bind("<KeyRelease>", self._schedule_log_search)

        self.log_text = ctk.CTkTextbox(self.logs_tab, wrap="none")
        self.log_text.grid(row=1, column=0, padx=8, sticky="nsew")
        self.log_text._textbox.bind(
            "<Button-4>", lambda _event: self._scroll_log_text(-3), add="+"
        )
        self.log_text._textbox.bind(
            "<Button-5>", lambda _event: self._scroll_log_text(3), add="+"
        )
        page_controls = ctk.CTkFrame(self.logs_tab, fg_color="transparent")
        page_controls.grid(row=2, column=0, padx=8, pady=(4, 0), sticky="ew")
        self.previous_log_page_button = ctk.CTkButton(
            page_controls,
            text="Previous",
            width=100,
            command=lambda: self._change_log_page(-1),
        )
        self.previous_log_page_button.pack(side="left", padx=(0, 8))
        self.log_page_label = ctk.CTkLabel(page_controls, text="Page 1 of 1")
        self.log_page_label.pack(side="left", fill="x", expand=True)
        self.next_log_page_button = ctk.CTkButton(
            page_controls,
            text="Next",
            width=100,
            command=lambda: self._change_log_page(1),
        )
        self.next_log_page_button.pack(side="right", padx=(8, 0))
        self.log_status = ctk.CTkLabel(
            self.logs_tab, text="No log data loaded", anchor="w"
        )
        self.log_status.grid(row=3, column=0, padx=8, pady=8, sticky="ew")

    def _build_rules_tab(self) -> None:
        self.rules_tab.grid_columnconfigure(0, weight=1)
        self.rules_tab.grid_rowconfigure(1, weight=1)
        toolbar = ctk.CTkFrame(self.rules_tab, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", padx=8, pady=8)
        toolbar.grid_columnconfigure(0, weight=1)
        self.rule_search = ctk.CTkEntry(toolbar, placeholder_text="Search rules")
        self.rule_search.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        self.rule_search.bind("<KeyRelease>", self._schedule_rule_search)
        self.rule_type_filter = ctk.CTkOptionMenu(
            toolbar,
            values=["All log types", *_LOG_TYPES],
            command=lambda _value: self._refresh_rules(reload_rules=False),
            width=135,
        )
        self.rule_type_filter.set("All log types")
        self.rule_type_filter.grid(row=0, column=1, padx=4)
        self.rule_severity_filter = ctk.CTkOptionMenu(
            toolbar,
            values=["All severities", *_SEVERITIES],
            command=lambda _value: self._refresh_rules(reload_rules=False),
            width=145,
        )
        self.rule_severity_filter.set("All severities")
        self.rule_severity_filter.grid(row=0, column=2, padx=4)
        ctk.CTkButton(toolbar, text="Add Rule", command=self._add_rule).grid(
            row=0, column=3, padx=4
        )
        ctk.CTkButton(toolbar, text="Export Rules", command=self._export_rules).grid(
            row=0, column=4, padx=4
        )
        ctk.CTkButton(toolbar, text="Import Rules", command=self._import_rules).grid(
            row=0, column=5, padx=4
        )
        self.rules_list = ctk.CTkScrollableFrame(self.rules_tab)
        self.rules_list.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="nsew")
        rule_footer = ctk.CTkFrame(self.rules_tab, fg_color="transparent")
        rule_footer.grid(row=2, column=0, padx=8, pady=(0, 8), sticky="ew")
        self.rule_status = ctk.CTkLabel(rule_footer, text="", anchor="w")
        self.rule_status.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(
            rule_footer,
            text="Scroll Up",
            width=90,
            command=lambda: self._scroll_rules(-3),
        ).pack(side="right", padx=(4, 0))
        ctk.CTkButton(
            rule_footer,
            text="Scroll Down",
            width=90,
            command=lambda: self._scroll_rules(3),
        ).pack(side="right", padx=4)

    def _build_quests_tab(self) -> None:
        self.quests_tab.grid_columnconfigure(0, weight=1)
        quest_frame = ctk.CTkFrame(self.quests_tab)
        quest_frame.grid(row=0, column=0, padx=30, pady=30, sticky="new")
        quest_frame.grid_columnconfigure(0, weight=1)
        ordered_quests = sorted(BUILT_IN_QUESTS, key=lambda quest: quest.difficulty)
        self.quest_by_title = {quest.title: quest for quest in ordered_quests}
        self.quest_selector = ctk.CTkOptionMenu(
            quest_frame,
            values=list(self.quest_by_title),
            command=self._quest_selected,
            width=300,
        )
        self.quest_selector.grid(row=0, column=0, padx=20, pady=(20, 12), sticky="w")
        self.quest_prompt = ctk.CTkLabel(
            quest_frame,
            text="Select a quest to begin.",
            wraplength=800,
            justify="left",
            anchor="w",
        )
        self.quest_prompt.grid(row=1, column=0, padx=20, pady=12, sticky="ew")
        ctk.CTkLabel(quest_frame, text="Your answer:").grid(
            row=2, column=0, padx=20, pady=(12, 4), sticky="w"
        )
        self.quest_answer = ctk.CTkEntry(
            quest_frame, placeholder_text="Type your answer"
        )
        self.quest_answer.grid(row=3, column=0, padx=20, pady=4, sticky="ew")
        self.quest_answer_format = ctk.CTkLabel(
            quest_frame, text="", wraplength=800, justify="left", anchor="w"
        )
        self.quest_answer_format.grid(row=4, column=0, padx=20, pady=(2, 4), sticky="ew")
        self.check_answer_button = ctk.CTkButton(
            quest_frame, text="Check Answer", command=self._check_answer
        )
        self.check_answer_button.grid(row=5, column=0, padx=20, pady=12, sticky="w")
        self.quest_feedback = ctk.CTkLabel(
            quest_frame, text="", wraplength=800, justify="left", anchor="w"
        )
        self.quest_feedback.grid(row=6, column=0, padx=20, pady=8, sticky="ew")
        self.quest_debrief = ctk.CTkLabel(
            quest_frame, text="", wraplength=800, justify="left", anchor="w"
        )
        self.quest_debrief.grid(row=7, column=0, padx=20, pady=8, sticky="ew")
        quest_frame.bind("<Configure>", self._update_quest_feedback_wraplength)
        self.quest_progress = ctk.CTkProgressBar(quest_frame, width=300)
        self.quest_progress.grid(row=8, column=0, padx=20, pady=(12, 4), sticky="ew")
        self.quest_progress_label = ctk.CTkLabel(quest_frame, text="")
        self.quest_progress_label.grid(row=9, column=0, padx=20, pady=(4, 20), sticky="w")

    def _build_analytics_tab(self) -> None:
        self.analytics_tab.grid_columnconfigure(0, weight=1)
        self.analytics_tab.grid_rowconfigure(1, weight=1)
        counters = ctk.CTkFrame(self.analytics_tab, fg_color="transparent")
        counters.grid(row=0, column=0, padx=8, pady=8, sticky="ew")
        for column in range(3):
            counters.grid_columnconfigure(column, weight=1)
        self.event_count_label = ctk.CTkLabel(counters, text="Events: 0")
        self.event_count_label.grid(row=0, column=0, padx=8)
        self.match_count_label = ctk.CTkLabel(counters, text="Rule matches: 0")
        self.match_count_label.grid(row=0, column=1, padx=8)
        self.source_count_label = ctk.CTkLabel(counters, text="Source IPs: 0")
        self.source_count_label.grid(row=0, column=2, padx=8)

        self.chart_frame = ctk.CTkFrame(self.analytics_tab)
        self.chart_frame.grid(row=1, column=0, padx=8, sticky="nsew")
        self.chart_frame.grid_columnconfigure(0, weight=1)
        self.chart_frame.grid_rowconfigure(0, weight=1)

        export_bar = ctk.CTkFrame(self.analytics_tab, fg_color="transparent")
        export_bar.grid(row=2, column=0, padx=8, pady=8, sticky="ew")
        ctk.CTkButton(
            export_bar,
            text="Save Investigation",
            command=self._save_investigation,
            width=160,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            export_bar,
            text="Save matches (CSV)",
            command=self._export_csv,
            width=170,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            export_bar,
            text="Save data report (JSON)",
            command=self._export_json,
            width=195,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            export_bar,
            text="Save readable report (Markdown)",
            command=self._export_markdown,
            width=235,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            export_bar,
            text="Save report (PDF)",
            command=self._export_pdf,
            width=150,
        ).pack(side="left", padx=4)
        self.report_status = ctk.CTkLabel(export_bar, text="", anchor="w")
        self.report_status.pack(side="left", padx=12, fill="x", expand=True)
        ctk.CTkLabel(
            self.analytics_tab,
            text=(
                "CSV: open matching events in a spreadsheet  |  "
                "JSON: structured report data  |  "
                "Markdown: editable text report  |  PDF: printable report"
            ),
            anchor="w",
            text_color="#9ca3af" if self.dark_mode else "#6b7280",
        ).grid(row=3, column=0, padx=12, pady=(0, 8), sticky="ew")

    def _build_saved_investigations_tab(self) -> None:
        self.investigations_tab.grid_columnconfigure(0, weight=1)
        self.investigations_tab.grid_rowconfigure(1, weight=1)
        toolbar = ctk.CTkFrame(self.investigations_tab, fg_color="transparent")
        toolbar.grid(row=0, column=0, padx=8, pady=8, sticky="ew")
        ctk.CTkLabel(
            toolbar,
            text="Select a saved investigation to view its summary.",
            anchor="w",
        ).pack(side="left", fill="x", expand=True)
        ctk.CTkButton(
            toolbar, text="Refresh List", command=self._refresh_investigations
        ).pack(side="right", padx=4)

        self.investigations_list = ctk.CTkScrollableFrame(self.investigations_tab)
        self.investigations_list.grid(
            row=1, column=0, padx=8, pady=(0, 8), sticky="nsew"
        )
        self.investigations_list.grid_columnconfigure(0, weight=1)
        details_frame = ctk.CTkFrame(self.investigations_tab)
        details_frame.grid(row=2, column=0, padx=8, pady=(0, 8), sticky="ew")
        self.investigation_details = ctk.CTkLabel(
            details_frame,
            text="No saved investigations yet.",
            justify="left",
            anchor="w",
            wraplength=1050,
        )
        self.investigation_details.pack(fill="x", padx=12, pady=12)
        self.open_investigation_button = ctk.CTkButton(
            details_frame,
            text="Open Investigation in Logs",
            command=self._open_selected_investigation,
            state="disabled",
        )
        self.open_investigation_button.pack(anchor="w", padx=12, pady=(0, 12))
        self.delete_investigation_button = ctk.CTkButton(
            details_frame,
            text="Delete Investigation",
            command=self._delete_selected_investigation,
            fg_color="#b91c1c",
            hover_color="#991b1b",
            state="disabled",
        )
        self.delete_investigation_button.pack(anchor="w", padx=12, pady=(0, 12))
        self._selected_investigation: Optional[Investigation] = None

    def _toggle_theme(self) -> None:
        self.dark_mode = not self.dark_mode
        theme = "dark" if self.dark_mode else "light"
        ctk.set_appearance_mode(theme)
        db.set_setting("theme", theme)
        self._update_theme_button()
        self._refresh_logs()
        self._refresh_analytics()

    def _update_theme_button(self) -> None:
        next_mode = "Light" if self.dark_mode else "Dark"
        self.theme_button.configure(text=f"Switch to {next_mode} Mode")

    def _text_scale_text(self) -> str:
        return f"Text: {round(self.text_scale * 100)}%"

    def _adjust_text_scale(self, amount: float) -> None:
        new_scale = _normalize_text_scale(self.text_scale + amount)
        if new_scale == self.text_scale:
            return
        self.text_scale = new_scale
        ctk.set_widget_scaling(self.text_scale)
        db.set_setting("text_scale", f"{self.text_scale:.1f}")
        self.text_scale_label.configure(text=self._text_scale_text())
        self._refresh_analytics()

    def _import_log(self) -> None:
        filepath = filedialog.askopenfilename(
            parent=self,
            title="Import Log File",
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")],
        )
        if not filepath:
            return
        lines = load_log_file(filepath)
        if not lines:
            messagebox.showerror(
                "Import Failed",
                "The selected file is empty, unavailable, or not a supported text log.",
                parent=self,
            )
            return
        log_type, events = _parse_log_lines(lines)
        if not events:
            messagebox.showwarning(
                "Unsupported Log Format",
                "No valid auth.log, nginx access log, or UFW entries were found.",
                parent=self,
            )
            return
        imported_truth = derive_imported_quest_data(events)
        self._set_log_data(
            events, lines, Path(filepath).name, log_type, imported_truth
        )

    def _generate_scenario(self) -> None:
        label = self.scenario_menu.get()
        scenario = _SCENARIOS_BY_LABEL[label]
        lines, metadata = generator.generate_logs(scenario)
        parsers = {
            "ssh_bruteforce": parse_auth_log,
            "port_scan": parse_ufw_log,
            "web_attack": parse_nginx_log,
            "sudo_activity": parse_auth_log,
            "cron_errors": parse_auth_log,
        }
        events = parsers[scenario](lines)
        if not events:
            messagebox.showerror(
                "Scenario Error", "The generated scenario contained no valid log entries.", parent=self
            )
            return
        self._set_log_data(events, lines, f"Generated: {label}", events[0].log_type, metadata)

    def _set_log_data(
        self,
        events: List[LogEvent],
        lines: List[str],
        source_name: str,
        log_type: str,
        ground_truth: Dict[str, object],
    ) -> None:
        self.events = events
        self.raw_lines = lines
        self.source_name = source_name
        self.ground_truth = ground_truth
        self.current_scenario = ground_truth.get("scenario")
        self._log_page_index = 0
        self._event_line_numbers = _event_source_line_numbers(events, lines)
        if self._log_search_after_id is not None:
            self.after_cancel(self._log_search_after_id)
            self._log_search_after_id = None
        self.log_search.delete(0, "end")
        self._run_rules()
        self.tabs.set("Logs")
        self.log_status.configure(
            text=(
                f"Loaded {len(events)} {log_type} events from {source_name} | "
                f"{len(self.matches)} rule matches."
            )
        )
        self._refresh_quest_view()

    def _run_rules(self) -> None:
        self.matches = apply_rules(self.events, self._rules_cache)
        self.stats = compute_log_stats(self.events, self.matches)
        notifier.notify_critical_matches(self.matches)
        self._refresh_logs()
        self._refresh_analytics()

    def _refresh_logs(self) -> None:
        if not hasattr(self, "log_text"):
            return
        search = self.log_search.get().strip().casefold()
        match_severities = _match_severities(self.matches)
        if search:
            visible_indices = [
                index
                for index, event in enumerate(self.events)
                if search in event.raw_line.casefold()
            ]
            visible_count = len(visible_indices)
        else:
            visible_indices = None
            visible_count = len(self.events)
        page_start, page_end, page_count, self._log_page_index = _log_page_bounds(
            visible_count, self._log_page_index
        )
        page_indices = (
            visible_indices[page_start:page_end]
            if visible_indices is not None
            else range(page_start, page_end)
        )
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        text_widget = self.log_text._textbox
        for severity, (background, foreground) in _severity_tag_styles(
            self.dark_mode
        ).items():
            text_widget.tag_configure(
                f"match_{severity}", background=background, foreground=foreground
            )
        for event_index in page_indices:
            event = self.events[event_index]
            line_number = self._event_line_numbers.get(id(event), "?")
            prefix = (
                f"Line {line_number}  "
                f"{event.timestamp.isoformat(sep=' ') if event.timestamp else 'Unknown time'}  "
                f"[{event.log_type}]  {event.source_ip or '-'}  "
            )
            text_start = self.log_text.index("end-1c")
            self.log_text.insert("end", prefix + event.raw_line + "\n")
            severity = match_severities.get(id(event))
            if severity is not None:
                end = self.log_text.index("end-1c")
                text_widget.tag_add(f"match_{severity}", text_start, end)
        self.log_text.configure(state="disabled")

        if not self.events:
            status = "No log data loaded"
        else:
            status = (
                f"Showing {page_start + 1 if visible_count else 0}-{page_end} of "
                f"{visible_count} matching events ({len(self.events)} total) | "
                f"{len(self.matches)} rule matches | {self.source_name}"
            )
        self.log_status.configure(text=status)
        self.log_page_label.configure(text=f"Page {self._log_page_index + 1} of {page_count}")
        self.previous_log_page_button.configure(
            state="normal" if self._log_page_index > 0 else "disabled"
        )
        self.next_log_page_button.configure(
            state="normal" if self._log_page_index + 1 < page_count else "disabled"
        )

    def _schedule_log_search(self, _event=None) -> None:
        if self._log_search_after_id is not None:
            self.after_cancel(self._log_search_after_id)
        self._log_search_after_id = self.after(
            _LOG_SEARCH_DELAY_MS, self._apply_log_search
        )

    def _apply_log_search(self) -> None:
        self._log_search_after_id = None
        self._log_page_index = 0
        self._refresh_logs()

    def _change_log_page(self, amount: int) -> None:
        self._log_page_index += amount
        self._refresh_logs()

    def _scroll_log_text(self, units: int) -> str:
        self.log_text._textbox.yview_scroll(units, "units")
        return "break"

    def _schedule_rule_search(self, _event=None) -> None:
        if self._rule_search_after_id is not None:
            self.after_cancel(self._rule_search_after_id)
        self._rule_search_after_id = self.after(180, self._apply_rule_search)

    def _apply_rule_search(self) -> None:
        self._rule_search_after_id = None
        self._refresh_rules(reload_rules=False)

    def _scroll_rules(self, units: int) -> None:
        self.rules_list._parent_canvas.yview_scroll(units, "units")

    def _refresh_rules(self, reload_rules: bool = True) -> None:
        if not hasattr(self, "rules_list"):
            return
        if reload_rules:
            if self._rule_search_after_id is not None:
                self.after_cancel(self._rule_search_after_id)
                self._rule_search_after_id = None
            self._rules_cache = repository.get_rules()
        log_type = self.rule_type_filter.get()
        severity = self.rule_severity_filter.get()
        rules = _filter_rules(
            self._rules_cache,
            search=self.rule_search.get().strip(),
            log_type=None if log_type == "All log types" else log_type,
            severity=None if severity == "All severities" else severity,
        )
        for child in self.rules_list.winfo_children():
            child.destroy()
        for rule in rules:
            row = ctk.CTkFrame(self.rules_list)
            row.pack(fill="x", padx=4, pady=4)
            row.grid_columnconfigure(0, weight=1)
            description = rule.description or "No description"
            ctk.CTkLabel(
                row,
                text=(
                    f"{rule.name}  |  {rule.log_type}  |  {rule.severity}\n"
                    f"Pattern: {rule.pattern}\n{description}"
                ),
                justify="left",
                anchor="w",
            ).grid(row=0, column=0, padx=10, pady=8, sticky="ew")
            ctk.CTkButton(
                row,
                text="Edit",
                width=70,
                command=lambda selected=rule: self._edit_rule(selected),
            ).grid(row=0, column=1, padx=4)
            ctk.CTkButton(
                row,
                text="Delete",
                width=70,
                fg_color="#b91c1c",
                hover_color="#991b1b",
                command=lambda selected=rule: self._delete_rule(selected),
            ).grid(row=0, column=2, padx=(4, 10))
        self.rule_status.configure(text=f"{len(rules)} rule(s)")

    def _add_rule(self) -> None:
        self._open_rule_dialog()

    def _edit_rule(self, rule: DetectionRule) -> None:
        self._open_rule_dialog(rule)

    def _open_rule_dialog(self, rule: Optional[DetectionRule] = None) -> None:
        dialog = ctk.CTkToplevel(self)
        dialog.title("Edit Detection Rule" if rule else "Add Detection Rule")
        dialog.geometry("560x490")
        dialog.transient(self)
        dialog.grab_set()
        dialog.grid_columnconfigure(1, weight=1)

        name_var = ctk.StringVar(value=rule.name if rule else "")
        type_var = ctk.StringVar(value=rule.log_type if rule else "auth")
        pattern_var = ctk.StringVar(value=rule.pattern if rule else "")
        severity_var = ctk.StringVar(value=rule.severity if rule else "medium")
        description_var = ctk.StringVar(
            value=(rule.description or "") if rule else ""
        )

        def add_field(row: int, label: str, widget) -> None:
            ctk.CTkLabel(dialog, text=label).grid(
                row=row, column=0, padx=16, pady=10, sticky="w"
            )
            widget.grid(row=row, column=1, padx=16, pady=10, sticky="ew")

        add_field(0, "Name", ctk.CTkEntry(dialog, textvariable=name_var))
        add_field(
            1,
            "Log type",
            ctk.CTkOptionMenu(dialog, variable=type_var, values=list(_LOG_TYPES)),
        )
        add_field(2, "Regex pattern", ctk.CTkEntry(dialog, textvariable=pattern_var))
        validation_label = ctk.CTkLabel(dialog, text="Valid regular expression", anchor="w")
        validation_label.grid(row=3, column=1, padx=16, sticky="ew")
        add_field(
            4,
            "Severity",
            ctk.CTkOptionMenu(dialog, variable=severity_var, values=list(_SEVERITIES)),
        )
        add_field(
            5,
            "Description",
            ctk.CTkEntry(dialog, textvariable=description_var),
        )

        def validate_pattern(*_args) -> bool:
            try:
                re.compile(pattern_var.get())
            except re.error as error:
                validation_label.configure(
                    text=f"Invalid regular expression: {error}", text_color="#dc2626"
                )
                return False
            validation_label.configure(
                text="Valid regular expression", text_color="#16a34a"
            )
            return True

        pattern_var.trace_add("write", validate_pattern)
        validate_pattern()

        def save_rule() -> None:
            if not validate_pattern():
                return
            try:
                validated_rule = DetectionRule(
                    name=name_var.get(),
                    log_type=type_var.get(),
                    pattern=pattern_var.get(),
                    severity=severity_var.get(),
                    description=description_var.get().strip() or None,
                    id=rule.id if rule else None,
                )
            except ValidationError as error:
                messagebox.showerror("Invalid Detection Rule", str(error), parent=dialog)
                return

            if rule:
                saved = repository.update_rule(rule.id, validated_rule)
            else:
                saved = repository.add_rule(validated_rule) is not None
            if not saved:
                messagebox.showerror(
                    "Save Failed", "The detection rule could not be saved.", parent=dialog
                )
                return
            dialog.destroy()
            self._refresh_rules()
            self._run_rules()

        ctk.CTkButton(dialog, text="Save Rule", command=save_rule).grid(
            row=6, column=1, padx=16, pady=20, sticky="e"
        )

    def _delete_rule(self, rule: DetectionRule) -> None:
        confirmed = messagebox.askyesno(
            "Delete Detection Rule",
            f"Delete the rule '{rule.name}'?",
            parent=self,
        )
        if not confirmed:
            return
        if not repository.delete_rule(rule.id):
            messagebox.showerror(
                "Delete Failed", "The detection rule could not be deleted.", parent=self
            )
            return
        self._refresh_rules()
        self._run_rules()

    def _export_rules(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Export Detection Rules",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
        )
        if not filepath:
            return
        message = exporter.export_rules_json(repository.get_rules(), filepath)
        self._show_export_result(message)

    def _import_rules(self) -> None:
        filepath = filedialog.askopenfilename(
            parent=self,
            title="Import Detection Rules",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not filepath:
            return
        rules, message = exporter.import_rules_json(filepath)
        if not rules:
            self._show_export_result(message)
            return
        imported = 0
        for rule in rules:
            if repository.add_rule(rule) is not None:
                imported += 1
        self._refresh_rules()
        self._run_rules()
        self._show_export_result(f"Imported {imported} of {len(rules)} rule(s). {message}")

    def _quest_selected(self, _selection: str) -> None:
        self.quest_answer.delete(0, "end")
        self._refresh_quest_view()

    def _selected_quest(self):
        return self.quest_by_title.get(self.quest_selector.get())

    def _update_quest_feedback_wraplength(self, event) -> None:
        wraplength = max(1, event.width - 48)
        self.quest_feedback.configure(wraplength=wraplength)
        self.quest_debrief.configure(wraplength=wraplength)

    def _refresh_quest_view(self) -> None:
        if not hasattr(self, "quest_selector"):
            return
        quest = self._selected_quest()
        if quest is None:
            return
        self.quest_prompt.configure(
            text=f"{quest_difficulty_label(quest)}\n{quest.question}"
        )
        self.quest_debrief.configure(text="")
        self.quest_answer_format.configure(
            text=f"Expected format: {expected_answer_format(quest)}",
            text_color="#9ca3af" if self.dark_mode else "#6b7280",
        )
        available = quest_is_available(quest, getattr(self, "ground_truth", {}))
        progress_by_id = {
            item.id: repository.get_quest_progress(item.id) for item in BUILT_IN_QUESTS
        }
        progress = progress_by_id.get(quest.id)
        completed = bool(progress and progress.completed)
        attempts = progress.attempts if progress and not completed else 0
        was_disabled = self.quest_answer.cget("state") == "disabled"
        if not available:
            self.quest_answer.configure(state="normal")
            if was_disabled:
                self.quest_answer.delete(0, "end")
            self.check_answer_button.configure(state="disabled")
            self.quest_feedback.configure(
                text=(
                    f"Generate the {_SCENARIO_LABELS[quest.scenario]} scenario, or import a log "
                    "containing evidence for this quest."
                ),
                text_color="#9ca3af" if self.dark_mode else "#6b7280",
            )
        elif completed:
            self.quest_answer.configure(state="normal")
            self.check_answer_button.configure(state="normal")
            self.quest_feedback.configure(
                text="This quest is completed. You can try it again.",
                text_color="#16a34a",
            )
        else:
            self.quest_answer.configure(state="normal")
            if was_disabled:
                self.quest_answer.delete(0, "end")
            self.check_answer_button.configure(state="normal")
            self.quest_feedback.configure(
                text=(
                    "Imported log: answer using the evidence found in this file."
                    if self.current_scenario is None
                    else "Review the loaded logs and submit your answer."
                ),
                text_color=("#9ca3af" if self.dark_mode else "#6b7280"),
            )
        progress_value, completed_count, quest_count = _quest_completion_summary(
            [bool(item and item.completed) for item in progress_by_id.values()]
        )
        self.quest_progress.set(progress_value)
        status = "Completed" if completed else "Not completed"
        self.quest_progress_label.configure(
            text=(
                f"Overall quest progress: {completed_count}/{quest_count} completed "
                f"| Selected quest: {status} | Attempts: {attempts}"
            )
        )

    def _check_answer(self) -> None:
        quest = self._selected_quest()
        if quest is None or not quest_is_available(
            quest, getattr(self, "ground_truth", {})
        ):
            return
        answer = self.quest_answer.get().strip()
        is_correct, feedback = check_quest_answer(quest, answer, self.ground_truth)
        repository.record_quest_attempt(quest.id, is_correct, answer)
        self._refresh_quest_view()
        self.quest_feedback.configure(
            text=feedback,
            text_color="#16a34a" if is_correct else ("#fca5a5" if self.dark_mode else "#b91c1c"),
        )
        self.quest_debrief.configure(
            text=build_quest_debrief(quest, self.ground_truth, self.raw_lines)
        )

    def _refresh_analytics(self) -> None:
        if not hasattr(self, "chart_frame"):
            return
        self.event_count_label.configure(text=f"Events: {len(self.events)}")
        self.match_count_label.configure(text=f"Rule matches: {len(self.matches)}")
        source_ip_count = len({event.source_ip for event in self.events if event.source_ip})
        self.source_count_label.configure(text=f"Source IPs: {source_ip_count}")
        if self._chart_canvas is not None:
            self._chart_canvas.get_tk_widget().destroy()
        figure = create_stats_figure(
            self.stats, dark_mode=self.dark_mode, font_scale=self.text_scale
        )
        self._chart_canvas = FigureCanvasTkAgg(figure, master=self.chart_frame)
        self._chart_canvas.draw()
        self._chart_canvas.get_tk_widget().grid(row=0, column=0, sticky="nsew")

    def _refresh_investigations(self, selected_id: Optional[int] = None) -> None:
        if not hasattr(self, "investigations_list"):
            return
        for child in self.investigations_list.winfo_children():
            child.destroy()

        investigations = repository.get_investigations()
        if not investigations:
            ctk.CTkLabel(
                self.investigations_list,
                text=(
                    "No saved investigations yet. Use Save Investigation in "
                    "Analytics & Report to create one."
                ),
                anchor="w",
            ).grid(row=0, column=0, padx=8, pady=8, sticky="ew")
            self.investigation_details.configure(
                text="Saved investigation summaries will appear here."
            )
            self._selected_investigation = None
            self.open_investigation_button.configure(state="disabled")
            self.delete_investigation_button.configure(state="disabled")
            return

        selected = next(
            (item for item in investigations if item.id == selected_id),
            investigations[0],
        )
        for row, investigation in enumerate(investigations):
            ctk.CTkButton(
                self.investigations_list,
                text=_investigation_list_label(investigation),
                anchor="w",
                command=lambda item=investigation: self._show_investigation(item),
            ).grid(row=row, column=0, padx=6, pady=3, sticky="ew")
        self._show_investigation(selected)

    def _show_investigation(self, investigation: Investigation) -> None:
        self._selected_investigation = investigation
        self.investigation_details.configure(
            text=_investigation_details_text(investigation)
        )
        has_saved_events, _matches = _restore_report_events(investigation.report_data)
        self.open_investigation_button.configure(
            state="normal" if has_saved_events else "disabled"
        )
        self.delete_investigation_button.configure(state="normal")

    def _delete_selected_investigation(self) -> None:
        investigation = self._selected_investigation
        if investigation is None or investigation.id is None:
            return
        confirmed = messagebox.askyesno(
            "Delete Investigation",
            f"Delete saved investigation '{investigation.title}'? This cannot be undone.",
            parent=self,
        )
        if not confirmed:
            return
        if not repository.delete_investigation(investigation.id):
            messagebox.showerror(
                "Delete Failed",
                "The saved investigation could not be deleted.",
                parent=self,
            )
            return
        self._refresh_investigations()

    def _open_selected_investigation(self) -> None:
        investigation = self._selected_investigation
        if investigation is None:
            return
        events, matches = _restore_report_events(investigation.report_data)
        if not events:
            messagebox.showwarning(
                "Saved Report Unavailable",
                "This saved investigation contains only a summary and cannot be reopened as log events.",
                parent=self,
            )
            return
        self.events = events
        self.matches = matches
        self.raw_lines = [event.raw_line for event in events]
        self.source_name = investigation.source_name
        self.ground_truth = {}
        self.current_scenario = None
        self._log_page_index = 0
        self._event_line_numbers = _event_source_line_numbers(self.events, self.raw_lines)
        if self._log_search_after_id is not None:
            self.after_cancel(self._log_search_after_id)
            self._log_search_after_id = None
        self.log_search.delete(0, "end")
        self.stats = compute_log_stats(self.events, self.matches)
        self._refresh_logs()
        self._refresh_analytics()
        self.tabs.set("Logs")
        self.log_status.configure(
            text=(
                f"Opened saved investigation: {investigation.title} | "
                f"{len(events)} events | {len(matches)} saved rule matches."
            )
        )
        self._refresh_quest_view()

    def _report_data(self) -> Dict[str, object]:
        timeline = self.stats.get("timeline_buckets", {})
        timeline_notes = [
            {"timestamp": timestamp, "note": f"{count} event(s)"}
            for timestamp, count in timeline.items()
        ] if isinstance(timeline, dict) else []
        return {
            "title": f"Investigation: {self.source_name}",
            "source_name": self.source_name,
            "summary": (
                f"Analyzed {len(self.events)} log event(s) and found "
                f"{len(self.matches)} rule match(es)."
            ),
            "events_count": len(self.events),
            "events": self.events,
            "findings_count": len(self.matches),
            "counts_by_log_type": self.stats.get("counts_by_log_type", {}),
            "top_source_ips": self.stats.get("top_source_ips", {}),
            "matched_rules": self.matches,
            "timeline_notes": timeline_notes,
        }

    def _save_investigation(self) -> None:
        if not self.events:
            messagebox.showwarning(
                "No Investigation Data",
                "Load or generate logs before saving an investigation.",
                parent=self,
            )
            return
        title_dialog = ctk.CTkInputDialog(
            text="Enter a title for this investigation:", title="Save Investigation"
        )
        title = title_dialog.get_input()
        if title is None:
            return
        title = title.strip()
        if not title:
            messagebox.showerror(
                "Invalid Title", "Investigation title cannot be empty.", parent=self
            )
            return
        report_data = self._report_data()
        saved_id = repository.save_investigation(
            title,
            self.source_name,
            len(self.matches),
            report_data["summary"],
            report_data=report_data,
        )
        if saved_id is None:
            messagebox.showerror(
                "Save Failed", "The investigation could not be saved.", parent=self
            )
            return
        self._refresh_investigations(selected_id=saved_id)
        self.report_status.configure(
            text="Saved. Open the Saved Investigations tab to view it."
        )

    def _export_csv(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Save Matched Events as a Spreadsheet (CSV)",
            defaultextension=".csv",
            filetypes=[("CSV spreadsheet", "*.csv")],
        )
        if filepath:
            self._show_export_result(exporter.export_matches_csv(self.matches, filepath))

    def _export_json(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Save Structured Investigation Report (JSON)",
            defaultextension=".json",
            filetypes=[("JSON data file", "*.json")],
        )
        if filepath:
            self._show_export_result(exporter.export_report_json(self._report_data(), filepath))

    def _export_markdown(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Save Readable Investigation Report (Markdown)",
            defaultextension=".md",
            filetypes=[("Markdown text report", "*.md")],
        )
        if filepath:
            self._show_export_result(
                exporter.export_report_markdown(self._report_data(), filepath)
            )

    def _export_pdf(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Save Printable Investigation Report (PDF)",
            defaultextension=".pdf",
            filetypes=[("PDF report", "*.pdf")],
        )
        if filepath:
            self._show_export_result(exporter.export_report_pdf(self._report_data(), filepath))

    def _show_export_result(self, message: str) -> None:
        self.report_status.configure(text=message)
        if message.startswith("Could not"):
            messagebox.showerror("Export or Import Failed", message, parent=self)


def run_app() -> None:
    """Create and run the desktop application."""
    app = LogHuntApp()
    app.mainloop()