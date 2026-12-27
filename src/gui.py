"""CustomTkinter desktop interface for LogHunt Lab."""

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from tkinter import filedialog, messagebox

from src import db, exporter, generator, notifier, repository
from src.charts import create_stats_figure
from src.models import DetectionRule, ValidationError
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
from src.quests import BUILT_IN_QUESTS, check_quest_answer


_SCENARIO_LABELS = {
    "ssh_bruteforce": "SSH Brute Force",
    "port_scan": "Port Scan",
    "web_attack": "Web Attack",
}
_SCENARIOS_BY_LABEL = {label: scenario for scenario, label in _SCENARIO_LABELS.items()}
_LOG_TYPES = ("auth", "nginx", "ufw", "all")
_SEVERITIES = ("low", "medium", "high", "critical")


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


class LogHuntApp(ctk.CTk):
    """Main application window and UI actions."""

    def __init__(self) -> None:
        super().__init__()
        self.title("LogHunt Lab")
        self.geometry("1250x820")
        self.minsize(1000, 680)

        self.dark_mode = db.get_setting("theme", "dark") != "light"
        ctk.set_appearance_mode("dark" if self.dark_mode else "light")

        self.events: List[LogEvent] = []
        self.matches: List[RuleMatch] = []
        self.raw_lines: List[str] = []
        self.stats: Dict[str, object] = compute_log_stats([], [])
        self.source_name = "No log loaded"
        self.ground_truth: Dict[str, object] = {}
        self.current_scenario: Optional[str] = None
        self._chart_canvas: Optional[FigureCanvasTkAgg] = None

        if not db.init_db():
            messagebox.showwarning(
                "Database Unavailable",
                "The local database could not be initialized. Some settings and saved progress may be unavailable.",
                parent=self,
            )

        self._build_interface()
        self._refresh_rules()
        self._refresh_logs()
        self._refresh_analytics()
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
            width=145,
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

        self.tabs = ctk.CTkTabview(self)
        self.tabs.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.logs_tab = self.tabs.add("Logs")
        self.rules_tab = self.tabs.add("Detection Rules")
        self.quests_tab = self.tabs.add("Quests")
        self.analytics_tab = self.tabs.add("Analytics & Report")
        self._build_logs_tab()
        self._build_rules_tab()
        self._build_quests_tab()
        self._build_analytics_tab()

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
        self.log_search.bind("<KeyRelease>", lambda _event: self._refresh_logs())

        self.log_text = ctk.CTkTextbox(self.logs_tab, wrap="none")
        self.log_text.grid(row=1, column=0, padx=8, sticky="nsew")
        self.log_status = ctk.CTkLabel(
            self.logs_tab, text="No log data loaded", anchor="w"
        )
        self.log_status.grid(row=2, column=0, padx=8, pady=8, sticky="ew")

    def _build_rules_tab(self) -> None:
        self.rules_tab.grid_columnconfigure(0, weight=1)
        self.rules_tab.grid_rowconfigure(1, weight=1)
        toolbar = ctk.CTkFrame(self.rules_tab, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", padx=8, pady=8)
        toolbar.grid_columnconfigure(0, weight=1)
        self.rule_search = ctk.CTkEntry(toolbar, placeholder_text="Search rules")
        self.rule_search.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        self.rule_search.bind("<KeyRelease>", lambda _event: self._refresh_rules())
        self.rule_type_filter = ctk.CTkOptionMenu(
            toolbar,
            values=["All log types", *_LOG_TYPES],
            command=lambda _value: self._refresh_rules(),
            width=135,
        )
        self.rule_type_filter.set("All log types")
        self.rule_type_filter.grid(row=0, column=1, padx=4)
        self.rule_severity_filter = ctk.CTkOptionMenu(
            toolbar,
            values=["All severities", *_SEVERITIES],
            command=lambda _value: self._refresh_rules(),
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
        self.rule_status = ctk.CTkLabel(self.rules_tab, text="", anchor="w")
        self.rule_status.grid(row=2, column=0, padx=8, pady=(0, 8), sticky="ew")

    def _build_quests_tab(self) -> None:
        self.quests_tab.grid_columnconfigure(0, weight=1)
        quest_frame = ctk.CTkFrame(self.quests_tab)
        quest_frame.grid(row=0, column=0, padx=30, pady=30, sticky="new")
        quest_frame.grid_columnconfigure(0, weight=1)
        self.quest_by_title = {quest.title: quest for quest in BUILT_IN_QUESTS}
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
        self.check_answer_button = ctk.CTkButton(
            quest_frame, text="Check Answer", command=self._check_answer
        )
        self.check_answer_button.grid(row=4, column=0, padx=20, pady=12, sticky="w")
        self.quest_feedback = ctk.CTkLabel(
            quest_frame, text="", wraplength=800, justify="left", anchor="w"
        )
        self.quest_feedback.grid(row=5, column=0, padx=20, pady=8, sticky="ew")
        self.quest_progress = ctk.CTkProgressBar(quest_frame, width=300)
        self.quest_progress.grid(row=6, column=0, padx=20, pady=(12, 4), sticky="w")
        self.quest_progress_label = ctk.CTkLabel(quest_frame, text="")
        self.quest_progress_label.grid(row=7, column=0, padx=20, pady=(4, 20), sticky="w")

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
            export_bar, text="Save Investigation", command=self._save_investigation
        ).pack(side="left", padx=4)
        ctk.CTkButton(export_bar, text="Export CSV", command=self._export_csv).pack(
            side="left", padx=4
        )
        ctk.CTkButton(export_bar, text="Export JSON", command=self._export_json).pack(
            side="left", padx=4
        )
        ctk.CTkButton(
            export_bar, text="Export Markdown", command=self._export_markdown
        ).pack(side="left", padx=4)
        self.report_status = ctk.CTkLabel(export_bar, text="", anchor="w")
        self.report_status.pack(side="left", padx=12, fill="x", expand=True)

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
        self._set_log_data(events, lines, Path(filepath).name, log_type, {})

    def _generate_scenario(self) -> None:
        label = self.scenario_menu.get()
        scenario = _SCENARIOS_BY_LABEL[label]
        lines, metadata = generator.generate_logs(scenario)
        parsers = {
            "ssh_bruteforce": parse_auth_log,
            "port_scan": parse_ufw_log,
            "web_attack": parse_nginx_log,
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
        self.matches = apply_rules(self.events, repository.get_rules())
        self.stats = compute_log_stats(self.events, self.matches)
        notifier.notify_critical_matches(self.matches)
        self._refresh_logs()
        self._refresh_analytics()

    def _refresh_logs(self) -> None:
        if not hasattr(self, "log_text"):
            return
        search = self.log_search.get().strip().casefold()
        matched_event_ids = {id(match.event) for match in self.matches}
        visible_events = [
            event
            for event in self.events
            if not search or search in event.raw_line.casefold()
        ]
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        text_widget = self.log_text._textbox
        text_widget.tag_configure(
            "match",
            background="#7f1d1d" if self.dark_mode else "#fee2e2",
            foreground="#fff7ed" if self.dark_mode else "#7f1d1d",
        )
        for event in visible_events:
            prefix = f"{event.timestamp.isoformat(sep=' ') if event.timestamp else 'Unknown time'}  [{event.log_type}]  {event.source_ip or '-'}  "
            start = self.log_text.index("end-1c")
            self.log_text.insert("end", prefix + event.raw_line + "\n")
            if id(event) in matched_event_ids:
                end = self.log_text.index("end-1c")
                text_widget.tag_add("match", start, end)
        self.log_text.configure(state="disabled")

        if not self.events:
            status = "No log data loaded"
        else:
            status = (
                f"Showing {len(visible_events)} of {len(self.events)} events | "
                f"{len(self.matches)} rule matches | {self.source_name}"
            )
        self.log_status.configure(text=status)

    def _refresh_rules(self) -> None:
        if not hasattr(self, "rules_list"):
            return
        log_type = self.rule_type_filter.get()
        severity = self.rule_severity_filter.get()
        rules = repository.get_rules(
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
        self._refresh_quest_view()

    def _selected_quest(self):
        return self.quest_by_title.get(self.quest_selector.get())

    def _refresh_quest_view(self) -> None:
        if not hasattr(self, "quest_selector"):
            return
        quest = self._selected_quest()
        if quest is None:
            return
        self.quest_prompt.configure(text=quest.question)
        self.quest_feedback.configure(
            text=(
                f"Generate the {_SCENARIO_LABELS[quest.scenario]} scenario to load the evidence for this quest."
                if self.current_scenario != quest.scenario
                else "Review the loaded logs and submit your answer."
            )
        )
        progress = repository.get_quest_progress(quest.id)
        completed = bool(progress and progress.completed)
        attempts = progress.attempts if progress else 0
        self.quest_progress.set(1 if completed else 0)
        status = "Completed" if completed else "Not completed"
        self.quest_progress_label.configure(text=f"{status} | Attempts: {attempts}")

    def _check_answer(self) -> None:
        quest = self._selected_quest()
        if quest is None:
            return
        answer = self.quest_answer.get().strip()
        is_correct, feedback = check_quest_answer(quest, answer, self.ground_truth)
        repository.record_quest_attempt(quest.id, is_correct, answer)
        self.quest_feedback.configure(
            text=feedback,
            text_color="#16a34a" if is_correct else ("#fca5a5" if self.dark_mode else "#b91c1c"),
        )
        self._refresh_quest_view()
        self.quest_feedback.configure(
            text=feedback,
            text_color="#16a34a" if is_correct else ("#fca5a5" if self.dark_mode else "#b91c1c"),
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
        figure = create_stats_figure(self.stats, dark_mode=self.dark_mode)
        self._chart_canvas = FigureCanvasTkAgg(figure, master=self.chart_frame)
        self._chart_canvas.draw()
        self._chart_canvas.get_tk_widget().grid(row=0, column=0, sticky="nsew")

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
        saved_id = repository.save_investigation(
            title,
            self.source_name,
            len(self.matches),
            self._report_data()["summary"],
        )
        if saved_id is None:
            messagebox.showerror(
                "Save Failed", "The investigation could not be saved.", parent=self
            )
            return
        self.report_status.configure(text=f"Investigation saved with ID {saved_id}.")

    def _export_csv(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Export Rule Matches as CSV",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
        )
        if filepath:
            self._show_export_result(exporter.export_matches_csv(self.matches, filepath))

    def _export_json(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Export Investigation as JSON",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
        )
        if filepath:
            self._show_export_result(exporter.export_report_json(self._report_data(), filepath))

    def _export_markdown(self) -> None:
        filepath = filedialog.asksaveasfilename(
            parent=self,
            title="Export Investigation as Markdown",
            defaultextension=".md",
            filetypes=[("Markdown files", "*.md")],
        )
        if filepath:
            self._show_export_result(
                exporter.export_report_markdown(self._report_data(), filepath)
            )

    def _show_export_result(self, message: str) -> None:
        self.report_status.configure(text=message)
        if message.startswith("Could not"):
            messagebox.showerror("Export or Import Failed", message, parent=self)


def run_app() -> None:
    """Create and run the desktop application."""
    app = LogHuntApp()
    app.mainloop()