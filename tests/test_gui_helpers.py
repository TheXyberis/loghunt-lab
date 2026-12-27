from datetime import datetime, timezone

import src.gui as gui
from src.charts import SEVERITY_COLORS
from src.generator import generate_logs
from src.models import DetectionRule, Investigation, QuestProgress
from src.gui import (
    _filter_rules,
    _investigation_details_text,
    _investigation_list_label,
    _log_page_bounds,
    _match_severities,
    _normalize_text_scale,
    _parse_log_lines,
    _quest_completion_summary,
    _restore_report_events,
    _severity_tag_styles,
)
from src.parsers import LogEvent, RuleMatch, parse_auth_log


def test_log_format_detection_selects_supported_scenario_parser():
    scenarios = {
        "ssh_bruteforce": "auth",
        "port_scan": "ufw",
        "web_attack": "nginx",
        "sudo_activity": "auth",
        "cron_errors": "auth",
    }

    for scenario, expected_type in scenarios.items():
        lines, _metadata = generate_logs(scenario, seed=10)

        detected_type, events = _parse_log_lines(lines)

        assert detected_type == expected_type
        assert events
        assert all(event.log_type == expected_type for event in events)


def test_log_format_detection_rejects_unrecognized_input():
    assert _parse_log_lines(["not a supported log entry"]) == (None, [])


def test_new_generated_scenarios_are_available_in_the_gui():
    assert gui._SCENARIO_LABELS["sudo_activity"] == "Sudo Activity"
    assert gui._SCENARIO_LABELS["cron_errors"] == "Cron Errors"


def test_log_page_bounds_cover_large_logs_and_clamp_page_selection():
    assert _log_page_bounds(0, 0) == (0, 0, 1, 0)
    assert _log_page_bounds(1001, 0) == (0, 500, 3, 0)
    assert _log_page_bounds(1001, 1) == (500, 1000, 3, 1)
    assert _log_page_bounds(1001, 8) == (1000, 1001, 3, 2)


def test_generate_scenario_parses_every_scenario_from_the_menu():
    expected_types = {
        "ssh_bruteforce": "auth",
        "port_scan": "ufw",
        "web_attack": "nginx",
        "sudo_activity": "auth",
        "cron_errors": "auth",
    }

    for scenario, expected_type in expected_types.items():
        app = object.__new__(gui.LogHuntApp)
        app.scenario_menu = type("Menu", (), {"get": lambda _self: gui._SCENARIO_LABELS[scenario]})()
        saved = {}
        app._set_log_data = lambda events, lines, source, log_type, metadata: saved.update(
            events=events,
            lines=lines,
            source=source,
            log_type=log_type,
            metadata=metadata,
        )

        app._generate_scenario()

        assert saved["events"]
        assert saved["log_type"] == expected_type
        assert all(event.log_type == expected_type for event in saved["events"])
        assert saved["metadata"]["scenario"] == scenario


def test_quest_evidence_line_numbers_match_logs_with_skipped_rows():
    lines, _metadata = generate_logs("ssh_bruteforce", seed=11)
    source_lines = [*lines[:2], "malformed row", *lines[2:]]
    events = parse_auth_log(source_lines)

    line_numbers = gui._event_source_line_numbers(events, source_lines)

    assert line_numbers[id(events[0])] == 1
    assert line_numbers[id(events[1])] == 2
    assert line_numbers[id(events[2])] == 4


def test_answer_submission_shows_the_quest_debrief(monkeypatch):
    class FakeWidget:
        def __init__(self, value="", state="normal"):
            self.value = value
            self.options = {"state": state}

        def configure(self, **options):
            self.options.update(options)

        def cget(self, key):
            return self.options.get(key)

        def delete(self, _start, _end):
            self.value = ""

        def get(self):
            return self.value

        def set(self, value):
            self.value = value

    quest = next(
        quest for quest in gui.BUILT_IN_QUESTS if quest.id == "ssh-attacker-ip"
    )
    lines, ground_truth = generate_logs("ssh_bruteforce", seed=12)
    app = object.__new__(gui.LogHuntApp)
    app.quest_selector = FakeWidget(quest.title)
    app.quest_by_title = {quest.title: quest}
    app.quest_prompt = FakeWidget()
    app.quest_answer_format = FakeWidget()
    app.quest_answer = FakeWidget(ground_truth["attacker_ip"])
    app.check_answer_button = FakeWidget()
    app.quest_feedback = FakeWidget()
    app.quest_debrief = FakeWidget()
    app.quest_progress = FakeWidget()
    app.quest_progress_label = FakeWidget()
    app.current_scenario = quest.scenario
    app.ground_truth = ground_truth
    app.raw_lines = lines
    app.dark_mode = True

    monkeypatch.setattr(gui.repository, "get_quest_progress", lambda _quest_id: None)
    monkeypatch.setattr(gui.repository, "record_quest_attempt", lambda *_args: True)

    app._check_answer()

    assert app.quest_feedback.options["text"].startswith("Correct!")
    assert ground_truth["attacker_ip"] in app.quest_debrief.options["text"]
    assert "Evidence in source log" in app.quest_debrief.options["text"]
    assert "Line 1:" in app.quest_debrief.options["text"]


def test_text_scale_is_clamped_and_invalid_values_use_default():
    assert _normalize_text_scale("1.3") == 1.3
    assert _normalize_text_scale("0.1") == 0.8
    assert _normalize_text_scale("3") == 1.6
    assert _normalize_text_scale("invalid") == 1.0
    assert _normalize_text_scale("nan") == 1.0


def test_quest_completion_summary_reports_overall_progress():
    assert _quest_completion_summary([True, False, False, False, False, False]) == (
        1 / 6,
        1,
        6,
    )
    assert _quest_completion_summary([True, True, True, True, True, True]) == (
        1.0,
        6,
        6,
    )
    assert _quest_completion_summary([True, True, True]) == (1.0, 3, 3)
    assert _quest_completion_summary([]) == (0.0, 0, 0)


def test_quest_progress_starts_fresh_after_restart(tmp_path, monkeypatch):
    class FakeWidget:
        def __init__(self, value="", state="normal"):
            self.value = value
            self.options = {"state": state}

        def configure(self, **options):
            self.options.update(options)

        def cget(self, key):
            return self.options.get(key)

        def delete(self, _start, _end):
            self.value = ""

        def get(self):
            return self.value

        def set(self, value):
            self.value = value

    monkeypatch.setattr(gui.db, "DATABASE_PATH", tmp_path / "loghunt.db")
    assert gui.db.init_db() is True
    for quest in gui.BUILT_IN_QUESTS:
        assert gui.repository.record_quest_attempt(quest.id, True, "verified")

    # App startup clears prior completion so a new session starts at zero.
    assert gui.repository.reset_quest_progress() is True

    quest = gui.BUILT_IN_QUESTS[0]
    app = object.__new__(gui.LogHuntApp)
    app.quest_selector = FakeWidget(quest.title)
    app.quest_by_title = {quest.title: quest}
    app.quest_prompt = FakeWidget()
    app.quest_answer_format = FakeWidget()
    app.quest_answer = FakeWidget()
    app.check_answer_button = FakeWidget()
    app.quest_feedback = FakeWidget()
    app.quest_debrief = FakeWidget()
    app.quest_progress = FakeWidget()
    app.quest_progress_label = FakeWidget()
    app.current_scenario = quest.scenario
    app.ground_truth = {"scenario": quest.scenario, "attacker_ip": "203.0.113.42"}
    app.dark_mode = True

    app._refresh_quest_view()

    assert (
        f"Overall quest progress: 0/{len(gui.BUILT_IN_QUESTS)} completed"
        in app.quest_progress_label.options["text"]
    )
    assert "Selected quest: Not completed" in app.quest_progress_label.options["text"]
    assert app.quest_progress.get() == 0.0


def test_completed_quest_can_be_replayed_without_revealing_saved_answer(monkeypatch):
    class FakeWidget:
        def __init__(self, value="", state="normal"):
            self.value = value
            self.options = {"state": state}

        def configure(self, **options):
            self.options.update(options)

        def cget(self, key):
            return self.options.get(key)

        def delete(self, _start, _end):
            self.value = ""

        def get(self):
            return self.value

        def insert(self, _index, value):
            self.value = value

        def set(self, value):
            self.value = value

    quest = gui.BUILT_IN_QUESTS[0]
    saved_answer = "203.0.113.42"
    app = object.__new__(gui.LogHuntApp)
    app.quest_selector = FakeWidget(quest.title)
    app.quest_by_title = {quest.title: quest}
    app.quest_prompt = FakeWidget()
    app.quest_answer_format = FakeWidget()
    app.quest_answer = FakeWidget()
    app.check_answer_button = FakeWidget()
    app.quest_feedback = FakeWidget()
    app.quest_debrief = FakeWidget()
    app.quest_progress = FakeWidget()
    app.quest_progress_label = FakeWidget()
    app.current_scenario = quest.scenario
    app.ground_truth = {"scenario": quest.scenario, "attacker_ip": "203.0.113.42"}
    app.dark_mode = True

    def get_quest_progress(quest_id):
        if quest_id == quest.id:
            return QuestProgress(
                quest_id=quest.id,
                completed=True,
                best_answer=saved_answer,
            )
        return None

    monkeypatch.setattr(gui.repository, "get_quest_progress", get_quest_progress)

    app._refresh_quest_view()

    assert app.quest_answer.get() == ""
    assert app.quest_answer.cget("state") == "normal"
    assert app.check_answer_button.cget("state") == "normal"
    assert app.quest_feedback.options["text"] == (
        "This quest is completed. You can try it again."
    )
    assert saved_answer not in app.quest_feedback.options["text"]

    app.quest_answer.value = "retry answer"
    recorded_attempts = []
    monkeypatch.setattr(
        gui,
        "check_quest_answer",
        lambda _quest, answer, _ground_truth: (False, f"Tried: {answer}"),
    )
    monkeypatch.setattr(
        gui.repository,
        "record_quest_attempt",
        lambda *args: recorded_attempts.append(args) or True,
    )
    app.raw_lines = []

    app._check_answer()

    assert recorded_attempts == [(quest.id, False, "retry answer")]
    assert app.quest_feedback.options["text"] == "Tried: retry answer"


def test_rule_filter_searches_case_insensitively_and_applies_filters():
    rules = [
        DetectionRule(
            name="SSH Failed Login",
            log_type="auth",
            pattern="Failed password",
            severity="high",
            description="Watch for SSH failures",
        ),
        DetectionRule(
            name="Web Error",
            log_type="nginx",
            pattern="HTTP/500",
            severity="medium",
            description="Server error responses",
        ),
    ]

    assert _filter_rules(rules, "ssh", "auth", "high") == [rules[0]]
    assert _filter_rules(rules, "WATCH") == [rules[0]]
    assert _filter_rules(rules, "HTTP", "nginx", "medium") == [rules[1]]
    assert _filter_rules(rules, "ssh", "nginx", "high") == []


def test_log_match_severity_uses_highest_rule_severity_per_event():
    event = LogEvent(datetime.now(timezone.utc), "auth", "198.51.100.1", "low", "line")
    other_event = LogEvent(
        datetime.now(timezone.utc), "auth", "198.51.100.2", "low", "other line"
    )

    severities = _match_severities(
        [
            RuleMatch(event, "Low rule", "low"),
            RuleMatch(event, "Critical rule", "critical"),
            RuleMatch(event, "Medium rule", "medium"),
            RuleMatch(other_event, "High rule", "high"),
        ]
    )

    assert severities == {id(event): "critical", id(other_event): "high"}


def test_log_match_styles_use_distinct_chart_colors_in_both_themes():
    for dark_mode in (True, False):
        styles = _severity_tag_styles(dark_mode)
        backgrounds = [background for background, _foreground in styles.values()]
        theme = "dark" if dark_mode else "light"

        assert set(styles) == {"low", "medium", "high", "critical"}
        assert backgrounds == list(SEVERITY_COLORS[theme].values())


def test_tab_colors_have_readable_text_in_both_themes():
    def contrast_ratio(foreground, background):
        foreground_luminance = gui._relative_luminance(foreground)
        background_luminance = gui._relative_luminance(background)
        lighter, darker = sorted((foreground_luminance, background_luminance), reverse=True)
        return (lighter + 0.05) / (darker + 0.05)

    assert gui._UI_COLORS["panel"][0] == "#ffffff"
    theme_colors = (
        (0, ("#e8eef8", gui._UI_COLORS["tab_selected"][0])),
        (1, ("#172338", gui._UI_COLORS["tab_selected"][1])),
    )

    for theme_index, backgrounds in theme_colors:
        foreground = gui._UI_COLORS["tab_text"][theme_index]
        assert all(contrast_ratio(foreground, background) >= 4.5 for background in backgrounds)


def test_quest_text_wraplength_tracks_panel_resize_without_tk_display():
    class FakeLabel:
        def __init__(self):
            self.options = {}

        def configure(self, **options):
            self.options.update(options)

    app = object.__new__(gui.LogHuntApp)
    labels = [FakeLabel() for _ in range(4)]
    (
        app.quest_prompt,
        app.quest_answer_format,
        app.quest_feedback,
        app.quest_debrief,
    ) = labels

    gui.LogHuntApp._update_quest_feedback_wraplength(
        app, type("Event", (), {"width": 324})()
    )

    assert [label.options["wraplength"] for label in labels] == [276] * 4


def test_header_compacts_and_expands_without_tk_display():
    class FakeFrame:
        def __init__(self):
            self.options = {}

        def grid_configure(self, **options):
            self.options.update(options)

    app = object.__new__(gui.LogHuntApp)
    app._header_compact_layout = None
    app.header_brand = FakeFrame()
    app.header_actions = FakeFrame()
    app.header_text_controls = FakeFrame()

    gui.LogHuntApp._layout_header(app, type("Event", (), {"width": 1000})())
    assert app.header_actions.options["row"] == 1
    assert app.header_actions.options["columnspan"] == 2
    assert app.header_text_controls.options["row"] == 2

    gui.LogHuntApp._layout_header(app, type("Event", (), {"width": 1250})())
    assert app.header_brand.options["rowspan"] == 2
    assert app.header_actions.options["row"] == 0
    assert app.header_actions.options["column"] == 1


def test_saved_investigation_display_includes_summary_metadata():
    investigation = Investigation(
        id=4,
        title="SSH incident",
        source_name="auth.log",
        findings_count=3,
        summary_note="Three matches found.",
        created_at="2026-12-27 19:20:00",
    )

    assert _investigation_list_label(investigation) == (
        "SSH incident  |  2026-12-27 19:20:00  |  auth.log  |  3 finding(s)"
    )
    details = _investigation_details_text(investigation)
    assert "Investigation: SSH incident" in details
    assert "Source: auth.log" in details
    assert "Rule matches: 3" in details
    assert "Three matches found." in details


def test_saved_investigation_display_handles_missing_date_and_summary():
    investigation = Investigation(
        title="Imported log",
        source_name="sample.log",
        created_at=None,
        summary_note=None,
    )

    assert "Date unavailable" in _investigation_list_label(investigation)
    assert "No summary was saved." in _investigation_details_text(investigation)
    details = _investigation_details_text(investigation)
    assert "raw log events were not stored" in details
    assert "cannot be opened in Logs" in details
    assert "New investigations save events" in details


def test_saved_report_restores_events_and_matches_with_shared_event_objects():
    timestamp = datetime(2026, 12, 27, 19, 20, tzinfo=timezone.utc)
    report_data = {
        "events": [
            {
                "timestamp": timestamp.isoformat(),
                "log_type": "auth",
                "source_ip": "198.51.100.20",
                "severity_hint": "high",
                "raw_line": "Failed password from 198.51.100.20",
            }
        ],
        "matched_rules": [
            {
                "event": {
                    "timestamp": timestamp.isoformat(),
                    "log_type": "auth",
                    "source_ip": "198.51.100.20",
                    "severity_hint": "high",
                    "raw_line": "Failed password from 198.51.100.20",
                },
                "rule_name": "SSH failures",
                "severity": "critical",
            }
        ],
    }

    events, matches = _restore_report_events(report_data)

    assert len(events) == 1
    assert events[0].timestamp == timestamp
    assert len(matches) == 1
    assert matches[0].event is events[0]
    assert matches[0].rule_name == "SSH failures"
    assert matches[0].severity == "critical"


def test_saved_report_restores_matches_for_each_duplicate_event():
    timestamp = datetime(2026, 12, 27, 19, 20, tzinfo=timezone.utc).isoformat()
    event = {
        "timestamp": timestamp,
        "log_type": "auth",
        "source_ip": "198.51.100.20",
        "severity_hint": "high",
        "raw_line": "Failed password from 198.51.100.20",
    }
    report_data = {
        "events": [event, event],
        "matched_rules": [
            {"event": event, "rule_name": "SSH failures", "severity": "high"},
            {"event": event, "rule_name": "Critical SSH failures", "severity": "critical"},
            {"event": event, "rule_name": "SSH failures", "severity": "high"},
            {"event": event, "rule_name": "Critical SSH failures", "severity": "critical"},
        ],
    }

    events, matches = _restore_report_events(report_data)

    assert len(events) == 2
    assert len(matches) == 4
    assert matches[0].event is events[0]
    assert matches[1].event is events[0]
    assert matches[2].event is events[1]
    assert matches[3].event is events[1]