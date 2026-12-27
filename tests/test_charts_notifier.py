from types import SimpleNamespace

from src import notifier
from src.charts import create_stats_figure
from src.parsers import RuleMatch


def test_stats_figure_builds_top_ip_and_severity_charts_in_both_themes():
    stats = {
        "counts_by_log_type": {"auth": 5, "nginx": 0, "ufw": 0},
        "top_source_ips": {"198.51.100.4": 2, "203.0.113.8": 3},
        "severity_distribution": {
            "low": 1,
            "medium": 2,
            "high": 0,
            "critical": 1,
        },
    }

    dark_figure = create_stats_figure(stats)
    light_figure = create_stats_figure(stats, dark_mode=False)

    assert len(dark_figure.axes) == 2
    assert dark_figure.axes[0].get_title() == "Top Source IPs by Event Count"
    assert dark_figure.axes[0].get_yticklabels()[0].get_text() == "203.0.113.8"
    assert [bar.get_width() for bar in dark_figure.axes[0].patches] == [3, 2]
    assert dark_figure.axes[1].get_title() == "Matches by Severity"
    assert [bar.get_height() for bar in dark_figure.axes[1].patches] == [1, 2, 0, 1]
    assert dark_figure.get_facecolor() != light_figure.get_facecolor()
    assert (
        dark_figure.axes[0].patches[0].get_facecolor()
        != light_figure.axes[0].patches[0].get_facecolor()
    )


def test_empty_stats_show_no_log_data_loaded():
    figure = create_stats_figure(
        {
            "counts_by_log_type": {"auth": 0, "nginx": 0, "ufw": 0},
            "top_source_ips": {},
            "severity_distribution": {
                "low": 0,
                "medium": 0,
                "high": 0,
                "critical": 0,
            },
        }
    )

    assert len(figure.axes) == 2
    assert [text.get_text() for text in figure.texts] == ["No log data loaded"]
    assert all(not axis.axison for axis in figure.axes)


def test_stats_figure_distinguishes_loaded_logs_without_rule_matches():
    figure = create_stats_figure(
        {
            "counts_by_log_type": {"auth": 2, "nginx": 0, "ufw": 0},
            "top_source_ips": {},
            "severity_distribution": {},
        }
    )

    assert "No source IP data available" in [
        text.get_text() for text in figure.axes[0].texts
    ]
    assert "No rule matches" in [
        text.get_text() for text in figure.axes[1].texts
    ]


def test_stats_figure_scales_chart_text():
    stats = {
        "counts_by_log_type": {"auth": 2},
        "top_source_ips": {"198.51.100.4": 2},
        "severity_distribution": {"high": 1},
    }

    normal_figure = create_stats_figure(stats)
    large_figure = create_stats_figure(stats, font_scale=1.5)

    assert normal_figure.axes[0].title.get_fontsize() == 12
    assert large_figure.axes[0].title.get_fontsize() == 18
    assert normal_figure.axes[0].xaxis.label.get_fontsize() == 10
    assert large_figure.axes[0].xaxis.label.get_fontsize() == 15


def test_notify_critical_matches_invokes_notify_send_once(monkeypatch):
    calls = []
    monkeypatch.setattr(notifier.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))
    matches = [
        SimpleNamespace(severity="critical"),
        SimpleNamespace(severity="high"),
        {"severity": "CRITICAL"},
    ]

    notifier.notify_critical_matches(matches)

    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args[0][0] == "notify-send"
    assert args[0][1] == "LogHunt Lab: Critical Alert"
    assert args[0][2] == "2 critical detection(s) found."
    assert kwargs["check"] is False
    assert kwargs["timeout"] == 5


def test_noncritical_matches_do_not_notify_and_missing_notify_send_fails_silently(
    monkeypatch,
):
    calls = []
    monkeypatch.setattr(notifier.subprocess, "run", lambda *args, **kwargs: calls.append(args))

    notifier.notify_critical_matches([SimpleNamespace(severity="medium")])
    notifier.notify_critical_matches(None)
    assert calls == []

    def unavailable(*args, **kwargs):
        raise FileNotFoundError("notify-send")

    monkeypatch.setattr(notifier.subprocess, "run", unavailable)
    notifier.notify_critical_matches([RuleMatch(None, "critical rule", "critical")])