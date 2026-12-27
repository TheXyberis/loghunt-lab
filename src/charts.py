"""Matplotlib charts for log analysis statistics."""

from collections.abc import Mapping
from math import isfinite
from typing import Any, Dict, List, Tuple

from matplotlib.figure import Figure


_SEVERITIES = ("low", "medium", "high", "critical")


def _count(value: Any) -> float:
    try:
        count = float(value)
    except (TypeError, ValueError):
        return 0
    return max(0, count) if isfinite(count) else 0


def _mapping_counts(value: Any) -> Dict[str, float]:
    if not isinstance(value, Mapping):
        return {}
    return {str(key): _count(count) for key, count in value.items()}


def _has_log_data(stats: Mapping[str, Any], top_ips: Mapping[str, float]) -> bool:
    log_counts = _mapping_counts(stats.get("counts_by_log_type"))
    timeline_counts = _mapping_counts(stats.get("timeline_buckets"))
    return any(log_counts.values()) or bool(top_ips) or any(timeline_counts.values())


def _style_axis(axis, text_color: str, grid_color: str) -> None:
    axis.set_facecolor(axis.figure.get_facecolor())
    axis.tick_params(colors=text_color)
    axis.xaxis.label.set_color(text_color)
    axis.yaxis.label.set_color(text_color)
    axis.title.set_color(text_color)
    for spine in axis.spines.values():
        spine.set_color(grid_color)
    axis.grid(axis="x", color=grid_color, alpha=0.55)
    axis.set_axisbelow(True)


def create_stats_figure(stats: Any, dark_mode: bool = True) -> Figure:
    """Create an embeddable two-panel figure from ``compute_log_stats`` data."""
    data = stats if isinstance(stats, Mapping) else {}
    dark = bool(dark_mode)
    background = "#1f2937" if dark else "#ffffff"
    text_color = "#f3f4f6" if dark else "#1f2937"
    grid_color = "#4b5563" if dark else "#d1d5db"
    ip_color = "#60a5fa" if dark else "#2563eb"
    severity_colors = (
        ("#93c5fd", "#facc15", "#fb923c", "#f87171")
        if dark
        else ("#2563eb", "#ca8a04", "#ea580c", "#dc2626")
    )

    figure = Figure(figsize=(10, 4.5), facecolor=background)
    ip_axis, severity_axis = figure.subplots(1, 2)
    top_ips = _mapping_counts(data.get("top_source_ips"))
    severity_counts = _mapping_counts(data.get("severity_distribution"))
    severity_values = [severity_counts.get(severity, 0) for severity in _SEVERITIES]

    for axis in (ip_axis, severity_axis):
        _style_axis(axis, text_color, grid_color)

    if not _has_log_data(data, top_ips):
        for axis in (ip_axis, severity_axis):
            axis.set_axis_off()
        figure.text(
            0.5,
            0.5,
            "No log data loaded",
            ha="center",
            va="center",
            color=text_color,
            fontsize=14,
        )
        return figure

    ip_axis.set_title("Top Source IPs by Event Count")
    ip_axis.set_xlabel("Events")
    if top_ips:
        ordered_ips: List[Tuple[str, float]] = sorted(
            top_ips.items(), key=lambda item: (-item[1], item[0])
        )[:10]
        labels = [ip for ip, _ in ordered_ips]
        values = [count for _, count in ordered_ips]
        positions = list(range(len(labels)))
        ip_axis.barh(positions, values, color=ip_color)
        ip_axis.set_yticks(positions, labels=labels)
        ip_axis.invert_yaxis()
    else:
        ip_axis.set_axis_off()
        ip_axis.text(
            0.5,
            0.5,
            "No source IP data available",
            ha="center",
            va="center",
            color=text_color,
            transform=ip_axis.transAxes,
        )

    severity_axis.set_title("Matches by Severity")
    severity_axis.set_ylabel("Matches")
    if any(severity_values):
        severity_axis.bar(
            list(_SEVERITIES), severity_values, color=severity_colors
        )
    else:
        severity_axis.set_axis_off()
        severity_axis.text(
            0.5,
            0.5,
            "No rule matches",
            ha="center",
            va="center",
            color=text_color,
            transform=severity_axis.transAxes,
        )

    figure.tight_layout()
    return figure