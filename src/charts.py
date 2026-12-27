"""Matplotlib charts for log analysis statistics."""

from collections.abc import Mapping
from math import isfinite
from typing import Any, Dict, List, Tuple

from matplotlib.figure import Figure


_SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_COLORS = {
    "dark": {
        "low": "#93c5fd",
        "medium": "#facc15",
        "high": "#fb923c",
        "critical": "#f87171",
    },
    "light": {
        "low": "#2563eb",
        "medium": "#ca8a04",
        "high": "#ea580c",
        "critical": "#dc2626",
    },
}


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


def _style_axis(axis, text_color: str, grid_color: str, font_scale: float) -> None:
    axis.set_facecolor(axis.figure.get_facecolor())
    axis.tick_params(colors=text_color, labelsize=10 * font_scale)
    axis.xaxis.label.set_color(text_color)
    axis.yaxis.label.set_color(text_color)
    axis.title.set_color(text_color)
    for spine in axis.spines.values():
        spine.set_color(grid_color)
    axis.grid(axis="x", color=grid_color, alpha=0.55)
    axis.set_axisbelow(True)


def create_stats_figure(
    stats: Any, dark_mode: bool = True, font_scale: float = 1.0
) -> Figure:
    """Create an embeddable two-panel figure from ``compute_log_stats`` data."""
    data = stats if isinstance(stats, Mapping) else {}
    dark = bool(dark_mode)
    try:
        scale = float(font_scale)
    except (TypeError, ValueError):
        scale = 1.0
    if not isfinite(scale) or scale <= 0:
        scale = 1.0
    scale = min(2.0, max(0.5, scale))
    background = "#1f2937" if dark else "#ffffff"
    text_color = "#f3f4f6" if dark else "#1f2937"
    grid_color = "#4b5563" if dark else "#d1d5db"
    ip_color = "#60a5fa" if dark else "#2563eb"
    severity_colors = [
        SEVERITY_COLORS["dark" if dark else "light"][severity]
        for severity in _SEVERITIES
    ]

    figure = Figure(figsize=(10, 4.5), facecolor=background)
    ip_axis, severity_axis = figure.subplots(1, 2)
    top_ips = _mapping_counts(data.get("top_source_ips"))
    severity_counts = _mapping_counts(data.get("severity_distribution"))
    severity_values = [severity_counts.get(severity, 0) for severity in _SEVERITIES]

    for axis in (ip_axis, severity_axis):
        _style_axis(axis, text_color, grid_color, scale)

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
            fontsize=14 * scale,
        )
        return figure

    ip_axis.set_title("Top Source IPs by Event Count", fontsize=12 * scale)
    ip_axis.set_xlabel("Events", fontsize=10 * scale)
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
            fontsize=10 * scale,
            transform=ip_axis.transAxes,
        )

    severity_axis.set_title("Matches by Severity", fontsize=12 * scale)
    severity_axis.set_ylabel("Matches", fontsize=10 * scale)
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
            fontsize=10 * scale,
            transform=severity_axis.transAxes,
        )

    figure.tight_layout()
    return figure