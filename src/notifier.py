"""Optional desktop notifications for critical log detections."""

import subprocess
from collections.abc import Mapping
from typing import Any, Iterable


def send_notification(title: str, message: str) -> None:
    """Send a Linux desktop notification when ``notify-send`` is available."""
    try:
        subprocess.run(
            ["notify-send", str(title), str(message)],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError, TypeError, ValueError):
        pass


def _severity(match: Any) -> str:
    if isinstance(match, Mapping):
        value = match.get("severity")
    else:
        value = getattr(match, "severity", None)
    return value.strip().lower() if isinstance(value, str) else ""


def notify_critical_matches(matches: Iterable[Any]) -> None:
    """Notify once when one or more matches have critical severity."""
    if matches is None:
        return
    if isinstance(matches, Mapping) and "severity" in matches:
        match_list = [matches]
    else:
        try:
            match_list = list(matches)
        except TypeError:
            match_list = [matches]

    critical_count = sum(_severity(match) == "critical" for match in match_list)
    if critical_count:
        send_notification(
            "LogHunt Lab: Critical Alert",
            f"{critical_count} critical detection(s) found.",
        )