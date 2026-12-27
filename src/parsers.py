"""Parsing supported security log formats and applying detection rules."""

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Union


_SYSLOG_PREFIX = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[\d+\])?:\s*"
    r"(?P<message>.*)$"
)
_NGINX_LINE = re.compile(
    r'^(?P<remote>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+.*)?$'
)
_AUTH_SOURCE = re.compile(r"\bfrom\s+(?P<ip>\S+)", re.IGNORECASE)
_UFW_ACTION = re.compile(r"\bUFW\s+(?:BLOCK|ALLOW|REJECT|AUDIT)\b", re.IGNORECASE)
_UFW_SOURCE = re.compile(r"(?:^|\s)SRC=(?P<ip>\S+)")
_SEVERITIES = ("low", "medium", "high", "critical")
_SYSLOG_YEAR = 2000


@dataclass(frozen=True)
class LogEvent:
    """A normalized event parsed from one supported log line."""

    timestamp: Optional[datetime]
    log_type: str
    source_ip: Optional[str]
    severity_hint: str
    raw_line: str


@dataclass(frozen=True)
class RuleMatch:
    """A log event matched by a named detection rule."""

    event: LogEvent
    rule_name: str
    severity: str


def _clean_line(line: object) -> Optional[str]:
    if not isinstance(line, str):
        return None
    cleaned = line.rstrip("\r\n")
    return cleaned if cleaned.strip() else None


def _parse_syslog_timestamp(value: str) -> Optional[datetime]:
    """Use a fixed reference year because classic syslog timestamps omit it."""
    try:
        timestamp = datetime.strptime(
            f"{value} {_SYSLOG_YEAR}", "%b %d %H:%M:%S %Y"
        )
    except (ValueError, OverflowError):
        return None
    return timestamp.replace(tzinfo=timezone.utc)


def _parse_nginx_timestamp(value: str) -> Optional[datetime]:
    try:
        timestamp = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except (ValueError, OverflowError):
        try:
            timestamp = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S")
        except (ValueError, OverflowError):
            return None
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _valid_ip(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    candidate = value.strip("[](),;")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _auth_severity(service: str, message: str) -> str:
    lowered = message.lower()
    if any(
        marker in lowered
        for marker in ("failed password", "invalid user", "authentication failure")
    ):
        return "high"
    if service.lower() == "sudo" or "accepted password" in lowered:
        return "medium"
    return "low"


def parse_auth_line(line: str) -> Optional[LogEvent]:
    """Parse one syslog-style auth.log line; return None for malformed input."""
    raw_line = _clean_line(line)
    if raw_line is None:
        return None
    match = _SYSLOG_PREFIX.match(raw_line)
    if match is None:
        return None
    timestamp = _parse_syslog_timestamp(match.group("timestamp"))
    if timestamp is None:
        return None
    message = match.group("message")
    source_match = _AUTH_SOURCE.search(message)
    source_ip = _valid_ip(source_match.group("ip")) if source_match else None
    return LogEvent(
        timestamp=timestamp,
        log_type="auth",
        source_ip=source_ip,
        severity_hint=_auth_severity(match.group("service"), message),
        raw_line=raw_line,
    )


def parse_nginx_line(line: str) -> Optional[LogEvent]:
    """Parse one nginx combined/access log line; return None if invalid."""
    raw_line = _clean_line(line)
    if raw_line is None:
        return None
    match = _NGINX_LINE.match(raw_line)
    if match is None:
        return None
    timestamp = _parse_nginx_timestamp(match.group("timestamp"))
    if timestamp is None:
        return None
    status = int(match.group("status"))
    remote = match.group("remote")
    source_ip = None if remote == "-" else _valid_ip(remote)
    if remote != "-" and source_ip is None:
        return None
    severity = "high" if status >= 500 else "medium" if status >= 400 else "low"
    return LogEvent(
        timestamp=timestamp,
        log_type="nginx",
        source_ip=source_ip,
        severity_hint=severity,
        raw_line=raw_line,
    )


def parse_ufw_line(line: str) -> Optional[LogEvent]:
    """Parse one syslog-style UFW kernel line; return None if malformed."""
    raw_line = _clean_line(line)
    if raw_line is None:
        return None
    prefix = _SYSLOG_PREFIX.match(raw_line)
    if prefix is None or prefix.group("service").lower() != "kernel":
        return None
    message = prefix.group("message")
    if _UFW_ACTION.search(message) is None:
        return None
    timestamp = _parse_syslog_timestamp(prefix.group("timestamp"))
    source_match = _UFW_SOURCE.search(message)
    source_ip = _valid_ip(source_match.group("ip")) if source_match else None
    if timestamp is None or source_ip is None:
        return None
    severity = (
        "medium"
        if re.search(r"\bUFW\s+BLOCK\b", message, re.IGNORECASE)
        else "low"
    )
    return LogEvent(
        timestamp=timestamp,
        log_type="ufw",
        source_ip=source_ip,
        severity_hint=severity,
        raw_line=raw_line,
    )


def _iter_lines(lines: Union[str, Iterable[str]]) -> Iterable[str]:
    if isinstance(lines, str):
        return lines.splitlines()
    if lines is None:
        return ()
    try:
        return iter(lines)
    except TypeError:
        return ()


def _parse_lines(lines: Union[str, Iterable[str]], parser) -> List[LogEvent]:
    events = []
    for line in _iter_lines(lines):
        event = parser(line)
        if event is not None:
            events.append(event)
    return events


def parse_auth_log(lines: Union[str, Iterable[str]]) -> List[LogEvent]:
    """Parse valid entries from auth.log text or an iterable of its lines."""
    return _parse_lines(lines, parse_auth_line)


def parse_nginx_log(lines: Union[str, Iterable[str]]) -> List[LogEvent]:
    """Parse valid entries from nginx access-log text or lines."""
    return _parse_lines(lines, parse_nginx_line)


def parse_ufw_log(lines: Union[str, Iterable[str]]) -> List[LogEvent]:
    """Parse valid entries from ufw.log text or lines."""
    return _parse_lines(lines, parse_ufw_line)


def parse_auth_logs(lines: Union[str, Iterable[str]]) -> List[LogEvent]:
    """Plural alias for :func:`parse_auth_log`."""
    return parse_auth_log(lines)


def parse_nginx_logs(lines: Union[str, Iterable[str]]) -> List[LogEvent]:
    """Plural alias for :func:`parse_nginx_log`."""
    return parse_nginx_log(lines)


def parse_ufw_logs(lines: Union[str, Iterable[str]]) -> List[LogEvent]:
    """Plural alias for :func:`parse_ufw_log`."""
    return parse_ufw_log(lines)


def load_log_file(filepath: Union[str, Path]) -> List[str]:
    """Load a UTF-8 log file safely, returning no lines for missing/binary files."""
    try:
        data = Path(filepath).read_bytes()
    except (OSError, TypeError, ValueError):
        return []
    if not data or b"\x00" in data:
        return []
    text = data.decode("utf-8-sig", errors="replace")
    suspicious = sum(
        1
        for character in text
        if (ord(character) < 32 and character not in "\t\r\n\f")
        or character == "\ufffd"
    )
    if suspicious > max(1, len(text) // 50):
        return []
    return text.splitlines()


def _rule_value(rule: object, key: str):
    if isinstance(rule, dict):
        return rule.get(key)
    return getattr(rule, key, None)


def apply_rules(events: Iterable[LogEvent], rules: Iterable[object]) -> List[RuleMatch]:
    """Return one match for each event/rule pair whose regex matches its raw line."""
    compiled_rules = []
    for rule in rules or ():
        name = _rule_value(rule, "name")
        log_type = _rule_value(rule, "log_type")
        pattern = _rule_value(rule, "pattern")
        severity = _rule_value(rule, "severity")
        if not all(
            isinstance(value, str) for value in (name, log_type, pattern, severity)
        ):
            continue
        try:
            compiled = re.compile(pattern)
        except re.error:
            continue
        compiled_rules.append((name, log_type, severity, compiled))

    matches = []
    for event in events or ():
        if not isinstance(event, LogEvent):
            continue
        for name, log_type, severity, pattern in compiled_rules:
            if log_type not in {"all", event.log_type}:
                continue
            if pattern.search(event.raw_line):
                matches.append(RuleMatch(event, name, severity))
    return matches


def _utc_bucket(timestamp: Optional[datetime]) -> Optional[str]:
    if not isinstance(timestamp, datetime):
        return None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    bucket = timestamp.astimezone(timezone.utc).replace(second=0, microsecond=0)
    return bucket.isoformat(timespec="minutes")


def compute_log_stats(
    events: Iterable[LogEvent], matches: Iterable[RuleMatch]
) -> Dict[str, object]:
    """Summarize event types, top source IPs, detection severities, and activity."""
    event_list = [event for event in events or () if isinstance(event, LogEvent)]
    match_list = list(matches or ())
    counts_by_log_type = {"auth": 0, "nginx": 0, "ufw": 0}
    source_counts = Counter()
    timeline_counts = Counter()
    for event in event_list:
        if event.log_type in counts_by_log_type:
            counts_by_log_type[event.log_type] += 1
        if event.source_ip:
            source_counts[event.source_ip] += 1
        bucket = _utc_bucket(event.timestamp)
        if bucket is not None:
            timeline_counts[bucket] += 1

    severity_distribution = {severity: 0 for severity in _SEVERITIES}
    for match in match_list:
        severity = _rule_value(match, "severity")
        if severity in severity_distribution:
            severity_distribution[severity] += 1

    top_source_ips = dict(
        sorted(source_counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    )
    timeline_buckets = dict(sorted(timeline_counts.items()))
    return {
        "counts_by_log_type": counts_by_log_type,
        "top_source_ips": top_source_ips,
        "severity_distribution": severity_distribution,
        "timeline_buckets": timeline_buckets,
    }