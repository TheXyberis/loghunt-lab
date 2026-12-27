"""Synthetic security log generation responsibilities."""

import random
from datetime import datetime, timedelta
from typing import Any, Dict, List, Tuple


_SCENARIOS = {
    "ssh_bruteforce",
    "port_scan",
    "web_attack",
    "sudo_activity",
    "cron_errors",
}
_BASE_TIME = datetime(2025, 1, 15, 9, 0, 0)
_COMMON_PORTS = (21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 8080)


def _new_base_time(rng: random.Random) -> datetime:
    return _BASE_TIME + timedelta(
        days=rng.randrange(45), minutes=rng.randrange(24 * 60)
    )


def _syslog_timestamp(value: datetime) -> str:
    return f"{value:%b} {value.day:2d} {value:%H:%M:%S}"


def _ssh_bruteforce(rng: random.Random) -> Tuple[List[str], Dict[str, Any]]:
    base_time = _new_base_time(rng)
    host = "lab-server"
    attacker_ip = f"203.0.113.{rng.randint(10, 240)}"
    normal_ip = f"192.0.2.{rng.randint(10, 240)}"
    usernames = ("root", "admin", "oracle", "backup")
    failed_count = rng.randint(8, 12)
    events = []

    for index in range(failed_count):
        timestamp = base_time + timedelta(seconds=index * rng.randint(8, 16))
        username = usernames[index % len(usernames)]
        line = (
            f"{_syslog_timestamp(timestamp)} {host} sshd[{rng.randint(1000, 9999)}]: "
            f"Failed password for {username} from {attacker_ip} "
            f"port {rng.randint(30000, 65000)} ssh2"
        )
        events.append((timestamp, line))

    success_time = events[-1][0] + timedelta(seconds=12)
    successful_user = "deploy"
    events.append(
        (
            success_time,
            f"{_syslog_timestamp(success_time)} {host} sshd[{rng.randint(1000, 9999)}]: "
            f"Accepted password for {successful_user} from {attacker_ip} "
            f"port {rng.randint(30000, 65000)} ssh2",
        )
    )

    sudo_time = success_time + timedelta(seconds=19)
    sudo_command = "/usr/bin/cat /etc/shadow"
    events.append(
        (
            sudo_time,
            f"{_syslog_timestamp(sudo_time)} {host} sudo: {successful_user} : "
            f"TTY=pts/0 ; PWD=/home/{successful_user} ; USER=root ; "
            f"COMMAND={sudo_command}",
        )
    )

    normal_time = base_time + timedelta(seconds=5)
    events.append(
        (
            normal_time,
            f"{_syslog_timestamp(normal_time)} {host} sshd[{rng.randint(1000, 9999)}]: "
            f"Accepted publickey for learner from {normal_ip} "
            f"port {rng.randint(30000, 65000)} ssh2",
        )
    )
    events.sort(key=lambda event: event[0])

    return [line for _, line in events], {
        "scenario": "ssh_bruteforce",
        "attacker_ip": attacker_ip,
        "first_success_time": _syslog_timestamp(success_time),
        "failed_count": failed_count,
        "sudo_command": sudo_command,
    }


def _port_scan(rng: random.Random) -> Tuple[List[str], Dict[str, Any]]:
    base_time = _new_base_time(rng)
    host = "lab-firewall"
    attacker_ip = f"198.51.100.{rng.randint(10, 240)}"
    target_ip = "192.0.2.10"
    scanned_ports = rng.sample(_COMMON_PORTS, k=rng.randint(8, 11))
    events = []
    block_timestamps = []
    elapsed_seconds = 0

    for port in scanned_ports:
        elapsed_seconds += rng.randint(2, 9)
        timestamp = base_time + timedelta(seconds=elapsed_seconds)
        block_timestamps.append(timestamp)
        source_port = rng.randint(30000, 65000)
        line = (
            f"{_syslog_timestamp(timestamp)} {host} kernel: [UFW BLOCK] "
            f"IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff SRC={attacker_ip} "
            f"DST={target_ip} LEN=60 TOS=0x00 PREC=0x00 TTL=51 "
            f"ID={rng.randint(10000, 60000)} DF PROTO=TCP SPT={source_port} "
            f"DPT={port} WINDOW=64240 SYN URGP=0"
        )
        events.append((timestamp, line))

    normal_time = base_time + timedelta(seconds=5)
    normal_line = (
        f"{_syslog_timestamp(normal_time)} {host} kernel: [UFW ALLOW] "
        f"IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=192.0.2.25 DST={target_ip} "
        f"LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID={rng.randint(10000, 60000)} "
        "DF PROTO=TCP SPT=443 DPT=52344 WINDOW=64240 ACK URGP=0"
    )
    events.append((normal_time, normal_line))
    events.sort(key=lambda event: event[0])

    return [line for _, line in events], {
        "scenario": "port_scan",
        "attacker_ip": attacker_ip,
        "scanned_ports": scanned_ports,
        "blocked_count": len(scanned_ports),
        "scan_duration_seconds": int(
            (block_timestamps[-1] - block_timestamps[0]).total_seconds()
        ),
    }


def _web_attack(rng: random.Random) -> Tuple[List[str], Dict[str, Any]]:
    base_time = _new_base_time(rng)
    attacker_ip = f"198.51.100.{rng.randint(10, 240)}"
    normal_ip = f"192.0.2.{rng.randint(10, 240)}"
    host = "training.example.test"
    events = []

    normal_requests = ("/", "/login", "/assets/app.css", "/dashboard")
    for index, path in enumerate(normal_requests):
        timestamp = base_time + timedelta(seconds=index * 7)
        line = (
            f'{normal_ip} - - [{timestamp:%d/%b/%Y:%H:%M:%S} +0000] '
            f'"GET {path} HTTP/1.1" 200 {rng.randint(300, 2400)} '
            f'"https://{host}/" "Mozilla/5.0 (X11; Linux x86_64) '
            "AppleWebKit/537.36 Chrome/120.0 Safari/537.36\""
        )
        events.append((timestamp, line))

    attack_requests = (
        ("/?id=1%20UNION%20SELECT%20NULL", 403, "sqlmap/1.7"),
        ("/../../etc/passwd", 404, "Mozilla/5.0 (compatible; scanner/1.0)"),
        ("/search?q=%27%20OR%20%271%27=%271", 500, "curl/8.4.0"),
    )
    for index, (path, status, user_agent) in enumerate(attack_requests):
        timestamp = base_time + timedelta(seconds=35 + index * 11)
        line = (
            f'{attacker_ip} - - [{timestamp:%d/%b/%Y:%H:%M:%S} +0000] '
            f'"GET {path} HTTP/1.1" {status} {rng.randint(180, 900)} '
            f'"-" "{user_agent}"'
        )
        events.append((timestamp, line))

    events.sort(key=lambda event: event[0])
    return [line for _, line in events], {
        "scenario": "web_attack",
        "attacker_ip": attacker_ip,
        "attack_count": len(attack_requests),
        "attack_paths": [path for path, _, _ in attack_requests],
        "attack_statuses": [status for _, status, _ in attack_requests],
        "sql_injection_status": attack_requests[0][1],
    }


def _sudo_activity(rng: random.Random) -> Tuple[List[str], Dict[str, Any]]:
    base_time = _new_base_time(rng)
    host = "lab-server"
    normal_user = "learner"
    suspicious_user = "operator"
    suspicious_command = "/usr/bin/cat /etc/shadow"
    events = [
        (
            base_time,
            f"{_syslog_timestamp(base_time)} {host} sshd[{rng.randint(1000, 9999)}]: "
            "Accepted publickey for learner from 192.0.2.25 "
            f"port {rng.randint(30000, 65000)} ssh2",
        ),
        (
            base_time + timedelta(minutes=2),
            f"{_syslog_timestamp(base_time + timedelta(minutes=2))} {host} sudo: "
            f"{normal_user} : TTY=pts/0 ; PWD=/home/{normal_user} ; USER=root ; "
            "COMMAND=/usr/bin/systemctl status nginx",
        ),
        (
            base_time + timedelta(minutes=4),
            f"{_syslog_timestamp(base_time + timedelta(minutes=4))} {host} sudo: "
            f"{suspicious_user} : TTY=pts/2 ; PWD=/home/{suspicious_user} ; "
            f"USER=root ; COMMAND={suspicious_command}",
        ),
        (
            base_time + timedelta(minutes=5),
            f"{_syslog_timestamp(base_time + timedelta(minutes=5))} {host} sudo: "
            f"{suspicious_user} : TTY=pts/2 ; PWD=/home/{suspicious_user} ; "
            "USER=root ; COMMAND=/usr/bin/journalctl -u sshd --since today",
        ),
    ]
    events.sort(key=lambda event: event[0])
    return [line for _, line in events], {
        "scenario": "sudo_activity",
        "suspicious_user": suspicious_user,
        "suspicious_command": suspicious_command,
    }


def _cron_errors(rng: random.Random) -> Tuple[List[str], Dict[str, Any]]:
    base_time = _new_base_time(rng)
    host = "lab-worker"
    failed_user = "backup"
    failed_command = "/usr/local/bin/backup --incremental"
    error_reason = "No space left on device"
    events = [
        (
            base_time,
            f"{_syslog_timestamp(base_time)} {host} CROND[{rng.randint(1000, 9999)}]: "
            "(root) CMD (/usr/libexec/cron.hourly)",
        ),
        (
            base_time + timedelta(minutes=1),
            f"{_syslog_timestamp(base_time + timedelta(minutes=1))} {host} "
            f"CROND[{rng.randint(1000, 9999)}]: ({failed_user}) CMD ({failed_command})",
        ),
        (
            base_time + timedelta(minutes=1, seconds=4),
            f"{_syslog_timestamp(base_time + timedelta(minutes=1, seconds=4))} {host} "
            f"CROND[{rng.randint(1000, 9999)}]: ({failed_user}) CMDOUT "
            f"(tar: /var/backups: {error_reason})",
        ),
        (
            base_time + timedelta(minutes=1, seconds=5),
            f"{_syslog_timestamp(base_time + timedelta(minutes=1, seconds=5))} {host} "
            f"CROND[{rng.randint(1000, 9999)}]: ({failed_user}) CMDOUT "
            "(backup: archive job exited with status 1)",
        ),
        (
            base_time + timedelta(minutes=2),
            f"{_syslog_timestamp(base_time + timedelta(minutes=2))} {host} "
            f"CROND[{rng.randint(1000, 9999)}]: (learner) CMD "
            "(/usr/local/bin/weekly-report)",
        ),
        (
            base_time + timedelta(minutes=2, seconds=2),
            f"{_syslog_timestamp(base_time + timedelta(minutes=2, seconds=2))} {host} "
            f"CROND[{rng.randint(1000, 9999)}]: (learner) CMDOUT "
            "(No MTA installed, discarding output)",
        ),
    ]
    events.sort(key=lambda event: event[0])
    return [line for _, line in events], {
        "scenario": "cron_errors",
        "failed_user": failed_user,
        "failed_command": failed_command,
        "error_reason": error_reason,
        "error_count": 2,
    }


def generate_logs(scenario: str, seed: Any = None) -> Tuple[List[str], Dict[str, Any]]:
    """Generate synthetic logs and ground-truth metadata for a supported scenario.

    Passing a seed makes both the log lines and metadata repeatable. Timestamps
    in the metadata use the same format as their corresponding log entries.
    """
    if not isinstance(scenario, str) or scenario not in _SCENARIOS:
        supported = ", ".join(sorted(_SCENARIOS))
        raise ValueError(f"Unknown scenario {scenario!r}; expected one of: {supported}.")

    rng = random.Random(seed)
    generators = {
        "ssh_bruteforce": _ssh_bruteforce,
        "port_scan": _port_scan,
        "web_attack": _web_attack,
        "sudo_activity": _sudo_activity,
        "cron_errors": _cron_errors,
    }
    return generators[scenario](rng)