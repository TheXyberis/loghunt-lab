import re

import pytest

from src.generator import generate_logs


@pytest.mark.parametrize(
    "scenario",
    [
        "ssh_bruteforce",
        "port_scan",
        "web_attack",
        "sudo_activity",
        "cron_errors",
    ],
)
def test_scenario_generation_is_deterministic(scenario):
    first_logs, first_metadata = generate_logs(scenario, seed=17)
    second_logs, second_metadata = generate_logs(scenario, seed=17)

    assert first_logs == second_logs
    assert first_metadata == second_metadata
    assert first_logs
    assert all(isinstance(line, str) for line in first_logs)


def test_ssh_bruteforce_logs_include_failed_and_successful_login_and_sudo():
    lines, metadata = generate_logs("ssh_bruteforce", seed=3)

    failed_logins = [line for line in lines if "Failed password" in line]
    successes = [line for line in lines if "Accepted password" in line]
    sudo_commands = [line for line in lines if "sudo:" in line and "COMMAND=" in line]

    assert len(failed_logins) == metadata["failed_count"]
    assert metadata["failed_count"] > 1
    assert all(metadata["attacker_ip"] in line for line in failed_logins)
    assert len(successes) == 1
    assert metadata["attacker_ip"] in successes[0]
    assert metadata["first_success_time"] in successes[0]
    assert len(sudo_commands) == 1
    assert any(line.startswith("Jan ") or line.startswith("Feb ") for line in lines)


def test_port_scan_logs_cover_ground_truth_ports_and_normal_traffic():
    lines, metadata = generate_logs("port_scan", seed=9)

    blocked = [line for line in lines if "[UFW BLOCK]" in line]
    assert metadata["attacker_ip"]
    assert len(metadata["scanned_ports"]) > 1
    assert all(
        any(
            f"SRC={metadata['attacker_ip']}" in line
            and f"DPT={port} " in line
            for line in blocked
        )
        for port in metadata["scanned_ports"]
    )
    assert any("[UFW ALLOW]" in line for line in lines)
    assert all("kernel:" in line for line in lines)


def test_web_attack_logs_include_normal_requests_and_attack_probes():
    lines, metadata = generate_logs("web_attack", seed=12)

    assert any('"GET / ' in line and ' 200 ' in line for line in lines)
    assert any("UNION" in line and re.search(r'"\s+(403|404|500)\s+', line) for line in lines)
    assert any("/../" in line and re.search(r'"\s+(403|404|500)\s+', line) for line in lines)
    assert metadata["attack_count"] >= 2
    assert all(metadata["attacker_ip"] in line for line in lines if "UNION" in line or "/../" in line)


def test_sudo_activity_logs_contrast_routine_and_suspicious_privileged_commands():
    lines, metadata = generate_logs("sudo_activity", seed=23)

    suspicious_lines = [
        line for line in lines if metadata["suspicious_command"] in line
    ]

    assert metadata["suspicious_user"]
    assert len(suspicious_lines) == 1
    assert f"sudo: {metadata['suspicious_user']} :" in suspicious_lines[0]
    assert any("COMMAND=/usr/bin/systemctl status nginx" in line for line in lines)
    assert all(line.startswith(("Jan ", "Feb ")) for line in lines)


def test_cron_error_logs_include_failed_job_and_normal_cron_activity():
    lines, metadata = generate_logs("cron_errors", seed=24)

    error_lines = [line for line in lines if "(backup) CMDOUT" in line]

    assert metadata["failed_user"]
    assert metadata["failed_command"]
    assert len(error_lines) == metadata["error_count"]
    assert any(metadata["error_reason"] in line for line in error_lines)
    assert all(f"({metadata['failed_user']})" in line for line in error_lines)
    assert any("CROND" in line and "CMD (" in line for line in lines)
    assert any("No MTA installed" in line for line in lines)


def test_unknown_scenario_is_rejected():
    with pytest.raises(ValueError, match="scenario"):
        generate_logs("unknown", seed=1)