from src.generator import generate_logs
from src.gui import _parse_log_lines


def test_log_format_detection_selects_supported_scenario_parser():
    scenarios = {
        "ssh_bruteforce": "auth",
        "port_scan": "ufw",
        "web_attack": "nginx",
    }

    for scenario, expected_type in scenarios.items():
        lines, _metadata = generate_logs(scenario, seed=10)

        detected_type, events = _parse_log_lines(lines)

        assert detected_type == expected_type
        assert events
        assert all(event.log_type == expected_type for event in events)


def test_log_format_detection_rejects_unrecognized_input():
    assert _parse_log_lines(["not a supported log entry"]) == (None, [])