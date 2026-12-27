# LogHunt Lab

LogHunt Lab is a lightweight, offline desktop trainer for learning defensive log analysis. Security and system-administration learners often need to investigate SSH authentication, web-server, and firewall logs, while full SIEM platforms can be too resource-intensive and complex for a beginner's laptop. LogHunt Lab brings realistic practice data, guided investigation quests, and basic analysis tools together in one local application.

## Who is it for?

The application is intended for students and beginners learning Linux system administration, SOC workflows, and Blue Team log-hunting skills. It is an educational practice tool, not a replacement for a production SIEM or incident-response platform.

## Features

- Generate repeatable synthetic scenarios for SSH brute force, UFW port scanning, nginx web attacks, suspicious sudo activity, and cron job errors.
- Import and parse supported `auth.log`/SSH, nginx access, and UFW log files.
- Search loaded logs and highlight events matched by detection rules.
- Create, edit, search, filter, import, and export regular-expression detection rules.
- Work through 14 progressively harder investigation quests across five scenarios, with post-answer explanations, source-line evidence, and saved progress.
- Review event and match statistics in embedded charts, with dark and light appearance modes.
- Save complete investigation snapshots, reopen saved events and matches in the app, and export findings as CSV, JSON, or Markdown reports.
- Receive optional Linux desktop notifications when critical rule matches are found.

## Tech stack

- Python 3
- CustomTkinter for the desktop interface
- SQLite (`sqlite3`) for local settings, rules, investigations, and quest progress
- Matplotlib for analytics charts
- Pytest for automated tests

## Setup and run on Fedora

Install Python and Tkinter if they are not already available:

```bash
sudo dnf install python3 python3-pip python3-tkinter
```

From the project directory, create and activate a virtual environment, install dependencies, and start the application:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

The application creates its local SQLite database at `data/loghunt.db` as needed. New investigations save their events and rule matches so they can be reopened from **Saved Investigations**; older records remain available as summaries. To use desktop notifications, install `notify-send` (provided by Fedora's `libnotify` package); notifications are optional.

## Run tests

Activate the virtual environment and run the test suite from the project directory:

```bash
pytest
```

## Project structure

```text
.
├── data/                       # Local SQLite database (created as needed)
├── main.py                     # Application entry point
├── requirements.txt            # Python dependencies
├── src/
│   ├── charts.py               # Matplotlib analytics charts
│   ├── db.py                   # SQLite initialization and settings
│   ├── exporter.py             # CSV, JSON, and Markdown exports
│   ├── generator.py            # Synthetic log scenarios
│   ├── gui.py                  # CustomTkinter desktop interface
│   ├── models.py               # Data models and validation
│   ├── notifier.py             # Optional Linux desktop notifications
│   ├── parsers.py              # Log parsing, rule matching, and statistics
│   ├── quests.py               # Built-in investigation quests
│   └── repository.py           # Rules and investigation persistence
└── tests/                      # Pytest test suite
```