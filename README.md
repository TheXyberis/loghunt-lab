# LogHunt Lab

**Languages:** English | [Polski](README.pl.md)

LogHunt Lab is a lightweight, offline desktop trainer for learning defensive log analysis. Security and system-administration learners often need to investigate SSH authentication, web-server, and firewall logs, while full SIEM platforms can be too resource-intensive and complex for a beginner's laptop. LogHunt Lab brings realistic practice data, guided investigation quests, and basic analysis tools together in one local application.

## Who is it for?

The application is intended for students and beginners learning Linux system administration, SOC workflows, and Blue Team log-hunting skills. It is an educational practice tool, not a replacement for a production SIEM or incident-response platform.

## Features

- Generate repeatable synthetic scenarios for SSH brute force, UFW port scanning, nginx web attacks, suspicious sudo activity, and cron job errors.
- Import and parse supported `auth.log`/SSH, nginx access, and UFW log files.
- Search loaded logs and highlight events matched by detection rules; large logs are paginated and search is debounced to keep the interface responsive.
- Create, edit, search, filter, import, and export regular-expression detection rules.
- Work through 14 progressively harder investigation quests across five scenarios; compatible evidence-based quests are also available for imported logs, with explanations and source-line references.
- Review event and match statistics in embedded charts, with dark and light appearance modes.
- Adjust the application text size from 80% to 160%; the preference is saved locally.
- Save complete investigation snapshots, reopen saved events and matches in the app, and export findings as CSV, JSON, Markdown, or printable PDF reports.
- Receive optional Linux desktop notifications when critical rule matches are found.

## Demo & Screenshots

Watch the short, looping demo below, or select it to open the full-size GIF. Screenshots of the main application tabs follow.

<p align="center">
  <a href="docs/demo.gif"><img src="docs/demo.gif" alt="Looping LogHunt Lab application demo" width="900"></a><br>
  <sub>LogHunt Lab in action · Click the preview to view the full-size animation</sub>
</p>

<table>
  <tr>
    <td><strong>Logs</strong><br><a href="docs/screenshots/logs.png"><img src="docs/screenshots/logs.png" alt="Log Explorer tab" width="480"></a></td>
    <td><strong>Detection Rules</strong><br><a href="docs/screenshots/detection-rules.png"><img src="docs/screenshots/detection-rules.png" alt="Detection Rules tab" width="480"></a></td>
  </tr>
  <tr>
    <td><strong>Quests</strong><br><a href="docs/screenshots/quests.png"><img src="docs/screenshots/quests.png" alt="Investigation Quests tab" width="480"></a></td>
    <td><strong>Analytics &amp; Report</strong><br><a href="docs/screenshots/analytics-report.png"><img src="docs/screenshots/analytics-report.png" alt="Analytics and Report tab" width="480"></a></td>
  </tr>
  <tr>
    <td><strong>Saved Investigations</strong><br><a href="docs/screenshots/saved-investigations.png"><img src="docs/screenshots/saved-investigations.png" alt="Saved Investigations tab" width="480"></a></td>
    <td></td>
  </tr>
</table>

## How quests work

Choose a generated scenario or import a supported log. A quest is available only when the loaded data contains the evidence needed to answer it. Submit an answer to receive immediate feedback, a short explanation, and citations to the original source-line numbers. The 14 quests span Beginner, Intermediate, and Advanced difficulty and cover SSH failures and successful access, sudo activity, UFW port scans, web probes, and cron errors. Imported logs unlock only quests for which the parser can derive sufficient evidence. Quest completion and attempts are reset when the application starts again.

## Example detection rules

Create these in **Detection Rules**; the patterns are regular expressions searched against the raw log line. Select the corresponding log type and severity when creating each rule.

| Rule example | Log type | Regex pattern | What it detects |
| --- | --- | --- | --- |
| Repeated SSH failures | `auth` | `Failed password for .* from \S+ port \d+ ssh2` | Failed SSH password authentication |
| UFW blocked probes | `ufw` | `\[UFW BLOCK\].*SRC=\S+.*DPT=\d+` | Blocked firewall traffic with a source and destination port |
| Web attack probes | `nginx` | `(?:UNION(?:%20|\s)+SELECT|/\.\./|%27.*OR)` | Common SQL-injection and path-traversal indicators |
| Sensitive sudo command | `auth` | `sudo:.*COMMAND=.*/etc/shadow` | A sudo command referencing the shadow password file |
| Cron job output error | `auth` | `CROND\[.*\].*(?:CMDOUT|No space left on device)` | Cron command output or a disk-space failure |

These are introductory examples, not production-ready detections. Review and tune regular expressions for the format and environment of your own logs.

## How the project addresses the assignment

- **Specific problem:** Beginners need a practical way to learn log investigation without installing and configuring a full SIEM.
- **Target users:** Students and beginner Linux administrators learning SOC and Blue Team fundamentals.
- **Practical benefit:** Learners can practice offline with generated or imported logs, get evidence-based feedback, and review their investigations without requiring a server or cloud account.
- **Core application requirements:** The desktop UI supports log import and analysis, detection-rule CRUD, saved-investigation management, input validation, and local SQLite persistence.
- **Additional features:** Analytics charts, report exports, dark/light themes, optional notifications, and automated tests.

The application is an educational trainer; generated logs are synthetic and results should not be treated as production security alerts.

## Known limitations

- Analysis is offline and supports the documented `auth.log`/SSH, nginx access, and UFW formats; it does not ingest Windows Event Logs or normalize arbitrary vendor formats.
- Cron records normally have no network source address, so the analytics **Source IPs** count can be `0` for a cron-only dataset.
- Linux desktop notifications depend on the optional `notify-send` utility; notifications are not available in the Windows build.
- CustomTkinter popups may be clipped on exceptionally narrow displays. The main window enforces a 1000-pixel minimum width and rearranges its header controls when resized below its wide layout.

## Tech stack

- Python 3
- CustomTkinter for the desktop interface
- SQLite (`sqlite3`) for local settings, rules, investigations, and quest progress
- Matplotlib for analytics charts
- Pytest for automated tests

## Setup and run

### 1. Windows 10 or 11

Install Python 3.12, download or clone the project, and open PowerShell in the project directory. To run from source:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

To build and run a standalone executable instead, run:

```powershell
.\build_windows.ps1
.\dist\LogHuntLab.exe
```

The build script creates an isolated `.venv-build` environment and produces `dist\LogHuntLab.exe`. You can also download the `LogHuntLab-windows` artifact from the repository's **Build Windows executable** GitHub Actions workflow. Windows builds must be made on Windows; the executable is unsigned. The Windows database is stored in `%APPDATA%\LogHunt Lab\loghunt.db`.

### 2. Linux (Fedora and other distributions)

Install Python 3, pip, virtual-environment support, and Tkinter using your distribution's package manager. Examples:

```bash
# Fedora
sudo dnf install python3 python3-pip python3-tkinter

# Ubuntu or Debian
sudo apt update
sudo apt install python3 python3-pip python3-venv python3-tk

# Arch Linux
sudo pacman -S python python-pip tk
```

For other distributions, install the equivalent Python, pip, venv, and Tk/Tkinter packages; package names may differ. Then, from the project directory, create a virtual environment, install the app dependencies, and run the application:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

The application creates its local SQLite database at `data/loghunt.db` as needed. New investigations save their events and rule matches so they can be reopened from **Saved Investigations**; older records remain available as summaries. Linux desktop notifications are optional and require `notify-send` (for example, the `libnotify` package on Fedora); notifications are not available in the Windows build.

## Run tests

Activate the virtual environment and run the test suite from the project directory:

```bash
pytest
```

## Project structure

```text
.
├── data/                       # Local SQLite database (created as needed)
├── docs/                       # Screenshots and short application demo
│   ├── demo.gif
│   └── screenshots/
├── .github/workflows/          # Windows executable build workflow
├── build_windows.ps1           # Local Windows one-file build script
├── main.py                     # Application entry point
├── requirements.txt            # Python dependencies
├── requirements-build.txt      # Dependencies for Windows packaging
├── src/
│   ├── charts.py               # Matplotlib analytics charts
│   ├── db.py                   # SQLite initialization and settings
│   ├── exporter.py             # CSV, JSON, Markdown, and PDF exports
│   ├── generator.py            # Synthetic log scenarios
│   ├── gui.py                  # CustomTkinter desktop interface
│   ├── models.py               # Data models and validation
│   ├── notifier.py             # Optional Linux desktop notifications
│   ├── parsers.py              # Log parsing, rule matching, and statistics
│   ├── quests.py               # Built-in investigation quests
│   └── repository.py           # Rules and investigation persistence
└── tests/                      # Pytest test suite
```