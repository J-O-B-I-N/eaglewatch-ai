<div align="center">

# 🦅 EagleWatch AI

**Defensive Linux monitoring and vulnerability intelligence in one local dashboard.**

![Python](https://img.shields.io/badge/python-3.x-blue?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/flask-dashboard-black?logo=flask)
![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Debian-557C94?logo=linux&logoColor=white)
![Status](https://img.shields.io/badge/status-active%20development-orange)

<img width="1917" height="1041" alt="EagleWatch AI dashboard preview" src="https://github.com/user-attachments/assets/4617128d-ebcd-4fb1-a643-3bf561ff93b6" />

</div>

EagleWatch AI watches your Linux machine and the public threat landscape together. It monitors local processes and network endpoints, inventories installed packages, checks them against known exploited vulnerabilities, and shows everything, along with live cyber news, in a single Flask dashboard.

> [!NOTE]
> EagleWatch AI supports investigation. It does not guarantee that a system is secure, and its matches are evidence to review, not confirmed vulnerabilities.

## ✨ Features

- **System monitoring**: CPU and memory use, running processes, listening TCP and bound UDP endpoints, with alerts for high resource use and network exposure.
- **Vulnerability intelligence**: collects NVD CVEs, the CISA Known Exploited Vulnerabilities (KEV) catalog, MITRE ATT&CK techniques and the Debian Security Tracker.
- **Evidence-based assessment**: matches installed packages to CVEs and weighs Debian tracker data, NVD version ranges, package changelogs and APT status to give each CVE a clear status.
- **Cyber news feed**: RSS news and CERT-In advisories, deduplicated and searchable.
- **AI security briefing (optional)**: a plain-language summary of your security status from Gemini, Groq or OpenRouter, built from aggregate counts only.
- **Scheduled updates**: a systemd timer refreshes intelligence daily, and each stage validates its report and rolls back if it fails.

## 🚀 Quick start

**Requirements:** Kali Linux or another Debian-based system, Python 3, and the `dpkg`, `dpkg-query` and `apt-cache` tools.

```bash
git clone https://github.com/J-O-B-I-N/eaglewatch-ai.git
cd eaglewatch-ai

python3 -m venv venv
. venv/bin/activate
pip install Flask beautifulsoup4 feedparser psutil requests
```

Collect data, then start the dashboard:

```bash
python -m monitoring.system_monitor   # scan this machine
python -m intelligence.auto_update    # fetch intelligence and assess packages (needs internet)
python -m dashboard.app               # open http://127.0.0.1:5000
```

## 🛠️ Usage

| Command | What it does |
|---|---|
| `python -m dashboard.app` | Serves the dashboard at `http://127.0.0.1:5000`. It only reads reports and never scans. |
| `python -m monitoring.system_monitor` | Runs one system scan. |
| `python -m monitoring.auto_monitor` | Scans every 60 seconds until stopped. |
| `python -m intelligence.auto_update` | Runs the full intelligence and assessment pipeline. |
| `python -m security.manual_assessment_status` | Validates existing assessment reports without collecting new data. |

All output is written as JSON to `reports/`, which is kept out of Git.

### Reading the results

Each CVE that matches an installed package gets one status:

| Status | Meaning | Dashboard label |
|---|---|---|
| `VULNERABLE` | The Debian tracker confirms the installed version is older than the fix. | Action Required |
| `POTENTIALLY VULNERABLE` | The tracker lists the CVE as open or undetermined for this package. | Check Manually |
| `INVESTIGATION REQUIRED` | The evidence is not strong enough either way. | Verify Version |
| `NO KNOWN VULNERABILITY DETECTED` | The evidence indicates the installed version is fixed. | No Action Needed |
| `DATA UNAVAILABLE` | The tracker data could not be retrieved. | — |

## ⚙️ Configuration

The AI briefing is optional. To turn it on, set at least one provider key in the environment of the dashboard process. Providers are tried in this order:

| Variable | Provider | Optional model override |
|---|---|---|
| `GEMINI_API_KEY` | Google Gemini | `GEMINI_MODEL` |
| `GROQ_API_KEY` | Groq | `GROQ_MODEL` |
| `OPENROUTER_API_KEY` | OpenRouter (free models only) | — |

The briefing sends only aggregate counts, such as the number of alerts by severity and package totals. It never sends process names, package names, IP addresses or CVE IDs. The experimental `/api/ai-assessment` endpoint sends more: selected CVE IDs, package names and versions. Leave the keys unset if neither is acceptable.

Keep API keys out of source files. `.env` files are ignored by Git.

### Scheduled updates with systemd

The `systemd/` folder has a service and timer that run the intelligence pipeline daily at 02:00. The unit files assume the project is at `/home/kali/eaglewatch-ai` and runs as user `kali`. Edit them first if your setup differs.

```bash
sudo cp systemd/eaglewatch-intelligence.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now eaglewatch-intelligence.timer
```

Check on it with `systemctl list-timers eaglewatch-intelligence.timer` or `tail -f logs/intelligence_update.log`.

## 🧩 How it works

```text
monitoring/  ──► system report ─────────────────────────────┐
                                                            │
intelligence/ ─► NVD · CISA KEV · ATT&CK · Debian tracker   ├──► reports/*.json ──► dashboard/
security/    ──► inventory → matching → evidence → risk ────┤
intelligence/ ─► RSS news · CERT-In advisories ─────────────┘
```

1. **Monitoring** records processes, endpoints and alerts.
2. **Collectors** download public vulnerability intelligence.
3. **Assessment** matches installed packages to CVEs, gathers evidence and writes the risk report.
4. **News** collection runs separately, so a news failure never fails the main pipeline.
5. **The dashboard** reads the reports and shows how fresh each one is.

### Project structure

```text
eaglewatch-ai/
├── dashboard/      Flask app, templates and static files
├── intelligence/   Collectors and the update pipeline (auto_update.py)
├── monitoring/     Process, port and software inventory monitors
├── security/       Matching, evidence checks, risk engine and AI briefing
├── systemd/        Service and timer for scheduled updates
├── tests/          unittest test suite
└── eaglewatch_dev.py   Local development helper
```

## 🧪 Testing

```bash
python -m unittest discover -s tests   # or, with pytest installed: python -m pytest
python eaglewatch_dev.py diagnostics   # check paths, Git status and syntax
```

A few dashboard tests run JavaScript through Node.js and are skipped when Node isn't installed. AI provider tests use mocked responses.

## ⚠️ Limitations

- Alerts are heuristics. A listening port does not mean it is reachable from outside.
- Debian version comparison and Kali backport detection are best effort.
- Changelog evidence and APT status support a conclusion but do not prove a fix is installed.
- AI output can be wrong and never changes the risk engine's results.
- Reports contain details about your machine. Keep them private.

## 🗺️ Roadmap

- [x] System monitoring and dashboard
- [x] NVD, CISA KEV, ATT&CK and Debian Security Tracker collection
- [x] Evidence-based risk assessment
- [x] Cyber news and CERT-In advisories
- [x] Optional AI security briefing
- [ ] `requirements.txt` and a guided installer
- [ ] Historical trends for monitoring data
- [ ] Portable systemd configuration
- [ ] Stronger Kali backport verification

## 🤝 Contributing

Contributions are welcome. To propose a change:

1. Fork the repository and create a branch.
2. Make your change and add tests for it.
3. Run the test suite.
4. Open a pull request describing what changed and why.

For bugs or ideas, please [open an issue](https://github.com/J-O-B-I-N/eaglewatch-ai/issues).

## 📄 License

No license has been chosen yet. Until one is added, all rights are reserved by the author.
