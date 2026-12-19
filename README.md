<img width="1852" height="486" alt="Screenshot 2026-12-18 180918" src="https://github.com/user-attachments/assets/15d297ba-ac77-4fcc-9eac-755e97161b1f" />
<img width="1828" height="921" alt="Screenshot 2026-12-18 180913" src="https://github.com/user-attachments/assets/c18a4a55-3af9-45b9-bf69-3bc32044ef20" />
<img width="1915" height="1199" alt="Screenshot 2026-12-18 180901" src="https://github.com/user-attachments/assets/1c213ec5-85b7-452e-a455-ef86eb74d570" />
<div align="center">

# 🦅 EagleWatch AI

**Defensive Linux monitoring and vulnerability intelligence in one local dashboard.**

![Python](https://img.shields.io/badge/python-3.x-blue?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/flask-dashboard-black?logo=flask)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux-557C94?logo=linux&logoColor=white)
![Status](https://img.shields.io/badge/status-in%20development-orange)

</div>

EagleWatch AI watches a Linux machine and the public threat landscape together. It monitors local processes and network endpoints, inventories installed packages, checks them against vulnerabilities known to be exploited in the wild, and shows everything, along with live cyber news, in a single dashboard.

> [!NOTE]
> EagleWatch AI is in active development. See [Installation](#-installation) below for setup instructions.

## 🎯 Why EagleWatch AI

Security information usually lives in many separate places: process and network tools, package lists, vulnerability databases and advisory feeds. Checking them one by one is slow, and it's easy to miss how they connect.

EagleWatch AI brings these sources together on one machine. It answers questions like:

- Which services on this machine are listening for network connections?
- Do any installed packages match vulnerabilities that attackers are actively exploiting?
- How strong is the evidence that a package is affected or already fixed?
- What is happening in the wider threat landscape today?

## ✨ Features

### 🖥️ System monitoring
- Tracks CPU and memory use for every running process.
- Lists listening TCP and bound UDP endpoints with the process behind each one.
- Raises alerts for high resource use and for services exposed on all network interfaces.

### 🛡️ Vulnerability intelligence
- Collects recent CVEs from the **NVD**.
- Collects the **CISA Known Exploited Vulnerabilities (KEV)** catalog.
- Collects **MITRE ATT&CK** Enterprise techniques.
- Collects the **Debian Security Tracker**, which records fixed versions for Debian packages.

### 🔍 Evidence-based assessment
EagleWatch AI matches installed packages to KEV-listed CVEs and then weighs several kinds of evidence:

1. **Debian Security Tracker**: is the installed version older than the fixed version?
2. **NVD version ranges**: does the installed version fall inside the affected range?
3. **Package changelogs**: does the changelog mention a fix for this CVE?
4. **APT status**: is the installed package the newest one available?

Each CVE then gets exactly one status:

| Status | Meaning |
|---|---|
| 🔴 **Vulnerable** | The tracker confirms the installed version is older than the fix. |
| 🔵 **Potentially vulnerable** | The tracker lists the CVE as open or undetermined for this package. |
| 🟡 **Investigation required** | The evidence is not strong enough either way. |
| 🟢 **Likely safe** | No evidence of vulnerability found on this rolling-release system. |
| 🟢 **No known vulnerability** | The evidence indicates the installed version is fixed. |
| ⚪ **Data unavailable** | The tracker data could not be retrieved. |

Each finding also gets a risk score and an investigation priority, so the most urgent items stand out.

### 📰 Cyber news
- Collects security news from RSS feeds and advisories from **CERT-In**.
- Removes duplicates and shows a searchable, filterable feed on the dashboard.

### 🤖 AI security briefing (optional)
- Explains the machine's security status in plain language and suggests next steps.
- Works with Google Gemini, Groq or OpenRouter, and falls back to the next provider if one fails.
- Sends only aggregate counts, such as the number of alerts by severity. It never sends process names, package names, IP addresses or CVE IDs.
- AI output is kept separate from the risk engine and never changes its results.

### ⏱️ Automated and self-checking
- A daily scheduled job refreshes all intelligence and assessments.
- Each pipeline stage validates its own output. If a stage fails, the previous report is restored.
- The dashboard shows how fresh each data source is and flags anything out of date.

## 🚀 Installation

### Quick Start (Automated)

```bash
git clone https://github.com/J-O-B-I-N/eaglewatch-ai.git
cd eaglewatch-ai
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
sudo ./install-services.sh
```

Dashboard runs at: **http://127.0.0.1:5000**

### What gets installed

| Service | Schedule | Purpose |
|---------|----------|---------|
| `eaglewatch-dashboard` | Always running | Web dashboard |
| `eaglewatch-monitor` | Every 1 minute | System scan (processes, ports) |
| `eaglewatch-intelligence` | Every 4 hours | Threat intelligence update |

### Configure AI features (optional)

Create `.env` file with your API keys:
```bash
GEMINI_API_KEY=your_key
GROQ_API_KEY=your_key
OPENROUTER_API_KEY=your_key
```

### Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Quick Reference](docs/QUICK_REFERENCE.md)

## 🧩 How it works

```text
┌────────────────────┐   ┌───────────────────────────────┐   ┌─────────────────┐
│     Monitoring     │   │      Intelligence sources     │   │   Cyber news    │
│ processes · ports  │   │ NVD · KEV · ATT&CK · Debian   │   │ RSS · CERT-In   │
│ packages · alerts  │   │ Security Tracker              │   │                 │
└─────────┬──────────┘   └───────────────┬───────────────┘   └────────┬────────┘
          │                              │                            │
          │                 ┌────────────▼────────────┐               │
          │                 │   Assessment pipeline   │               │
          │                 │ match → evidence → risk │               │
          │                 └────────────┬────────────┘               │
          │                              │                            │
          └──────────────► Local JSON reports ◄───────────────────────┘
                                         │
                              ┌──────────▼──────────┐
                              │   Flask dashboard   │──► AI briefing (optional)
                              └─────────────────────┘
```

1. **Monitoring** records processes, network endpoints, installed packages and alerts.
2. **Collectors** download public vulnerability intelligence.
3. **The assessment pipeline** matches packages to CVEs, gathers evidence and writes the risk report.
4. **News collection** runs separately, so a news failure never affects the main pipeline.
5. **The dashboard** reads the local reports. It never scans or collects data itself.

All data stays on the machine as local reports. Only the optional AI briefing sends anything out, and it sends aggregate counts only.

## 🏗️ Tech stack

| Area | Technology |
|---|---|
| Language | Python 3 |
| Dashboard | Flask, HTML, CSS, JavaScript |
| System data | psutil, dpkg, APT |
| Data collection | Requests, feedparser, BeautifulSoup |
| Intelligence sources | NVD API, CISA KEV, MITRE ATT&CK, Debian Security Tracker, CERT-In, RSS |
| AI providers | Google Gemini, Groq, OpenRouter |
| Scheduling | systemd timer |
| Testing | unittest (280+ tests) |

## 📁 Project structure

```text
eaglewatch-ai/
├── dashboard/      Flask web dashboard
├── intelligence/   Intelligence and news collectors, update pipeline
├── monitoring/     Process, network and software inventory monitors
├── security/       Matching, evidence checks, risk engine and AI briefing
├── systemd/        Scheduled update service
└── tests/          Automated test suite
```

## ⚠️ Limitations

- Alerts are heuristics. A listening port does not mean it is reachable from outside.
- It currently targets Kali Linux. Other Debian-based systems are untested, and package assessment depends on Debian package tools.
- Matches are evidence for investigation, not proof that a vulnerability can be exploited.
- Kali backports and distribution-specific patches are only partly detected.
- AI output can be wrong or incomplete.

EagleWatch AI supports security investigation. It is not a substitute for professional security analysis or a guarantee that a system is secure.

## 🗺️ Roadmap

- [x] System and network monitoring
- [x] NVD, CISA KEV, ATT&CK and Debian Security Tracker collection
- [x] Evidence-based vulnerability assessment
- [x] Cyber news and CERT-In advisories
- [x] Optional AI security briefing
- [x] Scheduled, self-validating update pipeline
- [x] Installation scripts and systemd automation
- [x] User documentation (installation, troubleshooting)
- [x] Remote agent monitoring for multiple hosts
- [x] Plain-English AI briefings for non-technical users
- [ ] Historical trends for monitoring data
- [ ] Support for other Linux distributions
- [ ] Stronger detection of Kali backports
- [ ] HTTPS for remote agent communication

## 👤 Author

Built by [J-O-B-I-N](https://github.com/J-O-B-I-N).
