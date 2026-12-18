# EagleWatch AI — Project Documentation

## Project Overview

**Project Name:** EagleWatch AI  
**Type:** Defensive Cybersecurity Monitoring and Threat Intelligence Platform  
**Platform:** Kali Linux (Debian-based)  
**Language:** Python 3  
**Author:** Jobin K J  
**Status:** In Development  

### Abstract

EagleWatch AI is a local security monitoring platform that integrates real-time system surveillance with public vulnerability intelligence. It monitors Linux processes, network endpoints, and installed packages, correlates them with known exploited vulnerabilities (KEV), and presents findings through a unified web dashboard. The system uses evidence-based assessment to determine vulnerability status, reducing false positives through multi-source validation.

---

## Problem Statement

Security professionals face fragmented tooling:
- System monitoring tools show processes and ports but not vulnerabilities
- Vulnerability databases list CVEs but don't know what's installed locally
- News feeds report threats but don't correlate with local exposure
- Manual correlation is time-consuming and error-prone

**EagleWatch AI solves this by bringing these sources together on one machine, answering:**
- Which services are exposed to the network?
- Do installed packages match actively exploited vulnerabilities?
- How strong is the evidence that a package is affected or already fixed?
- What is happening in the wider threat landscape today?

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              EagleWatch AI                                  │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌──────────────────┐   ┌────────────────────────┐   ┌──────────────────┐  │
│  │    MONITORING    │   │    INTELLIGENCE        │   │    CYBER NEWS    │  │
│  │                  │   │                        │   │                  │  │
│  │  • Processes     │   │  • NVD (CVEs)          │   │  • RSS Feeds     │  │
│  │  • Network Ports │   │  • CISA KEV            │   │  • CERT-In       │  │
│  │  • Software      │   │  • MITRE ATT&CK        │   │                  │  │
│  │  • Anomalies     │   │  • Debian Tracker      │   │                  │  │
│  └────────┬─────────┘   └───────────┬────────────┘   └────────┬─────────┘  │
│           │                         │                         │            │
│           │         ┌───────────────▼───────────────┐         │            │
│           │         │    ASSESSMENT PIPELINE        │         │            │
│           │         │                               │         │            │
│           │         │  1. Package ↔ CVE Matching    │         │            │
│           │         │  2. Evidence Collection       │         │            │
│           │         │  3. Version Comparison        │         │            │
│           │         │  4. Risk Scoring              │         │            │
│           │         └───────────────┬───────────────┘         │            │
│           │                         │                         │            │
│           └─────────────► JSON REPORTS ◄──────────────────────┘            │
│                                │                                            │
│                     ┌──────────▼──────────┐                                │
│                     │   FLASK DASHBOARD   │                                │
│                     │                     │                                │
│                     │  • Real-time View   │──────► AI Briefing (Optional)  │
│                     │  • Alert Panel      │        (Gemini/Groq/OpenRouter)│
│                     │  • News Feed        │                                │
│                     │  • Remote Agents    │                                │
│                     └─────────────────────┘                                │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Module Breakdown

### 1. Monitoring Module (`monitoring/`)

| File | Purpose | Key Functions |
|------|---------|---------------|
| `system_monitor.py` | Orchestrates system scans | `generate_system_report()` |
| `port_monitor.py` | Scans TCP/UDP endpoints | `scan_ports()` |
| `process_monitor.py` | Monitors running processes | `scan_processes()` |
| `software_inventory.py` | Inventories installed packages | `save_inventory()` |
| `auto_monitor.py` | Scheduled monitoring trigger | - |

**Output:** `reports/system_report.json`, `reports/software_inventory.json`

### 2. Intelligence Module (`intelligence/`)

| File | Purpose | Data Source |
|------|---------|-------------|
| `nvd_collector.py` | Recent CVE collection | NVD API |
| `kev_collector.py` | Known Exploited Vulnerabilities | CISA KEV Catalog |
| `attack_collector.py` | ATT&CK techniques | MITRE ATT&CK |
| `debian_security_collector.py` | Fixed version tracking | Debian Security Tracker |
| `cve_enricher.py` | CVE detail enrichment | NVD API |
| `news_collector.py` | Security news | RSS feeds |
| `certin_collector.py` | Indian advisories | CERT-In |
| `combined_news.py` | News aggregation | Multiple sources |
| `auto_update.py` | Pipeline orchestration | All collectors |

**Output:** `reports/nvd_report.json`, `reports/kev_report.json`, `reports/attack_report.json`, `reports/debian_security_report.json`

### 3. Security Module (`security/`)

| File | Purpose | Lines |
|------|---------|-------|
| `risk_engine.py` | Core assessment logic | 1,299 |
| `ai_briefing.py` | AI-powered summaries | 613 |
| `ai_assessment.py` | Consolidated AI analysis | 420 |
| `anomaly_detector.py` | Process/network anomalies | 110 |
| `vulnerability_matcher.py` | Package ↔ CVE matching | 95 |
| `evidence_validator.py` | Multi-source validation | 90 |
| `version_checker.py` | Debian version comparison | 90 |
| `debian_version.py` | Version parsing | 35 |
| `changelog_checker.py` | APT changelog analysis | 200 |
| `trivy_scanner.py` | Trivy integration | 190 |

**Output:** `reports/risk_report.json`

### 4. Dashboard Module (`dashboard/`)

| File | Purpose |
|------|---------|
| `app.py` | Flask web application (769 lines) |
| `templates/index.html` | Single-page dashboard UI |
| `static/` | CSS, JavaScript assets |

**Features:**
- Real-time data refresh (15-second interval)
- Alert panel with severity indicators
- Vulnerability assessment table
- Cyber news feed with filtering
- Remote agent support
- AI briefing generation (optional)

### 5. Remote Agent (`remote_agent.py`)

Standalone script for monitoring remote machines:
- No external dependencies (uses stdlib only)
- Sends JSON reports to dashboard via HTTP
- Token-based authentication
- Configurable reporting interval

---

## Data Flow

```
1. COLLECTION PHASE
   ├── System Monitor → processes, ports, packages
   ├── NVD Collector → recent CVEs
   ├── KEV Collector → exploited vulnerabilities
   ├── Debian Tracker → fixed versions
   └── News Collectors → security articles

2. MATCHING PHASE
   ├── Package names matched to KEV CVEs
   ├── Version ranges checked against NVD
   └── Installed versions compared to fixed versions

3. EVIDENCE PHASE
   ├── Debian Tracker: fixed version comparison
   ├── NVD: version range validation
   ├── Changelog: CVE fix mentions
   └── APT: update availability

4. ASSESSMENT PHASE
   ├── Status assignment (Vulnerable/Potentially/Investigation/Fixed)
   ├── Risk scoring (0-100)
   ├── Investigation priority ranking
   └── Report generation

5. PRESENTATION PHASE
   ├── Dashboard reads JSON reports
   ├── AI briefing generated on demand
   └── Alerts displayed by severity
```

---

## Vulnerability Status Definitions

| Status | Icon | Meaning |
|--------|------|---------|
| Vulnerable | 🔴 | Installed version is older than the fix |
| Potentially Vulnerable | 🔵 | Tracker lists CVE as open/undetermined |
| Investigation Required | 🟡 | Evidence is inconclusive |
| No Known Vulnerability | 🟢 | Installed version includes the fix |
| Data Unavailable | ⚪ | Tracker data could not be retrieved |

---

## Technology Stack

| Component | Technology |
|-----------|------------|
| **Language** | Python 3.10+ |
| **Web Framework** | Flask |
| **Frontend** | HTML5, CSS3, Vanilla JavaScript |
| **System Data** | psutil, dpkg, APT |
| **HTTP Client** | requests |
| **RSS Parsing** | feedparser |
| **HTML Parsing** | BeautifulSoup4 |
| **Scheduling** | systemd timer |
| **Testing** | unittest (283 tests) |
| **AI Providers** | Google Gemini, Groq, OpenRouter |

---

## Intelligence Sources

| Source | URL | Data Type |
|--------|-----|-----------|
| NVD | nvd.nist.gov | CVE details, severity, versions |
| CISA KEV | cisa.gov/known-exploited-vulnerabilities | Actively exploited CVEs |
| MITRE ATT&CK | attack.mitre.org | Threat techniques |
| Debian Security | security-tracker.debian.org | Fixed versions per release |
| CERT-In | cert-in.org.in | Indian advisories |
| RSS Feeds | Various | Security news |

---

## File Structure

```
eaglewatch-ai/
├── dashboard/
│   ├── app.py                 # Flask application (769 lines)
│   ├── templates/
│   │   └── index.html         # Dashboard UI
│   └── static/                # Assets
│
├── intelligence/
│   ├── auto_update.py         # Pipeline orchestrator (799 lines)
│   ├── nvd_collector.py       # NVD CVE collector
│   ├── kev_collector.py       # CISA KEV collector
│   ├── attack_collector.py    # ATT&CK collector
│   ├── debian_security_collector.py  # Debian tracker (406 lines)
│   ├── cve_enricher.py        # CVE detail enrichment
│   ├── news_collector.py      # RSS feed collector
│   ├── certin_collector.py    # CERT-In collector
│   └── combined_news.py       # News aggregation
│
├── monitoring/
│   ├── system_monitor.py      # System scan orchestrator
│   ├── port_monitor.py        # Network endpoint scanner
│   ├── process_monitor.py     # Process scanner
│   ├── software_inventory.py  # Package inventory
│   └── auto_monitor.py        # Scheduled trigger
│
├── security/
│   ├── risk_engine.py         # Core assessment (1,299 lines)
│   ├── ai_briefing.py         # AI summaries (613 lines)
│   ├── ai_assessment.py       # Consolidated AI analysis
│   ├── anomaly_detector.py    # Anomaly detection
│   ├── vulnerability_matcher.py  # CVE matching
│   ├── evidence_validator.py  # Evidence validation
│   ├── version_checker.py     # Version comparison
│   ├── debian_version.py      # Debian version parsing
│   ├── changelog_checker.py   # Changelog analysis
│   └── trivy_scanner.py       # Trivy integration
│
├── reports/                   # Generated JSON reports
│   ├── system_report.json
│   ├── software_inventory.json
│   ├── nvd_report.json
│   ├── kev_report.json
│   ├── attack_report.json
│   ├── debian_security_report.json
│   ├── risk_report.json
│   └── remote/                # Remote agent reports
│
├── tests/                     # 283 automated tests
│   ├── test_risk_engine_tracker.py
│   ├── test_debian_security_collector.py
│   ├── test_anomaly_detector.py
│   └── ...
│
├── systemd/
│   ├── eaglewatch-intelligence.service
│   └── eaglewatch-intelligence.timer
│
├── remote_agent.py            # Standalone remote agent
├── eaglewatch_dev.py          # Development utilities
├── .env                       # API keys (not committed)
└── README.md
```

---

## Report Files Generated

| File | Size (typical) | Purpose |
|------|----------------|---------|
| `system_report.json` | 50 KB | Current system state |
| `software_inventory.json` | 600 KB | Installed packages |
| `debian_security_report.json` | 66 MB | Full Debian tracker data |
| `kev_report.json` | 2 MB | KEV catalog |
| `nvd_report.json` | 20 KB | Recent CVEs |
| `attack_report.json` | 1.2 MB | ATT&CK techniques |
| `risk_report.json` | 800 KB | Vulnerability assessments |
| `combined_cyber_news_report.json` | 80 KB | Aggregated news |
| `intelligence_update_status.json` | 4 KB | Pipeline status |

---

## Security Features

### Alert Types
- **HIGH_CPU**: Process using >80% CPU
- **HIGH_MEMORY**: Process using excessive memory
- **SUSPICIOUS_PORT**: Risky port open (21, 23, 69, 111, etc.)
- **BIND_ALL_INTERFACES**: Service listening on 0.0.0.0

### Evidence Validation
1. **Debian Tracker**: Authoritative fixed version
2. **NVD Version Ranges**: CPE-based matching
3. **Changelog Analysis**: CVE mentions in APT changelog
4. **APT Status**: Whether updates are available

### Privacy
- All data stays local (no telemetry)
- AI briefing sends only aggregate counts (no names, IPs, or CVE IDs)
- Remote agent uses token authentication
- Dashboard binds to localhost by default

---

## Remote Monitoring Feature

### Architecture
```
┌─────────────────┐         HTTP POST          ┌─────────────────┐
│  Remote Agent   │  ───────────────────────►  │    Dashboard    │
│  (Target VM)    │   X-Agent-Token header     │   (Main Host)   │
│                 │   JSON system report       │                 │
│  remote_agent.py│                            │  /api/agent-report
└─────────────────┘                            └─────────────────┘
                                                       │
                                               ┌───────▼───────┐
                                               │ KEV Matching  │
                                               │ & Assessment  │
                                               └───────────────┘
```

### Agent Features
- Zero dependencies (Python stdlib only)
- Scans: installed packages, ports, processes, anomalies
- System info: hostname, OS, kernel, uptime
- Configurable interval (`--interval 60`)
- Token authentication

### Dashboard Features
- `/api/agent-report` — Receives reports + triggers vulnerability assessment
- `/api/remote-hosts` — Lists available remote hosts
- `/api/ai-assessment` — Supports host-specific analysis
- Host selector dropdown in UI
- Per-host report storage with risk assessment
- Shared news feed and intelligence data
- Host-specific AI analysis

---

## Scheduled Updates

**Timer:** `systemd/eaglewatch-intelligence.timer`  
**Schedule:** Daily at 02:00  
**Timeout:** 45 minutes  

### Pipeline Stages
1. NVD Collection
2. KEV Collection
3. ATT&CK Collection
4. Debian Tracker Collection
5. CVE Enrichment
6. Software Inventory
7. Risk Assessment
8. News Collection

Each stage validates its output. Failed stages restore previous data.

---

## AI Integration (Optional)

### Supported Providers
1. **Google Gemini** (primary)
2. **Groq** (fallback)
3. **OpenRouter** (fallback)

### Configuration
```bash
# .env file
GEMINI_API_KEY=your-key
GROQ_API_KEY=your-key
OPENROUTER_API_KEY=your-key
```

### Privacy Guarantees
- Sends only aggregate counts
- Never sends: process names, package names, IP addresses, CVE IDs
- AI output is separate from risk engine (never changes assessments)

---

## Testing

**Test Count:** 283 tests  
**Framework:** unittest  
**Coverage Areas:**
- Risk engine logic
- Debian version comparison
- Anomaly detection
- Dashboard API responses
- News URL validation
- Trivy integration

### Running Tests
```bash
cd /home/kali/eaglewatch-ai
python3 -m pytest tests/ -v
```

---

## Installation & Usage

### Prerequisites
- Kali Linux (or Debian-based)
- Python 3.10+
- psutil, Flask, requests, feedparser, beautifulsoup4

### Quick Start
```bash
# 1. Clone and setup
cd /home/kali/eaglewatch-ai
python3 -m venv venv
source venv/bin/activate
pip install flask psutil requests feedparser beautifulsoup4

# 2. Run initial data collection
python3 -m monitoring.system_monitor
python3 -m intelligence.auto_update

# 3. Start dashboard
PYTHONPATH=$PWD python3 dashboard/app.py

# 4. Open browser
# http://127.0.0.1:5000
```

### Remote Agent Setup
```bash
# On target machine
python3 remote_agent.py --server http://DASHBOARD_IP:5000 --token SECRET --interval 60
```

---

## Limitations

1. Alerts are heuristics — a listening port doesn't mean it's reachable externally
2. Targets Kali Linux — other Debian systems are untested
3. Matches are evidence for investigation, not proof of exploitability
4. Kali backports and distribution patches are only partly detected
5. AI output can be wrong or incomplete
6. Remote agent sends data over HTTP (use HTTPS in production)

---

## Future Roadmap

- [x] System and network monitoring
- [x] NVD, CISA KEV, ATT&CK, Debian Tracker collection
- [x] Evidence-based vulnerability assessment
- [x] Cyber news and CERT-In advisories
- [x] Optional AI security briefing
- [x] Scheduled, self-validating update pipeline
- [x] Remote agent monitoring
- [ ] Installation package and user guide
- [ ] Historical trends for monitoring data
- [ ] Support for other Linux distributions
- [ ] Stronger detection of Kali backports
- [ ] HTTPS for remote agents

---

## Code Statistics

| Metric | Value |
|--------|-------|
| Python Files | 52 |
| Lines of Code (key modules) | ~8,000 |
| Test Cases | 283 |
| Report Files Generated | 12 |
| Intelligence Sources | 6 |

---

## Author

**Jobin K J**  
GitHub: [J-O-B-I-N](https://github.com/J-O-B-I-N)

---

*Document generated: December 2026*
