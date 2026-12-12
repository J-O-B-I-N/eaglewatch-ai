# 🦅 EagleWatch AI

### AI-Assisted Linux Security Monitoring & Threat Intelligence Platform

EagleWatch AI is a Python-based defensive cybersecurity project designed to monitor Linux systems, collect vulnerability intelligence, identify potential security risks, and present security information through a web dashboard.

The project combines system monitoring, vulnerability intelligence, software inventory, heuristic analysis, and automated risk assessment in one platform.

> **Project status:** Core monitoring, intelligence collection, vulnerability assessment, automation, and dashboard features implemented.

---

## 🚀 Features

### 1. System Monitoring
- Monitor running processes.
- Identify TCP listening ports and UDP endpoints.
- Collect system monitoring information.
- Generate periodic system reports.
- Detect selected suspicious conditions using heuristic rules.

### 2. Threat Intelligence Collection
Integrates information from:

- **NVD:** National Vulnerability Database.
- **CISA KEV:** Known Exploited Vulnerabilities Catalog.
- **MITRE ATT&CK:** Adversary tactics and techniques.

### 3. Software Inventory
- Collect installed Linux package information.
- Identify installed package versions.
- Generate a local software inventory.

### 4. Vulnerability Assessment
- Match installed package names against vulnerability intelligence.
- Enrich candidate CVEs with NVD information.
- Evaluate applicable version ranges where product identity and version data permit.
- Compare package versions against local APT candidate versions.
- Generate risk assessment reports.

**Important:** A candidate match is not proof of a vulnerability. Distribution-specific patches, backports, product identity differences, and incomplete version information can affect assessment results.

### 5. Automated Intelligence Updates
The automated intelligence pipeline performs:

1. NVD vulnerability collection.
2. CISA KEV collection.
3. MITRE ATT&CK collection.
4. Software inventory generation.
5. Vulnerability candidate matching.
6. CVE enrichment.
7. Risk assessment.

The pipeline records execution status and reports successful, failed, or skipped stages.

### 6. Web Dashboard
Built using Flask, the dashboard displays:

- NVD vulnerability records.
- CISA KEV records.
- MITRE ATT&CK techniques.
- Installed software packages.
- Risk assessments.
- Confirmed vulnerability count.
- System alerts.
- Network endpoints.
- Running processes.
- Last system scan in IST.
- Automated collector and pipeline status.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Kali Linux | Development and monitoring environment |
| psutil | System and process monitoring |
| Requests | API and intelligence collection |
| Flask | Web dashboard |
| NVD API | Vulnerability intelligence |
| CISA KEV | Exploited vulnerability intelligence |
| MITRE ATT&CK | Threat intelligence |
| dpkg-query | Software inventory |
| APT | Package version information |
| Cron | Scheduled automation |
| Git & GitHub | Version control |

---

## 📁 Project Structure

```text
eaglewatch-ai/
│
├── monitoring/
│   ├── port_monitor.py
│   ├── process_monitor.py
│   ├── system_monitor.py
│   ├── software_inventory.py
│   └── auto_monitor.py
│
├── security/
│   ├── anomaly_detector.py
│   ├── vulnerability_matcher.py
│   ├── risk_engine.py
│   ├── version_checker.py
│   ├── distro_checker.py
│   └── kali_package_checker.py
│
├── intelligence/
│   ├── nvd_collector.py
│   ├── kev_collector.py
│   ├── attack_collector.py
│   ├── intelligence_engine.py
│   ├── cve_enricher.py
│   └── auto_update.py
│
├── dashboard/
│   ├── app.py
│   └── templates/
│       └── index.html
│
├── reports/
├── logs/
├── backups/
├── .gitignore
└── README.md
```

---

## ⚙️ Installation

### Requirements
- Kali Linux or a compatible Debian-based Linux distribution.
- Python 3.
- Git.
- Internet connection for intelligence collection.

### Clone the repository

```bash
git clone https://github.com/J-O-B-I-N/eaglewatch-ai.git

cd eaglewatch-ai
```

### Create a virtual environment

```bash
python -m venv venv

source venv/bin/activate
```

### Install dependencies

```bash
pip install psutil requests flask
```

---

## ▶️ Running EagleWatch AI

### Run system monitoring

```bash
python -m monitoring.system_monitor
```

### Run software inventory

```bash
python -m monitoring.software_inventory
```

### Run vulnerability intelligence collection

```bash
python -m intelligence.auto_update
```

### Start the dashboard

```bash
python -m dashboard.app
```

Open the dashboard in your browser:

```text
http://127.0.0.1:5000
```

---

## ⏰ Automated Monitoring

Cron is configured to schedule:

| Task | Schedule |
|---|---|
| System monitoring | Every 5 minutes |
| Intelligence update | Daily at 2:00 AM IST |

Example cron configuration:

```cron
0 2 * * * cd /home/kali/eaglewatch-ai && /home/kali/eaglewatch-ai/venv/bin/python -m intelligence.auto_update >> /home/kali/eaglewatch-ai/logs/intelligence_update.log 2>&1

*/5 * * * * cd /home/kali/eaglewatch-ai && /home/kali/eaglewatch-ai/venv/bin/python -m monitoring.system_monitor >> /home/kali/eaglewatch-ai/logs/system_monitor.log 2>&1
```

Scheduled jobs execute only while the virtual machine is running.

---

## 📊 Current Development Status

| Component | Status |
|---|---|
| Process monitoring | Implemented |
| Port monitoring | Implemented |
| System monitoring | Implemented |
| Heuristic anomaly detection | Implemented |
| NVD collector | Implemented |
| CISA KEV collector | Implemented |
| MITRE ATT&CK collector | Implemented |
| Software inventory | Implemented |
| Vulnerability matching | Implemented |
| CVE enrichment | Implemented |
| Version assessment | Implemented |
| Kali package checking | Implemented |
| Risk assessment engine | Implemented |
| Automated intelligence pipeline | Implemented |
| Cron scheduling | Configured |
| Flask dashboard | Implemented |
| Dashboard update status | Implemented |
| IST scan timestamp | Implemented |

---

## 🔒 Security and Limitations

- Designed for defensive monitoring and authorized systems.
- Uses heuristic rules; alerts are not definitive proof of malicious activity.
- Vulnerability candidates require further verification.
- Kali-specific patch status may remain unverified when authoritative distribution-specific advisory information is unavailable.
- External intelligence services may impose API rate limits.
- Local reports and logs may contain system information and should remain private.
- API keys, passwords, access tokens, and sensitive reports must not be committed to GitHub.

---

## 🎯 Future Improvements

- AI-assisted security report explanations.
- Improved anomaly detection.
- More comprehensive vulnerability verification.
- Historical monitoring and trend analysis.
- Advanced dashboard visualizations.
- Alert notifications.
- Improved distribution-specific vulnerability intelligence.

---

## 👨‍💻 Author

**GitHub:** [J-O-B-I-N](https://github.com/J-O-B-I-N)

**Repository:** [EagleWatch AI](https://github.com/J-O-B-I-N/eaglewatch-ai)

---

*EagleWatch AI — Monitor. Detect. Analyze. Protect.*
