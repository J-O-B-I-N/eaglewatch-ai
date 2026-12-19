# EagleWatch AI — Project Context

## Purpose and Objectives

EagleWatch AI is a defensive security monitoring dashboard for Linux systems (primarily Kali Linux). It combines:

1. **Local system monitoring** — Tracks processes, network endpoints, and installed packages
2. **Vulnerability intelligence** — Collects data from NVD, CISA KEV, MITRE ATT&CK, and Debian Security Tracker
3. **Evidence-based assessment** — Matches installed packages against known exploited vulnerabilities
4. **Threat intelligence feeds** — Aggregates cyber security news from RSS feeds and CERT-In
5. **Optional AI briefing** — Explains security status in plain English using external AI providers

The goal is to give a single, unified view of a machine's security posture without requiring the user to check multiple tools and databases separately.

## Main Features

### Implemented and Working

- Real-time process and network endpoint monitoring
- Detection of services listening on wildcard addresses (0.0.0.0, ::)
- High CPU/memory usage alerts
- Software inventory from dpkg
- Vulnerability matching against CISA KEV catalog
- Evidence gathering from multiple sources (Debian tracker, changelogs, NVD)
- Risk scoring and investigation priority assignment
- Cyber news aggregation with filtering
- AI security briefing (Gemini, Groq, OpenRouter)
- Remote agent monitoring for multiple hosts
- Systemd automation for unattended operation

### Key Differentiators

- **Evidence-based**: Never claims a vulnerability without supporting evidence
- **Local-first**: All data stored as local JSON reports
- **Privacy-conscious**: AI briefing sends only aggregate counts, never package names or IPs
- **Self-validating**: Each pipeline stage validates its output

## Technology Stack

| Component | Technology |
|-----------|------------|
| Language | Python 3.10+ |
| Web Framework | Flask 3.x |
| Frontend | HTML, CSS, vanilla JavaScript |
| System Data | psutil, dpkg, APT |
| HTTP Client | requests |
| RSS Parsing | feedparser |
| HTML Parsing | BeautifulSoup4 |
| Testing | pytest (283 tests) |
| Scheduling | systemd timers |
| AI Providers | Google Gemini, Groq, OpenRouter |

## Project Structure

```
eaglewatch-ai/
├── dashboard/              # Flask web application
│   ├── app.py              # Main Flask app with API endpoints
│   ├── templates/          # HTML templates (single-page dashboard)
│   └── static/             # Static assets
├── intelligence/           # Data collectors and pipeline
│   ├── auto_update.py      # Main pipeline orchestrator
│   ├── nvd_collector.py    # NVD CVE collector
│   ├── kev_collector.py    # CISA KEV collector
│   ├── attack_collector.py # MITRE ATT&CK collector
│   ├── debian_security_collector.py  # Debian tracker
│   ├── news_collector.py   # RSS news collector
│   ├── certin_collector.py # CERT-In advisory collector
│   └── combined_news.py    # News deduplication and merge
├── monitoring/             # Local system monitoring
│   ├── system_monitor.py   # Combined system scan
│   ├── port_monitor.py     # Network endpoint detection
│   ├── process_monitor.py  # Process enumeration
│   └── software_inventory.py # Package listing
├── security/               # Assessment and analysis
│   ├── risk_engine.py      # Main vulnerability assessment
│   ├── vulnerability_matcher.py # Package-to-CVE matching
│   ├── ai_briefing.py      # AI provider integration
│   ├── ai_assessment.py    # AI assessment generation
│   ├── anomaly_detector.py # Network/process alerts
│   ├── debian_version.py   # Debian version comparison
│   └── changelog_checker.py # Changelog evidence
├── systemd/                # Service definitions
├── tests/                  # Test suite (283 tests)
├── reports/                # Generated JSON reports (gitignored)
├── docs/                   # User documentation
├── remote_agent.py         # Standalone agent for remote hosts
├── install-services.sh     # Systemd installation script
└── start.sh                # Manual startup script
```

## Target Environment

- **Primary**: Kali Linux (rolling release)
- **Secondary**: Debian-based distributions (untested)
- **Python**: 3.10 or higher
- **Privileges**: Root required for full process visibility in monitoring
