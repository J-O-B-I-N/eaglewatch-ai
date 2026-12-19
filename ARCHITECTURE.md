# EagleWatch AI — Architecture

## High-Level Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              HOST MACHINE                                │
│                                                                          │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────────────┐   │
│  │  Monitoring  │    │ Intelligence │    │        Dashboard         │   │
│  │  (systemd)   │    │  (systemd)   │    │     (Flask + HTML)       │   │
│  │              │    │              │    │                          │   │
│  │ - processes  │    │ - NVD        │    │ GET  /                   │   │
│  │ - ports      │    │ - KEV        │    │ GET  /api/dashboard      │   │
│  │ - packages   │    │ - ATT&CK     │    │ POST /api/security-brief │   │
│  │ - alerts     │    │ - Debian     │    │ POST /api/ai-assessment  │   │
│  └──────┬───────┘    │ - News       │    │ POST /api/agent-report   │   │
│         │            │ - Risk       │    │ GET  /api/remote-hosts   │   │
│         │            └──────┬───────┘    └────────────▲─────────────┘   │
│         │                   │                         │                  │
│         └─────────► reports/ ◄────────────────────────┘                  │
│                     (JSON files)                                         │
└─────────────────────────────────────────────────────────────────────────┘
                                    ▲
                                    │ HTTP POST /api/agent-report
                                    │
┌───────────────────────────────────┴─────────────────────────────────────┐
│                           REMOTE MACHINES                                │
│                                                                          │
│   ┌─────────────────┐         ┌─────────────────┐                       │
│   │ remote_agent.py │         │ remote_agent.py │                       │
│   │ - packages      │         │ - packages      │                       │
│   │ - ports         │         │ - ports         │                       │
│   │ - processes     │         │ - processes     │                       │
│   │ - system info   │         │ - system info   │                       │
│   └─────────────────┘         └─────────────────┘                       │
└─────────────────────────────────────────────────────────────────────────┘
```

## Backend Architecture

### Flask Application (`dashboard/app.py`)

The dashboard is a single Flask application serving both the HTML interface and JSON APIs.

**Key Functions:**
- `get_dashboard_data()` — Aggregates all reports into dashboard payload
- `get_remote_dashboard_data(hostname)` — Loads remote agent data
- `get_service_status()` — Checks system health and freshness
- `get_alert_details()` — Formats security alerts for display

**API Endpoints:**

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/` | GET | Serve dashboard HTML |
| `/api/dashboard` | GET | Dashboard data JSON |
| `/api/dashboard?host=<name>` | GET | Remote host data |
| `/api/dashboard?view=compact` | GET | Minimal data for refresh |
| `/api/security-briefing` | POST | Generate AI briefing |
| `/api/ai-assessment` | POST | Generate AI assessment |
| `/api/agent-report` | POST | Receive remote agent report |
| `/api/remote-hosts` | GET | List available remote hosts |

### Intelligence Pipeline (`intelligence/auto_update.py`)

Orchestrates data collection and assessment in stages:

```
Stage 1: Collectors (parallel-safe)
├── NVD collector (35s delay after)
├── KEV collector
└── ATT&CK collector

Stage 2: Assessment Pipeline (sequential)
├── Software Inventory
├── Vulnerability Matching
├── CVE Enrichment
├── Kali Package Evidence
├── Debian Security Tracker
├── Changelog Evidence
├── Evidence Validation
└── Risk Assessment

Stage 3: News (independent)
├── RSS News
├── CERT-In Advisories
└── Combined News
```

**Failure Handling:**
- Each stage validates its output
- Failed stage restores previous report
- Pipeline status saved to `intelligence_update_status.json`

### Vulnerability Assessment (`security/risk_engine.py`)

**Input:**
- `vulnerability_candidates.json` — Package-CVE matches
- `kev_report.json` — KEV catalog
- `debian_security_report.json` — Fixed versions
- `validated_evidence.json` — Changelog evidence

**Process:**
1. Build lookup indices for tracker, KEV, evidence
2. For each candidate:
   - Check Debian tracker for version status
   - Check changelog for fix mentions
   - Evaluate NVD version ranges
   - Determine final vulnerability status
   - Calculate risk score and priority

**Output Statuses:**
- `VULNERABLE` — Confirmed vulnerable
- `POTENTIALLY VULNERABLE` — Uncertain, needs review
- `INVESTIGATION REQUIRED` — Insufficient evidence
- `LIKELY SAFE` — No evidence of vulnerability
- `NO KNOWN VULNERABILITY DETECTED` — Evidence shows safe
- `DATA UNAVAILABLE` — Missing data

**Key Function:** `determine_vulnerability_status()` (lines 195-273)

### Remote Agent (`remote_agent.py`)

Standalone Python script for remote machines.

**Capabilities:**
- Enumerate installed packages (dpkg)
- Scan listening ports (psutil)
- List processes
- Gather system info (hostname, OS, kernel)

**Communication:**
- Sends JSON POST to `/api/agent-report`
- Authenticates with `X-Agent-Token` header
- Can run continuously with `--interval` flag

**Data Flow:**
```
remote_agent.py → HTTP POST → /api/agent-report → reports/remote/<hostname>.json
                                                 → assess_remote_packages()
                                                 → reports/remote/<hostname>_risk.json
```

## Dashboard Architecture

### Frontend (`dashboard/templates/index.html`)

Single-page application with:
- CSS variables for theming
- Vanilla JavaScript (no frameworks)
- 15-second auto-refresh via `setInterval`

**Key UI Sections:**
1. Header with host selector
2. Active Alerts panel
3. Security Overview (stats + bar)
4. AI Security Assistant
5. Main workspace (Security Results + News)
6. Lower workspace (System Monitoring + Pipeline)

**JavaScript Functions:**
- `refreshDashboard()` — Fetches `/api/dashboard` and updates UI
- `updateAssessmentChart()` — Renders security stats
- `renderAlerts()` — Renders alert cards
- `renderPorts()` — Renders listening ports list
- `renderNews()` — Renders news feed with filtering
- `generateSecurityBriefing()` — Calls AI briefing API

## Data Storage

All data stored as JSON files in `reports/`:

| File | Producer | Consumer |
|------|----------|----------|
| `system_report.json` | `monitoring/system_monitor.py` | Dashboard |
| `software_inventory.json` | `monitoring/software_inventory.py` | Risk engine |
| `vulnerability_candidates.json` | `vulnerability_matcher.py` | Risk engine |
| `risk_report.json` | `risk_engine.py` | Dashboard |
| `kev_report.json` | `kev_collector.py` | Risk engine |
| `nvd_report.json` | `nvd_collector.py` | Enrichment |
| `debian_security_report.json` | `debian_security_collector.py` | Risk engine |
| `combined_cyber_news_report.json` | `combined_news.py` | Dashboard |
| `intelligence_update_status.json` | `auto_update.py` | Dashboard |
| `remote/<hostname>.json` | Remote agent | Dashboard |
| `remote/<hostname>_risk.json` | `app.py` | Dashboard |

## Important Source Files

| File | Lines | Responsibility |
|------|-------|----------------|
| `dashboard/app.py` | ~1020 | Flask app, all APIs |
| `dashboard/templates/index.html` | ~1350 | UI + JavaScript |
| `security/risk_engine.py` | ~1200 | Vulnerability assessment |
| `security/ai_briefing.py` | ~650 | AI provider integration |
| `intelligence/auto_update.py` | ~350 | Pipeline orchestration |
| `intelligence/debian_security_collector.py` | ~400 | Debian tracker |
| `monitoring/system_monitor.py` | ~80 | Combined system scan |
| `remote_agent.py` | ~180 | Remote agent |
