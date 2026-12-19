# EagleWatch AI — Developer Handover

**Date:** December 2026  
**Last Session:** Dashboard UI improvements and systemd automation  
**Repository:** https://github.com/J-O-B-I-N/eaglewatch-ai

---

## Current State

The project is a working security monitoring dashboard with:
- Local system monitoring (processes, ports, packages, alerts)
- Vulnerability intelligence (NVD, KEV, MITRE ATT&CK, Debian Security Tracker)
- Evidence-based vulnerability assessment
- Cyber news aggregation (RSS + CERT-In)
- Optional AI security briefing (Gemini/Groq/OpenRouter)
- Remote agent monitoring for multiple hosts
- **Fully automated via systemd services**

### Recent Changes (This Session)

1. **Simplified Security Overview UI** — Merged stats into single panel, removed confusing donut chart
2. **Added "LIKELY SAFE" status** — Packages with no evidence of vulnerability on rolling-release distros
3. **Added "View listening ports"** — Expandable section showing all ports and processes
4. **Process names now visible** — System monitor runs as root via systemd
5. **Plain-English AI briefings** — Rewrote prompts to avoid jargon
6. **Systemd automation** — Dashboard, monitoring, and intelligence updates run automatically
7. **Fixed staleness detection** — Manual risk engine runs no longer marked as stale
8. **Created documentation** — Installation, troubleshooting, and quick reference guides

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        HOST MACHINE                              │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐  │
│  │ Monitoring  │  │ Intelligence│  │      Dashboard          │  │
│  │ - processes │  │ - NVD       │  │ - Flask app.py          │  │
│  │ - ports     │  │ - KEV       │  │ - /api/dashboard        │  │
│  │ - packages  │  │ - ATT&CK    │  │ - /api/agent-report     │  │
│  │ - alerts    │  │ - Debian    │  │ - /api/ai-assessment    │  │
│  └─────────────┘  │ - News      │  │ - /api/remote-hosts     │  │
│                   └─────────────┘  └───────────▲─────────────┘  │
│                                                │                 │
│  reports/                                      │                 │
│  ├── system_report.json                        │                 │
│  ├── risk_report.json                          │                 │
│  ├── kev_report.json                           │                 │
│  └── remote/                                   │                 │
│      ├── <hostname>.json      ◄────────────────┤                 │
│      └── <hostname>_risk.json                  │                 │
└────────────────────────────────────────────────│─────────────────┘
                                                 │
                              HTTP POST          │
                              X-Agent-Token      │
                                                 │
┌─────────────────────────────────────────────────────────────────┐
│                      REMOTE MACHINES                             │
│  ┌─────────────────┐    ┌─────────────────┐                     │
│  │ remote_agent.py │    │ remote_agent.py │                     │
│  │ - packages      │    │ - packages      │                     │
│  │ - ports         │    │ - ports         │                     │
│  │ - processes     │    │ - processes     │                     │
│  │ - system info   │    │ - system info   │                     │
│  └─────────────────┘    └─────────────────┘                     │
└─────────────────────────────────────────────────────────────────┘
```

---

## Key Files

| File | Purpose | Lines |
|------|---------|-------|
| `dashboard/app.py` | Main Flask application | ~850 |
| `dashboard/templates/index.html` | Single-page dashboard UI | ~1400 |
| `remote_agent.py` | Standalone agent for remote hosts | ~180 |
| `security/risk_engine.py` | Core vulnerability assessment | ~1300 |
| `security/ai_briefing.py` | AI provider integration | ~600 |
| `intelligence/auto_update.py` | Pipeline orchestrator | ~800 |
| `intelligence/debian_security_collector.py` | Debian tracker | ~400 |

---

## Known Issues & Limitations

### 1. Remote Assessment Simplified
- Uses basic KEV name matching only
- No full NVD version range checking for remote hosts
- Debian tracker lookup by package name, not full version comparison
- **Fix:** Port `risk_engine.py` logic to work with remote package data

### 2. Version Comparison Naive
- Current remote assessment: `installed < fixed_version` (string compare)
- Doesn't handle Debian epoch or revision properly
- **Fix:** Use `security/debian_version.py` for proper comparison

### 3. No Historical Data
- Each agent report overwrites the previous
- No trend tracking for remote hosts
- **Fix:** Append timestamped reports or use a database

### 4. HTTP Only
- Agent sends data over HTTP (not HTTPS)
- Token visible in transit on untrusted networks
- **Fix:** Add HTTPS support or document VPN requirement

### 5. UI Doesn't Show All Remote Data
- Packages list not displayed (only count)
- Process list not displayed
- Port details not shown
- **Fix:** Add expandable sections in `index.html`

---

## Future Development Ideas

### High Priority
1. **Full vulnerability assessment for remote hosts**
   - Apply complete `risk_engine.py` logic
   - Use proper Debian version comparison
   - Include NVD version range checking

2. **HTTPS for agent communication**
   - Self-signed cert generation
   - Or integrate with Let's Encrypt

3. **Historical trends**
   - Store reports with timestamps
   - Show graphs of alerts/vulnerabilities over time

### Medium Priority
4. **Agent auto-discovery**
   - mDNS/Bonjour for local network
   - Or central registration endpoint

5. **Package diff between scans**
   - Show newly installed/removed packages
   - Alert on new vulnerable packages

6. **Remote remediation suggestions**
   - Generate apt commands for fixes
   - Export to Ansible playbook

### Low Priority / Nice to Have
7. **Multi-user authentication**
   - Login system for dashboard
   - Role-based access

8. **Email/Slack alerts**
   - Notify on new vulnerabilities
   - Daily digest

9. **Container scanning**
   - Extend agent to scan Docker images
   - Integrate with Trivy

---

## Environment Setup

### Automated Setup (Recommended)

```bash
cd /home/kali/eaglewatch-ai
sudo ./install-services.sh
```

This installs systemd services that run automatically:
- **Dashboard:** Always running at http://127.0.0.1:5000
- **System monitor:** Every 1 minute (runs as root for process visibility)
- **Intelligence update:** Every 4 hours

### Service Management

```bash
# Check status
sudo systemctl status eaglewatch-dashboard
sudo systemctl list-timers | grep eaglewatch

# Restart after code changes
sudo systemctl restart eaglewatch-dashboard

# Trigger manual scans
sudo systemctl start eaglewatch-monitor
sudo systemctl start eaglewatch-intelligence

# View logs
sudo journalctl -u eaglewatch-dashboard -f
```

### Manual Setup (Alternative)

```bash
cd /home/kali/eaglewatch-ai
source venv/bin/activate

# One-liner startup
./start.sh

# Or step by step
set -a && source .env && set +a
sudo python -m monitoring.system_monitor
python -m intelligence.auto_update
python -m dashboard.app

# Run tests
python3 -m pytest tests/ -v
```

### Remote Machine
```bash
# Copy agent
scp user@host:/home/kali/eaglewatch-ai/remote_agent.py ~/

# Run once
python3 remote_agent.py --server http://HOST_IP:5000 --token <secret>

# Run continuously (every 60 seconds)
python3 remote_agent.py --server http://HOST_IP:5000 --token <secret> --interval 60
```

---

## API Endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/` | GET | Dashboard HTML |
| `/api/dashboard` | GET | Dashboard data JSON |
| `/api/dashboard?host=<name>` | GET | Remote host data |
| `/api/agent-report` | POST | Receive agent report |
| `/api/remote-hosts` | GET | List remote hosts |
| `/api/security-briefing` | POST | AI briefing (local) |
| `/api/ai-assessment` | POST | AI assessment |
| `/api/ai-assessment` | POST `{"host":"<name>"}` | Remote AI assessment |

---

## Configuration

### Environment Variables
| Variable | Purpose | Default |
|----------|---------|---------|
| `EAGLEWATCH_AGENT_TOKEN` | Auth token for agents | (required) |
| `FLASK_HOST` | Bind address | 127.0.0.1 |
| `FLASK_PORT` | Port | 5000 |
| `GEMINI_API_KEY` | Google Gemini | (optional) |
| `GROQ_API_KEY` | Groq | (optional) |
| `OPENROUTER_API_KEY` | OpenRouter | (optional) |

### Report Directories
- `reports/` — Local reports
- `reports/remote/` — Remote agent reports
- `reports/remote/<hostname>.json` — System report
- `reports/remote/<hostname>_risk.json` — Vulnerability assessment

---

## Testing Checklist

Before deploying changes:
- [ ] `python3 -m pytest tests/ -v` — All 283 tests pass
- [ ] `python3 -m py_compile dashboard/app.py` — No syntax errors
- [ ] Test local dashboard loads
- [ ] Test remote agent sends report
- [ ] Test remote host appears in dropdown
- [ ] Test AI assessment works for both local and remote
- [ ] Check no credentials/secrets in committed code

---

## Contact

**Author:** Jobin K J  
**GitHub:** https://github.com/J-O-B-I-N  
**Repository:** https://github.com/J-O-B-I-N/eaglewatch-ai

---

*Last updated: December 2026*
