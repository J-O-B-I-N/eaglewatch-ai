# EagleWatch AI — Developer Handover

**Date:** December 2026  
**Last Session:** Remote agent monitoring implementation  
**Repository:** https://github.com/J-O-B-I-N/eaglewatch-ai

---

## Current State

The project is a working security monitoring dashboard with:
- Local system monitoring (processes, ports, packages, alerts)
- Vulnerability intelligence (NVD, KEV, MITRE ATT&CK, Debian Security Tracker)
- Evidence-based vulnerability assessment
- Cyber news aggregation (RSS + CERT-In)
- Optional AI security briefing (Gemini/Groq/OpenRouter)
- **NEW: Remote agent monitoring for multiple hosts**

### Recent Changes (This Session)

1. **Removed SSH-based remote scanning** — was storing credentials in memory
2. **Added `remote_agent.py`** — standalone Python script for target machines
3. **Added remote vulnerability assessment** — KEV matching on remote packages
4. **Added host-specific AI analysis** — separate analysis per host
5. **Shared news/intel** — remote hosts see host's collected intelligence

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

### Host Machine
```bash
cd /home/kali/eaglewatch-ai
source venv/bin/activate

# Start dashboard (localhost only)
PYTHONPATH=$PWD python3 dashboard/app.py

# Start dashboard (allow remote agents)
PYTHONPATH=$PWD EAGLEWATCH_AGENT_TOKEN=<secret> FLASK_HOST=0.0.0.0 python3 dashboard/app.py

# Run intelligence update
python3 -m intelligence.auto_update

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
