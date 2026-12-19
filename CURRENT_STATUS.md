# EagleWatch AI — Current Status

## Features: Fully Working

### System Monitoring
- Process enumeration with CPU/memory tracking ✅
- Network endpoint detection (TCP listeners, UDP bindings) ✅
- Process name resolution (requires root) ✅
- High CPU/memory alerts ✅
- Network exposure warnings ✅
- Software inventory from dpkg ✅

### Intelligence Collection
- NVD recent CVE collection ✅
- CISA KEV catalog collection ✅
- MITRE ATT&CK techniques ✅
- Debian Security Tracker ✅
- RSS cyber news feeds ✅
- CERT-In advisories ✅
- News deduplication and merging ✅

### Vulnerability Assessment
- Package-to-KEV matching ✅
- Debian tracker version comparison ✅
- Changelog evidence extraction ✅
- Multi-source evidence aggregation ✅
- Risk scoring ✅
- Investigation priority assignment ✅

### Dashboard
- Real-time auto-refresh (15 seconds) ✅
- Security Overview panel with stats ✅
- Active Alerts panel ✅
- View Listening Ports ✅
- Cyber Threat Intelligence feed ✅
- AI Security Briefing ✅
- System Monitoring stats ✅
- Remote host selector ✅

### Automation
- systemd dashboard service ✅
- systemd monitor timer (1 minute) ✅
- systemd intelligence timer (4 hours) ✅
- One-command installation ✅

## Features: Partially Working

### Remote Agent Monitoring
- Agent sends reports ✅
- Host appears in dropdown ✅
- Basic KEV matching on remote packages ✅
- **Limitation**: Uses simplified version comparison (string compare)
- **Missing**: Full risk engine logic not ported to remote assessment

### AI Briefing
- Works with Gemini, Groq, OpenRouter ✅
- Plain-English output ✅
- **Limitation**: Requires API keys in `.env`
- **Limitation**: Subject to provider rate limits

## Known Bugs and Limitations

### Process Names Show "Unknown"
- **Cause**: System monitor not running as root
- **Fix**: Run via systemd (runs as root) or use `sudo`

### Remote Assessment Simplified
- Uses basic string comparison for versions
- Does not handle Debian epochs properly
- Full `risk_engine.py` logic not applied to remote data

### Trivy Integration Inactive
- Files exist but not used in pipeline
- Trivy scans app dependencies, not apt packages
- Debian tracker provides better coverage for system packages

### Version Comparison Edge Cases
- Kali backports may not be detected correctly
- Debian epochs (`1:2.3.4`) handled but not exhaustively tested

## Test Results

```bash
$ python -m pytest tests/ -v
========================= 283 passed in X.XXs =========================
```

All 283 tests passing as of commit `22d8365`.

## Current Schedules

| Service | Interval | Status |
|---------|----------|--------|
| Dashboard | Always running | Active |
| System Monitor | Every 1 minute | Active |
| Intelligence Update | Every 4 hours | Active |

Verify with:
```bash
sudo systemctl list-timers | grep eaglewatch
```

## Report Files Generated

| Report | Source | Refresh |
|--------|--------|---------|
| `system_report.json` | Local monitoring | 1 min |
| `risk_report.json` | Assessment pipeline | 4 hours |
| `kev_report.json` | CISA | 4 hours |
| `nvd_report.json` | NVD | 4 hours |
| `debian_security_report.json` | Debian tracker | 4 hours |
| `combined_cyber_news_report.json` | RSS + CERT-In | 4 hours |
| `intelligence_update_status.json` | Pipeline status | 4 hours |

## Environment Variables

Required for AI features (in `.env`):
```
GEMINI_API_KEY=...
GROQ_API_KEY=...
OPENROUTER_API_KEY=...
```

Optional:
```
FLASK_HOST=127.0.0.1
FLASK_PORT=5000
EAGLEWATCH_AGENT_TOKEN=... (for remote agents)
```
