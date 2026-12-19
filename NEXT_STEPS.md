# EagleWatch AI — Next Steps

## Current State

The project is functional with:
- Full local monitoring and assessment working
- Remote agent monitoring working (simplified)
- Dashboard with real-time updates working
- Systemd automation installed and running
- 283 tests passing

## Immediate Next Tasks

### 1. Improve Remote Vulnerability Assessment (Priority: High)

**Current limitation:**
Remote hosts use simplified KEV matching with basic string version comparison.

**What needs to be done:**
- Port `security/risk_engine.py` logic to work with remote package data
- Use `security/debian_version.py` for proper Debian version comparison
- Apply same evidence-gathering (tracker, changelog) to remote packages

**Files to modify:**
- `dashboard/app.py` — `assess_remote_packages()` function (lines 563-636)

**Test command:**
```bash
# Start remote agent on another machine
python3 remote_agent.py --server http://HOST:5000 --token SECRET --once

# Check remote assessment quality
cat reports/remote/HOSTNAME_risk.json
```

### 2. Add Historical Trend Tracking (Priority: Medium)

**Current limitation:**
Each scan overwrites previous data. No trend visualization.

**What needs to be done:**
- Store timestamped snapshots of key metrics
- Add trend charts to dashboard
- Consider SQLite or time-series file storage

**Suggested approach:**
- Create `reports/history/` directory
- Save daily summaries: alert counts, vulnerability counts, package counts
- Add a "Trends" panel to dashboard

### 3. Add HTTPS for Remote Agents (Priority: Medium)

**Current limitation:**
Agent communication uses HTTP. Token visible in transit.

**What needs to be done:**
- Add self-signed certificate generation
- Configure Flask for HTTPS
- Update agent to verify certificates or allow insecure for local networks

**Files to modify:**
- `dashboard/app.py` — Add SSL context
- `remote_agent.py` — Add certificate verification options
- `docs/INSTALLATION.md` — Document HTTPS setup

### 4. Improve Kali Backport Detection (Priority: Low)

**Current limitation:**
Kali backports and distribution-specific patches not fully detected.

**What needs to be done:**
- Parse Kali-specific version suffixes
- Check if installed version contains backported fixes
- Enhance `security/debian_version.py`

## Commands to Reproduce Current State

```bash
# 1. Start services (if not running)
sudo systemctl start eaglewatch-dashboard
sudo systemctl start eaglewatch-monitor.timer
sudo systemctl start eaglewatch-intelligence.timer

# 2. Verify services
sudo systemctl status eaglewatch-dashboard
sudo systemctl list-timers | grep eaglewatch

# 3. Access dashboard
open http://127.0.0.1:5000

# 4. Run tests
cd /home/kali/eaglewatch-ai
source venv/bin/activate
python -m pytest tests/ -v

# 5. Manual intelligence update
sudo systemctl start eaglewatch-intelligence

# 6. Manual system scan
sudo systemctl start eaglewatch-monitor

# 7. Check logs
sudo journalctl -u eaglewatch-dashboard -f
```

## Recommended Implementation Order

1. **Remote assessment improvement** — Most impactful for multi-host use case
2. **HTTPS for agents** — Security requirement before production use
3. **Historical trends** — Nice to have for long-term monitoring
4. **Kali backport detection** — Edge case improvements

## Files That Should NOT Be Modified

Unless fixing bugs:
- `security/risk_engine.py` core logic (well-tested, evidence-based)
- `intelligence/auto_update.py` pipeline structure (self-validating)
- Test files unless adding new tests

## Files Safe to Extend

- `dashboard/app.py` — Add new endpoints
- `dashboard/templates/index.html` — Add UI sections
- `security/ai_briefing.py` — Adjust prompts
- `docs/` — Add documentation
