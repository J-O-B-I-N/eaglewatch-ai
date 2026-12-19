# EagleWatch AI — Agent Entry Point

**Read this first before modifying any code.**

This document is for AI coding assistants (Claude Code, OpenCode, Aider, Cursor, Google Antigravity, etc.) continuing development on EagleWatch AI.

---

## Before You Start

1. **Read these documents in order:**
   - `PROJECT_CONTEXT.md` — What the project does and why
   - `ARCHITECTURE.md` — How it's built, data flow, key files
   - `CURRENT_STATUS.md` — What works, what doesn't, known bugs
   - `DECISIONS.md` — Why things are built this way (DO NOT REDESIGN)
   - `NEXT_STEPS.md` — What to work on next

2. **Inspect the actual code** before making changes:
   ```bash
   # Key files to understand
   cat dashboard/app.py | head -100
   cat security/risk_engine.py | head -100
   cat intelligence/auto_update.py | head -50
   ```

3. **Run the tests** to verify the current state:
   ```bash
   cd /home/kali/eaglewatch-ai
   source venv/bin/activate
   python -m pytest tests/ -v
   ```

4. **Check the dashboard** is working:
   ```bash
   sudo systemctl status eaglewatch-dashboard
   # Open http://127.0.0.1:5000
   ```

---

## Rules for Continuing Development

### Preserve the Current Architecture

- **Local JSON storage** — Do not add a database
- **Evidence-based assessment** — Do not simplify to binary vulnerable/safe
- **Privacy-preserving AI** — Never send package names or IPs to AI providers
- **Agent-based remotes** — Do not reintroduce SSH credential handling
- **Vanilla JS dashboard** — Do not add React/Vue/frameworks
- **systemd automation** — Do not replace with cron or Python schedulers

### Before Modifying Code

1. Read `DECISIONS.md` to understand why things are built this way
2. Check if the file has tests in `tests/`
3. Run the existing tests first
4. Understand the data flow from `ARCHITECTURE.md`

### After Modifying Code

1. Run the full test suite: `python -m pytest tests/ -v`
2. Test the dashboard manually: `sudo systemctl restart eaglewatch-dashboard`
3. Check logs: `sudo journalctl -u eaglewatch-dashboard -f`

---

## Quick Reference

### Start the Dashboard
```bash
sudo systemctl start eaglewatch-dashboard
# Access at http://127.0.0.1:5000
```

### Run Manual Scans
```bash
sudo systemctl start eaglewatch-monitor      # System scan
sudo systemctl start eaglewatch-intelligence # Intel update
```

### Check Service Status
```bash
sudo systemctl status eaglewatch-dashboard
sudo systemctl list-timers | grep eaglewatch
```

### View Logs
```bash
sudo journalctl -u eaglewatch-dashboard -f
sudo journalctl -u eaglewatch-monitor -f
```

### Run Tests
```bash
source venv/bin/activate
python -m pytest tests/ -v
```

---

## Current Development Focus

See `NEXT_STEPS.md` for the exact next tasks. Summary:

1. **High Priority:** Improve remote vulnerability assessment (port full risk engine logic)
2. **Medium:** Add HTTPS for remote agents
3. **Medium:** Add historical trend tracking
4. **Low:** Improve Kali backport detection

---

## File Map

| File | Purpose | Modify? |
|------|---------|---------|
| `dashboard/app.py` | Flask app, all APIs | Yes, carefully |
| `dashboard/templates/index.html` | UI + JavaScript | Yes |
| `security/risk_engine.py` | Core assessment logic | Carefully |
| `security/ai_briefing.py` | AI provider integration | Yes |
| `intelligence/auto_update.py` | Pipeline orchestrator | Carefully |
| `remote_agent.py` | Remote host agent | Yes |
| `tests/` | Test suite (283 tests) | Add tests |
| `docs/` | User documentation | Yes |
| `systemd/` | Service definitions | Yes |

---

## Do Not

- Commit credentials or API keys
- Add external databases
- Add JavaScript frameworks
- Change vulnerability status names
- Remove evidence requirements
- Send identifiable data to AI providers
- Skip running tests

---

## Contact

**Author:** Jobin K J  
**Repository:** https://github.com/J-O-B-I-N/eaglewatch-ai

---

*This handover was prepared for AI coding assistant continuity. Last updated: December 2026.*
