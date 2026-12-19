# EagleWatch AI Troubleshooting Guide

## Common Issues and Solutions

### Dashboard not accessible

**Symptom:** Cannot open http://127.0.0.1:5000

**Solutions:**
```bash
# Check if service is running
sudo systemctl status eaglewatch-dashboard

# Restart the service
sudo systemctl restart eaglewatch-dashboard

# Check logs for errors
sudo journalctl -u eaglewatch-dashboard -f
```

---

### Process names show "Unknown" in alerts

**Symptom:** Port 22 shows "Process: Unknown" instead of "sshd"

**Cause:** System monitor needs root privileges to see process names for all ports.

**Solution:**
```bash
# Trigger a manual scan with root
sudo systemctl start eaglewatch-monitor
```

The timer runs as root automatically, so this should fix itself within 1 minute.

---

### AI Briefing fails or shows error

**Symptom:** "AI briefing failed" or "not configured" error

**Solutions:**

1. Check API keys are set:
```bash
cat .env  # Should show GEMINI_API_KEY, GROQ_API_KEY, etc.
```

2. Restart dashboard to reload environment:
```bash
sudo systemctl restart eaglewatch-dashboard
```

3. Check for rate limits (HTTP 429):
```bash
sudo journalctl -u eaglewatch-dashboard | grep "429"
```
Wait a few minutes and try again.

---

### Intelligence update fails

**Symptom:** "Job failed" when running intelligence update

**Solutions:**

1. Reset and retry:
```bash
sudo systemctl reset-failed eaglewatch-intelligence.service
sudo systemctl start eaglewatch-intelligence.service
```

2. Check logs:
```bash
sudo journalctl -u eaglewatch-intelligence -f
```

3. Check network connectivity:
```bash
curl -I https://services.nvd.nist.gov
```

---

### Service won't start (rate limited)

**Symptom:** "start of the service was attempted too often"

**Solution:**
```bash
sudo systemctl reset-failed eaglewatch-intelligence.service
sudo systemctl start eaglewatch-intelligence.service
```

---

### Dashboard shows stale data

**Symptom:** "STALE" status or old timestamps

**Solutions:**

1. Run manual intelligence update:
```bash
sudo systemctl start eaglewatch-intelligence.service
```

2. Check timer is active:
```bash
sudo systemctl list-timers | grep eaglewatch
```

3. Re-enable timer if needed:
```bash
sudo systemctl enable --now eaglewatch-intelligence.timer
```

---

### View listening ports not showing

**Symptom:** "View listening ports" section missing or empty

**Solution:**
```bash
# Restart dashboard to load updated code
sudo systemctl restart eaglewatch-dashboard

# Hard refresh browser
# Press Ctrl+Shift+R (or Cmd+Shift+R on Mac)
```

---

### Module not found errors

**Symptom:** "ModuleNotFoundError: No module named 'monitoring'"

**Solution:** Run as a module from the project root:
```bash
cd /home/kali/eaglewatch-ai
source venv/bin/activate
python -m monitoring.system_monitor  # Correct
# NOT: python monitoring/system_monitor.py
```

---

## Checking Logs

```bash
# Dashboard logs
sudo journalctl -u eaglewatch-dashboard -f

# System monitor logs
sudo journalctl -u eaglewatch-monitor -f

# Intelligence update logs
sudo journalctl -u eaglewatch-intelligence -f

# All EagleWatch logs
sudo journalctl | grep -i eaglewatch
```

## Resetting Everything

If all else fails, reinstall:
```bash
cd /home/kali/eaglewatch-ai
sudo ./install-services.sh
```
