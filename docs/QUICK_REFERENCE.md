# EagleWatch AI Quick Reference

## Service Commands

| Action | Command |
|--------|---------|
| Start dashboard | `sudo systemctl start eaglewatch-dashboard` |
| Stop dashboard | `sudo systemctl stop eaglewatch-dashboard` |
| Restart dashboard | `sudo systemctl restart eaglewatch-dashboard` |
| View dashboard status | `sudo systemctl status eaglewatch-dashboard` |
| View dashboard logs | `sudo journalctl -u eaglewatch-dashboard -f` |

## Manual Scans

| Action | Command |
|--------|---------|
| Run system scan | `sudo systemctl start eaglewatch-monitor` |
| Run intelligence update | `sudo systemctl start eaglewatch-intelligence` |

## Timer Management

| Action | Command |
|--------|---------|
| View all timers | `sudo systemctl list-timers \| grep eaglewatch` |
| Disable monitor timer | `sudo systemctl stop eaglewatch-monitor.timer` |
| Enable monitor timer | `sudo systemctl start eaglewatch-monitor.timer` |

## Current Schedule

| Task | Frequency |
|------|-----------|
| System monitor | Every 1 minute |
| Intelligence update | Every 4 hours |
| Dashboard | Always running |

## File Locations

| File | Purpose |
|------|---------|
| `/home/kali/eaglewatch-ai/.env` | API keys for AI features |
| `/home/kali/eaglewatch-ai/reports/` | Generated reports |
| `/home/kali/eaglewatch-ai/logs/` | Application logs |
| `/etc/systemd/system/eaglewatch-*.service` | Installed services |

## Dashboard URL

http://127.0.0.1:5000

## Key Features

1. **Security Overview** - Shows vulnerability status of installed software
2. **Active Alerts** - Network exposure and resource usage warnings
3. **View Listening Ports** - All open ports and their processes
4. **AI Security Briefing** - Plain-English security summary
5. **Cyber Threat Intelligence** - Latest security news and advisories
