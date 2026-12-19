# EagleWatch AI Installation Guide

## Prerequisites

- Kali Linux (or Debian-based system)
- Python 3.10+
- sudo access

## Quick Install (Automated)

```bash
cd /home/kali/eaglewatch-ai
sudo ./install-services.sh
```

This will:
- Install systemd services
- Start the dashboard (runs forever)
- Enable automatic system monitoring (every 1 minute)
- Enable automatic intelligence updates (every 4 hours)

Dashboard URL: http://127.0.0.1:5000

## Manual Install (Step by Step)

### 1. Set up Python environment

```bash
cd /home/kali/eaglewatch-ai
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure API keys (for AI features)

Create `.env` file:
```bash
GEMINI_API_KEY=your_key_here
GROQ_API_KEY=your_key_here
OPENROUTER_API_KEY=your_key_here
```

### 3. Run manually (one-time)

```bash
./start.sh
```

Or step by step:
```bash
source venv/bin/activate
set -a && source .env && set +a
sudo python -m monitoring.system_monitor
python -m intelligence.auto_update
python -m dashboard.app
```

## Verify Installation

```bash
# Check services are running
sudo systemctl status eaglewatch-dashboard
sudo systemctl status eaglewatch-monitor.timer
sudo systemctl status eaglewatch-intelligence.timer

# Check timers
sudo systemctl list-timers | grep eaglewatch
```

## Uninstall

```bash
sudo systemctl stop eaglewatch-dashboard
sudo systemctl stop eaglewatch-monitor.timer
sudo systemctl stop eaglewatch-intelligence.timer
sudo systemctl disable eaglewatch-dashboard
sudo systemctl disable eaglewatch-monitor.timer
sudo systemctl disable eaglewatch-intelligence.timer
sudo rm /etc/systemd/system/eaglewatch-*
sudo systemctl daemon-reload
```
