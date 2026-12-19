#!/bin/bash
cd /home/kali/eaglewatch-ai
source venv/bin/activate
set -a && source .env && set +a
sudo python -m monitoring.system_monitor
python -m intelligence.auto_update
python -m dashboard.app
