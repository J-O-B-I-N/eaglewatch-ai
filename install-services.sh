#!/bin/bash
# Install EagleWatch AI systemd services
# Run with: sudo ./install-services.sh

set -e

SYSTEMD_DIR="/etc/systemd/system"
PROJECT_DIR="/home/kali/eaglewatch-ai"

echo "Installing EagleWatch AI services..."

# Copy service files
cp "$PROJECT_DIR/systemd/eaglewatch-dashboard.service" "$SYSTEMD_DIR/"
cp "$PROJECT_DIR/systemd/eaglewatch-monitor.service" "$SYSTEMD_DIR/"
cp "$PROJECT_DIR/systemd/eaglewatch-monitor.timer" "$SYSTEMD_DIR/"
cp "$PROJECT_DIR/systemd/eaglewatch-intelligence.service" "$SYSTEMD_DIR/"
cp "$PROJECT_DIR/systemd/eaglewatch-intelligence.timer" "$SYSTEMD_DIR/"

# Reload systemd
systemctl daemon-reload

# Enable and start services
systemctl enable --now eaglewatch-dashboard.service
systemctl enable --now eaglewatch-monitor.timer
systemctl enable --now eaglewatch-intelligence.timer

# Run initial scans
echo "Running initial system scan..."
systemctl start eaglewatch-monitor.service

echo "Running initial intelligence update..."
systemctl start eaglewatch-intelligence.service

echo ""
echo "========================================"
echo "EagleWatch AI installed successfully!"
echo "========================================"
echo ""
echo "Dashboard:    http://127.0.0.1:5000"
echo "Status:       sudo systemctl status eaglewatch-dashboard"
echo "Logs:         sudo journalctl -u eaglewatch-dashboard -f"
echo ""
echo "Auto-updates:"
echo "  - System monitor: every 5 minutes"
echo "  - Intelligence:   daily at 2:00 AM"
echo ""
