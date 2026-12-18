#!/usr/bin/env python3
"""
EagleWatch Remote Agent

Runs on a remote machine and sends system reports to the dashboard.

Usage:
    python remote_agent.py --server http://dashboard:5000 --token SECRET
    python remote_agent.py --server http://dashboard:5000 --token SECRET --interval 300
"""

import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime


def get_hostname():
    return socket.gethostname()


def run_cmd(cmd, timeout=30):
    """Run a shell command and return stdout."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    except (subprocess.TimeoutExpired, OSError):
        return ""


def get_system_info():
    """Collect system information."""
    return {
        "hostname": get_hostname(),
        "kernel": run_cmd("uname -r"),
        "os": run_cmd("cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'\"' -f2") or run_cmd("uname -o"),
        "uptime": run_cmd("uptime -p 2>/dev/null") or run_cmd("uptime"),
        "architecture": run_cmd("uname -m"),
    }


def scan_ports():
    """Scan open ports using ss with process info."""
    ports = []
    # Use ss -tulnp for process info (may need root for full details)
    raw = run_cmd("ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || netstat -tulnp 2>/dev/null")
    for line in raw.split("\n"):
        if "LISTEN" in line or "UNCONN" in line:
            parts = line.split()
            if len(parts) >= 5:
                # Parse local address:port
                addr_part = parts[4] if len(parts) > 4 else parts[3]
                if ":" in addr_part:
                    addr, port = addr_part.rsplit(":", 1)
                    # Try to extract process name from last column
                    process = ""
                    if "users:" in line:
                        import re
                        match = re.search(r'users:\(\("([^"]+)"', line)
                        if match:
                            process = match.group(1)
                    ports.append({
                        "protocol": "TCP" if "tcp" in line.lower() else "UDP",
                        "local_address": addr,
                        "port": int(port) if port.isdigit() else port,
                        "status": "LISTEN" if "LISTEN" in line else "BOUND",
                        "process": process
                    })
    return ports


def scan_packages():
    """Scan installed packages."""
    packages = []
    # Try dpkg first (Debian/Ubuntu/Kali), then rpm
    raw = run_cmd("dpkg-query -W -f='${Package}|${Version}|${Status}\\n' 2>/dev/null", timeout=60)
    if raw:
        for line in raw.split("\n"):
            parts = line.split("|")
            if len(parts) >= 3 and "installed" in parts[2].lower():
                packages.append({
                    "name": parts[0],
                    "version": parts[1],
                })
    else:
        # Fallback to rpm
        raw = run_cmd("rpm -qa --queryformat '%{NAME}|%{VERSION}-%{RELEASE}\\n' 2>/dev/null", timeout=60)
        for line in raw.split("\n"):
            parts = line.split("|")
            if len(parts) >= 2:
                packages.append({
                    "name": parts[0],
                    "version": parts[1],
                })
    return packages


def scan_processes():
    """Scan running processes."""
    processes = []
    raw = run_cmd("ps aux --no-headers 2>/dev/null")
    for line in raw.split("\n")[:100]:  # Limit to 100 processes
        parts = line.split(None, 10)
        if len(parts) >= 11:
            try:
                processes.append({
                    "pid": int(parts[1]),
                    "name": parts[10].split()[0] if parts[10] else "",
                    "username": parts[0],
                    "cpu_percent": float(parts[2]) if parts[2].replace(".", "").isdigit() else 0,
                    "memory_mb": float(parts[3]) if parts[3].replace(".", "").isdigit() else 0
                })
            except (ValueError, IndexError):
                continue
    return processes


def detect_alerts(ports, processes):
    """Basic anomaly detection."""
    alerts = []

    # High CPU processes
    for proc in processes:
        if proc.get("cpu_percent", 0) > 80:
            alerts.append({
                "type": "HIGH_CPU",
                "severity": "WARNING",
                "process": proc.get("name", ""),
                "message": f"Process {proc.get('name')} using {proc.get('cpu_percent')}% CPU"
            })

    # Suspicious ports
    suspicious_ports = {21, 23, 69, 111, 512, 513, 514, 1099, 2049, 6000, 6667}
    for port_info in ports:
        port = port_info.get("port")
        if isinstance(port, int) and port in suspicious_ports:
            alerts.append({
                "type": "SUSPICIOUS_PORT",
                "severity": "WARNING",
                "port": port,
                "protocol": port_info.get("protocol", ""),
                "message": f"Potentially risky port {port} open"
            })

    return alerts


def generate_report():
    """Generate system report in dashboard format."""
    system_info = get_system_info()
    ports = scan_ports()
    processes = scan_processes()
    packages = scan_packages()
    alerts = detect_alerts(ports, processes)

    return {
        "hostname": system_info["hostname"],
        "tool": "EagleWatch Remote Agent",
        "scan_time": datetime.now().astimezone().isoformat(),
        "system_info": system_info,
        "network": {
            "total_network_endpoints": len(ports),
            "ports": ports
        },
        "process_monitoring": {
            "total_processes": len(processes),
            "processes": processes
        },
        "security_analysis": {
            "total_alerts": len(alerts),
            "alerts": alerts
        },
        "software": {
            "total_packages": len(packages),
            "packages": packages
        }
    }


def send_report(server_url, token, report):
    """Send report to dashboard."""
    url = server_url.rstrip("/") + "/api/agent-report"
    data = json.dumps(report).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "X-Agent-Token": token
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            return result.get("success", False), None
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return False, f"HTTP {e.code}: {body}"
    except urllib.error.URLError as e:
        return False, str(e.reason)
    except Exception as e:
        return False, str(e)


def main():
    parser = argparse.ArgumentParser(description="EagleWatch Remote Agent")
    parser.add_argument("--server", required=True, help="Dashboard URL (e.g. http://192.168.1.10:5000)")
    parser.add_argument("--token", required=True, help="Agent authentication token")
    parser.add_argument("--interval", type=int, default=0, help="Run every N seconds (0=once)")
    parser.add_argument("--quiet", action="store_true", help="Suppress output")
    args = parser.parse_args()

    def log(msg):
        if not args.quiet:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")

    while True:
        log(f"Scanning system...")
        report = generate_report()
        log(f"Found {report['software']['total_packages']} packages, "
            f"{report['network']['total_network_endpoints']} ports, "
            f"{report['process_monitoring']['total_processes']} processes, "
            f"{report['security_analysis']['total_alerts']} alerts")

        log(f"Sending to {args.server}...")
        success, error = send_report(args.server, args.token, report)

        if success:
            log("Report sent successfully")
        else:
            log(f"Failed to send: {error}")

        if args.interval <= 0:
            break

        log(f"Sleeping {args.interval}s...")
        time.sleep(args.interval)

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
