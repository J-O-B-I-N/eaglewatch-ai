
import json
from datetime import datetime
from pathlib import Path

from monitoring.port_monitor import scan_ports
from monitoring.process_monitor import scan_processes

from security.anomaly_detector import (
    detect_process_anomalies,
    detect_network_anomalies
)


def generate_system_report():

    print("\n===== EagleWatch AI =====")
    print("Starting system security scan...\n")

    # Collect network information
    ports = scan_ports()

    # Collect process information
    processes = scan_processes()

    # Analyse collected information
    process_alerts = detect_process_anomalies(processes)
    network_alerts = detect_network_anomalies(ports)

    all_alerts = process_alerts + network_alerts

    # Generate combined report
    report = {
        "tool": "EagleWatch AI",
        "scan_time": datetime.now().astimezone().isoformat(),

        "network": {
            "total_network_endpoints": len(ports),
            "ports": ports
        },

        "process_monitoring": {
            "total_processes": len(processes),
            "processes": processes
        },

        "security_analysis": {
            "total_alerts": len(all_alerts),
            "alerts": all_alerts
        }
    }

    # Save report
    Path("reports").mkdir(exist_ok=True)

    report_path = Path("reports/system_report.json")

    with report_path.open("w") as file:
        json.dump(report, file, indent=4)

    # Display results
    print("System scan completed.")
    print("Network endpoints:", len(ports))
    print("Processes detected:", len(processes))
    print("Security alerts:", len(all_alerts))

    for alert in all_alerts:
        print(
            f'{alert["severity"]} | '
            f'{alert["type"]} | '
            f'{alert["message"]}'
        )

    print("\nReport saved to:", report_path)


if __name__ == "__main__":
    generate_system_report()
