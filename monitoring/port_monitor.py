
import psutil
import json
from datetime import datetime
from pathlib import Path


def scan_ports():

    results = []

    connections = psutil.net_connections(kind="inet")

    for connection in connections:

        protocol = (
            "TCP" if connection.type == 1 else "UDP"
        )

        # TCP listening sockets and UDP bound sockets
        is_active_listener = (
            connection.status == psutil.CONN_LISTEN
            if protocol == "TCP"
            else bool(connection.laddr)
        )

        if not is_active_listener:
            continue

        process_name = "Unknown"

        if connection.pid:

            try:
                process = psutil.Process(connection.pid)
                process_name = process.name()

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        results.append({

            "protocol": protocol,
            "local_address": connection.laddr.ip,
            "port": connection.laddr.port,
            "status": (
                connection.status
                if protocol == "TCP"
                else "BOUND"
            ),
            # Only whether a remote peer exists; its address is never stored.
            "remote_connected": bool(connection.raddr),
            "pid": connection.pid,
            "process": process_name

        })

    return results


def generate_report():

    ports = scan_ports()

    report = {

        "tool": "EagleWatch AI",

        "scan_time": datetime.now().astimezone().isoformat(),

        "total_listening_ports": len(ports),

        "ports": ports

    }

    Path("reports").mkdir(exist_ok=True)

    report_path = Path("reports/port_report.json")

    with report_path.open("w") as file:
        json.dump(report, file, indent=4)

    print("\n===== EagleWatch AI =====")

    print("Network monitoring completed.")

    print("Detected endpoints:", len(ports))

    print("Report saved to:", report_path)

    for port in ports:

        print(
            f'{port["protocol"]} | '
            f'Port: {port["port"]} | '
            f'Process: {port["process"]}'
        )


if __name__ == "__main__":

    generate_report()

