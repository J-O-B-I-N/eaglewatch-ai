
def detect_process_anomalies(processes):

    alerts = []

    for process in processes:

        if process["cpu_percent"] > 80:

            alerts.append({
                "type": "HIGH_CPU",
                "process": process["name"],
                "pid": process["pid"],
                "severity": "WARNING",
                "message": "Process has high CPU usage."
            })

        if process["memory_mb"] > 1024:

            alerts.append({
                "type": "HIGH_MEMORY",
                "process": process["name"],
                "pid": process["pid"],
                "severity": "WARNING",
                "message": "Process is using more than 1 GB memory."
            })

    return alerts


def detect_network_anomalies(ports):

    alerts = []

    for port in ports:

        if (
            port["protocol"] == "TCP"
            and port["local_address"] == "0.0.0.0"
        ):

            alerts.append({
                "type": "NETWORK_EXPOSURE",
                "port": port["port"],
                "process": port["process"],
                "severity": "WARNING",
                "message": (
                    "TCP service is listening on all IPv4 interfaces. "
                    "Review whether this exposure is necessary."
                )
            })

    return alerts
