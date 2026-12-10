
import psutil
import json
from datetime import datetime
from pathlib import Path


def scan_processes():

    results = []

    for process in psutil.process_iter(
        ["pid", "name", "username", "status", "memory_info", "cpu_percent"]
    ):

        try:
            info = process.info

            memory_mb = 0

            if info["memory_info"]:
                memory_mb = round(
                    info["memory_info"].rss / (1024 * 1024), 2
                )

            results.append({
                "pid": info["pid"],
                "name": info["name"],
                "username": info["username"],
                "status": info["status"],
                "memory_mb": memory_mb,
"cpu_percent": process.cpu_percent(interval=0.1)
            })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return results


def generate_report():

    processes = scan_processes()

    report = {
        "tool": "EagleWatch AI",
        "scan_time": datetime.now().astimezone().isoformat(),
        "total_processes": len(processes),
        "processes": processes
    }

    Path("reports").mkdir(exist_ok=True)

    report_path = Path("reports/process_report.json")

    with report_path.open("w") as file:
        json.dump(report, file, indent=4)

    print("\n===== EagleWatch AI =====")
    print("Process monitoring completed.")
    print("Total processes found:", len(processes))
    print("Report saved to:", report_path)

    for process in processes[:10]:

        print(
    f'PID: {process["pid"]} | '
    f'Name: {process["name"]} | '
    f'CPU: {process["cpu_percent"]}% | '
    f'Memory: {process["memory_mb"]} MB'
)


if __name__ == "__main__":
    generate_report()
