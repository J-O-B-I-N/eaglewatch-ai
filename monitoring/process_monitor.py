
import psutil
import json
import time
from datetime import datetime
from pathlib import Path

# One shared measurement window for all processes.
CPU_SAMPLE_SECONDS = 1.0


def scan_processes():

    # CPU usage is measured between two readings. Start every measurement,
    # wait once, then collect, instead of waiting for each process in turn.
    processes = []

    for process in psutil.process_iter():

        try:
            process.cpu_percent(interval=None)
            processes.append(process)

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    time.sleep(CPU_SAMPLE_SECONDS)

    results = []

    for process in processes:

        try:
            # Read CPU first so later lookups do not stretch its window.
            cpu_percent = process.cpu_percent(interval=None)

            # Skip processes that ended, or whose PID now belongs to another.
            if not process.is_running():
                continue

            info = process.as_dict(
                ["pid", "name", "username", "status", "memory_info"]
            )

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
                "cpu_percent": cpu_percent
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
