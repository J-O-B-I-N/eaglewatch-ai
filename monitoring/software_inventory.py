
import subprocess
import json
from pathlib import Path
from datetime import datetime, timezone


def get_installed_software():
    print("\n===== EagleWatch AI Software Inventory =====")
    print("Scanning installed Debian packages...")

    try:
        result = subprocess.run(
            [
                "dpkg-query",
                "-W",
                "-f=${binary:Package}\t${Version}\t${source:Package}\t${Architecture}\n"
            ],
            capture_output=True,
            text=True,
            check=True
        )

        software_list = []

        for line in result.stdout.splitlines():
            parts = line.split("\t")

            if len(parts) == 4:
                software_list.append({
                    "name": parts[0],
                    "version": parts[1],
                    "source_package": parts[2] or parts[0],
                    "architecture": parts[3]
                })

        return software_list

    except subprocess.CalledProcessError as error:
        print("Software inventory error:", error)
        return None

    except FileNotFoundError:
        print("dpkg-query was not found.")
        return None


def save_inventory(software_list):
    if software_list is None:
        return

    Path("reports").mkdir(exist_ok=True)

    report = {
        "tool": "EagleWatch AI",
        "source": "Kali Linux dpkg package database",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_packages": len(software_list),
        "software": software_list
    }

    report_path = Path("reports/software_inventory.json")

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("Installed packages:", len(software_list))
    print("Inventory saved to:", report_path)


if __name__ == "__main__":
    software = get_installed_software()

    if software is not None:
        save_inventory(software)

        print("\nFirst 15 installed packages:")

        for package in software[:15]:
            print(
                package["name"],
                "| Version:", package["version"],
                "| Source:", package["source_package"],
                "| Architecture:", package["architecture"]
            )
