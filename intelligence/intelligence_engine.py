
import json
from pathlib import Path


REPORT_DIR = Path("reports")


def load_report(filename):
    report_path = REPORT_DIR / filename

    if not report_path.exists():
        print("Report not found:", report_path)
        return None

    try:
        with report_path.open("r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError) as error:
        print("Error reading", filename, ":", error)
        return None


def load_all_intelligence():
    print("\n===== EagleWatch AI Intelligence Engine =====")

    nvd = load_report("nvd_report.json")
    kev = load_report("kev_report.json")
    attack = load_report("attack_report.json")

    return {
        "nvd": nvd,
        "kev": kev,
        "attack": attack
    }


def display_summary(intelligence):
    print("\n===== Intelligence Summary =====")

    nvd = intelligence["nvd"]
    kev = intelligence["kev"]
    attack = intelligence["attack"]

    if nvd is not None:
        print(
            "NVD vulnerabilities:",
            nvd.get("total_cves", 0)
        )
    else:
        print("NVD data unavailable")

    if kev is not None:
        print(
            "CISA known exploited vulnerabilities:",
            kev.get("total_vulnerabilities", 0)
        )
    else:
        print("CISA KEV data unavailable")

    if attack is not None:
        print(
            "MITRE ATT&CK techniques:",
            attack.get("total_techniques", 0)
        )
    else:
        print("MITRE ATT&CK data unavailable")


if __name__ == "__main__":
    intelligence = load_all_intelligence()
    display_summary(intelligence)
