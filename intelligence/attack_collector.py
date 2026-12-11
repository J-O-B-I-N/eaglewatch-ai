
import requests
import json
from pathlib import Path
from datetime import datetime, timezone

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/"
    "attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)


def fetch_attack():
    print("\n===== EagleWatch AI =====")
    print("Connecting to MITRE ATT&CK...")

    try:
        response = requests.get(ATTACK_URL, timeout=60)
        response.raise_for_status()

        data = response.json()
        objects = data.get("objects", [])

        techniques = []

        for item in objects:
            if item.get("type") != "attack-pattern":
                continue

            if item.get("revoked", False):
                continue

            if item.get("x_mitre_deprecated", False):
                continue

            external_ids = []

            for reference in item.get("external_references", []):
                if reference.get("source_name") == "mitre-attack":
                    external_ids.append(reference.get("external_id"))

            techniques.append({
                "technique_id": external_ids[0] if external_ids else None,
                "name": item.get("name"),
                "description": item.get("description", ""),
                "platforms": item.get("x_mitre_platforms", []),
                "tactics": [
                    phase.get("phase_name")
                    for phase in item.get("kill_chain_phases", [])
                    if phase.get("kill_chain_name") == "mitre-attack"
                ]
            })

        print("ATT&CK techniques collected:", len(techniques))

        return techniques

    except requests.RequestException as error:
        print("MITRE connection error:", error)
        return None

    except ValueError as error:
        print("Could not decode MITRE response:", error)
        return None


def save_attack(techniques):
    if techniques is None:
        return

    Path("reports").mkdir(exist_ok=True)

    report = {
        "tool": "EagleWatch AI",
        "source": "MITRE ATT&CK Enterprise",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "total_techniques": len(techniques),
        "techniques": techniques
    }

    report_path = Path("reports/attack_report.json")

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("ATT&CK report saved to:", report_path)


if __name__ == "__main__":
    techniques = fetch_attack()

    if techniques is not None:
        save_attack(techniques)

        print("\nFirst 10 ATT&CK techniques:")

        for item in techniques[:10]:
            print(
                item["technique_id"],
                "|",
                item["name"],
                "| Tactics:",
                ", ".join(item["tactics"])
            )
