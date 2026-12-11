import time
import subprocess
import sys
from pathlib import Path
from datetime import datetime

PROJECT_DIR = Path(__file__).resolve().parent.parent

print("===== EagleWatch AI Auto Monitor =====")
print("Monitoring interval: 60 seconds")
print("Press Ctrl+C to stop.\n")

while True:
    print(f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Starting scan...")

    try:
        result = subprocess.run(
            [sys.executable, "-m", "monitoring.system_monitor"],
            cwd=PROJECT_DIR,
            capture_output=True,
            text=True,
            timeout=120
        )

        print(result.stdout)

        if result.returncode != 0:
            print("Scan failed:")
            print(result.stderr)

    except subprocess.TimeoutExpired:
        print("Scan timed out.")

    except Exception as error:
        print(f"Monitoring error: {error}")

        print("Next scan in 60 seconds.")

    try:
        time.sleep(60)
    except KeyboardInterrupt:
        print("\nEagleWatch AI monitoring stopped safely.")
        break
