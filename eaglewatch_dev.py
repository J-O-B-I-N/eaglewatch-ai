#!/usr/bin/env python3
"""
EagleWatch AI local development helper.

Features:
- Run safe project diagnostics.
- Compile-check Python files.
- Back up a target before installing an approved replacement.
- Ask for confirmation before changing any project file.
- Roll back automatically if the replacement fails its compile check.

This helper does not connect to the internet or upload reports.
"""

from __future__ import annotations

import argparse
import compileall
import datetime as dt
import re
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BACKUP_DIR = ROOT / "backups"
REPORT_DIR = ROOT / "reports"


def project_path(value: str) -> Path:
    candidate = (ROOT / value).resolve()
    if candidate != ROOT and ROOT not in candidate.parents:
        raise ValueError("Path must stay inside the EagleWatch project.")
    return candidate


def run_command(command: list[str], *, cwd: Path = ROOT) -> int:
    print("\n$", " ".join(command), flush=True)
    result = subprocess.run(command, cwd=cwd, check=False)
    return result.returncode


def diagnostics() -> int:
    print("===== EagleWatch AI diagnostics =====")
    print("Project:", ROOT)
    print("Python:", sys.version.split()[0])

    checks = [
        ("Project directory", ROOT.is_dir()),
        ("Monitoring package", (ROOT / "monitoring").is_dir()),
        ("Security package", (ROOT / "security").is_dir()),
        ("Intelligence package", (ROOT / "intelligence").is_dir()),
        ("Reports directory", REPORT_DIR.is_dir()),
        ("Backups directory", BACKUP_DIR.is_dir()),
        ("Risk engine", (ROOT / "security/risk_engine.py").is_file()),
        ("Version checker", (ROOT / "security/version_checker.py").is_file()),
    ]

    for label, passed in checks:
        print(f"[{'OK' if passed else 'MISSING'}] {label}")

    print("\nGit status:")
    git_status = run_command(["git", "status", "--short", "--branch"])
    if git_status != 0:
        print("Git status unavailable (is Git installed and this a repository?)")

    print("\nPython syntax check:")
    compile_ok = compileall.compile_dir(
        str(ROOT),
        quiet=1,
        force=True,
        rx=re.compile(r".*/(venv|backups|reports|logs)/.*"),
    )
    print("[OK] Python files compile" if compile_ok else "[ERROR] Syntax errors found")
    return 0 if compile_ok else 1


def compile_file(path: Path) -> bool:
    try:
        source = path.read_text(encoding="utf-8")
        compile(source, str(path), "exec")
        return True
    except (OSError, SyntaxError, UnicodeError) as exc:
        print(f"[ERROR] Compile check failed: {exc}")
        return False


def apply_file(staged_value: str, target_value: str) -> int:
    staged = project_path(staged_value)
    target = project_path(target_value)

    if not staged.is_file():
        print("[ERROR] Replacement file not found:", staged)
        return 1
    if not target.parent.is_dir():
        print("[ERROR] Target directory does not exist:", target.parent)
        return 1
    if staged == target:
        print("[ERROR] Staged file and target must be different files.")
        return 1

    if not compile_file(staged):
        print("[STOP] Replacement was not installed.")
        return 1

    print("\nReplacement:", staged.relative_to(ROOT))
    print("Target:     ", target.relative_to(ROOT))
    print("The staged file passed its Python syntax check.")
    answer = input("\nInstall this replacement? Type YES to continue: ").strip()
    if answer != "YES":
        print("Cancelled. No project files changed.")
        return 0

    BACKUP_DIR.mkdir(exist_ok=True)
    timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup = BACKUP_DIR / f"{target.name}.{timestamp}.bak"

    existed = target.exists()
    if existed:
        shutil.copy2(target, backup)
        print("Backup saved:", backup.relative_to(ROOT))
    else:
        print("Target does not exist yet; no previous file to back up.")

    temporary = target.with_name(target.name + ".eaglewatch_tmp")
    try:
        shutil.copy2(staged, temporary)
        temporary.replace(target)

        if not compile_file(target):
            raise RuntimeError("Installed target failed its syntax check.")

        print("[OK] Replacement installed and syntax check passed.")
        print("Backup retained:", backup.relative_to(ROOT) if existed else "not applicable")
        return 0

    except Exception as exc:
        print("[ERROR] Installation/validation failed:", exc)
        if existed and backup.exists():
            shutil.copy2(backup, target)
            print("[ROLLBACK] Original file restored.")
        elif target.exists():
            target.unlink()
            print("[ROLLBACK] Newly created target removed.")
        if temporary.exists():
            temporary.unlink()
        return 1


def test_project() -> int:
    print("===== EagleWatch AI test run =====")
    if not (ROOT / "venv" / "bin" / "python").exists():
        print("[WARNING] Project venv not found at venv/bin/python.")
    python = str(ROOT / "venv" / "bin" / "python")
    if not Path(python).exists():
        python = sys.executable

    print("\n1. Compile project Python files")
    if not compileall.compile_dir(
        str(ROOT),
        quiet=1,
        force=True,
        rx=re.compile(r".*/(venv|backups|reports|logs)/.*"),
    ):
        print("[ERROR] Syntax check failed.")
        return 1
    print("[OK] Syntax check passed.")

    print("\n2. Run version checker self-tests")
    code = run_command([python, "security/version_checker.py"])
    if code != 0:
        print("[ERROR] Version checker tests failed.")
        return code

    print("\nTests complete. The risk engine was not run automatically because it reads local reports.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safe local development helper for EagleWatch AI."
    )
    sub = parser.add_subparsers(dest="action", required=True)

    sub.add_parser("diagnostics", help="Show project and syntax diagnostics.")
    sub.add_parser("test", help="Compile project and run version checker tests.")

    apply_parser = sub.add_parser(
        "apply",
        help="Install a reviewed replacement after backup and confirmation."
    )
    apply_parser.add_argument("staged_file", help="Replacement file inside the project.")
    apply_parser.add_argument("target_file", help="Project file to replace.")

    args = parser.parse_args()

    if args.action == "diagnostics":
        return diagnostics()
    if args.action == "test":
        return test_project()
    if args.action == "apply":
        return apply_file(args.staged_file, args.target_file)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
