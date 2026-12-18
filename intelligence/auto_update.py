
import json
import os
import stat
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
BACKUP_DIR = BASE_DIR / "backups"
TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED = False
CURRENT_ASSESSMENT_RUN_ID = None
CURRENT_TRIVY_REQUEST_ID = None

COLLECTORS = [
    {
        "name": "NVD",
        "module": "intelligence.nvd_collector",
        "report": "nvd_report.json",
        "delay_after": 35,
    },
    {
        "name": "CISA KEV",
        "module": "intelligence.kev_collector",
        "report": "kev_report.json",
        "delay_after": 0,
    },
    {
        "name": "MITRE ATT&CK",
        "module": "intelligence.attack_collector",
        "report": "attack_report.json",
        "delay_after": 0,
    },
]

# Run these stages in order after all intelligence collectors succeed.
PIPELINE = [
    {
        "name": "Software Inventory",
        "module": "monitoring.software_inventory",
        "report": "software_inventory.json",
    },
    {
        "name": "Software Vulnerability Matching",
        "module": "security.vulnerability_matcher",
        "report": "vulnerability_candidates.json",
    },
    {
        "name": "CVE Enrichment",
        "module": "intelligence.cve_enricher",
        "report": "nvd_enrichment.json",
    },
    {
        "name": "Kali Package Evidence",
        "module": "security.kali_package_checker",
        "report": "kali_package_report.json",
    },
    {
        "name": "Debian Security Tracker",
        "module": "intelligence.debian_security_collector",
        "report": "debian_security_report.json",
    },
    {
        "name": "Changelog Evidence",
        "module": "security.changelog_checker",
        "report": "changelog_evidence.json",
    },
    {
        "name": "Validate Changelog Evidence",
        "module": "security.evidence_validator",
        "report": "validated_evidence.json",
    },
    {
        "name": "Risk Assessment",
        "module": "security.risk_engine",
        "report": "risk_report.json",
    },
]

# News refresh is optional and is recorded separately from required intelligence.
NEWS_STAGES = [
    {"name": "RSS Cyber News", "module": "intelligence.news_collector", "report": "cyber_news_report.json"},
    {"name": "CERT-In Advisories", "module": "intelligence.certin_collector", "report": "certin_report.json"},
    {"name": "Combined Cyber News", "module": "intelligence.combined_news", "report": "combined_cyber_news_report.json"},
]


def run_trivy_scanner():
    """Run Trivy independently; scanner failure never halts other stages."""
    global TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED, CURRENT_TRIVY_REQUEST_ID
    TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED = False
    CURRENT_TRIVY_REQUEST_ID = None
    assessment_run_id = CURRENT_ASSESSMENT_RUN_ID or str(uuid.uuid4())
    try:
        from security.trivy_scanner import run_scan

        result = run_scan(assessment_run_id)
    except Exception as error:
        # Keep exception details out of logs and status to avoid leaking
        # command/environment data that may contain sensitive strings.
        result = {
            "name": "Trivy vulnerability scan",
            "module": "security.trivy_scanner",
            "status": "FAILED",
            "message": f"Optional scanner failed ({type(error).__name__}).",
            "available": False,
            "assessment_run_id": assessment_run_id,
        }
    if result.get("status") == "SUCCESS":
        if (result.get("assessment_run_id") != assessment_run_id
                or not isinstance(result.get("request_id"), str)):
            result["status"] = "FAILED"
            result["message"] = "Scan identity did not match the current assessment run."
        else:
            CURRENT_TRIVY_REQUEST_ID = result["request_id"]
    result["assessment_run_id"] = assessment_run_id

    # This current-run marker lets the risk engine ignore an older successful
    # normalized report when today's optional scan failed.
    try:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        path = REPORTS_DIR / "trivy_scan_status.json"
        descriptor, temporary = tempfile.mkstemp(
            prefix=".trivy_scan_status.", suffix=".tmp", dir=REPORTS_DIR
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                json.dump(result, output, indent=2)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, path)
            TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED = result.get("status") == "SUCCESS"
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
    except OSError:
        # Scanner status is also included in the update summary. Failure to
        # save this marker disables Trivy evidence in the current risk run.
        TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED = False
        result["status"] = "FAILED"
        result["evidence_usable"] = False
        result["message"] = (
            "Current-run scanner status could not be saved; Trivy evidence "
            "is disabled for this assessment."
        )
    return result


REPORT_SCHEMAS = {
    "intelligence.nvd_collector": {
        "lists": ("vulnerabilities",),
        "integers": ("total_cves",),
        "timestamps": ("collected_at",),
        "length_matches": {"total_cves": "vulnerabilities"},
    },
    "intelligence.kev_collector": {
        "lists": ("vulnerabilities",),
        "integers": ("total_vulnerabilities",),
        "timestamps": ("collected_at",),
        "length_matches": {
            "total_vulnerabilities": "vulnerabilities"
        },
    },
    "intelligence.attack_collector": {
        "lists": ("techniques",),
        "integers": ("total_techniques",),
        "timestamps": ("collected_at",),
        "length_matches": {"total_techniques": "techniques"},
    },
    "monitoring.software_inventory": {
        "lists": ("software",),
        "integers": ("total_packages",),
        "timestamps": ("collected_at",),
        "length_matches": {"total_packages": "software"},
    },
    "security.vulnerability_matcher": {
        "lists": ("candidates",),
        "integers": ("total_installed_packages", "total_candidates"),
        "length_matches": {"total_candidates": "candidates"},
    },
    "intelligence.cve_enricher": {
        "lists": ("vulnerabilities", "missing_cves"),
        "integers": (
            "requested_cves",
            "retrieved_cves",
            "records_with_cpe_data",
        ),
        "timestamps": ("collected_at",),
        "length_matches": {"retrieved_cves": "vulnerabilities"},
    },
    "security.kali_package_checker": {
        "lists": ("packages",),
        "integers": ("total_packages_checked",),
        "timestamps": ("checked_at",),
        "length_matches": {"total_packages_checked": "packages"},
    },
    "intelligence.debian_security_collector": {
        "lists": ("findings",),
        "integers": (
            "total_installed_packages",
            "source_packages_checked",
            "total_findings",
            "vulnerable_count",
            "uncertain_count",
        ),
        "timestamps": ("collected_at",),
        "length_matches": {"total_findings": "findings"},
    },
    "security.changelog_checker": {
        "lists": ("results",),
        "integers": ("total_candidates", "unique_checks"),
        "timestamps": ("generated_at",),
        "length_matches": {"total_candidates": "results"},
    },
    "security.evidence_validator": {
        "lists": ("results",),
        "integers": ("total_records",),
        "timestamps": ("generated_at",),
        "length_matches": {"total_records": "results"},
    },
    "security.risk_engine": {
        "lists": ("assessments",),
        "integers": (
            "total_assessments",
            "confirmed_vulnerabilities",
            "configuration_matches",
            "configuration_no_matches",
            "configuration_unknown",
            "partial_matches",
        ),
        "timestamps": ("generated_at",),
        "length_matches": {"total_assessments": "assessments"},
    },
    "intelligence.news_collector": {
        "lists": ("articles", "feed_status"),
        "integers": ("total_articles",),
        "timestamps": ("collected_at",),
        "length_matches": {"total_articles": "articles"},
    },
    "intelligence.combined_news": {
        "lists": ("articles",),
        "integers": ("total_articles", "global_rss_articles", "india_official_advisories"),
        "timestamps": ("collected_at",),
        "length_matches": {"total_articles": "articles"},
    },
    "intelligence.certin_collector": {
        "lists": ("advisories",),
        "integers": ("total_advisories",),
        "timestamps": ("collected_at",),
        "length_matches": {"total_advisories": "advisories"},
    },
}


def parse_report_timestamp(value):
    """Parse an ISO timestamp emitted by a report writer; require a timezone."""
    if not isinstance(value, str) or not value:
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return None

    return parsed.astimezone(timezone.utc)


def validate_report(report_path, stage):
    """Validate JSON and the fields emitted by this stage's report writer."""
    if not report_path.exists():
        return False, "Report file was not created.", None

    if report_path.is_symlink() or not report_path.is_file():
        return False, "Report output is not a regular file.", None

    try:
        with report_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except (json.JSONDecodeError, OSError) as error:
        return False, f"Report validation failed: {error}", None

    if not isinstance(data, dict):
        return False, "Report JSON must be an object.", None

    schema = REPORT_SCHEMAS.get(stage.get("module"))
    if schema is None:
        return False, "No report schema is defined for this stage.", None

    for field in schema.get("lists", ()):
        if not isinstance(data.get(field), list):
            return False, f"Report field '{field}' must be a list.", None

    for field in schema.get("integers", ()):
        value = data.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return False, f"Report field '{field}' must be a non-negative integer.", None

    for field in schema.get("timestamps", ()):
        if parse_report_timestamp(data.get(field)) is None:
            return False, f"Report field '{field}' must be a timezone-aware ISO timestamp.", None

    for count_field, list_field in schema.get("length_matches", {}).items():
        if data[count_field] != len(data[list_field]):
            return False, (
                f"Report field '{count_field}' does not match the length "
                f"of '{list_field}'."
            ), None

    return True, "Report structure validated successfully.", data


def report_signature(report_path):
    """Return attributes that change when a report is rewritten."""
    try:
        stat = report_path.stat()
    except FileNotFoundError:
        return None

    return (
        stat.st_dev,
        stat.st_ino,
        stat.st_size,
        stat.st_mtime_ns,
        stat.st_ctime_ns,
    )


def create_report_backup(report_path, expected_signature):
    """Atomically create a private persistent backup of an existing report."""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)

    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{report_path.name}.",
        suffix=".tmp",
        dir=BACKUP_DIR,
    )
    temporary_path = Path(temporary_name)
    backup_path = BACKUP_DIR / f"{report_path.name}.{uuid.uuid4().hex}.bak"

    try:
        with os.fdopen(file_descriptor, "wb") as destination:
            with report_path.open("rb") as source:
                shutil.copyfileobj(source, destination)
            destination.flush()
            os.fsync(destination.fileno())

        os.chmod(temporary_path, 0o600)

        if report_signature(report_path) != expected_signature:
            raise RuntimeError(
                "Report changed while its backup was being created."
            )

        os.replace(temporary_path, backup_path)
        return backup_path

    except Exception:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def restore_report_atomically(backup_path, report_path, original_stat):
    """Restore a backup with an atomic replace on the report filesystem."""
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{report_path.name}.restore.",
        suffix=".tmp",
        dir=report_path.parent,
    )
    temporary_path = Path(temporary_name)

    try:
        with os.fdopen(file_descriptor, "wb") as destination:
            with backup_path.open("rb") as source:
                shutil.copyfileobj(source, destination)
            destination.flush()
            os.fsync(destination.fileno())

        os.chmod(temporary_path, stat.S_IMODE(original_stat.st_mode))
        os.utime(
            temporary_path,
            ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns),
        )
        os.replace(temporary_path, report_path)

    finally:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            # The persistent backup remains available if cleanup fails.
            pass


def run_module(stage, timeout=180):
    """Run a module and require a fresh, valid output report."""
    report_path = REPORTS_DIR / stage["report"]

    print(f"\n[RUNNING] {stage['name']}")

    try:
        if report_path.is_symlink():
            raise OSError("Report output path must not be a symbolic link.")

        try:
            original_stat = report_path.stat()
            previous_signature = report_signature(report_path)
        except FileNotFoundError:
            original_stat = None
            previous_signature = None

        backup_path = None
        if original_stat is not None:
            try:
                backup_path = create_report_backup(
                    report_path,
                    previous_signature,
                )
            except Exception as error:
                message = f"Could not back up existing report: {error}"
                print(f"[FAILED] {stage['name']}: {message}")
                return {
                    "name": stage["name"],
                    "module": stage["module"],
                    "status": "FAILED",
                    "message": message,
                }

        def failed(message):
            if backup_path is not None:
                try:
                    restore_report_atomically(
                        backup_path,
                        report_path,
                        original_stat,
                    )
                except Exception as error:
                    message += (
                        " Previous report restore failed: "
                        f"{error}. Recovery backup retained at {backup_path}."
                    )
                else:
                    try:
                        backup_path.unlink()
                    except OSError as error:
                        message += (
                            " Previous report was restored, but its backup "
                            f"could not be removed and remains at {backup_path}: {error}"
                        )
            else:
                try:
                    if report_path.is_symlink() or report_path.is_file():
                        report_path.unlink(missing_ok=True)
                    elif report_path.is_dir():
                        try:
                            report_path.rmdir()
                        except OSError as error:
                            message += (
                                " Failed output cleanup failed; directory was "
                                "preserved because only empty directories are "
                                f"removed: {error}"
                            )
                    elif report_path.exists():
                        raise OSError(
                            "Failed stage created a non-file report path."
                        )
                except OSError as error:
                    message += f" Failed output cleanup failed: {error}"

            print(f"[FAILED] {stage['name']}: {message}")
            return {
                "name": stage["name"],
                "module": stage["module"],
                "status": "FAILED",
                "message": message,
            }

        run_environment = None
        if stage.get("module") == "security.risk_engine":
            run_environment = os.environ.copy()
            run_environment["EAGLEWATCH_TRIVY_EVIDENCE_CURRENT_RUN"] = (
                "1" if TRIVY_CURRENT_RUN_EVIDENCE_ALLOWED else "0"
            )
            run_environment["EAGLEWATCH_ASSESSMENT_RUN_ID"] = CURRENT_ASSESSMENT_RUN_ID or ""
            run_environment["EAGLEWATCH_TRIVY_REQUEST_ID"] = CURRENT_TRIVY_REQUEST_ID or ""

        started_at = datetime.now(timezone.utc)

        try:
            result = subprocess.run(
                [sys.executable, "-m", stage["module"]],
                cwd=BASE_DIR,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=run_environment,
            )

            if result.stdout:
                print(result.stdout.strip())

            if result.returncode != 0:
                if result.stderr:
                    print(result.stderr.strip())
                return failed(
                    f"Process exited with code {result.returncode}."
                )

            valid, message, report_data = validate_report(report_path, stage)

            if not valid:
                return failed(message)

            current_signature = report_signature(report_path)
            if (
                previous_signature is not None
                and current_signature == previous_signature
            ):
                return failed("Report was not refreshed during this run.")

            schema = REPORT_SCHEMAS[stage["module"]]
            timestamp_fields = schema.get("timestamps", ())
            if timestamp_fields:
                report_time = parse_report_timestamp(
                    report_data[timestamp_fields[0]]
                )
                if report_time < started_at:
                    return failed(
                        "Report timestamp predates this stage run."
                    )

            if backup_path is not None:
                try:
                    backup_path.unlink()
                except OSError as error:
                    warning = (
                        " Backup cleanup warning: the validated report was "
                        f"accepted and the backup remains at {backup_path}: {error}"
                    )
                    print(f"[WARNING] {stage['name']}:{warning}")
                    message += warning

            print(f"[SUCCESS] {stage['name']}: {message}")
            return {
                "name": stage["name"],
                "module": stage["module"],
                "status": "SUCCESS",
                "message": message,
            }

        except subprocess.TimeoutExpired:
            return failed(f"Execution exceeded {timeout} seconds.")

        except Exception as error:
            return failed(str(error))

    except Exception as error:
        print(f"[ERROR] {stage['name']}: {error}")
        return {
            "name": stage["name"],
            "module": stage["module"],
            "status": "FAILED",
            "message": str(error),
        }


def run_collectors():
    """Run all intelligence collectors."""
    results = []

    for collector in COLLECTORS:
        result = run_module(collector)
        results.append(result)

        if result["status"] != "SUCCESS":
            print("\n[STOPPED] Intelligence collection failed.")
            break

        delay = collector.get("delay_after", 0)

        if delay:
            print(f"\nWaiting {delay} seconds before the next API request...")
            time.sleep(delay)

    return results


def run_pipeline():
    """Run inventory and vulnerability assessment stages in order."""
    results = []

    for stage in PIPELINE:
        result = run_module(stage)
        results.append(result)

        if result["status"] != "SUCCESS":
            print(
                "\n[STOPPED] Assessment pipeline halted "
                "to avoid processing incomplete or stale data."
            )

            # Record remaining stages as skipped.
            completed = len(results)

            for remaining in PIPELINE[completed:]:
                results.append({
                    "name": remaining["name"],
                    "module": remaining["module"],
                    "status": "SKIPPED",
                    "message": "An earlier pipeline stage failed.",
                })

            break

    return results


def run_news_update():
    """Attempt optional news stages without affecting required update results."""
    results = []
    for stage in NEWS_STAGES:
        result = run_module(stage)
        if result["status"] == "SUCCESS" and stage["module"] == "intelligence.news_collector":
            try:
                with (REPORTS_DIR / stage["report"]).open(encoding="utf-8") as file:
                    rss_report = json.load(file)
                if rss_report.get("collection_status") == "PARTIAL":
                    result["status"] = "PARTIAL"
                    result["message"] = "RSS refresh succeeded with one or more failed feeds."
            except (OSError, json.JSONDecodeError, AttributeError):
                pass
        results.append(result)
        if result["status"] == "FAILED":
            break
    return results


def save_status(collector_results, pipeline_results, news_results=None,
                scanner_results=None):
    """Save an overall update summary."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    collector_success = sum(
        item["status"] == "SUCCESS" for item in collector_results
    )

    pipeline_success = sum(
        item["status"] == "SUCCESS" for item in pipeline_results
    )

    collector_failed = any(
        item["status"] != "SUCCESS" for item in collector_results
    )

    pipeline_failed = any(
        item["status"] == "FAILED" for item in pipeline_results
    )

    if collector_failed:
        overall_status = "INTELLIGENCE_UPDATE_FAILED"
    elif pipeline_failed:
        overall_status = "ASSESSMENT_PIPELINE_FAILED"
    else:
        overall_status = "SUCCESS"

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "overall_status": overall_status,
        "collectors": {
            "successful": collector_success,
            "total": len(COLLECTORS),
            "results": collector_results,
        },
        "pipeline": {
            "successful": pipeline_success,
            "total": len(PIPELINE),
            "results": pipeline_results,
        },
        "news": {
            "status": "FAILED" if any(item["status"] == "FAILED" for item in (news_results or []))
                else "PARTIAL" if any(item["status"] == "PARTIAL" for item in (news_results or []))
                else "SUCCESS" if len(news_results or []) == len(NEWS_STAGES) else "FAILED",
            "successful": sum(item["status"] == "SUCCESS" for item in (news_results or [])),
            "total": len(NEWS_STAGES),
            "results": news_results or [],
        },
        "scanners": {
            "trivy": scanner_results or {
                "status": "UNKNOWN",
                "message": "Trivy scanner was not run.",
                "available": False,
            }
        },
    }

    status_path = REPORTS_DIR / "intelligence_update_status.json"

    with status_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print(f"\nUpdate status saved to: {status_path}")

    return summary


def update_all():
    """Run the complete intelligence and assessment update."""
    print("=" * 60)
    print("EAGLEWATCH AI - AUTOMATED SECURITY UPDATE")
    print("=" * 60)

    global CURRENT_ASSESSMENT_RUN_ID, CURRENT_TRIVY_REQUEST_ID
    CURRENT_ASSESSMENT_RUN_ID = str(uuid.uuid4())
    CURRENT_TRIVY_REQUEST_ID = None
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    collector_results = run_collectors()
    # Run the optional host scan before risk assessment so a fresh successful
    # normalized report is available to the Python engine. Its failure is
    # recorded separately and does not gate any existing stage.
    scanner_results = run_trivy_scanner()

    all_collectors_succeeded = (
        len(collector_results) == len(COLLECTORS)
        and all(
            item["status"] == "SUCCESS"
            for item in collector_results
        )
    )

    if all_collectors_succeeded:
        print("\nAll intelligence collectors succeeded.")
        print("\nStarting the assessment pipeline...")

        pipeline_results = run_pipeline()

    else:
        print("\n[SKIPPED] Assessment pipeline not started.")
        print("Intelligence collection was incomplete.")

        pipeline_results = [
            {
                "name": stage["name"],
                "module": stage["module"],
                "status": "SKIPPED",
                "message": "Intelligence collection did not fully succeed.",
            }
            for stage in PIPELINE
        ]

    news_results = run_news_update()
    summary = save_status(
        collector_results, pipeline_results, news_results, scanner_results
    )

    print("\n" + "=" * 60)
    print("UPDATE SUMMARY")
    print("=" * 60)

    print(
        f"Intelligence collectors: "
        f"{summary['collectors']['successful']}/"
        f"{summary['collectors']['total']} successful"
    )

    print(
        f"Assessment pipeline: "
        f"{summary['pipeline']['successful']}/"
        f"{summary['pipeline']['total']} successful"
    )

    print(f"Overall status: {summary['overall_status']}")
    print("=" * 60)

    return summary


def main():
    """Run the update and return a process status matching its final result."""
    summary = update_all()
    return 0 if summary.get("overall_status") == "SUCCESS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
