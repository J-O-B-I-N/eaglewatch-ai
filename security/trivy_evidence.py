"""Normalize Trivy root filesystem vulnerability scan JSON.

The raw Trivy report is retained separately. A successful empty report means
only that this scan returned no findings; it is not proof that the host is safe.
"""

from datetime import datetime, timezone
def _optional_string(value, field, *, allow_empty=False):
    if value is None:
        return None
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise ValueError(f"Trivy field '{field}' must be a non-empty string when present")
    return value


def _valid_purl(value):
    if not isinstance(value, str) or not value.startswith("pkg:") or any(char.isspace() for char in value):
        return False
    body = value[4:]
    package_type, separator, name_and_version = body.partition("/")
    return bool(separator and package_type and name_and_version)


def _package_source(vulnerability):
    identifier = vulnerability.get("PkgIdentifier")
    if identifier is not None and not isinstance(identifier, dict):
        raise ValueError("Trivy field 'PkgIdentifier' must be an object when present")
    purl = identifier.get("PURL") if isinstance(identifier, dict) else None
    if _valid_purl(purl):
        return purl
    package_path = vulnerability.get("PkgPath")
    if package_path is not None and not isinstance(package_path, str):
        raise ValueError("Trivy field 'PkgPath' must be a string when present")
    return package_path or None


def normalize_trivy_report(raw_report, host_os=None, scanner_version=None,
                           scanned_at=None, database_metadata=None):
    """Validate a Trivy JSON object and return normalized evidence records.

    Invalid/incomplete top-level reports raise ``ValueError`` so callers can
    preserve the last successful normalized report. Missing optional finding
    fields remain ``None`` rather than being inferred.
    """
    if not isinstance(raw_report, dict):
        raise ValueError("Trivy JSON root must be an object")
    results = raw_report.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy JSON must contain a Results list")

    metadata = raw_report.get("Metadata")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("Trivy Metadata must be an object when present")
    metadata = metadata or {}
    scan_db = metadata.get("DB")
    if scan_db is not None and not isinstance(scan_db, dict):
        raise ValueError("Trivy Metadata.DB must be an object when present")

    if database_metadata is not None and not isinstance(database_metadata, dict):
        raise ValueError("Trivy database metadata must be an object")

    database_metadata = database_metadata or {}
    version_command = database_metadata.get("version_command")
    if version_command is not None and not isinstance(version_command, dict):
        raise ValueError("Trivy version-command metadata must be an object")
    version_db = (
        version_command.get("VulnerabilityDB")
        if isinstance(version_command, dict)
        else None
    )
    if version_db is not None and not isinstance(version_db, dict):
        raise ValueError("Trivy version VulnerabilityDB metadata must be an object")

    scan_db = scan_db if isinstance(scan_db, dict) else None
    version_db = version_db if isinstance(version_db, dict) else None
    db_available = scan_db is not None or version_db is not None

    scanned_at = scanned_at or datetime.now(timezone.utc).isoformat()
    findings = []
    seen = set()

    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Each Trivy Results entry must be an object")
        result_type = result.get("Type")
        result_class = result.get("Class")
        target = result.get("Target")
        if not isinstance(result_type, str) or not result_type.strip():
            raise ValueError("Each Trivy Results entry must have a Type string")
        if not isinstance(result_class, str) or not result_class.strip():
            raise ValueError("Each Trivy Results entry must have a Class string")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Each Trivy Results entry must have a Target string")
        vulnerabilities = result.get("Vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise ValueError("Trivy Vulnerabilities must be a list when present")

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ValueError("Each Trivy vulnerability entry must be an object")
            pkg_name = vulnerability.get("PkgName")
            installed = vulnerability.get("InstalledVersion")
            cve_id = vulnerability.get("VulnerabilityID")
            if not all(isinstance(value, str) and value.strip()
                       for value in (pkg_name, installed, cve_id)):
                raise ValueError(
                    "Trivy vulnerability entries require non-empty "
                    "VulnerabilityID, PkgName, and InstalledVersion strings"
                )

            fixed_version = _optional_string(vulnerability.get("FixedVersion"), "FixedVersion", allow_empty=True)
            severity = _optional_string(vulnerability.get("Severity"), "Severity", allow_empty=True)
            primary_url = _optional_string(vulnerability.get("PrimaryURL"), "PrimaryURL", allow_empty=True)
            package_path = _optional_string(vulnerability.get("PkgPath"), "PkgPath", allow_empty=True)
            title = _optional_string(vulnerability.get("Title"), "Title", allow_empty=True)
            references = vulnerability.get("References")
            if references is not None and (
                not isinstance(references, list)
                or any(not isinstance(ref, str) for ref in references)
            ):
                raise ValueError("Trivy References must be a list of strings when present")
            package_source = _package_source(vulnerability)

            key = (cve_id.casefold(), pkg_name.casefold(), installed)
            if key in seen:
                continue
            seen.add(key)

            findings.append({
                "vulnerability_id": cve_id,
                "package_name": pkg_name,
                "installed_version": installed,
                "fixed_version": fixed_version or None,
                "severity": severity or None,
                "ecosystem": result_type,
                "package_source": package_source,
                "package_path": package_path or None,
                "primary_url": primary_url or None,
                "references": references,
                "title": title or None,
                "scanner_version": scanner_version,
                "scanned_at": scanned_at,
                "os_id": (host_os or {}).get("id") if isinstance(host_os, dict) else None,
                "os_name": (host_os or {}).get("name") if isinstance(host_os, dict) else None,
                "os_version": (host_os or {}).get("version_id") if isinstance(host_os, dict) else None,
            })

    return {
        "tool": "EagleWatch AI Trivy Evidence",
        "source": "Trivy rootfs OS package vulnerability scan",
        "scan_status": "SUCCESS",
        "scanned_at": scanned_at,
        "scanner_version": scanner_version,
        "host_os": host_os if isinstance(host_os, dict) else {},
        "database_metadata": {
            "available": db_available,
            "scan_report": scan_db,
            "version_command": version_command,
        },
        "finding_count": len(findings),
        "findings": findings,
        "note": (
            "A successful scan with zero findings is not proof that the host "
            "is free of vulnerabilities. Trivy findings are evidence, not "
            "automatic EagleWatch confirmation."
        ),
    }


def correlate_finding(finding, candidate):
    """Classify evidence against one inventory-backed CVE candidate.

    Exact package name, Debian version equality, and a Kali scan OS identity
    are required before a finding is called potentially affected. No result
    here confirms a vulnerability or a fix.
    """
    from security.debian_version import compare_versions

    result = {
        "vulnerability_id": finding.get("vulnerability_id"),
        "package_name": finding.get("package_name"),
        "installed_version": finding.get("installed_version"),
        "fixed_version": finding.get("fixed_version"),
        "severity": finding.get("severity"),
        "primary_url": finding.get("primary_url"),
        "scanner_version": finding.get("scanner_version"),
        "scanned_at": finding.get("scanned_at"),
        "evidence_source": "TRIVY",
        "status": "UNRESOLVED",
    }

    cve_matches = (
        str(finding.get("vulnerability_id", "")).casefold()
        == str(candidate.get("cve_id", "")).casefold()
    )
    package_names = {
        str(candidate.get(field, "")).casefold().replace("_", "-").strip()
        for field in ("package", "source_package")
        if candidate.get(field)
    }
    package_name = str(finding.get("package_name", "")).casefold().replace("_", "-").strip()
    if not cve_matches or package_name not in package_names:
        result["reason"] = "CVE or exact package identity did not match."
        return result

    host_os = finding.get("os_id")
    if not isinstance(host_os, str) or host_os.casefold() != "kali":
        result["reason"] = "Trivy scan OS identity is not confirmed as Kali."
        return result
    if str(finding.get("ecosystem", "")).casefold() not in {"debian", "os-pkgs"}:
        result["reason"] = "Trivy package ecosystem is not a Debian OS package."
        return result

    try:
        same_version = compare_versions(
            str(candidate.get("installed_version", "")), "eq",
            str(finding.get("installed_version", "")),
        )
    except (ValueError, RuntimeError):
        result["reason"] = "Installed package versions could not be compared."
        return result
    if not same_version:
        result["reason"] = "Installed package versions do not match."
        return result

    fixed_version = finding.get("fixed_version")
    if fixed_version:
        try:
            below_fix = compare_versions(
                str(candidate.get("installed_version", "")), "lt",
                str(fixed_version),
            )
        except (ValueError, RuntimeError):
            result["reason"] = "Trivy fixed version could not be compared."
            return result
        if not below_fix:
            result["status"] = "CONFLICTING"
            result["reason"] = (
                "Trivy reports a finding, but the installed version is not "
                "older than its listed fixed version."
            )
            return result

    result["status"] = "POTENTIALLY_AFFECTED"
    result["reason"] = (
        "Trivy CVE, package, installed version, Debian package type, and "
        "Kali OS identity correlate. This remains supporting evidence, not "
        "an EagleWatch confirmation."
    )
    return result


def correlate_findings(findings, inventory, candidates):
    """Partition Trivy findings without promoting unmatched findings.

    A finding is correlated only when it matches an existing CVE candidate.
    Findings with an exact inventory package/version match but no candidate
    are retained as UNMATCHED for review. All other records remain unresolved.
    """
    from security.debian_version import compare_versions

    collections = {
        "correlated": [],
        "unmatched": [],
        "conflicting": [],
        "unresolved": [],
    }
    candidates = candidates if isinstance(candidates, list) else []
    inventory = inventory if isinstance(inventory, list) else []
    findings = findings if isinstance(findings, list) else []
    seen = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        cve_id = str(finding.get("vulnerability_id", "")).casefold()
        package_name = str(finding.get("package_name", "")).casefold().replace("_", "-").strip()
        finding_key = (
            cve_id, package_name, finding.get("installed_version"),
            finding.get("ecosystem"), finding.get("os_id"),
        )
        if finding_key in seen:
            continue
        seen.add(finding_key)
        status_record = dict(finding)
        status_record["status"] = "UNRESOLVED"

        candidate_matches = []
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            candidate_names = {
                str(candidate.get(field, "")).casefold().replace("_", "-").strip()
                for field in ("package", "source_package")
                if candidate.get(field)
            }
            if (
                str(candidate.get("cve_id", "")).casefold() == cve_id
                and package_name in candidate_names
            ):
                candidate_matches.append(candidate)

        candidate_results = [
            correlate_finding(finding, candidate)
            for candidate in candidate_matches
        ]
        if any(item["status"] == "POTENTIALLY_AFFECTED" for item in candidate_results):
            status_record["status"] = "CORRELATED"
            status_record["assessment"] = "POTENTIALLY_AFFECTED"
            collections["correlated"].append(status_record)
            continue
        if any(item["status"] == "CONFLICTING" for item in candidate_results):
            status_record["status"] = "CONFLICTING"
            status_record["candidate_evidence"] = candidate_results
            collections["conflicting"].append(status_record)
            continue

        inventory_matches = []
        comparison_unresolved = False
        for package in inventory:
            if not isinstance(package, dict):
                continue
            inventory_names = {
                str(package.get(field, "")).casefold().replace("_", "-").strip()
                for field in ("name", "source_package")
                if package.get(field)
            }
            if package_name not in inventory_names:
                continue
            try:
                version_matches = compare_versions(
                    str(package.get("version", "")), "eq",
                    str(finding.get("installed_version", "")),
                )
            except (ValueError, RuntimeError):
                comparison_unresolved = True
                continue
            if version_matches:
                inventory_matches.append({
                    "package": package.get("name"),
                    "source_package": package.get("source_package"),
                    "installed_version": package.get("version"),
                    "architecture": package.get("architecture"),
                })

        os_id = finding.get("os_id")
        if inventory_matches and isinstance(os_id, str) and os_id.casefold() == "kali" and str(finding.get("ecosystem", "")).casefold() in {"debian", "os-pkgs"}:
            status_record["status"] = "UNMATCHED"
            status_record["inventory_matches"] = inventory_matches
            status_record["reason"] = "Package and version match inventory, but no EagleWatch CVE candidate matched."
            collections["unmatched"].append(status_record)
        else:
            status_record["status"] = "UNRESOLVED"
            status_record["reason"] = (
                "Version comparison unavailable."
                if comparison_unresolved
                else "No confident CVE, package, version, and OS correlation was established."
            )
            collections["unresolved"].append(status_record)

    return collections
