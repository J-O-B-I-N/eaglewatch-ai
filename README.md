<img width="1917" height="1041" alt="EagleWatch AI dashboard preview" src="https://github.com/user-attachments/assets/4617128d-ebcd-4fb1-a643-3bf561ff93b6" />

# EagleWatch AI
### Defensive Linux Monitoring and Vulnerability Intelligence

EagleWatch AI is a defensive security project that brings local system monitoring, software inventory, public vulnerability intelligence, and investigation-oriented vulnerability assessment together in a Flask dashboard. It also collects cyber news and can generate an optional AI security briefing from a sanitized summary of local reports.

**Development status:** Core collection, assessment, dashboard, and briefing code is implemented. Focused unit tests for the current changes pass in the development environment. Live provider behavior and systemd operation have not been verified as part of that test evidence. This project is under active development; it is not a security guarantee or an end-user installer.

## Project overview

Security information is often split across process and network tools, package inventories, vulnerability databases, and advisory feeds. EagleWatch AI stores these inputs as local reports and presents selected results in one dashboard to support review and investigation.

The dashboard displays collected reports; it does not perform the system scan or intelligence collection itself. Monitoring and intelligence updates are separate processes.

## Key features

### System monitoring and dashboard

- Collects process, CPU and memory usage, listening TCP and bound UDP endpoints, and selected heuristic alerts.
- Displays report freshness and status, inventory totals, vulnerability assessment summaries, endpoints, process totals, and cyber news.
- Distinguishes confirmed vulnerability counts from assessments that are unknown or remain unverified candidates. The risk engine does not automatically mark a candidate confirmed vulnerable.
- Shows cyber-news freshness as `CURRENT`, `PARTIAL`, `STALE`, or `UPDATE FAILED`, based on local report validity, timestamps, feed status, and the recorded news update status.
- Provides an AI Security Briefing interface. See [AI security briefing](#ai-security-briefing) for its provider and privacy behavior.

Dashboard status is derived from report timestamps and results. For example, the dashboard treats system monitoring reports older than 10 minutes, intelligence reports older than 26 hours, and news source reports older than 24 hours as stale.

### Intelligence collection and assessment

The required intelligence collectors retrieve:

- Recent CVEs from the NVD API.
- CISA Known Exploited Vulnerabilities (KEV).
- MITRE ATT&CK Enterprise techniques.

After those collectors succeed, the assessment pipeline runs software inventory, candidate matching, NVD enrichment, Kali package evidence checks, changelog evidence checks, evidence validation, and the risk engine. Reports are written locally under `reports/`.

An additional, optional news sequence collects RSS cyber news, CERT-In advisories, and builds a combined report. The merger deduplicates articles and advisories using normalized URLs and advisory identifiers. News results are recorded separately from the required collector and assessment pipeline status: news failure does not change the required pipeline's overall status.

Each updater stage validates its report structure, expected collection fields, and configured timestamps. It checks that a stage produced a refreshed report. When a stage fails, the updater attempts to restore the previous report from a temporary backup; recovery backups are retained if restoration fails. RSS and combined news reports are published atomically, and an all-feed RSS failure preserves the existing RSS report.

### Vulnerability assessment

The risk engine evaluates mapped application products and NVD version ranges separately from complete NVD configuration conditions. Results include application version assessments, configuration assessments, overall assessments, and unresolved environment conditions. `PARTIAL_MATCH` indicates an application version match while complete configuration conditions remain unresolved.

These matches are investigative evidence, not proof that a vulnerability is exploitable on the installed system. A candidate, a KEV listing, or an upstream version-range match does not itself establish vulnerability or remediation. The engine does not automatically confirm vulnerabilities. Debian version handling is heuristic, and distribution-specific Kali backports and package patch status are not fully verified.

### AI security briefing

The briefing reads current local monitoring, inventory, risk, update, and manual-assessment reports. It creates an allowlisted aggregate snapshot: alert counts by type and severity, endpoint counts, package totals, data freshness labels, and vulnerability classification counts. It does not send individual process names, package names, PIDs, IP addresses, CVE identifiers, or report reasoning in that snapshot.

When a provider is configured and current data is available, the snapshot is sent to that external provider to generate the explanation. **Do not enable a provider if sending these aggregate security counts outside the system is not acceptable.** The dashboard renders model text as text, validates its response shape, and keeps the risk engine's classifications separate from the generated explanation. AI output does not alter assessment classifications or scores and can be incomplete.

The code supports these providers, in priority order when configured:

- **Google Gemini** via `GEMINI_API_KEY`; optional model override: `GEMINI_MODEL`.
- **Groq** via `GROQ_API_KEY`; optional model override: `GROQ_MODEL`.
- **OpenRouter** via `OPENROUTER_API_KEY`, using its `openrouter/free` router and rejecting responses identified as paid models.

Set one or more provider key variables in the environment of the dashboard process. Keys are not stored in the repository or sent to the browser. If no provider is configured, the briefing endpoint reports that AI briefing is unavailable. If reports are not current, the implementation can return a local unavailable-data summary without calling a provider. Provider integration is implemented and unit-tested with mocked responses; successful live provider operation is not claimed here.

### Supplementary consolidated AI assessment

The dashboard also provides an experimental, on-demand consolidated assessment through `POST /api/ai-assessment`. It saves its result separately to `reports/ai_assessment.json`; it does not modify `risk_report.json` or Python risk-engine classifications. Its structured sections distinguish source-backed records, AI interpretation, conflicting or incomplete evidence, unknown conditions, and suggested next steps. The result is supplementary and is not a security verdict.

This analysis reads only `risk_report.json`, `nvd_enrichment.json`, `validated_evidence.json`, `changelog_evidence.json`, `trivy_evidence.json`, and `intelligence_update_status.json`, plus `trivy_scan_status.json` to verify Trivy freshness. It does not send the full software inventory or raw system-monitoring report. The request is limited by input file size, record count, and prompt size. It includes selected CVE identifiers, package names and installed versions, source classifications/severity, and approved security reference URLs when present. The legacy AI briefing above uses its separate aggregate-only snapshot.

The consolidated assessment filters package versions to Debian version syntax and rejects paths, URLs, hostnames, and IP addresses. It limits references to an allowlist of HTTPS security sources and strips URL query strings. This filtering is a minimization measure, not a guarantee that package/version data is non-sensitive; review the external transmission before enabling provider keys. AI output remains fallible, cannot alter Python classifications, and must not be treated as verification. The feature does not perform live internet research. Tests use mocked provider responses; real-provider behavior has not been established.

Trivy evidence is included only when the normalized report, the local Trivy status marker, and the latest updater scanner status agree on success, scan/request/assessment identifiers, timestamps, and raw-report digest. Otherwise findings are excluded and marked historical or unverified. Privileged Trivy scanning is deferred: no Trivy systemd service is supplied or configured here, and live privileged scanning and deployment permissions have not been validated.

### Manual assessment status

`python -m security.manual_assessment_status` validates the existing assessment pipeline reports and writes a separate `manual_assessment_status.json` record. It does not run collectors or claim that a full automatic update succeeded. The writer validates the pipeline reports' schema-defined timestamps, rejecting missing, invalid, timezone-naive, future, older-than-26-hour, and out-of-order timestamps. The shared status check also requires a fresh risk report, a matching recorded risk timestamp, and consistent assessment counts.

The vulnerability matcher report currently has no timestamp field in its writer or schema. Timestamp checks therefore apply to the pipeline reports that define one. This status mechanism validates artifacts and freshness; it does not independently prove that data is correct or that all reports came from one atomic run. After the status record is created, the persisted status does not revalidate intermediate reports if those report files are later changed.

## Architecture and data flow

1. **Monitoring** writes a local system report containing process information, network endpoints, and heuristic alerts.
2. **Required intelligence collectors** retrieve NVD, CISA KEV, and ATT&CK data.
3. **Assessment stages** collect the software inventory, match and enrich candidates, gather package and changelog evidence, validate evidence, and write the risk report.
4. **Optional news stages** collect RSS and CERT-In data, then create the deduplicated combined news report. Their status is recorded separately.
5. **Reports** in `reports/` provide the dashboard and briefing inputs. This directory is runtime data and is git-ignored.

The main source areas are `monitoring/`, `intelligence/`, `security/`, and `dashboard/`. `eaglewatch_dev.py` contains local development and diagnostic commands.

## Technology stack

- Python, Flask, and psutil.
- Requests, feedparser, and BeautifulSoup for HTTP and feed collection.
- Debian package utilities for installed package inventory and package evidence.
- NVD API, CISA KEV, MITRE ATT&CK Enterprise data, RSS sources, and CERT-In advisories.
- systemd for the provided scheduled intelligence updater on the configured Kali installation.

There is currently no dependency lockfile or `requirements.txt`; the setup below lists the external Python packages imported by the project.

## Setup and configuration

The project targets a Kali/Debian-style environment with Python 3 and the `dpkg`, `dpkg-query`, and `apt-cache` utilities. `python3-venv` may need to be installed to create the Python virtual environment. systemd is required for the supplied scheduled updater. A guided installer is not available. The systemd unit also uses fixed Kali paths and account settings; see [Scheduling and monitoring](#scheduling-and-monitoring).

Create a Python environment and install the project’s imported third-party packages:

```bash
python3 -m venv venv
. venv/bin/activate
python -m pip install Flask beautifulsoup4 feedparser psutil requests
```

The intelligence collectors and CERT-In/RSS collectors need network access to their configured public sources. AI briefing is optional and requires one of the provider key environment variables listed above in the dashboard process environment. Do not put keys in source files or commit local environment files.

The reports, logs, backups, virtual environment, and `.env` files are excluded by `.gitignore`; keep local reports and credentials out of commits.

## Running the application

Run commands from the project root and use the Python environment where the dependencies are installed.

Start the local dashboard:

```bash
python -m dashboard.app
```

The development server binds to `127.0.0.1:5000`. It reads local reports and does not scan or collect data when a page is opened.

Run a one-time system monitoring scan:

```bash
python -m monitoring.system_monitor
```

Run the separate continuous monitor, which starts a scan every 60 seconds until interrupted:

```bash
python -m monitoring.auto_monitor
```

Run the complete intelligence and assessment updater manually:

```bash
python -m intelligence.auto_update
```

This command contacts public intelligence and news sources and updates local reports. News is optional to the required collectors and assessment stages; inspect the separate news status in `reports/intelligence_update_status.json`.

## Scheduling and monitoring

The repository includes a systemd service and timer for the **intelligence updater only**. The timer is configured for daily execution at 02:00 local system time and uses `Persistent=true` to trigger a missed run when the timer becomes active again. It does not schedule the system monitor.

The unit assumes the repository is at `/home/kali/eaglewatch-ai`, runs as user and group `kali`, and uses `/home/kali/eaglewatch-ai/venv/bin/python`. It creates the project `logs/` directory before appending to `logs/intelligence_update.log`. This is a deployment-specific unit, not a portable installer; review and adapt the paths and account before installing it elsewhere.

On a system matching those assumptions, install and enable the unit files from the project root:

```bash
sudo cp systemd/eaglewatch-intelligence.service systemd/eaglewatch-intelligence.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now eaglewatch-intelligence.timer
```

Inspect the timer, service, and logs with:

```bash
systemctl status eaglewatch-intelligence.timer
systemctl list-timers eaglewatch-intelligence.timer
systemctl status eaglewatch-intelligence.service
journalctl -u eaglewatch-intelligence.service
tail -f /home/kali/eaglewatch-ai/logs/intelligence_update.log
```

The continuous system monitor is a separate foreground command, `python -m monitoring.auto_monitor`; no systemd unit for it is supplied here.

## Testing

The test files use Python's built-in `unittest`. From the project root, run the focused suites with:

```bash
python -m unittest discover -s tests -p 'test_auto_update_pipeline.py' -v
python -m unittest discover -s tests -p 'test_ai_security_briefing.py' -v
python -m unittest discover -s tests -p 'test_dashboard_news_urls.py' -v
python -m unittest discover -s tests -p 'test_dashboard_report_schema.py' -v
python -m unittest discover -s tests -p 'test_news_refresh.py' -v
```

The dashboard URL-render test uses Node.js when it is available and skips that check otherwise. Focused suites passed in the development environment during this review. These tests do not establish live collector, external provider, or systemd operation.

The development helper also provides limited checks:

```bash
python eaglewatch_dev.py diagnostics
python eaglewatch_dev.py test
```

`diagnostics` checks project paths, Git status, and Python compilation. `test` compiles the project and runs the version checker's self-tests; it is not the full test suite. Both compile paths can create bytecode caches. The helper's separate `apply` command installs a reviewed replacement after confirmation and backup; it changes project files and is not an installer for EagleWatch AI users.

## Security, privacy, and limitations

- Heuristic monitoring alerts can produce false positives and do not prove malicious activity.
- Network exposure alerts are merged by protocol, port, and process name. If the owners of two different services cannot be identified, both are named `Unknown` and can appear as one alert when they share a protocol and port.
- Product identity mappings and version/configuration matches are evidence for investigation, not proof of an exploitable vulnerability.
- Operating system, hardware, and other environmental conditions in NVD configurations may remain unresolved.
- Debian version comparisons are heuristic; Kali-specific backports and distribution patch status are not comprehensively verified.
- Changelog evidence and equality with the current APT candidate do not independently prove that a package contains a fix.
- The dashboard displays reports and their freshness; it does not itself run scans.
- AI briefing sends only the allowlisted aggregate snapshot to a configured external provider. Model output may be wrong or incomplete and does not change risk-engine classifications.
- The experimental consolidated AI assessment may transmit selected CVE, package/version, evidence classification, and approved reference data to the configured external provider; it is supplementary, has not been validated with a real provider, and does not change Python risk classifications.
- Privileged Trivy scanning is deferred and has not been validated against an installed service or live scan.
- Reports may contain local process, network, inventory, and assessment information. They are runtime data and should be protected and excluded from source control.
- The provided systemd files contain fixed user and path assumptions and require local review before deployment.

EagleWatch AI is an investigation-support project, not a substitute for professional security analysis or a guarantee that a system is secure.

## Development status and roadmap

| Area | Status |
|---|---|
| Process, endpoint, and system monitoring | Implemented; continuous loop runs separately from the intelligence timer |
| Dashboard and report freshness indicators | Implemented; focused tests pass |
| NVD, CISA KEV, and ATT&CK collection | Implemented; live service operation not verified here |
| Inventory, evidence, and risk assessment pipeline | Implemented; assessment results remain investigative evidence |
| RSS, CERT-In, and combined cyber-news reports | Implemented; collection status is separate from required assessment status |
| AI security briefing and provider failover | Implemented; mocked provider tests pass, live provider operation not verified |
| Supplementary consolidated AI assessment | Experimental; bounded selected reports, mocked provider tests only; live provider and privileged Trivy operation not verified |
| Manual assessment status validation | Implemented with report timestamp freshness checks and focused coverage |
| systemd intelligence updater | Unit and timer provided; active scheduling not verified here |
| Guided end-user installation | Planned |
| Historical monitoring and trend analysis | Planned |
| Stronger Kali/distribution-specific package and backport verification | Planned |
| Portable service configuration and deployment | Planned |

## Developer information

The repository is intended for developers who want to inspect, modify, test, or contribute to EagleWatch AI.

**Source repository:** https://github.com/J-O-B-I-N/eaglewatch-ai

**Project purpose:** make defensive Linux monitoring and vulnerability investigation more organized by connecting local system visibility with public security intelligence.
