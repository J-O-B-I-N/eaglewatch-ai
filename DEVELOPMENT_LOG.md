# EagleWatch AI — Development Log

## Completed Work (Chronological)

### Phase 1: Core Monitoring
- Implemented process monitoring with psutil
- Implemented port/network endpoint detection
- Created software inventory from dpkg
- Built initial Flask dashboard

### Phase 2: Intelligence Collection
- Added NVD CVE collector with rate limiting
- Added CISA KEV catalog collector
- Added MITRE ATT&CK technique collector
- Created automated update pipeline (`intelligence/auto_update.py`)

### Phase 3: Vulnerability Assessment
- Implemented package-to-CVE matching (`vulnerability_matcher.py`)
- Added Debian Security Tracker integration
- Implemented evidence-based assessment with multiple sources
- Created risk scoring algorithm
- Added investigation priority levels

### Phase 4: Enhanced Detection
- Added network anomaly detection (wildcard bindings, exposed services)
- Added process anomaly detection (high CPU/memory)
- Improved alert categorization and severity levels

### Phase 5: News Intelligence
- Added RSS cyber news collector
- Added CERT-In advisory collector
- Implemented news deduplication and merging
- Added search and filtering in dashboard

### Phase 6: AI Integration
- Added AI security briefing (Gemini, Groq, OpenRouter)
- Implemented provider failover
- Created privacy-preserving snapshot (aggregate counts only)
- Added AI assessment endpoint

### Phase 7: Remote Monitoring
- Created standalone `remote_agent.py`
- Added `/api/agent-report` endpoint
- Implemented remote vulnerability assessment
- Added host selector in dashboard

### Phase 8: UI Simplification (Latest)
- Merged security stats into single "Security Overview" panel
- Replaced donut chart with simple bar visualization
- Added "LIKELY SAFE" status for rolling-release systems
- Added "View listening ports" expandable section
- Rewrote AI prompts for plain-English output
- Added systemd automation

## Major Commits

| Commit | Description |
|--------|-------------|
| `22d8365` | Add systemd automation, simplified UI, and documentation |
| `e454ced` | Add developer handover document |
| `e74a19a` | Add remote agent monitoring with vulnerability assessment |
| `2dc667d` | Add Debian security tracker and move alerts panel to top |
| `1f008c6` | Add AI briefing, news intelligence, and assessment improvements |
| `cbf0604` | Add CVE enrichment and evidence validation |

## Test Coverage

- **283 tests** covering all major components
- Run with: `python -m pytest tests/ -v`
- All tests passing as of last commit

## Experimental/Abandoned Work

### Trivy Integration (Partially Implemented)
- Files exist: `security/trivy_scanner.py`, `security/trivy_evidence.py`
- Designed for privileged systemd handoff
- **Status**: Not actively used — Trivy scans application dependencies (npm, pip), not system packages
- **Decision**: Deferred; Debian Security Tracker provides better coverage for apt packages

### SSH-Based Remote Scanning (Abandoned)
- Original approach stored SSH credentials in memory
- **Decision**: Replaced with agent-based architecture (`remote_agent.py`)

## Configuration Files

| File | Purpose | Committed |
|------|---------|-----------|
| `.env` | API keys for AI providers | No (gitignored) |
| `systemd/*.service` | Systemd service definitions | Yes |
| `systemd/*.timer` | Systemd timer definitions | Yes |
