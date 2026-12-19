# EagleWatch AI — Technical Decisions

## Architecture Decisions

### 1. Local-First Data Storage (JSON Files)

**Decision:** Store all data as local JSON files in `reports/` directory.

**Why:**
- No database setup required
- Easy to inspect and debug
- Simple backup (copy the folder)
- Works offline
- No external dependencies

**Trade-off:** No historical trends (each scan overwrites). Acceptable for MVP.

**Do not change:** This is intentional for simplicity and privacy.

---

### 2. Evidence-Based Vulnerability Assessment

**Decision:** Never claim a vulnerability without supporting evidence from multiple sources.

**Why:**
- Package name matching alone produces many false positives
- Users need actionable information, not noise
- Different evidence types have different reliability

**Evidence hierarchy (most to least reliable):**
1. Debian Security Tracker version comparison
2. Changelog fix mentions
3. NVD version range matching
4. KEV catalog listing alone

**Do not change:** This is the core value proposition of the project.

---

### 3. Separate Statuses for Different Confidence Levels

**Decision:** Use six distinct vulnerability statuses instead of binary vulnerable/safe.

**Why:**
- "Investigation required" is honest when evidence is inconclusive
- "Likely safe" reduces user burden on rolling-release distros (Kali)
- Users know what needs attention vs. what can wait

**Statuses:**
- VULNERABLE — Action needed
- POTENTIALLY VULNERABLE — Review recommended
- INVESTIGATION REQUIRED — Insufficient evidence
- LIKELY SAFE — No evidence of vulnerability (rolling-release)
- NO KNOWN VULNERABILITY DETECTED — Evidence shows safe
- DATA UNAVAILABLE — Cannot assess

**Do not change:** Collapsing to binary would increase false positives/negatives.

---

### 4. AI Briefing Sends Only Aggregates

**Decision:** AI providers receive only counts and categories, never:
- Package names
- CVE IDs
- IP addresses
- Process names
- Hostnames

**Why:**
- Privacy: Users may not want to disclose their software inventory
- Security: Package versions reveal potential attack vectors
- Trust: Users should trust the tool won't leak their data

**Do not change:** This is a privacy guarantee to users.

---

### 5. Agent-Based Remote Monitoring

**Decision:** Remote hosts run a standalone agent that pushes data to the host.

**Abandoned approach:** SSH-based scanning that pulled data from remotes.

**Why SSH was abandoned:**
- Required storing SSH credentials
- Complex error handling for network issues
- Different auth methods (keys, passwords)
- Security risk of credential storage

**Agent benefits:**
- No credentials stored on host
- Remote controls when to send data
- Works through firewalls (outbound HTTP)
- Simple token-based auth

**Do not change:** Agent architecture is more secure and simpler.

---

### 6. Flask for Dashboard (No React/Vue)

**Decision:** Single HTML file with vanilla JavaScript.

**Why:**
- Simpler deployment (no build step)
- Faster initial load
- Easier to understand and modify
- No node_modules
- Works with any Python environment

**Trade-off:** Less component reuse, manual DOM manipulation.

**Do not change:** Adding a JS framework would significantly complicate deployment.

---

### 7. systemd for Automation

**Decision:** Use systemd timers instead of cron or Python schedulers.

**Why:**
- Native to modern Linux
- Proper service management (restart on failure)
- Logging via journald
- Easy to inspect status (`systemctl list-timers`)
- Can run as root when needed (for process visibility)

**Do not change:** systemd is the standard on target platform (Kali/Debian).

---

### 8. Trivy Integration Deferred

**Decision:** Trivy code exists but is not used in the main pipeline.

**Why:**
- Trivy scans application dependencies (npm, pip, .NET)
- KEV catalog targets system packages (apt)
- Zero overlap between Trivy findings and KEV CVEs
- Debian Security Tracker provides better coverage for apt packages

**Files affected:**
- `security/trivy_scanner.py` — exists but not called
- `security/trivy_evidence.py` — exists but not called

**Future consideration:** Could be useful for projects with node_modules or Python venvs.

---

## Approaches Tested and Abandoned

### SSH Remote Scanning
- **What:** SSH into remote hosts to run commands
- **Problem:** Credential storage, complex auth handling
- **Replaced with:** Agent-based architecture

### Donut Chart for Security Overview
- **What:** Visual pie chart showing vulnerability distribution
- **Problem:** Confusing when most items are "investigation required"
- **Replaced with:** Simple bar + big numbers

### Single "To Review" Status
- **What:** Everything not confirmed safe was "needs review"
- **Problem:** 89 items to review overwhelmed users
- **Replaced with:** Separate "Likely Safe" status for no-evidence items

### Trivy for KEV Matching
- **What:** Use Trivy findings to enhance KEV assessment
- **Problem:** Trivy scans different package types than KEV targets
- **Status:** Deferred, code kept for future use

---

## Things Future Agents Should NOT Redesign

1. **Evidence-based assessment** — The multi-source evidence system is intentional
2. **Local JSON storage** — Database would add complexity without benefit
3. **Privacy-preserving AI** — Never send identifiable data to AI providers
4. **Agent-based remotes** — Don't reintroduce SSH credential handling
5. **Vanilla JS dashboard** — Don't add React/Vue without strong justification
6. **systemd automation** — Standard for the target platform
7. **Distinct vulnerability statuses** — Binary classification loses information
