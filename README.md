<img width="1917" height="1041" alt="Screenshot 2026-12-12 131540" src="https://github.com/user-attachments/assets/4617128d-ebcd-4fb1-a643-3bf561ff93b6" />
# EagleWatch AI
### Intelligent Cybersecurity Monitoring and Vulnerability Intelligence

EagleWatch AI is a defensive cybersecurity monitoring project designed to improve visibility into a Linux system's security posture. It brings together system monitoring, network exposure visibility, software inventory, vulnerability intelligence, and risk assessment in one dashboard.

Rather than relying on isolated security checks, EagleWatch AI combines local system information with publicly available vulnerability intelligence to help users identify unusual conditions, investigate potential exposure, and understand security risks.

> **Project status:** Active development. Core monitoring, intelligence collection, vulnerability assessment, automated updates, and dashboard features are implemented. A guided, user-friendly installer is planned.

## 1. The Problem

System administrators and security-conscious users often need to consult multiple tools and information sources to understand their system's security posture.

Important information can be scattered across:

- Running processes and system resource usage.
- Listening network services and exposed endpoints.
- Installed software and package versions.
- Public vulnerability databases and exploited-vulnerability lists.
- Security alerts and investigation records.

EagleWatch AI aims to bring these different sources together to provide a more organized view of potential security concerns.

## 2. Project Objectives

The main objectives are to:

- Improve visibility into system processes, resource usage, and network endpoints.
- Identify potentially unusual system conditions through heuristic monitoring.
- Maintain an inventory of installed software.
- Collect vulnerability intelligence from trusted public sources.
- Compare software inventory data against vulnerability intelligence.
- Prioritize potential security issues for further investigation.
- Present monitoring and assessment results through a centralized dashboard.
- Support recurring monitoring and intelligence updates.

## 3. Key Features

### System and Network Monitoring
- Collects information about running processes.
- Monitors CPU and memory usage.
- Identifies listening TCP and bound UDP endpoints.
- Highlights selected network exposure conditions.

### Anomaly Detection
- Applies rule-based checks to identify selected unusual conditions.
- Flags high CPU usage and high memory usage.
- Highlights TCP services listening on all network interfaces.

These are heuristic indicators, not proof of malicious activity.

### Software Inventory
- Collects installed package information using the system package manager.
- Records installed package versions.
- Provides inventory data for vulnerability assessment.

### Vulnerability Intelligence
Collects information from public security intelligence sources:

- **NVD:** National Vulnerability Database.
- **CISA KEV:** Known Exploited Vulnerabilities Catalog.
- **MITRE ATT&CK:** Adversary tactics and techniques knowledge base.

### Vulnerability Assessment and Risk Prioritization
- Compares installed software inventory against vulnerability intelligence.
- Enriches candidate findings with available NVD information.
- Evaluates applicable version information where product identity and version data allow.
- Identifies issues requiring further investigation.
- Separates confirmed findings from unverified or unevaluated candidates.

A candidate match or high investigation priority does not automatically mean that a system is vulnerable.

### Automated Updates and Monitoring
- Supports scheduled system monitoring.
- Supports scheduled vulnerability intelligence collection and assessment.
- Records update and pipeline execution status.

### Centralized Dashboard
Provides a consolidated view of:

- Collected vulnerability intelligence.
- Installed software inventory.
- Vulnerability assessment results.
- Confirmed vulnerability count.
- System alerts.
- Network endpoints and running processes.
- Automated collector and assessment pipeline status.
- Latest system scan time.

## 4. How EagleWatch AI Improves Security Visibility

EagleWatch AI connects information that is often examined separately.

| Security information | How it helps |
|---|---|
| Process monitoring | Provides visibility into running applications and resource usage. |
| Network monitoring | Shows listening and bound network endpoints. |
| Software inventory | Establishes which packages and versions are installed. |
| Vulnerability intelligence | Provides public information about known security weaknesses. |
| Risk assessment | Helps prioritize findings that need further investigation. |
| Dashboard | Makes the collected information easier to review. |
| Scheduled monitoring | Helps maintain recurring visibility over time. |

The goal is to support investigation and awareness, not to replace professional security analysis or established vulnerability-management tools.

## 5. System Architecture

EagleWatch AI is organized into five main components:

- **Monitoring:** Collects local system, process, network, and software inventory information.
- **Security:** Performs heuristic anomaly detection, vulnerability matching, version checks, and risk assessment.
- **Intelligence:** Collects and enriches public vulnerability and threat intelligence.
- **Dashboard:** Presents monitoring and assessment information through a web interface.
- **Reports:** Stores generated reports and execution status locally.

## 6. Technology Stack

- Python
- Kali Linux
- psutil
- Requests
- Flask
- NVD API
- CISA KEV Catalog
- MITRE ATT&CK STIX data
- Debian package-management utilities
- Cron for scheduled execution

## 7. Current Development Status

| Component | Status |
|---|---|
| Process monitoring | Implemented |
| Network endpoint monitoring | Implemented |
| System resource monitoring | Implemented |
| Heuristic anomaly detection | Implemented |
| Software inventory | Implemented |
| NVD collection | Implemented |
| CISA KEV collection | Implemented |
| MITRE ATT&CK collection | Implemented |
| Vulnerability candidate matching | Implemented |
| Version assessment | Implemented |
| Risk prioritization | Implemented |
| Automated intelligence pipeline | Implemented |
| Scheduled monitoring | Implemented |
| Flask dashboard | Implemented |
| Historical trend analysis | Planned |
| Guided one-command installer | Planned |
| AI-assisted finding explanations | Planned |

## 8. Installation and Usage

EagleWatch AI is currently under active development and has been developed and tested in a Kali Linux environment.

A simplified installation experience is planned. The intended installer will check system requirements, prepare the Python environment, install compatible dependencies, and offer automated monitoring configuration.

**The guided installer is not yet available.** Until it is released, the current setup and execution instructions are intended primarily for developers and testers.

## 9. Important Limitations

- Heuristic alerts can produce false positives.
- Vulnerability candidate matching does not establish that a package is vulnerable.
- Product naming differences can prevent reliable matching.
- Version-range information may be incomplete or unavailable.
- Distribution-specific security fixes and backported patches may not be reflected in upstream vulnerability data.
- Kali Linux package status cannot always be verified using Debian vulnerability information.
- An installed package matching the latest repository candidate does not independently prove that every associated vulnerability is fixed.
- The dashboard presents collected reports; it does not itself perform the scans.

EagleWatch AI should be treated as a defensive monitoring and investigation-support tool, not as a guarantee that a system is secure.

## 10. Future Development

Planned improvements include:

- Historical monitoring and security trend analysis.
- Improved vulnerability identification and package-to-product matching.
- A guided installer for easier deployment.
- Automated dependency and environment checks.
- More detailed investigation explanations.
- Optional AI-assisted summaries of security findings.
- Improved reporting and export capabilities.

## 11. Developer Information

Git and the source repository are intended for developers who want to inspect, modify, test, or contribute to EagleWatch AI.

**Source repository:** https://github.com/J-O-B-I-N/eaglewatch-ai

Developer setup and execution instructions will be maintained separately from the normal user installation guide.

## 12. Project Purpose

EagleWatch AI is being developed to make defensive security monitoring and vulnerability awareness more organized and accessible by connecting local system visibility with public security intelligence.

**Built as a defensive cybersecurity project.**
