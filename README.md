# VulnTrack - Automated Vulnerability Management System

VulnTrack is a Python-based vulnerability management tool that scans authorized systems, identifies open ports and services, retrieves vulnerability information from the National Vulnerability Database (NVD), evaluates available CPE and version information, and generates security reports.

## Features

- Network scanning using Nmap
- Open port and service detection
- Windows operating system inventory
- Installed software version detection
- NVD CVE database integration
- CVSS score and severity extraction
- CPE and version-based vulnerability matching
- Vulnerability prioritization
- CSV and JSON report generation

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Nmap | Network scanning |
| NVD API | CVE information |
| CVSS | Vulnerability severity |
| SQLite | Available for future database integration |
| CSV / JSON | Report generation |

## Project Structure

```text
VulnTrack/
│
├── scanner/
│   └── nmap_scanner.py
│
├── vulnerability/
│   ├── cve_lookup.py
│   └── cpe_matcher.py
│
├── utils/
│   ├── asset_inventory.py
│   ├── severity.py
│   └── version_checker.py
│
├── reports/
│   ├── report_generator.py
│   └── generated reports
│
├── main.py
├── config.py
├── .env
├── requirements.txt
└── README.md
```

## Requirements

- Python 3
- Nmap
- Internet connection for NVD API access
- Windows operating system for Windows asset inventory

## Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd VulnTrack
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it in Git Bash:

```bash
source venv/Scripts/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure your NVD API key in `.env` if you have one:

```env
NVD_API_KEY=
```

## Usage

Run:

```bash
python main.py
```

Enter the target IP address and confirm that you have authorization to scan it.

Example target:

```text
127.0.0.1
```

## Reports

VulnTrack generates:

- JSON report containing scan information, asset inventory, and vulnerability findings.
- CSV report containing vulnerability records and prioritization.

Reports are saved in the `reports/` directory.

## Important Notes

- Only scan systems you own or have explicit permission to test.
- NVD keyword search results are not confirmed vulnerabilities.
- CPE and version matching may remain unverified when product identity or version information is incomplete.
- **CPE identification:** VulnTrack currently uses a basic Windows product identity. Since the detected Windows CPE may be too generic to identify the exact installed version, some CVE findings are marked as `UNVERIFIED`. The system requires sufficiently specific product and version information to confirm whether a vulnerability applies.
- **Software inventory:** VulnTrack currently performs basic asset detection, identifying the Windows operating system and VMware Workstation. It does not comprehensively inventory every installed application. Its primary focus is demonstrating network scanning, basic asset detection, CVE lookup, and security report generation.
- CVSS represents vulnerability severity, not proof that a system is affected.
- This project is a portfolio and learning tool, not a replacement for a professional vulnerability management platform.

## Future Improvements

- More complete NVD CPE configuration evaluation
- Improved Windows product identification
- Database integration
- Interactive security dashboard
- Scheduled vulnerability scanning
- Historical scan comparison

## Author

**Sneha Siddhpura**

Cybersecurity Student | Aspiring Security Analyst

- LinkedIn: https://www.linkedin.com/in/sneha-sidhpura-710a912ab
- GitHub: https://github.com/snehasiddhpura
