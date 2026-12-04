
import csv
import json
import os
from datetime import datetime


def get_priority(finding):
    """Calculate priority without treating unverified CVEs as confirmed."""

    status = finding.get("match_status", "")
    score = finding.get("cvss_score")

    if status.startswith("NOT AFFECTED"):
        return "NOT APPLICABLE"

    if status.startswith("UNVERIFIED"):
        return "INVESTIGATE"

    if status.startswith("POTENTIAL"):
        return "REVIEW"

    if status == "CONFIRMED CPE/VERSION MATCH":
        if score is None:
            return "REVIEW"

        if score >= 9.0:
            return "CRITICAL"
        elif score >= 7.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        else:
            return "LOW"

    return "INVESTIGATE"


def prepare_findings(findings):
    """Add priority and sort findings."""

    priority_order = {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 3,
        "LOW": 4,
        "REVIEW": 5,
        "INVESTIGATE": 6,
        "NOT APPLICABLE": 7
    }

    prepared = []

    for finding in findings:
        item = finding.copy()
        item["priority"] = get_priority(item)
        prepared.append(item)

    prepared.sort(
        key=lambda item: (
            priority_order.get(item["priority"], 99),
            -(item["cvss_score"] or 0)
        )
    )

    return prepared


def create_summary(ports, findings):
    """Create report statistics."""

    return {
        "open_ports": len(ports),
        "total_cve_records": len(findings),
        "confirmed": sum(
            1 for f in findings
            if f["match_status"] == "CONFIRMED CPE/VERSION MATCH"
        ),
        "potential": sum(
            1 for f in findings
            if f["match_status"].startswith("POTENTIAL")
        ),
        "unverified": sum(
            1 for f in findings
            if f["match_status"].startswith("UNVERIFIED")
        ),
        "not_affected": sum(
            1 for f in findings
            if f["match_status"].startswith("NOT AFFECTED")
        )
    }


def export_json(report, filename):
    """Save report as JSON."""

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)


def export_csv(findings, filename):
    """Save vulnerability findings as CSV."""

    fields = [
        "cve_id",
        "matched_product",
        "cvss_score",
        "severity",
        "cvss_version",
        "priority",
        "match_status",
        "description"
    ]

    with open(
        filename,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            extrasaction="ignore"
        )

        writer.writeheader()
        writer.writerows(findings)


def generate_reports(target, inventory, ports, findings):
    """Generate JSON and CSV reports."""

    os.makedirs("reports", exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    prepared = prepare_findings(findings)

    report = {
        "project": "VulnTrack",
        "scan_target": target,
        "scan_date": datetime.now().isoformat(timespec="seconds"),
        "asset_inventory": inventory,
        "open_ports": ports,
        "summary": create_summary(ports, prepared),
        "findings": prepared
    }

    json_file = f"reports/vulntrack_report_{timestamp}.json"
    csv_file = f"reports/vulntrack_report_{timestamp}.csv"

    export_json(report, json_file)
    export_csv(prepared, csv_file)

    print("\n========== REPORT EXPORT ==========")
    print("JSON report:", json_file)
    print("CSV report:", csv_file)
    print("Reports saved successfully.")
    print("===================================")

    return report
