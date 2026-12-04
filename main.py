
import time

from scanner.nmap_scanner import scan_target
from vulnerability.cve_lookup import lookup_cves
from utils.asset_inventory import print_inventory
from reports.report_generator import (
    generate_reports,
    prepare_findings
)


def main():
    print("=" * 55)
    print("          VulnTrack - Vulnerability Manager")
    print("=" * 55)

    # Module 1: Asset inventory
    inventory = print_inventory()

    # Module 2: Authorized network scan
    target = input("\nEnter authorized target IP: ").strip()

    print("\nOnly scan systems you own or have permission to test.")

    confirmation = input("Type YES to authorize this scan: ").strip()

    if confirmation != "YES":
        print("[!] Scan cancelled.")
        return

    ports = scan_target(target)

    if not ports:
        print("[!] No open ports found or scan failed.")
        return

    print("\n========== OPEN PORTS ==========")

    for item in ports:
        print(
            f"{item['port']}/{item['protocol']} | "
            f"{item['service']} | "
            f"{item['product']} | "
            f"{item['version']}"
        )

    # Module 3: Build asset targets
    windows = inventory["operating_system"]
    vmware = inventory["vmware"]

    assets = [
        {
            "product": "Microsoft Windows 10",
            "version": windows["version"],
            "service": "Windows",
            "cpe_vendor": "microsoft",
            "cpe_product": "windows_10",
            "cpe_version": windows["version"].lower()
        }
    ]

    if vmware["version"] != "Not detected":
        assets.append({
            "product": "VMware Workstation",
            "version": vmware["version"],
            "service": "VMware",
            "cpe_vendor": "vmware",
            "cpe_product": "workstation",
            "cpe_version": vmware["version"]
        })

    # Module 4: CVE analysis
    print("\n========== ASSET CVE ANALYSIS ==========")

    all_findings = []

    for index, asset in enumerate(assets):
        if index > 0:
            time.sleep(6)

        print("\nAsset:", asset["product"])
        print("Installed version:", asset["version"])

        findings = lookup_cves(asset)
        all_findings.extend(findings)

    # Module 5: Prioritized vulnerability report
    prepared = prepare_findings(all_findings)

    print("\n========== VULNERABILITY REPORT ==========")

    if not prepared:
        print("No CVE records returned by NVD.")

    for finding in prepared:
        print("\n" + "-" * 55)
        print("CVE ID:", finding["cve_id"])
        print("CVSS:", finding["cvss_score"])
        print("Severity:", finding["severity"])
        print("Priority:", finding["priority"])
        print("Match status:", finding["match_status"])
        print("Product:", finding["matched_product"])
        print("Description:", finding["description"][:250])

    # Module 6: Export reports
    generate_reports(
        target=target,
        inventory=inventory,
        ports=ports,
        findings=all_findings
    )

    print("\n========== SCAN SUMMARY ==========")
    print("Open ports:", len(ports))
    print("Assets analyzed:", len(assets))
    print("CVE records returned:", len(all_findings))

    confirmed = sum(
        1 for f in all_findings
        if f["match_status"] == "CONFIRMED CPE/VERSION MATCH"
    )

    potential = sum(
        1 for f in all_findings
        if f["match_status"].startswith("POTENTIAL")
    )

    unverified = sum(
        1 for f in all_findings
        if f["match_status"].startswith("UNVERIFIED")
    )

    not_affected = sum(
        1 for f in all_findings
        if f["match_status"].startswith("NOT AFFECTED")
    )

    print("Confirmed matches:", confirmed)
    print("Potential matches:", potential)
    print("Unverified matches:", unverified)
    print("Not affected:", not_affected)
    print("==================================")


if __name__ == "__main__":
    main()
