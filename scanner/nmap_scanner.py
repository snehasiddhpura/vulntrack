
import subprocess
import shutil
import ipaddress
import os
import xml.etree.ElementTree as ET

NMAP_PATH = (
    shutil.which("nmap")
    or r"C:\Program Files (x86)\Nmap\nmap.exe"
)


def scan_target(target):
    try:
        ipaddress.ip_address(target)
    except ValueError:
        print("[!] Invalid IP address.")
        return []

    if not os.path.isfile(NMAP_PATH):
        print("[!] Nmap executable not found.")
        return []

    command = [
        NMAP_PATH,
        "-sV",
        "--top-ports", "1000",
        "-T3",
        "-oX", "-",
        target
    ]

    print(f"\n[*] Scanning target: {target}")
    print("[*] Please wait...")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180
        )

        if result.returncode != 0:
            print("[!] Nmap scan failed.")
            print(result.stderr)
            return []

        root = ET.fromstring(result.stdout)
        findings = []

        for port in root.findall(".//port"):
            state = port.find("state")
            service = port.find("service")

            if state is None or state.get("state") != "open":
                continue

            service = service if service is not None else None

            cpe = ""

            if service is not None:
                cpe_element = service.find("cpe")

                if cpe_element is not None and cpe_element.text:
                    cpe = cpe_element.text.strip()

            findings.append({
                "port": port.get("portid"),
                "protocol": port.get("protocol"),
                "service": (
                    service.get("name", "unknown")
                    if service is not None else "unknown"
                ),
                "product": (
                    service.get("product", "")
                    if service is not None else ""
                ),
                "version": (
                    service.get("version", "")
                    if service is not None else ""
                ),
                "cpe": cpe
            })

        return findings

    except subprocess.TimeoutExpired:
        print("[!] Scan timed out.")
        return []

    except ET.ParseError:
        print("[!] Could not parse Nmap results.")
        return []

    except OSError as error:
        print(f"[!] System error: {error}")
        return []
