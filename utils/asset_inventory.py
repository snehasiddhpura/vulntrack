
import platform
import winreg


def get_windows_info():
    """Collect Windows operating system information."""

    info = {
        "name": "Unknown",
        "edition": "Unknown",
        "version": "Unknown",
        "build": "Unknown",
        "ubr": "Unknown",
        "architecture": platform.machine()
    }

    try:
        path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            path
        ) as key:

            info["name"] = winreg.QueryValueEx(
                key, "ProductName"
            )[0]

            info["edition"] = winreg.QueryValueEx(
                key, "EditionID"
            )[0]

            info["version"] = winreg.QueryValueEx(
                key, "DisplayVersion"
            )[0]

            info["build"] = winreg.QueryValueEx(
                key, "CurrentBuild"
            )[0]

            try:
                info["ubr"] = winreg.QueryValueEx(
                    key, "UBR"
                )[0]
            except OSError:
                pass

    except OSError as error:
        print("[!] Windows information error:", error)

    return info


def get_installed_software():
    """Read installed software from Windows registry."""

    software = []

    registry_paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    ]

    for path in registry_paths:

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                path
            ) as main_key:

                total = winreg.QueryInfoKey(main_key)[0]

                for index in range(total):

                    try:
                        subkey_name = winreg.EnumKey(
                            main_key, index
                        )

                        with winreg.OpenKey(
                            main_key, subkey_name
                        ) as subkey:

                            try:
                                name = winreg.QueryValueEx(
                                    subkey, "DisplayName"
                                )[0]

                                version = winreg.QueryValueEx(
                                    subkey, "DisplayVersion"
                                )[0]

                                software.append({
                                    "name": name,
                                    "version": version
                                })

                            except OSError:
                                continue

                    except OSError:
                        continue

        except OSError:
            continue

    return software


def get_vmware_info():
    """Find VMware Workstation and its installed version."""

    software = get_installed_software()

    for item in software:

        name = item["name"].lower()

        if name == "vmware workstation":
            return {
                "name": item["name"],
                "version": item["version"]
            }

    return {
        "name": "VMware Workstation",
        "version": "Not detected"
    }


def get_asset_inventory():
    """Collect all system asset information."""

    return {
        "operating_system": get_windows_info(),
        "vmware": get_vmware_info()
    }


def print_inventory():
    """Display the collected asset information."""

    inventory = get_asset_inventory()

    windows = inventory["operating_system"]
    vmware = inventory["vmware"]

    print("\n========== SYSTEM ASSET INVENTORY ==========")

    print("\nOPERATING SYSTEM")
    print("Name:", windows["name"])
    print("Edition:", windows["edition"])
    print("Release:", windows["version"])
    print("Build:", windows["build"])
    print("Update Revision:", windows["ubr"])
    print("Architecture:", windows["architecture"])

    print("\nINSTALLED SOFTWARE")
    print("Name:", vmware["name"])
    print("Version:", vmware["version"])

    print("\n============================================")

    return inventory


if __name__ == "__main__":
    print_inventory()

