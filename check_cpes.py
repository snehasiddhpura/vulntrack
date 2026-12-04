
import requests
import time

CPE_API_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"

SEARCHES = [
    {
        "name": "Windows 10",
        "query": "cpe:2.3:o:microsoft:windows_10:*",
        "vendor": "microsoft",
        "product": "windows_10",
        "expected": ["22h2", "19045"]
    },
    {
        "name": "VMware Workstation",
        "query": "cpe:2.3:a:vmware:workstation:*",
        "vendor": "vmware",
        "product": "workstation",
        "expected": ["26.0.1"]
    }
]

RESULTS_PER_PAGE = 200
REQUEST_TIMEOUT = 30


def get_all_cpe_records(search):
    """Retrieve all matching CPE records using NVD pagination."""

    all_products = []
    start_index = 0

    while True:
        params = {
            "cpeMatchString": search["query"],
            "resultsPerPage": RESULTS_PER_PAGE,
            "startIndex": start_index
        }

        try:
            response = requests.get(
                CPE_API_URL,
                params=params,
                timeout=REQUEST_TIMEOUT
            )

            response.raise_for_status()
            data = response.json()

        except requests.exceptions.RequestException as error:
            print("NVD request failed:", error)
            return None

        products = data.get("products", [])
        total_results = data.get("totalResults", 0)

        all_products.extend(products)

        print(
            f"Retrieved {len(all_products)} "
            f"of {total_results} records..."
        )

        start_index += len(products)

        if not products or start_index >= total_results:
            break

        # Avoid sending requests too quickly.
        time.sleep(1)

    return all_products


def search_cpe(search):
    print("\n" + "=" * 60)
    print("PRODUCT:", search["name"])
    print("=" * 60)

    products = get_all_cpe_records(search)

    if products is None:
        print("Could not complete this search.")
        return

    print("\nTotal records retrieved:", len(products))

    exact_matches = []

    for item in products:
        cpe = item.get("cpe", {})

        if cpe.get("deprecated", False):
            continue

        cpe_name = cpe.get("cpeName", "")
        parts = cpe_name.split(":")

        if len(parts) != 13:
            continue

        vendor = parts[3]
        product = parts[4]
        version = parts[5]

        if (
            vendor == search["vendor"]
            and product == search["product"]
        ):
            exact_matches.append({
                "cpe": cpe_name,
                "version": version
            })

    print("\nExact product matches:")
    print("-" * 60)

    for match in exact_matches:
        print("CPE:", match["cpe"])
        print("Version:", match["version"])
        print("-" * 45)

    if not exact_matches:
        print("No exact product records returned.")

    print("\nExpected identifier checks:")
    print("-" * 60)

    for expected in search["expected"]:
        found = any(
            expected.lower() in match["cpe"].lower()
            or expected.lower() == match["version"].lower()
            for match in exact_matches
        )

        print(
            f"{expected}:",
            "FOUND" if found else "NOT FOUND"
        )

    print("\nSearch summary:")
    print("Product:", search["name"])
    print("Matching CPE records:", len(exact_matches))


if __name__ == "__main__":
    for search in SEARCHES:
        search_cpe(search)
