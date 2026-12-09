import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

def fetch_kev():
    """Download the KEV catalog and return the list of vulnerability dicts."""
    response = requests.get(KEV_URL, timeout=30)
    response.raise_for_status()
    data = response.json()
    return data["vulnerabilities"]

if __name__ == "__main__":
    vulns = fetch_kev()
    print(f"Fetched {len(vulns)} vulnerabilities")