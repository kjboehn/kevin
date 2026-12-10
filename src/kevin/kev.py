import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

def fetch_kev():
    """Download the KEV catalog and return the list of vulnerability dicts."""
    response = requests.get(KEV_URL, timeout=30)
    response.raise_for_status()
    data = response.json()
    return data["vulnerabilities"]

def newest(vulns, n=10):
    """Return the 10 most recently added vulnerabilities, newest first"""
    #sort by the 'dateAdded' field, descending, and keep the first n
    return sorted(vulns, key=lambda v: v["dateAdded"], reverse=True)[:n]

if __name__ == "__main__":
    vulns = fetch_kev()
    for v in newest(vulns):
        print(v["dateAdded"], v["cveID"], v["vulnerabilityName"])