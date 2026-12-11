import requests

EPSS_URL = "https://api.first.org/data/v1/epss"
CHUNK_SIZE = 100

def parse_epss(payload):
    """Turn an EPSS API response into a {cve_id: score} dictionary."""
    scores = {}
    for item in payload["data"]:
        scores[item["cve"]] = float(item["epss"])
    return scores

def fetch_epss(cve_ids):
    """Fetch EPSS scores for a list of CVE IDs. Returns {cve_id: score}"""
    scores = {}
    for i in range(0, len(cve_ids), CHUNK_SIZE):
        chunk = cve_ids[i:i + CHUNK_SIZE]
        response = requests.get(
            EPSS_URL,
            params={"cve": ",".join(chunk)},
            timeout=30
        )
        response.raise_for_status()
        scores.update(parse_epss(response.json()))
    return scores

if __name__ == "__main__":
    print(fetch_epss(["CVE-2021-44228", "CVE-2021-40438"]))