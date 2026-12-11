import os
import time
import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
METRIC_KEYS = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
NO_SCORE = {"score": None, "severity": None}

def _pick_primary(entries):
    for entry in entries:
        if entry.get("type") == "Primary":
            return entry
    return entries[0]

def parse_nvd(payload):
    vulns = payload.get("vulnerabilities", [])
    if not vulns:
        return dict(NO_SCORE)

    metrics = vulns[0]["cve"].get("metrics", {})
    for key in METRIC_KEYS:
        entries = metrics.get(key)
        if entries:
            entry = _pick_primary(entries)
            cvss = entry["cvssData"]
            severity = cvss.get("baseSeverity") or entry.get("baseSeverity")
            return {"score": cvss["baseScore"], "severity": severity}

    return dict(NO_SCORE)

def _api_key():
    return os.environ.get("NVD_API_KEY")


def fetch_nvd(cve_id):
    """Download one CVE from NVD and return its parsed score."""
    headers = {}
    if _api_key():
        headers["apiKey"] = _api_key()

    response = requests.get(
        NVD_URL,
        params={"cveId": cve_id},
        headers=headers,
        timeout=30,
    )
    response.raise_for_status()
    return parse_nvd(response.json())


def fetch_nvd_many(cve_ids):
    """Fetch several CVEs, pausing between requests to respect rate limits.

    Returns {cve_id: {"score": ..., "severity": ...}}.
    """
    # Without a key: 5 requests per 30 seconds. With a key: 50 per 30 seconds.
    delay = 0.6 if _api_key() else 6.0
    results = {}
    for i, cve_id in enumerate(cve_ids):
        if i > 0:
            time.sleep(delay)
        try:
            results[cve_id] = fetch_nvd(cve_id)
        except requests.RequestException as error:
            print(f"Warning: could not fetch {cve_id}: {error}")
            results[cve_id] = dict(NO_SCORE)
    return results


if __name__ == "__main__":
    print(fetch_nvd("CVE-2021-44228"))