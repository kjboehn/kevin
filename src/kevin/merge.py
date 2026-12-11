def build_records(kev_vulns, epss_scores, nvd_scores):
    """Combine KEV entries with EPSS and NVD data into one record per CVE.

    A CVE missing from EPSS or NVD gets None for those fields instead of
    causing an error.
    """
    records = []
    for vuln in kev_vulns:
        cve_id = vuln["cveID"]
        nvd = nvd_scores.get(cve_id, {})
        records.append({
            "cve_id": cve_id,
            "name": vuln["vulnerabilityName"],
            "vendor": vuln["vendorProject"],
            "product": vuln["product"],
            "date_added": vuln["dateAdded"],
            "ransomware": vuln.get("knownRansomwareCampaignUse") == "Known",
            "epss": epss_scores.get(cve_id),
            "cvss": nvd.get("score"),
            "severity": nvd.get("severity"),
        })
    return records


if __name__ == "__main__":
    # Imports live here so build_records stays easy to test on its own.
    from kevin.epss import fetch_epss
    from kevin.kev import fetch_kev, newest
    from kevin.nvd import fetch_nvd_many

    top = newest(fetch_kev(), 10)
    ids = [v["cveID"] for v in top]

    epss = fetch_epss(ids)
    nvd = fetch_nvd_many(ids)

    for r in build_records(top, epss, nvd):
        print(r["cve_id"], r["cvss"], r["epss"], r["ransomware"], r["name"])