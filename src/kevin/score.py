# Tunable thresholds (see docs/design.md)
CRITICAL_CVSS = 9.0
HIGH_CVSS = 7.0
MEDIUM_CVSS = 4.0
LIKELY_EPSS = 0.5
POSSIBLE_EPSS = 0.2

TIER_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def classify(record):
    """Return the tier name for one merged record."""
    cvss = record.get("cvss")
    score = cvss or 0.0                  # None becomes 0.0 for comparisons
    epss = record.get("epss") or 0.0
    ransomware = record.get("ransomware", False)

    if score >= CRITICAL_CVSS and (ransomware or epss >= LIKELY_EPSS):
        return "CRITICAL"
    if score >= CRITICAL_CVSS or ransomware or (
        score >= HIGH_CVSS and epss >= LIKELY_EPSS
    ):
        return "HIGH"
    if cvss is None or score >= MEDIUM_CVSS or epss >= POSSIBLE_EPSS:
        return "MEDIUM"
    return "LOW"


def rank_records(records):
    """Return copies of the records with a 'tier' field, highest priority first."""
    ranked = [{**r, "tier": classify(r)} for r in records]
    return sorted(
        ranked,
        key=lambda r: (
            TIER_ORDER[r["tier"]],
            -(r["cvss"] or 0.0),
            -(r["epss"] or 0.0),
        ),
    )


if __name__ == "__main__":
    from kevin.epss import fetch_epss
    from kevin.kev import fetch_kev, newest
    from kevin.merge import build_records
    from kevin.nvd import fetch_nvd_many

    top = newest(fetch_kev(), 10)
    ids = [v["cveID"] for v in top]
    records = build_records(top, fetch_epss(ids), fetch_nvd_many(ids))

    for r in rank_records(records):
        print(f'{r["tier"]:9} cvss={r["cvss"]}  epss={r["epss"]}  {r["cve_id"]}  {r["name"]}')