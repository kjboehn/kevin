import os
from pathlib import Path

from kevin.dashboard import write_dashboard
from kevin.epss import fetch_epss
from kevin.kev import fetch_kev, newest
from kevin.merge import build_records
from kevin.notify import notify
from kevin.nvd import fetch_nvd_many
from kevin.score import rank_records
from kevin.seen import find_new, load_seen, save_seen

DASHBOARD_SIZE = 10
SITE_DIR = Path("site")


def main():
    vulns = fetch_kev()
    all_ids = {v["cveID"] for v in vulns}
    seen = load_seen()

    # First run (no saved state): remember everything, alert on nothing.
    new = find_new(vulns, seen) if seen else []
    top = newest(vulns, DASHBOARD_SIZE)

    # Enrich each CVE once, even if it is both new and on the dashboard.
    entries = {v["cveID"]: v for v in top + new}
    ids = list(entries)
    records = build_records(list(entries.values()), fetch_epss(ids), fetch_nvd_many(ids))
    by_id = {r["cve_id"]: r for r in records}

    write_dashboard(rank_records([by_id[v["cveID"]] for v in top]), SITE_DIR)

    if not seen:
        save_seen(all_ids)
        print(f"First run: recorded {len(all_ids)} CVEs as seen. No alerts.")
        return []

    ranked = rank_records([by_id[v["cveID"]] for v in new])
    if not ranked:
        print("No new CVEs.")
    else:
        for r in ranked:
            print(f'{r["tier"]:9} cvss={r["cvss"]}  epss={r["epss"]}  {r["cve_id"]}  {r["name"]}')
        # Alert first, save last: if sending fails, these CVEs stay unseen
        # and are retried on the next run.
        if os.environ.get("NTFY_TOPIC"):
            notify(ranked)
        else:
            print("NTFY_TOPIC not set, skipping notification.")

    save_seen(seen | all_ids)
    return ranked


if __name__ == "__main__":
    main()