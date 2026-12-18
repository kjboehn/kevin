import os

from kevin.epss import fetch_epss
from kevin.kev import fetch_kev
from kevin.merge import build_records
from kevin.nvd import fetch_nvd_many
from kevin.score import rank_records
from kevin.seen import find_new, load_seen, save_seen
from kevin.notify import notify

def main():
    vulns = fetch_kev()
    all_ids = {v["cveID"] for v in vulns}
    seen = load_seen()

    # First run: remember everything, alert on nothing.
    if not seen:
        save_seen(all_ids)
        print(f"First run: recorded {len(all_ids)} CVEs as seen. No alerts.")
        return []

    new = find_new(vulns, seen)
    if not new:
        print("No new CVEs.")
        return []

    ids = [v["cveID"] for v in new]
    records = build_records(new, fetch_epss(ids), fetch_nvd_many(ids))
    ranked = rank_records(records)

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