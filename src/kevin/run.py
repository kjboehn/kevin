from kevin.epss import fetch_epss
from kevin.kev import fetch_kev
from kevin.merge import build_records
from kevin.nvd import fetch_nvd_many
from kevin.score import rank_records
from kevin.seen import find_new, load_seen, save_seen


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

    # Save last, so a crash above means these CVEs are retried next run.
    save_seen(seen | all_ids)
    return ranked


if __name__ == "__main__":
    main()