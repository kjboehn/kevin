import json
from pathlib import Path

SEEN_PATH = Path("data/seen.json")


def load_seen(path=SEEN_PATH):
    """Return the set of CVE IDs already seen. Empty set if no file yet."""
    path = Path(path)
    if not path.exists():
        return set()
    with open(path) as f:
        return set(json.load(f))


def save_seen(cve_ids, path=SEEN_PATH):
    """Write CVE IDs to disk as a sorted list, creating folders if needed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(sorted(cve_ids), f, indent=2)


def find_new(vulns, seen):
    """Return the KEV entries whose CVE ID is not in `seen`."""
    return [v for v in vulns if v["cveID"] not in seen]