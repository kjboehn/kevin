import os
from datetime import datetime, timezone

import requests

from kevin.notify import send

API = "https://api.github.com"
WORKFLOW_FILE = "check.yml"
MAX_AGE_HOURS = 12  # check runs every 3 hours, with slack for delays


def parse_last_success(payload):
    """Return when the newest successful run finished, or None if there is none."""
    runs = payload.get("workflow_runs", [])
    if not runs:
        return None
    return datetime.fromisoformat(runs[0]["updated_at"].replace("Z", "+00:00"))


def fetch_last_success(repo, token):
    """Ask GitHub for the most recent successful run of the check workflow."""
    response = requests.get(
        f"{API}/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs",
        params={"status": "success", "per_page": 1},
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        },
        timeout=30,
    )
    response.raise_for_status()
    return parse_last_success(response.json())


def assess(last_success, now, max_age_hours=MAX_AGE_HOURS):
    """Return (title, body, priority, tags) describing KEVin's health."""
    if last_success is None:
        return (
            "KEVin: no successful runs found",
            "GitHub has no successful run of the check workflow on record.",
            "high",
            "warning",
        )
    hours = (now - last_success).total_seconds() / 3600
    if hours > max_age_hours:
        return (
            "KEVin may be stalled",
            f"Last successful check was {hours:.0f} hours ago.",
            "high",
            "warning",
        )
    return (
        "KEVin is alive",
        f"Last successful check was {hours:.0f} hours ago.",
        "low",
        "white_check_mark",
    )


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ["GITHUB_TOKEN"]
    last = fetch_last_success(repo, token)
    title, body, priority, tags = assess(last, datetime.now(timezone.utc))
    print(f"{title}: {body}")
    send(title, body, priority, tags)


if __name__ == "__main__":
    main()