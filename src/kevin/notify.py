import os

import requests

NTFY_BASE = "https://ntfy.sh"
MAX_LINES = 10

PRIORITY_BY_TIER = {
    "CRITICAL": "urgent",
    "HIGH": "high",
    "MEDIUM": "default",
    "LOW": "low",
}
TAGS_BY_TIER = {
    "CRITICAL": "rotating_light",
    "HIGH": "warning",
    "MEDIUM": "eyes",
    "LOW": "information_source",
}


def format_line(record):
    """One readable line for one ranked record."""
    cvss = record["cvss"] if record["cvss"] is not None else "n/a"
    epss = f'{record["epss"]:.2f}' if record["epss"] is not None else "n/a"
    flag = " RANSOMWARE" if record["ransomware"] else ""
    return (
        f'[{record["tier"]}] {record["cve_id"]} {record["name"]} '
        f"(CVSS {cvss}, EPSS {epss}){flag}"
    )


def build_message(ranked):
    """Return (title, body, priority, tags) for a ranked list of records."""
    top_tier = ranked[0]["tier"]
    count = len(ranked)
    noun = "vulnerability" if count == 1 else "vulnerabilities"
    title = f"KEVin: {count} new exploited {noun}"

    lines = [format_line(r) for r in ranked[:MAX_LINES]]
    if count > MAX_LINES:
        lines.append(f"...and {count - MAX_LINES} more")

    return title, "\n".join(lines), PRIORITY_BY_TIER[top_tier], TAGS_BY_TIER[top_tier]


def send(title, body, priority, tags, topic=None):
    """POST one notification to ntfy. Topic comes from NTFY_TOPIC if not given."""
    topic = topic or os.environ.get("NTFY_TOPIC")
    if not topic:
        raise RuntimeError("NTFY_TOPIC is not set")
    response = requests.post(
        f"{NTFY_BASE}/{topic}",
        data=body.encode("utf-8"),
        headers={"Title": title, "Priority": priority, "Tags": tags},
        timeout=30,
    )
    response.raise_for_status()


def notify(ranked, topic=None):
    """Send one summary notification for a ranked list. Does nothing if empty."""
    if not ranked:
        return
    title, body, priority, tags = build_message(ranked)
    send(title, body, priority, tags, topic=topic)