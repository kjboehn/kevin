import sys
sys.path.insert(0, "src")

import pytest

from kevin.notify import MAX_LINES, build_message, format_line, send


def rec(tier="HIGH", cvss=9.8, epss=0.5, ransomware=False, cve_id="CVE-T"):
    return {"tier": tier, "cvss": cvss, "epss": epss,
            "ransomware": ransomware, "cve_id": cve_id, "name": "Test Bug"}


def test_format_line_handles_missing_scores():
    line = format_line(rec(cvss=None, epss=None))
    assert "CVSS n/a" in line and "EPSS n/a" in line


def test_format_line_flags_ransomware():
    assert "RANSOMWARE" in format_line(rec(ransomware=True))


def test_priority_follows_top_tier():
    ranked = [rec(tier="CRITICAL"), rec(tier="LOW")]
    assert build_message(ranked)[2] == "urgent"


def test_title_uses_singular_for_one():
    assert build_message([rec()])[0] == "KEVin: 1 new exploited vulnerability"


def test_title_uses_plural_for_many():
    assert "vulnerabilities" in build_message([rec(), rec()])[0]


def test_long_lists_are_truncated():
    ranked = [rec(cve_id=f"CVE-{i}") for i in range(MAX_LINES + 3)]
    body = build_message(ranked)[1]
    assert body.count("\n") == MAX_LINES
    assert body.endswith("...and 3 more")


def test_send_requires_a_topic(monkeypatch):
    monkeypatch.delenv("NTFY_TOPIC", raising=False)
    with pytest.raises(RuntimeError):
        send("t", "b", "default", "eyes")