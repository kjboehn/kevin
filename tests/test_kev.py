import sys
sys.path.insert(0, "src")

from kevin.kev import newest


def test_newest_returns_most_recent_first():
    vulns = [
        {"cveID": "CVE-A", "dateAdded": "2024-01-01"},
        {"cveID": "CVE-B", "dateAdded": "2025-06-15"},
        {"cveID": "CVE-C", "dateAdded": "2023-03-10"},
    ]
    result = newest(vulns, n=2)
    assert [v["cveID"] for v in result] == ["CVE-B", "CVE-A"]