import sys
sys.path.insert(0, "src")

from kevin.merge import build_records


def sample_kev():
    return [{
        "cveID": "CVE-A",
        "vulnerabilityName": "Test Bug",
        "vendorProject": "Acme",
        "product": "Widget",
        "dateAdded": "2026-12-09",
        "knownRansomwareCampaignUse": "Known",
    }]


def test_build_records_combines_all_sources():
    records = build_records(
        sample_kev(),
        {"CVE-A": 0.91},
        {"CVE-A": {"score": 9.8, "severity": "CRITICAL"}},
    )
    assert records[0]["cve_id"] == "CVE-A"
    assert records[0]["epss"] == 0.91
    assert records[0]["cvss"] == 9.8
    assert records[0]["severity"] == "CRITICAL"
    assert records[0]["ransomware"] is True


def test_build_records_handles_missing_scores():
    records = build_records(sample_kev(), {}, {})
    assert records[0]["epss"] is None
    assert records[0]["cvss"] is None
    assert records[0]["severity"] is None


def test_ransomware_unknown_is_false():
    kev = sample_kev()
    kev[0]["knownRansomwareCampaignUse"] = "Unknown"
    assert build_records(kev, {}, {})[0]["ransomware"] is False