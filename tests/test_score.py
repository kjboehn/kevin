import sys
sys.path.insert(0, "src")

from kevin.score import classify, rank_records


def make(cvss, epss=0.0, ransomware=False, cve_id="CVE-T"):
    return {"cve_id": cve_id, "cvss": cvss, "epss": epss, "ransomware": ransomware}


def test_critical_when_severe_and_ransomware():
    assert classify(make(9.8, ransomware=True)) == "CRITICAL"


def test_critical_when_severe_and_likely():
    assert classify(make(9.8, epss=0.9)) == "CRITICAL"


def test_critical_boundary_is_inclusive():
    assert classify(make(9.0, ransomware=True)) == "CRITICAL"


def test_high_when_severe_but_new_with_low_epss():
    assert classify(make(9.8, epss=0.01)) == "HIGH"


def test_high_when_ransomware_even_with_moderate_cvss():
    assert classify(make(5.0, ransomware=True)) == "HIGH"


def test_high_when_serious_and_likely():
    assert classify(make(7.5, epss=0.6)) == "HIGH"


def test_medium_when_serious_but_unlikely():
    assert classify(make(7.5, epss=0.1)) == "MEDIUM"


def test_medium_when_cvss_unknown():
    assert classify(make(None, epss=0.01)) == "MEDIUM"


def test_low_when_minor_and_unlikely():
    assert classify(make(3.0, epss=0.01)) == "LOW"


def test_rank_orders_by_tier_then_cvss():
    records = [
        make(5.0, cve_id="MED"),
        make(9.1, epss=0.01, cve_id="HIGH-LOWER"),
        make(9.9, epss=0.01, cve_id="HIGH-HIGHER"),
        make(9.8, ransomware=True, cve_id="CRIT"),
    ]
    order = [r["cve_id"] for r in rank_records(records)]
    assert order == ["CRIT", "HIGH-HIGHER", "HIGH-LOWER", "MED"]


def test_rank_does_not_modify_input():
    records = [make(9.8, ransomware=True)]
    rank_records(records)
    assert "tier" not in records[0]