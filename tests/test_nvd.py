import sys
sys.path.insert(0, "src")

from kevin.nvd import parse_nvd


def make_payload(metrics):
    return {"vulnerabilities": [{"cve": {"id": "CVE-TEST", "metrics": metrics}}]}


def test_parse_nvd_reads_v31_score():
    payload = make_payload({
        "cvssMetricV31": [
            {"type": "Primary",
             "cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}
        ]
    })
    assert parse_nvd(payload) == {"score": 10.0, "severity": "CRITICAL"}


def test_parse_nvd_prefers_primary_entry():
    payload = make_payload({
        "cvssMetricV31": [
            {"type": "Secondary",
             "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
            {"type": "Primary",
             "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
        ]
    })
    assert parse_nvd(payload)["score"] == 9.8


def test_parse_nvd_falls_back_to_v2():
    payload = make_payload({
        "cvssMetricV2": [
            {"type": "Primary", "baseSeverity": "HIGH",
             "cvssData": {"baseScore": 7.5}}
        ]
    })
    assert parse_nvd(payload) == {"score": 7.5, "severity": "HIGH"}


def test_parse_nvd_handles_missing_metrics():
    payload = make_payload({})
    assert parse_nvd(payload) == {"score": None, "severity": None}


def test_parse_nvd_handles_empty_results():
    assert parse_nvd({"vulnerabilities": []}) == {"score": None, "severity": None}