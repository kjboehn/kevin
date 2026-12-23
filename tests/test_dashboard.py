from pathlib import Path
import sys
sys.path.insert(0, "src")

from kevin.dashboard import render_page, write_dashboard


def rec(**overrides):
    base = {
        "tier": "HIGH", "cve_id": "CVE-2026-0001", "name": "Test Bug",
        "vendor": "Acme", "product": "Widget", "date_added": "2026-12-09",
        "cvss": 9.8, "epss": 0.5, "ransomware": False,
    }
    base.update(overrides)
    return base


def test_page_contains_each_cve_id():
    page = render_page([rec(cve_id="CVE-A"), rec(cve_id="CVE-B")], "now")
    assert "CVE-A" in page and "CVE-B" in page


def test_page_keeps_given_order():
    page = render_page([rec(cve_id="CVE-FIRST"), rec(cve_id="CVE-SECOND")], "now")
    assert page.index("CVE-FIRST") < page.index("CVE-SECOND")


def test_page_escapes_untrusted_text():
    page = render_page([rec(name="<script>alert(1)</script>")], "now")
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_page_shows_na_for_missing_scores():
    page = render_page([rec(cvss=None, epss=None)], "now")
    assert "CVSS n/a" in page and "EPSS n/a" in page


def test_ransomware_badge_only_when_known():
    assert "Ransomware" in render_page([rec(ransomware=True)], "now")
    assert "Ransomware" not in render_page([rec(ransomware=False)], "now")


def test_page_handles_empty_list():
    assert "No data" in render_page([], "now")


def test_write_dashboard_creates_index_html(tmp_path: Path):
    write_dashboard([rec()], tmp_path / "site", updated="now")
    assert (tmp_path / "site" / "index.html").exists()