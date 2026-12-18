import sys
sys.path.insert(0, "src")

from kevin.seen import find_new, load_seen, save_seen


def test_load_seen_returns_empty_set_when_no_file(tmp_path):
    assert load_seen(tmp_path / "seen.json") == set()


def test_save_then_load_round_trips(tmp_path):
    path = tmp_path / "seen.json"
    save_seen({"CVE-B", "CVE-A"}, path)
    assert load_seen(path) == {"CVE-A", "CVE-B"}


def test_save_creates_missing_folder(tmp_path):
    path = tmp_path / "data" / "seen.json"
    save_seen({"CVE-A"}, path)
    assert path.exists()


def test_save_writes_sorted_ids(tmp_path):
    path = tmp_path / "seen.json"
    save_seen({"CVE-C", "CVE-A", "CVE-B"}, path)
    assert path.read_text().index("CVE-A") < path.read_text().index("CVE-C")


def test_find_new_returns_only_unseen():
    vulns = [{"cveID": "CVE-A"}, {"cveID": "CVE-B"}, {"cveID": "CVE-C"}]
    new = find_new(vulns, {"CVE-A", "CVE-C"})
    assert [v["cveID"] for v in new] == ["CVE-B"]


def test_find_new_returns_nothing_when_all_seen():
    vulns = [{"cveID": "CVE-A"}]
    assert find_new(vulns, {"CVE-A"}) == []