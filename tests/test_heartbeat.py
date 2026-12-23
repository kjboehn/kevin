import sys
sys.path.insert(0, "src")

from datetime import datetime, timedelta, timezone

from kevin.heartbeat import assess, parse_last_success

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


def test_parse_last_success_reads_newest_run():
    payload = {"workflow_runs": [{"updated_at": "2026-12-28T09:05:30Z"}]}
    assert parse_last_success(payload) == datetime(
        2026, 12, 28, 9, 5, 30, tzinfo=timezone.utc
    )


def test_parse_last_success_returns_none_without_runs():
    assert parse_last_success({"workflow_runs": []}) is None


def test_fresh_run_gives_quiet_all_clear():
    title, body, priority, tags = assess(NOW - timedelta(hours=3), NOW)
    assert "alive" in title
    assert priority == "low"


def test_stale_run_raises_priority():
    title, body, priority, tags = assess(NOW - timedelta(hours=30), NOW)
    assert "stalled" in title
    assert priority == "high"
    assert "30 hours" in body


def test_no_runs_is_a_warning():
    assert assess(None, NOW)[2] == "high"


def test_exactly_at_the_limit_is_not_stale():
    assert assess(NOW - timedelta(hours=12), NOW)[2] == "low"