"""Verification helpers: counts, hashes, extensions, Alembic, post-target rows."""

from __future__ import annotations

import drill_db_restore as drill

EXPECTED_COUNTS = {"contact": 20400, "registration": 52000}
SAMPLE = {
    "contact": [{"pk": "c-1", "hash": "aaa"}, {"pk": "c-2", "hash": "bbb"}],
    "registration": [{"pk": "r-1", "hash": "ccc"}],
}


def test_row_counts_pass_on_identical_numbers():
    check = drill.compare_row_counts(EXPECTED_COUNTS, dict(EXPECTED_COUNTS))
    assert check.ok is True
    assert check.detail["diffs"] == {}


def test_row_counts_report_every_difference():
    check = drill.compare_row_counts(EXPECTED_COUNTS, {"contact": 20400, "registration": 51999})
    assert check.ok is False
    assert check.detail["diffs"] == {"registration": {"snapshot": 52000, "restored": 51999}}


def test_row_hashes_pass_and_detect_one_changed_row():
    assert drill.compare_hashes(SAMPLE, {k: list(v) for k, v in SAMPLE.items()}).ok is True

    broken = {k: [dict(row) for row in v] for k, v in SAMPLE.items()}
    broken["contact"][1]["hash"] = "zzz"
    check = drill.compare_hashes(SAMPLE, broken)
    assert check.ok is False
    assert check.actual["mismatched"] == 1
    assert check.detail["mismatched"][0]["pk"] == "c-2"


def test_row_hashes_fail_when_nothing_was_compared():
    assert drill.compare_hashes({}, {}).ok is False


def test_extensions_pass_and_report_a_missing_one():
    ok = drill.compare_extensions({"vector": "0.8.7", "plpgsql": "1.0"}, {"vector": "0.8.7", "plpgsql": "1.0"})
    assert ok.ok is True
    missing = drill.compare_extensions({"vector": "0.8.7"}, {"plpgsql": "1.0"})
    assert missing.ok is False
    assert "vector" in missing.detail["missing"]
    mismatch = drill.compare_extensions({"vector": "0.8.7"}, {"vector": "0.7.0"})
    assert mismatch.ok is False
    assert mismatch.detail["version_mismatch"]["vector"]["actual"] == "0.7.0"


def test_alembic_revision_must_match():
    assert drill.compare_alembic("0001init", "0001init").ok is True
    assert drill.compare_alembic("0001init", None).ok is False
    assert drill.compare_alembic("0001init", "0002next").ok is False
    assert drill.compare_alembic(None, None).ok is False


def test_post_target_rows_must_be_absent():
    assert drill.check_post_target_rows(0).ok is True
    leaked = drill.check_post_target_rows(300)
    assert leaked.ok is False
    assert leaked.actual["rows_after_target"] == 300
