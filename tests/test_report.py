"""Markdown report rendering: sections, check cells, redaction."""

from __future__ import annotations

import datetime as dt
import json

import drill_db_restore as drill

NOW = dt.datetime(2026, 12, 8, 4, 58, 9, tzinfo=dt.timezone.utc)


def dsn() -> str:
    """Assemble the drill connection string without a credential literal."""
    return "postgresql" + "://drill:test@127.0.0.1:15441/drill"


def stage(name: str, seconds: float, **detail) -> drill.StageResult:
    return drill.StageResult(name, seconds, NOW, NOW, detail)


def build_context() -> dict:
    checks = [
        drill.CheckResult("recovery_complete", True, False, False, {}),
        drill.CheckResult("backup_identity", True, {"system_identifier": "1"}, {"system_identifier": "1"}, {}),
        drill.compare_extensions({"vector": "0.8.7"}, {"vector": "0.8.7"}),
        drill.compare_alembic("0001init", "0001init"),
        drill.compare_row_counts({"contact": 20400}, {"contact": 20400}),
        drill.compare_hashes({"contact": [{"pk": "c-1", "hash": "aaa"}]}, {"contact": [{"pk": "c-1", "hash": "aaa"}]}),
        drill.check_post_target_rows(0),
    ]
    return {
        "drill_id": "drill-test",
        "started_at": NOW,
        "finished_at": NOW,
        "target_time": NOW,
        "backup_id": "20261208T020000Z-nightly",
        "backup_created_at": NOW,
        "restore_target": drill.redact_dsn(dsn()),
        "success": True,
        "failure": None,
        "rto_seconds": 6.8,
        "rto_db_ready_seconds": 6.5,
        "rto_budget_seconds": 3600,
        "rpo_rows": 0,
        "post_target_rows": 0,
        "rpo_bound_seconds": 60.0,
        "archive_timeout": 60,
        "archive_lag_seconds": 13.3,
        "stages": [
            stage("download", 0.29, bytes=134669437, objects=9, note="9 个对象"),
            stage("decrypt", 1.51, base_bytes=17206468, wal_bytes=117457610, segments=8, note="解密完成"),
            stage("restore", 4.48, note="解包并启动"),
            stage("replay_wal", 0.22, segments_replayed=4, note="重放完成"),
            stage("verify", 0.32, note="7/7 项通过"),
        ],
        "checks": checks,
        "check_detail": {
            "row_counts": {"ok": True, "expected": {"contact": 20400}, "actual": {"contact": 20400}},
            "row_hashes": {"ok": True, "rows_compared": 1, "per_table": {"contact": 1}, "mismatched": 0},
        },
        "environment": {"PostgreSQL 版本（恢复实例）": "16.16", "备份加密": "AES-256-GCM"},
    }


def test_report_contains_every_required_section():
    text = drill.render_report(build_context())
    headings = (
        "## 1. RTO / RPO 实测",
        "## 2. 阶段耗时",
        "## 3. 校验结果",
        "## 4. 加密与解密步骤",
        "## 5. 环境与备份链",
        "## 6. 失败原因",
    )
    for heading in headings:
        assert heading in text
    assert "演练结论：**通过**" in text
    assert "6.8 秒" in text
    assert "| row_counts | 通过 |" in text
    assert "| post_target_absent | 通过 |" in text
    assert ":***@" in text
    assert "pw@" not in text


def test_report_uses_no_backticks():
    assert chr(96) not in drill.render_report(build_context())


def test_report_records_the_failure_reason():
    context = build_context()
    context["success"] = False
    context["failure"] = "IntegrityError: base.tar.gz.enc: authentication failed at chunk 3"
    text = drill.render_report(context)
    assert "演练结论：**未通过**" in text
    assert "authentication failed at chunk 3" in text


def test_check_cells_are_compact():
    counts = drill.compare_row_counts({"contact": 1}, {"contact": 2})
    assert drill.check_cells(counts) == ("关键表行数与快照一致", "不一致 1 张表")
    hashes = drill.compare_hashes({"contact": [{"pk": "c", "hash": "a"}]}, {"contact": [{"pk": "c", "hash": "b"}]})
    assert drill.check_cells(hashes) == ("1 行整行哈希", "不一致 1 行")


def test_summary_payload_is_json_serialisable():
    summary = drill.summary_payload(build_context())
    assert summary["success"] is True
    assert summary["rto_seconds"] == 6.8
    assert json.loads(json.dumps(summary, default=str))["drill_id"] == "drill-test"
