"""End-to-end drill against a running docker compose project (opt-in)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import drill_db_restore as drill

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(os.environ.get("DRILL_INTEGRATION") != "1", reason="set DRILL_INTEGRATION=1 with the compose project up")
def test_plan_only_run_passes_the_guards(tmp_path):
    options = drill.Options(
        target_time=drill.utcnow(),
        restore_dsn=os.environ["DRILL_RESTORE_DSN"],
        source_dsn=os.environ.get("DRILL_SOURCE_DSN"),
        store_dir=ROOT / "drill" / "objectstore",
        work_dir=tmp_path / "work",
        snapshot_path=ROOT / "drill" / "source-snapshot.json",
        report_path=tmp_path / "report.md",
        summary_path=tmp_path / "summary.json",
        events_path=tmp_path / "events.jsonl",
        rto_budget_seconds=3600,
        compose_file=ROOT / "docker-compose.yml",
        compose_project="db-restore-drill",
        restore_service="db-restore",
        restore_volume="drill-restore-pgdata",
        pg_image="db-restore-drill/pg16:local",
        restore_container="drill-db-restore",
        plan_only=True,
        env=dict(os.environ),
    )
    journal = drill.Journal(options.work_dir / "drill-run.log", options.events_path)
    summary = drill.run_drill(options, journal)
    assert summary["plan_only"] is True
