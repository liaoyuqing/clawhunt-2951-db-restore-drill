#!/usr/bin/env python3
"""Capture the source-side snapshot the drill verifies against.

The drill never connects to the source. Everything it needs to prove that the
restore is correct is recorded here, at the target time: row counts, extension
versions, the Alembic revision and a deterministic 50-row hash sample per key
table.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

import psycopg

from drill_db_restore import KEY_TABLES, EXTRA_TABLES, parse_time, utcnow, POST_TARGET_WHERE


def snapshot(dsn: str, target_time: dt.datetime, sample_rows: int, archive_dir: Path | None) -> dict:
    captured = utcnow()
    with psycopg.connect(dsn, connect_timeout=10, application_name="drill-snapshot") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT system_identifier::text FROM pg_control_system()")
            system_identifier = cur.fetchone()[0]
            cur.execute("SELECT current_setting('server_version'), current_setting('cluster_name')")
            server_version, cluster_name = cur.fetchone()
            cur.execute("SELECT pg_current_wal_lsn()::text, pg_walfile_name(pg_current_wal_lsn())")
            wal_lsn, wal_segment = cur.fetchone()
            cur.execute("SELECT setting FROM pg_settings WHERE name = 'archive_timeout'")
            archive_timeout = int(str(cur.fetchone()[0]).rstrip("s") or 0)
            cur.execute("SELECT version_num FROM alembic_version LIMIT 1")
            alembic_revision = cur.fetchone()[0]
            cur.execute("SELECT extname, extversion FROM pg_extension ORDER BY extname")
            extensions = {name: version for name, version in cur.fetchall()}

            tables: dict[str, dict] = {}
            for table in KEY_TABLES + EXTRA_TABLES:
                cur.execute(f"SELECT count(*), max(created_at) FROM {table}")
                rows, max_created = cur.fetchone()
                max_updated = None
                cur.execute(
                    "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' "
                    "AND table_name = %s AND column_name = 'updated_at')",
                    (table,),
                )
                if cur.fetchone()[0]:
                    cur.execute(f"SELECT max(updated_at) FROM {table}")
                    max_updated = cur.fetchone()[0]
                entry = {
                    "rows": rows,
                    "max_created_at": max_created.isoformat() if max_created else None,
                    "max_updated_at": max_updated.isoformat() if max_updated else None,
                }
                if table in KEY_TABLES:
                    cur.execute(
                        f"WITH s AS (SELECT id FROM {table} ORDER BY md5(id::text) LIMIT %s) "
                        f"SELECT s.id::text, md5(x::text) FROM {table} x JOIN s ON x.id = s.id ORDER BY s.id::text",
                        (sample_rows,),
                    )
                    entry["sample"] = [{"pk": pk, "hash": digest} for pk, digest in cur.fetchall()]
                tables[table] = entry

            cur.execute(f"SELECT count(*) FROM contact WHERE {POST_TARGET_WHERE}")
            post_target_existing = cur.fetchone()[0]

    segments: list[str] = []
    if archive_dir and archive_dir.is_dir():
        segments = sorted(path.name for path in archive_dir.iterdir() if path.is_file() and not path.name.endswith(".enc"))

    return {
        "captured_at": captured.isoformat(timespec="seconds"),
        "target_time": target_time.isoformat(timespec="seconds"),
        "source": {
            "endpoint": None,
            "system_identifier": system_identifier,
            "server_version": server_version,
            "cluster_name": cluster_name,
            "wal_lsn": wal_lsn,
            "wal_segment": wal_segment,
        },
        "alembic_revision": alembic_revision,
        "extensions": extensions,
        "archive_timeout_seconds": archive_timeout,
        "tables": tables,
        "post_target_guard": {"table": "contact", "where": POST_TARGET_WHERE, "expected": 0},
        "post_target_rows_at_capture": post_target_existing,
        "wal": {"segments": segments},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture the source snapshot for a drill")
    parser.add_argument("--dsn", default=os.environ.get("DRILL_SOURCE_DSN", ""))
    parser.add_argument("--out", default="drill/source-snapshot.json")
    parser.add_argument("--target-time", required=True)
    parser.add_argument("--sample-rows", type=int, default=50)
    parser.add_argument("--archive", default="drill/archive")
    args = parser.parse_args(argv)

    if not args.dsn:
        print("DRILL_SOURCE_DSN is not set", file=sys.stderr)
        return 2
    from urllib.parse import unquote, urlsplit

    parts = urlsplit(args.dsn)
    payload = snapshot(args.dsn, parse_time(args.target_time), args.sample_rows, Path(args.archive))
    payload["source"]["endpoint"] = {
        "host": parts.hostname or "",
        "port": parts.port or 5432,
        "dbname": parts.path.lstrip("/") or "postgres",
        "user": unquote(parts.username or ""),
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    summary = {
        "out": str(out),
        "captured_at": payload["captured_at"],
        "target_time": payload["target_time"],
        "tables": {table: entry["rows"] for table, entry in payload["tables"].items()},
        "sample_rows_per_table": args.sample_rows,
        "total_rows": sum(entry["rows"] for entry in payload["tables"].values()),
        "extensions": payload["extensions"],
        "alembic_revision": payload["alembic_revision"],
        "wal_segments": len(payload["wal"]["segments"]),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
