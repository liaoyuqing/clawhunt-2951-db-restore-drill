#!/usr/bin/env python3
"""Take an encrypted base backup of the drill source and publish it to the bucket.

The base backup itself is produced by pg_basebackup inside the source
container (it has to run next to PGDATA), then encrypted on the host and
uploaded under basebackups/<backup id>/.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

import psycopg

from drill_db_restore import KEY_TABLES, EXTRA_TABLES, LocalDirStore, encrypt_file, sha256_file, utcnow


def run(argv: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    print("$ " + " ".join(argv), flush=True)
    completed = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace")
    output = ((completed.stdout or "") + (completed.stderr or "")).strip()
    if output:
        for line in output.splitlines():
            print("  | " + line, flush=True)
    if check and completed.returncode != 0:
        raise SystemExit(f"command failed ({completed.returncode}): {' '.join(argv)}")
    return completed


def source_metadata(dsn: str) -> dict:
    with psycopg.connect(dsn, connect_timeout=10, application_name="drill-backup") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT system_identifier::text FROM pg_control_system()")
            system_identifier = cur.fetchone()[0]
            cur.execute("SELECT current_setting('server_version'), current_setting('cluster_name')")
            server_version, cluster_name = cur.fetchone()
            cur.execute("SELECT pg_current_wal_lsn()::text, pg_walfile_name(pg_current_wal_lsn())")
            wal_lsn, wal_segment = cur.fetchone()
            cur.execute("SELECT setting FROM pg_settings WHERE name = 'archive_timeout'")
            archive_timeout = cur.fetchone()[0]
            cur.execute("SELECT pg_size_pretty(pg_database_size(current_database()))")
            database_size = cur.fetchone()[0]
            cur.execute("SELECT version_num FROM alembic_version LIMIT 1")
            alembic_revision = cur.fetchone()[0]
            counts = {}
            for table in KEY_TABLES + EXTRA_TABLES:
                cur.execute(f"SELECT count(*) FROM {table}")
                counts[table] = cur.fetchone()[0]
            cur.execute(
                "SELECT pg_size_pretty(sum(pg_total_relation_size(c.oid))) "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relkind = 'r'"
            )
            table_size = cur.fetchone()[0]
    return {
        "system_identifier": system_identifier,
        "server_version": server_version,
        "cluster_name": cluster_name,
        "wal_lsn": wal_lsn,
        "wal_segment": wal_segment,
        "archive_timeout": archive_timeout,
        "database_size": database_size,
        "table_size": table_size,
        "alembic_revision": alembic_revision,
        "row_counts": counts,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Encrypted base backup for the restore drill")
    parser.add_argument("--label", default="manual", help="label recorded in the backup id")
    parser.add_argument("--store", default="drill/objectstore")
    parser.add_argument("--backup-dir", default="drill/backup", help="host path mounted at /backup in the source container")
    parser.add_argument("--container", default="drill-db-source")
    parser.add_argument("--dsn", default=os.environ.get("DRILL_SOURCE_DSN", ""))
    parser.add_argument("--passphrase-env", default="DRILL_BACKUP_PASSPHRASE")
    args = parser.parse_args(argv)

    passphrase = os.environ.get(args.passphrase_env, "")
    if not args.dsn:
        print("DRILL_SOURCE_DSN is not set", file=sys.stderr)
        return 2
    if not passphrase:
        print(f"{args.passphrase_env} is not set", file=sys.stderr)
        return 2

    backup_id = f"{utcnow().strftime('%Y%m%dT%H%M%SZ')}-{args.label}"
    backup_dir = Path(args.backup_dir) / backup_id
    store = LocalDirStore(Path(args.store))
    started = utcnow()

    print(f"[backup] {backup_id} -> {backup_dir}", flush=True)
    run(["docker", "exec", "-u", "postgres", args.container, "rm", "-rf", f"/backup/{backup_id}"], check=False)
    run(
        [
            "docker",
            "exec",
            "-u",
            "postgres",
            args.container,
            "pg_basebackup",
            "-D",
            f"/backup/{backup_id}",
            "-Ft",
            "-z",
            "-X",
            "stream",
            "-c",
            "fast",
            "--no-sync",
            "-U",
            "drill",
            "-l",
            args.label,
        ],
        check=True,
    )

    base_file = backup_dir / "base.tar.gz"
    wal_file = backup_dir / "pg_wal.tar.gz"
    if not base_file.is_file():
        raise SystemExit(f"pg_basebackup did not produce {base_file}")

    metadata = source_metadata(args.dsn)
    stored: dict[str, dict] = {}
    for name, path in (("base", base_file), ("wal", wal_file)):
        encrypted = backup_dir / f"{name}.tar.gz.enc"
        info = encrypt_file(path, encrypted, passphrase)
        key = f"basebackups/{backup_id}/{name}.tar.gz.enc"
        stored[name] = {**store.put_file(key, encrypted), **info}

    manifest = {
        "manifest_version": 1,
        "backup_id": backup_id,
        "label": args.label,
        "created_at": started.isoformat(timespec="seconds"),
        "finished_at": utcnow().isoformat(timespec="seconds"),
        "encryption": {"cipher": "AES-256-GCM", "kdf": "scrypt", "key_source": "env:DRILL_BACKUP_PASSPHRASE"},
        "artifacts": {
            "base": {
                "key": stored["base"]["key"],
                "size": stored["base"]["size"],
                "sha256": stored["base"]["sha256"],
                "plain_size": stored["base"]["plain_size"],
                "plain_sha256": stored["base"]["plain_sha256"],
            },
            "wal": {
                "key": stored["wal"]["key"],
                "size": stored["wal"]["size"],
                "sha256": stored["wal"]["sha256"],
                "plain_size": stored["wal"]["plain_size"],
                "plain_sha256": stored["wal"]["plain_sha256"],
            },
        },
        "source": {
            "system_identifier": metadata["system_identifier"],
            "server_version": metadata["server_version"],
            "cluster_name": metadata["cluster_name"],
            "wal_lsn": metadata["wal_lsn"],
            "wal_segment": metadata["wal_segment"],
            "archive_timeout": metadata["archive_timeout"],
            "database_size": metadata["database_size"],
            "table_size": metadata["table_size"],
            "alembic_revision": metadata["alembic_revision"],
        },
        "row_counts": metadata["row_counts"],
        "total_rows": sum(metadata["row_counts"].values()),
    }
    store.put_json(f"basebackups/{backup_id}/manifest.json", manifest)
    summary = {
        "backup_id": backup_id,
        "created_at": manifest["created_at"],
        "ciphertext_bytes": stored["base"]["size"] + stored["wal"]["size"],
        "total_rows": manifest["total_rows"],
        "system_identifier": metadata["system_identifier"],
        "wal_lsn": metadata["wal_lsn"],
        "manifest": f"basebackups/{backup_id}/manifest.json",
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
