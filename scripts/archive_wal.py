#!/usr/bin/env python3
"""Archive finished WAL segments to the encrypted bucket.

PostgreSQL keeps writing raw segments to the archive directory through
archive_command; this agent plays the part that wal-g or pgBackRest
archive-push would play in production: it encrypts each finished segment and
uploads it under wal/<segment>.enc.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

from drill_db_restore import LocalDirStore, encrypt_file, utcnow

SEGMENT = re.compile(r"^[0-9A-F]{24}(\.backup|\.history)?$")


def pending(archive_dir: Path, store: LocalDirStore) -> list[Path]:
    out: list[Path] = []
    for path in sorted(archive_dir.iterdir()):
        if not path.is_file() or path.stat().st_size == 0:
            continue
        if not SEGMENT.match(path.name):
            continue
        if store.exists(f"wal/{path.name}.enc"):
            continue
        out.append(path)
    return out


def push(archive_dir: Path, store: LocalDirStore, passphrase: str) -> list[dict]:
    uploaded: list[dict] = []
    for path in pending(archive_dir, store):
        encrypted = archive_dir / f"{path.name}.enc"
        info = encrypt_file(path, encrypted, passphrase)
        key = f"wal/{path.name}.enc"
        stored = store.put_file(key, encrypted)
        encrypted.unlink(missing_ok=True)
        record = {
            "ts": utcnow().isoformat(timespec="seconds"),
            "segment": path.name,
            "plain_bytes": info["plain_size"],
            "cipher_bytes": stored["size"],
            "sha256": stored["sha256"],
            "key": key,
        }
        uploaded.append(record)
        print(json.dumps(record, ensure_ascii=False), flush=True)
    return uploaded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Encrypt and upload finished WAL segments")
    parser.add_argument("--archive", default="drill/archive")
    parser.add_argument("--store", default="drill/objectstore")
    parser.add_argument("--passphrase-env", default="DRILL_BACKUP_PASSPHRASE")
    parser.add_argument("--once", action="store_true", help="push the segments that are ready and exit (default)")
    parser.add_argument("--watch", action="store_true", help="keep polling for new segments")
    parser.add_argument("--interval", type=float, default=3.0)
    parser.add_argument("--max-seconds", type=float, default=0.0, help="stop watching after this many seconds (0 = forever)")
    args = parser.parse_args(argv)

    passphrase = __import__("os").environ.get(args.passphrase_env, "")
    if not passphrase:
        print(f"{args.passphrase_env} is not set", file=sys.stderr)
        return 2
    archive_dir = Path(args.archive)
    if not archive_dir.is_dir():
        print(f"archive directory not found: {archive_dir}", file=sys.stderr)
        return 2
    store = LocalDirStore(Path(args.store))

    if not args.watch:
        uploaded = push(archive_dir, store, passphrase)
        print(json.dumps({"uploaded": len(uploaded)}, ensure_ascii=False), flush=True)
        return 0

    deadline = time.monotonic() + args.max_seconds if args.max_seconds > 0 else None
    total = 0
    while deadline is None or time.monotonic() < deadline:
        total += len(push(archive_dir, store, passphrase))
        time.sleep(args.interval)
    print(json.dumps({"uploaded": total}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
