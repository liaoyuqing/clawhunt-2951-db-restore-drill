"""Local directory bucket: upload, checksum-verified fetch, backup selection."""

from __future__ import annotations

import json

import pytest

import drill_db_restore as drill
from test_guard import ENV  # noqa: F401  (keeps the guard env importable from this module's package)


def make_store(tmp_path) -> drill.LocalDirStore:
    return drill.LocalDirStore(tmp_path / "bucket")


def test_put_and_fetch_roundtrip(tmp_path):
    store = make_store(tmp_path)
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"x" * 5000)
    stored = store.put_file("basebackups/b1/base.tar.gz.enc", payload)
    assert stored["size"] == 5000
    assert store.exists("basebackups/b1/base.tar.gz.enc")

    target = tmp_path / "downloaded.bin"
    fetched = store.fetch("basebackups/b1/base.tar.gz.enc", target, stored["sha256"])
    assert fetched["sha256"] == stored["sha256"]
    assert target.read_bytes() == payload.read_bytes()


def test_fetch_rejects_a_checksum_mismatch(tmp_path):
    store = make_store(tmp_path)
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"y" * 100)
    store.put_file("wal/000000010000000000000001.enc", payload)
    with pytest.raises(drill.RestoreError):
        store.fetch("wal/000000010000000000000001.enc", tmp_path / "out.bin", "0" * 64)


def test_fetch_rejects_a_missing_object(tmp_path):
    store = make_store(tmp_path)
    with pytest.raises(drill.RestoreError):
        store.fetch("wal/missing.enc", tmp_path / "out.bin")


def test_manifest_roundtrip_and_ordering(tmp_path):
    store = make_store(tmp_path)
    for backup_id, created in (
        ("20261207T020000Z-nightly", "2026-12-07T02:00:00+00:00"),
        ("20261208T020000Z-nightly", "2026-12-08T02:00:00+00:00"),
    ):
        store.put_json(
            f"basebackups/{backup_id}/manifest.json",
            {"manifest_version": 1, "backup_id": backup_id, "created_at": created, "artifacts": {}},
        )
    refs = store.list_backups()
    assert [ref.backup_id for ref in refs] == ["20261207T020000Z-nightly", "20261208T020000Z-nightly"]
    assert store.read_json("basebackups/20261208T020000Z-nightly/manifest.json")["backup_id"].endswith("nightly")


def test_select_backup_picks_the_latest_one_before_the_target(tmp_path):
    store = make_store(tmp_path)
    for backup_id, created in (
        ("b-0200", "2026-12-08T02:00:00+00:00"),
        ("b-0205", "2026-12-08T02:05:00+00:00"),
    ):
        store.put_json(f"basebackups/{backup_id}/manifest.json", {"backup_id": backup_id, "created_at": created})
    refs = store.list_backups()
    assert drill.select_backup(refs, drill.parse_time("2026-12-08T02:03:00Z")).backup_id == "b-0200"
    assert drill.select_backup(refs, drill.parse_time("2026-12-08T02:09:00Z")).backup_id == "b-0205"
    assert drill.select_backup(refs, drill.parse_time("2026-12-08T02:05:00Z")).backup_id == "b-0205"
    with pytest.raises(drill.RestoreError):
        drill.select_backup(refs, drill.parse_time("2026-12-08T01:00:00Z"))


def test_wal_objects_are_listed_in_order(tmp_path):
    store = make_store(tmp_path)
    for segment in ("000000010000000000000002", "000000010000000000000001"):
        path = tmp_path / "seg.bin"
        path.write_bytes(segment.encode())
        store.put_file(f"wal/{segment}.enc", path)
    names = [path.name for path in store.wal_objects()]
    assert names == ["000000010000000000000001.enc", "000000010000000000000002.enc"]
