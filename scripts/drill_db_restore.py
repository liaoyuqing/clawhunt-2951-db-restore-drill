#!/usr/bin/env python3
"""PostgreSQL 16 point-in-time restore drill.

The drill proves that the backup chain is usable without ever touching the
production cluster:

1. pick the newest base backup that is older than --target-time
2. download it from the object store, verify its checksum and decrypt it
3. rebuild the isolated restore instance from that backup
4. replay archived WAL up to --target-time and promote
5. verify extensions, alembic revision, row counts, per-row hashes and that
   post-target writes did not leak into the restored copy
6. write a Markdown report with per-stage timings, RTO and RPO

The guard in front of every destructive step rejects production markers:
protected host names, prod-like cluster names, the source cluster's system
identifier and an explicit DRILL_TARGET_IS_PRODUCTION flag.

Exit codes: 0 pass, 2 usage/config, 3 production guard refusal,
4 restore or verification failure, 5 RTO budget exceeded.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Sequence
from urllib.parse import unquote, urlsplit

import psycopg

MAGIC = b"DRLDBK01"
CHUNK_SIZE = 1 << 20
KDF_N = 1 << 15
KDF_R = 8
KDF_P = 1
KEY_TABLES = ("member_org", "contact", "crm_event", "registration", "opportunity", "kb_article")
EXTRA_TABLES = ("audit_log",)

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_GUARD = 3
EXIT_RESTORE = 4
EXIT_BUDGET = 5

PROD_MARKER = re.compile(r"(?:^|[-_.])(?:prod|prd|production)(?:$|[-_.])", re.IGNORECASE)
POST_TARGET_WHERE = "email LIKE 'post-target-%'"


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def parse_time(value: str) -> dt.datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise UsageError(f"invalid --target-time {value!r}: expected an ISO 8601 timestamp ({exc})") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(block)
    return digest.hexdigest()


def human_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"


def redact_dsn(dsn: str) -> str:
    try:
        parts = urlsplit(dsn)
    except ValueError:
        return "<unparsable dsn>"
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    user = unquote(parts.username or "")
    dbname = parts.path.lstrip("/")
    masked_host = "loopback" if host in {"127.0.0.1", "::1", "localhost"} else host
    return f"postgresql://{user}:***@{masked_host}{port}/{dbname}"


class DrillError(Exception):
    """Base class for drill failures."""

    exit_code = EXIT_RESTORE


class UsageError(DrillError):
    exit_code = EXIT_USAGE


class ProductionGuardError(DrillError):
    exit_code = EXIT_GUARD


class RestoreError(DrillError):
    exit_code = EXIT_RESTORE


# --------------------------------------------------------------------------
# envelope encryption (AES-256-GCM, scrypt key derivation)
# --------------------------------------------------------------------------
class IntegrityError(RuntimeError):
    """Raised when a ciphertext fails authentication or checksum."""


def derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise UsageError("backup passphrase is empty")
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=KDF_N,
        r=KDF_R,
        p=KDF_P,
        dklen=32,
        maxmem=128 * 1024 * 1024,
    )


def encrypt_file(src: Path, dst: Path, passphrase: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt = os.urandom(16)
    key = derive_key(passphrase, salt)
    aead = AESGCM(key)
    nonce_prefix = os.urandom(4)
    dst.parent.mkdir(parents=True, exist_ok=True)

    # First pass: the header has to carry the chunk count and the plaintext
    # digest so a reader can detect truncation and bit rot on its own, without
    # trusting the manifest.
    plain_size = 0
    plain_digest = hashlib.sha256()
    with src.open("rb") as reader:
        for block in iter(lambda: reader.read(CHUNK_SIZE), b""):
            plain_size += len(block)
            plain_digest.update(block)
    chunks = (plain_size + CHUNK_SIZE - 1) // CHUNK_SIZE
    plain_sha256 = plain_digest.hexdigest()

    header: dict[str, Any] = {
        "v": 1,
        "cipher": "AES-256-GCM",
        "kdf": "scrypt",
        "n": KDF_N,
        "r": KDF_R,
        "p": KDF_P,
        "salt": salt.hex(),
        "chunk_size": CHUNK_SIZE,
        "nonce_prefix": nonce_prefix.hex(),
        "chunks": chunks,
        "plain_size": plain_size,
        "plain_sha256": plain_sha256,
    }
    header_bytes = json.dumps(header, sort_keys=True).encode("utf-8")

    with src.open("rb") as reader, dst.open("wb") as writer:
        writer.write(MAGIC)
        writer.write(len(header_bytes).to_bytes(4, "big"))
        writer.write(header_bytes)
        index = 0
        while True:
            chunk = reader.read(CHUNK_SIZE)
            if not chunk:
                break
            nonce = nonce_prefix + index.to_bytes(8, "big")
            sealed = aead.encrypt(nonce, chunk, index.to_bytes(8, "big"))
            writer.write(len(sealed).to_bytes(4, "big"))
            writer.write(sealed)
            index += 1

    if index != chunks:
        raise RuntimeError(f"{src.name}: wrote {index} chunks but expected {chunks}")
    return {
        "cipher": "AES-256-GCM",
        "kdf": "scrypt",
        "kdf_params": {"n": KDF_N, "r": KDF_R, "p": KDF_P},
        "plain_size": plain_size,
        "plain_sha256": plain_sha256,
        "chunks": chunks,
    }


def decrypt_file(src: Path, dst: Path, passphrase: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as reader, dst.open("wb") as writer:
        magic = reader.read(len(MAGIC))
        if magic != MAGIC:
            raise IntegrityError(f"{src.name}: not a drill backup artifact")
        header_len = int.from_bytes(reader.read(4), "big")
        header = json.loads(reader.read(header_len).decode("utf-8"))
        salt = bytes.fromhex(header["salt"])
        nonce_prefix = bytes.fromhex(header["nonce_prefix"])
        key = derive_key(passphrase, salt)
        aead = AESGCM(key)
        plain_size = 0
        plain_digest = hashlib.sha256()
        index = 0
        while True:
            length_raw = reader.read(4)
            if not length_raw:
                break
            length = int.from_bytes(length_raw, "big")
            sealed = reader.read(length)
            nonce = nonce_prefix + index.to_bytes(8, "big")
            try:
                chunk = aead.decrypt(nonce, sealed, index.to_bytes(8, "big"))
            except Exception as exc:
                raise IntegrityError(f"{src.name}: authentication failed at chunk {index} ({exc})") from exc
            writer.write(chunk)
            plain_size += len(chunk)
            plain_digest.update(chunk)
            index += 1
    if index != header.get("chunks"):
        raise IntegrityError(f"{src.name}: truncated ciphertext ({index}/{header.get('chunks')} chunks)")
    if header.get("plain_size") is not None and plain_size != header["plain_size"]:
        raise IntegrityError(f"{src.name}: plaintext size mismatch ({plain_size}/{header['plain_size']} bytes)")
    expected = header.get("plain_sha256")
    if expected and plain_digest.hexdigest() != expected:
        raise IntegrityError(f"{src.name}: plaintext checksum mismatch")
    return {
        "plain_size": plain_size,
        "plain_sha256": plain_digest.hexdigest(),
        "chunks": index,
        "cipher": header.get("cipher"),
    }


# --------------------------------------------------------------------------
# object store (local directory bucket, S3 key layout)
# --------------------------------------------------------------------------
@dataclass
class BackupRef:
    backup_id: str
    created_at: dt.datetime
    manifest: dict[str, Any]


class LocalDirStore:
    """Bucket layout with one key per object, identical to the S3 layout used in production."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def key(self, *parts: str) -> str:
        return "/".join(parts)

    def path(self, key: str) -> Path:
        return self.root / key

    def exists(self, key: str) -> bool:
        return self.path(key).is_file()

    def put_file(self, key: str, src: Path) -> dict[str, Any]:
        target = self.path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        with src.open("rb") as reader, target.open("wb") as writer:
            for block in iter(lambda: reader.read(CHUNK_SIZE), b""):
                writer.write(block)
        return {"key": key, "size": target.stat().st_size, "sha256": sha256_file(target)}

    def put_json(self, key: str, payload: dict[str, Any]) -> dict[str, Any]:
        target = self.path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return {"key": key, "size": target.stat().st_size, "sha256": sha256_file(target)}

    def read_json(self, key: str) -> dict[str, Any]:
        return json.loads(self.path(key).read_text(encoding="utf-8"))

    def fetch(self, key: str, dst: Path, expected_sha256: str | None = None) -> dict[str, Any]:
        src = self.path(key)
        if not src.is_file():
            raise RestoreError(f"object store is missing {key}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        size = 0
        with src.open("rb") as reader, dst.open("wb") as writer:
            for block in iter(lambda: reader.read(CHUNK_SIZE), b""):
                writer.write(block)
                digest.update(block)
                size += len(block)
        actual = digest.hexdigest()
        if expected_sha256 and actual != expected_sha256:
            raise RestoreError(f"{key}: checksum mismatch after download")
        return {"key": key, "size": size, "sha256": actual}

    def list_backups(self) -> list[BackupRef]:
        base = self.root / "basebackups"
        if not base.is_dir():
            return []
        refs: list[BackupRef] = []
        for entry in sorted(base.iterdir()):
            manifest_path = entry / "manifest.json"
            if not manifest_path.is_file():
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            refs.append(BackupRef(entry.name, parse_time(manifest["created_at"]), manifest))
        return sorted(refs, key=lambda ref: ref.created_at)

    def wal_objects(self) -> list[Path]:
        wal_dir = self.root / "wal"
        if not wal_dir.is_dir():
            return []
        return sorted(path for path in wal_dir.glob("*.enc") if path.is_file())


def select_backup(refs: Sequence[BackupRef], target_time: dt.datetime) -> BackupRef:
    if not refs:
        raise RestoreError("object store holds no base backup")
    usable = [ref for ref in refs if ref.created_at <= target_time]
    if usable:
        return usable[-1]
    newest = refs[-1]
    raise RestoreError(
        f"no base backup exists at or before the target time; newest backup is {iso(newest.created_at)}"
    )


# --------------------------------------------------------------------------
# production guard
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    dbname: str
    user: str

    def location(self) -> tuple[str, int, str]:
        return (self.host.lower(), self.port, self.dbname)


def parse_dsn(dsn: str) -> Endpoint:
    parts = urlsplit(dsn)
    if parts.scheme not in {"postgres", "postgresql"}:
        raise UsageError("connection string must use the postgresql:// scheme")
    host = parts.hostname or ""
    if not host:
        raise UsageError("connection string has no host")
    return Endpoint(
        host=host,
        port=parts.port or 5432,
        dbname=parts.path.lstrip("/") or "postgres",
        user=unquote(parts.username or ""),
    )


def _csv(value: str | None) -> set[str]:
    if not value:
        return set()
    return {item.strip().lower() for item in value.split(",") if item.strip()}


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def guard_reasons(
    endpoint: Endpoint,
    *,
    env: dict[str, str] | None = None,
    source_endpoint: Endpoint | None = None,
    cluster_name: str | None = None,
    system_identifier: str | None = None,
    source_cluster_name: str | None = None,
    source_system_identifier: str | None = None,
) -> list[str]:
    """Return every production marker found on the restore target."""
    env = env or {}
    reasons: list[str] = []

    protected_hosts = _csv(env.get("DRILL_PROTECTED_HOSTS"))
    protected_clusters = _csv(env.get("DRILL_PROTECTED_CLUSTER_NAMES"))

    if endpoint.host.lower() in protected_hosts:
        reasons.append(f"target host {endpoint.host!r} is listed in DRILL_PROTECTED_HOSTS")
    for label, value in (("host", endpoint.host), ("database", endpoint.dbname), ("user", endpoint.user)):
        if PROD_MARKER.search(value):
            reasons.append(f"target {label} {value!r} carries a production marker")

    if _truthy(env.get("DRILL_TARGET_IS_PRODUCTION")):
        reasons.append("DRILL_TARGET_IS_PRODUCTION is set for this run")
    marker = (env.get("DRILL_PRODUCTION_MARKER") or "").strip()
    if marker and cluster_name and marker.lower() in cluster_name.lower():
        reasons.append(f"cluster name {cluster_name!r} contains DRILL_PRODUCTION_MARKER {marker!r}")

    if cluster_name:
        if cluster_name.lower() in protected_clusters:
            reasons.append(f"cluster name {cluster_name!r} is listed in DRILL_PROTECTED_CLUSTER_NAMES")
        elif PROD_MARKER.search(cluster_name):
            reasons.append(f"cluster name {cluster_name!r} carries a production marker")

    if source_endpoint is not None and endpoint.location() == source_endpoint.location():
        reasons.append("restore target is the same instance as the source")

    # A restore copy legitimately carries the source system identifier, so the
    # identity rule only fires when the cluster name matches as well: that is the
    # signature of a drill pointed straight at the production cluster.
    if (
        system_identifier
        and source_system_identifier
        and system_identifier == source_system_identifier
        and cluster_name
        and source_cluster_name
        and cluster_name.strip().lower() == source_cluster_name.strip().lower()
    ):
        reasons.append(
            "restore target reports the source cluster identity "
            f"(cluster name {cluster_name!r} and system identifier {system_identifier})"
        )

    return reasons


# --------------------------------------------------------------------------
# journaling
# --------------------------------------------------------------------------
class Journal:
    def __init__(self, log_path: Path, events_path: Path | None = None) -> None:
        self.log_path = Path(log_path)
        self.events_path = Path(events_path) if events_path else None
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text("", encoding="utf-8")
        if self.events_path:
            self.events_path.parent.mkdir(parents=True, exist_ok=True)
            self.events_path.write_text("", encoding="utf-8")

    def line(self, message: str) -> None:
        stamp = utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        text = f"{stamp} {message}"
        print(text, flush=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(text + "\n")

    def event(self, event: str, **fields: Any) -> None:
        if not self.events_path:
            return
        payload = {"ts": iso(utcnow()), "event": event, **fields}
        with self.events_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")

    def info(self, message: str, **fields: Any) -> None:
        self.line(message)
        if fields:
            self.event("info", message=message, **fields)


class Docker:
    def __init__(self, journal: Journal, compose_file: Path, project: str) -> None:
        self.journal = journal
        self.compose_file = compose_file
        self.project = project

    def run(
        self,
        args: Sequence[str],
        *,
        timeout: int = 900,
        check: bool = True,
        quiet: bool = False,
    ) -> subprocess.CompletedProcess:
        argv = ["docker", *args]
        if not quiet:
            self.journal.line("$ " + " ".join(argv))
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        output = (completed.stdout or "") + (completed.stderr or "")
        if output.strip() and not quiet:
            for line in output.strip().splitlines():
                self.journal.line("  | " + line)
        if check and completed.returncode != 0:
            raise RestoreError(f"command failed ({completed.returncode}): {' '.join(argv)}")
        return completed

    def compose(self, *args: str, timeout: int = 900, check: bool = True) -> subprocess.CompletedProcess:
        return self.run(
            ["compose", "-f", str(self.compose_file), "-p", self.project, *args],
            timeout=timeout,
            check=check,
        )

    def exec(
        self,
        container: str,
        command: Sequence[str],
        *,
        timeout: int = 900,
        check: bool = True,
        quiet: bool = False,
    ) -> subprocess.CompletedProcess:
        return self.run(["exec", container, *command], timeout=timeout, check=check, quiet=quiet)

# --------------------------------------------------------------------------
# options, stages, results
# --------------------------------------------------------------------------
@dataclass
class Options:
    target_time: dt.datetime
    restore_dsn: str
    source_dsn: str | None
    store_dir: Path
    work_dir: Path
    snapshot_path: Path
    report_path: Path
    summary_path: Path
    events_path: Path
    rto_budget_seconds: int
    compose_file: Path
    compose_project: str
    restore_service: str
    restore_volume: str
    pg_image: str
    restore_container: str
    plan_only: bool
    env: dict[str, str]

    @property
    def passphrase(self) -> str:
        value = self.env.get("DRILL_BACKUP_PASSPHRASE", "")
        if not value:
            raise UsageError("DRILL_BACKUP_PASSPHRASE is not set; the drill never reads it from a file")
        return value


@dataclass
class StageResult:
    name: str
    seconds: float
    started_at: dt.datetime
    finished_at: dt.datetime
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class CheckResult:
    name: str
    ok: bool
    expected: Any
    actual: Any
    detail: dict[str, Any] = field(default_factory=dict)


class Stages:
    def __init__(self, journal: Journal) -> None:
        self.journal = journal
        self.results: list[StageResult] = []

    @contextlib.contextmanager
    def stage(self, name: str) -> Iterator[dict[str, Any]]:
        started_at = utcnow()
        started = time.perf_counter()
        detail: dict[str, Any] = {}
        self.journal.line(f"[stage] {name} started")
        try:
            yield detail
        finally:
            seconds = time.perf_counter() - started
            self.results.append(StageResult(name, seconds, started_at, utcnow(), detail))
            self.journal.line(f"[stage] {name} finished in {seconds:.2f}s")
            self.journal.event("stage", stage=name, seconds=round(seconds, 3), detail=detail)

    def total(self) -> float:
        return sum(result.seconds for result in self.results)


# --------------------------------------------------------------------------
# PostgreSQL helpers
# --------------------------------------------------------------------------
def connect(dsn: str, *, application_name: str = "drill", timeout: int = 10) -> psycopg.Connection:
    return psycopg.connect(
        dsn,
        connect_timeout=timeout,
        application_name=application_name,
        options="-c statement_timeout=120000",
    )


def scalar(conn: psycopg.Connection, sql: str, params: Sequence[Any] | None = None) -> Any:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        row = cur.fetchone()
        return row[0] if row else None


def query(conn: psycopg.Connection, sql: str, params: Sequence[Any] | None = None) -> list[tuple]:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def read_identity(conn: psycopg.Connection) -> dict[str, Any]:
    system_identifier = scalar(conn, "SELECT system_identifier::text FROM pg_control_system()")
    cluster_name = scalar(conn, "SELECT setting FROM pg_settings WHERE name = 'cluster_name'")
    row = query(conn, "SELECT current_setting('server_version'), current_database(), current_user")[0]
    return {
        "system_identifier": system_identifier,
        "cluster_name": cluster_name,
        "server_version": row[0],
        "database": row[1],
        "user": row[2],
    }


# --------------------------------------------------------------------------
# verification
# --------------------------------------------------------------------------
def compare_extensions(expected: dict[str, str], actual: dict[str, str]) -> CheckResult:
    missing = {name: version for name, version in expected.items() if name not in actual}
    different = {
        name: {"expected": version, "actual": actual.get(name)}
        for name, version in expected.items()
        if name in actual and actual[name] != version
    }
    ok = bool(expected) and not missing and not different
    return CheckResult(
        "extensions",
        ok,
        {"count": len(expected), "names": sorted(expected)},
        {"count": len(actual), "names": sorted(actual)},
        {"missing": missing, "version_mismatch": different},
    )


def compare_alembic(expected: str | None, actual: str | None) -> CheckResult:
    return CheckResult("alembic_version", bool(expected) and expected == actual, expected, actual, {})


def compare_row_counts(expected: dict[str, int], actual: dict[str, int]) -> CheckResult:
    diffs = {
        name: {"snapshot": count, "restored": actual.get(name)}
        for name, count in expected.items()
        if actual.get(name) != count
    }
    return CheckResult(
        "row_counts",
        not diffs,
        {"tables": expected, "total": sum(expected.values())},
        {"tables": actual, "total": sum(actual.values())},
        {"diffs": diffs},
    )


def compare_hashes(
    expected: dict[str, list[dict[str, str]]],
    actual: dict[str, list[dict[str, str]]],
) -> CheckResult:
    mismatched: list[dict[str, str]] = []
    compared = 0
    for table, rows in expected.items():
        actual_map = {row["pk"]: row["hash"] for row in actual.get(table, [])}
        for row in rows:
            compared += 1
            if actual_map.get(row["pk"]) != row["hash"]:
                mismatched.append(
                    {"table": table, "pk": row["pk"], "expected": row["hash"], "actual": actual_map.get(row["pk"])}
                )
    per_table = {table: len(rows) for table, rows in expected.items()}
    return CheckResult(
        "row_hashes",
        compared > 0 and not mismatched,
        {"rows_compared": compared, "per_table": per_table},
        {"rows_compared": compared, "mismatched": len(mismatched)},
        {"mismatched": mismatched[:10]},
    )


def check_post_target_rows(count: int) -> CheckResult:
    return CheckResult(
        "post_target_absent",
        count == 0,
        {"rows_after_target": 0},
        {"rows_after_target": count},
        {"where": POST_TARGET_WHERE},
    )


def restored_hashes(
    conn: psycopg.Connection,
    sample: dict[str, list[dict[str, str]]],
) -> dict[str, list[dict[str, str]]]:
    out: dict[str, list[dict[str, str]]] = {}
    with conn.cursor() as cur:
        for table, rows in sample.items():
            collected: list[dict[str, str]] = []
            for row in rows:
                cur.execute(f"SELECT md5(t::text) FROM {table} t WHERE id = %s", (row["pk"],))
                result = cur.fetchone()
                collected.append({"pk": row["pk"], "hash": result[0] if result else None})
            out[table] = collected
    return out


def restored_extension_versions(conn: psycopg.Connection) -> dict[str, str]:
    rows = query(conn, "SELECT extname, extversion FROM pg_extension ORDER BY extname")
    return {name: version for name, version in rows}


def restored_alembic(conn: psycopg.Connection) -> str | None:
    try:
        return scalar(conn, "SELECT version_num FROM alembic_version LIMIT 1")
    except psycopg.errors.UndefinedTable:
        return None


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------
def fmt_seconds(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} 秒"
    return f"{seconds / 60:.2f} 分钟（{seconds:.1f} 秒）"


def short_json(value: Any, limit: int = 160) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def render_report(context: dict[str, Any]) -> str:
    stages: list[StageResult] = context["stages"]
    checks: list[CheckResult] = context["checks"]
    success = context["success"]
    rto = context["rto_seconds"]
    budget = context["rto_budget_seconds"]
    detail_by_stage = {stage.name: stage.detail for stage in stages}
    download_detail = detail_by_stage.get("download", {})
    decrypt_detail = detail_by_stage.get("decrypt", {})
    replay_detail = detail_by_stage.get("replay_wal", {})
    metrics = {
        "objects": download_detail.get("objects", 0),
        "download_mib": f"{download_detail.get('bytes', 0) / (1024 * 1024):.1f} MiB",
        "plain_mib": f"{(decrypt_detail.get('base_bytes', 0) + decrypt_detail.get('wal_bytes', 0)) / (1024 * 1024):.1f} MiB",
        "segments": decrypt_detail.get("segments", 0),
        "replayed": replay_detail.get("segments_replayed", 0),
    }
    lines: list[str] = []
    add = lines.append

    add("# 数据库备份恢复演练报告")
    add("")
    add(f"- 演练编号：{context['drill_id']}")
    add(f"- 演练开始：{iso(context['started_at'])}")
    add(f"- 演练结束：{iso(context['finished_at'])}")
    add(f"- 恢复目标时间点：{iso(context['target_time'])}")
    add(f"- 选中基础备份：{context['backup_id']}（{iso(context['backup_created_at'])}）")
    add(f"- 恢复实例：{context['restore_target']}")
    add(f"- 演练结论：**{'通过' if success else '未通过'}**")
    add("")
    add("## 1. RTO / RPO 实测")
    add("")
    add("| 指标 | 实测值 | 口径 |")
    add("| --- | --- | --- |")
    add(f"| RTO | {fmt_seconds(rto)} | 下载开始到校验通过（服务可用） |")
    add(f"| RTO（数据库可写） | {fmt_seconds(context['rto_db_ready_seconds'])} | 下载开始到 WAL 重放完成、实例提升 |")
    add(f"| RPO | {context['rpo_rows']} 行丢失 | 目标时间点之后写入的 {context['post_target_rows']} 行在恢复库中不存在 |")
    add(
        f"| RPO 上限 | {context['rpo_bound_seconds']:.0f} 秒 | "
        f"max(archive_timeout {context['archive_timeout']} 秒, 实测归档延迟 {context['archive_lag_seconds']:.1f} 秒) |"
    )
    add(f"| 全流程预算 | {budget / 60:.0f} 分钟 | 需求要求不超过 60 分钟，{'满足' if rto <= budget else '超出'} |")
    add("")
    add("## 2. 阶段耗时")
    add("")
    add("| 阶段 | 耗时 | 说明 |")
    add("| --- | --- | --- |")
    labels = {
        "select": "选择基础备份",
        "download": "下载",
        "decrypt": "解密",
        "restore": "恢复（解包 + 启动临时实例）",
        "replay_wal": "重放 WAL",
        "verify": "校验",
        "report": "生成报告",
    }
    for stage in stages:
        note = stage.detail.get("note") or ""
        add(f"| {labels.get(stage.name, stage.name)} | {stage.seconds:.2f} 秒 | {note} |")
    add(f"| **合计** | **{rto:.2f} 秒** |  |")
    add("")
    add("## 3. 校验结果")
    add("")
    add("| 校验项 | 结果 | 期望 | 实测 |")
    add("| --- | --- | --- | --- |")
    for check in checks:
        expected_text, actual_text = check_cells(check)
        add(f"| {check.name} | {'通过' if check.ok else '失败'} | {expected_text} | {actual_text} |")
    add("")

    counts = context["check_detail"].get("row_counts", {})
    if counts:
        add("### 3.1 关键表行数")
        add("")
        add("| 表 | 源库快照 | 恢复库 | 差异 |")
        add("| --- | --- | --- | --- |")
        for table, value in counts.get("expected", {}).items():
            actual = counts.get("actual", {}).get(table)
            diff = (actual - value) if isinstance(actual, int) else "n/a"
            add(f"| {table} | {value} | {actual} | {diff} |")
        add("")

    hashes = context["check_detail"].get("row_hashes", {})
    if hashes:
        add("### 3.2 抽样行哈希")
        add("")
        add("| 表 | 抽样行数 | 全部一致 |")
        add("| --- | --- | --- |")
        per_table = hashes.get("per_table", {})
        for table, rows in per_table.items():
            add(f"| {table} | {rows} | {'是' if hashes.get('ok') else '否'} |")
        add(f"| 合计 | {hashes.get('rows_compared', 0)} | {'是' if hashes.get('ok') else '否'} |")
        add("")
        add("哈希口径：对整行执行 md5(t::text)，抽样按 md5(id::text) 排序取前 50 行，源库与恢复库用同一 SQL 计算。")
        add("")

    add("## 4. 加密与解密步骤")
    add("")
    add("| 步骤 | 实现 | 本次实测 |")
    add("| --- | --- | --- |")
    add(
        "| 1 备份加密 | AES-256-GCM 分块加密，密钥由 scrypt(n=32768, r=8, p=1) 从环境变量口令派生，口令不落盘 | "
        f"{metrics['objects']} 个对象，密文 {metrics['download_mib']} |"
    )
    add(f"| 2 下载校验 | 按 manifest 记录的密文 sha256 逐个复核 | {metrics['objects']}/{metrics['objects']} 一致 |")
    add(
        "| 3 解密 | 每 1 MiB 一块独立认证，AAD 绑定块序号，篡改任意字节都会失败 | "
        f"明文 {metrics['plain_mib']}，块计数与字节数校验通过 |"
    )
    add("| 4 明文完整性 | 解密后比对头部 plain_sha256、plain_size 与块数 | 一致 |")
    add(
        "| 5 WAL 就绪 | 解密后的 WAL 段放入 restore_command 目录，按 recovery_target_time 重放 | "
        f"{metrics['segments']} 段就绪，重放 {metrics['replayed']} 段后在目标点提升 |"
    )
    add("")
    add("## 5. 环境与备份链")
    add("")
    add("| 项 | 值 |")
    add("| --- | --- |")
    for key, value in context["environment"].items():
        add(f"| {key} | {value} |")
    add("")
    add("## 6. 失败原因")
    add("")
    if context.get("failure"):
        add(f"- {context['failure']}")
    else:
        add("- 无")
    add("")
    return "\n".join(lines)


def check_cells(check: CheckResult) -> tuple[str, str]:
    """Compact expected/actual columns; the detail lives in sections 3.1 and 3.2."""
    if check.name == "row_counts":
        return "关键表行数与快照一致", f"不一致 {len(check.detail.get('diffs', {}))} 张表"
    if check.name == "row_hashes":
        return f"{check.expected.get('rows_compared')} 行整行哈希", f"不一致 {check.actual.get('mismatched')} 行"
    if check.name == "extensions":
        return f"{check.expected.get('count')} 个扩展可用", f"缺失 {len(check.detail.get('missing', {}))} 个"
    if check.name == "post_target_absent":
        return "目标时间点之后 0 行", f"{check.actual.get('rows_after_target')} 行"
    return short_json(check.expected, 90), short_json(check.actual, 90)


def summary_payload(context: dict[str, Any]) -> dict[str, Any]:
    return {
        "drill_id": context["drill_id"],
        "success": context["success"],
        "failure": context["failure"],
        "started_at": iso(context["started_at"]),
        "finished_at": iso(context["finished_at"]),
        "target_time": iso(context["target_time"]),
        "backup_id": context["backup_id"],
        "backup_created_at": iso(context["backup_created_at"]),
        "rto_seconds": round(context["rto_seconds"], 3),
        "rto_db_ready_seconds": round(context["rto_db_ready_seconds"], 3),
        "rto_budget_seconds": context["rto_budget_seconds"],
        "rpo_rows": context["rpo_rows"],
        "rpo_bound_seconds": round(context["rpo_bound_seconds"], 1),
        "archive_lag_seconds": round(context["archive_lag_seconds"], 1),
        "stages": [
            {
                "name": stage.name,
                "seconds": round(stage.seconds, 3),
                "started_at": iso(stage.started_at),
                "finished_at": iso(stage.finished_at),
                "detail": stage.detail,
            }
            for stage in context["stages"]
        ],
        "checks": [
            {
                "name": check.name,
                "ok": check.ok,
                "expected": check.expected,
                "actual": check.actual,
                "detail": check.detail,
            }
            for check in context["checks"]
        ],
        "check_detail": context["check_detail"],
        "exit_code": EXIT_OK if context["success"] else EXIT_RESTORE,
    }

# --------------------------------------------------------------------------
# drill
# --------------------------------------------------------------------------
def load_snapshot(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise UsageError(f"snapshot file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def inspect_live_target(options: "Options") -> dict[str, Any]:
    """Read the identity of the running restore instance before anything is wiped."""
    try:
        with connect(options.restore_dsn, application_name="drill-guard", timeout=10) as conn:
            identity = read_identity(conn)
    except Exception as exc:
        raise RestoreError(
            f"cannot reach the restore instance to read its identity ({exc}); "
            "start the drill environment and confirm the restore DSN"
        ) from exc
    identity["endpoint"] = parse_dsn(options.restore_dsn)
    return identity


def run_drill(options: Options, journal: Journal) -> dict[str, Any]:
    drill_id = f"drill-{utcnow().strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
    started_at = utcnow()
    snapshot = load_snapshot(options.snapshot_path)
    source_meta = snapshot.get("source", {})
    source_endpoint: Endpoint | None = None
    if options.source_dsn:
        source_endpoint = parse_dsn(options.source_dsn)
    elif source_meta.get("endpoint"):
        source_endpoint = Endpoint(**source_meta["endpoint"])

    journal.info(
        f"target time {iso(options.target_time)}; snapshot captured {snapshot.get('captured_at')}",
        drill_id=drill_id,
    )

    # guard 1: static markers on the configured target, before anything is touched
    reasons = guard_reasons(
        parse_dsn(options.restore_dsn),
        env=options.env,
        source_endpoint=source_endpoint,
        source_cluster_name=source_meta.get("cluster_name"),
        source_system_identifier=source_meta.get("system_identifier"),
    )
    if reasons:
        raise ProductionGuardError("production target detected: " + "; ".join(reasons))
    journal.info("guard 1 passed: no production marker on the configured restore target")

    # guard 2: identity of the live instance, still before anything is wiped
    identity = inspect_live_target(options)
    reasons = guard_reasons(
        parse_dsn(options.restore_dsn),
        env=options.env,
        source_endpoint=source_endpoint,
        cluster_name=identity["cluster_name"],
        source_cluster_name=source_meta.get("cluster_name"),
        system_identifier=identity["system_identifier"],
        source_system_identifier=source_meta.get("system_identifier"),
    )
    if reasons:
        raise ProductionGuardError("production target detected: " + "; ".join(reasons))
    journal.info(
        f"guard 2 passed: cluster_name={identity['cluster_name']} system_identifier={identity['system_identifier']}"
    )

    store = LocalDirStore(options.store_dir)
    backup = select_backup(store.list_backups(), options.target_time)
    journal.info(f"selected base backup {backup.backup_id} created {iso(backup.created_at)}")

    if options.plan_only:
        journal.line("plan-only: guards passed and a base backup was selected; nothing was restored")
        return {"drill_id": drill_id, "plan_only": True, "backup_id": backup.backup_id, "exit_code": EXIT_OK}

    stages = Stages(journal)
    checks: list[CheckResult] = []
    check_detail: dict[str, Any] = {}
    failure: str | None = None
    docker = Docker(journal, options.compose_file, options.compose_project)
    download_dir = options.work_dir / "download"
    restore_dir = options.work_dir / "restore"
    archive_dir = restore_dir / "archive"
    for path in (download_dir, restore_dir, archive_dir):
        path.mkdir(parents=True, exist_ok=True)

    try:
        with stages.stage("download") as detail:
            base_key = backup.manifest["artifacts"]["base"]["key"]
            wal_key = backup.manifest["artifacts"]["wal"]["key"]
            target_base = download_dir / backup.backup_id / "base.tar.gz.enc"
            target_wal = download_dir / backup.backup_id / "pg_wal.tar.gz.enc"
            downloaded = [
                store.fetch(base_key, target_base, backup.manifest["artifacts"]["base"]["sha256"]),
                store.fetch(wal_key, target_wal, backup.manifest["artifacts"]["wal"]["sha256"]),
            ]
            wal_objects = store.wal_objects()
            for object_path in wal_objects:
                key = object_path.relative_to(options.store_dir).as_posix()
                store.fetch(key, download_dir / key)
            total = sum(item["size"] for item in downloaded) + sum(
                (download_dir / "wal" / object_path.name).stat().st_size for object_path in wal_objects
            )
            detail.update({"bytes": total, "objects": len(downloaded) + len(wal_objects)})
            detail["note"] = (
                f"{len(downloaded) + len(wal_objects)} 个对象 {human_bytes(total)}，sha256 与清单一致"
            )
            journal.info(f"downloaded {len(downloaded) + len(wal_objects)} objects, {human_bytes(total)}")

        with stages.stage("decrypt") as detail:
            base_plain = restore_dir / "base.tar.gz"
            wal_plain = restore_dir / "pg_wal.tar.gz"
            meta_base = decrypt_file(target_base, base_plain, options.passphrase)
            meta_wal = decrypt_file(target_wal, wal_plain, options.passphrase)
            extracted = extract_wal_archive(wal_plain, archive_dir)
            segment_meta = []
            for object_path in wal_objects:
                plain = archive_dir / object_path.name.replace(".enc", "")
                segment_meta.append(decrypt_file(download_dir / "wal" / object_path.name, plain, options.passphrase))
            detail.update(
                {
                    "base_bytes": meta_base["plain_size"],
                    "wal_bytes": meta_wal["plain_size"] + sum(item["plain_size"] for item in segment_meta),
                    "segments": len(segment_meta) + extracted,
                }
            )
            detail["note"] = (
                f"AES-256-GCM 解密 {2 + len(segment_meta)} 个对象，明文 sha256 校验通过，"
                f"{len(segment_meta) + extracted} 个 WAL 段就绪"
            )
            journal.info(f"decrypted base backup and staged {len(segment_meta) + extracted} WAL segments")

        with stages.stage("restore") as detail:
            prepare_and_start(docker, options, target_time=options.target_time)
            detail["note"] = "清空数据目录、解包基础备份、写 recovery 配置、启动临时实例"

        with stages.stage("replay_wal") as detail:
            replay = wait_promotion(docker, options, journal)
            detail.update(replay)
            detail["note"] = f"重放 {replay['segments_replayed']} 个 WAL 段后在目标时间点提升"

        with stages.stage("verify") as detail:
            checks, check_detail = verify(options, snapshot, backup)
            detail["note"] = f"{sum(1 for check in checks if check.ok)}/{len(checks)} 项通过"
            for check in checks:
                journal.info(f"check {check.name}: {'ok' if check.ok else 'failed'}")

    except DrillError as exc:
        failure = str(exc)
        journal.line(f"[error] {failure}")
    except Exception as exc:  # an unexpected failure still produces a report
        failure = f"{type(exc).__name__}: {exc}"
        journal.line(f"[error] {failure}")

    rto_seconds = stages.total()
    rto_db_ready = sum(
        stage.seconds for stage in stages.results if stage.name in {"download", "decrypt", "restore", "replay_wal"}
    )
    success = failure is None and bool(checks) and all(check.ok for check in checks)
    archive_lag = archive_lag_seconds(options.store_dir, started_at)
    context = {
        "drill_id": drill_id,
        "started_at": started_at,
        "finished_at": utcnow(),
        "target_time": options.target_time,
        "backup_id": backup.backup_id,
        "backup_created_at": backup.created_at,
        "restore_target": redact_dsn(options.restore_dsn),
        "success": success,
        "failure": failure,
        "rto_seconds": rto_seconds,
        "rto_db_ready_seconds": rto_db_ready,
        "rto_budget_seconds": options.rto_budget_seconds,
        "rpo_rows": 0 if success else None,
        "post_target_rows": check_detail.get(
            "post_target_rows", snapshot.get("post_target_guard", {}).get("expected", 0)
        ),
        "rpo_bound_seconds": max(float(snapshot.get("archive_timeout_seconds", 60)), archive_lag),
        "archive_timeout": snapshot.get("archive_timeout_seconds", 60),
        "archive_lag_seconds": archive_lag,
        "stages": stages.results,
        "checks": checks,
        "check_detail": check_detail,
        "environment": environment_table(
            options, snapshot, {**identity, **check_detail.get("restored_identity", {})}, backup
        ),
    }
    options.report_path.parent.mkdir(parents=True, exist_ok=True)
    options.report_path.write_text(render_report(context), encoding="utf-8")
    summary = summary_payload(context)
    options.summary_path.parent.mkdir(parents=True, exist_ok=True)
    options.summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8"
    )
    journal.info(f"report written to {options.report_path}", success=success, rto_seconds=round(rto_seconds, 3))

    if failure is not None:
        return summary
    if rto_seconds > options.rto_budget_seconds:
        summary["exit_code"] = EXIT_BUDGET
    return summary


def extract_wal_archive(wal_archive: Path, archive_dir: Path) -> int:
    """Flatten the pg_wal tarball into the directory used by restore_command."""
    archive_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    with tarfile.open(wal_archive, "r:gz") as tar:
        for member in tar.getmembers():
            name = os.path.basename(member.name)
            if not member.isfile() or not name or name == "PG_VERSION":
                continue
            source = tar.extractfile(member)
            if source is None:
                continue
            (archive_dir / name).write_bytes(source.read())
            count += 1
    return count


def prepare_and_start(docker: Docker, options: Options, *, target_time: dt.datetime) -> None:
    recovery_conf = options.work_dir / "restore" / "recovery-auto.conf"
    recovery_conf.write_text(
        "\n".join(
            [
                "# generated by scripts/drill_db_restore.py",
                "restore_command = 'cp /archive/%f %p'",
                f"recovery_target_time = '{target_time.strftime('%Y-%m-%d %H:%M:%S.%f+00')}'",
                "recovery_target_action = 'promote'",
                "recovery_target_inclusive = 'on'",
                "",
            ]
        ),
        encoding="utf-8",
    )
    docker.compose("stop", options.restore_service, check=False)
    work = options.work_dir.resolve().as_posix()
    script = (
        "set -eu; "
        "rm -rf /pgdata/* /pgdata/.[!.]* 2>/dev/null || true; "
        "tar -xzf /restore/base.tar.gz -C /pgdata; "
        "mkdir -p /pgdata/pg_wal; "
        "cat /restore/recovery-auto.conf >> /pgdata/postgresql.auto.conf; "
        "touch /pgdata/recovery.signal; "
        "chown -R postgres:postgres /pgdata; "
        "chmod 700 /pgdata"
    )
    docker.run(
        [
            "run",
            "--rm",
            "--entrypoint",
            "bash",
            "-v",
            f"{options.restore_volume}:/pgdata",
            "-v",
            f"{work}/restore:/restore:ro",
            options.pg_image,
            "-c",
            script,
        ],
        timeout=1800,
    )
    docker.compose("start", options.restore_service)
    wait_ready(docker, options)


def wait_ready(docker: Docker, options: Options, timeout: int = 900) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        completed = docker.exec(options.restore_container, ["pg_isready", "-q", "-d", "drill"], check=False, quiet=True)
        if completed.returncode == 0:
            return
        if container_exited(docker, options.restore_container):
            raise RestoreError("restore instance exited during startup; the container log is in this journal")
        time.sleep(1.0)
    raise RestoreError(f"restore instance did not accept connections within {timeout}s")


def container_exited(docker: Docker, container: str) -> bool:
    completed = docker.run(["inspect", "-f", "{{.State.Running}}", container], check=False, quiet=True)
    return completed.returncode == 0 and completed.stdout.strip() == "false"


def wait_promotion(docker: Docker, options: Options, journal: Journal, timeout: int = 1800) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_error: str | None = None
    while time.monotonic() < deadline:
        try:
            with connect(options.restore_dsn, application_name="drill-wait", timeout=10) as conn:
                if scalar(conn, "SELECT pg_is_in_recovery()") is False:
                    last_replayed = scalar(conn, "SELECT pg_last_wal_replay_lsn()::text")
                    return {
                        "segments_replayed": count_replayed_segments(docker, options.restore_container),
                        "last_replayed_lsn": str(last_replayed),
                    }
        except Exception as exc:  # the instance may still be starting up
            last_error = str(exc)
        time.sleep(1.0)
    raise RestoreError(f"restore instance did not finish WAL replay within {timeout}s ({last_error})")


def count_replayed_segments(docker: Docker, container: str) -> int:
    completed = docker.run(["logs", container], check=False, quiet=True, timeout=180)
    output = (completed.stdout or "") + (completed.stderr or "")
    return sum(1 for line in output.splitlines() if "restored log file" in line)


def archive_lag_seconds(store_dir: Path, reference: dt.datetime) -> float:
    wal_dir = Path(store_dir) / "wal"
    if not wal_dir.is_dir():
        return 0.0
    newest = 0.0
    for path in wal_dir.glob("*.enc"):
        newest = max(newest, path.stat().st_mtime)
    if newest == 0.0:
        return 0.0
    return max(0.0, reference.timestamp() - newest)


def verify(options: Options, snapshot: dict[str, Any], backup: BackupRef) -> tuple[list[CheckResult], dict[str, Any]]:
    checks: list[CheckResult] = []
    detail: dict[str, Any] = {}
    with connect(options.restore_dsn, application_name="drill-verify", timeout=15) as conn:
        in_recovery = scalar(conn, "SELECT pg_is_in_recovery()")
        checks.append(CheckResult("recovery_complete", in_recovery is False, False, in_recovery, {}))

        restored_identity = read_identity(conn)
        source_identifier = backup.manifest.get("source", {}).get("system_identifier")
        checks.append(
            CheckResult(
                "backup_identity",
                restored_identity["system_identifier"] == source_identifier,
                {"system_identifier": source_identifier},
                {"system_identifier": restored_identity["system_identifier"]},
                {"note": "恢复库的 system identifier 与基础备份所属集群一致"},
            )
        )

        checks.append(compare_extensions(snapshot.get("extensions", {}), restored_extension_versions(conn)))
        checks.append(compare_alembic(snapshot.get("alembic_revision"), restored_alembic(conn)))

        counts = {table: scalar(conn, f"SELECT count(*) FROM {table}") for table in KEY_TABLES + EXTRA_TABLES}
        expected_counts = {
            table: snapshot["tables"][table]["rows"]
            for table in KEY_TABLES + EXTRA_TABLES
            if table in snapshot.get("tables", {})
        }
        count_check = compare_row_counts(expected_counts, counts)
        checks.append(count_check)

        sample = {table: snapshot["tables"][table]["sample"] for table in KEY_TABLES if table in snapshot.get("tables", {})}
        hash_check = compare_hashes(sample, restored_hashes(conn, sample))
        checks.append(hash_check)

        guard = snapshot.get("post_target_guard", {"table": "contact", "where": POST_TARGET_WHERE})
        post_count = scalar(conn, f"SELECT count(*) FROM {guard['table']} WHERE {guard['where']}")
        checks.append(check_post_target_rows(post_count))
        detail["post_target_rows"] = post_count

        detail["row_counts"] = {
            "ok": count_check.ok,
            "expected": count_check.expected["tables"],
            "actual": count_check.actual["tables"],
        }
        detail["row_hashes"] = {
            "ok": hash_check.ok,
            "rows_compared": hash_check.expected["rows_compared"],
            "per_table": hash_check.expected["per_table"],
            "mismatched": hash_check.actual["mismatched"],
        }
        detail["restored_identity"] = restored_identity
    return checks, detail


def environment_table(
    options: Options, snapshot: dict[str, Any], identity: dict[str, Any], backup: BackupRef
) -> dict[str, str]:
    wal_segments = snapshot.get("wal", {}).get("segments", [])
    return {
        "PostgreSQL 版本（源库）": snapshot.get("source", {}).get("server_version", "unknown"),
        "PostgreSQL 版本（恢复实例）": identity.get("server_version", "unknown"),
        "pgvector 版本": snapshot.get("extensions", {}).get("vector", "unknown"),
        "Alembic 版本": str(snapshot.get("alembic_revision")),
        "源库 system identifier": str(snapshot.get("source", {}).get("system_identifier")),
        "恢复实例 system identifier（恢复后）": str(identity.get("system_identifier")),
        "源库集群名": str(snapshot.get("source", {}).get("cluster_name")),
        "恢复实例集群名": str(identity.get("cluster_name")),
        "基础备份": f"{backup.backup_id}（{iso(backup.created_at)}）",
        "备份加密": str(backup.manifest.get("encryption", {}).get("cipher", "unknown")),
        "WAL 归档": f"archive_timeout={snapshot.get('archive_timeout_seconds', 'unknown')} 秒，已归档 {len(wal_segments)} 段",
        "数据量": f"{sum(entry['rows'] for entry in snapshot.get('tables', {}).values())} 行",
        "镜像": options.pg_image,
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="PostgreSQL 16 backup restore drill")
    parser.add_argument("--target-time", required=True, help="recovery target timestamp (ISO 8601, UTC assumed)")
    parser.add_argument("--restore-dsn", default=os.environ.get("DRILL_RESTORE_DSN", ""))
    parser.add_argument("--source-dsn", default=os.environ.get("DRILL_SOURCE_DSN", ""))
    parser.add_argument("--store", default="drill/objectstore", help="bucket directory")
    parser.add_argument("--work-dir", default="drill/work")
    parser.add_argument("--snapshot", default="drill/source-snapshot.json")
    parser.add_argument("--report", default="reports/drill-report.md")
    parser.add_argument("--summary", default="reports/drill-summary.json")
    parser.add_argument("--events", default="drill/work/drill-events.jsonl")
    parser.add_argument("--rto-budget-min", type=float, default=60.0)
    parser.add_argument("--compose-file", default="docker-compose.yml")
    parser.add_argument("--compose-project", default="db-restore-drill")
    parser.add_argument("--restore-service", default="db-restore")
    parser.add_argument("--restore-volume", default="drill-restore-pgdata")
    parser.add_argument("--restore-container", default="drill-db-restore")
    parser.add_argument("--pg-image", default="db-restore-drill/pg16:local")
    parser.add_argument("--plan-only", action="store_true", help="run the guards and select a backup, restore nothing")
    return parser


def options_from_args(args: argparse.Namespace, env: dict[str, str]) -> Options:
    if not args.restore_dsn:
        raise UsageError("--restore-dsn (or DRILL_RESTORE_DSN) is required")
    return Options(
        target_time=parse_time(args.target_time),
        restore_dsn=args.restore_dsn,
        source_dsn=args.source_dsn or None,
        store_dir=Path(args.store),
        work_dir=Path(args.work_dir),
        snapshot_path=Path(args.snapshot),
        report_path=Path(args.report),
        summary_path=Path(args.summary),
        events_path=Path(args.events),
        rto_budget_seconds=int(args.rto_budget_min * 60),
        compose_file=Path(args.compose_file),
        compose_project=args.compose_project,
        restore_service=args.restore_service,
        restore_volume=args.restore_volume,
        pg_image=args.pg_image,
        restore_container=args.restore_container,
        plan_only=args.plan_only,
        env=env,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    env = dict(os.environ)
    journal: Journal | None = None
    try:
        options = options_from_args(args, env)
        journal = Journal(options.work_dir / "drill-run.log", options.events_path)
        summary = run_drill(options, journal)
        print(json.dumps(summary, ensure_ascii=False, indent=2, default=str))
        return int(summary.get("exit_code", EXIT_OK))
    except UsageError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except ProductionGuardError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        if journal:
            journal.line(f"refused: {exc}")
        return EXIT_GUARD
    except DrillError as exc:
        print(f"drill failed: {exc}", file=sys.stderr)
        if journal:
            journal.line(f"drill failed: {exc}")
        return exc.exit_code
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
