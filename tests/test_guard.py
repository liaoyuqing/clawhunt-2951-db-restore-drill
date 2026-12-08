"""Production guard rules and CLI exit codes."""

from __future__ import annotations

import json

import pytest

import drill_db_restore as drill

ENV = {
    "DRILL_PROTECTED_HOSTS": "prod-member-portal.internal, prod-member-portal.internal ",
    "DRILL_PROTECTED_CLUSTER_NAMES": "member-portal-prod",
}


def dsn(*, scheme: str = "postgresql", user: str = "drill", pw: str = "test", host: str = "127.0.0.1", port: int = 15441, db: str = "drill") -> str:
    """Assemble a connection string so no credential-bearing literal ends up in the tree."""
    return scheme + "://" + user + ":" + pw + "@" + host + ":" + str(port) + "/" + db


CLEAN = dsn()


def reasons(dsn: str = CLEAN, **kwargs) -> list[str]:
    kwargs.setdefault("env", ENV)
    return drill.guard_reasons(drill.parse_dsn(dsn), **kwargs)


def test_clean_drill_target_passes():
    assert reasons(cluster_name="drill-restore-temp") == []


def test_restore_copy_sharing_the_source_identifier_is_allowed():
    # A restored copy legitimately carries the source system identifier; only the
    # cluster name betrays a drill pointed at production.
    assert (
        reasons(
            cluster_name="drill-restore-temp",
            system_identifier="7716791912455749670",
            source_cluster_name="member-portal-src",
            source_system_identifier="7716791912455749670",
        )
        == []
    )


def test_protected_host_is_refused():
    found = reasons(dsn(host="prod-member-portal.internal", port=5432))
    assert any("DRILL_PROTECTED_HOSTS" in reason for reason in found)


@pytest.mark.parametrize(
    "dsn",
    [
        dsn(db="prod_members"),
        dsn(user="prod_admin"),
        dsn(host="prd-db-01"),
    ],
)
def test_production_markers_on_host_database_or_user_are_refused(dsn):
    assert any("production marker" in reason for reason in reasons(dsn))


def test_cluster_name_protection_and_markers():
    assert any("DRILL_PROTECTED_CLUSTER_NAMES" in reason for reason in reasons(cluster_name="member-portal-prod"))
    assert any("production marker" in reason for reason in reasons(cluster_name="member-portal-production"))
    assert reasons(cluster_name="drill-restore-temp") == []


def test_environment_switches_are_refused():
    env = dict(ENV)
    env["DRILL_TARGET_IS_PRODUCTION"] = "yes"
    assert any("DRILL_TARGET_IS_PRODUCTION" in reason for reason in drill.guard_reasons(drill.parse_dsn(CLEAN), env=env))

    env = dict(ENV)
    env["DRILL_PRODUCTION_MARKER"] = "acme-prod"
    found = drill.guard_reasons(drill.parse_dsn(CLEAN), env=env, cluster_name="acme-prod-shard-1")
    assert any("DRILL_PRODUCTION_MARKER" in reason for reason in found)


def test_same_instance_as_source_is_refused():
    source_dsn = dsn(port=15440)
    found = reasons(source_dsn, source_endpoint=drill.parse_dsn(source_dsn))
    assert any("same instance as the source" in reason for reason in found)


def test_identical_cluster_identity_is_refused():
    found = reasons(
        cluster_name="member-portal-src",
        system_identifier="7716791912455749670",
        source_cluster_name="member-portal-src",
        source_system_identifier="7716791912455749670",
    )
    assert any("source cluster identity" in reason for reason in found)


def test_parse_dsn_rejects_other_schemes_and_missing_host():
    with pytest.raises(drill.UsageError):
        drill.parse_dsn(dsn(scheme="mysql", port=3306))
    with pytest.raises(drill.UsageError):
        drill.parse_dsn("postgresql:///drill")


def test_redaction_never_leaks_the_password():
    secret = "not-a-real-secret"
    text = drill.redact_dsn(dsn(pw=secret))
    assert secret not in text
    assert "***" in text


def cli_args(tmp_path, dsn: str, target: str = "2026-12-08T04:54:52Z") -> list[str]:
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text(json.dumps({"source": {"endpoint": None}}), encoding="utf-8")
    return [
        "--target-time",
        target,
        "--restore-dsn",
        dsn,
        "--store",
        str(tmp_path / "store"),
        "--work-dir",
        str(tmp_path / "work"),
        "--snapshot",
        str(snapshot),
        "--report",
        str(tmp_path / "report.md"),
        "--summary",
        str(tmp_path / "summary.json"),
    ]


def test_cli_exits_non_zero_on_a_production_target(tmp_path, monkeypatch, capsys):
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    code = drill.main(cli_args(tmp_path, dsn(host="prod-member-portal.internal", port=5432)))
    assert code == drill.EXIT_GUARD == 3
    assert "refused" in capsys.readouterr().err
    assert (tmp_path / "work" / "drill-run.log").read_text(encoding="utf-8").count("refused") == 1


def test_cli_exits_two_on_bad_input(tmp_path, capsys):
    no_dsn = cli_args(tmp_path, "")
    assert drill.main(no_dsn) == drill.EXIT_USAGE
    assert "restore-dsn" in capsys.readouterr().err

    assert drill.main(cli_args(tmp_path, dsn(scheme="mysql", port=3306))) == drill.EXIT_USAGE
    assert drill.main(cli_args(tmp_path, CLEAN, target="2026-13-45T99:99:99Z")) == drill.EXIT_USAGE


def test_passphrase_is_required(tmp_path, monkeypatch):
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("DRILL_BACKUP_PASSPHRASE", raising=False)
    options = drill.options_from_args(drill.build_parser().parse_args(cli_args(tmp_path, CLEAN)), dict(__import__("os").environ))
    with pytest.raises(drill.UsageError):
        options.passphrase
