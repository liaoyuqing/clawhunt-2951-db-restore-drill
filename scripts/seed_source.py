#!/usr/bin/env python3
"""Generate deterministic fictional data for the restore drill source.

Three phases:

    initial      bulk load of the whole fixture (110000 rows by default)
    post-backup  writes that happen after the base backup (traffic for WAL)
    post-target  writes that must NOT be visible after a point-in-time restore

Every value is synthetic. Names are drawn from small name pools, phone
numbers are replaced by salted hashes, e-mail addresses use the reserved
example.invalid domain.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import random
import sys
import uuid

import psycopg
from psycopg.types.json import Jsonb

ORG_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")
SITE_ID = uuid.UUID("22222222-2222-4222-8222-222222222222")
NS = uuid.UUID("5b0d1f8e-0a1c-4f4a-9c3e-6f0a1d2b3c4d")

SEED = 20261208

COUNTS = {
    "member_org": 2000,
    "contact": 20000,
    "crm_event": 3000,
    "registration": 50000,
    "opportunity": 15000,
    "kb_article": 12000,
    "audit_log": 8000,
}

POST_BACKUP = {"contact": 400, "registration": 2000, "opportunity_updates": 1500}
POST_TARGET = {"contact": 300}

CITIES = ("上海", "杭州", "苏州", "宁波", "南京", "合肥", "无锡", "常州")
INDUSTRIES = ("智能制造", "跨境电商", "新能源", "生物医药", "工业设计", "供应链服务", "文化创意")
SURNAMES = ("赵", "钱", "孙", "李", "周", "吴", "郑", "王", "冯", "陈", "褚", "卫")
GIVEN = ("一鸣", "子墨", "思远", "雨桐", "嘉禾", "书宁", "亦航", "若溪", "知远", "清和")
TITLES = ("总经理", "运营总监", "市场经理", "技术负责人", "采购经理", "行政主管")
EVENT_CATEGORIES = ("产业对接", "会员沙龙", "专题培训", "政策宣讲", "供需洽谈")
EVENT_ROOMS = ("一号", "二号", "三号", "路演")
STAGES = ("lead", "qualified", "proposal", "negotiation", "won", "lost")
REG_STATUS = ("registered", "approved", "checked_in", "cancelled")
TAGS = ("walkthrough", "policy", "supply", "recruit", "finance", "export")


def det_uuid(kind: str, n: int) -> uuid.UUID:
    return uuid.uuid5(NS, f"{kind}:{n}")


def phone_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def copy_rows(conn: psycopg.Connection, table: str, columns: tuple[str, ...], rows) -> int:
    written = 0
    with conn.cursor() as cur:
        with cur.copy(f"COPY {table} ({', '.join(columns)}) FROM STDIN") as cp:
            for row in rows:
                cp.write_row(row)
                written += 1
    return written


def build_member_orgs(rng: random.Random, base: dt.datetime, start: int, count: int):
    for i in range(start, start + count):
        created = base - dt.timedelta(seconds=rng.randrange(0, 180 * 86400))
        yield (
            det_uuid("member_org", i),
            ORG_ID,
            SITE_ID,
            f"{rng.choice(CITIES)}{rng.choice(INDUSTRIES)}{i:04d}号会员企业",
            f"DX{i:08d}",
            rng.choice(INDUSTRIES),
            rng.randrange(1, 6),
            rng.choice(CITIES),
            created,
            det_uuid("user", rng.randrange(1, 500)),
            created + dt.timedelta(minutes=rng.randrange(0, 60 * 24 * 30)),
            None,
        )


def build_contacts(rng: random.Random, base: dt.datetime, start: int, count: int, *, prefix: str = ""):
    for i in range(start, start + count):
        created = base - dt.timedelta(seconds=rng.randrange(0, 180 * 86400))
        email = f"{prefix}user{i:05d}@example.invalid"
        yield (
            det_uuid("contact", i),
            ORG_ID,
            SITE_ID,
            det_uuid("member_org", rng.randrange(1, COUNTS["member_org"] + 1)),
            f"{rng.choice(SURNAMES)}{rng.choice(GIVEN)}",
            rng.choice(TITLES),
            phone_hash(f"1380000{i:04d}"),
            email,
            rng.random() < 0.3,
            created,
            det_uuid("user", rng.randrange(1, 500)),
            created + dt.timedelta(minutes=rng.randrange(0, 60 * 24 * 30)),
            None,
        )


def build_events(rng: random.Random, base: dt.datetime, start: int, count: int):
    for i in range(start, start + count):
        created = base - dt.timedelta(seconds=rng.randrange(0, 180 * 86400))
        starts = created + dt.timedelta(days=rng.randrange(1, 60))
        category = rng.choice(EVENT_CATEGORIES)
        yield (
            det_uuid("crm_event", i),
            ORG_ID,
            SITE_ID,
            f"{category}·第{i}期",
            category,
            starts,
            starts + dt.timedelta(hours=rng.randrange(2, 8)),
            rng.randrange(20, 220),
            f"{rng.choice(CITIES)}会员空间{rng.choice(EVENT_ROOMS)}厅",
            created,
            det_uuid("user", rng.randrange(1, 500)),
            created,
            None,
        )


def build_registrations(rng: random.Random, base: dt.datetime, start: int, count: int):
    for i in range(start, start + count):
        created = base - dt.timedelta(seconds=rng.randrange(0, 150 * 86400))
        status = rng.choice(REG_STATUS)
        checked_in = created + dt.timedelta(minutes=rng.randrange(5, 240)) if status == "checked_in" else None
        yield (
            det_uuid("registration", i),
            ORG_ID,
            SITE_ID,
            det_uuid("crm_event", rng.randrange(1, COUNTS["crm_event"] + 1)),
            det_uuid("contact", rng.randrange(1, COUNTS["contact"] + 1)),
            status,
            rng.randrange(0, 200) * 100,
            checked_in,
            created,
            det_uuid("user", rng.randrange(1, 500)),
            created + dt.timedelta(minutes=rng.randrange(0, 60 * 24 * 10)),
            None,
        )


def build_opportunities(rng: random.Random, base: dt.datetime, start: int, count: int):
    for i in range(start, start + count):
        created = base - dt.timedelta(seconds=rng.randrange(0, 180 * 86400))
        yield (
            det_uuid("opportunity", i),
            ORG_ID,
            SITE_ID,
            det_uuid("member_org", rng.randrange(1, COUNTS["member_org"] + 1)),
            f"资源对接需求{i:05d}",
            rng.choice(STAGES),
            rng.randrange(1, 5000) * 100,
            det_uuid("user", rng.randrange(1, 500)),
            (created + dt.timedelta(days=rng.randrange(10, 120))).date(),
            created,
            det_uuid("user", rng.randrange(1, 500)),
            created,
            None,
        )


def build_articles(rng: random.Random, base: dt.datetime, start: int, count: int):
    for i in range(start, start + count):
        created = base - dt.timedelta(seconds=rng.randrange(0, 200 * 86400))
        body = (
            f"第{i}号知识库条目：本条目记录会员空间在{rng.choice(EVENT_CATEGORIES)}环节的标准动作，"
            "包含会前邀约、现场签到、会后跟进三段流程，以及对应的责任岗位与时限要求。"
        )
        embedding = f"[{rng.random():.6f},{rng.random():.6f},{rng.random():.6f}]"
        tags = [rng.choice(TAGS) for _ in range(2)]
        yield (
            det_uuid("kb_article", i),
            ORG_ID,
            SITE_ID,
            f"会员空间运营手册 {i:05d}",
            body,
            tags,
            embedding,
            created,
            det_uuid("user", rng.randrange(1, 500)),
            created,
            None,
        )


def build_audit(rng: random.Random, base: dt.datetime, count: int):
    for i in range(1, count + 1):
        created = base - dt.timedelta(seconds=rng.randrange(0, 200 * 86400))
        yield (
            ORG_ID,
            SITE_ID,
            det_uuid("user", rng.randrange(1, 500)),
            rng.choice(("create", "update", "delete", "export")),
            rng.choice(("member_org", "contact", "crm_event", "registration", "opportunity", "kb_article")),
            Jsonb({"seq": i, "note": "synthetic audit entry"}),
            created,
        )


def table_counts(conn: psycopg.Connection) -> dict[str, int]:
    out: dict[str, int] = {}
    with conn.cursor() as cur:
        for table in COUNTS:
            cur.execute(f"SELECT count(*) FROM {table}")
            out[table] = cur.fetchone()[0]
    return out


def phase_initial(conn: psycopg.Connection, rng: random.Random, base: dt.datetime) -> dict:
    written = {}
    written["member_org"] = copy_rows(
        conn,
        "member_org",
        ("id", "org_id", "site_id", "name", "unified_code", "industry", "member_level", "city",
         "created_at", "created_by", "updated_at", "deleted_at"),
        build_member_orgs(rng, base, 1, COUNTS["member_org"]),
    )
    written["contact"] = copy_rows(
        conn,
        "contact",
        ("id", "org_id", "site_id", "member_org_id", "full_name", "title", "phone_hash", "email",
         "is_primary", "created_at", "created_by", "updated_at", "deleted_at"),
        build_contacts(rng, base, 1, COUNTS["contact"]),
    )
    written["crm_event"] = copy_rows(
        conn,
        "crm_event",
        ("id", "org_id", "site_id", "title", "category", "starts_at", "ends_at", "capacity",
         "location", "created_at", "created_by", "updated_at", "deleted_at"),
        build_events(rng, base, 1, COUNTS["crm_event"]),
    )
    written["registration"] = copy_rows(
        conn,
        "registration",
        ("id", "org_id", "site_id", "event_id", "contact_id", "status", "amount_cents",
         "checked_in_at", "created_at", "created_by", "updated_at", "deleted_at"),
        build_registrations(rng, base, 1, COUNTS["registration"]),
    )
    written["opportunity"] = copy_rows(
        conn,
        "opportunity",
        ("id", "org_id", "site_id", "member_org_id", "title", "stage", "amount_cents", "owner_id",
         "expected_close_at", "created_at", "created_by", "updated_at", "deleted_at"),
        build_opportunities(rng, base, 1, COUNTS["opportunity"]),
    )
    written["kb_article"] = copy_rows(
        conn,
        "kb_article",
        ("id", "org_id", "site_id", "title", "body", "tags", "embedding",
         "created_at", "created_by", "updated_at", "deleted_at"),
        build_articles(rng, base, 1, COUNTS["kb_article"]),
    )
    written["audit_log"] = copy_rows(
        conn,
        "audit_log",
        ("org_id", "site_id", "actor_id", "action", "entity", "payload", "created_at"),
        build_audit(rng, base, COUNTS["audit_log"]),
    )
    return written


def phase_post_backup(conn: psycopg.Connection, rng: random.Random, base: dt.datetime) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    written = {"contact": 0, "registration": 0, "opportunity_updates": 0}
    start = COUNTS["contact"] + 1
    written["contact"] = copy_rows(
        conn,
        "contact",
        ("id", "org_id", "site_id", "member_org_id", "full_name", "title", "phone_hash", "email",
         "is_primary", "created_at", "created_by", "updated_at", "deleted_at"),
        build_contacts(rng, now, start, POST_BACKUP["contact"]),
    )
    written["registration"] = copy_rows(
        conn,
        "registration",
        ("id", "org_id", "site_id", "event_id", "contact_id", "status", "amount_cents",
         "checked_in_at", "created_at", "created_by", "updated_at", "deleted_at"),
        build_registrations(rng, now, COUNTS["registration"] + 1, POST_BACKUP["registration"]),
    )
    with conn.cursor() as cur:
        for i in range(1, POST_BACKUP["opportunity_updates"] + 1):
            cur.execute(
                "UPDATE opportunity SET stage = %s, amount_cents = %s, updated_at = %s WHERE id = %s",
                (
                    rng.choice(STAGES),
                    rng.randrange(1, 9000) * 100,
                    now - dt.timedelta(seconds=rng.randrange(0, 600)),
                    det_uuid("opportunity", i),
                ),
            )
            written["opportunity_updates"] += 1
    return written


def phase_post_target(conn: psycopg.Connection, rng: random.Random, base: dt.datetime) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    count = copy_rows(
        conn,
        "contact",
        ("id", "org_id", "site_id", "member_org_id", "full_name", "title", "phone_hash", "email",
         "is_primary", "created_at", "created_by", "updated_at", "deleted_at"),
        build_contacts(rng, now, 90001, POST_TARGET["contact"], prefix="post-target-"),
    )
    return {"contact": count}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seed the drill source database")
    parser.add_argument("--dsn", default=os.environ.get("DRILL_SOURCE_DSN", ""))
    parser.add_argument("--phase", choices=("initial", "post-backup", "post-target"), default="initial")
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args(argv)

    if not args.dsn:
        print("DRILL_SOURCE_DSN is not set", file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    base = dt.datetime.now(dt.timezone.utc)
    started = dt.datetime.now(dt.timezone.utc)

    with psycopg.connect(args.dsn, application_name="drill-seed") as conn:
        if args.phase == "initial":
            written = phase_initial(conn, rng, base)
        elif args.phase == "post-backup":
            written = phase_post_backup(conn, rng, base)
        else:
            written = phase_post_target(conn, rng, base)
        conn.commit()
        counts = table_counts(conn)

    summary = {
        "phase": args.phase,
        "seed": args.seed,
        "written": written,
        "tables": counts,
        "total_rows": sum(counts.values()),
        "started_at": started.isoformat(),
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
