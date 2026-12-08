"""initial schema for the member portal drill fixture

Revision ID: 0001init
Revises:
Create Date: 2026-12-08

Business tables follow the platform convention: id/org_id/site_id plus
created_at/created_by/updated_at/deleted_at, amounts stored in cents.
"""

from alembic import op

revision = "0001init"
down_revision = None
branch_labels = None
depends_on = None

UPGRADE = (
    "CREATE EXTENSION IF NOT EXISTS vector",
    """
    CREATE TABLE member_org (
        id            uuid PRIMARY KEY,
        org_id        uuid NOT NULL,
        site_id       uuid NOT NULL,
        name          text NOT NULL,
        unified_code  text NOT NULL,
        industry      text NOT NULL,
        member_level  smallint NOT NULL DEFAULT 1,
        city          text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        created_by    uuid,
        updated_at    timestamptz NOT NULL DEFAULT now(),
        deleted_at    timestamptz
    )
    """,
    """
    CREATE TABLE contact (
        id            uuid PRIMARY KEY,
        org_id        uuid NOT NULL,
        site_id       uuid NOT NULL,
        member_org_id uuid NOT NULL REFERENCES member_org (id),
        full_name     text NOT NULL,
        title         text NOT NULL,
        phone_hash    text NOT NULL,
        email         text NOT NULL,
        is_primary    boolean NOT NULL DEFAULT false,
        created_at    timestamptz NOT NULL DEFAULT now(),
        created_by    uuid,
        updated_at    timestamptz NOT NULL DEFAULT now(),
        deleted_at    timestamptz
    )
    """,
    """
    CREATE TABLE crm_event (
        id          uuid PRIMARY KEY,
        org_id      uuid NOT NULL,
        site_id     uuid NOT NULL,
        title       text NOT NULL,
        category    text NOT NULL,
        starts_at   timestamptz NOT NULL,
        ends_at     timestamptz NOT NULL,
        capacity    integer NOT NULL,
        location    text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        created_by  uuid,
        updated_at  timestamptz NOT NULL DEFAULT now(),
        deleted_at  timestamptz
    )
    """,
    """
    CREATE TABLE registration (
        id            uuid PRIMARY KEY,
        org_id        uuid NOT NULL,
        site_id       uuid NOT NULL,
        event_id      uuid NOT NULL REFERENCES crm_event (id),
        contact_id    uuid NOT NULL REFERENCES contact (id),
        status        text NOT NULL,
        amount_cents  bigint NOT NULL DEFAULT 0,
        checked_in_at timestamptz,
        created_at    timestamptz NOT NULL DEFAULT now(),
        created_by    uuid,
        updated_at    timestamptz NOT NULL DEFAULT now(),
        deleted_at    timestamptz
    )
    """,
    """
    CREATE TABLE opportunity (
        id                uuid PRIMARY KEY,
        org_id            uuid NOT NULL,
        site_id           uuid NOT NULL,
        member_org_id     uuid NOT NULL REFERENCES member_org (id),
        title             text NOT NULL,
        stage             text NOT NULL,
        amount_cents      bigint NOT NULL DEFAULT 0,
        owner_id          uuid NOT NULL,
        expected_close_at date NOT NULL,
        created_at        timestamptz NOT NULL DEFAULT now(),
        created_by        uuid,
        updated_at        timestamptz NOT NULL DEFAULT now(),
        deleted_at        timestamptz
    )
    """,
    """
    CREATE TABLE kb_article (
        id         uuid PRIMARY KEY,
        org_id     uuid NOT NULL,
        site_id    uuid NOT NULL,
        title      text NOT NULL,
        body       text NOT NULL,
        tags       text[] NOT NULL DEFAULT '{}',
        embedding  vector(3),
        created_at timestamptz NOT NULL DEFAULT now(),
        created_by uuid,
        updated_at timestamptz NOT NULL DEFAULT now(),
        deleted_at timestamptz
    )
    """,
    """
    CREATE TABLE audit_log (
        id         bigserial PRIMARY KEY,
        org_id     uuid NOT NULL,
        site_id    uuid NOT NULL,
        actor_id   uuid,
        action     text NOT NULL,
        entity     text NOT NULL,
        payload    jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    "CREATE INDEX ix_member_org_name ON member_org (name)",
    "CREATE INDEX ix_contact_member_org ON contact (member_org_id)",
    "CREATE INDEX ix_contact_created_at ON contact (created_at)",
    "CREATE INDEX ix_registration_event ON registration (event_id)",
    "CREATE INDEX ix_registration_created_at ON registration (created_at)",
    "CREATE INDEX ix_opportunity_stage ON opportunity (stage)",
    "CREATE INDEX ix_kb_article_created_at ON kb_article (created_at)",
    "CREATE INDEX ix_audit_log_created_at ON audit_log (created_at)",
)

DOWNGRADE = (
    "DROP TABLE IF EXISTS audit_log",
    "DROP TABLE IF EXISTS kb_article",
    "DROP TABLE IF EXISTS opportunity",
    "DROP TABLE IF EXISTS registration",
    "DROP TABLE IF EXISTS crm_event",
    "DROP TABLE IF EXISTS contact",
    "DROP TABLE IF EXISTS member_org",
)


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE:
        op.execute(statement)
