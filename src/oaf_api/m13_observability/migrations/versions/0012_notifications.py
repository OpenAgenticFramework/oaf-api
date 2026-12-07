# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Notification channels and the Mattermost adapter's settings (oaf-api#63, phase 4 Task 5d).

Contract M13 section 1 and section 3 *Chat adapters and channel verification* (P4S-31). Three
tenant tables, each behind the wall that refuses a ``delegation``, a ``job`` and a ``file_link``:
the channel routes are a member's own ``session``, the adapter settings an admin's, and
``notify_pending_action`` runs under the notifying ``session``, ``api_key`` or ``run``. No job
reaches any of them.

* ``notification_channels`` -- a member's own chat channel (``nch_…``): its kind, its address on
  that service (a Mattermost username), when it was verified, and the one live verification code
  **as its hash only** (sha-256 over the channel id and the code), its expiry and the wrong
  attempts against it. A verified channel holds no hash.
* ``verification_sends`` -- one row per code sent, the only input of the two hourly limits (three
  per channel address, ten per user). Ids and the address, no code.
* ``mattermost_settings`` -- the tenant's one Mattermost adapter: the server URL and the id of the
  M3 secret (purpose ``chat_adapter``) that holds the bot token **bound to that URL**. Never the
  token.

``oaf_app`` holds what the routes need. The grace-end purge is replaced in place by its owner to
empty all three as well, with the tables before it as 0008 wrote them.
"""

from alembic import op

revision = "0012_notifications"
down_revision = "0011_event_job_run_subjects"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

WALL = (
    "tenant_id = (SELECT oaf.current_tenant()) AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.notification_channels (
        seq bigint GENERATED ALWAYS AS IDENTITY,
        id uuid NOT NULL DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        user_id uuid NOT NULL,
        kind text NOT NULL CHECK (kind IN ('mattermost', 'telegram')),
        address text NOT NULL CHECK (char_length(address) BETWEEN 1 AND 64),
        created_at timestamptz NOT NULL DEFAULT now(),
        verified_at timestamptz,
        verification_code_hash text CHECK (verification_code_hash ~ '^[0-9a-f]{{64}}$'),
        verification_expires_at timestamptz,
        verification_attempts integer NOT NULL DEFAULT 0
            CHECK (verification_attempts BETWEEN 0 AND 5),
        PRIMARY KEY (tenant_id, id),
        UNIQUE (tenant_id, user_id, kind, address),
        CHECK ((verification_code_hash IS NULL) = (verification_expires_at IS NULL)),
        CHECK (verified_at IS NULL OR verification_code_hash IS NULL)
    )
    """,
    f"CREATE INDEX notification_channels_owner ON {SCHEMA}.notification_channels "
    "(tenant_id, user_id, seq)",
    f"""
    CREATE TABLE {SCHEMA}.verification_sends (
        seq bigint GENERATED ALWAYS AS IDENTITY,
        tenant_id uuid NOT NULL,
        user_id uuid NOT NULL,
        kind text NOT NULL CHECK (kind IN ('mattermost', 'telegram')),
        address text NOT NULL CHECK (char_length(address) BETWEEN 1 AND 64),
        sent_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, seq)
    )
    """,
    f"CREATE INDEX verification_sends_address ON {SCHEMA}.verification_sends "
    "(tenant_id, kind, address, sent_at)",
    f"CREATE INDEX verification_sends_user ON {SCHEMA}.verification_sends "
    "(tenant_id, user_id, sent_at)",
    f"""
    CREATE TABLE {SCHEMA}.mattermost_settings (
        tenant_id uuid PRIMARY KEY,
        server_url text NOT NULL
            CHECK (server_url ~ '^https://' AND char_length(server_url) <= 2048),
        secret_id text NOT NULL CHECK (secret_id ~ '^sec_[0-9a-f]{{32}}$'),
        configured_by uuid NOT NULL,
        configured_at timestamptz NOT NULL DEFAULT now()
    )
    """,
)

_NEW = ("notification_channels", "verification_sends", "mattermost_settings")

WALLS: tuple[str, ...] = tuple(
    statement
    for table in _NEW
    for statement in (
        f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} USING ({WALL}) WITH CHECK ({WALL})",
    )
)

GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SCHEMA}.notification_channels TO oaf_app",
    f"GRANT SELECT, INSERT ON {SCHEMA}.verification_sends TO oaf_app",
    f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SCHEMA}.mattermost_settings TO oaf_app",
    f"GRANT SELECT, DELETE ON {SCHEMA}.notification_channels, {SCHEMA}.verification_sends, "
    f"{SCHEMA}.mattermost_settings TO oaf_purge",
)

PURGE = """CREATE OR REPLACE FUNCTION m13_observability.purge_tenant_rows(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m13_observability.audit_entries e WHERE e.tenant_id = p_tenant;
  DELETE FROM m13_observability.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m13_observability.alert_events v WHERE v.tenant_id = p_tenant;
  DELETE FROM m13_observability.alerts a WHERE a.tenant_id = p_tenant;
  DELETE FROM m13_observability.alert_rules r WHERE r.tenant_id = p_tenant;
  DELETE FROM m13_observability.notification_channels c WHERE c.tenant_id = p_tenant;
  DELETE FROM m13_observability.verification_sends s WHERE s.tenant_id = p_tenant;
  DELETE FROM m13_observability.mattermost_settings m WHERE m.tenant_id = p_tenant;
END
$$"""

REPLACEMENT: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *WALLS, *GRANTS, *REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
