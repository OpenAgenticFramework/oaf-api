# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What M13 sent for a pending action, and the Mattermost ids a delivery posts with (oaf-api#63,
second slice; contract M13 section 1, oaf-kernel#231).

* ``notification_deliveries`` -- one row per message sent for a pending action: the action, the
  recipient, the channel (``email`` or ``mattermost``) and when. The link's credential is an M1
  ``approval_link`` (ruling R16); M13 keeps **no** token and no hash of it, and no message text.
  Behind the same wall as the other notification tables (``notify_pending_action`` runs under the
  notifying ``run``; no delegation, job or file_link reaches it).
* ``mattermost_settings.bot_user_id`` -- the bot's Mattermost user id, read from the token check
  (``GET /api/v4/users/me``) when the adapter is configured. A delivery under a ``run`` rides route
  kind ``chat_delivery``, which M10 sends as one POST each (``NO_REDIRECT_ROUTE_KINDS``), so it
  cannot ``GET`` the bot's id at send time.
* ``notification_channels.chat_user_id`` -- the Mattermost user id the verification code was sent
  to. A verified channel is the account that received the code: a delivery posts to that id and
  never resolves the username again, so a username later given to someone else does not carry the
  approval link with it.

Both ids are the chat service's public identifiers, not credentials. A row configured or a
channel added before this revision has neither, and a delivery skips it until it is configured or
added again.

The grace-end purge is replaced in place by its owner to empty ``notification_deliveries`` as
well, with every table before it as 0012 wrote them.
"""

from alembic import op

revision = "0013_notification_deliveries"
down_revision = "0012_notifications"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

WALL = (
    "tenant_id = (SELECT oaf.current_tenant()) AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' AND "
    "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

# A Mattermost user id: 26 lower-case letters and digits.
_MM_ID = "'^[a-z0-9]{26}$'"

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.notification_deliveries (
        seq bigint GENERATED ALWAYS AS IDENTITY,
        tenant_id uuid NOT NULL,
        pending_action_id uuid NOT NULL,
        user_id uuid NOT NULL,
        channel text NOT NULL CHECK (channel IN ('email', 'mattermost', 'telegram')),
        sent_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, seq)
    )
    """,
    f"CREATE INDEX notification_deliveries_action ON {SCHEMA}.notification_deliveries "
    "(tenant_id, pending_action_id)",
    f"ALTER TABLE {SCHEMA}.mattermost_settings ADD COLUMN bot_user_id text "
    f"CHECK (bot_user_id ~ {_MM_ID})",
    f"ALTER TABLE {SCHEMA}.notification_channels ADD COLUMN chat_user_id text "
    f"CHECK (chat_user_id ~ {_MM_ID})",
)

WALLS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.notification_deliveries ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.notification_deliveries FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.notification_deliveries "
    f"USING ({WALL}) WITH CHECK ({WALL})",
)

GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT ON {SCHEMA}.notification_deliveries TO oaf_app",
    f"GRANT SELECT, DELETE ON {SCHEMA}.notification_deliveries TO oaf_purge",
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
  DELETE FROM m13_observability.notification_deliveries d WHERE d.tenant_id = p_tenant;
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
