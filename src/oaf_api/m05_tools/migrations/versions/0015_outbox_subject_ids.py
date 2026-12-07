# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's outbox reader names the connection of ``tools.connection.needs_attention`` (oaf-api#472).

M13 raises ``connection_needs_attention`` on the connection a ``tools.connection.needs_attention``
event is about (contract M13 section 4). The event worker takes an event's subject from the
emitting module's reader, beside its type, and never from a payload (rulings R33 and R38; the
oaf-api#423 ruling for M9's and M11's readers). ``0006``'s reader returned ids and types only, so
the worker could not say which connection to alert on and did not subscribe M5 (oaf-api#471).

The reader now returns ``subject_id``: the event's ``connection_id`` (the ``conn_`` id, as the
payload holds it) for ``tools.connection.needs_attention`` when it is a string, and NULL for every
other type and for any other shape. It is the one payload field that leaves, by name: never the
body, never the reason code.

Everything else is ``0006``'s: whole finished transactions, the clamped arguments, the owner. A76
is dropped and created again by its owner, under the momentary grant (oaf-api#21), because its
result type changes. ``EXECUTE`` goes back to the event worker alone: ``0008`` took it from
``oaf_app`` (oaf-api#460) and this revision does not give it back. The pin names this revision
with ``replaces`` set to ``0006``.
"""

from alembic import op

revision = "0015_outbox_subject_ids"
down_revision = "0014_oauth_consent_marker"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"
READER = SCHEMA + "_outbox_reader"
SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"

# A76 (R10, R33, R38): ids, types and the connection a needs-attention event names; never a body.
READ_OUTBOX = """CREATE FUNCTION m05_tools.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, subject_id text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m05_tools.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type,
           CASE WHEN o.type = 'tools.connection.needs_attention'
                     AND jsonb_typeof(o.payload -> 'connection_id') = 'string'
                THEN o.payload ->> 'connection_id' END,
           o.xact::text::bigint
      FROM m05_tools.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$$"""

STATEMENTS = (
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}",
    f"SET ROLE {READER}",
    f"DROP FUNCTION {SIGNATURE}",
    READ_OUTBOX,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_worker",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}",
    f"REVOKE {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
