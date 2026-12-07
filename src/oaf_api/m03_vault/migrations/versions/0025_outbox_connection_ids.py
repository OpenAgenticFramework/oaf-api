# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's outbox reader names the connection of ``vault.secret.mint_failed`` (oaf-api#472).

M13 raises ``connection_needs_attention`` on the connection a ``vault.secret.mint_failed`` event is
about (contract M13 section 4: one failure can write this and M5's
``tools.connection.needs_attention``, and both name the connection, so ``raise_alert`` sends one
alert). The event worker takes an event's subject from the emitting module's reader and never from
a payload (rulings R33 and R38; the oaf-api#423 ruling). ``0018``'s fourth column is the
**secret** id, which M10's broker reads to drop a cached credential, not the connection, so the
worker did not subscribe M3 (oaf-api#471).

The reader now returns ``subject_id`` as a **new** column beside ``secret_id``, which keeps its
name, place and meaning for the broker: the event's ``connection_id`` (the ``conn_`` id, as the
payload holds it) for ``vault.secret.mint_failed`` when it is a string, and NULL for every other
type and for any other shape. It is the one more payload field that leaves, by name; never the run,
the reason or a value, and no ``vault.secret.*`` payload carries a value in the first place.

Everything else is ``0018``'s: whole finished transactions, the clamped arguments, the owner. A76
is dropped and created again by its owner, under the momentary grant (oaf-api#21), because its
result type changes. ``EXECUTE`` goes back to the event worker alone: ``0024`` took it from
``oaf_app`` (oaf-api#460) and this revision does not give it back. The pin names this revision
with ``replaces`` set to ``0018`` and ``0001`` before it.
"""

from alembic import op

revision = "0025_outbox_connection_ids"
down_revision = "0024_outbox_api_reach"
branch_labels = None
depends_on = None

SCHEMA = "m03_vault"
READER = f"{SCHEMA}_outbox_reader"
SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"

# A76 (rulings R10, R33, R38): ids, types, the secret id of a vault.secret.* event and the
# connection a mint failure names; never a payload body.
READ_OUTBOX = """CREATE FUNCTION m03_vault.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, secret_id text, subject_id text,
               xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m03_vault.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type,
           CASE WHEN o.type IN ('vault.secret.created', 'vault.secret.changed',
                                'vault.secret.deleted', 'vault.secret.mint_failed')
                     AND jsonb_typeof(o.payload -> 'secret_id') = 'string'
                THEN o.payload ->> 'secret_id' END,
           CASE WHEN o.type = 'vault.secret.mint_failed'
                     AND jsonb_typeof(o.payload -> 'connection_id') = 'string'
                THEN o.payload ->> 'connection_id' END,
           o.xact::text::bigint
      FROM m03_vault.outbox o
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
