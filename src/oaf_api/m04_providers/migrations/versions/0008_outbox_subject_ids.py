# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's outbox reader reads whole finished transactions and names the provider of
``provider.spend_limit.passed`` (oaf-api#472).

**The provider.** M13 raises ``soft_spend_limit_passed`` on a provider (contract M13 section 4; its
subject kind and the kernel suite's ``prv_``), the provider whose recorded call took the tenant's
total past the limit (oaf-api#471 ruling 2). The event worker takes an event's subject from the
emitting module's reader, beside its type, and never from a payload (rulings R33 and R38; the
oaf-api#423 ruling for M9's and M11's readers). ``0001``'s reader returned ids and types only, and
the event did not name a provider, so the worker did not subscribe M4 (oaf-api#471). The service
now writes ``provider_id`` (the ``prv_`` id) into the event, and the reader returns it as
``subject_id`` for ``provider.spend_limit.passed`` when it is a string, NULL for every other type
and any other shape. It is the one payload field that leaves, by name: never the limit, the total
or the currency.

**Whole finished transactions** (contracts README A76, amended 2026-11-14: "every emitter's reader
takes this shape when it is built"). The worker's cursor is a transaction id, so M4's outbox gets
the same ``xact`` column, stamping trigger and reader shape as M3's ``0018_outbox_secret_ids`` and
M1's ``0024_commit_safe_outbox`` (oaf-api#185), whose module docstrings carry the reasoning in full;
only what differs is said here.

* ``p_after`` is the transaction cursor. No consumer has stored an M4 cursor before this revision:
  the worker subscribes M4 from this change on, and starts that cursor at the head.
* Out-of-range arguments are clamped, as ``0001`` did.
* Existing rows take ``LEAST(seq, this migration's transaction)``, by ``ALTER COLUMN ... TYPE ...
  USING``, so the forced tenant wall does not filter the rewrite. Every one of them is behind the
  head the worker's cursor starts at, so none of them alerts.
* ``EXECUTE`` on the trigger function is revoked from ``PUBLIC``: firing a trigger does not
  check it.

A76 is dropped and created again by its owner, under the momentary grant (oaf-api#21), because its
result type changes. ``EXECUTE`` goes back to the event worker alone: ``0007`` took it from
``oaf_app`` (oaf-api#460) and this revision does not give it back. The reader already holds
``SELECT`` on the whole table (``0001``), so no table grant changes. The pin names this revision
with ``replaces`` set to ``0001``.
"""

from alembic import op

revision = "0008_outbox_subject_ids"
down_revision = "0007_outbox_api_reach"
branch_labels = None
depends_on = None

SCHEMA = "m04_providers"
# Built, not written: see 0001's module docstring.
READER = SCHEMA + "_outbox_reader"
SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"

# The inserting transaction's id, whatever the writer supplied, and never changed afterwards (as
# M1's 0024): a DEFAULT alone would let a writer holding INSERT put a committed event behind every
# cursor.
STAMP = (
    """CREATE FUNCTION m04_providers.outbox_stamp_xact() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.xact IS DISTINCT FROM OLD.xact THEN
      RAISE EXCEPTION 'outbox: xact cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  NEW.xact := pg_current_xact_id();
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.outbox_stamp_xact() FROM PUBLIC",
    f"CREATE TRIGGER outbox_stamp_xact BEFORE INSERT OR UPDATE OF xact ON {SCHEMA}.outbox "
    "FOR EACH ROW EXECUTE FUNCTION m04_providers.outbox_stamp_xact()",
)

TABLE = (
    f"ALTER TABLE {SCHEMA}.outbox ADD COLUMN xact xid8",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN xact TYPE xid8 "
    "USING LEAST(seq::text::xid8, pg_current_xact_id())",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN xact SET DEFAULT pg_current_xact_id()",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN xact SET NOT NULL",
    *STAMP,
    f"CREATE INDEX outbox_xact_seq_idx ON {SCHEMA}.outbox (xact, seq)",
)

# A76 (rulings R10, R33, R38): M4's events after a transaction cursor, whole finished transactions
# only: ids, types and the provider a spend-limit event names, never a payload body.
READ_OUTBOX = """CREATE FUNCTION m04_providers.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, subject_id text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m04_providers.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type,
           CASE WHEN o.type = 'provider.spend_limit.passed'
                     AND jsonb_typeof(o.payload -> 'provider_id') = 'string'
                THEN o.payload ->> 'provider_id' END,
           o.xact::text::bigint
      FROM m04_providers.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$$"""

STATEMENTS = (
    *TABLE,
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
