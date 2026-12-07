# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's A76 reads only events whose transaction has finished, so none is skipped (oaf-api#185).

``m01_identity.outbox.id`` is ``GENERATED ALWAYS AS IDENTITY``: allocation order, not commit order.
A row numbered before another can become visible after it, and a reader that advanced its cursor to
the highest ``id`` it had seen put that row behind the cursor for ever. Reproduced on Postgres 16.

**The watermark (owner ruling on oaf-api#185, 2026-11-13: the commit-safe watermark, no bounded gap
skip).** Each row records the top-level transaction that inserted it, ``xact xid8 DEFAULT
pg_current_xact_id()``. ``read_outbox`` returns only rows whose transaction is older than its own
snapshot's ``xmin``: every such transaction has committed or rolled back, so the set of those rows
can no longer grow. A row whose transaction might still commit is deferred, not skipped, and a
rolled-back row never exists, so a rollback stalls nothing.

**The cursor is the transaction, not ``id`` (worker ruling).** Ordering the eligible rows by ``id``
is not enough: a transaction can take its transaction id before another's and insert its outbox row
after it -- M1 writes each event after the change it announces, in the same transaction, so this is
the normal case. The older transaction's row is then eligible while the younger one's, with a
*lower* ``id``, is still in flight, and advancing by ``id`` skips it exactly as before. So rows are
ordered by ``(xact, id)`` and the cursor is the last row's ``xact``: every row a later read can
return has a transaction no older than the ``xmin`` that bounded this one, so it sorts after the
cursor. A cursor of one transaction cannot resume inside it, so a read always returns **whole
transactions**: those of the first ``p_limit`` eligible rows, which can exceed ``p_limit`` by the
size of the last one. The signature, ``read_outbox(bigint, integer)``, is unchanged; the result
gains ``xact`` (the cursor to pass back), and ``p_after`` is now that cursor rather than an ``id``.
Every consumer's cursor is held in memory and starts at zero, so no stored cursor changes meaning.

**Existing rows** take ``LEAST(id, this migration's transaction)``: distinct per row where ``id``
allows, in their old order, all older than any row written after this migration, and all eligible at
once. Done by ``ALTER COLUMN ... TYPE ... USING``, which rewrites the table as DDL and so is not
filtered by the table's forced tenant wall the way an ``UPDATE`` by its owner would be.

**What it costs.** Delivery waits for the oldest open writing transaction in the cluster, not only
for writers of this table: an idle-in-transaction writer holds back every event until it ends. That
is latency, not loss, and a known limit with no stall alarm; the admission cache's expiry bounds
what it costs there. ``xid8`` is the 64-bit, epoch-extended transaction id, so there is no
wraparound to handle; ``pg_current_xact_id`` names the top-level transaction inside a
subtransaction, which is what a snapshot's ``xmin`` measures. A logical restore into a fresh cluster
brings ``xact`` values the new cluster has not reached; those rows are deferred until it does, and
nothing is skipped.

**Grants.** The reader already holds ``SELECT`` on the whole table (``0002``), so no grant changes.
Writers
hold ``INSERT`` on the table, so a ``DEFAULT`` alone would let one write an older ``xact`` and put a
committed event behind every cursor. A ``BEFORE INSERT`` trigger sets ``xact`` to the inserting
transaction's id whatever was supplied, and refuses an ``UPDATE`` that changes it (nobody holds
``UPDATE`` today; this keeps it so if somebody is granted it). ``EXECUTE`` on the trigger function
is revoked from ``PUBLIC``: firing a trigger does not check it.

**The reader's own transaction.** A reader that has written an outbox row in a transaction still
open must not return it: it would set the cursor to its own id, write again and commit a row behind
it. Its snapshot's ``xmin`` already counts its own open transaction (Postgres defines ``xmin`` as
the lowest transaction still active, and Postgres 16 measures so), and the horizon is also bounded
by ``pg_current_xact_id_if_assigned()`` so that the reader does not depend on that alone.

A76 is dropped and created again by its owner, under the momentary grant (oaf-api#21), because its
result type changes and ``CREATE OR REPLACE`` cannot change that; the ``EXECUTE`` grants are given
again as ``0002`` gave them. The pin names this revision with ``replaces`` set to ``0002``, which
shipped in v0.1.0 and v0.2.0. The companion revision is M2's ``0020_commit_safe_outbox``.
"""

from alembic import op

revision = "0024_commit_safe_outbox"
down_revision = "0023_run_credential_for_a_claim"
branch_labels = None
depends_on = None

SCHEMA = "m01_identity"
READER = f"{SCHEMA}_outbox_reader"
SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"

# The inserting transaction's id, whatever the writer supplied, and never changed afterwards. A
# writer holds INSERT on the table, so a DEFAULT alone would let it write an older ``xact`` and put
# a committed event behind every consumer's cursor. EXECUTE is not checked when a trigger fires, so
# nobody is granted it.
STAMP = (
    """CREATE FUNCTION m01_identity.outbox_stamp_xact() RETURNS trigger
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
    "FOR EACH ROW EXECUTE FUNCTION m01_identity.outbox_stamp_xact()",
)

TABLE = (
    f"ALTER TABLE {SCHEMA}.outbox ADD COLUMN xact xid8",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN xact TYPE xid8 "
    "USING LEAST(id::text::xid8, pg_current_xact_id())",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN xact SET DEFAULT pg_current_xact_id()",
    f"ALTER TABLE {SCHEMA}.outbox ALTER COLUMN xact SET NOT NULL",
    *STAMP,
    f"CREATE INDEX outbox_xact_id_idx ON {SCHEMA}.outbox (xact, id)",
)

# A76 (rulings R33, R38): M1's events after a cursor, whole finished transactions only: ids, types
# and the allowlisted id fields, never a payload body.
READ_OUTBOX = """CREATE FUNCTION m01_identity.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (id bigint, event_id uuid, tenant_id uuid, type text, ids jsonb, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  -- Every transaction older than this has finished. Taken from the snapshot the reads below use
  -- (a STABLE function reads under its caller's snapshot), so each such row that committed is
  -- visible to them; a horizon from a later snapshot could pass a row they cannot see. A caller
  -- that has written is itself still open and may write again before it commits, so its own
  -- transaction bounds the horizon too. xmin already counts it ("lowest still active"); LEAST
  -- states that bound rather than lean on it. LEAST ignores the NULL of a caller with no id.
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8;
  last_xact xid8;
BEGIN
  IF p_after IS NULL OR p_after < 0 OR p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
    RAISE EXCEPTION 'read_outbox: invalid argument' USING ERRCODE = '22023';
  END IF;
  after_xact := p_after::text::xid8;
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m01_identity.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.id
           LIMIT p_limit) e;
  -- Whole transactions: the cursor is a transaction, so a read cannot stop inside one.
  RETURN QUERY
    SELECT o.id, o.event_id, o.tenant_id, o.type,
           COALESCE((SELECT jsonb_object_agg(e.key, e.value)
                       FROM jsonb_each(o.payload) e
                      WHERE e.key IN ('user_id', 'membership_id', 'invitation_id', 'team_id',
                                      'api_key_id', 'run_id')
                        AND jsonb_typeof(e.value) = 'string'), '{}'::jsonb),
           o.xact::text::bigint
      FROM m01_identity.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.id;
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
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app, oaf_worker",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}",
    f"REVOKE {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
