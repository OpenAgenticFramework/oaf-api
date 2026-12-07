# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's outbox reader hands over the secret id, and reads whole finished transactions only
(oaf-api#393; A76 as amended 2026-11-14).

**The secret id.** Contract M03 section 4 gives every ``vault.secret.*`` event a ``secret_id``,
and M10's broker drops its cached credential for that secret on ``vault.secret.changed`` and
``vault.secret.deleted`` (ADR 0019 rule 7; M10 section 4: the broker's cache consumers "read only
the id fields the outbox read returns"). ``0001``'s reader returned ``(seq, event_id, event_type)``
and no id, so the broker could not name the entry to drop and caches no secret meanwhile
(oaf-runner#53). The reader now returns ``secret_id`` (text, the id as the payload holds it) for
the four ``vault.secret.*`` types, and NULL for every other type and for a payload whose
``secret_id`` is not a string. It is the one payload field that leaves, by name: never the body,
never a name, kind or value -- and no ``vault.secret.*`` payload carries a value in the first place
(section 4: "never a value").

**Whole finished transactions** (contracts README A76, amended 2026-11-14: "every emitter's reader
takes this shape when it is built"). M3's reader was built before that amendment, and the broker is
its first consumer. ``seq`` is ``GENERATED ALWAYS AS IDENTITY``, which is allocation order: a row
numbered before another can commit after it, and a consumer that advanced past the higher number
would never see the late row -- for the broker, a rotated secret whose cache entry is never
dropped. So this revision gives M3's outbox the same ``xact`` column, stamping trigger and reader
shape as M1's ``0024_commit_safe_outbox`` and M2's ``0020`` (oaf-api#185), whose module docstrings
carry the reasoning in full; only what differs is said here.

* ``p_after`` is the transaction cursor, the ``xact`` the previous read returned (0 to start). There
  is no consumer of this reader in this repository yet, so no stored cursor changes meaning.
* Out-of-range arguments are clamped, as ``0001`` did and as M18's commit-safe reader does, not
  refused as M1's is.
* Existing rows take ``LEAST(seq, this migration's transaction)``, by ``ALTER COLUMN ... TYPE ...
  USING``, so the forced tenant wall does not filter the rewrite.
* Installation-scope events (``tenant_id`` NULL) are written by the installation definers with
  ``INSERT``; the trigger stamps them the same way. ``EXECUTE`` on the trigger function is revoked
  from ``PUBLIC``: firing a trigger does not check it.

A76 is dropped and created again by its owner, under the momentary grant (oaf-api#21), because
its result type changes; the ``EXECUTE`` grants are given again as ``0001`` gave them. The reader
already holds ``SELECT`` on the whole table (``0001``), so no table grant changes. The pin names
this revision with ``replaces`` set to ``0001``.
"""

from alembic import op

revision = "0018_outbox_secret_ids"
down_revision = "0017_file_keys"
branch_labels = None
depends_on = None

SCHEMA = "m03_vault"
READER = f"{SCHEMA}_outbox_reader"
SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"

# The inserting transaction's id, whatever the writer supplied, and never changed afterwards (as
# M1's 0024): a DEFAULT alone would let a writer holding INSERT put a committed event behind every
# cursor.
STAMP = (
    """CREATE FUNCTION m03_vault.outbox_stamp_xact() RETURNS trigger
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
    "FOR EACH ROW EXECUTE FUNCTION m03_vault.outbox_stamp_xact()",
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

# A76 (rulings R10, R33, R38): M3's events after a transaction cursor, whole finished transactions
# only: ids, types and the secret id of a vault.secret.* event, never a payload body.
READ_OUTBOX = """CREATE FUNCTION m03_vault.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, secret_id text, xact bigint)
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
           o.xact::text::bigint
      FROM m03_vault.outbox o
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
