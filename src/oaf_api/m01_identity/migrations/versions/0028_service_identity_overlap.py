# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The service-token overlap ends, and a service token can be revoked (oaf-api#172).

ADR 0020 point 3 says "two valid tokens per service for an overlap window" and contract M01's
``register_service_identity`` says "two valid hashes during the overlap", and neither says how long
the overlap lasts. ``oaf/0007_register_service_identity`` kept the previous hash with no expiry, so
the token a rotation replaced stayed valid until the **next** rotation: a rotation done because a
token may have leaked did not retire the leaked one. Three changes, all in the table's own schema:

**The overlap is one hour** (ruling on oaf-api#172: the smallest value that is still safe). A
service reads its token file once, at start (``_read_service_token`` in ``app.py``,
``auth_app.py`` and ``events/worker.py``), so the overlap only has to cover writing the new file
and restarting every process that holds the old one, ``oaf-runner`` hosts included. That is
minutes; an hour leaves room for a rolling restart and no more. ``oaf.register_service_identity``
is replaced in place: the row it keeps beside the new one gets ``expires_at`` at most one hour
after the registration, and ``LEAST`` (which skips a ``NULL``) means a second rotation inside the
window never lengthens it. The new row has no expiry: it is the service's current token until the
next rotation. Everything else in 0007's body is unchanged -- the argument checks, the isolation
check, the lock, the refusal of a hash held elsewhere or expired, and keeping at most two rows.

**A previous token left unbounded by 0007 gets the same hour from this upgrade.** On a database
that rotated before this revision the older of a service's two rows has ``expires_at`` ``NULL``;
the ``UPDATE`` below bounds every live row that is not its service's newest, so the defect does
not outlive the upgrade on an install that already has it.

**``oaf.revoke_service_identity(text, text)``** drops one hash of one service at once, which is
what a rotation after a suspected leak needs: register the new hash, then revoke the old one, and
the old one is refused from that commit, not an hour later. It returns whether a row was removed,
so an operator who typed the wrong hash or service is told nothing happened rather than left to
believe the leaked token is gone. It takes the same lock and the same isolation check as the
writer, so a revocation and a registration of one service never interleave. Executable by
``oaf_maint`` alone, exactly as the writer is (0007's docstring has the reason: a grant to an
application role would let code running in that process manage service credentials).

**``oaf.sweep_expired_service_identities()``** deletes every row whose ``expires_at`` has passed,
so after the window the row is **gone**, not merely refused: ``oaf.verify_service_token`` already
refuses an expired row, and is ``STABLE``, so it cannot delete one. Executable by ``oaf_sweeper``
alone (owner decision D1 A: scheduled jobs run under that login), which holds no privilege on the
table; ``oaf-sweeper`` runs it hourly (``scheduler/jobs.py``). It takes nothing as an argument and
touches no live row.

All three are owned by ``oaf_owner``, which owns the table (the migrate login creates them), and
each is pinned in ``db/guard/manifest.py``: the writer as a replacement of 0007's, the other two as
new definers of this revision. Errors carry no argument value, as in 0007.
"""

from alembic import op

revision = "0028_service_identity_overlap"
down_revision = "0027_vault_link_file_link"
branch_labels = None
depends_on = None

REGISTER = "oaf.register_service_identity(text, text)"
REVOKE = "oaf.revoke_service_identity(text, text)"
SWEEP = "oaf.sweep_expired_service_identities()"

DEFINERS = (
    """CREATE OR REPLACE FUNCTION oaf.register_service_identity(p_service text, p_token_hash text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  holder text;
  holder_live boolean;
  new_id uuid;
  kept_id uuid;
BEGIN
  IF p_service IS NULL OR p_service !~ '^[a-z][a-z0-9_-]{0,62}$' THEN
    RAISE EXCEPTION 'register_service_identity: not a service name' USING ERRCODE = '22023';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'register_service_identity: not a token hash' USING ERRCODE = '22023';
  END IF;
  -- The lock serialises registrations only if the statements after it see what the previous
  -- holder committed, which READ COMMITTED gives and a snapshot taken before the lock does not.
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'register_service_identity: needs READ COMMITTED' USING ERRCODE = '25000';
  END IF;
  LOCK TABLE oaf.service_identities IN SHARE ROW EXCLUSIVE MODE;
  SELECT s.service, (s.expires_at IS NULL OR s.expires_at > now())
    INTO holder, holder_live
    FROM oaf.service_identities s
   WHERE s.token_hash = p_token_hash;
  IF FOUND THEN
    IF holder = p_service AND holder_live THEN
      RETURN;
    END IF;
    RAISE EXCEPTION 'register_service_identity: refused' USING ERRCODE = '42501';
  END IF;
  -- The newest live row before this one: the token this registration replaces.
  SELECT k.id INTO kept_id
    FROM oaf.service_identities k
   WHERE k.service = p_service
     AND (k.expires_at IS NULL OR k.expires_at > now())
   ORDER BY k.created_at DESC, k.id DESC
   LIMIT 1;
  INSERT INTO oaf.service_identities (service, token_hash, created_at)
  VALUES (p_service, p_token_hash, clock_timestamp())
  RETURNING id INTO new_id;
  DELETE FROM oaf.service_identities s
   WHERE s.service = p_service
     AND s.id <> new_id
     AND s.id IS DISTINCT FROM kept_id;
  -- The overlap ends one hour from now at the latest (oaf-api#172). LEAST skips a NULL, so an
  -- unbounded row gets the hour and an already bounded one is never lengthened.
  UPDATE oaf.service_identities s
     SET expires_at = LEAST(s.expires_at, clock_timestamp() + interval '1 hour')
   WHERE s.id = kept_id;
END
$$""",
    """CREATE FUNCTION oaf.revoke_service_identity(p_service text, p_token_hash text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_service IS NULL OR p_service !~ '^[a-z][a-z0-9_-]{0,62}$' THEN
    RAISE EXCEPTION 'revoke_service_identity: not a service name' USING ERRCODE = '22023';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'revoke_service_identity: not a token hash' USING ERRCODE = '22023';
  END IF;
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'revoke_service_identity: needs READ COMMITTED' USING ERRCODE = '25000';
  END IF;
  LOCK TABLE oaf.service_identities IN SHARE ROW EXCLUSIVE MODE;
  DELETE FROM oaf.service_identities s
   WHERE s.service = p_service
     AND s.token_hash = p_token_hash;
  RETURN FOUND;
END
$$""",
    """CREATE FUNCTION oaf.sweep_expired_service_identities()
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  swept integer;
BEGIN
  DELETE FROM oaf.service_identities s
   WHERE s.expires_at IS NOT NULL
     AND s.expires_at <= now();
  GET DIAGNOSTICS swept = ROW_COUNT;
  RETURN swept;
END
$$""",
)

# What 0007 left unbounded: every live row that is not its service's newest gets the hour.
BACKFILL = (
    """UPDATE oaf.service_identities s
   SET expires_at = LEAST(s.expires_at, clock_timestamp() + interval '1 hour')
 WHERE (s.expires_at IS NULL OR s.expires_at > now())
   AND EXISTS (
     SELECT 1
       FROM oaf.service_identities n
      WHERE n.service = s.service
        AND (n.expires_at IS NULL OR n.expires_at > now())
        AND (n.created_at, n.id) > (s.created_at, s.id)
   )""",
)

GRANTS = (
    # CREATE OR REPLACE keeps the writer's grants; the two new definers start from nothing.
    f"REVOKE EXECUTE ON FUNCTION {REVOKE} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {SWEEP} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {REVOKE} TO oaf_maint",
    f"GRANT EXECUTE ON FUNCTION {SWEEP} TO oaf_sweeper",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *BACKFILL, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
