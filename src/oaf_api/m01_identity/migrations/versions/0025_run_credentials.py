# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1 lands at phase 2: a run credential lives exactly one claim (oaf-api#26, Phase 2 Task 0).

This is ``m01_identity``'s phase 2 landing revision (``manifest.PHASE_HEADS``). The thin slice's
``0022`` and ``0023`` already created A13, A9, A47-A49 and ``oaf.revoke_current_run_credential``;
this revision changes two of them in place and adds the one piece the claim still had no M1 half
for.

**A13 ends the previous claim** (contracts README A12, M09 *Run credentials*, fix I4). The claim
revokes, in its own transaction, every run credential and every broker token of the run that an
earlier claim left behind, before it mints the new one -- **whatever their expiry**. A claim is
only taken over once the old lease has lapsed, so by then the old credential has usually expired
on its own; the revoked flag is what makes a zombie box of the superseded claim refused for good,
not refused until a clock says so. The revocation is in A13 rather than left to A12's body because
A12's owner holds no privilege on the authority schema (its grants reach M9's own tables only), and
because "minting a run's credential ends that run's previous claim" is then true of every caller.
``oaf_crossmint``, A13's owner since ``0023``, gets ``UPDATE (revoked)`` on the two tables and
``SELECT`` on the columns those statements filter on, and nothing more.

No ``identity.broker_token.revoked`` event is written for the tokens A13 revokes: no ``oaf``
definer's owner may hold a grant on any module's outbox
(``test_oaf_definers_read_no_module_outbox``). Those tokens are already dead in the database, and
with the renewal below their expiry is the lapsed lease's, so the broker's own lookup refuses
them; a broker cache entry for one lives at most its TTL (60 s).

**``oaf.renew_run_credential(uuid, timestamptz)``: the credential follows the lease.** M9's A74,
``oaf.renew_run_lease``, extends the lease **and** "in the same statement, ``expires_at`` of the
credential that claim minted" (M01 section 2, M09 I3). A74's owner cannot write
``oaf.credentials``, so the extension is an M1 definer it calls in its own transaction. It is **not
in contracts list A**, as ``oaf.revoke_current_run_credential`` was not, and the pull request asks
for it to be added. Its shape is the narrowest that does the job:

* executable by A12's owner (M9's function owner) alone -- the owner of A74 too -- and by no
  application role; the migrate login's own ``EXECUTE`` is revoked as it is for A13;
* it extends only a **live** credential: a lapsed or revoked one stays dead, so a heartbeat that
  arrives late cannot bring a claim back;
* it never shortens, and never past 24 hours from now (A13's own bound);
* the run's live broker tokens move with it, because ``issue_broker_token`` gives a token its run
  credential's expiry, and a lease-length token would otherwise stop working 30 seconds into a
  run that is still being renewed;
* it answers the new expiry, or NULL when there is nothing live to extend -- the same "you no
  longer hold it" shape A74 itself answers.

The run is named by id only. That is unambiguous because A13 now keeps at most one live run
credential per run, and because A13 refuses a run id recorded under two tenants; a run id with two
live credentials makes the renewal fail loudly rather than pick one.

**A9 answers an unbound token** (contract M01 section 5, ``auth.broker_token_unbound``). ``0022``
answered no row for one, so the service could not tell it from an unknown token. A9 now returns the
row with ``bound_source`` NULL and **no** run credential hash, so an unbound token still reaches
nothing: the hash is returned only for a bound token of an active workspace whose run credential is
live, exactly as before. Telling "unbound" apart reveals nothing to a caller that does not already
hold the token, whose hash is 256 random bits. An unbound token whose run credential is no
longer live answers no row, so an ended run is ``auth.broker_token_invalid`` whether or not its
token was ever bound.

**Concurrency** (review round 1). A13 takes a transaction-scoped advisory lock keyed on the run
before it revokes and inserts, so two concurrent mints of one run serialize and the second revokes
the first's credential. The renewal reads the wall clock (``clock_timestamp()``), not the
transaction start, locks the credential row and checks it again once the lock is held (review
round 2), so a renewal that waited past the real expiry -- behind a writer or a plain lock
holder -- does not revive it.
"""

from alembic import op

from oaf_api.db.guard.manifest import M09_DEFINER

SCHEMA = "m01_identity"

revision = "0025_run_credentials"
down_revision = "0024_commit_safe_outbox"
branch_labels = None
depends_on = None

MINT_RUN = "oaf.mint_run_credential(uuid, timestamptz)"
RENEW_RUN = "oaf.renew_run_credential(uuid, timestamptz)"
RESOLVE_BROKER = "oaf.resolve_broker_token(text)"

# A13, created again. 0023's body with one step added before the mint: the run's earlier
# credentials and broker tokens are revoked, in this transaction.
MINT_RUN_CREDENTIAL = """CREATE FUNCTION oaf.mint_run_credential(
  p_run uuid, p_expires timestamptz) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  bearer text;
BEGIN
  IF p_run IS NULL OR p_expires IS NULL THEN
    RAISE EXCEPTION 'mint_run_credential: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF p_expires <= now() OR p_expires > now() + interval '24 hours' THEN
    RAISE EXCEPTION 'mint_run_credential: expiry outside (now, now + 24 hours]'
      USING ERRCODE = '22023';
  END IF;
  BEGIN
    SELECT r.tenant_id INTO STRICT target
      FROM m01_identity.run_scopes r
     WHERE r.run_id = p_run;
  EXCEPTION WHEN no_data_found OR too_many_rows THEN
    RAISE EXCEPTION 'mint_run_credential: no single recorded scope for that run'
      USING ERRCODE = '42501';
  END;
  -- One mint of a run at a time, to the end of this transaction: two concurrent mints would each
  -- revoke before the other's insert is visible and leave two live credentials.
  PERFORM pg_advisory_xact_lock(hashtextextended('oaf.mint_run_credential:' || p_run::text, 0));
  -- A run credential lives exactly one claim: this claim ends every earlier one, whatever its
  -- expiry, so a superseded claim's box is refused by revocation and not left to a clock.
  UPDATE oaf.credentials c SET revoked = true
   WHERE c.tenant_id = target
     AND c.kind = 'run'
     AND c.subject_id = p_run
     AND NOT c.revoked;
  UPDATE oaf.broker_tokens b SET revoked = true
   WHERE b.tenant_id = target
     AND b.run_id = p_run
     AND NOT b.revoked;
  bearer := 'oafr_ten_' || replace(target::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), target, 'run', p_run, p_expires);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_run_credential: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN bearer;
END
$$"""

# The lease heartbeat's M1 half: the live run credential of that run, and its live broker tokens,
# extended to the new lease expiry. Never shortened, never revived, never past 24 hours from now.
RENEW_RUN_CREDENTIAL = """CREATE FUNCTION oaf.renew_run_credential(
  p_run uuid, p_expires timestamptz) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  held text;
  target uuid;
  held_expiry timestamptz;
  held_revoked boolean;
  renewed timestamptz;
BEGIN
  IF p_run IS NULL OR p_expires IS NULL THEN
    RAISE EXCEPTION 'renew_run_credential: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF p_expires <= clock_timestamp() OR p_expires > clock_timestamp() + interval '24 hours' THEN
    RAISE EXCEPTION 'renew_run_credential: expiry outside (now, now + 24 hours]'
      USING ERRCODE = '22023';
  END IF;
  -- The wall clock, not the transaction's start: a renewal that waited past the real expiry must
  -- not bring the credential back. The row is locked, then checked again once the lock is held:
  -- Postgres re-evaluates the WHERE after a lock wait only when the row was updated, so a holder
  -- that locked it without changing it would otherwise let an expired credential through.
  BEGIN
    SELECT c.hash, c.tenant_id, c.expires_at, c.revoked
      INTO STRICT held, target, held_expiry, held_revoked
      FROM oaf.credentials c
     WHERE c.kind = 'run'
       AND c.subject_id = p_run
       AND NOT c.revoked
       AND c.expires_at > clock_timestamp()
       FOR UPDATE;
  EXCEPTION
    WHEN no_data_found THEN
      RETURN NULL;
    WHEN too_many_rows THEN
      RAISE EXCEPTION 'renew_run_credential: more than one live credential for that run'
        USING ERRCODE = '55000';
  END;
  IF held_revoked OR held_expiry <= clock_timestamp() THEN
    RETURN NULL;
  END IF;
  UPDATE oaf.credentials c SET expires_at = GREATEST(c.expires_at, p_expires)
   WHERE c.hash = held
  RETURNING c.expires_at INTO renewed;
  UPDATE oaf.broker_tokens b SET expires_at = GREATEST(b.expires_at, renewed)
   WHERE b.tenant_id = target
     AND b.run_id = p_run
     AND NOT b.revoked
     AND b.expires_at > clock_timestamp();
  RETURN renewed;
END
$$"""

# A9, replaced in place: an unbound token now answers its row (``bound_source`` NULL) so the
# service can refuse it with its own code, and still never with the run credential's hash.
RESOLVE_BROKER_TOKEN = """CREATE OR REPLACE FUNCTION oaf.resolve_broker_token(p_hash text)
RETURNS TABLE (tenant_id uuid, run_id uuid, bound_source text, tenant_state text,
               run_credential_hash text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'resolve_broker_token: invalid argument' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT b.tenant_id, b.run_id, b.bound_source, l.state,
         CASE WHEN l.state = 'active' AND b.bound_source IS NOT NULL THEN c.hash END
    FROM oaf.broker_tokens b
    JOIN oaf.tenant_links l ON l.tenant_id = b.tenant_id
    LEFT JOIN oaf.credentials c
           ON c.tenant_id = b.tenant_id
          AND c.kind = 'run'
          AND c.subject_id = b.run_id
          AND NOT c.revoked
          AND (c.expires_at IS NULL OR c.expires_at > now())
   WHERE b.hash = p_hash
     AND NOT b.revoked
     AND b.expires_at > now()
     -- An unbound token answers only while its run credential is live: an ended run is the
     -- plain "no such token" answer, bound or not.
     AND (b.bound_source IS NOT NULL OR c.hash IS NOT NULL);
END
$$"""

STATEMENTS = (
    # What A13's two new statements read and write, column by column.
    "GRANT SELECT (tenant_id, kind, subject_id, revoked), UPDATE (revoked) "
    "ON oaf.credentials TO oaf_crossmint",
    "GRANT SELECT (tenant_id, run_id, revoked), UPDATE (revoked) "
    "ON oaf.broker_tokens TO oaf_crossmint",
    # A13, dropped and created again by its owner under the momentary grant, as 0023 did: the
    # owner's own EXECUTE was revoked, which refuses CREATE OR REPLACE. The grants are written
    # again exactly as 0023 wrote them: PUBLIC and the owner revoked, M9's function owner granted.
    "GRANT oaf_crossmint TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_crossmint",
    "SET ROLE oaf_crossmint",
    f"DROP FUNCTION {MINT_RUN}",
    MINT_RUN_CREDENTIAL,
    f"REVOKE EXECUTE ON FUNCTION {MINT_RUN} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {MINT_RUN} TO {M09_DEFINER}",
    f"REVOKE EXECUTE ON FUNCTION {MINT_RUN} FROM oaf_crossmint",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_crossmint",
    "REVOKE oaf_crossmint FROM oaf_owner",
    # A9, replaced by the migrate login that owns it; its grant (the API's login) is kept.
    RESOLVE_BROKER_TOKEN,
    # The renewal: owned by the migrate login, which owns both tables it writes. A74's owner is
    # the one grantee, and the owner's own EXECUTE is revoked, as 0022 did for A13, so no
    # inheriting member of the migrate login reaches it through ownership.
    RENEW_RUN_CREDENTIAL,
    f"REVOKE EXECUTE ON FUNCTION {RENEW_RUN} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {RENEW_RUN} TO {M09_DEFINER}",
    f"REVOKE EXECUTE ON FUNCTION {RENEW_RUN} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
