# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``file_link`` and bound ``job`` credentials: A93, A95, A98's ``oaf.current_file_link()`` and A105
(oaf-api#27, phase 2 Task 0g). M1 lands at phase 2 with ``0025_run_credentials`` (oaf-api#26); this
revision follows it and its pins are owed per revision.

Every definer is ``plpgsql`` with ``SET search_path = pg_catalog`` and ``EXECUTE`` revoked from
``PUBLIC``, each written out whole in one string so the coverage guard reads its body from here.

**A93** ``oaf.mint_file_link_credential`` is called by M18's ``oaf.redeem_file_link`` only, with the
link row's tenant, id, issuing ``credential_id``, file, method and expiry (Rulings T9, T14). It
refuses unless the issuing credential is live **and of that tenant**, copies the issuer's id, kind
and subject from M1's own row (the audit actor is never an argument), and mints a credential that
reaches one file and one method until the link's expiry at the latest. A ``PUT`` link mints once:
``credentials_one_put_per_link`` (the authority schema's baseline) makes a second insert fail, and
two concurrent redemptions cannot both pass a check neither has committed.

**A95** ``oaf.mint_bound_job_credential`` reads no module table. It asks the source module's own
binding definer -- ``oaf.oauth_flow_binding`` (A96, M5's, phase 3) or ``oaf.firing_binding`` (A97,
M11's, oaf-triggers) -- for the row's tenant, scope and whether the row was consumed, inserted or
reopened **in the current transaction**, and refuses otherwise. The credential lives at most 10
minutes and ``authorize`` admits it only for what ``bound_scope`` names.

**Why the two binding definers are in ``oaf``** (ruling on oaf-api#27). List A places them in their
modules' own schemas, and ADR 0010's lint refuses any other module's schema name in this file: a
module names only its own schema and ``oaf``. So they follow the shape list A already gives M11's
``oaf.firing_outcome`` and M18's ``oaf.redeem_file_link`` -- a module-owned ``oaf`` definer, written
and migrated by its own repository with grants on its own tables only, pinned here by signature.
Neither exists anywhere yet; the owners, grantee (the minting role) and phases are unchanged.

**A105** ``oaf.revoke_firing_credentials`` takes every credential row of one firing ``FOR UPDATE``
and revokes it. A transaction scoped by such a credential holds its row ``FOR SHARE`` from the
moment the scope is set (below), so the revocation waits for a start that is already committing.

**The scope-setting function.** The kernel's ``scope_transaction`` asks
``oaf.current_credential_kind()`` once, right after it sets the scope; that call is where M1 takes
the row ``FOR SHARE`` (M01 A95, m3-3). A ``STABLE`` function may not lock rows, and the function is
in every walled table's policy, so it stays ``STABLE`` and hands the one locking read to a
``VOLATILE`` helper, ``oaf.hold_firing_credential()``, for a bound ``webhook_firing`` credential
only. The helper re-reads the row under the lock: a revocation that committed while it waited
leaves no live row, and the kind comes back ``NULL``, so the scope is refused rather than read from
a snapshot taken before the wait. Every other credential costs one more column of the same row.

**Two definers not in list A**, each in the one shape that reaches only the caller's own row, as
``oaf.revoke_current_run_credential()`` is (oaf-api#290):

* ``oaf.current_job_binding()``: the ``job`` credential named by the scope -- its bound source kind
  (``NULL`` for a plain job), its scope, and whether it is live now. ``authorize`` needs it for step
  1, and ``oaf_app`` holds no privilege on ``oaf.credentials``. It answers a revoked or expired row
  too, with ``live`` false: a credential revoked between ``authorize``'s first read and this one
  must come back as "bound, dead" and be refused, never as "no binding", which would read as a
  plain job and reach every ``job_ok`` action (review round 1). ``bound_source_kind`` is written
  once at mint and never changed, so whether a credential is bound cannot flip between the reads.
* ``oaf.revoke_current_bound_job_credential()``: the OAuth credential's single use ("M1 revokes it
  when the token store completes, or at the callback's end", M01 A95). No argument, so it revokes
  the bound credential in scope or nothing.
"""

from alembic import op

from oaf_api.db.guard.manifest import LINK_AUDIT, LINK_LOOKUP, M11_DEFINER

revision = "0026_link_and_bound_job"
down_revision = "0025_run_credentials"
branch_labels = None
depends_on = None

# The live credential in scope: the hash and tenant set by scoped_transaction must both agree with
# one live row (the authority schema's rule, repeated in every lookup).
DEFINERS = (
    # A93. The bearer value is in the format of every oaf.credentials row (contracts C73): the
    # `oafl` prefix, the link row's tenant boundary id and 256 random bits.
    """CREATE FUNCTION oaf.mint_file_link_credential(p_tenant uuid, p_link uuid, p_issuer uuid,
    p_file uuid, p_method text, p_link_expires timestamptz)
RETURNS TABLE (credential text, credential_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  issuing record;
  bearer text;
  new_id uuid;
BEGIN
  IF p_tenant IS NULL OR p_link IS NULL OR p_issuer IS NULL OR p_file IS NULL
     OR p_method IS NULL OR p_method NOT IN ('GET', 'PUT') OR p_link_expires IS NULL THEN
    RAISE EXCEPTION 'mint_file_link_credential: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF p_link_expires <= now() THEN
    RAISE EXCEPTION 'mint_file_link_credential: the link has expired' USING ERRCODE = '42501';
  END IF;
  -- The issuer as M1's own row says it is: live, of the link row's tenant, and not itself a link.
  SELECT c.credential_id, c.kind, c.subject_id INTO issuing
    FROM oaf.credentials c
   WHERE c.credential_id = p_issuer
     AND c.tenant_id = p_tenant
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind <> 'file_link';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'mint_file_link_credential: no live issuing credential of that tenant'
      USING ERRCODE = '42501';
  END IF;
  bearer := 'oafl_ten_' || replace(p_tenant::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials AS c (hash, tenant_id, kind, subject_id, expires_at, file_id,
                                      method, issuer_credential_id, issuer_kind,
                                      issuer_subject_id, bound_source_kind, bound_source_id)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), p_tenant, 'file_link',
            issuing.subject_id, LEAST(p_link_expires, now() + interval '15 minutes'), p_file,
            p_method, issuing.credential_id, issuing.kind, issuing.subject_id, 'file_link',
            p_link)
    RETURNING c.credential_id INTO new_id;
  EXCEPTION WHEN unique_violation THEN
    -- A second redemption of a PUT link (credentials_one_put_per_link). No detail: it would name
    -- the link.
    RAISE EXCEPTION 'mint_file_link_credential: that upload link was already redeemed'
      USING ERRCODE = '23505';
  END;
  credential := bearer;
  credential_id := new_id;
  RETURN NEXT;
END
$$""",
    # A95. The binding definers answer for one row each; anything but exactly one row bound in
    # this transaction is refused, as is a scope with a missing handle.
    """CREATE FUNCTION oaf.mint_bound_job_credential(p_kind text, p_source uuid) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  bound jsonb;
  this_transaction boolean;
  bearer text;
BEGIN
  IF p_kind IS NULL OR p_source IS NULL OR p_kind NOT IN ('oauth_flow', 'webhook_firing') THEN
    RAISE EXCEPTION 'mint_bound_job_credential: invalid argument' USING ERRCODE = '22023';
  END IF;
  BEGIN
    IF p_kind = 'oauth_flow' THEN
      SELECT b.tenant_id,
             jsonb_build_object('client_secret_id', b.client_secret_id,
                                'connection_secret_id', b.connection_secret_id),
             b.this_transaction
        INTO STRICT target, bound, this_transaction
        FROM oaf.oauth_flow_binding(p_source) b;
    ELSE
      SELECT b.tenant_id, jsonb_build_object('trigger_id', b.trigger_id), b.this_transaction
        INTO STRICT target, bound, this_transaction
        FROM oaf.firing_binding(p_source) b;
    END IF;
  EXCEPTION WHEN no_data_found OR too_many_rows THEN
    RAISE EXCEPTION 'mint_bound_job_credential: no single source row' USING ERRCODE = '42501';
  END;
  IF target IS NULL OR NOT COALESCE(this_transaction, false) THEN
    RAISE EXCEPTION 'mint_bound_job_credential: the source row was not bound in this transaction'
      USING ERRCODE = '42501';
  END IF;
  IF jsonb_strip_nulls(bound) <> bound THEN
    RAISE EXCEPTION 'mint_bound_job_credential: the source row has no scope'
      USING ERRCODE = '42501';
  END IF;
  bearer := 'oafj_ten_' || replace(target::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at, bound_source_kind,
                                 bound_source_id, bound_scope)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), target, 'job',
            now() + interval '10 minutes', p_kind, p_source, bound);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_bound_job_credential: that credential already exists'
      USING ERRCODE = '23505';
  END;
  RETURN bearer;
END
$$""",
    # A98's second half: under a file_link credential, its link, file, method and issuing actor;
    # no row under any other credential.
    """CREATE FUNCTION oaf.current_file_link()
RETURNS TABLE (link_id uuid, file_id uuid, method text, issuer_kind text, issuer_subject_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT c.bound_source_id, c.file_id, c.method, c.issuer_kind, c.issuer_subject_id
      FROM oaf.credentials c
     WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
       AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
       AND NOT c.revoked
       AND (c.expires_at IS NULL OR c.expires_at > now())
       AND c.kind = 'file_link'
       AND c.bound_source_kind = 'file_link';
END
$$""",
    # A105. Locks first, in one order, then revokes: a scoped transaction holding one of these
    # rows FOR SHARE makes this wait until it commits or rolls back. Returns nothing.
    """CREATE FUNCTION oaf.revoke_firing_credentials(p_firing uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_firing IS NULL THEN
    RAISE EXCEPTION 'revoke_firing_credentials: invalid argument' USING ERRCODE = '22023';
  END IF;
  PERFORM 1
     FROM oaf.credentials c
    WHERE c.kind = 'job'
      AND c.bound_source_kind = 'webhook_firing'
      AND c.bound_source_id = p_firing
    ORDER BY c.hash
      FOR UPDATE;
  UPDATE oaf.credentials c SET revoked = true
   WHERE c.kind = 'job'
     AND c.bound_source_kind = 'webhook_firing'
     AND c.bound_source_id = p_firing
     AND NOT c.revoked;
END
$$""",
    # Not in list A: the job credential the scope names, for authorize's step 1. Live or not:
    # liveness is a column of the answer, so "no row" only ever means "not this job".
    """CREATE FUNCTION oaf.current_job_binding()
RETURNS TABLE (source_kind text, scope jsonb, live boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT c.bound_source_kind, c.bound_scope,
           (NOT c.revoked AND (c.expires_at IS NULL OR c.expires_at > now()))
      FROM oaf.credentials c
     WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
       AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
       AND c.kind = 'job';
END
$$""",
    # Not in list A: a bound job credential spends itself, and nothing else.
    """CREATE FUNCTION oaf.revoke_current_bound_job_credential() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE oaf.credentials c SET revoked = true
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'job'
     AND c.bound_source_kind IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'revoke_current_bound_job_credential: no live bound job credential'
      USING ERRCODE = '42501';
  END IF;
END
$$""",
    # The locking read the scope-setting function hands off (module docstring). Its only caller
    # is oaf.current_credential_kind(), whose owner it shares; nobody else is granted it.
    """CREATE FUNCTION oaf.hold_firing_credential() RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_kind text;
BEGIN
  SELECT c.kind INTO found_kind
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'job'
     AND c.bound_source_kind = 'webhook_firing'
     FOR SHARE;
  RETURN found_kind;
END
$$""",
    # Replaced in place (owner, grants and configuration kept): the authority schema's body, plus
    # the hand-off for a bound webhook_firing credential.
    """CREATE OR REPLACE FUNCTION oaf.current_credential_kind() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_kind text;
  found_source text;
BEGIN
  SELECT c.kind, c.bound_source_kind INTO found_kind, found_source
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now());
  IF found_kind = 'job' AND found_source = 'webhook_firing' THEN
    RETURN oaf.hold_firing_credential();
  END IF;
  RETURN found_kind;
END
$$""",
)

MINT_LINK = "oaf.mint_file_link_credential(uuid, uuid, uuid, uuid, text, timestamptz)"
MINT_BOUND = "oaf.mint_bound_job_credential(text, uuid)"
REVOKE_FIRING = "oaf.revoke_firing_credentials(uuid)"
CURRENT_LINK = "oaf.current_file_link()"
JOB_BINDING = "oaf.current_job_binding()"
SPEND = "oaf.revoke_current_bound_job_credential()"
HOLD = "oaf.hold_firing_credential()"
# The minting role owns every definer that creates or revokes a bearer row another module asks
# for; the readers and the self-revocation stay with the migrate login, which owns the table.
MINTED = (MINT_LINK, MINT_BOUND, REVOKE_FIRING)
SIGNATURES = (*MINTED, CURRENT_LINK, JOB_BINDING, SPEND, HOLD)

INDEXES = (
    # A105's lookup: every credential of one firing.
    "CREATE INDEX credentials_bound_job_idx ON oaf.credentials (bound_source_id) "
    "WHERE kind = 'job' AND bound_source_kind IS NOT NULL",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # The three callers' owners enter the schema their EXECUTE is in (oaf-api#186).
    f"GRANT USAGE ON SCHEMA oaf TO {LINK_LOOKUP}, {M11_DEFINER}, {LINK_AUDIT}",
    # A93: the owner of oaf.redeem_file_link only. A95 and A105: the owner of
    # oaf.enqueue_webhook_firing and oaf.firing_outcome (M11's function owner); M5's owner joins
    # A95 in phase 3. No application role is granted any of the three.
    f"GRANT EXECUTE ON FUNCTION {MINT_LINK} TO {LINK_LOOKUP}",
    f"GRANT EXECUTE ON FUNCTION {MINT_BOUND}, {REVOKE_FIRING} TO {M11_DEFINER}",
    # "Executable only by" those owners: the migrate login gives up the owner entry it holds
    # while it still owns them, so the ownership change below carries no owner entry across.
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM oaf_owner" for sig in MINTED),
    # A98: the API (M18's policies and definers run under its credential) and A104's owner.
    f"GRANT EXECUTE ON FUNCTION {CURRENT_LINK} TO oaf_app, {LINK_AUDIT}",
    f"GRANT EXECUTE ON FUNCTION {JOB_BINDING}, {SPEND} TO oaf_app",
    # A105 locks and revokes. The minting role could insert a credential and never change one;
    # this is the one column it may now write, and only A105's body writes it.
    "GRANT UPDATE (revoked) ON oaf.credentials TO oaf_minting",
)

# The momentary grant of `0002_authority_definers`, taken back at once.
OWNERS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_minting" for sig in MINTED),
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *INDEXES, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
