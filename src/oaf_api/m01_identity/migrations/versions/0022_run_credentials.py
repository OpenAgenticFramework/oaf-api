# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Run credentials and broker tokens: A13, A9 and the three broker-token definers (oaf-api#290).

The thin slice's M1 half. Every definer here is ``plpgsql`` with ``SET search_path = pg_catalog``
and ``EXECUTE`` revoked from ``PUBLIC``, and each is written out whole in one string so the
coverage guard reads its expected body from this file. None takes a tenant from an argument: the
tenant comes from the caller's live credential, or -- for A13, whose caller holds no credential of
its own -- from the run scope this module recorded for that run earlier.

**Why these are phase 1 pins** (coordinator ruling on oaf-api#290, 2026-11-09). All five were
pinned phase 2, and the guard reports any phase-2 definer that is present at phase 1, so landing
them under those pins would fail the guard job. Raising ``CURRENT_PHASE`` was refused -- it would
make ``bootstrap`` create every phase-2 role -- so the five were re-pinned to phase 1 instead,
each granted to the role whose process actually calls it in the slice's run path:

* ``oaf.resolve_broker_token``, ``oaf.issue_broker_token``, ``oaf.bind_broker_token`` and
  ``oaf.revoke_broker_tokens`` are the database half of four M1 operations that oaf-api serves.
  Their pinned grantee was the event worker's login; the processes that call them are the API and
  the internal listener beside it, both of which connect as the API's login, so that is the
  grantee. ``oaf-orchestrator`` and ``oaf-runner`` reach these through the internal listener
  (ADR 0020) and never touch this schema themselves.
* A13 ``oaf.mint_run_credential`` keeps its pinned grantee: A12's owner, which is M9's function
  owner. Nothing in **this** process calls it -- minting is deferred with the rest of P2-0 -- and
  its only caller is ever a definer, so granting it to any application role would break the
  invariant ``test_mint_run_credential_not_executable_by_application_roles`` exists to hold. That
  role is created by ``bootstrap`` from this phase on, with no login and no privilege beyond
  ``USAGE`` on this schema and ``EXECUTE`` on this one function.

``oaf.revoke_current_run_credential`` is the sixth, and it is **not in contracts list A**: the M1
operation ``revoke_run_credential`` is in the slice, the API's login holds no privilege on
``oaf.credentials``, and no listed definer revokes a run credential. It is written in the one shape
that cannot reach anything else -- no arguments at all, so it revokes the credential in scope or
nothing -- and the pull request asks for it to be added to list A or renamed.

**Who reads what, and why A9 answers only about the authority schema.** ``m01_identity.run_scopes``
is ``FORCE`` row-level security, which binds the migrate login too, and that login does not bypass
it. A9's caller is the broker, which presents no credential, so a body of A9's owner reading
``run_scopes`` would see no rows and quietly answer a grant with no version and no providers. So A9
answers from ``oaf`` alone -- the token, its binding, its tenant's state and the run's live
credential hash -- and the service then reads the scope itself, behind the wall, in a transaction
scoped to the credential A9 returned. Two independent resolutions, as everywhere else: the second
read answers only if that run credential really is live for that tenant.

A13 does read ``run_scopes``, behind the wall, which is why ``oaf_minting`` gets ``SELECT`` on it
here. Its owner does not bypass row-level security either, so A13 answers only for a run of the
tenant whose credential is in scope -- and it refuses a run this module recorded no scope for,
which is what keeps the tenant out of its argument list.
"""

from alembic import op

from oaf_api.db.guard.manifest import M09_DEFINER

SCHEMA = "m01_identity"

revision = "0022_run_credentials"
down_revision = "0021_login_method_issuer"
branch_labels = None
depends_on = None

DEFINERS = (
    # A13: the run's own bearer credential. The tenant is never an argument -- it comes from the
    # run scope this module recorded before the run was enqueued, read behind the tenant wall, so
    # a caller can mint only into the tenant whose credential is already in scope. The value is
    # built in the bearer format of every oaf.credentials row (contracts C73): the `oafr` prefix,
    # the row's own tenant boundary id, and 256 random bits, so the resolver admits it and an
    # edited tenant part changes the hash and names no row.
    """CREATE FUNCTION oaf.mint_run_credential(p_run uuid, p_expires timestamptz) RETURNS text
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
  SELECT r.tenant_id INTO target
    FROM m01_identity.run_scopes r
   WHERE r.tenant_id = (SELECT oaf.current_tenant())
     AND r.run_id = p_run;
  IF target IS NULL THEN
    RAISE EXCEPTION 'mint_run_credential: no recorded scope for that run of this tenant'
      USING ERRCODE = '42501';
  END IF;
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
$$""",
    # A9: the broker's lookup. No credential is presented, so nothing here is derived from one --
    # the token's hash is the whole key. The run credential's hash is a bearer value, so every
    # guard that can be decided here is decided before it is returned, not after: an unbound token
    # answers no row at all (the same answer as an unknown one, so it is no oracle), and the hash
    # is NULL unless the workspace is active and the run's credential is live -- which is what
    # "ended run" is at this layer. `tenant_state` is still returned for a bound token because the
    # contract answers a suspended or deleted workspace with its own code. The one guard left to
    # the service is the source: it is what the network says the caller is, which no SQL caller
    # can prove, and the pinned signature (list A) carries no argument for it.
    """CREATE FUNCTION oaf.resolve_broker_token(p_hash text)
RETURNS TABLE (tenant_id uuid, run_id uuid, bound_source text, tenant_state text,
               run_credential_hash text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'resolve_broker_token: invalid argument' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT b.tenant_id, b.run_id, b.bound_source, l.state,
         CASE WHEN l.state = 'active' THEN c.hash END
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
     AND b.bound_source IS NOT NULL;
END
$$""",
    # The broker token of the caller's own run (ADR 0019 rule 2: unusable until bound, so nothing
    # is bound here). The run is not taken on trust: the credential in scope must be the live `run`
    # credential whose subject is that run. The token never outlives the run credential that issued
    # it. The unique violation covers the partial index that keeps one live token per run as well
    # as the hash's own key, and neither detail is re-raised: a hash is a bearer value.
    """CREATE FUNCTION oaf.issue_broker_token(p_hash text, p_run uuid) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  run_expiry timestamptz;
  token_expiry timestamptz;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_run IS NULL THEN
    RAISE EXCEPTION 'issue_broker_token: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id, c.expires_at INTO caller_tenant, run_expiry
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'run'
     AND c.subject_id = p_run;
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'issue_broker_token: not this run''s own credential' USING ERRCODE = '42501';
  END IF;
  token_expiry := COALESCE(run_expiry, now() + interval '24 hours');
  BEGIN
    INSERT INTO oaf.broker_tokens (hash, tenant_id, run_id, expires_at)
    VALUES (p_hash, caller_tenant, p_run, token_expiry);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'issue_broker_token: that run already has a live broker token'
      USING ERRCODE = '42501';
  END;
  RETURN token_expiry;
END
$$""",
    # The box address or runner id, once (ADR 0019 rule 2). The live token is locked before it is
    # read, so two bindings of one run cannot each see it unbound; and "already bound" is raised
    # under its own SQLSTATE, because the service answers it with a different code from "there is
    # no token for that run" and a single refusal would collapse the two. The UPDATE restates
    # every condition the SELECT checked rather than relying on the lock, and raises when it
    # matches nothing: a write that silently bound no row is the failure mode worth being loud
    # about, since the caller would go on believing the box is bound.
    """CREATE FUNCTION oaf.bind_broker_token(p_run uuid, p_source text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  already boolean;
BEGIN
  IF p_run IS NULL OR p_source IS NULL
     OR length(p_source) = 0 OR length(p_source) > 200 THEN
    RAISE EXCEPTION 'bind_broker_token: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'run'
     AND c.subject_id = p_run;
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'bind_broker_token: not this run''s own credential' USING ERRCODE = '42501';
  END IF;
  SELECT b.bound_source IS NOT NULL INTO already
    FROM oaf.broker_tokens b
   WHERE b.tenant_id = caller_tenant
     AND b.run_id = p_run
     AND NOT b.revoked
     AND b.expires_at > now()
   FOR UPDATE;
  IF already IS NULL THEN
    RAISE EXCEPTION 'bind_broker_token: no live broker token for that run' USING ERRCODE = '42501';
  END IF;
  IF already THEN
    RAISE EXCEPTION 'bind_broker_token: that run''s broker token is already bound'
      USING ERRCODE = '55000';
  END IF;
  UPDATE oaf.broker_tokens b SET bound_source = p_source
   WHERE b.tenant_id = caller_tenant
     AND b.run_id = p_run
     AND NOT b.revoked
     AND b.expires_at > now()
     AND b.bound_source IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'bind_broker_token: the locked token did not take the binding'
      USING ERRCODE = '42501';
  END IF;
END
$$""",
    # At run end: every broker token of the caller's own run, at once. Returns how many it revoked,
    # so a second call is a no-op the service can tell from the first.
    """CREATE FUNCTION oaf.revoke_broker_tokens(p_run uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  revoked_count integer;
BEGIN
  IF p_run IS NULL THEN
    RAISE EXCEPTION 'revoke_broker_tokens: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'run'
     AND c.subject_id = p_run;
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'revoke_broker_tokens: not this run''s own credential' USING ERRCODE = '42501';
  END IF;
  UPDATE oaf.broker_tokens b SET revoked = true
   WHERE b.tenant_id = caller_tenant AND b.run_id = p_run AND NOT b.revoked;
  GET DIAGNOSTICS revoked_count = ROW_COUNT;
  RETURN revoked_count;
END
$$""",
    # The run's own credential, revoked at run end. No argument at all: it reaches the credential
    # in scope or nothing, so it can never revoke another run's, another tenant's, or a session.
    """CREATE FUNCTION oaf.revoke_current_run_credential() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE oaf.credentials c SET revoked = true
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'run';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'revoke_current_run_credential: no live run credential'
      USING ERRCODE = '42501';
  END IF;
END
$$""",
)

MINT_RUN = "oaf.mint_run_credential(uuid, timestamptz)"
ISSUE_BROKER = "oaf.issue_broker_token(text, uuid)"
# The two the minting role owns: every definer that creates a bearer row is its, so no other owner
# has to be trusted with the whole authority schema.
MINTED = (MINT_RUN, ISSUE_BROKER)
SIGNATURES = (
    MINT_RUN,
    "oaf.resolve_broker_token(text)",
    ISSUE_BROKER,
    "oaf.bind_broker_token(uuid, text)",
    "oaf.revoke_broker_tokens(uuid)",
    "oaf.revoke_current_run_credential()",
)

GRANTS = (
    # The default privileges already withhold EXECUTE from PUBLIC; said again for each definer.
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # A13's only caller is ever A12's body, so its owner is the only grantee, and it needs the
    # schema to enter before the grant means anything (oaf-api#186).
    f"GRANT USAGE ON SCHEMA oaf TO {M09_DEFINER}",
    f"GRANT EXECUTE ON FUNCTION {MINT_RUN} TO {M09_DEFINER}",
    # "Executable only by A12's owner" (oaf-api#290) means the owner of A13 may not call it either:
    # an owner holds EXECUTE on its own function until it revokes it, and every inheriting member
    # of the owner role -- the operator's login among them -- would reach it through that. Revoked
    # here, while the migrate login still owns the function, so the ownership change below carries
    # an ACL with no owner entry to the minting role.
    f"REVOKE EXECUTE ON FUNCTION {MINT_RUN} FROM oaf_owner",
    # The four operations oaf-api serves, and the run credential's own revocation: the API's login.
    "GRANT EXECUTE ON FUNCTION oaf.resolve_broker_token(text), "
    "oaf.issue_broker_token(text, uuid), oaf.bind_broker_token(uuid, text), "
    "oaf.revoke_broker_tokens(uuid), oaf.revoke_current_run_credential() TO oaf_app",
    # A13 reads the run scope behind the tenant wall, and its owner neither holds this table nor
    # bypasses row-level security. EXECUTE on the two functions that wall calls is already the
    # minting role's, from `0013_key_revoker_grants` of the authority chain.
    f"GRANT SELECT ON {SCHEMA}.run_scopes TO oaf_minting",
)

# Hand the two minting definers to the minting role: the momentary grant of
# `0002_authority_definers`, taken back at once. The other four stay with the migrate login, which
# owns the authority tables they read and write.
OWNERS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_minting" for sig in MINTED),
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
