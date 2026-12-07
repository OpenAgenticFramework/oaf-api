# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Task 22's migration: the API-key and operator definers (oaf-api#16).

A94 ``oaf.rotate_api_key()``, A129 ``oaf.current_session_second_factor_at()``, A130
``oaf.revoke_api_key(uuid)``, A133 ``oaf.write_signup_policy(text, text[])``, the two-argument
``oaf.mint_api_key`` that replaces the baseline's one-argument form, and the two
``refresh_tokens`` columns a second factor is recorded in.

**A131, A132 and A142 are deliberately not here.** A131 checks a ``first_run`` setup token through
A135 and A132 consumes a ``recovery`` one through A32 ``oaf.consume_setup_token(text, text)``.
Neither function exists anywhere in the repository: M17's setup module has no package, no migration
chain and no tables, and oaf-api#18 owns A32 to A35. A142 belongs to the vault module's chain, so
A134 goes with it (oaf-api#226). Reasoning on oaf-api#16.

The schema names of those two modules are spelled out in neither this paragraph nor anywhere else
in this file on purpose: the data-access lint reads a module schema named in **prose** as a
cross-schema reference and refuses it, which is correct of it -- 0002 warns about the same thing for
role names.

``rotateCurrentApiKey`` (ruling R34): a no-human buyer's key rotates **itself**. The presenting key
comes from the caller's live credential and is never an argument, it must be ``self_rotating``, its
successor inherits the role, scope and rate limit, and the presenting key is revoked in the same
transaction. Expiry is ``least(now() + the original lifetime, now() + 1 year)`` (ruling R39).

**The numbering, because every obvious reading of it is wrong.** The issue asked for ``0003`` and
``manifest.py`` reserved ``0005`` — which is why ``0005`` is the hole in this directory. Neither is
available: ``0003`` was taken twice before either was written (``0003_add_membership`` and
``0003_owner_runs_operator_check``, a real parallel branch that merges at ``0004`` with a tuple
``down_revision``), and this branch's first attempt at ``0008`` collided with
``0008_egress_writer_grants``, which landed on ``main`` while the branch was open. The chain's
single head moved twice while this branch was open -- to ``0012_refresh_families`` and then to
``0014_no_delegation_walls`` -- so the parent here is ``0014`` and the manifest constant naming
this migration moves with the number rather than the parent.

**So this file is numbered 0013 and runs AFTER 0014, and that is deliberate.** The pull request
announced ``0013`` and *"whichever lands second moves its ``down_revision``"*; oaf-api#239 read that
announcement, correctly took ``0014`` for itself, and said so in its own docstring. It landed first,
so this is the one that re-parents. Renumbering to ``0015`` instead would put the ordinals back in
order and make **that merged file's prose wrong**, which is the worse trade: this chain is read with
``down_revision`` and the head is computed from the scripts, as several migrations here already say,
while a stale sentence in a merged file has nothing to correct it. The
guard resolves a pin as ``<module>/<revision>`` against the revision ids, so the pin and this file
must agree or ``oaf.rotate_api_key`` is created with its pin pointing at a revision that does not
exist — which surfaces as *"definer present before its migration has run"* and reads as a
sequencing bug in whatever landed last.

**Why the owner is ``oaf_minting`` and not ``oaf_crossmint``,** which would need fewer privileges
added. ``oaf_crossmint`` holds ``BYPASSRLS`` (measured in ``pg_roles``, not read off the manifest)
because ``oaf.mint_buyer_api_key`` writes a key row into *another* tenant at creation. Rotation
never crosses a tenant: the successor belongs to the presenting key's own tenant. ``oaf_minting``
has no ``BYPASSRLS``, so ``tenant_wall``'s ``USING`` **and** ``WITH CHECK`` apply to it on the read
and on the insert alike. Fewer privileges to add is not fewer privileges held.

**But the wall is defence in depth here, not the confinement** — corrected in review round 1, and
the earlier wording of this paragraph claimed otherwise. This body takes the presenting credential
with ``c.tenant_id = current_setting('app.tenant_id')`` and derives every later tenant value from
that one row, so a credential of tenant A presented under tenant B is refused before ``api_keys`` is
read at all. Granting ``BYPASSRLS`` to this owner does not make that case succeed, which is the
measurement: a mutation cannot break the check that is not doing the work. The wall still matters —
it is what would refuse if this body's predicate were ever wrong, and it is why the owner must stay
non-bypassing — but on A130, whose body a mutation sweep showed relies on the policy outright, the
claim is literally true and here it is not. ``tests/db/test_m01_keys_and_operator.py`` carries both
measurements.

The ``UPDATE`` is narrowed to ``revoked_at``, the one column revoking touches, following
``GRANT UPDATE (state, taken_at, attempts) ON oaf.jobs TO oaf_minting`` in the baseline.

The body is one plain string literal, not an f-string: the coverage guard reads a definer's
expected body by walking this file's string constants, and an f-string is invisible to it.
"""

from alembic import op

SCHEMA = "m01_identity"
MINTING = "oaf_minting"
OPERATOR_CHECK = "oaf_operator_check"
KEY_REVOKER = "oaf_key_revoker"
SETTINGS_WRITER = "oaf_auth_settings_writer"

revision = "0013_keys_and_operator"
down_revision = "0014_no_delegation_walls"
branch_labels = None
depends_on = None

OLD_MINT_KEY = "oaf.mint_api_key(text)"
NEW_MINT_KEY = "oaf.mint_api_key(text,timestamp with time zone)"

SIGNATURES = (
    "oaf.rotate_api_key()",
    "oaf.current_session_second_factor_at()",
    "oaf.revoke_api_key(uuid)",
    "oaf.write_signup_policy(text,text[])",
    NEW_MINT_KEY,
)

# A second factor is recorded on the refresh family, not on the access token: the access token is
# replaced every 15 minutes and the step-up has to survive that. oaf-auth copies both columns
# forward on every rotation (oaf-api#158's families), which is what makes "the family's newest
# unrevoked row" in A129 the right place to read it from.
#
# ``second_factor_method`` is not validated against a list, for the reason 0012 gives for
# ``auth_method``: the contract names no list, and constraining it here to the one method phase 1
# has would refuse whatever oaf-api#129 adds next without that ticket touching this column.
TABLES = (
    f"ALTER TABLE {SCHEMA}.refresh_tokens "
    "ADD COLUMN second_factor_at timestamptz, "
    "ADD COLUMN second_factor_method text",
)

DEFINERS = (
    # A94 (ruling R34). The successor inherits the name as well as the role, scope and rate limit:
    # the issue and the contract name the three but not the name, and a rotation is the same key
    # with a new secret, so carrying it forward is the reading that surprises nobody. Recorded as a
    # worker ruling on oaf-api#16.
    """CREATE FUNCTION oaf.rotate_api_key()
RETURNS TABLE (api_key_id uuid, credential text, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  key_tenant uuid;
  presenting uuid;
  key_name text;
  key_role text;
  key_scope jsonb;
  key_rate integer;
  lifetime interval;
  key_expiry timestamptz;
  new_id uuid;
  bearer text;
BEGIN
  SELECT c.tenant_id, c.credential_id INTO key_tenant, presenting
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'api_key';
  IF key_tenant IS NULL OR presenting IS NULL THEN
    RAISE EXCEPTION 'rotate_api_key: no live api_key credential of this transaction'
      USING ERRCODE = '42501';
  END IF;
  SELECT k.name, k.role, k.scope, k.rate_limit, k.expires_at - k.created_at
    INTO key_name, key_role, key_scope, key_rate, lifetime
    FROM m01_identity.api_keys k
   WHERE k.tenant_id = key_tenant
     AND k.id = presenting
     AND k.self_rotating
     AND k.revoked_at IS NULL
     FOR UPDATE;
  IF key_role IS NULL THEN
    RAISE EXCEPTION 'rotate_api_key: the presenting key does not rotate itself'
      USING ERRCODE = 'P0002';
  END IF;
  key_expiry := least(now() + lifetime, now() + interval '1 year');
  new_id := gen_random_uuid();
  bearer := 'oafk_ten_' || replace(key_tenant::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, credential_id, tenant_id, kind, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), new_id, key_tenant, 'api_key',
            key_expiry);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'rotate_api_key: that credential already exists' USING ERRCODE = '23505';
  END;
  INSERT INTO m01_identity.api_keys
    (tenant_id, id, name, role, scope, rate_limit, expires_at, self_rotating, rotated_from)
  VALUES (key_tenant, new_id, key_name, key_role, key_scope, key_rate, key_expiry, true,
          presenting);
  UPDATE m01_identity.api_keys SET revoked_at = now()
   WHERE tenant_id = key_tenant AND id = presenting;
  UPDATE oaf.credentials SET revoked = true
   WHERE credential_id = presenting
     AND tenant_id = key_tenant
     AND kind = 'api_key';
  api_key_id := new_id;
  credential := bearer;
  expires_at := key_expiry;
  RETURN NEXT;
END
$$""",
)

# A129. The second factor is the family's, so it survives the 15-minute access token that carries
# it. ``max`` rather than an ordering because the grant deliberately excludes ``issued_at``: a
# family has one row that is neither revoked nor superseded, so "newest unrevoked" is that row, and
# asking for a maximum over it needs no column the contract did not allow.
#
# NULL covers every refusal the caller must not be able to tell apart: not a session, not live, a
# restore session, not an operator, or an operator who has never presented a second factor. The
# recency comparison is the caller's and happens in SQL, so the window and the clock are both the
# database's.
A129 = """CREATE FUNCTION oaf.current_session_second_factor_at() RETURNS timestamptz
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  factor_at timestamptz;
BEGIN
  SELECT max(r.second_factor_at) INTO factor_at
    FROM oaf.credentials c
    JOIN m01_identity.operators o ON o.user_id = c.subject_id
    JOIN m01_identity.refresh_tokens r ON r.family_id = c.refresh_family_id
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'session'
     AND c.auth_method IS DISTINCT FROM 'restore'
     AND NOT r.revoked
     AND r.superseded_at IS NULL;
  RETURN factor_at;
END
$$"""

# A130. The key and its credential are revoked together, in one transaction, and the key is named
# by its own id: ``api_keys.id`` IS the credential's ``credential_id`` (0001_identity.py:187, and
# ``create_api_key`` inserts exactly what ``oaf.mint_api_key`` returned). Definer list A grants this
# owner ``SELECT (… credential_id …)`` on ``api_keys``, a column that does not exist and would be a
# second copy of the key this table already has; recorded on oaf-api#16 rather than added here.
#
# The owner is NOBYPASSRLS on purpose, so ``tenant_wall`` confines the UPDATE to the caller's own
# tenant. Another tenant's key is therefore not merely refused but invisible, which is what lets
# unknown, already-revoked and other-tenant all answer the route's one 404: ``false``, not an
# exception. ``auth.forbidden`` is a different outcome and is raised, because a caller who may not
# revoke at all should learn that rather than be told the key is missing.
A130 = """CREATE FUNCTION oaf.revoke_api_key(p_api_key uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  caller_kind text;
  caller_role text;
BEGIN
  IF p_api_key IS NULL THEN
    RAISE EXCEPTION 'revoke_api_key: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller_tenant := oaf.current_tenant();
  caller_kind := oaf.current_credential_kind();
  IF caller_tenant IS NULL OR caller_kind IS NULL
     OR caller_kind NOT IN ('session', 'api_key') THEN
    RAISE EXCEPTION 'revoke_api_key: no live session or api_key of this transaction'
      USING ERRCODE = '42501';
  END IF;
  IF caller_kind = 'session' THEN
    SELECT m.role INTO caller_role
      FROM oaf.memberships m
     WHERE m.user_id = oaf.current_subject()
       AND m.tenant_id = caller_tenant;
  ELSE
    SELECT k.role INTO caller_role
      FROM m01_identity.api_keys k
     WHERE k.tenant_id = caller_tenant
       AND k.id = oaf.current_credential_id()
       AND k.revoked_at IS NULL;
  END IF;
  IF caller_role IS NULL OR caller_role NOT IN ('admin', 'owner') THEN
    RAISE EXCEPTION 'revoke_api_key: admin or owner only' USING ERRCODE = '42501';
  END IF;
  UPDATE m01_identity.api_keys SET revoked_at = now()
   WHERE tenant_id = caller_tenant
     AND id = p_api_key
     AND revoked_at IS NULL;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  UPDATE oaf.credentials SET revoked = true
   WHERE credential_id = p_api_key
     AND tenant_id = caller_tenant
     AND kind = 'api_key';
  RETURN true;
END
$$"""

# A133. The installation's sign-up policy, operator only.
#
# **Open sign-up with no domains is a legitimate state and is NOT refused.** The contract's phase 1
# suite sets exactly that in four tests that pass today (``set_sign_up_policy("open")``), so a
# "needs at least one domain" rule would contradict the suite it is supposed to satisfy. What is
# refused is a NULL or unknown mode, a NULL array, and a NULL or blank member inside it — a domain
# list containing an empty string would match nothing and read as a configured restriction.
A133 = """CREATE FUNCTION oaf.write_signup_policy(p_mode text, p_domains text[]) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT oaf.current_credential_is_operator() THEN
    RAISE EXCEPTION 'write_signup_policy: operator only' USING ERRCODE = '42501';
  END IF;
  IF p_mode IS NULL OR p_mode NOT IN ('invite_only', 'open') OR p_domains IS NULL
     OR EXISTS (SELECT 1 FROM unnest(p_domains) d WHERE d IS NULL OR btrim(d) = '') THEN
    RAISE EXCEPTION 'write_signup_policy: invalid argument' USING ERRCODE = '22023';
  END IF;
  UPDATE m01_identity.installation_auth_settings
     SET signup_mode = p_mode,
         signup_email_domains = p_domains
   WHERE id;
END
$$"""

# ``oaf.mint_api_key``, replacing the baseline's one-argument form in place.
#
# **The old form hardcoded ``now() + interval '90 days'`` as the credential's expiry** and ignored
# what the caller asked for, so a key created to last an hour kept a credential that resolved for
# ninety days. The row said one thing and the credential another, and the credential is the half
# that admits a request. The replacement takes the expiry, refuses NULL and anything outside
# ``(now, now + 1 year]``, and the route writes the same value to ``api_keys`` — where 0001's
# ``CHECK (expires_at <= created_at + interval '1 year')`` holds the same ceiling from the other
# side. This is the 90-day cap this task was asked to lift to a year.
MINT_KEY = """CREATE FUNCTION oaf.mint_api_key(p_hash text, p_expires_at timestamptz) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  caller_subject uuid;
  new_id uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_expires_at IS NULL
     OR p_expires_at <= now() OR p_expires_at > now() + interval '1 year' THEN
    RAISE EXCEPTION 'mint_api_key: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id, c.subject_id INTO caller_tenant, caller_subject
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'session';
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'mint_api_key: no live session for the current tenant' USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at)
    VALUES (p_hash, caller_tenant, 'api_key', caller_subject, p_expires_at)
    RETURNING credential_id INTO new_id;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_api_key: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN new_id;
END
$$"""

# **The EXECUTE grants sit INSIDE each ``SET ROLE`` block, before ``RESET ROLE``.** A
# ``REVOKE ... FROM PUBLIC`` issued by a login that does not own the function is not an error in
# Postgres -- it emits a warning and revokes nothing -- so doing it after ``RESET ROLE`` leaves
# ``EXECUTE`` with PUBLIC and the migration still succeeds. The guard then reports every role in the
# roster as an unpinned grantee of the new definer, because they all hold it through PUBLIC: 162
# errors whose text names the roles rather than the cause. 0012 has the ordering right; measured
# here the other way round first.
# ``oaf_minting``: A94 and the replaced minting definer. Ruled on oaf-api#16 (coordinator, option
# A). oaf_minting held no privilege of any kind on m01_identity.api_keys: every grant it has is on
# oaf.*, and only oaf_app holds DML here. The UPDATE is a column grant because revoking touches
# revoked_at and nothing else.
AS_MINTING = (
    f"GRANT SELECT, INSERT ON {SCHEMA}.api_keys TO {MINTING}",
    f"GRANT UPDATE (revoked_at) ON {SCHEMA}.api_keys TO {MINTING}",
    # A94 revokes the presenting key's CREDENTIAL as well as its row, so it needs the one column
    # that says so -- the same narrow grant A130's owner holds, and for the same reason: the row
    # and the credential must agree about whether the key is live, and the credential is the half
    # that admits a request. Found by review round 1: without it the rotated-away key kept
    # authenticating until its original expiry, which is the defect this ticket exists to fix
    # (oaf.mint_api_key's hardcoded 90 days) arriving a second time in the same migration.
    f"GRANT UPDATE (revoked) ON oaf.credentials TO {MINTING}",
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    DEFINERS[0],
    f"DROP FUNCTION {OLD_MINT_KEY}",
    MINT_KEY,
    "REVOKE EXECUTE ON FUNCTION oaf.rotate_api_key() FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {NEW_MINT_KEY} FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.rotate_api_key() TO oaf_app",
    f"GRANT EXECUTE ON FUNCTION {NEW_MINT_KEY} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)

# ``oaf_operator_check``: A129 beside A46, which it already owns. It holds USAGE on both schemas
# and SELECT on oaf.credentials and m01_identity.operators from 0002; the refresh-token columns are
# the only thing it gains, and the grant is by column so it cannot read a token hash.
AS_OPERATOR_CHECK = (
    f"GRANT SELECT (family_id, second_factor_at, revoked, superseded_at) "
    f"ON {SCHEMA}.refresh_tokens TO {OPERATOR_CHECK}",
    f"GRANT {OPERATOR_CHECK} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {OPERATOR_CHECK}",
    f"SET ROLE {OPERATOR_CHECK}",
    A129,
    "REVOKE EXECUTE ON FUNCTION oaf.current_session_second_factor_at() FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.current_session_second_factor_at() TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {OPERATOR_CHECK}",
    f"REVOKE {OPERATOR_CHECK} FROM oaf_owner",
)

# ``oaf_key_revoker``: A130 alone. Every grant is column-limited, and it gets no privilege on any
# table it does not read: no users, no refresh tokens, no outbox.
AS_KEY_REVOKER = (
    # USAGE on the authority schema and EXECUTE on its four readers are granted by
    # oaf/0012_key_revoker_grants, in the chain that creates them. Only this module's own schema
    # and tables are granted here.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {KEY_REVOKER}",
    f"GRANT SELECT (credential_id, tenant_id, kind, revoked) ON oaf.credentials TO {KEY_REVOKER}",
    f"GRANT UPDATE (revoked) ON oaf.credentials TO {KEY_REVOKER}",
    f"GRANT SELECT (id, tenant_id, role, revoked_at) ON {SCHEMA}.api_keys TO {KEY_REVOKER}",
    f"GRANT UPDATE (revoked_at) ON {SCHEMA}.api_keys TO {KEY_REVOKER}",
    f"GRANT SELECT (user_id, tenant_id, role) ON oaf.memberships TO {KEY_REVOKER}",
    f"GRANT {KEY_REVOKER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {KEY_REVOKER}",
    f"SET ROLE {KEY_REVOKER}",
    A130,
    "REVOKE EXECUTE ON FUNCTION oaf.revoke_api_key(uuid) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.revoke_api_key(uuid) TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {KEY_REVOKER}",
    f"REVOKE {KEY_REVOKER} FROM oaf_owner",
)

# ``oaf_auth_settings_writer``: A133. A134's EXECUTE on A142 is not here — A142 does not exist and
# is oaf-api#226's, with A134.
AS_SETTINGS_WRITER = (
    # As above: USAGE on the authority schema is oaf/0012's. A46's EXECUTE is granted here, below,
    # because M1's chain is the one that creates A46.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {SETTINGS_WRITER}",
    f"GRANT SELECT (id, sign_in_providers) "
    f"ON {SCHEMA}.installation_auth_settings TO {SETTINGS_WRITER}",
    f"GRANT UPDATE (signup_mode, signup_email_domains, sign_in_providers) "
    f"ON {SCHEMA}.installation_auth_settings TO {SETTINGS_WRITER}",
    # A46 is owned by oaf_operator_check, so only it can grant EXECUTE on it: issued as the
    # migration login this is a warning and a no-op, and A133 would fail at call time instead. Same
    # shape as 0007 and 0006, which grant the same function to their own roles this way.
    f"GRANT {OPERATOR_CHECK} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {OPERATOR_CHECK}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_credential_is_operator() TO {SETTINGS_WRITER}",
    "RESET ROLE",
    f"REVOKE {OPERATOR_CHECK} FROM oaf_owner",
    f"GRANT {SETTINGS_WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {SETTINGS_WRITER}",
    f"SET ROLE {SETTINGS_WRITER}",
    A133,
    "REVOKE EXECUTE ON FUNCTION oaf.write_signup_policy(text,text[]) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.write_signup_policy(text,text[]) TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {SETTINGS_WRITER}",
    f"REVOKE {SETTINGS_WRITER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        *TABLES,
        *AS_MINTING,
        *AS_OPERATOR_CHECK,
        *AS_KEY_REVOKER,
        *AS_SETTINGS_WRITER,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
