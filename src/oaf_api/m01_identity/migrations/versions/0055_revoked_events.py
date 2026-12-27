# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Revoking a session, a delegation or a tenant's credentials writes its event (oaf-api#20).

The admission cache drops a tenant's admissions when it reads an ``identity.*.revoked`` row, and
these revocations wrote none. The six definers that revoke them now write it themselves, in the
revoking statement's transaction, so no caller can revoke and forget the event:

* ``identity.session.revoked`` ``{user_id, scope}`` (M01 section 4): A11, A127 and A128, one row
  per tenant a session ended in. A11's scope is ``password_reset`` when a password reset token of
  that user was used in this same transaction, else ``everywhere``. A127 and A128 end one sign-in,
  ``logout``;
* ``identity.delegation.revoked`` ``{acting_tenant_id}``: A42, and A8 and A44 for the delegations
  the deleted tenant held into others. **The row's tenant is the one the delegation reaches**, the
  buyer, whoever revoked it: that is the tenant the cached admission is keyed by;
* ``identity.tenant_credentials.revoked`` ``{}``: A8 and A44, in the deleted tenant.

A call that revokes nothing writes nothing.

**No role gains reach.** The rows cross the tenant wall (``oaf_auth`` has no tenant at all, and a
publisher's row lands in its buyer's), so one new definer writes them:
``m01_identity.write_revoked_event``, owned by the role that already writes the membership events
across the wall, with no new grant to it. Only ``oaf_owner`` may execute it, which owns the six
definers and the outbox, so an application role can cause a row only by revoking something it could
already revoke. No signature, result or grant of the six changes.

The actor of a session row is the user whose sessions ended. The others name the tenant that
revoked, as ``system``: a buyer's outbox does not carry a publisher's member id.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0055_revoked_events"
down_revision = "0054_narrow_bypass_reads"
branch_labels = None
depends_on = None

SCHEMA = "m01_identity"
# Built, not written: see 0001's module docstring.
EVENTS = SCHEMA + "_membership_events"
WRITE_EVENT = f"{SCHEMA}.write_revoked_event(uuid, text, jsonb, jsonb)"

WRITE_REVOKED_EVENT = """CREATE FUNCTION m01_identity.write_revoked_event(
  p_tenant uuid, p_type text, p_actor jsonb, p_payload jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR p_actor IS NULL OR p_payload IS NULL OR p_type IS NULL
     OR p_type NOT IN ('identity.session.revoked', 'identity.delegation.revoked',
                       'identity.tenant_credentials.revoked') THEN
    RAISE EXCEPTION 'write_revoked_event: invalid argument' USING ERRCODE = '22023';
  END IF;
  INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload)
  VALUES (p_tenant, p_type, p_actor, p_payload);
END
$$"""

# A11, 0002's body with the event.
REVOKE_ALL_SESSIONS = """CREATE OR REPLACE FUNCTION oaf.revoke_all_sessions(p_user uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  revoked_count integer := 0;
  user_ref text;
  ended_by text;
  ended record;
BEGIN
  IF p_user IS NULL THEN
    RAISE EXCEPTION 'revoke_all_sessions: invalid argument' USING ERRCODE = '22023';
  END IF;
  user_ref := 'usr_' || replace(p_user::text, '-', '');
  -- Read from the reset itself, not told by the caller: its token is spent in this transaction.
  ended_by := CASE WHEN EXISTS (
                SELECT 1 FROM m01_identity.email_tokens t
                 WHERE t.user_id = p_user AND t.purpose = 'password_reset' AND t.used_at = now())
              THEN 'password_reset' ELSE 'everywhere' END;
  FOR ended IN
    WITH gone AS (
      UPDATE oaf.credentials c SET revoked = true
       WHERE c.kind = 'session' AND c.subject_id = p_user AND NOT c.revoked
      RETURNING c.tenant_id)
    SELECT g.tenant_id, count(*)::integer AS sessions FROM gone g
     GROUP BY g.tenant_id ORDER BY g.tenant_id
  LOOP
    revoked_count := revoked_count + ended.sessions;
    PERFORM m01_identity.write_revoked_event(
      ended.tenant_id, 'identity.session.revoked',
      jsonb_build_object('kind', 'user', 'id', user_ref),
      jsonb_build_object('user_id', user_ref, 'scope', ended_by));
  END LOOP;
  RETURN revoked_count;
END
$$"""

# A127, 0012's body with the event.
REVOKE_SESSION_FAMILY = """CREATE OR REPLACE FUNCTION oaf.revoke_session_family(p_family uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  revoked_count integer := 0;
  user_ref text;
  ended record;
BEGIN
  IF p_family IS NULL THEN
    RAISE EXCEPTION 'revoke_session_family: invalid argument' USING ERRCODE = '22023';
  END IF;
  FOR ended IN
    WITH gone AS (
      UPDATE oaf.credentials c SET revoked = true
       WHERE c.kind = 'session' AND c.refresh_family_id = p_family AND NOT c.revoked
      RETURNING c.tenant_id, c.subject_id)
    SELECT g.tenant_id, g.subject_id, count(*)::integer AS sessions FROM gone g
     GROUP BY g.tenant_id, g.subject_id ORDER BY g.tenant_id, g.subject_id
  LOOP
    revoked_count := revoked_count + ended.sessions;
    user_ref := 'usr_' || replace(ended.subject_id::text, '-', '');
    PERFORM m01_identity.write_revoked_event(
      ended.tenant_id, 'identity.session.revoked',
      jsonb_build_object('kind', 'user', 'id', user_ref),
      jsonb_build_object('user_id', user_ref, 'scope', 'logout'));
  END LOOP;
  RETURN revoked_count;
END
$$"""

# A128, 0012's body with the event. It still answers true for a session already revoked, and
# writes the event only when this call is what revoked it.
REVOKE_SESSION = """CREATE OR REPLACE FUNCTION oaf.revoke_session(p_hash text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  user_ref text;
  ended record;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'revoke_session: invalid argument' USING ERRCODE = '22023';
  END IF;
  UPDATE oaf.credentials c SET revoked = true
   WHERE c.hash = p_hash AND c.kind = 'session' AND NOT c.revoked
  RETURNING c.tenant_id, c.subject_id INTO ended;
  IF FOUND THEN
    user_ref := 'usr_' || replace(ended.subject_id::text, '-', '');
    PERFORM m01_identity.write_revoked_event(
      ended.tenant_id, 'identity.session.revoked',
      jsonb_build_object('kind', 'user', 'id', user_ref),
      jsonb_build_object('user_id', user_ref, 'scope', 'logout'));
    RETURN true;
  END IF;
  RETURN EXISTS (SELECT 1 FROM oaf.credentials c WHERE c.hash = p_hash AND c.kind = 'session');
END
$$"""

# A42, 0002's body with the event.
REVOKE_DELEGATIONS = """CREATE OR REPLACE FUNCTION oaf.revoke_delegations(
  p_installation uuid, p_grant uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  revoked_count integer := 0;
  ended record;
BEGIN
  IF (p_installation IS NULL) = (p_grant IS NULL) THEN
    RAISE EXCEPTION 'revoke_delegations: exactly one of installation and grant'
      USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'revoke_delegations: no member credential' USING ERRCODE = '42501';
  END IF;
  IF p_installation IS NOT NULL THEN
    PERFORM 1 FROM oaf.installations i
      WHERE i.installation_id = p_installation
        AND caller_tenant IN (i.tenant_id, i.publisher_tenant_id);
  ELSE
    PERFORM 1 FROM oaf.support_grant_links g
      WHERE g.grant_id = p_grant AND caller_tenant IN (g.buyer_id, g.publisher_id);
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'revoke_delegations: not a party to it' USING ERRCODE = '42501';
  END IF;
  FOR ended IN
    WITH gone AS (
      UPDATE oaf.credentials c SET revoked = true
       WHERE c.kind = 'delegation' AND NOT c.revoked
         AND c.hash IN (SELECT g.credential_hash FROM oaf.credential_grants g
                         WHERE g.installation_id = p_installation OR g.support_grant_id = p_grant)
      RETURNING c.tenant_id, c.acting_tenant_id)
    SELECT g.tenant_id, g.acting_tenant_id, count(*)::integer AS delegations FROM gone g
     GROUP BY g.tenant_id, g.acting_tenant_id ORDER BY g.tenant_id, g.acting_tenant_id
  LOOP
    revoked_count := revoked_count + ended.delegations;
    PERFORM m01_identity.write_revoked_event(
      ended.tenant_id, 'identity.delegation.revoked',
      jsonb_build_object('kind', 'system',
                         'id', 'ten_' || replace(caller_tenant::text, '-', '')),
      jsonb_build_object('acting_tenant_id',
                         'ten_' || replace(ended.acting_tenant_id::text, '-', '')));
  END LOOP;
  RETURN revoked_count;
END
$$"""


# A8, 0002's body with the events: one in the deleted tenant, and one in each tenant it held a
# delegation into.
REVOKE_TENANT_CREDENTIALS = """CREATE OR REPLACE FUNCTION oaf.revoke_tenant_credentials()
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  revoker jsonb;
  ended record;
BEGIN
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'session';
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'revoke_tenant_credentials: no session for the current tenant'
      USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM oaf.tenant_links l WHERE l.tenant_id = caller_tenant AND l.state = 'deleted';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'revoke_tenant_credentials: the tenant is not being deleted'
      USING ERRCODE = '42501';
  END IF;
  revoker := jsonb_build_object('kind', 'system',
                                'id', 'ten_' || replace(caller_tenant::text, '-', ''));
  FOR ended IN
    WITH gone AS (
      UPDATE oaf.credentials c SET revoked = true
       WHERE (c.tenant_id = caller_tenant OR c.acting_tenant_id = caller_tenant) AND NOT c.revoked
      RETURNING c.tenant_id)
    SELECT DISTINCT g.tenant_id FROM gone g ORDER BY g.tenant_id
  LOOP
    IF ended.tenant_id = caller_tenant THEN
      PERFORM m01_identity.write_revoked_event(
        ended.tenant_id, 'identity.tenant_credentials.revoked', revoker, '{}'::jsonb);
    ELSE
      PERFORM m01_identity.write_revoked_event(
        ended.tenant_id, 'identity.delegation.revoked', revoker,
        jsonb_build_object('acting_tenant_id', 'ten_' || replace(caller_tenant::text, '-', '')));
    END IF;
  END LOOP;
  UPDATE oaf.jobs SET state = 'cancelled'
   WHERE tenant_id = caller_tenant AND state IN ('queued', 'taken');
END
$$"""

# A44, 0002's body with the same events. The revoker is the publisher deleting its buyer.
REVOKE_TENANT_CREDENTIALS_FOR = """CREATE OR REPLACE FUNCTION oaf.revoke_tenant_credentials_for(
  p_lifecycle uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  revoker jsonb;
  ended record;
BEGIN
  SELECT l.target_tenant_id INTO target
    FROM oaf.lifecycle_ops l
   WHERE l.id = p_lifecycle
     AND l.op = 'delete'
     AND l.txid = pg_current_xact_id();
  IF target IS NULL THEN
    RAISE EXCEPTION 'revoke_tenant_credentials_for: not a delete row of this transaction'
      USING ERRCODE = '42501';
  END IF;
  IF target IS NOT DISTINCT FROM oaf.current_tenant() THEN
    RAISE EXCEPTION 'revoke_tenant_credentials_for: the caller''s own tenant'
      USING ERRCODE = '42501';
  END IF;
  revoker := jsonb_build_object(
    'kind', 'system',
    'id', 'ten_' || replace(COALESCE(oaf.current_tenant(), target)::text, '-', ''));
  FOR ended IN
    WITH gone AS (
      UPDATE oaf.credentials c SET revoked = true
       WHERE (c.tenant_id = target OR c.acting_tenant_id = target) AND NOT c.revoked
      RETURNING c.tenant_id)
    SELECT DISTINCT g.tenant_id FROM gone g ORDER BY g.tenant_id
  LOOP
    IF ended.tenant_id = target THEN
      PERFORM m01_identity.write_revoked_event(
        ended.tenant_id, 'identity.tenant_credentials.revoked', revoker, '{}'::jsonb);
    ELSE
      PERFORM m01_identity.write_revoked_event(
        ended.tenant_id, 'identity.delegation.revoked', revoker,
        jsonb_build_object('acting_tenant_id', 'ten_' || replace(target::text, '-', '')));
    END IF;
  END LOOP;
  UPDATE oaf.jobs SET state = 'cancelled'
   WHERE tenant_id = target AND state IN ('queued', 'taken');
END
$$"""

STATEMENTS = (
    # Created here, handed to its owner, which already writes this outbox across the wall (0004).
    WRITE_REVOKED_EVENT,
    f"REVOKE EXECUTE ON FUNCTION {WRITE_EVENT} FROM PUBLIC",
    f"GRANT {EVENTS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {EVENTS}",
    f"ALTER FUNCTION {WRITE_EVENT} OWNER TO {EVENTS}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {EVENTS}",
    # Granted by the new owner, so the grant names oaf_owner alone.
    f"SET ROLE {EVENTS}",
    f"GRANT EXECUTE ON FUNCTION {WRITE_EVENT} TO oaf_owner",
    "RESET ROLE",
    f"REVOKE {EVENTS} FROM oaf_owner",
    # Replaced in place by their owner: signatures, results and grants stay.
    REVOKE_ALL_SESSIONS,
    REVOKE_SESSION_FAMILY,
    REVOKE_SESSION,
    REVOKE_DELEGATIONS,
    REVOKE_TENANT_CREDENTIALS,
    REVOKE_TENANT_CREDENTIALS_FOR,
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
