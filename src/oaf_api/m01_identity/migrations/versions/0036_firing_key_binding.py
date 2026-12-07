# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A95 writes a firing's key into its credential's scope (oaf-api#421).

M01 *Amendments (2026-11-17, oaf-api#420)* item 2: ``oaf.firing_binding(uuid)`` (A97, M11's) also
answers the firing's key, and ``oaf.mint_bound_job_credential`` (A95) writes a ``webhook_firing``
credential's scope as ``{trigger_id, firing_key}``. Once the scope names a key, M9's
``start_triggered_run`` and ``get_triggered_run`` refuse any other key, so one firing's credential
cannot start or look up another firing of its own trigger.

Replaced in place, as its owner (the minting role), which keeps owner, grants and configuration.
The body is ``0026``'s with one change: the firing's key is read from A97's answer and written into
the scope, and **a firing with no key mints nothing** (``42501``). The key is read by name, through
``to_jsonb``, so an A97 that does not answer one (oaf-triggers before its ``0005``) is refused
cleanly rather than failing on a missing column: fail closed. So oaf-triggers' ``0005`` must be
deployed with this release (oaf-triggers#23 bumps its oaf-api image in the same change); until it
is, webhook and test-button firings get no credential and answer 503, and nothing starts under a
credential that does not name its firing.
"""

from alembic import op

revision = "0036_firing_key_binding"
down_revision = "0035_credential_person"
branch_labels = None
depends_on = None

# A95, 0026's body with the firing key. One plain string literal: the coverage guard reads a
# definer's expected body by walking this file's string constants.
MINT_BOUND = """CREATE OR REPLACE FUNCTION oaf.mint_bound_job_credential(p_kind text, p_source uuid)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  bound jsonb;
  key text;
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
      -- The key by name, so an A97 that answers none is refused below, not an error here.
      SELECT b.tenant_id, jsonb_build_object('trigger_id', b.trigger_id), b.this_transaction,
             to_jsonb(b) ->> 'firing_key'
        INTO STRICT target, bound, this_transaction, key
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
  -- No key, no credential: a firing's credential always names the one firing it starts.
  IF p_kind = 'webhook_firing' THEN
    IF key IS NULL OR key = '' THEN
      RAISE EXCEPTION 'mint_bound_job_credential: the firing has no key' USING ERRCODE = '42501';
    END IF;
    bound := bound || jsonb_build_object('firing_key', key);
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
$$"""

STATEMENTS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "SET ROLE oaf_minting",
    # The validator of a replaced plpgsql function checks EXECUTE on it, and the owner gave up its
    # own entry in 0026 ("executable only by" the pinned grantees). Held for the replacement only.
    "GRANT EXECUTE ON FUNCTION oaf.mint_bound_job_credential(text, uuid) TO oaf_minting",
    MINT_BOUND,
    "REVOKE EXECUTE ON FUNCTION oaf.mint_bound_job_credential(text, uuid) FROM oaf_minting",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
