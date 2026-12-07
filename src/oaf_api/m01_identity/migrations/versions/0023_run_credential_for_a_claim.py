# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A13 mints for the run M9's claim names, with no credential in scope (oaf-api#298).

``0022`` read the run scope behind the tenant wall, keyed on ``oaf.current_tenant()``, and its
owner ``oaf_minting`` does not bypass row-level security. But A13's one caller is A12
``oaf.claim_run``, which the orchestrator's worker calls holding **no** credential: it claims the
oldest queued run of any tenant, by design. So ``current_tenant()`` was NULL, the read saw no row,
and A13 refused every claim -- no run could ever start.

The tenant now comes from the run scope by the run's id alone. That read crosses tenants, so the
function moves to ``oaf_crossmint``, the role that already owns the one other cross-tenant mint
(A22) and holds ``BYPASSRLS`` for exactly that. It widens no caller's reach: ``EXECUTE`` stays
with M9's function owner alone, reached only through A12's body, and A12's caller can already
claim any queued run. The run id is a uuid but the scope's key is ``(tenant_id, run_id)``, so an
id recorded under two tenants is refused rather than resolved to either.

``oaf_crossmint`` gets ``SELECT`` on the two columns it reads and nothing else; it already holds
``INSERT`` on ``oaf.credentials`` (``0002_authority_definers``). ``oaf_minting``'s ``SELECT`` on
``run_scopes`` was A13's alone and is revoked.

The function is dropped by its old owner and created again by the new one, not handed over with
``ALTER ... OWNER``: the migrate login holds both roles with ``INHERIT FALSE``, which lets it act
as either but not own through one. So the grants are written again here, as ``0022`` wrote them:
``PUBLIC`` and the new owner revoked, M9's function owner granted, and no one else.
"""

from alembic import op

from oaf_api.db.guard.manifest import M09_DEFINER

SCHEMA = "m01_identity"

revision = "0023_run_credential_for_a_claim"
down_revision = "0022_run_credentials"
branch_labels = None
depends_on = None

MINT_RUN = "oaf.mint_run_credential(uuid, timestamptz)"

# A13, created again. Everything but the tenant lookup is 0022's body unchanged.
DEFINER = """CREATE FUNCTION oaf.mint_run_credential(p_run uuid, p_expires timestamptz) RETURNS text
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

STATEMENTS = (
    f"GRANT SELECT (tenant_id, run_id) ON {SCHEMA}.run_scopes TO oaf_crossmint",
    f"REVOKE SELECT ON {SCHEMA}.run_scopes FROM oaf_minting",
    # Drop A13 as its old owner and create it as the cross-tenant minter: the momentary grant of
    # `0004_tenant_bound_values`, taken back at once.
    "GRANT oaf_crossmint, oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_crossmint",
    "SET ROLE oaf_minting",
    f"DROP FUNCTION {MINT_RUN}",
    "SET ROLE oaf_crossmint",
    DEFINER,
    # As 0022: A12's owner is the only grantee, and the owner does not keep EXECUTE either.
    f"REVOKE EXECUTE ON FUNCTION {MINT_RUN} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {MINT_RUN} TO {M09_DEFINER}",
    f"REVOKE EXECUTE ON FUNCTION {MINT_RUN} FROM oaf_crossmint",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_crossmint",
    "REVOKE oaf_crossmint, oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
