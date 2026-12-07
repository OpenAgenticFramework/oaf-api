# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A9 answers the broker token's own expiry (oaf-runner#4, oaf-kernel#150).

The kernel's ``BrokerGrant`` gained an optional ``expires_at`` (ruled 2026-11-16, oaf-runner#4,
oaf-runner#53): the broker caches a grant until ``min(insert + 60 s, expires_at)`` and does not
cache a grant without one. The expiry is the token's own row in ``oaf.broker_tokens``, which only
A9 reads, so A9 returns it.

``issue_broker_token`` gives a token its run credential's expiry, and
``oaf.renew_run_credential`` (``0025``) moves the run's live tokens with the credential, so the
value returned is never past the run credential's expiry -- which is what the kernel's M01 suite
asserts of a grant that carries one.

Everything else is ``0025``'s body unchanged: the same guards, decided before the run credential's
hash is returned. A9's result type changes, which ``CREATE OR REPLACE`` cannot do, so the function
is dropped and created again by the migrate login that owns it (as ``0022`` created it), and its
one grant, the API's login, is given again. ``0025`` replaced it in place and shipped in v0.8.x,
so the pin names this revision with ``replaces`` set to ``0025`` and ``0022`` before that.
"""

from alembic import op

revision = "0030_broker_token_expiry"
down_revision = "0029_m18_owner_file_link"
branch_labels = None
depends_on = None

RESOLVE_BROKER = "oaf.resolve_broker_token(text)"

# A9: 0025's body, with the token's own expiry as one more column.
RESOLVE_BROKER_TOKEN = """CREATE FUNCTION oaf.resolve_broker_token(p_hash text)
RETURNS TABLE (tenant_id uuid, run_id uuid, bound_source text, tenant_state text,
               run_credential_hash text, expires_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'resolve_broker_token: invalid argument' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT b.tenant_id, b.run_id, b.bound_source, l.state,
         CASE WHEN l.state = 'active' AND b.bound_source IS NOT NULL THEN c.hash END,
         b.expires_at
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
    f"DROP FUNCTION {RESOLVE_BROKER}",
    RESOLVE_BROKER_TOKEN,
    f"REVOKE EXECUTE ON FUNCTION {RESOLVE_BROKER} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {RESOLVE_BROKER} TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
