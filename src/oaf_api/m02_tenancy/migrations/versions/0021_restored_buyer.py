# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The buyer a ``tenancy.buyer.restored`` event names, for the publisher's job (Phase 1 exit run).

M13's consumer mails the publisher's owners and admins that one of their buyers was restored
(contract M13 section 4, ruling R39). The mail has to say **which** buyer, and nothing the worker
holds can tell it: the event's payload is ``{buyer_id, restored_at}``, A76 returns no payload by
design (R33, R38), and every M2 read of a buyer (``getBuyerTenant``, ``listBuyerTenants``) admits a
``session`` or an ``api_key``, never the ``job`` the event job runs under.

**``restored_buyer(event)``** (worker ruling, same shape as ``delegation_buyer`` on oaf-api#138)
answers the id and the name of the buyer one ``tenancy.buyer.restored`` event names, and nothing
else:

* ``job`` credentials only. The event job's credential is minted in the publisher's tenant
  (``oaf.dequeue_event_job``), which is the only caller this read exists for.
* The event must be in the caller's own tenant and of exactly that type, so it cannot be pointed at
  another tenant's outbox or at another event's payload.
* The buyer must still be the caller's own child (``oaf.tenant_links``), so a payload naming any
  other tenant answers nothing. It tells the publisher nothing it does not already hold: the buyer
  is its own child, and the publisher's own listing shows the same name.
* No row for anything else, one answer for unknown, foreign and wrong type.

Owned by ``oaf_tenancy``, which already reads ``tenants`` and ``oaf.tenant_links`` and gains a
column grant on the outbox here: ``SELECT (id, tenant_id, type, payload)``, which is what the body
reads. Executable by ``oaf_worker`` alone.

The definer is one plain string literal, because the guard reads the expected body from this file's
own text.
"""

from alembic import op

revision = "0021_restored_buyer"
down_revision = "0020_commit_safe_outbox"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
SIGNATURE = f"{SCHEMA}.restored_buyer(uuid)"

RESTORED_BUYER = """CREATE FUNCTION m02_tenancy.restored_buyer(p_event uuid)
RETURNS TABLE (buyer_id uuid, buyer_name text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'job' THEN
    RAISE EXCEPTION 'restored_buyer: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'restored_buyer: no derived tenant' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT t.id, t.name
      FROM m02_tenancy.outbox o
      JOIN oaf.tenant_links l ON l.tenant_id::text = o.payload->>'buyer_id'
      JOIN m02_tenancy.tenants t ON t.id = l.tenant_id
     WHERE o.id = p_event AND o.tenant_id = caller AND o.type = 'tenancy.buyer.restored'
       AND l.parent_id = caller AND l.tenant_id <> caller;
END
$$"""

STATEMENTS = (
    f"GRANT SELECT (id, tenant_id, type, payload) ON {SCHEMA}.outbox TO oaf_tenancy",
    RESTORED_BUYER,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_worker",
    # The momentary grant (oaf-api#21), with CREATE on the schema for the ownership change alone.
    "GRANT oaf_tenancy TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO oaf_tenancy",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
