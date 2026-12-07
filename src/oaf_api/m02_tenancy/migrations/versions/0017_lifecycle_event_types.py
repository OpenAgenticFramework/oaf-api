# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A78 answers the four lifecycle types by short name and refuses every other (oaf-api#252).

M02 section 2: ``m02_tenancy.tenant_lifecycle_event(uuid)`` "reads one ``m02_tenancy.outbox`` row by
id and returns its tenant id and type (``suspended``, ``reactivated``, ``deleted``, ``restored``)
only; refuses any other event type". ``0002`` returned any row's tenant and its full type name, so
a maintenance caller learned the tenant of a support-grant request, a buyer restore or a purge --
events the lifecycle consumers have no business with.

The four are the types M02 section 4 names for the lifecycle read path: the events on which M9, M10,
M11, M12 and M14 change their own tenant rows through ``<schema>.on_tenant_lifecycle(uuid)``.
``tenancy.tenant.created`` is not one of them; no consumer acts on it through this path.

A row of any other type and an id with no row are refused the same way, ``22023`` with one message,
so the refusal does not tell a caller whether a non-lifecycle event exists.

Replaced in place (``CREATE OR REPLACE``) by its owner, this module's outbox reader role, under the
momentary grant (oaf-api#21), so the owner, the ``EXECUTE`` grant to ``oaf_maint`` and the
configuration stay as ``0002`` set them. The pin names this revision with ``replaces`` set to
``0002``, which shipped in v0.1.0 and v0.2.0.
"""

from alembic import op

revision = "0017_lifecycle_event_types"
down_revision = "0016_delegation_credentials"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
READER = f"{SCHEMA}_outbox_reader"

# A78 (R38): the tenant and the short type of one lifecycle event; every other row is refused.
LIFECYCLE_EVENT = """CREATE OR REPLACE FUNCTION m02_tenancy.tenant_lifecycle_event(p_event uuid)
RETURNS TABLE (tenant_id uuid, event_type text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
  full_type text;
BEGIN
  IF p_event IS NULL THEN
    RAISE EXCEPTION 'tenant_lifecycle_event: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT o.tenant_id, o.type INTO event_tenant, full_type
    FROM m02_tenancy.outbox o WHERE o.id = p_event;
  -- One refusal for a missing row and for any other type, so it is no existence oracle.
  IF full_type IS NULL OR full_type NOT IN ('tenancy.tenant.suspended',
                                            'tenancy.tenant.reactivated',
                                            'tenancy.tenant.deleted',
                                            'tenancy.tenant.restored') THEN
    RAISE EXCEPTION 'tenant_lifecycle_event: not a lifecycle event' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY SELECT event_tenant, substr(full_type, length('tenancy.tenant.') + 1);
END
$$"""

STATEMENTS = (
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}",
    f"SET ROLE {READER}",
    LIFECYCLE_EVENT,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}",
    f"REVOKE {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
