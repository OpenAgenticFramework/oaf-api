# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A78 for M11's tenancy consumer: M11's definer owner may ask which tenant an event names.

M11's own ``on_tenant_lifecycle(event_id)`` (A89, oaf-triggers' revision ``0005``)
turns a suspended or deleted tenant's enabled triggers off, and a reactivated tenant's
suspension-disabled ones back on, keyed on M2's outbox row: the tenant comes from that row, never
from the caller (contract M11 section 4, the event-consumer rule). It reads the row through M2's
own reader, A78 ``m02_tenancy.tenant_lifecycle_event(uuid)``, which returns the tenant and the short
type of a lifecycle event and refuses every other row. ``0002`` left a comment that "the
on_tenant_lifecycle owners join in their own phase"; M9's joined at ``0022``, M10's at ``0023``, and
this is M11's (oaf-triggers#2).

Two grants, both to M11's definer owner:

* ``USAGE`` on this schema, without which an ``EXECUTE`` here is dead letter (oaf-api#186);
* ``EXECUTE`` on A78, granted by A78's owner under the momentary grant (oaf-api#21).

The role already reads ``SELECT (tenant_id, state)`` on ``oaf.tenant_links`` (``0029``), which A89
uses to act only on the tenant's current state. No privilege on this schema's tables: A78 returns
no payload.
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER

revision = "0030_triggers_lifecycle_grant"
down_revision = "0029_triggers_tenant_state"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
READER = f"{SCHEMA}_outbox_reader"

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {M11_DEFINER}",
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {READER}",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.tenant_lifecycle_event(uuid) TO {M11_DEFINER}",
    "RESET ROLE",
    f"REVOKE {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
