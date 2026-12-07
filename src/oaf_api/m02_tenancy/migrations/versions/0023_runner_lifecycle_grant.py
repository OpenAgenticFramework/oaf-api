# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A78 for M10's tenancy consumer: M10's definer owner may ask which tenant an event names.

M10's own ``on_tenant_lifecycle(event_id)`` (A86, oaf-runner's revision ``0003_boxes``) marks a
suspended or deleted tenant's boxes ``stopping``, keyed on M2's outbox row: the tenant comes from
that row, never from the caller (contract M10 section 2). It reads the row through M2's own reader,
A78 ``m02_tenancy.tenant_lifecycle_event(uuid)``, which returns the tenant and the short type of a
lifecycle event and refuses every other row. ``0002`` granted A78 to ``oaf_maint`` alone and left
a comment that "the on_tenant_lifecycle owners join in their own phase"; this is M10's.

Four grants, all to M10's definer owner (named in the guard manifest; NOLOGIN; it owns
A86-A88 and the sweeper's live-row check, nothing else):

* ``USAGE`` on this schema, without which an ``EXECUTE`` here is dead letter (oaf-api#186);
* ``EXECUTE`` on A78, granted by A78's owner under the momentary grant (oaf-api#21) -- a grantor
  must hold the privilege with grant option, which only the owner does;
* ``SELECT (tenant_id, state)`` on ``oaf.tenant_links``, the authority copy of the lifecycle state
  this module keeps in step: A86 applies a suspension only while the tenant is still suspended, so
  one processed after a reactivation stops nothing started since. Two columns, read only, with
  ``USAGE`` on the ``oaf`` schema so the grant can be used.

No privilege on this schema's tables: A78's body is the only way the role reaches the outbox, and
A78 returns no payload. The ``oaf.tenant_links`` grant is here rather than in the ``oaf`` chain
because it is this module's state the role reads, beside this module's other grant to it. Each
``EXECUTE`` goes in the chain that creates its function, and oaf-runner cannot grant on a schema it
does not own.
"""

from alembic import op

from oaf_api.db.guard.manifest import M10_DEFINER

revision = "0023_runner_lifecycle_grant"
down_revision = "0022_lifecycle_read_for_m09"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
READER = f"{SCHEMA}_outbox_reader"
RUNNER = M10_DEFINER

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {RUNNER}",
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {READER}",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.tenant_lifecycle_event(uuid) TO {RUNNER}",
    "RESET ROLE",
    f"REVOKE {READER} FROM oaf_owner",
    # USAGE on the authority schema, without which the column grant below is dead letter.
    f"GRANT USAGE ON SCHEMA oaf TO {RUNNER}",
    f"GRANT SELECT (tenant_id, state) ON oaf.tenant_links TO {RUNNER}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
