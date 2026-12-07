# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A78 for M9's lifecycle definer: ``EXECUTE`` on ``tenant_lifecycle_event`` to its owner.

M02 section 2 grants ``m02_tenancy.tenant_lifecycle_event(uuid)`` (A78) to "the maintenance role,
and the owners of the ``<schema>.on_tenant_lifecycle(uuid)`` definers (M09, M10, M11, M14)", and
``0002`` left those owners to "join in their own phase". M9's definer, its own
``on_tenant_lifecycle(uuid)`` (A85), lands in oaf-orchestrator's ``0003c_lifecycle_purge_queue``.
Its owner is M9's definer owner, and A85 reads the tenant and type of one M2 outbox row through A78
(README *Event consumers*, step 3). So that owner joins here:

* ``EXECUTE`` on A78, granted by A78's owner (this module's outbox reader role) under the
  momentary grant, as ``0017`` replaced the function;
* ``USAGE`` on this schema, without which the ``EXECUTE`` could never be used;
* ``SELECT (tenant_id, state)`` on ``oaf.tenant_links``, the authority copy of the lifecycle state
  that this module's definers keep in step. A85 applies a ``suspended`` event only while the
  tenant is still suspended, so a suspension applied late, after a reactivation, cancels nothing
  started since. The role already holds ``USAGE`` on ``oaf`` (M1's ``0022_run_credentials``).

Only M2 may grant on M2's definers, so this is M2's migration. M9 cannot grant this in its own
chain. It grants nothing else: the role reads no M2 table, A78 answers a lifecycle row's tenant
and short type only, and the two columns of ``tenant_links`` say no more than the state.
"""

from alembic import op

from oaf_api.db.guard.manifest import M09_DEFINER

revision = "0022_lifecycle_read_for_m09"
down_revision = "0021_restored_buyer"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
READER = f"{SCHEMA}_outbox_reader"

STATEMENTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {M09_DEFINER}",
    f"GRANT SELECT (tenant_id, state) ON oaf.tenant_links TO {M09_DEFINER}",
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {READER}",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.tenant_lifecycle_event(uuid) TO {M09_DEFINER}",
    "RESET ROLE",
    f"REVOKE {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
