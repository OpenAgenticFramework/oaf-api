# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's definer owner may read a tenant's lifecycle state (oaf-triggers#1).

``oaf.resolve_webhook_endpoint`` (A79) and ``oaf.enqueue_webhook_firing`` (A80), oaf-triggers'
``0002_oaf_definers``, answer a webhook only while its tenant is ``active``: contract M11 section 4,
"the webhook definer also refuses a suspended or deleted tenant's endpoint at once (404), before the
consumer has run". The authority copy of that state is ``oaf.tenant_links``, which this module keeps
in step, so the grant is here beside M10's (``0023``), for the same reason: it is this module's
state the role reads.

One grant, to M11's definer owner (named in the guard manifest; NOLOGIN; it owns A79, A80, A97,
A100 and A14, nothing else): ``SELECT (tenant_id, state)`` on ``oaf.tenant_links``, two columns,
read only. Its ``USAGE`` on the ``oaf`` schema is M1's (revision 0026), which granted it A95 and
A105 there. No privilege on this schema: A89, M11's lifecycle consumer, is oaf-triggers#2's, and
its A78 grant comes with it.
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER

revision = "0029_triggers_tenant_state"
down_revision = "0028_export_heartbeat"
branch_labels = None
depends_on = None

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (f"GRANT SELECT (tenant_id, state) ON oaf.tenant_links TO {M11_DEFINER}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
