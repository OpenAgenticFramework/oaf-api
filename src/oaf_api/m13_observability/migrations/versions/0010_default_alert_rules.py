# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The event worker writes a new workspace's default alert rules (oaf-api#54, phase 3 Task 10).

When M2 writes ``tenancy.tenant.created``, M13's consumer creates the tenant's default rules
(``alerts.DefaultAlertRules``) under the new tenant's ``job`` credential, which ``alert_rules``'
wall already admits (README C30). ``0008`` gave ``oaf_worker`` ``SELECT`` alone, because until now
a consumer only matched rules; it now gains ``INSERT``. Not ``UPDATE`` or ``DELETE``: the worker
never changes or removes a rule an admin may have edited, and the wall still holds it to the job's
own tenant. Forward only.
"""

from alembic import op

revision = "0010_default_alert_rules"
down_revision = "0009_outbox_api_reach"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"


def upgrade() -> None:
    op.execute(f"GRANT INSERT ON {SCHEMA}.alert_rules TO oaf_worker")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
