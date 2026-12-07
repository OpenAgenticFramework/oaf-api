# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3: the ``chat_adapter`` purpose, so M13's door has somewhere to write (oaf-api#63).

Contract M03 section 2 ``ChatAdapterSecrets`` (P4S-31): M13's Mattermost adapter stores the
tenant's bot token as a secret of purpose ``chat_adapter`` with ``bound_ref`` the adapter
(``mattermost``). The two CHECK constraints ``0006_provider_key_purpose`` moved move again, the
same way: the purpose joins the column's list, and it joins the purposes that require a
``bound_ref`` (and are the only ones that may carry one).

Nothing is re-pinned: the guard pins no CHECK constraint, and this creates no definer, table or
role. Forward only (ADR 0010 point 9); a rollback is a restore.
"""

from alembic import op

revision = "0026_chat_adapter_purpose"
down_revision = "0025_outbox_connection_ids"
branch_labels = None
depends_on = None

#: The purposes the column admits after this migration.
_PURPOSES = ("general", "webhook_signing", "provider_key", "chat_adapter")

#: The purposes that require a ``bound_ref``, and the only ones that may carry one.
_BOUND = ("webhook_signing", "provider_key", "chat_adapter")


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def upgrade() -> None:
    op.execute("ALTER TABLE m03_vault.secrets DROP CONSTRAINT secrets_purpose_check")
    op.execute(
        "ALTER TABLE m03_vault.secrets ADD CONSTRAINT secrets_purpose_check "
        f"CHECK (purpose IN ({_in(_PURPOSES)}))"
    )
    op.execute("ALTER TABLE m03_vault.secrets DROP CONSTRAINT secrets_check")
    op.execute(
        "ALTER TABLE m03_vault.secrets ADD CONSTRAINT secrets_check "
        f"CHECK ((purpose IN ({_in(_BOUND)})) = (bound_ref IS NOT NULL))"
    )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
