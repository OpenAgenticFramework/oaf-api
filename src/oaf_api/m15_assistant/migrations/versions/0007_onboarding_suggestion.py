# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The onboarding profile keeps one suggestion of what to build first (OpenAgenticFramework#569;
contract M15 *Amendments (2026-11-27, OpenAgenticFramework#569)*).

``onboarding_profiles.suggestion`` holds ``OnboardingSuggestion`` (``{kind, title, request}``) as
JSON, or ``NULL`` when there is none. The service validates its shape with the kernel's model
before any write; the check here keeps a row from holding anything but an object with a known
``kind``, whoever writes it.

No grant changes: ``oaf_app`` already holds ``UPDATE`` on the whole table (0001). Rows saved before
this revision keep ``NULL``, which Home shows as the generic choice, as before.
"""

from alembic import op

revision = "0007_onboarding_suggestion"
down_revision = "0006_workspace_settings"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.onboarding_profiles ADD COLUMN suggestion jsonb",
    f"ALTER TABLE {SCHEMA}.onboarding_profiles ADD CONSTRAINT onboarding_profiles_suggestion_shape "
    "CHECK (suggestion IS NULL OR (jsonb_typeof(suggestion) = 'object' "
    "AND suggestion ? 'kind' AND suggestion->>'kind' IN ('agent', 'workflow')))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
