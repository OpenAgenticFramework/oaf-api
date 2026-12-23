# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The PDF pages a knowledge source could not read (oaf-box#32).

``knowledge_sources.pages_without_text`` holds, for a PDF source, the 1-based page numbers that
gave no text when its current set was built: a scanned, image-only or blank page. The set is built
from the other pages, so without this nothing tells the person part of the document is missing.
``completeKnowledgeSet`` writes it with the source's status and token count, and only then, so
``oaf_app`` gains ``UPDATE`` on this one column beside those two.
"""

from alembic import op

revision = "0021_source_pages_without_text"
down_revision = "0020_host_grants"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.knowledge_sources ADD COLUMN pages_without_text integer[] "
    "NOT NULL DEFAULT '{}' CHECK (0 < ALL (pages_without_text) "
    "AND cardinality(pages_without_text) <= 100000)",
    f"GRANT UPDATE (pages_without_text) ON {SCHEMA}.knowledge_sources TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
