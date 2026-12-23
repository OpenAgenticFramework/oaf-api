# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18: ``run_file_grants``, the files a person's start hands to its run (oaf-box#16).

One row per run and file: M9 calls ``grant_run_files`` under the starter's own credential, and the
internal listener's ``get_file`` and ``issue_download_link`` then answer that run for that file as
for its own. Behind the same tenant wall as ``file_links`` (a run reads its grants; no ``job``, no
``file_link``). The application inserts and reads; nothing updates a row.

The rows go with their file (``ON DELETE CASCADE``), so the tenant purge, which deletes every file
of the tenant, empties the table with no change to the purge itself.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0011_run_file_grants"
down_revision = "0010_write_key"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"

WALL_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND (SELECT oaf.current_credential_kind()) "
    "IN ('session','api_key','run','delegation')"
)

STATEMENTS: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.run_file_grants (
        tenant_id uuid NOT NULL,
        run_id uuid NOT NULL,
        file_id uuid NOT NULL REFERENCES {SCHEMA}.files (id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, run_id, file_id)
    )
    """,
    f"CREATE INDEX run_file_grants_file_idx ON {SCHEMA}.run_file_grants (file_id)",
    f"ALTER TABLE {SCHEMA}.run_file_grants ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.run_file_grants FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.run_file_grants "
    f"USING ({WALL_CLAUSE}) WITH CHECK ({WALL_CLAUSE})",
    f"GRANT SELECT, INSERT ON {SCHEMA}.run_file_grants TO oaf_app",
    f"GRANT SELECT, DELETE ON {SCHEMA}.run_file_grants TO oaf_purge",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
