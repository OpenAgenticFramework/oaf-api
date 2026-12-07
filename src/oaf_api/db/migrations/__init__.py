# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Migration packages, one per module schema, and the order ``oaf-migrate`` upgrades them in.

Each module keeps one Alembic version table in its own schema (ADR 0010 point 3). ``oaf`` goes
first because every module's policies call its definers; the other repositories' modules
(``EXTERNAL_MIGRATION_ORDER``) run after this whole chain.
"""

MIGRATION_ORDER = (
    "oaf",
    "m01_identity",
    "m18_files",
    "m02_tenancy",
    "m03_vault",
    "m13_observability",
    "m04_providers",
    "m05_tools",
    "m06_agents",
    "m15_assistant",
    "m08_workflows",
    "m12_outside_doors",
    "m17_setup",
)

# Module schemas another repository migrates with its own image's ``oaf-migrate``, **after** this
# whole chain and in this order (compose: migrate-api, then migrate-runner, migrate-orchestrator,
# migrate-triggers; phase 2 Task 11). oaf-api ships none of their scripts and never runs them; the
# guard reads their version tables and published chains (``guard.manifest.EXTERNAL_MODULES``).
# ``m11_triggers`` joins with phase 2 (oaf-api#25).
EXTERNAL_MIGRATION_ORDER = ("m10_runner", "m09_orchestrator", "m11_triggers")

# The importable package holding each module's ``versions/``. A module whose package is not
# shipped yet has delivered nothing, and the guard treats its pins as not yet migrated.
MIGRATION_PACKAGES = {
    "oaf": "oaf_api.db.migrations.oaf",
    "m01_identity": "oaf_api.m01_identity.migrations",
    "m18_files": "oaf_api.m18_files.migrations",
    "m02_tenancy": "oaf_api.m02_tenancy.migrations",
    "m03_vault": "oaf_api.m03_vault.migrations",
    "m13_observability": "oaf_api.m13_observability.migrations",
    "m04_providers": "oaf_api.m04_providers.migrations",
    "m05_tools": "oaf_api.m05_tools.migrations",
    "m06_agents": "oaf_api.m06_agents.migrations",
    "m15_assistant": "oaf_api.m15_assistant.migrations",
    "m08_workflows": "oaf_api.m08_workflows.migrations",
    "m12_outside_doors": "oaf_api.m12_outside_doors.migrations",
    "m17_setup": "oaf_api.m17_setup.migrations",
}
