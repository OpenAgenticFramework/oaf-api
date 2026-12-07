# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Where the installation's OpenTelemetry goes: the ``telemetry_settings`` row (oaf-api#36).

Contract M13 section 1: one installation row holding the endpoint, the protocol and whether export
is on, and **no header secret** (fix round 1; README C33). So the table has no column a header could
be put in, and two ``CHECK``s keep the rest from holding one either:

* the endpoint is ``scheme://host[:port][/path]`` -- no user or password, no query and no
  fragment, which are the URL parts a credential rides in. The same pattern is
  ``telemetry.ENDPOINT``;
* an enabled row names its endpoint and protocol. The row is created **disabled with neither**,
  so export is opt-in and an installation that never set it exports nothing.

**Who reads it.** ``oaf_app`` holds ``SELECT, UPDATE``: the API process reads it at start and
serves the operator's two routes, behind M1's operator check, as it does ``email_delivery``.
``oaf_auth`` holds ``SELECT`` alone, with the schema ``USAGE`` it needs to reach it, so ``oaf-auth``
reads it at its own start. ``oaf_worker`` holds nothing on it: a ``job`` credential reaches M13's
listed tables only (README C30), and this is not one of them.
"""

from alembic import op

revision = "0007_telemetry_settings"
down_revision = "0006_files_maintenance_login"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

# Kept in step with ``oaf_api.m13_observability.telemetry.ENDPOINT`` (``tests/m13`` reads both).
ENDPOINT_PATTERN = r"^https?://[^\s/?#@]+(/[^\s?#@]*)?$"

STATEMENTS: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.telemetry_settings (
        only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
        enabled boolean NOT NULL DEFAULT false,
        endpoint text CHECK (
            endpoint IS NULL
            OR (char_length(endpoint) <= 2048 AND endpoint ~ '{ENDPOINT_PATTERN}')
        ),
        protocol text CHECK (protocol IN ('grpc', 'http/protobuf')),
        updated_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT telemetry_enabled_names_where
            CHECK (NOT enabled OR (endpoint IS NOT NULL AND protocol IS NOT NULL))
    )
    """,
    f"INSERT INTO {SCHEMA}.telemetry_settings (only_row, enabled) VALUES (true, false)",
)

# At module level, so a test can read exactly what is granted.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, UPDATE ON {SCHEMA}.telemetry_settings TO oaf_app",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_auth",
    f"GRANT SELECT ON {SCHEMA}.telemetry_settings TO oaf_auth",
)


def upgrade() -> None:
    for statement in STATEMENTS + GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
