# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The shipped connection kinds, as installation rows (contract M05 section 1; oaf-api#39).

``connection_kinds`` is an installation table written only through operator-authorised paths, and
a migration is one: this revision writes the catalogue the package already ships
(``m05_tools/connection_kinds.json``, slice 2's S10-1), which today is the one kind
``github_token``. The row is written out here, not read from that file at upgrade time, so what a
revision writes never changes after it has shipped; ``tests/db/test_m05_schema.py`` holds the two
equal. The kinds phase 3 adds (oaf-api#42) arrive with their own revisions, as rows of this table.
"""

import json
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0007_connection_kinds_seed"
down_revision = "0006_tools_definers"
branch_labels = None
depends_on = None

#: The ``github_token`` entry of the shipped catalogue, exactly (S10-1, S30-6).
GITHUB_TOKEN: dict[str, Any] = {
    "kind": "github_token",
    "auth_method": "api_key",
    "secret_kind": "key_value",
    "secret_fields": ["token"],
    "settings": ["repository"],
    "secret_hosts": ["api.github.com", "github.com"],
    "delivery": "brokered",
    "mintable": False,
    "can_enter_box": False,
    "route_templates": [
        {
            "name": "github_api",
            "base_url": "https://api.github.com",
            "inject_header": "Authorization",
            "inject_scheme": "Bearer",
            "inject_encoding": "raw",
            "allowed": [
                {
                    "method": "GET",
                    "path": "/repos/{repository}/pulls",
                    "query_keys": ["head", "state"],
                },
                {"method": "POST", "path": "/repos/{repository}/pulls"},
                {
                    "method": "GET",
                    "path": "/repos/{repository}/pulls/{number}/files",
                    "query_keys": ["per_page", "page"],
                },
                {
                    "method": "GET",
                    "path": "/repos/{repository}/pulls/{number}/reviews",
                    "query_keys": ["per_page", "page"],
                },
                {"method": "POST", "path": "/repos/{repository}/pulls/{number}/reviews"},
                {"method": "GET", "path": "/user"},
            ],
        },
        {
            "name": "github_git",
            "base_url": "https://github.com",
            "inject_header": "Authorization",
            "inject_scheme": None,
            "inject_encoding": "basic_x_access_token",
            "allowed": [
                {
                    "method": "GET",
                    "path": "/{repository}.git/info/refs",
                    "query_fixed": [["service", "git-upload-pack"]],
                },
                {"method": "POST", "path": "/{repository}.git/git-upload-pack"},
                {
                    "method": "GET",
                    "path": "/{repository}.git/info/refs",
                    "query_fixed": [["service", "git-receive-pack"]],
                },
                {"method": "POST", "path": "/{repository}.git/git-receive-pack"},
            ],
        },
    ],
}

INSERT = (
    "INSERT INTO m05_tools.connection_kinds "
    "(kind, auth_method, delivery, mintable, can_enter_box, secret_hosts, definition) "
    "VALUES (:kind, :auth_method, :delivery, :mintable, :can_enter_box, :secret_hosts, "
    "CAST(:definition AS jsonb))"
)


def upgrade() -> None:
    kind = GITHUB_TOKEN
    op.execute(
        sa.text(INSERT).bindparams(
            kind=kind["kind"],
            auth_method=kind["auth_method"],
            delivery=kind["delivery"],
            mintable=kind["mintable"],
            can_enter_box=kind["can_enter_box"],
            secret_hosts=list(kind["secret_hosts"]),
            definition=json.dumps(kind, sort_keys=True),
        )
    )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
