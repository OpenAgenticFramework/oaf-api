# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The five GitHub issue routes the built-in issue tools call (oaf-kernel#177).

Kernel ``d2e359e`` adds five exact entries to ``GITHUB_TOKEN``'s ``github_api`` route template:
``GET /repos/{repository}/issues/{number}``, ``GET /repos/{repository}/issues`` (``state``,
``sort``, ``direction``, ``per_page``, ``page``), ``POST /repos/{repository}/issues``,
``GET /repos/{repository}/issues/{number}/comments`` (``per_page``, ``page``) and
``POST /repos/{repository}/issues/{number}/comments``. The shipped catalogue
(``m05_tools/connection_kinds.json``) gained them with the kernel pin that carries them, and this
revision writes the same row into ``connection_kinds``, an installation table a migration may
write (``0007_connection_kinds_seed``). The row is written out here rather than read from the file,
for the reason 0007 gives; ``tests/db/test_m05_schema.py`` holds the table equal to the file.

``{repository}`` is still filled per connection by ``route_specs_for``, so another repository's
issue stays refused, and nothing else about an issue (an edit, a close, labels, search) is
reachable. No grant, policy or function changes.
"""

import json
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0010_github_issue_routes"
down_revision = "0009_trust_and_install"
branch_labels = None
depends_on = None

#: The ``github_token`` entry of the shipped catalogue after oaf-kernel#177, exactly.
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
                {"method": "GET", "path": "/repos/{repository}/issues/{number}"},
                {
                    "method": "GET",
                    "path": "/repos/{repository}/issues",
                    "query_keys": ["state", "sort", "direction", "per_page", "page"],
                },
                {"method": "POST", "path": "/repos/{repository}/issues"},
                {
                    "method": "GET",
                    "path": "/repos/{repository}/issues/{number}/comments",
                    "query_keys": ["per_page", "page"],
                },
                {"method": "POST", "path": "/repos/{repository}/issues/{number}/comments"},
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

UPDATE = (
    "UPDATE m05_tools.connection_kinds SET definition = CAST(:definition AS jsonb) "
    "WHERE kind = :kind"
)


def upgrade() -> None:
    op.execute(
        sa.text(UPDATE).bindparams(
            kind=GITHUB_TOKEN["kind"], definition=json.dumps(GITHUB_TOKEN, sort_keys=True)
        )
    )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
