# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Two connection kinds: ``serpapi`` and ``yt2txt`` (oaf-api#116).

Google search and YouTube transcripts, each with nothing but the user's own key. ``serpapi`` takes
its key in the query string only, so its route and its test use the ``query`` encoding
(oaf-kernel#42). Both rows are the entries of the shipped ``kinds.json``, written out here so the
revision is fixed; ``tests/db/test_m05_schema.py`` holds the table equal to the file.
"""

import json
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0029_serpapi_yt2txt"
down_revision = "0028_send_only_mail"
branch_labels = None
depends_on = None

KINDS: list[dict[str, Any]] = [
    {
        "kind": "serpapi",
        "auth_method": "api_key",
        "secret_kind": "api_key",
        "secret_fields": ["api_key"],
        "settings": [],
        "secret_hosts": ["serpapi.com"],
        "delivery": "brokered",
        "mintable": False,
        "can_enter_box": False,
        "route_templates": [
            {
                "name": "serpapi",
                "base_url": "https://serpapi.com",
                "inject_header": "api_key",
                "inject_scheme": None,
                "inject_encoding": "query",
                "allowed": [
                    {
                        "method": "GET",
                        "path": "/search.json",
                        "query_keys": ["engine", "q", "gl", "hl", "start", "tbm"],
                    }
                ],
            }
        ],
        "test": {
            "base_url": "https://serpapi.com",
            "method": "GET",
            "path": "/account.json",
            "inject_header": "api_key",
            "inject_scheme": None,
            "inject_encoding": "query",
        },
    },
    {
        "kind": "yt2txt",
        "auth_method": "api_key",
        "secret_kind": "api_key",
        "secret_fields": ["api_key"],
        "settings": [],
        "secret_hosts": ["yt2txt.com"],
        "delivery": "brokered",
        "mintable": False,
        "can_enter_box": False,
        "route_templates": [
            {
                "name": "yt2txt",
                "base_url": "https://yt2txt.com",
                "inject_header": "X-API-Key",
                "inject_scheme": None,
                "inject_encoding": "raw",
                "allowed": [
                    {"method": "GET", "path": "/v1/jobs", "query_keys": ["limit"]},
                    {"method": "GET", "path": "/v1/jobs/{id}"},
                    {"method": "POST", "path": "/v1/transcribe"},
                ],
            }
        ],
        "test": {
            "base_url": "https://yt2txt.com",
            "method": "GET",
            "path": "/v1/account",
            "inject_header": "X-API-Key",
            "inject_scheme": None,
            "inject_encoding": "raw",
        },
    },
]

INSERT = (
    "INSERT INTO m05_tools.connection_kinds "
    "(kind, auth_method, delivery, mintable, can_enter_box, secret_hosts, definition) "
    "VALUES (:kind, :auth_method, :delivery, :mintable, :can_enter_box, :secret_hosts, "
    "CAST(:definition AS jsonb))"
)


def upgrade() -> None:
    for kind in KINDS:
        op.get_bind().execute(
            sa.text(INSERT),
            {
                "kind": kind["kind"],
                "auth_method": kind["auth_method"],
                "delivery": kind["delivery"],
                "mintable": kind["mintable"],
                "can_enter_box": kind["can_enter_box"],
                "secret_hosts": list(kind["secret_hosts"]),
                "definition": json.dumps(kind),
            },
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
