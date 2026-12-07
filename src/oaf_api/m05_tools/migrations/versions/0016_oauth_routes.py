# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The OAuth kinds' broker routes (contract M05 section 3; oaf-api#43, after oaf-kernel#188).

``gmail``, ``google_calendar`` and ``github_oauth`` were seeded with no route template
(``0011_connections_phase3``): their paths name a message, an event, a calendar or a repository,
and the broker matched no placeholder but ``{number}``. oaf-kernel#188 (oaf-kernel#187) added
``{id}``: exactly one raw path segment of 1 to 255 of ``A-Z a-z 0-9 - _ . @``, never ``.``, ``..``,
``/`` or ``%``, and only as a whole segment. Each kind now has one template whose allowlist is exact
entries, ``{id}`` and ``{number}`` whole segments, each with its own query keys, through the
tenant's own OAuth access token as ``Authorization: Bearer`` (the token set's ``access_token``).

``KINDS`` is those three entries of the shipped ``kinds.json`` written out, so what this revision
writes never changes after it has shipped; ``tests/db/test_m05_schema.py`` holds the seed equal to
``kinds.json``.
"""

import json
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0016_oauth_routes"
down_revision = "0015_outbox_subject_ids"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

#: The three OAuth kinds of ``kinds.json``, exactly.
KINDS: list[dict[str, Any]] = [
    {
        "kind": "gmail",
        "auth_method": "oauth",
        "secret_kind": "oauth_token_set",
        "secret_fields": ["access_token", "refresh_token"],
        "settings": [],
        "secret_hosts": ["gmail.googleapis.com"],
        "delivery": "brokered",
        "mintable": True,
        "can_enter_box": False,
        "route_templates": [
            {
                "name": "gmail_api",
                "base_url": "https://gmail.googleapis.com",
                "inject_header": "Authorization",
                "inject_scheme": "Bearer",
                "inject_encoding": "raw",
                "allowed": [
                    {"method": "GET", "path": "/gmail/v1/users/me/profile"},
                    {
                        "method": "GET",
                        "path": "/gmail/v1/users/me/messages",
                        "query_keys": [
                            "q",
                            "maxResults",
                            "pageToken",
                            "labelIds",
                            "includeSpamTrash",
                        ],
                    },
                    {
                        "method": "GET",
                        "path": "/gmail/v1/users/me/messages/{id}",
                        "query_keys": ["format", "metadataHeaders"],
                    },
                    {"method": "GET", "path": "/gmail/v1/users/me/messages/{id}/attachments/{id}"},
                    {"method": "POST", "path": "/gmail/v1/users/me/messages/send"},
                    {"method": "POST", "path": "/gmail/v1/users/me/messages/{id}/modify"},
                    {
                        "method": "GET",
                        "path": "/gmail/v1/users/me/threads",
                        "query_keys": ["q", "maxResults", "pageToken", "labelIds"],
                    },
                    {
                        "method": "GET",
                        "path": "/gmail/v1/users/me/threads/{id}",
                        "query_keys": ["format", "metadataHeaders"],
                    },
                    {"method": "GET", "path": "/gmail/v1/users/me/labels"},
                    {"method": "POST", "path": "/gmail/v1/users/me/drafts"},
                ],
            }
        ],
    },
    {
        "kind": "google_calendar",
        "auth_method": "oauth",
        "secret_kind": "oauth_token_set",
        "secret_fields": ["access_token", "refresh_token"],
        "settings": [],
        "secret_hosts": ["www.googleapis.com"],
        "delivery": "brokered",
        "mintable": True,
        "can_enter_box": False,
        "route_templates": [
            {
                "name": "calendar_api",
                "base_url": "https://www.googleapis.com",
                "inject_header": "Authorization",
                "inject_scheme": "Bearer",
                "inject_encoding": "raw",
                "allowed": [
                    {
                        "method": "GET",
                        "path": "/calendar/v3/users/me/calendarList",
                        "query_keys": ["maxResults", "pageToken"],
                    },
                    {
                        "method": "GET",
                        "path": "/calendar/v3/calendars/{id}/events",
                        "query_keys": [
                            "timeMin",
                            "timeMax",
                            "q",
                            "maxResults",
                            "pageToken",
                            "singleEvents",
                            "orderBy",
                            "updatedMin",
                        ],
                    },
                    {
                        "method": "POST",
                        "path": "/calendar/v3/calendars/{id}/events",
                        "query_keys": ["sendUpdates"],
                    },
                    {"method": "GET", "path": "/calendar/v3/calendars/{id}/events/{id}"},
                    {
                        "method": "PATCH",
                        "path": "/calendar/v3/calendars/{id}/events/{id}",
                        "query_keys": ["sendUpdates"],
                    },
                    {
                        "method": "DELETE",
                        "path": "/calendar/v3/calendars/{id}/events/{id}",
                        "query_keys": ["sendUpdates"],
                    },
                    {"method": "POST", "path": "/calendar/v3/freeBusy"},
                ],
            }
        ],
    },
    {
        "kind": "github_oauth",
        "auth_method": "oauth",
        "secret_kind": "oauth_token_set",
        "secret_fields": ["access_token", "refresh_token"],
        "settings": [],
        "secret_hosts": ["api.github.com", "github.com"],
        "delivery": "brokered",
        "mintable": True,
        "can_enter_box": False,
        "route_templates": [
            {
                "name": "github_api",
                "base_url": "https://api.github.com",
                "inject_header": "Authorization",
                "inject_scheme": "Bearer",
                "inject_encoding": "raw",
                "allowed": [
                    {"method": "GET", "path": "/user"},
                    {
                        "method": "GET",
                        "path": "/user/repos",
                        "query_keys": ["per_page", "page", "sort", "affiliation"],
                    },
                    {"method": "GET", "path": "/repos/{id}/{id}"},
                    {
                        "method": "GET",
                        "path": "/repos/{id}/{id}/issues",
                        "query_keys": ["state", "sort", "direction", "labels", "per_page", "page"],
                    },
                    {"method": "POST", "path": "/repos/{id}/{id}/issues"},
                    {"method": "GET", "path": "/repos/{id}/{id}/issues/{number}"},
                    {
                        "method": "GET",
                        "path": "/repos/{id}/{id}/issues/{number}/comments",
                        "query_keys": ["per_page", "page"],
                    },
                    {"method": "POST", "path": "/repos/{id}/{id}/issues/{number}/comments"},
                    {
                        "method": "GET",
                        "path": "/repos/{id}/{id}/pulls",
                        "query_keys": ["state", "head", "per_page", "page"],
                    },
                    {"method": "GET", "path": "/repos/{id}/{id}/pulls/{number}"},
                    {
                        "method": "GET",
                        "path": "/repos/{id}/{id}/pulls/{number}/files",
                        "query_keys": ["per_page", "page"],
                    },
                ],
            }
        ],
    },
]

UPDATE = (
    f"UPDATE {SCHEMA}.connection_kinds SET definition = CAST(:definition AS jsonb) "
    "WHERE kind = :kind"
)


def upgrade() -> None:
    for kind in KINDS:
        op.execute(
            sa.text(UPDATE).bindparams(
                kind=kind["kind"], definition=json.dumps(kind, sort_keys=True)
            )
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
