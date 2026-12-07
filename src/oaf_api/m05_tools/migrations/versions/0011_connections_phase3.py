# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's connections, phase 3 (contract M05 sections 1 to 4; phase 3 Task 2, oaf-api#42).

**The phase 3 connection kinds** (installation rows of ``connection_kinds``, written by a
migration, which is an operator-authorised path). ``KINDS`` is the shipped ``kinds.json`` written
out, so what this revision writes never changes after it has shipped;
``tests/db/test_m05_schema.py`` holds the two equal. ``github_token``'s row, as
``0010_github_issue_routes`` left it, gains its ``test`` request; ``http_api_key``,
``http_bearer``, ``http_basic``, ``gmail``, ``google_calendar``, ``github_oauth`` and
``imap_smtp`` are new. No LLM provider is listed (R3, R22).

A kind with no fixed upstream (the HTTP kinds, ``imap_smtp``) names its hosts through its own
settings (``hosts_from``), so the column's ``CHECK`` that a kind lists a host now admits a kind
whose definition says where its hosts come from instead.

**``connections.settings``**: the kind's non-secret settings other than ``repository`` (the HTTP
kinds' ``base_url`` and ``header_name``, ``imap_smtp``'s two servers). Never a secret value
(rules 6): the service writes it from the request's ``settings`` only.

**What the application login gains**, each for the operation that needs it:

* ``UPDATE`` of exactly the columns ``updateConnection`` (``name``, ``enters_box``,
  ``secret_hosts``, ``limits``), ``replaceConnectionSecret`` (``secret_id``: the new value is a
  new M3 secret that the audited change puts in force), ``testConnection`` and
  ``report_needs_attention`` (``status``, ``last_tested_at``, ``last_test_error``) change, and
  ``updated_at``. Not ``kind``, ``repository``, ``settings``, ``tenant_id`` or ``created_by``: no
  operation rewrites what a connection is of or which repository its token is pushed to.
* ``INSERT`` of an event's five columns into ``outbox`` (``tools.connection.*``, R10), in the
  change's own transaction. No ``SELECT``: the readers are the event worker's definers (A76, A77;
  oaf-api#460), and no new definer is added here.
"""

import json
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0011_connections_phase3"
down_revision = "0010_github_issue_routes"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

#: The shipped catalogue, exactly (``kinds.json``).
KINDS: list[dict[str, Any]] = [
    {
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
        "test": {
            "base_url": "https://api.github.com",
            "method": "GET",
            "path": "/user",
            "inject_header": "Authorization",
            "inject_scheme": "Bearer",
            "inject_encoding": "raw",
        },
    },
    {
        "kind": "http_api_key",
        "auth_method": "api_key",
        "secret_kind": "api_key",
        "secret_fields": ["api_key"],
        "settings": ["base_url", "header_name"],
        "secret_hosts": [],
        "hosts_from": ["base_url"],
        "delivery": "brokered",
        "mintable": False,
        "can_enter_box": False,
        "route_templates": [
            {
                "name": "http",
                "base_url": "{base_url}",
                "inject_header": "{header_name}",
                "inject_scheme": None,
                "inject_encoding": "raw",
                "allowed": [],
                "allowed_from": "limits",
            }
        ],
        "test": {
            "base_url": "{base_url}",
            "method": "GET",
            "path": "/",
            "inject_header": "{header_name}",
            "inject_scheme": None,
            "inject_encoding": "raw",
        },
    },
    {
        "kind": "http_bearer",
        "auth_method": "api_key",
        "secret_kind": "api_key",
        "secret_fields": ["token"],
        "settings": ["base_url"],
        "secret_hosts": [],
        "hosts_from": ["base_url"],
        "delivery": "brokered",
        "mintable": False,
        "can_enter_box": False,
        "route_templates": [
            {
                "name": "http",
                "base_url": "{base_url}",
                "inject_header": "Authorization",
                "inject_scheme": "Bearer",
                "inject_encoding": "raw",
                "allowed": [],
                "allowed_from": "limits",
            }
        ],
        "test": {
            "base_url": "{base_url}",
            "method": "GET",
            "path": "/",
            "inject_header": "Authorization",
            "inject_scheme": "Bearer",
            "inject_encoding": "raw",
        },
    },
    {
        "kind": "http_basic",
        "auth_method": "basic",
        "secret_kind": "username_password",
        "secret_fields": ["username", "password"],
        "settings": ["base_url"],
        "secret_hosts": [],
        "hosts_from": ["base_url"],
        "delivery": "brokered",
        "mintable": False,
        "can_enter_box": False,
        "route_templates": [],
        "test": {
            "base_url": "{base_url}",
            "method": "GET",
            "path": "/",
            "inject_header": "Authorization",
            "inject_scheme": "Basic",
            "inject_encoding": "basic_pair",
        },
    },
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
        "route_templates": [],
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
        "route_templates": [],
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
        "route_templates": [],
    },
    {
        "kind": "imap_smtp",
        "auth_method": "basic",
        "secret_kind": "username_password",
        "secret_fields": ["username", "password"],
        "settings": ["imap_host", "smtp_host"],
        "secret_hosts": [],
        "hosts_from": ["imap_host", "smtp_host"],
        "delivery": "injected",
        "mintable": False,
        "can_enter_box": True,
        "route_templates": [],
    },
]

INSERT = (
    f"INSERT INTO {SCHEMA}.connection_kinds "
    "(kind, auth_method, delivery, mintable, can_enter_box, secret_hosts, definition) "
    "VALUES (:kind, :auth_method, :delivery, :mintable, :can_enter_box, :secret_hosts, "
    "CAST(:definition AS jsonb)) "
    "ON CONFLICT (kind) DO UPDATE SET auth_method = EXCLUDED.auth_method, "
    "delivery = EXCLUDED.delivery, mintable = EXCLUDED.mintable, "
    "can_enter_box = EXCLUDED.can_enter_box, secret_hosts = EXCLUDED.secret_hosts, "
    "definition = EXCLUDED.definition"
)

SCHEMA_CHANGES: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.connection_kinds DROP CONSTRAINT connection_kinds_secret_hosts_check",
    f"ALTER TABLE {SCHEMA}.connection_kinds ADD CONSTRAINT connection_kinds_secret_hosts_check "
    "CHECK (cardinality(secret_hosts) > 0 "
    "OR jsonb_array_length(COALESCE(definition -> 'hosts_from', '[]'::jsonb)) > 0)",
    f"ALTER TABLE {SCHEMA}.connections ADD COLUMN settings jsonb NOT NULL DEFAULT '{{}}'::jsonb "
    "CHECK (jsonb_typeof(settings) = 'object')",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT UPDATE (name, enters_box, secret_hosts, limits, secret_id, status, last_tested_at, "
    f"last_test_error, updated_at) ON {SCHEMA}.connections TO oaf_app",
    f"GRANT INSERT (tenant_id, type, actor_kind, actor_id, payload) ON {SCHEMA}.outbox TO oaf_app",
)


def upgrade() -> None:
    for statement in SCHEMA_CHANGES:
        op.execute(statement)
    for kind in KINDS:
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
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
