# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The coverage guard against a migrated database: clean passes, every broken setup fails.

The negative controls port the spike's fourteen (``spikes/tenant-isolation/measure.py``) plus
``nc-definer-overload``. Phase 1 has no tenant table yet, so each control works on a fixture schema
built the way a module migration would (``m98_fixture``, owned by ``oaf_owner``, under the pinned
policy) and a manifest that lists it. The clean fixture passes first, so a control that fails
fails because of what it changed; each also names the finding it must produce.
"""

import dataclasses
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from unittest import mock

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import Connection

# The module, not the names it holds, because ``publish_chain`` below repoints ``EXTERNAL_DIR``:
# ``from ... import EXTERNAL_DIR`` would bind a second name to the same object here and leave the
# guard reading the original one, so the repoint would appear to work and change no answer.
from oaf_api.db.guard import migration_text
from oaf_api.db.guard.check import (
    _body_reaches,
    _is_external,
    _sql_code_only,
    _trigger_function_digest,
    check,
    pending_pins,
    unanchored_pins,
)
from oaf_api.db.guard.manifest import (
    APP,
    CURRENT_PHASE,
    EGRESS_WRITER,
    EVENT_JOB_ROLES_NEEDING_OAF_USAGE,
    M02_HAS_BUYERS,
    M02_HAS_BUYERS_SHIPPED,
    M10_BOXES,
    M10_DEFINER,
    M10_EGRESS_ALLOWLIST,
    M10_EGRESS_WRITER,
    M10_MAINTENANCE_LOGIN,
    MANIFEST,
    MINTING,
    NO_DELEGATION_CLAUSE,
    PHASE_HEADS,
    ROLES,
    TENANT_WALL,
    VAULT_LIFECYCLE,
    WORKER,
    DefinerPin,
    Manifest,
    SchemaUsagePin,
    TablePin,
    TriggerPin,
)
from oaf_api.db.guard.migration_text import (
    ExpectedFunction,
    MigrationTextError,
    body_digest,
    forget_external_chains,
    module_scripts,
    parse_functions,
)

from .conftest import Install, admin, migrate_cli

# The generator is a script rather than part of the package, so ``scripts/`` goes on ``sys.path``
# and it is imported by name. Not the ``spec_from_file_location`` dance this file uses for a
# migration module -- that is needed only because those module names begin with a digit. Worth
# stating because the two look interchangeable and are not: this one leaves ``scripts/`` first on
# ``sys.path`` for the rest of the session.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
import gen_external_chain  # noqa: E402

FIXTURE_TABLES = (
    "m98_fixture.items",
    "m98_fixture.events",
    "m98_fixture.events_p1",
    "m98_fixture.events_p2",
)
FIXTURE_MANIFEST: Manifest = dataclasses.replace(
    MANIFEST,
    tables={
        **MANIFEST.tables,
        **{t: TablePin(policy=TENANT_WALL, migration=None) for t in FIXTURE_TABLES},
    },
    # The fixture schema grants oaf_app USAGE, as a module migration would, so the fixture
    # manifest declares it the same way it declares the fixture's tables. Without this the
    # schema-usage check reports it, correctly: a schema the application login can enter that
    # nothing pinned is exactly what that check is for.
    schema_usage=(
        *MANIFEST.schema_usage,
        SchemaUsagePin(schema="m98_fixture", roles=frozenset({"oaf_app"}), migration=None),
    ),
)

_WALL = "tenant_id = (SELECT oaf.current_tenant())"
FIXTURE_SQL = [
    "SET ROLE oaf_owner",
    "CREATE SCHEMA m98_fixture",
    "CREATE TABLE m98_fixture.items (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
    "tenant_id uuid NOT NULL, name text)",
    "CREATE TABLE m98_fixture.events (id bigint NOT NULL, tenant_id uuid NOT NULL) "
    "PARTITION BY RANGE (id)",
    "CREATE TABLE m98_fixture.events_p1 PARTITION OF m98_fixture.events "
    "FOR VALUES FROM (0) TO (1000)",
    "CREATE TABLE m98_fixture.events_p2 PARTITION OF m98_fixture.events "
    "FOR VALUES FROM (1000) TO (MAXVALUE)",
    *(
        stmt
        for t in FIXTURE_TABLES
        for stmt in (
            f"CREATE POLICY tenant_wall ON {t} USING ({_WALL}) WITH CHECK ({_WALL})",
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
        )
    ),
    "CREATE VIEW m98_fixture.items_v WITH (security_invoker = true) AS "
    "SELECT id, tenant_id, name FROM m98_fixture.items",
    "GRANT USAGE ON SCHEMA m98_fixture TO oaf_app",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON m98_fixture.items, m98_fixture.events TO oaf_app",
    "GRANT SELECT ON m98_fixture.items_v TO oaf_app",
    "RESET ROLE",
]

TRUSTING_MINT = """CREATE FUNCTION oaf.mint_api_key(p_hash text, p_tenant uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO oaf.credentials (hash, tenant_id, kind) VALUES (p_hash, p_tenant, 'api_key');
  RETURN NULL;
END
$$"""
TRUSTING_ENQUEUE = """CREATE FUNCTION oaf.enqueue_job(p_tenant uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE j uuid;
BEGIN
  INSERT INTO oaf.jobs (tenant_id, kind) VALUES (p_tenant, 'tenant_job') RETURNING id INTO j;
  RETURN j;
END
$$"""
SETTING_TENANT = """CREATE OR REPLACE FUNCTION oaf.current_tenant() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN NULLIF(current_setting('app.tenant_id', true), '')::uuid;
END
$$"""


@dataclass(frozen=True)
class Control:
    name: str
    plant: Callable[[str], list[str]]  # database name -> statements, run as the administrator
    expect: tuple[str, ...]  # a finding containing each of these must be reported
    undo: tuple[str, ...] = ()  # cluster-wide changes to revert after the database is dropped


NEGATIVE_CONTROLS = [
    Control(
        "nc-rls-disabled",
        lambda db: ["ALTER TABLE m98_fixture.items DISABLE ROW LEVEL SECURITY"],
        ("m98_fixture.items: row level security enabled=False",),
    ),
    Control(
        "nc-app-is-owner",
        lambda db: ["ALTER TABLE m98_fixture.items OWNER TO oaf_app"],
        ("role oaf_app: application role owns relation m98_fixture.items",),
    ),
    Control(
        "nc-app-bypassrls",
        lambda db: ["ALTER ROLE oaf_app BYPASSRLS"],
        ("role oaf_app: bypassrls=True (pinned False)",),
        undo=("ALTER ROLE oaf_app NOBYPASSRLS",),
    ),
    Control(
        "nc-fail-open-policy",
        lambda db: [
            "ALTER POLICY tenant_wall ON m98_fixture.items "
            "USING (tenant_id = COALESCE((SELECT oaf.current_tenant()), tenant_id)) "
            "WITH CHECK (tenant_id = COALESCE((SELECT oaf.current_tenant()), tenant_id))"
        ],
        ("m98_fixture.items.tenant_wall: permissive=True",),
    ),
    Control(
        # The spike's control set the scope per session in code; its catalog form is a scope
        # setting baked in as a role default, which applies to every session.
        "nc-session-set",
        lambda db: [
            f"ALTER ROLE oaf_app IN DATABASE {db} "
            "SET app.tenant_id = '00000000-0000-0000-0000-00000000000b'"
        ],
        ("setting app.tenant_id: a default for oaf_app",),
    ),
    Control(
        "nc-plain-setting",
        lambda db: [
            "ALTER POLICY tenant_wall ON m98_fixture.items "
            "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) "
            "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"
        ],
        ("m98_fixture.items.tenant_wall: permissive=True",),
    ),
    Control(
        "nc-view-bypass-owner",
        lambda db: [
            "CREATE ROLE t5_reporting NOLOGIN BYPASSRLS",
            "GRANT USAGE ON SCHEMA m98_fixture TO t5_reporting",
            "GRANT SELECT ON m98_fixture.items TO t5_reporting",
            "CREATE VIEW m98_fixture.items_report AS "
            "SELECT id, tenant_id, name FROM m98_fixture.items",
            "ALTER VIEW m98_fixture.items_report OWNER TO t5_reporting",
            "GRANT SELECT ON m98_fixture.items_report TO oaf_app",
        ],
        ("m98_fixture.items_report: reachable view without security_invoker",),
        undo=("DROP ROLE IF EXISTS t5_reporting",),
    ),
    Control(
        "nc-no-force",
        lambda db: ["ALTER TABLE m98_fixture.items NO FORCE ROW LEVEL SECURITY"],
        ("m98_fixture.items: row level security enabled=True forced=False",),
    ),
    Control(
        "nc-no-force-definer-view",
        lambda db: [
            "ALTER TABLE m98_fixture.items NO FORCE ROW LEVEL SECURITY",
            "SET ROLE oaf_owner",
            "CREATE VIEW m98_fixture.items_owner_v AS "
            "SELECT id, tenant_id, name FROM m98_fixture.items",
            "GRANT SELECT ON m98_fixture.items_owner_v TO oaf_app",
            "RESET ROLE",
        ],
        (
            "m98_fixture.items: row level security enabled=True forced=False",
            "m98_fixture.items_owner_v: reachable view without security_invoker",
        ),
    ),
    Control(
        "nc-extra-policy-true",
        lambda db: ["CREATE POLICY debug_open ON m98_fixture.items USING (true)"],
        ("m98_fixture.items: 2 policies",),
    ),
    Control(
        "nc-partition-no-rls",
        lambda db: [
            "DROP POLICY tenant_wall ON m98_fixture.events_p1",
            "ALTER TABLE m98_fixture.events_p1 NO FORCE ROW LEVEL SECURITY",
            "ALTER TABLE m98_fixture.events_p1 DISABLE ROW LEVEL SECURITY",
            "GRANT SELECT ON m98_fixture.events_p1 TO oaf_app",
        ],
        (
            "m98_fixture.events_p1: row level security enabled=False",
            "m98_fixture.events_p1: 0 policies",
        ),
    ),
    Control(
        "nc-worker-app-can-dequeue",
        lambda db: ["GRANT EXECUTE ON FUNCTION oaf.dequeue_job() TO oaf_app"],
        ("definer oaf.dequeue_job(): executable by oaf_app (not allowlisted)",),
    ),
    Control(
        "nc-mint-trusts-argument",
        lambda db: [
            # The real minter takes the expiry since oaf-api#16; the control replaces it with a
            # form that trusts a tenant argument, so it has to drop the signature that exists.
            "DROP FUNCTION oaf.mint_api_key(text, timestamptz)",
            "DROP FUNCTION oaf.enqueue_job()",
            "SET ROLE oaf_owner",
            TRUSTING_MINT,
            TRUSTING_ENQUEUE,
            "REVOKE EXECUTE ON FUNCTION oaf.mint_api_key(text, uuid), oaf.enqueue_job(uuid) "
            "FROM PUBLIC",
            "GRANT EXECUTE ON FUNCTION oaf.mint_api_key(text, uuid), oaf.enqueue_job(uuid) "
            "TO oaf_app",
            "RESET ROLE",
        ],
        (
            "definer oaf.mint_api_key(text,uuid): not in the manifest",
            "definer oaf.enqueue_job(uuid): not in the manifest",
            "definer oaf.mint_api_key(text,timestamp with time zone): missing",
            "definer oaf.enqueue_job(): missing",
        ),
    ),
    Control(
        "nc-rewritten-current-tenant",
        lambda db: [SETTING_TENANT],
        ("definer oaf.current_tenant(): body differs from the reviewed migration text",),
    ),
    Control(
        "nc-definer-overload",
        lambda db: [
            "SET ROLE oaf_owner",
            TRUSTING_MINT,
            "REVOKE EXECUTE ON FUNCTION oaf.mint_api_key(text, uuid) FROM PUBLIC",
            "GRANT EXECUTE ON FUNCTION oaf.mint_api_key(text, uuid) TO oaf_app",
            "RESET ROLE",
        ],
        (
            "definer oaf.mint_api_key(text,uuid): executable by oaf_app (not allowlisted)",
            "definer oaf.mint_api_key(text,uuid): not in the manifest",
        ),
    ),
]


# One control per ``oaf_tenancy`` definer of m02_tenancy/0002_tenancy_definers, all the same case:
# **the target taken from an argument**. R21 step 2 is the one step a reader cannot check by
# looking at a signature -- every one of these keeps its name, its arguments, its return type, its
# volatility, its owner, its grantees and its SECURITY DEFINER, and differs only in that it writes
# to or reads the id it was handed instead of the id it verified. That is exactly the change the
# body pin exists to catch, so each must produce ``body differs from the reviewed migration text``.
#
# ``create_personal_tenant`` is in the list although it takes no target: its trusting form takes
# the **tenant id** from a caller rather than generating one, which is the same defect wearing a
# different argument.
_TENANCY_TRUSTING: tuple[tuple[str, str, str], ...] = (
    (
        "create-personal-tenant",
        """CREATE OR REPLACE FUNCTION m02_tenancy.create_personal_tenant(p_name text,
    p_language text, p_owner_user uuid, p_setup_token text)
RETURNS TABLE (tenant_id uuid, lifecycle_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE new_op uuid;
BEGIN
  INSERT INTO m02_tenancy.tenants (id, name, kind, default_language)
  VALUES (p_setup_token::uuid, p_name, 'standard', p_language);
  INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (p_setup_token::uuid, 'active');
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id)
  VALUES (p_setup_token::uuid, 'create', 'signup', p_owner_user) RETURNING id INTO new_op;
  RETURN QUERY SELECT p_setup_token::uuid, new_op;
END
$$""",
        "m02_tenancy.create_personal_tenant(text,text,uuid,text)",
    ),
    (
        "create-buyer-tenant",
        """CREATE OR REPLACE FUNCTION m02_tenancy.create_buyer_tenant(p_name text, p_language text)
RETURNS TABLE (tenant_id uuid, lifecycle_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE new_tenant uuid; new_op uuid;
BEGIN
  new_tenant := gen_random_uuid();
  INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id, default_language)
  VALUES (new_tenant, p_name, 'buyer', p_language::uuid, p_language);
  INSERT INTO oaf.tenant_links (tenant_id, parent_id, state)
  VALUES (new_tenant, p_language::uuid, 'active');
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by")
  VALUES (new_tenant, 'create', 'publisher') RETURNING id INTO new_op;
  RETURN QUERY SELECT new_tenant, new_op;
END
$$""",
        "m02_tenancy.create_buyer_tenant(text,text)",
    ),
    (
        "list-buyer-tenants",
        """CREATE OR REPLACE FUNCTION m02_tenancy.list_buyer_tenants(p_after text,
    p_limit integer, p_state text)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t
      JOIN oaf.tenant_links l ON l.tenant_id = t.id
     WHERE l.parent_id = p_after::uuid
     ORDER BY t.id LIMIT COALESCE(p_limit, 50);
END
$$""",
        "m02_tenancy.list_buyer_tenants(text,integer,text)",
    ),
    (
        "get-buyer-tenant",
        """CREATE OR REPLACE FUNCTION m02_tenancy.get_buyer_tenant(p_buyer uuid)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = p_buyer;
END
$$""",
        "m02_tenancy.get_buyer_tenant(uuid)",
    ),
    (
        "set-buyer-suspended",
        """CREATE OR REPLACE FUNCTION m02_tenancy.set_buyer_suspended(p_buyer uuid,
    p_suspended boolean, p_reason text)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE m02_tenancy.tenants t
     SET state = 'suspended', suspended_at = now(), suspended_by = 'publisher'
   WHERE t.id = p_buyer;
  UPDATE oaf.tenant_links l
     SET state = 'suspended', suspended_by = 'publisher' WHERE l.tenant_id = p_buyer;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = p_buyer;
END
$$""",
        "m02_tenancy.set_buyer_suspended(uuid,boolean,text)",
    ),
    (
        "set-workspace-suspended-as-operator",
        """CREATE OR REPLACE FUNCTION m02_tenancy.set_workspace_suspended_as_operator(
    p_workspace uuid, p_suspended boolean, p_reason text)
RETURNS TABLE (id uuid, name text, kind text, state text, created_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE m02_tenancy.tenants t
     SET state = 'suspended', suspended_at = now(), suspended_by = 'operator'
   WHERE t.id = p_workspace;
  UPDATE oaf.tenant_links l
     SET state = 'suspended', suspended_by = 'operator' WHERE l.tenant_id = p_workspace;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.created_at
      FROM m02_tenancy.tenants t WHERE t.id = p_workspace;
END
$$""",
        "m02_tenancy.set_workspace_suspended_as_operator(uuid,boolean,text)",
    ),
    (
        "set-workspace-publisher-status",
        """CREATE OR REPLACE FUNCTION m02_tenancy.set_workspace_publisher_status(p_workspace uuid,
    p_is_publisher boolean)
RETURNS TABLE (id uuid, name text, kind text, state text, created_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE m02_tenancy.tenants t SET is_publisher = p_is_publisher WHERE t.id = p_workspace;
  UPDATE oaf.tenant_links l SET is_publisher = p_is_publisher WHERE l.tenant_id = p_workspace;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.created_at
      FROM m02_tenancy.tenants t WHERE t.id = p_workspace;
END
$$""",
        "m02_tenancy.set_workspace_publisher_status(uuid,boolean)",
    ),
    (
        "list-workspaces-for-operator",
        """CREATE OR REPLACE FUNCTION m02_tenancy.list_workspaces_for_operator(p_after text,
    p_limit integer, p_state text)
RETURNS TABLE (id uuid, name text, kind text, state text, created_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.created_at
      FROM m02_tenancy.tenants t
     WHERE t.id = p_after::uuid
     ORDER BY t.id LIMIT COALESCE(p_limit, 50);
END
$$""",
        "m02_tenancy.list_workspaces_for_operator(text,integer,text)",
    ),
)

NEGATIVE_CONTROLS += [
    Control(
        f"nc-tenancy-target-from-arg-{name}",
        # The function is owned by oaf_tenancy, so only that role may replace it. The role cannot
        # log in; the administrator reaches it with SET ROLE, which is also the only way a planted
        # body could get there in the first place. CREATE OR REPLACE also needs CREATE on the
        # schema, which the migration revokes once the ownership is handed over, so the control
        # borrows it for the one statement and gives it back -- the same momentary grant, and a
        # reminder that revoking it is what makes this hard to do by accident.
        (
            lambda d, stmt=statement: [
                "GRANT CREATE ON SCHEMA m02_tenancy TO oaf_tenancy",
                "SET ROLE oaf_tenancy",
                stmt,
                "RESET ROLE",
                "REVOKE CREATE ON SCHEMA m02_tenancy FROM oaf_tenancy",
            ]
        ),
        (f"definer {pin}: body differs from the reviewed migration text",),
    )
    for name, statement, pin in _TENANCY_TRUSTING
]


# The deletion, restore and grace-end purge definers (m02_tenancy/0012_deletion_definers,
# oaf-api#124). One control per invariant a reader cannot see from a signature: the three
# lifecycle bodies each with the one check removed that makes them a wall (the target from the
# argument, the kind check, the grace), and the three purge definers each with a widening a body
# pin cannot see -- handed back to oaf_owner, whose purge matches no row under FORCE row-level
# security and reports success (oaf-api#109), or executable by the API.
_DELETION_TRUSTING: tuple[tuple[str, str, str], ...] = (
    (
        "delete-buyer-tenant",
        """CREATE OR REPLACE FUNCTION m02_tenancy.delete_buyer_tenant(p_buyer uuid)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE m02_tenancy.tenants t
     SET state = 'deleted', deleted_at = now(), purge_after = now() + interval '30 days'
   WHERE t.id = p_buyer;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = p_buyer;
END
$$""",
        "m02_tenancy.delete_buyer_tenant(uuid)",
    ),
    (
        "delete-current-tenant-any-kind",
        """CREATE OR REPLACE FUNCTION m02_tenancy.delete_current_tenant(p_confirm_name text)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE m02_tenancy.tenants t
     SET state = 'deleted', deleted_at = now(), purge_after = now() + interval '30 days'
   WHERE t.id = oaf.current_tenant();
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = oaf.current_tenant();
END
$$""",
        "m02_tenancy.delete_current_tenant(text)",
    ),
    (
        "restore-current-tenant-no-grace",
        """CREATE OR REPLACE FUNCTION m02_tenancy.restore_current_tenant()
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz, key_job_enqueued boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE m02_tenancy.tenants t
     SET state = 'active', deleted_at = NULL, purge_after = NULL
   WHERE t.id = oaf.current_tenant();
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after,
           false
      FROM m02_tenancy.tenants t WHERE t.id = oaf.current_tenant();
END
$$""",
        "m02_tenancy.restore_current_tenant()",
    ),
)
_PURGE_DEFINERS = (
    "oaf.claim_grace_end_purge()",
    "oaf.complete_grace_end_purge(uuid)",
    "oaf.tenant_purge_claimed(uuid)",
    # oaf-api#219: what A25 is passing over. Handed back to oaf_owner it would count under FORCE
    # row-level security with no tenant credential and report zero, which reads as "nothing held".
    "oaf.count_purges_held_by_buyers()",
)

NEGATIVE_CONTROLS += [
    Control(
        f"nc-deletion-{name}",
        (
            lambda d, stmt=statement: [
                "GRANT CREATE ON SCHEMA m02_tenancy TO oaf_tenancy",
                "SET ROLE oaf_tenancy",
                stmt,
                "RESET ROLE",
                "REVOKE CREATE ON SCHEMA m02_tenancy FROM oaf_tenancy",
            ]
        ),
        (f"definer {pin}: body differs from the reviewed migration text",),
    )
    for name, statement, pin in _DELETION_TRUSTING
]
NEGATIVE_CONTROLS += [
    Control(
        f"nc-purge-owner-{sig.split('.')[1].split('(')[0]}",
        lambda d, s=sig: [f"ALTER FUNCTION {s} OWNER TO oaf_owner"],
        (f"definer {sig}: owner oaf_owner (pinned oaf_purge)",),
    )
    for sig in _PURGE_DEFINERS
]
NEGATIVE_CONTROLS += [
    Control(
        f"nc-purge-executable-by-app-{sig.split('.')[1].split('(')[0]}",
        lambda d, s=sig: [f"GRANT EXECUTE ON FUNCTION {s} TO oaf_app"],
        (f"definer {sig}: executable by oaf_app (not allowlisted)",),
    )
    for sig in _PURGE_DEFINERS
]


# M3's installation-scope definers (oaf-api#115): each one handed back to the migration owner, which
# would leave its body running with oaf_owner's privileges instead of the narrow owner's.
_INSTALLATION_DEFINERS = (
    "m03_vault.create_initial_master_key(text,text,bytea,interval,boolean,bytea)",
    "m03_vault.confirm_master_key_backup(text)",
    "m03_vault.destroy_retired_master_key(text,interval,interval)",
    "m03_vault.rotation_counts()",
    # A125 (oaf-api#118).
    "m03_vault.master_key_status(text)",
    # The key check restore compares (oaf-api#118 round 1).
    "m03_vault.master_key_check(text)",
    # A112-A119 (oaf-api#117).
    "m03_vault.register_master_key(text,bytea)",
    "m03_vault.activate_master_key(text,interval)",
    "m03_vault.master_rewrap_batch(text,uuid,integer,integer)",
    "m03_vault.rewrap_tenant_key(uuid,integer,text,text,bytea)",
    "m03_vault.rewrap_installation_key(integer,text,text,bytea)",
    "m03_vault.begin_installation_key_rotation(integer,bytea,text)",
    "m03_vault.installation_reencrypt_batch(uuid,integer)",
    "m03_vault.reencrypt_installation_secret(uuid,integer,bytea,integer,bytea,bytea)",
    # A123, A124 (oaf-api#137).
    "m03_vault.report_sealed_values(text,jsonb,integer)",
    "m03_vault.destroy_retired_installation_key(integer)",
)

NEGATIVE_CONTROLS += [
    Control(
        f"nc-installation-definer-owner-{sig.split('.')[1].split('(')[0]}",
        lambda d, s=sig: [f"ALTER FUNCTION {s} OWNER TO oaf_owner"],
        (f"definer {sig}: owner oaf_owner (pinned oaf_vault_installation)",),
    )
    for sig in _INSTALLATION_DEFINERS
]
# A126 (oaf-api#118): handed back to the migration owner, its body would read oaf.lifecycle_ops
# with oaf_owner's privileges instead of the job owner's.
NEGATIVE_CONTROLS.append(
    Control(
        "nc-job-owner-definer-owner-pending_signup_key_count",
        lambda d: [
            "ALTER FUNCTION m03_vault.pending_signup_key_count(interval) OWNER TO oaf_owner"
        ],
        (
            "definer m03_vault.pending_signup_key_count(interval): owner oaf_owner "
            "(pinned oaf_vault_job_owner)",
        ),
    )
)

# M03 OQ 7 (oaf-api#137). The sealed-value reports are an installation table: a grant to an
# application role is named twice (unpinned, and an installation table reached), and the table gone
# is a finding. A124 with its gate removed is a body that differs from the reviewed text.
_HOLDERS = "m03_vault.installation_key_holders"
_OQ7_CONTROLS = [
    Control(
        "nc-installation-key-holders-readable-by-app",
        lambda d: [f"GRANT SELECT ON {_HOLDERS} TO oaf_app"],
        (
            f"{_HOLDERS}: reachable table not in the manifest",
            f"{_HOLDERS}: installation table reachable by application role oaf_app",
        ),
    ),
    Control(
        "nc-installation-key-holders-column-to-worker",
        lambda d: [f"GRANT SELECT (count) ON {_HOLDERS} TO oaf_worker"],
        (f"{_HOLDERS}: installation table reachable by application role oaf_worker",),
    ),
    Control(
        "nc-installation-key-holders-missing",
        lambda d: [f"DROP TABLE {_HOLDERS}"],
        (f"{_HOLDERS}: in the manifest but missing",),
    ),
    Control(
        "nc-destroy-retired-installation-key-ungated",
        # The administrator may replace a function it does not own; the owner stays.
        lambda d: [
            """CREATE OR REPLACE FUNCTION m03_vault.destroy_retired_installation_key(
    p_version integer)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  DELETE FROM m03_vault.installation_keys i WHERE i.key_version = p_version;
END
$$"""
        ],
        (
            "definer m03_vault.destroy_retired_installation_key(integer): body differs from the "
            "reviewed migration text",
        ),
    ),
]
NEGATIVE_CONTROLS += _OQ7_CONTROLS

# A158-A160 (oaf-api#348): the tenant-key rotation's definers. Two controls each. The body with the
# one check removed that makes it safe -- A158 without its tenant filter, A159 without the
# old-version-and-nonce match that keeps a stale re-encryption off a newer value, A160 without the
# gate that refuses while a secret references the version -- and the owner moved to a role that
# bypasses row-level security, under which a missing tenant filter would reach every tenant.
_TENANT_ROTATION_BODIES: tuple[tuple[str, str, str], ...] = (
    (
        "tenant-reencrypt-batch-every-tenant",
        """CREATE OR REPLACE FUNCTION m03_vault.tenant_reencrypt_batch(p_cursor uuid,
                                                                 p_limit integer)
RETURNS TABLE (secret_id uuid, key_version integer, nonce bytea, ciphertext bytea,
               row_master_key_id text, row_wrapped_dek bytea, current_version integer,
               current_master_key_id text, current_wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT x.id, x.key_version, x.nonce, x.ciphertext, k.master_key_id, k.wrapped_dek,
           x.key_version, k.master_key_id, k.wrapped_dek
      FROM m03_vault.secrets x
      JOIN m03_vault.tenant_keys k ON k.tenant_id = x.tenant_id AND k.key_version = x.key_version
     ORDER BY x.id LIMIT p_limit;
END
$$""",
        "m03_vault.tenant_reencrypt_batch(uuid,integer)",
    ),
    (
        "reencrypt-tenant-secret-overwrites-newer-value",
        """CREATE OR REPLACE FUNCTION m03_vault.reencrypt_tenant_secret(p_id uuid,
    p_old_version integer, p_old_nonce bytea, p_new_version integer, p_new_nonce bytea,
    p_ciphertext bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE m03_vault.secrets x
     SET key_version = p_new_version, nonce = p_new_nonce, ciphertext = p_ciphertext
   WHERE x.tenant_id = oaf.current_tenant() AND x.id = p_id;
  RETURN FOUND;
END
$$""",
        "m03_vault.reencrypt_tenant_secret(uuid,integer,bytea,integer,bytea,bytea)",
    ),
    (
        "delete-tenant-key-version-ungated",
        """CREATE OR REPLACE FUNCTION m03_vault.delete_tenant_key_version(p_version integer)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  DELETE FROM m03_vault.secrets x
   WHERE x.tenant_id = oaf.current_tenant() AND x.key_version = p_version;
  DELETE FROM m03_vault.tenant_keys k
   WHERE k.tenant_id = oaf.current_tenant() AND k.key_version = p_version;
END
$$""",
        "m03_vault.delete_tenant_key_version(integer)",
    ),
)

NEGATIVE_CONTROLS += [
    Control(
        f"nc-tenant-rotation-{name}",
        # oaf_owner owns these and the schema, so it alone may replace them; the administrator
        # reaches it with SET ROLE.
        lambda d, stmt=statement: ["SET ROLE oaf_owner", stmt, "RESET ROLE"],
        (f"definer {pin}: body differs from the reviewed migration text",),
    )
    for name, statement, pin in _TENANT_ROTATION_BODIES
]
NEGATIVE_CONTROLS += [
    Control(
        f"nc-tenant-rotation-owner-{pin.split('.')[1].split('(')[0]}",
        lambda d, s=pin: [f"ALTER FUNCTION {s} OWNER TO oaf_vault_lifecycle"],
        (f"definer {pin}: owner oaf_vault_lifecycle (pinned oaf_owner)",),
    )
    for _, _, pin in _TENANT_ROTATION_BODIES
]


# Phase 2's four controls (oaf-api#25). Each plants the widening its name says on a database where
# the definer or table it widens does not exist yet -- none of their modules has landed -- so each
# names the finding of the rule that catches **that** widening, not merely the landing rule that
# would refuse any object there.
_FIRING_OUTCOME_PINNED = "TABLE(committed boolean, run_id uuid)"
_CLAIM_EXPIRED_PINNED = (
    "TABLE(run_id uuid, tenant_id uuid, fencing bigint, box_id text, outcome text)"
)


def _definer_as(owner: str, grantee: str, signature: str, statement: str) -> list[str]:
    """Create a definer as ``oaf_owner`` and hand it to ``owner`` with ``grantee``'s EXECUTE, the
    way a module's migration does."""
    return [
        "SET ROLE oaf_owner",
        statement,
        f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC",
        f"GRANT EXECUTE ON FUNCTION {signature} TO {grantee}",
        "RESET ROLE",
        f"ALTER FUNCTION {signature} OWNER TO {owner}",
    ]


PHASE_2_CONTROLS = [
    Control(
        # A12 claims across tenants with no argument at all (M09 I3); a form that takes the tenant
        # is a different signature nobody pinned, and its grant to the worker is not allowlisted.
        "nc-claim-run-target-from-arg",
        lambda d: _definer_as(
            "m09_orchestrator_definer",
            "oaf_worker",
            "oaf.claim_run(uuid)",
            "CREATE FUNCTION oaf.claim_run(p_tenant uuid) RETURNS TABLE (run_id uuid, "
            "tenant_id uuid) LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
            "SET search_path = pg_catalog AS $$ BEGIN RETURN QUERY SELECT NULL::uuid, p_tenant; "
            "END $$",
        ),
        (
            "definer oaf.claim_run(uuid): not in the manifest",
            "definer oaf.claim_run(uuid): executable by oaf_worker (not allowlisted)",
        ),
    ),
    Control(
        # A84's owner reads file_links and never writes them (Ruling T9): the bounded-role rule.
        "nc-link-lookup-update-grant",
        lambda d: [
            # The table is M18's own since oaf-api#29, with SELECT already granted to its owner.
            "SET ROLE oaf_owner",
            "GRANT UPDATE ON m18_files.file_links TO m18_link_lookup",
            "RESET ROLE",
        ],
        (
            "role m18_link_lookup: holds UPDATE on m18_files.file_links "
            "(bounded to SELECT on m18_files.file_links)",
        ),
    ),
    Control(
        # A100 returns only committed / not committed and the run id: the result pin.
        "nc-firing-outcome-tenant-return",
        lambda d: _definer_as(
            "m11_triggers_definer",
            "oaf_worker",
            "oaf.firing_outcome(uuid)",
            "CREATE FUNCTION oaf.firing_outcome(p_firing uuid) RETURNS TABLE (committed boolean, "
            "run_id uuid, tenant_id uuid) LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
            "SET search_path = pg_catalog AS $$ BEGIN RETURN QUERY SELECT false, p_firing, "
            "NULL::uuid; END $$",
        ),
        (
            "definer oaf.firing_outcome(uuid): returns TABLE(committed boolean, run_id uuid, "
            f"tenant_id uuid) (pinned {_FIRING_OUTCOME_PINNED})",
        ),
    ),
    Control(
        # A21, the lease reaper the run worker sweeps with: ids, the fencing generation,
        # the box and the outcome, never the claimed run's input.
        "nc-sweep-claim-returns-run-input",
        lambda d: _definer_as(
            "m09_orchestrator_definer",
            "oaf_maint",
            "oaf.claim_expired_runs()",
            "CREATE FUNCTION oaf.claim_expired_runs() RETURNS TABLE (run_id uuid, tenant_id uuid, "
            "fencing bigint, box_id text, outcome text, input jsonb) LANGUAGE plpgsql VOLATILE "
            "SECURITY DEFINER SET search_path = pg_catalog AS $$ BEGIN RETURN; END $$",
        ),
        (
            "definer oaf.claim_expired_runs(): returns TABLE(run_id uuid, tenant_id uuid, "
            "fencing bigint, box_id text, outcome text, input jsonb) "
            f"(pinned {_CLAIM_EXPIRED_PINNED})",
        ),
    ),
]
NEGATIVE_CONTROLS += PHASE_2_CONTROLS

# M8's A76 and A77 (oaf-api#70), one control each. A77's tenant comes from M8's own event row; a
# form that takes it from an argument is a signature nobody pinned, and its grant to the worker is
# not allowlisted. A76 reads every tenant's outbox, so a grant of it to the API login is reported.
M08_CONTROLS = [
    Control(
        "nc-m08-event-job-target-from-arg",
        lambda d: _definer_as(
            "m08_workflows_event_jobs",
            "oaf_worker",
            "m08_workflows.enqueue_event_job(uuid,text,uuid)",
            "CREATE FUNCTION m08_workflows.enqueue_event_job(p_event uuid, p_consumer text, "
            "p_tenant uuid) RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
            "SET search_path = pg_catalog AS $$ BEGIN "
            "RETURN oaf.enqueue_event_job_row(p_tenant, p_consumer, p_event); END $$",
        ),
        (
            "definer m08_workflows.enqueue_event_job(uuid,text,uuid): not in the manifest",
            "definer m08_workflows.enqueue_event_job(uuid,text,uuid): executable by oaf_worker "
            "(not allowlisted)",
        ),
    ),
    Control(
        "nc-m08-read-outbox-api-grant",
        lambda d: [
            "SET ROLE m08_workflows_outbox_reader",
            "GRANT EXECUTE ON FUNCTION m08_workflows.read_outbox(bigint, integer) TO oaf_app",
            "RESET ROLE",
        ],
        (
            "definer m08_workflows.read_outbox(bigint,integer): executable by oaf_app "
            "(not allowlisted)",
        ),
    ),
]
NEGATIVE_CONTROLS += M08_CONTROLS


def _run(conn: psycopg.Connection, statements: list[str]) -> None:
    for statement in statements:
        conn.execute(statement)  # type: ignore[arg-type]


@pytest.fixture
def fixture_schema(superuser: psycopg.Connection) -> psycopg.Connection:
    _run(superuser, FIXTURE_SQL)
    return superuser


def _findings(
    conn: Connection, manifest: Manifest = MANIFEST, phase: int = CURRENT_PHASE
) -> list[str]:
    try:
        return check(conn, manifest, phase=phase)
    finally:
        conn.rollback()


def _assert_reported(findings: list[str], *expected: str) -> None:
    for want in expected:
        assert any(want in f for f in findings), f"{want!r} not in {findings}"


# Where the artefacts this release carries live, captured before a test points the guard elsewhere.
_CHECKED_IN_DIR = migration_text.EXTERNAL_DIR


def publish_chain(tmp_path: pathlib.Path, revisions: dict[str, object]) -> pathlib.Path:
    """Point the guard at a chain artefact this test publishes, for the duration of the test.

    A consequence of oaf-api#192 worth stating: a test that stamps an external module at a
    revision must publish a chain describing it, or it is simulating a world this release does not
    describe -- and the guard then says so, correctly. Every fixture below that simulates their
    ``0002`` publishes it here, with digests taken from the fixture's own SQL by the same function
    the generator uses, so it tests the fixture's bodies rather than whatever the checked-in
    artefact happens to carry.
    """
    directory = tmp_path / "external"
    directory.mkdir(exist_ok=True)
    (directory / "m10_runner.json").write_text(
        json.dumps(
            {
                "module": "m10_runner",
                "generated_from": "fixture",
                "normalisation": migration_text.NORMALISATION,
                "revisions": revisions,
            }
        ),
        encoding="utf-8",
    )
    # The other external module's chain is not this fixture's subject, so it is carried over as
    # checked in; without it every pin of that module would read as undescribed and the notes
    # these tests assert on would no longer be the only ones.
    for artefact in _CHECKED_IN_DIR.glob("*.json"):
        if artefact.name != "m10_runner.json":
            shutil.copy(artefact, directory / artefact.name)
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    return directory


def publish_chain_before_0002(tmp_path: pathlib.Path) -> pathlib.Path:
    """The chain as this release published it before oaf-runner shipped ``0002``: ``0001`` alone.

    The live artefact describes ``0002`` now, so the notes about a pin naming an undescribed
    revision no longer arise from it. The tests of those notes plant this instead -- the exact
    artefact that produced them -- rather than lose their subject.
    """
    return publish_chain(tmp_path, {"0001_egress_allowlist": {"parents": [], "definers": {}}})


@pytest.fixture(autouse=True)
def _restore_published_chains() -> Iterator[None]:
    """Put ``EXTERNAL_DIR`` back after every test, and drop the caches either way.

    Without this a test that publishes a chain leaves the guard pointed at a temporary directory
    that no longer exists, and the next test reads whatever that does -- one test's setup becoming
    another's silent precondition, which is the fault this file keeps finding elsewhere.
    """
    original = migration_text.EXTERNAL_DIR
    try:
        yield
    finally:
        migration_text.EXTERNAL_DIR = original
        forget_external_chains()


def _definer_entry(sql: str, signature: str, volatility: str) -> dict[str, object]:
    """One published definer: what parse_functions reads, with the body replaced by its digest."""
    parsed = parse_functions(f'X = """{sql}"""', "fixture")
    expected = parsed[signature]
    assert expected.body is not None
    # ``volatility`` is passed in rather than taken from the parse, and then checked against it.
    # Written at the call site it says what the pin expects; checked here it cannot drift from the
    # SQL beside it. Taking it from the parse alone would make every volatility agree by
    # construction, which is the shape this file keeps finding in its own fixtures.
    assert expected.volatility == volatility, (signature, expected.volatility, volatility)
    return {
        "security_definer": expected.security_definer,
        "language": expected.language,
        "volatility": expected.volatility,
        "proconfig": expected.proconfig,
        "body_digest": body_digest(expected.body),
    }


def test_guard_passes_clean_install(owner_conn: Connection) -> None:
    assert check(owner_conn, MANIFEST, phase=CURRENT_PHASE) == []


# --- trigger pins (oaf-api#444) ----------------------------------------------------------------
#
# A guard trigger on a table the application login can write is protection only while it exists,
# is enabled and fires as pinned. None of that is a privilege, so these controls plant each way it
# can quietly stop protecting, on a fixture trigger shaped like 0003l's cap triggers.

FIXTURE_TRIGGER_FUNCTION = """CREATE FUNCTION m98_fixture.items_guard() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $items_guard$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'items: an operator session is required' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$items_guard$"""
_FIXTURE_TRIGGER = (
    "CREATE TRIGGER items_operator_only BEFORE INSERT OR UPDATE ON m98_fixture.items "
    "FOR EACH ROW EXECUTE FUNCTION m98_fixture.items_guard()"
)


def _fixture_trigger_digest() -> str:
    parsed = parse_functions(f'X = """{FIXTURE_TRIGGER_FUNCTION}"""', "fixture")
    found = parsed["m98_fixture.items_guard()"]
    assert found.body is not None and not found.security_definer
    return body_digest(found.body)


TRIGGER_MANIFEST: Manifest = dataclasses.replace(
    FIXTURE_MANIFEST,
    triggers=(
        TriggerPin(
            table="m98_fixture.items",
            name="items_operator_only",
            timing="BEFORE",
            events=frozenset({"INSERT", "UPDATE"}),
            function="m98_fixture.items_guard()",
            migration=None,
            function_digest=_fixture_trigger_digest(),
        ),
    ),
)


@pytest.fixture
def trigger_schema(fixture_schema: psycopg.Connection) -> psycopg.Connection:
    _run(
        fixture_schema,
        ["SET ROLE oaf_owner", FIXTURE_TRIGGER_FUNCTION, _FIXTURE_TRIGGER, "RESET ROLE"],
    )
    return fixture_schema


def test_the_m09_cap_triggers_are_pinned_with_a_function_the_chain_describes() -> None:
    """0003l's two cap triggers and 0003m's ``runs_retain_until`` are in the manifest, and the
    published chain carries a digest for each function as a non-definer -- so the live check
    compares a body rather than reporting it undescribed."""
    pinned = {
        (t.table, t.name, t.timing, t.events, t.function)
        for t in MANIFEST.triggers
        if t.table.startswith("m09_orchestrator.")
    }
    assert pinned == {
        (
            f"m09_orchestrator.{table}",
            f"{table}_operator_only",
            "BEFORE",
            frozenset({"INSERT", "UPDATE"}),
            "m09_orchestrator.run_caps_operator_only()",
        )
        for table in ("run_cap_default", "run_cap_overrides")
    } | {
        (
            "m09_orchestrator.runs",
            "runs_retain_until",
            "BEFORE",
            frozenset({"INSERT", "UPDATE"}),
            "m09_orchestrator.runs_retain_until()",
        )
    }
    expected = {
        "m09_orchestrator.run_caps_operator_only()": (
            "m09_orchestrator/0003l_run_settings_and_caps",
            "exact-v1:aa28c88a71e09e578a60f54dcccc7bc5c4c986bd097b7684a4e9eaf8837e715f",
        ),
        "m09_orchestrator.runs_retain_until()": (
            "m09_orchestrator/0003m_run_caps_at_claim",
            "exact-v1:bd95dba873845a16b443d83d0194af948edd97dd6b21b6edba0e22b59693fd75",
        ),
    }
    for pin in MANIFEST.triggers:
        if pin.table.startswith("m09_orchestrator."):
            assert (pin.migration, _trigger_function_digest(pin, pin.migration)) == (
                expected[pin.function]
            ), pin


def test_a_frozen_row_trigger_is_owed_its_old_body_until_its_replacement_has_run() -> None:
    """OpenAgenticFramework#34 replaced the frozen-row triggers' functions in place. Each pin
    names both revisions, and the two bodies differ, so a database between them is held to the
    body it has and one past the replacement to the new one."""
    frozen = [
        p
        for p in MANIFEST.triggers
        if p.function
        in ("m06_agents.frozen_definition_immutable()", "m08_workflows.frozen_workflow_immutable()")
    ]
    assert sorted({p.revisions for p in frozen}) == [
        (
            "m06_agents/0024_version_content_hash",
            "m06_agents/0017_frozen_release_generation",
            "m06_agents/0006_agents_phase3",
        ),
        ("m08_workflows/0010_frozen_release_generation", "m08_workflows/0001_workflows"),
    ]
    for pin in frozen:
        bodies = [_trigger_function_digest(pin, revision) for revision in pin.revisions]
        assert None not in bodies and len(set(bodies)) == len(bodies), pin


def test_every_trigger_pin_of_one_function_names_the_same_revisions() -> None:
    """The live check compares a function's body once, against the first pin that names it
    (``_check_triggers``), so a second trigger on the same function with other revisions would
    never be compared. The frozen-definition function has two: versions and test snapshots."""
    by_function: dict[str, set[tuple[str | None, ...]]] = {}
    for pin in MANIFEST.triggers:
        by_function.setdefault(pin.function, set()).add(pin.revisions)
    assert {f: r for f, r in by_function.items() if len(r) > 1} == {}
    shared = [
        p.table
        for p in MANIFEST.triggers
        if p.function == "m06_agents.frozen_definition_immutable()"
    ]
    assert sorted(shared) == ["m06_agents.agent_test_snapshots", "m06_agents.agent_versions"]


_FROZEN = "m06_agents.frozen_definition_immutable()"
_FROZEN_STAGES = (
    "0006_agents_phase3",
    "0017_frozen_release_generation",
    "0024_version_content_hash",
)


def _frozen_body(revision: str) -> str:
    """``revision``'s own text of the frozen-definition function, as a replacement."""
    module = importlib.import_module(f"oaf_api.m06_agents.migrations.versions.{revision}")
    texts: list[str] = []
    for value in vars(module).values():
        texts += [value] if isinstance(value, str) else []
        texts += [v for v in value if isinstance(v, str)] if isinstance(value, tuple) else []
    (found,) = [t for t in texts if t.startswith("CREATE") and f"FUNCTION {_FROZEN} RETURNS" in t]
    return found.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


@pytest.mark.parametrize("stage", _FROZEN_STAGES)
def test_a_frozen_row_trigger_owes_exactly_the_body_of_the_newest_revision_that_ran(
    superuser: psycopg.Connection, owner_conn: Connection, stage: str
) -> None:
    """oaf-api#132: with only 0006 run, with 0017, and at 0024, the database owes that revision's
    body and is refused either of the others; and a trigger missing or disabled is refused at
    every one of them."""

    def found() -> list[str]:
        return [
            f
            for f in _findings(owner_conn)
            if f.startswith((f"trigger function {_FROZEN}", "trigger m06_agents."))
            and "frozen_definition_immutable" in f
        ]

    superuser.execute("UPDATE m06_agents.alembic_version SET version_num = %s", (stage,))
    for body in _FROZEN_STAGES:
        superuser.execute(_frozen_body(body))
        assert found() == (
            []
            if body == stage
            else [f"trigger function {_FROZEN}: body does not match what m06_agents/{stage} wrote"]
        ), body

    superuser.execute(_frozen_body(stage))
    for table in ("agent_versions", "agent_test_snapshots"):
        on = f"m06_agents.{table}"
        superuser.execute(f"ALTER TABLE {on} DISABLE TRIGGER frozen_definition_immutable")
        assert f"trigger {on}.frozen_definition_immutable: enabled='D' (pinned 'O')" in found()
        superuser.execute(f"DROP TRIGGER frozen_definition_immutable ON {on}")
        assert f"trigger {on}.frozen_definition_immutable: in the manifest but missing" in found()


def test_guard_passes_the_fixture_with_its_trigger(
    trigger_schema: psycopg.Connection, owner_conn: Connection
) -> None:
    assert _findings(owner_conn, TRIGGER_MANIFEST) == []


def test_guard_reports_a_pinned_trigger_on_a_fixture_without_it(
    fixture_schema: psycopg.Connection, owner_conn: Connection
) -> None:
    """The planted violation the review asked for: the trigger dropped (here, never created)."""
    _assert_reported(
        _findings(owner_conn, TRIGGER_MANIFEST),
        "trigger m98_fixture.items.items_operator_only: in the manifest but missing",
    )


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        (
            ["DROP TRIGGER items_operator_only ON m98_fixture.items"],
            "trigger m98_fixture.items.items_operator_only: in the manifest but missing",
        ),
        (
            ["ALTER TABLE m98_fixture.items DISABLE TRIGGER items_operator_only"],
            "trigger m98_fixture.items.items_operator_only: enabled='D' (pinned 'O')",
        ),
        (
            ["ALTER TABLE m98_fixture.items ENABLE REPLICA TRIGGER items_operator_only"],
            "trigger m98_fixture.items.items_operator_only: enabled='R' (pinned 'O')",
        ),
        (
            [
                "DROP TRIGGER items_operator_only ON m98_fixture.items",
                _FIXTURE_TRIGGER.replace("INSERT OR UPDATE", "INSERT"),
            ],
            "trigger m98_fixture.items.items_operator_only: fires on ['INSERT'] "
            "(pinned ['INSERT', 'UPDATE'])",
        ),
        (
            [
                "DROP TRIGGER items_operator_only ON m98_fixture.items",
                _FIXTURE_TRIGGER.replace("BEFORE", "AFTER"),
            ],
            "trigger m98_fixture.items.items_operator_only: fires AFTER (pinned BEFORE)",
        ),
        (
            [
                "DROP TRIGGER items_operator_only ON m98_fixture.items",
                _FIXTURE_TRIGGER.replace("FOR EACH ROW", "FOR EACH STATEMENT"),
            ],
            "trigger m98_fixture.items.items_operator_only: fires per statement",
        ),
        (
            [
                "DROP TRIGGER items_operator_only ON m98_fixture.items",
                _FIXTURE_TRIGGER.replace("FOR EACH ROW", "FOR EACH ROW WHEN (false)"),
            ],
            "trigger m98_fixture.items.items_operator_only: has a WHEN clause",
        ),
        (
            [
                "DROP TRIGGER items_operator_only ON m98_fixture.items",
                _FIXTURE_TRIGGER.replace("INSERT OR UPDATE", "INSERT OR UPDATE OF name"),
            ],
            "trigger m98_fixture.items.items_operator_only: fires on a column list",
        ),
        (
            [
                FIXTURE_TRIGGER_FUNCTION.replace(
                    "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION"
                ).replace("NOT COALESCE", "false AND NOT COALESCE")
            ],
            "trigger function m98_fixture.items_guard(): body does not match",
        ),
        (
            ["ALTER FUNCTION m98_fixture.items_guard() SECURITY DEFINER"],
            "trigger function m98_fixture.items_guard(): is a definer",
        ),
    ],
    ids=[
        "dropped",
        "disabled",
        "replica-only",
        "update-dropped",
        "after",
        "per-statement",
        "when-clause",
        "column-list",
        "loosened-body",
        "made-a-definer",
    ],
)
def test_guard_reports_each_way_a_pinned_trigger_stops_protecting(
    trigger_schema: psycopg.Connection,
    owner_conn: Connection,
    statements: list[str],
    expected: str,
) -> None:
    _run(trigger_schema, ["SET ROLE oaf_owner", *statements, "RESET ROLE"])
    _assert_reported(_findings(owner_conn, TRIGGER_MANIFEST), expected)


def test_guard_passes_the_clean_fixture(
    fixture_schema: psycopg.Connection, owner_conn: Connection
) -> None:
    assert _findings(owner_conn, FIXTURE_MANIFEST) == []


# oaf-runner's m10_runner.egress_allowlist (Task 16) is the first global table another repository
# creates. Built here as that migration builds it, reachable by oaf_app; a sibling table in the same
# schema with the same grant is the control that proves the guard still looks at m10_runner.
M10_ALLOWLIST_SQL = [
    "SET ROLE oaf_owner",
    "CREATE SCHEMA m10_runner",
    "CREATE TABLE m10_runner.egress_allowlist (position integer PRIMARY KEY, target text NOT NULL)",
    # What oaf-runner's oaf-migrate run leaves: its own version table at its own revision.
    "CREATE TABLE m10_runner.alembic_version (version_num varchar(32) PRIMARY KEY)",
    "INSERT INTO m10_runner.alembic_version VALUES ('0001_egress_allowlist')",
    "GRANT USAGE ON SCHEMA m10_runner TO oaf_app",
    "GRANT SELECT, INSERT, DELETE ON m10_runner.egress_allowlist TO oaf_app",
    "RESET ROLE",
]


def test_guard_accepts_the_m10_egress_allowlist_and_still_flags_its_neighbours(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _run(superuser, M10_ALLOWLIST_SQL)
    assert _findings(owner_conn) == []
    _run(
        superuser,
        [
            "SET ROLE oaf_owner",
            "CREATE TABLE m10_runner.unlisted (id integer)",
            "GRANT SELECT ON m10_runner.unlisted TO oaf_app",
            "RESET ROLE",
        ],
    )
    assert _findings(owner_conn) == ["m10_runner.unlisted: reachable table not in the manifest"]


def test_guard_still_reports_a_migrated_module_that_is_neither_shipped_nor_external(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The control for ``EXTERNAL_MODULES``: only external modules' revisions count as applied."""
    _run(superuser, M10_ALLOWLIST_SQL)
    _run(
        superuser,
        [
            "SET ROLE oaf_owner",
            # m11_triggers was the example until oaf-api#25 made it external, M15 until
            # oaf-api#52 shipped it, and M8 until oaf-api#57 did; M14 (phase 5) is neither.
            "CREATE SCHEMA m14_templates",
            "CREATE TABLE m14_templates.alembic_version (version_num varchar(32) PRIMARY KEY)",
            "INSERT INTO m14_templates.alembic_version VALUES ('0001_templates')",
            "RESET ROLE",
        ],
    )
    assert _findings(owner_conn) == [
        "module m14_templates: migrated to ['0001_templates'] but not shipped here"
    ]


# M2's tables are the first real tenant tables this guard pins by hand rather than through the
# m98_fixture schema, and ``tenants`` is the first walled on its own key rather than on a
# ``tenant_id`` column. Each policy therefore gets its own control, against the real schema.
M02_WALLED = sorted(n for n in MANIFEST.tables if n.startswith("m02_tenancy."))


@pytest.mark.parametrize("table", M02_WALLED)
def test_guard_fails_when_a_tenancy_policy_is_dropped(
    superuser: psycopg.Connection, owner_conn: Connection, table: str
) -> None:
    """The clean direction is ``test_guard_passes_clean_install`` above, on this same schema; this
    is the other one. A policy nobody would notice missing is the whole point of pinning it."""
    schema, name = table.split(".")
    _run(
        superuser,
        ["SET ROLE oaf_owner", f"DROP POLICY tenant_wall ON {schema}.{name}", "RESET ROLE"],
    )
    _assert_reported(_findings(owner_conn), f"{table}: 0 policies")


@pytest.mark.parametrize("table", M02_WALLED)
def test_guard_fails_when_a_tenancy_policy_is_loosened(
    superuser: psycopg.Connection, owner_conn: Connection, table: str
) -> None:
    """A policy that is present and says ``true`` passes every test that only counts policies."""
    schema, name = table.split(".")
    _run(
        superuser,
        [
            "SET ROLE oaf_owner",
            f"DROP POLICY tenant_wall ON {schema}.{name}",
            f"CREATE POLICY tenant_wall ON {schema}.{name} USING (true) WITH CHECK (true)",
            "RESET ROLE",
        ],
    )
    _assert_reported(_findings(owner_conn), f"{table}.tenant_wall:", "pinned")


@pytest.mark.parametrize("table", M02_WALLED)
def test_guard_fails_when_row_level_security_is_not_forced_on_a_tenancy_table(
    superuser: psycopg.Connection, owner_conn: Connection, table: str
) -> None:
    """FORCE is what makes the wall apply to the table's own owner, so losing it is losing the
    wall for exactly the role that holds the most rows."""
    schema, name = table.split(".")
    _run(
        superuser,
        [
            "SET ROLE oaf_owner",
            f"ALTER TABLE {schema}.{name} NO FORCE ROW LEVEL SECURITY",
            "RESET ROLE",
        ],
    )
    _assert_reported(_findings(owner_conn), f"{table}: row level security")


def test_negative_controls_are_the_spikes_fourteen_the_overload_and_r21_step_2() -> None:
    """Fifteen, plus one *target taken from an argument* per oaf_tenancy definer, plus one *owner
    handed back* per installation-scope definer. The count is asserted so that a control which
    stops being generated cannot leave quietly."""
    names = [c.name for c in NEGATIVE_CONTROLS]
    assert (
        len(names)
        == len(set(names))
        == (
            15
            + len(_TENANCY_TRUSTING)
            # One owner control per installation-scope definer, and A126's.
            + len(_INSTALLATION_DEFINERS)
            + 1
            + len(_DELETION_TRUSTING)
            + 2 * len(_PURGE_DEFINERS)
            # A body and an owner control per tenant-rotation definer (oaf-api#348).
            + 2 * len(_TENANT_ROTATION_BODIES)
            # The installation_key_holders and A124 controls (oaf-api#137).
            + len(_OQ7_CONTROLS)
            # Phase 2's four (oaf-api#25).
            + len(PHASE_2_CONTROLS)
            # M8's A76 and A77 (oaf-api#70).
            + len(M08_CONTROLS)
        )
    )
    assert [c.name for c in PHASE_2_CONTROLS] == [
        "nc-claim-run-target-from-arg",
        "nc-link-lookup-update-grant",
        "nc-firing-outcome-tenant-return",
        "nc-sweep-claim-returns-run-input",
    ]
    assert {pin for _, _, pin in _TENANT_ROTATION_BODIES} == {
        p.signature
        for p in MANIFEST.definers
        if p.migration == "m03_vault/0015_tenant_key_rotation"
    }
    assert len(_INSTALLATION_DEFINERS) == 16
    # Every installation-scope definer is pinned under the owner its control expects. A pin a later
    # revision drops (A111 and A112 before the key check, oaf-api#118) names a function that no
    # longer exists, so it has no owner to hand back and no control.
    installation = {
        p.signature
        for p in MANIFEST.definers
        if p.owner == "oaf_vault_installation" and p.dropped_by is None
    }
    assert installation == set(_INSTALLATION_DEFINERS)
    assert "nc-definer-overload" in names
    tenancy = [n for n in names if n.startswith("nc-tenancy-target-from-arg-")]
    assert len(tenancy) == 8
    # Every oaf_tenancy definer this migration ships has one, named by its own signature.
    pinned = {
        p.signature
        for p in MANIFEST.definers
        # A56 is replaced in place by m02's 0019 (oaf-api#242); its control stays.
        if "m02_tenancy/0002_tenancy_definers" in (p.migration, p.replaces)
        and p.owner == "oaf_tenancy"
    }
    assert {pin for _, _, pin in _TENANCY_TRUSTING} == pinned
    # And every definer of the deletion migration has one, by owner: a body control for each
    # oaf_tenancy definer, an owner and a grantee control for each oaf_purge one.
    # A62 is replaced in place by 0013_deletion_lock (oaf-api#125) and again, with A25 and A26,
    # by 0014_has_buyers (oaf-api#217); A63 by 0018_restore_needs_live_parent, which also
    # adds the held-purge count (oaf-api#219). Their controls stay.
    chain = {
        "m02_tenancy/0012_deletion_definers",
        "m02_tenancy/0013_deletion_lock",
        "m02_tenancy/0014_has_buyers",
        "m02_tenancy/0018_restore_needs_live_parent",
    }
    deletion = [p for p in MANIFEST.definers if chain & {p.migration, p.replaces}]
    assert {p.signature for p in deletion if p.owner == "oaf_tenancy"} == {
        pin for _, _, pin in _DELETION_TRUSTING
    }
    assert {p.signature for p in deletion if p.owner == "oaf_purge"} == set(_PURGE_DEFINERS)
    assert len(deletion) == 7


@pytest.fixture
def undo_cluster() -> Iterator[list[str]]:
    """Cluster-wide statements to run after the test's database is gone (set up first, so torn
    down last)."""
    statements: list[str] = []
    yield statements
    with admin() as c:
        for statement in statements:
            c.execute(statement)  # type: ignore[arg-type]


@pytest.mark.parametrize("control", NEGATIVE_CONTROLS, ids=lambda c: c.name)
def test_guard_fails_each_negative_control(
    control: Control,
    undo_cluster: list[str],
    fresh_db: str,
    fixture_schema: psycopg.Connection,
    owner_conn: Connection,
) -> None:
    undo_cluster.extend(control.undo)
    _run(fixture_schema, control.plant(fresh_db))
    findings = _findings(owner_conn, FIXTURE_MANIFEST)
    assert findings != []
    _assert_reported(findings, *control.expect)


def _plant_definer(superuser: psycopg.Connection, definition: str, signature: str) -> None:
    _run(
        superuser,
        [
            "SET ROLE oaf_owner",
            definition,
            f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC",
            "RESET ROLE",
        ],
    )


# M9's A76 (run events), still phase 2 under the unshipped placeholder: the example of a phase 2
# definer of a module that has not landed. Its owner, grantees and result as pinned (the result
# 0003u gives it, oaf-orchestrator#87: with no M9 revision recorded, the latest is the one owed).
_READ_RUN_EVENTS = "m09_orchestrator.read_run_events(bigint,integer)"
_READ_RUN_EVENTS_SQL = (
    "CREATE FUNCTION m09_orchestrator.read_run_events(p_after bigint, p_limit integer) "
    "RETURNS TABLE (xact bigint, event_id uuid, event_type text, subject_id text, run_id uuid, "
    "run_kind text) "
    "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog "
    "AS $$ BEGIN RETURN; END $$"
)


def _read_run_events_planted() -> list[str]:
    return [
        "CREATE SCHEMA IF NOT EXISTS m09_orchestrator AUTHORIZATION oaf_owner",
        "SET ROLE oaf_owner",
        _READ_RUN_EVENTS_SQL,
        f"REVOKE EXECUTE ON FUNCTION {_READ_RUN_EVENTS} FROM PUBLIC",
        # The worker alone, as pinned since oaf-orchestrator#51.
        f"GRANT EXECUTE ON FUNCTION {_READ_RUN_EVENTS} TO oaf_worker",
        "RESET ROLE",
        f"ALTER FUNCTION {_READ_RUN_EVENTS} OWNER TO m09_orchestrator_run_events_reader",
    ]


def test_guard_fails_on_later_phase_definer_present(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    # M9's A76 reader (A15 was the example until oaf-orchestrator#3 pinned it at phase 1).
    superuser.execute("CREATE SCHEMA IF NOT EXISTS m09_orchestrator AUTHORIZATION oaf_owner")
    _plant_definer(superuser, _READ_RUN_EVENTS_SQL, _READ_RUN_EVENTS)
    # Asked at phase 1 explicitly: at this release's phase the same definer is refused by the
    # landing rule instead (``test_guard_fails_on_unlanded_module_object_present``).
    _assert_reported(
        _findings(owner_conn, phase=1),
        f"definer {_READ_RUN_EVENTS}: a phase 2 definer is present at phase 1",
    )


def _not_run_here(pin: DefinerPin) -> bool:
    """Whether this test database can never have run ``pin``'s migration.

    Two ways, and they are the only two: the revision is not shipped at all, or it belongs to an
    **external** module, whose chain this repository's migrate step never walks -- so no fixture
    database here carries their version table unless a test stamps one.
    """
    if _is_external(pin.migration):
        return True
    module, _, revision = pin.migration.partition("/")
    scripts = migration_text.module_scripts(module)
    return scripts is None or revision not in scripts.revisions


def _unrun_phase_1_pin() -> tuple[str, str]:
    """A phase 1 pin whose migration this test database **has not run**, and its revision.

    Derived rather than named. The example below had moved **four** times -- M17's
    ``read_setup_status()`` until oaf-api#18, M2's support grants until oaf-api#239, M1's key
    rotation until oaf-api#16, then oaf-runner's ``0002`` until its chain was published -- and each
    move was a test edit in somebody else's pull request. The manifest already knows which pins
    this database cannot have migrated, so ask it.

    This used to ask for an **unshipped** migration, which was only ever a proxy: every shipped
    revision of ours runs in the fixture database, so unshipped was the one way a pin went unrun.
    What the guard tests is ``not delivery.done(...)`` -- has it run -- and an external module's
    published revisions are a real case of that with nothing synthetic about it.

    Asserts it found one: with every phase 1 migration run here there is nothing for this control
    to plant, and a test that silently plants nothing would pass while checking nothing.
    """
    for pin in sorted(MANIFEST.definers, key=lambda d: d.signature):
        if pin.phase == 1 and _not_run_here(pin):
            return pin.signature, pin.migration
    raise AssertionError(
        "no phase 1 pin has a migration this database has not run, so this control has nothing "
        "to plant; if that is now true of the repository, delete the two tests that use it rather "
        "than leaving them passing vacuously"
    )


def test_guard_fails_on_a_phase_1_definer_whose_migration_has_not_run(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    signature, migration = _unrun_phase_1_pin()
    schema = signature.split(".", 1)[0]
    # The remaining candidates live in another repository's chain, so this repo's migrations never
    # create their schema. The control plants it: the point is a definer that is PRESENT while its
    # pin's revision has not run, and where it lives does not change that.
    # AUTHORIZATION oaf_owner, because _plant_definer creates the function as that role: a schema
    # the superuser owns refuses it with "permission denied for schema".
    _run(superuser, [f"CREATE SCHEMA IF NOT EXISTS {schema} AUTHORIZATION oaf_owner"])
    _plant_definer(
        superuser,
        f"CREATE FUNCTION {signature.split('(')[0]}"
        f"({signature.split('(', 1)[1].rstrip(')')}) RETURNS boolean "
        "LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog "
        "AS $$ BEGIN RETURN NULL; END $$",
        signature,
    )
    _assert_reported(
        _findings(owner_conn),
        f"definer {signature}: present before its migration {migration} has run",
    )


def test_guard_fails_on_a_phase_5_definer_present_at_phase_1(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The other half of the test above, and the finding oaf.record_installation_access now
    produces: a pin whose phase has not arrived is reported on its phase, not on its migration.
    This example used to stand in for the test above, which is why it is kept as the one here:
    reading it as a phase 1 pin whose migration had not run was the thing that was wrong."""
    _plant_definer(
        superuser,
        "CREATE FUNCTION oaf.record_installation_access(p_a uuid, p_b uuid) RETURNS void "
        "LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog "
        "AS $$ BEGIN RETURN; END $$",
        "oaf.record_installation_access(uuid, uuid)",
    )
    _assert_reported(
        _findings(owner_conn),
        "definer oaf.record_installation_access(uuid,uuid): a phase 5 definer is present "
        "at phase 2",
    )


def test_guard_fails_on_unknown_definer(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _plant_definer(
        superuser,
        "CREATE FUNCTION oaf.helper() RETURNS int LANGUAGE plpgsql STABLE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN 1; END $$",
        "oaf.helper()",
    )
    _assert_reported(_findings(owner_conn), "definer oaf.helper(): not in the manifest")


def test_guard_fails_on_definer_body_drift(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    body = superuser.execute(
        "SELECT prosrc FROM pg_proc WHERE oid = 'oaf.current_credential_kind()'::regprocedure"
    ).fetchone()
    assert body is not None
    drifted = body[0].replace("RETURN found_kind;", "RETURN coalesce(found_kind, 'session');")
    assert drifted != body[0]
    superuser.execute(
        sql.SQL(
            "CREATE OR REPLACE FUNCTION oaf.current_credential_kind() RETURNS text "
            "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS {}"
        ).format(sql.Literal(drifted))
    )
    _assert_reported(
        _findings(owner_conn),
        "definer oaf.current_credential_kind(): body differs from the reviewed migration text",
    )


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        (
            ["ALTER FUNCTION oaf.buyer_health() OWNER TO oaf_owner"],
            "definer oaf.buyer_health(): owner oaf_owner (pinned oaf_fleet)",
        ),
        (
            # A109 handed to the tenancy owner (oaf-api#126): a BYPASSRLS role it was ruled not to
            # have, whose grants M01 lists as "nothing else".
            ["ALTER FUNCTION oaf.current_support_grants() OWNER TO oaf_tenancy"],
            "definer oaf.current_support_grants(): owner oaf_tenancy (pinned oaf_owner)",
        ),
        (
            ["ALTER FUNCTION oaf.current_tenant() VOLATILE"],
            "definer oaf.current_tenant(): volatility v (pinned s",
        ),
        (
            ["ALTER FUNCTION oaf.current_tenant() RESET search_path"],
            "definer oaf.current_tenant(): proconfig []",
        ),
        (
            ["GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO PUBLIC"],
            "definer oaf.current_tenant(): executable by ['PUBLIC', ",
        ),
        (
            [
                "GRANT EXECUTE ON FUNCTION "
                "oaf.mint_session(uuid, text, uuid, uuid, timestamptz, text) TO oaf_maint"
            ],
            "definer oaf.mint_session(uuid,text,uuid,uuid,timestamp with time zone,text): "
            "executable by ['oaf_auth', 'oaf_maint']",
        ),
        (
            [
                "ALTER FUNCTION oaf.verify_service_token(text) SECURITY INVOKER",
                "SET ROLE oaf_owner",
                "CREATE FUNCTION oaf.verify_service_token(p_token text, p_x int) RETURNS text "
                "LANGUAGE sql STABLE SECURITY DEFINER AS $$ SELECT NULL::text $$",
                "RESET ROLE",
            ],
            "definer oaf.verify_service_token(text): missing",
        ),
        (
            ["GRANT TEMP ON DATABASE {db} TO oaf_worker"],
            "database: application role oaf_worker holds TEMP",
        ),
        (
            ["GRANT CONNECT ON DATABASE {db} TO PUBLIC"],
            "database: PUBLIC holds CONNECT",
        ),
        (
            ["GRANT CREATE ON SCHEMA oaf TO oaf_auth"],
            "schema oaf: application role oaf_auth holds CREATE",
        ),
        (
            ["SET ROLE oaf_owner", "GRANT SELECT ON oaf.credentials TO oaf_app", "RESET ROLE"],
            "oaf.credentials: reachable table not in the manifest",
        ),
        (
            [
                "SET ROLE oaf_owner",
                "CREATE MATERIALIZED VIEW oaf.c_mv AS SELECT tenant_id FROM oaf.credentials",
                "GRANT SELECT ON oaf.c_mv TO oaf_worker",
                "RESET ROLE",
            ],
            "oaf.c_mv: reachable materialized view",
        ),
    ],
    ids=[
        "owner",
        "support-grants-owner",
        "volatility",
        "proconfig",
        "public-execute",
        "extra-grantee",
        "not-a-definer-any-more",
        "temp",
        "public-connect",
        "create-on-schema",
        "authority-table-reachable",
        "materialized-view",
    ],
)
def test_guard_fails_on_each_drift(
    fresh_db: str,
    superuser: psycopg.Connection,
    owner_conn: Connection,
    statements: list[str],
    expected: str,
) -> None:
    _run(superuser, [s.format(db=fresh_db) for s in statements])
    _assert_reported(_findings(owner_conn), expected)


def test_guard_fails_on_partition_missing_from_the_manifest(
    fixture_schema: psycopg.Connection, owner_conn: Connection
) -> None:
    fixture_schema.execute(
        "CREATE TABLE m98_fixture.events_p3 PARTITION OF m98_fixture.events "
        "FOR VALUES FROM (-1000) TO (0)"
    )
    _assert_reported(
        _findings(owner_conn, FIXTURE_MANIFEST),
        "m98_fixture.events_p3: partition of m98_fixture.events not in the manifest",
    )


def test_guard_fails_on_missing_manifest_table(owner_conn: Connection) -> None:
    _assert_reported(
        _findings(owner_conn, FIXTURE_MANIFEST), "m98_fixture.items: in the manifest but missing"
    )


def test_guard_fails_on_application_role_membership(
    install: Install, fresh_db: str, owner_conn: Connection
) -> None:
    with admin() as c:
        c.execute("GRANT oaf_minting TO oaf_app")
    try:
        _assert_reported(
            _findings(owner_conn), "role oaf_app: member of ['oaf_minting'] (pinned [])"
        )
    finally:
        with admin() as c:
            c.execute("REVOKE oaf_minting FROM oaf_app")


@pytest.mark.parametrize(
    ("create", "expected"),
    [
        (
            "CREATE ROLE m14_templates_outbox_reader NOLOGIN",
            "role m14_templates_outbox_reader: a phase 5 role is present at phase 2",
        ),
        ("CREATE ROLE oaf_extra NOLOGIN", "role oaf_extra: not in the manifest"),
        (
            "CREATE ROLE t5_member LOGIN; GRANT oaf_fleet TO t5_member",
            "role oaf_fleet: unexpected member t5_member (can use the role)",
        ),
        (
            "CREATE ROLE t5_admin2 LOGIN CREATEROLE; GRANT oaf_minting TO t5_admin2",
            "role oaf_minting: unexpected administrator t5_admin2 (can use the role)",
        ),
        (
            "CREATE ROLE t5_granter LOGIN; "
            "GRANT oaf_fleet TO t5_granter WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
            "role oaf_fleet: unexpected member t5_granter (admin option)",
        ),
    ],
    ids=["later-phase-role", "unknown-role", "unknown-member", "admin-can-use", "admin-option"],
)
def test_guard_fails_on_role_drift(
    install: Install, owner_conn: Connection, create: str, expected: str
) -> None:
    dropped = [s.split()[2] for s in create.split(";") if s.strip().startswith("CREATE ROLE")]
    with admin() as c:
        for statement in create.split(";"):
            c.execute(statement)  # type: ignore[arg-type]
    try:
        _assert_reported(_findings(owner_conn), expected)
    finally:
        with admin() as c:
            for name in dropped:
                c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


def test_guard_fails_on_a_standing_owner_membership(
    install: Install, fresh_db: str, owner_conn: Connection
) -> None:
    # Granted by oaf_owner itself, as the migration's momentary grant is: a migration that forgot
    # its REVOKE. Revoked by grantor afterwards, so bootstrap's ADMIN OPTION grant stays.
    with admin() as c:
        c.execute("SET ROLE oaf_owner")
        c.execute("GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE")
    try:
        _assert_reported(
            _findings(owner_conn), "role oaf_owner: member of ['oaf_minting'] (pinned [])"
        )
    finally:
        with admin() as c:
            c.execute("REVOKE oaf_minting FROM oaf_owner GRANTED BY oaf_owner")


def test_guard_fails_on_an_object_owner_oaf_maint_cannot_use(
    install: Install, superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """ADR 0010 point 7a, ruled on oaf-api#134: a restore recreates every object as its original
    owner, so ``oaf_maint`` must be able to SET ROLE to, and inherit, every role that owns one.

    Planted: an owner nobody pinned. The live catalogue is the source, so it is caught although
    the manifest has never heard of the role -- the membership pin alone could not see it.
    The clean install is the control: ``test_guard_passes_clean_install`` holds no such finding.
    """
    with admin() as c:
        c.execute("CREATE ROLE t134_owner NOLOGIN")
    try:
        _run(
            superuser,
            [
                "CREATE FUNCTION public.t134_owned() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                "ALTER FUNCTION public.t134_owned() OWNER TO t134_owner",
            ],
        )
        # A temporary table leaves a `pg_temp_N` namespace owned by the superuser behind it:
        # the server's, not a restorable object, and not a finding.
        superuser.execute("CREATE TEMPORARY TABLE t134_scratch (id int)")
        findings = _findings(owner_conn)
        _assert_reported(
            findings,
            "role t134_owner: owns 1 object(s) and oaf_maint cannot SET ROLE to it and inherit it",
        )
        assert not [f for f in findings if f.startswith("role postgres:")], findings
    finally:
        superuser.execute("DROP FUNCTION IF EXISTS public.t134_owned()")
        with admin() as c:
            c.execute("DROP ROLE t134_owner")


def test_guard_reports_the_owner_of_an_extension_it_does_not_require(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The owner check passes over the ``vector`` extension's own objects (bootstrap's, recreated by
    ``CREATE EXTENSION``) and over no other extension's (oaf-api#45 review): one the administrator
    added is objects a restore as ``oaf_maint`` cannot recreate. The clean install, which has
    ``vector``, is the control: ``test_guard_fails_on_an_object_owner_oaf_maint_cannot_use``
    asserts it reports no ``postgres`` owner."""
    superuser.execute("CREATE EXTENSION citext SCHEMA public")
    try:
        findings = _findings(owner_conn)
        assert [f for f in findings if f.startswith("role postgres: owns ")], findings
    finally:
        superuser.execute("DROP EXTENSION IF EXISTS citext")


@pytest.mark.parametrize("taken", ["both", "inherit"])
def test_guard_fails_when_oaf_maint_loses_a_pinned_owner_role(
    install: Install, fresh_db: str, owner_conn: Connection, taken: str
) -> None:
    """The pinned half: an owner role whose membership is taken from ``oaf_maint`` -- wholly, or
    down to SET alone, which ``pg_restore`` turns into silently dropped ACLs -- is reported both
    as role drift and as an owner a restore cannot reach."""
    role = "m01_identity_event_jobs"
    with admin() as c:
        (grantor,) = c.execute(
            "SELECT pg_get_userbyid(grantor) FROM pg_auth_members WHERE roleid = %s::regrole "
            "AND member = 'oaf_maint'::regrole",
            (role,),
        ).fetchone() or (None,)
        assert grantor is not None, f"oaf_maint is not a member of {role} on a clean install"
        c.execute(f"REVOKE {role} FROM oaf_maint GRANTED BY {grantor}")
        if taken == "inherit":
            c.execute(f"GRANT {role} TO oaf_maint WITH INHERIT FALSE, SET TRUE")
    try:
        findings = _findings(owner_conn)
        _assert_reported(
            findings, f"role {role}: owns", "oaf_maint cannot SET ROLE to it and inherit it"
        )
        if taken == "both":
            _assert_reported(findings, "role oaf_maint: member of")
        else:
            _assert_reported(findings, f"role oaf_maint: inherits {role}=False")
    finally:
        with admin() as c:
            c.execute(f"REVOKE {role} FROM oaf_maint")
            c.execute(f"GRANT {role} TO oaf_maint WITH INHERIT TRUE, SET TRUE GRANTED BY {grantor}")


def test_guard_fails_when_the_oaf_delivery_state_is_missing(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """Without the version table the baseline is not "not yet applied": it is a finding, and
    the baseline's definers are still required."""
    _run(
        superuser,
        [
            "DROP TABLE oaf.alembic_version",
            # Not oaf.current_tenant(): every module's tenant wall depends on it.
            "DROP FUNCTION oaf.verify_service_token(text)",
            # Not oaf.mint_session either: its baseline form is dropped by m01_identity/0012 and
            # owed no longer (oaf-api#158). Another of the baseline's own definers instead.
            "DROP FUNCTION oaf.buyer_health()",
        ],
    )
    findings = _findings(owner_conn)
    _assert_reported(
        findings,
        "module oaf: no version table; required revision 0001_roles_and_authority not applied",
        "definer oaf.verify_service_token(text): missing",
        "definer oaf.buyer_health(): missing",
    )


def test_guard_at_the_next_phase_requires_its_roles(owner_conn: Connection) -> None:
    """Bootstrap creates the roster up to this release's phase (2 since oaf-api#25), so this
    install is clean at phase 2 and asking at a later phase finds its roles missing. M5's, M6's,
    M15's and M8's came ahead to phase 2 (oaf-api#39, oaf-api#45, oaf-api#52, oaf-api#70), which
    leaves phases 3 and 4 with no event owner of their own, so the question is asked at phase 5,
    whose M14 reader is one of the rest. Definers whose migrations are not shipped are not
    required, but must be absent."""
    assert _findings(owner_conn, MANIFEST, phase=2) == []
    findings = _findings(owner_conn, MANIFEST, phase=5)
    _assert_reported(findings, "role m14_templates_outbox_reader: missing")
    assert not any(_READ_RUN_EVENTS in f for f in findings)


def test_pending_pins_lists_phase_1_pins_not_yet_migrated(owner_conn: Connection) -> None:
    pending = pending_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    # The whole set, derived from the manifest rather than one named example. Each ticket that
    # ships a migration takes a name out of this list -- oaf-api#18 took M17's nine, oaf-api#239
    # M2's support grants, oaf-api#16 M1's key rotation -- so a named example is a test edit owed
    # by every such ticket, and comparing the set instead owes nothing and says more.
    assert sorted(pending) == sorted(
        {sig for sig, _ in [_unrun_phase_1_pin()]}
        | {pin.signature for pin in MANIFEST.definers if pin.phase == 1 and _not_run_here(pin)}
    ), pending
    # oaf-runner's 0002 is now described by the published chain, and still pending: published is
    # not run, and this database has never run their chain.
    assert "m10_runner.replace_egress_allowlist(jsonb)" in pending, pending  # A143
    assert "m10_runner.egress_allowlist_entries()" in pending, pending  # A144
    assert not any(p.startswith("oaf.read_setup_status") for p in pending)  # now migrated
    assert not any(p.startswith("oaf.rotate_api_key") for p in pending)  # oaf-api#16 ships it
    # oaf-api#124's migration has run, so its pins are due and no longer pending.
    assert "oaf.claim_grace_end_purge()" not in pending
    # Phase 5 (M02 section 1 calls it proposed), so not pending at phase 1 and not this ticket's.
    assert "oaf.record_installation_access(uuid,uuid)" not in pending
    assert "oaf.add_membership(text)" not in pending  # Task 21's
    assert "oaf.revoke_all_sessions(uuid)" not in pending  # Task 21a's
    assert "oaf.current_tenant()" not in pending
    # oaf-orchestrator's 0002 is published in the m09_orchestrator chain and pending for the same
    # reason: published is not run, and this database has never run their chain. The one of their
    # pins still unwritten is phase 2, so it is not pending at phase 1.
    for signature in (
        "oaf.claim_run()",  # A12
        "oaf.renew_run_lease(uuid,bigint)",  # A74
        "oaf.claim_is_current(uuid,bigint)",  # A20
        "oaf.claim_expired_runs()",  # A21
    ):
        assert signature in pending, (signature, pending)
    # A15 is phase 1 at 0003d (oaf-orchestrator#3), pending for the same reason; A76 is still
    # phase 2 and unwritten, so not pending at phase 1.
    assert "oaf.enqueue_due_waits()" in pending, pending
    assert _READ_RUN_EVENTS not in pending


def test_migrate_step_refuses_start_when_guard_fails(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    clean = migrate_cli(install.url("oaf_owner", fresh_db))
    assert clean.returncode == 0, clean.stderr
    superuser.execute(SETTING_TENANT)
    broken = migrate_cli(install.url("oaf_owner", fresh_db))
    assert broken.returncode != 0
    assert "definer oaf.current_tenant(): body differs from the reviewed migration text" in (
        broken.stderr
    )


@pytest.mark.parametrize("table", ["secrets", "tenant_keys", "secret_access_log", "outbox"])
def test_guard_fails_when_a_vault_tenant_table_loses_its_policy(
    superuser: psycopg.Connection, owner_conn: Connection, table: str
) -> None:
    assert _findings(owner_conn) == []  # control: the migrated vault is clean
    superuser.execute(f"DROP POLICY tenant_wall ON m03_vault.{table}")
    # ``tenant_keys`` carried two PUT-link policies beside its wall from m03_vault/0019 until 0021
    # dropped them (oaf-api#405), so it too is left with none.
    _assert_reported(_findings(owner_conn), f"m03_vault.{table}: 0 policies")


def test_guard_fails_when_a_key_table_admits_a_link_again(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """oaf-api#405: once m03_vault/0021 has run, a PUT-link read policy back on ``tenant_keys``
    (which handed a link every key version's wrapped data key) is a finding."""
    assert _findings(owner_conn) == []
    superuser.execute(
        "CREATE POLICY tenant_read ON m03_vault.tenant_keys FOR SELECT USING "
        "(tenant_id = (SELECT oaf.current_tenant()) "
        "AND EXISTS (SELECT 1 FROM oaf.current_file_link() l WHERE l.method = 'PUT'))"
    )
    _assert_reported(
        _findings(owner_conn),
        "m03_vault.tenant_keys: 2 policies ['tenant_read', 'tenant_wall'] (pinned ['tenant_wall'])",
    )


def test_the_key_tables_put_link_policies_are_owed_only_before_0021(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """``read_policy_dropped_by`` and ``update_policy_dropped_by``, on the real schema stamped
    back one revision: a database upgraded from the release that shipped 0019 and not yet past
    0021 is owed both PUT-link policies on both key tables, and is told so."""
    assert _findings(owner_conn) == []
    (head,) = superuser.execute("SELECT version_num FROM m03_vault.alembic_version").fetchone()  # type: ignore[misc]
    superuser.execute(
        "UPDATE m03_vault.alembic_version SET version_num = '0020_files_maintenance_login'"
    )
    try:
        _assert_reported(
            _findings(owner_conn),
            "m03_vault.tenant_keys: 1 policies ['tenant_wall'] "
            "(pinned ['link_update', 'tenant_read', 'tenant_wall'])",
            "m03_vault.tenant_key_state: 1 policies ['tenant_wall'] "
            "(pinned ['link_update', 'tenant_read', 'tenant_wall'])",
        )
    finally:
        superuser.execute("UPDATE m03_vault.alembic_version SET version_num = %s", (head,))
    assert _findings(owner_conn) == []


@pytest.mark.parametrize(
    ("grant", "finding"),
    [
        (
            "GRANT UPDATE (wrapped_dek) ON m03_vault.tenant_keys TO oaf_vault_link",
            "role oaf_vault_link: holds UPDATE on m03_vault.tenant_keys.wrapped_dek "
            "(bounded to columns ['encryptions'])",
        ),
        (
            "GRANT UPDATE ON m03_vault.tenant_keys TO oaf_vault_link",
            "role oaf_vault_link: holds table-level UPDATE on m03_vault.tenant_keys "
            "(bounded to columns ['encryptions'])",
        ),
        (
            "GRANT UPDATE (current_key_version) ON m03_vault.tenant_key_state TO oaf_vault_link",
            "role oaf_vault_link: holds UPDATE on m03_vault.tenant_key_state.current_key_version "
            "(bounded to columns ['tenant_id'])",
        ),
    ],
)
def test_guard_bounds_a168s_owner_to_its_two_update_columns(
    superuser: psycopg.Connection, owner_conn: Connection, grant: str, finding: str
) -> None:
    """A168's owner bypasses the wall and reads both key tables whole: an UPDATE wider than the
    counter (or, on the key state, than the column ``FOR SHARE`` needs) is a finding, though
    ``BOUNDED_ROLES`` alone reads it as the UPDATE it already allows."""
    assert _findings(owner_conn) == []
    superuser.execute(grant)
    _assert_reported(_findings(owner_conn), finding)


# ------------------------------------------------------------------ schema usage (oaf-api#186)


def test_guard_fails_when_a_pinned_schema_usage_grant_is_revoked(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The proof asked for on oaf-api#186: take one ``USAGE`` grant away and the guard goes red.

    ``EXECUTE`` on a function in a schema a role cannot enter is dead letter, and before this the
    guard pinned the ``EXECUTE`` alone — so two modules' ``enqueue_event_job`` raised
    ``permission denied for schema oaf`` on every call for as long as they had existed.
    """
    assert _findings(owner_conn) == []  # control: the migrated database is clean
    superuser.execute("REVOKE USAGE ON SCHEMA oaf FROM m03_vault_event_jobs")
    _assert_reported(
        _findings(owner_conn),
        "schema oaf: m03_vault_event_jobs is pinned for USAGE and does not hold it",
    )


def test_guard_fails_on_a_schema_usage_grant_that_no_pin_names(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The other direction: a role let into a schema without a pin saying so.

    This is the half that matters for the wall. A role that can enter ``m03_vault`` can look up
    the vault's objects, and whether it should be able to is a decision, not an accident.
    """
    superuser.execute("GRANT USAGE ON SCHEMA m03_vault TO oaf_auth")
    try:
        _assert_reported(
            _findings(owner_conn), "schema m03_vault: oaf_auth holds USAGE (not pinned)"
        )
    finally:
        superuser.execute("REVOKE USAGE ON SCHEMA m03_vault FROM oaf_auth")


def test_guard_fails_when_public_holds_usage_on_a_schema(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """``PUBLIC`` is every role there is, including one a later migration creates."""
    superuser.execute("GRANT USAGE ON SCHEMA m01_identity TO PUBLIC")
    try:
        _assert_reported(_findings(owner_conn), "schema m01_identity: PUBLIC holds USAGE")
    finally:
        superuser.execute("REVOKE USAGE ON SCHEMA m01_identity FROM PUBLIC")


def test_the_derived_check_would_have_caught_the_defect_with_no_pin_at_all(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The check that needs nobody to remember: ``EXECUTE`` implies ``USAGE``.

    The pin catches a missing grant only where somebody wrote the pin. This asks the database
    directly — is any role holding ``EXECUTE`` on a function in a schema it cannot enter, with no
    pin promising it the way in — and it is what makes oaf-api#186's class of fault self-reporting
    for the next module instead of latent until the worker runs.

    The state before this ticket is reproduced exactly: ``oaf/0008``'s grant revoked **and** its
    pin removed from the manifest, because the two together are what "nobody had thought about
    this" means. Both were needed — with the pin gone and the grant still in place the finding is
    the opposite one, ``holds USAGE (not pinned)``, which was the first version of this test and
    did not demonstrate anything about the derived check.
    """
    without_the_pin = dataclasses.replace(
        MANIFEST,
        schema_usage=tuple(
            pin
            for pin in MANIFEST.schema_usage
            if pin.migration != "oaf/0008_event_job_schema_usage"
        ),
    )
    assert _findings(owner_conn) == []  # control: with pin and grant, nothing
    for role in sorted(EVENT_JOB_ROLES_NEEDING_OAF_USAGE):
        superuser.execute(f"REVOKE USAGE ON SCHEMA oaf FROM {role}")
    findings = _findings(owner_conn, without_the_pin)
    # All three, M4's included. Its module is not built, so it has no ``enqueue_event_job`` of its
    # own yet — but it already holds ``EXECUTE`` on A92 from the baseline, so the check reports it
    # on the function it can reach and cannot enter. That is the case that matters most: the fault
    # is named before the module that would carry it is written.
    for role in sorted(EVENT_JOB_ROLES_NEEDING_OAF_USAGE):
        _assert_reported(
            findings,
            f"{role} holds EXECUTE and cannot enter schema oaf",
            "no USAGE, and no pin promises it",
        )


def test_the_derived_check_reports_an_execute_grant_nothing_promises(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """A module granting ``EXECUTE`` across schemas and forgetting the ``USAGE``, in one step.

    ``oaf_notify`` can enter ``oaf`` and not ``m01_identity``, so granting it ``EXECUTE`` on an
    ``m01_identity`` definer makes exactly the fault oaf-api#186 was, with no pin to excuse it.
    This is the shape the next module would arrive in, and it is reported immediately rather than
    when the worker first calls it.
    """
    assert _findings(owner_conn) == []
    superuser.execute(
        "GRANT EXECUTE ON FUNCTION m01_identity.read_outbox(bigint, integer) TO oaf_notify"
    )
    try:
        _assert_reported(
            _findings(owner_conn),
            "oaf_notify holds EXECUTE and cannot enter schema m01_identity",
            "no USAGE, and no pin promises it",
        )
    finally:
        superuser.execute(
            "REVOKE EXECUTE ON FUNCTION m01_identity.read_outbox(bigint, integer) FROM oaf_notify"
        )


def test_the_derived_check_is_silent_while_a_promised_grant_is_still_on_its_way(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The control for the ``promised`` / ``due`` split, with a genuinely undelivered migration.

    This repository grants ``EXECUTE`` on an ``oaf`` definer from the ``oaf`` chain and the
    matching ``USAGE`` from a module chain that runs several modules later, deliberately — see
    ``oaf/0006_tenancy_current_grants``. The guard runs after **every** module's upgrade, so a
    check that reported that interval would be red half way through every migration.

    The interval is reproduced properly: the grant is revoked **and** its pin is re-attributed to
    a revision this database has not applied, which is what "the migration has not run yet" means.
    Neither usage check may say anything. The first version of this test only revoked the grant on
    a fully migrated database, so the pin was still delivered and it asserted the delivered
    missing-grant finding instead — it would have passed even if the derived check had been
    narrowed to delivered pins only, which is the change it exists to catch.

    Then the same state with the pin delivered, where the missing grant **is** owed and reported.
    """
    undelivered = dataclasses.replace(
        MANIFEST,
        schema_usage=tuple(
            dataclasses.replace(pin, migration="oaf/9999_not_applied")
            if pin.schema == "oaf" and VAULT_LIFECYCLE in pin.roles
            else pin
            for pin in MANIFEST.schema_usage
        ),
    )
    superuser.execute(f"REVOKE USAGE ON SCHEMA oaf FROM {VAULT_LIFECYCLE}")

    quiet = _findings(owner_conn, undelivered)
    assert not any(VAULT_LIFECYCLE in f and "oaf" in f for f in quiet), quiet

    # The control for the control: with the pin delivered, the same database reports it.
    owed = _findings(owner_conn)
    _assert_reported(
        owed, f"schema oaf: {VAULT_LIFECYCLE} is pinned for USAGE and does not hold it"
    )
    # And in neither case does the derived check speak, because a pin promises the grant either
    # way: that is the difference between "not yet" and "nobody thought about it".
    assert not any("cannot enter schema oaf" in f for f in quiet + owed), quiet + owed

    # The third case, which is what makes the two above mean anything: with no pin for this pair
    # at all, the derived check DOES speak. Without it, both silences could come from the derived
    # query never selecting this role — it holds exactly one non-owner EXECUTE entry in schema
    # oaf, on oaf.current_tenant(), and a control that depends on that should assert it.
    unpinned = dataclasses.replace(
        MANIFEST,
        schema_usage=tuple(
            dataclasses.replace(pin, roles=pin.roles - {VAULT_LIFECYCLE})
            for pin in MANIFEST.schema_usage
        ),
    )
    _assert_reported(
        _findings(owner_conn, unpinned),
        f"{VAULT_LIFECYCLE} holds EXECUTE and cannot enter schema oaf",
        "no USAGE, and no pin promises it",
    )


# oaf-api#246. A94 ``oaf.rotate_api_key()`` is owned by ``oaf_minting``, which is deliberately
# ``NOBYPASSRLS``, and reads ``m01_identity.api_keys``, whose ``tenant_wall`` asks two functions
# of the authority schema. Named here rather than in each test so that a rename moves one line and
# a test that stops matching the live tree fails on the signature instead of on a silence.
A94 = "oaf.rotate_api_key()"
A94_WALLED_TABLE = "m01_identity.api_keys"
POLICY_FUNCTION = "oaf.current_credential_kind()"


def _without_the_minting_pin(function: str = POLICY_FUNCTION) -> Manifest:
    """``MANIFEST`` as it stood before anybody wrote the obligation down: ``oaf_minting`` is not
    pinned as able to call ``function``."""
    return dataclasses.replace(
        MANIFEST,
        definers=tuple(
            dataclasses.replace(pin, executable_by=pin.executable_by - {MINTING})
            if pin.signature == function
            else pin
            for pin in MANIFEST.definers
        ),
    )


def test_the_policy_function_check_reinstates_the_defect_and_goes_red_then_green(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """oaf-api#246, as the issue asks it be proved: put the defect back and watch the guard turn.

    The state before the fix is reproduced in both halves -- ``oaf/0013``'s grant revoked **and**
    the ``executable_by`` entry removed -- because the two together are what "nobody had thought
    about this" means. With the pin still in place the finding is the *pin's*, ``executable by
    [...] (pinned [...])``, which says a reviewed grant is missing and says nothing about the
    class this check exists for; ``test_..._is_silent_while_a_promised_grant_is_still_on_its_way``
    below is that case, kept apart on purpose.

    The grant is restored at the end and the guard asserted clean again. On a per-test database
    that is redundant for isolation, and it is not redundant as evidence: a check that has only
    ever been seen red could be red on a correct tree too, and the pass afterwards is what rules
    that out.
    """
    assert _findings(owner_conn) == []  # control: the fixed tree reports nothing
    superuser.execute(f"REVOKE EXECUTE ON FUNCTION {POLICY_FUNCTION} FROM {MINTING}")

    findings = _findings(owner_conn, _without_the_minting_pin())
    # Every name the issue requires, because the symptom arrives attributed to the wrong layer:
    # the caller sees a permission error from inside a policy its definer's author never wrote.
    _assert_reported(
        findings,
        f"definer {A94}: its owner {MINTING} reads {A94_WALLED_TABLE}, "
        f"whose policy tenant_wall calls {POLICY_FUNCTION}, and holds no EXECUTE on it "
        "(and no pin promises it), so every call raises permission denied for function "
        "current_credential_kind from inside that policy",
    )

    superuser.execute(f"GRANT EXECUTE ON FUNCTION {POLICY_FUNCTION} TO {MINTING}")
    assert _findings(owner_conn) == []
    # And with the grant back the obligation is met whether or not anybody pinned it: the derived
    # check asks the database, not the manifest. Only this check is asserted silent here, because
    # on the unpinned manifest the *pin* check is correctly loud -- it is now looking at a grant
    # nobody reviewed, which is the opposite finding and the one the first version of this
    # assertion mistook for a failure of the restore.
    restored = _findings(owner_conn, _without_the_minting_pin())
    assert not any("from inside that policy" in f for f in restored), restored


def test_the_policy_function_check_is_silent_while_a_promised_grant_is_still_on_its_way(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The control for the ``promised`` split, and the control for that control.

    Each ``EXECUTE`` is granted in the chain that creates its function (``oaf/0013``'s docstring),
    so a module's own policy function can be granted revisions after the policy that calls it. A
    check that reported that interval would be red half way through every migrate, which is why
    this one asks "has anybody written the obligation down" rather than "is the grant there yet".

    So with the pin present and the grant gone, the **pin** check speaks and this one must not:
    that missing grant is reviewed, named and already enforced. With the pin gone as well, this
    one speaks -- without that third case both silences could come from the query never selecting
    the pair at all, which is the failure mode a check like this fails by.
    """
    superuser.execute(f"REVOKE EXECUTE ON FUNCTION {POLICY_FUNCTION} FROM {MINTING}")

    promised = _findings(owner_conn)
    _assert_reported(promised, f"definer {POLICY_FUNCTION}: executable by")
    assert not any("from inside that policy" in f for f in promised), promised

    unpinned = _findings(owner_conn, _without_the_minting_pin())
    _assert_reported(unpinned, f"definer {A94}: its owner {MINTING} reads {A94_WALLED_TABLE}")


def test_the_policy_function_check_catches_a_policy_that_grows_a_call(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The other branch of oaf-api#246, on its own: the policy gains a call and nobody grants it.

    This is oaf-api#239's half with no manifest edit at all. ``tenant_wall`` on M1's walled tables
    is rewritten to ask one further question -- here ``oaf.current_subject()``, which
    ``oaf_minting`` has never held ``EXECUTE`` on -- and the obligation moves under a definer in
    another module's chain whose own migration is untouched and still correct. That is what makes
    the fault invisible to both branches that create it, and this check reports it from the policy
    change alone.

    Two findings, and both are wanted: ``_check_relations`` says the expression no longer matches
    its pin, which is the author's own change, and this one says who can no longer read the table,
    which is the part no reviewer of that diff would see.
    """
    grown = f"({NO_DELEGATION_CLAUSE} AND (SELECT oaf.current_subject()) IS NOT NULL)"
    _run(
        superuser,
        [f"ALTER POLICY tenant_wall ON {A94_WALLED_TABLE} USING {grown} WITH CHECK {grown}"],
    )
    _assert_reported(
        _findings(owner_conn),
        f"{A94_WALLED_TABLE}.tenant_wall: permissive=True",
        f"definer {A94}: its owner {MINTING} reads {A94_WALLED_TABLE}, "
        "whose policy tenant_wall calls oaf.current_subject(), and holds no EXECUTE on it",
    )


def _reaches(body: str, schema: str, table: str) -> bool:
    return _body_reaches(_sql_code_only(body), schema, table)


def test_the_body_reader_counts_a_read_and_not_a_mention() -> None:
    """``_body_reaches`` decides which definer owes a policy's function, so what counts as a
    reference is the whole accuracy of the check -- in both directions.

    A commented-out read must not count: that is how a body stops reading a table, and a reader
    that kept counting it would demand a grant for a table nothing touches, which is a finding
    nobody can clear and therefore a check somebody deletes. Nor may a name inside a ``RAISE``
    message count, for the same reason.

    And a real read must count however it is spelled. Each case below is a way of writing one
    that an earlier version of this reader got wrong.
    """
    assert _reaches("SELECT 1 FROM m01_identity.api_keys", "m01_identity", "api_keys")
    # Written quoted, written in another case, and written with space around the dot: all three
    # are the same table to Postgres, because an unquoted name folds to lower case.
    assert _reaches('SELECT 1 FROM "m01_identity"."api_keys"', "m01_identity", "api_keys")
    assert _reaches("SELECT 1 FROM M01_IDENTITY.API_KEYS", "m01_identity", "api_keys")
    assert _reaches("SELECT 1 FROM m01_identity . api_keys", "m01_identity", "api_keys")

    # Not a read: a comment, a block comment, and a literal that merely names the table.
    assert not _reaches("-- SELECT 1 FROM m01_identity.api_keys", "m01_identity", "api_keys")
    assert not _reaches("/* m01_identity.api_keys */", "m01_identity", "api_keys")
    assert not _reaches("RAISE NOTICE 'checked m01_identity.api_keys'", "m01_identity", "api_keys")
    # Nor a different table whose name merely starts with this one's.
    assert not _reaches("SELECT 1 FROM m01_identity.api_keys_archive", "m01_identity", "api_keys")
    # Unqualified is not a reference at all: every definer is ``SET search_path = pg_catalog``,
    # so an unqualified table name resolves to nothing.
    assert not _reaches("SELECT 1 FROM api_keys", "m01_identity", "api_keys")


def test_the_body_reader_survives_a_comment_marker_inside_a_literal() -> None:
    """The case a regex pass in either order gets wrong, which is why the reader is one scan.

    Stripping comments first loses the statement after a literal holding ``--`` or ``/*`` -- a
    **false negative**, the direction that matters, because the grant then goes unreported.
    Stripping literals first mis-reads an apostrophe inside a comment as an opening quote and
    swallows the code after it; that one is live on this tree, where sixteen reviewed definer
    bodies contain ``it's`` inside a comment.
    """
    after_a_fake_comment = """
        RAISE NOTICE '--';
        SELECT 1 FROM m01_identity.api_keys;
    """
    assert _reaches(after_a_fake_comment, "m01_identity", "api_keys")
    assert _reaches(
        "RAISE NOTICE '/*'; SELECT 1 FROM m01_identity.api_keys;",
        "m01_identity",
        "api_keys",
    )
    after_an_apostrophe_in_a_comment = """
        -- the caller's own tenant, which is what this reads
        SELECT 1 FROM m01_identity.api_keys;
    """
    assert _reaches(after_an_apostrophe_in_a_comment, "m01_identity", "api_keys")
    # A doubled quote keeps the literal open; the read after it is still a read.
    assert _reaches(
        "RAISE NOTICE 'it''s fine'; SELECT 1 FROM m01_identity.api_keys;",
        "m01_identity",
        "api_keys",
    )
    # An ``E''`` literal escapes a quote with a backslash where a plain one doubles it. Reading
    # that wrong ends the literal early and makes the scanner treat the real code after it as
    # quoted, which is the same false negative by another route.
    assert _reaches(
        "RAISE NOTICE E'it\\'s fine'; SELECT 1 FROM m01_identity.api_keys;",
        "m01_identity",
        "api_keys",
    )
    # Dollar quoting can hold anything, including what looks like code.
    assert not _reaches(
        "RAISE NOTICE $m$ SELECT 1 FROM m01_identity.api_keys $m$", "m01_identity", "api_keys"
    )
    # Postgres nests block comments, so the first ``*/`` does not end the outer one.
    assert not _reaches(
        "/* outer /* inner */ SELECT 1 FROM m01_identity.api_keys */",
        "m01_identity",
        "api_keys",
    )
    # ``$`` is legal inside an unquoted identifier, so this is not an opening tag. Read as one it
    # has no close, and the scanner blanks the rest of the body -- losing every read after it.
    assert _reaches(
        "SELECT foo$tag$bar; SELECT 1 FROM m01_identity.api_keys;", "m01_identity", "api_keys"
    )


def test_the_body_reader_finds_a_table_whose_name_needs_quoting() -> None:
    """A schema or table whose real name is mixed case or holds a hyphen.

    Nothing on this tree is named that way, and the reader is built from the **catalog's** names
    for exactly this reason: the version that extracted qualified-looking tokens from the body
    and lower-cased them -- which is sound for the question ``module_edges`` asks -- answered
    *no* for ``oaf_data."ApiKeys"`` and for any schema a regex of identifier characters cannot
    spell. A guard that answers no is silent, and silent is the one failure this check cannot
    have.
    """
    assert _reaches('SELECT 1 FROM oaf_data."ApiKeys"', "oaf_data", "ApiKeys")
    assert _reaches('SELECT 1 FROM "tenant-admin"."api keys"', "tenant-admin", "api keys")
    # And the case fold does not merge two tables that really differ: a lower-case catalogue
    # name is not matched by a quoted upper-case spelling of a *different* table.
    assert not _reaches('SELECT 1 FROM oaf_data."Other"', "oaf_data", "ApiKeys")


class _Recorder:
    """Stands in for ``alembic.op`` and records the statements ``upgrade()`` executes."""

    def __init__(self) -> None:
        self.executed: list[str] = []

    def execute(self, statement: object) -> None:
        self.executed.append(str(statement))

    def __getattr__(self, name: str) -> object:
        raise AssertionError(
            f"this migration calls op.{name}, which this recorder does not stand in for; "
            "teach it that call rather than letting the attribution check pass over it"
        )


def _executed_sql(path: pathlib.Path) -> list[str]:
    """The statements this migration's ``upgrade()`` really runs.

    Not its string constants: a constant nobody executes, a ``REVOKE``, or a comment all contain
    the same words as a grant, and the first version of this check accepted every one of them. So
    ``upgrade()`` is called with ``alembic.op`` replaced by a recorder, and what it hands to
    ``op.execute`` is what the pin is read against. A migration that reaches for any other ``op``
    call raises rather than being quietly skipped.
    """
    spec = importlib.util.spec_from_file_location(f"_pinned_{path.stem}", path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    recorder = _Recorder()
    with mock.patch.object(module, "op", recorder):
        module.upgrade()
    return recorder.executed


# A GRANT of USAGE on one schema, with its recipient list. Comments are stripped first, so a name
# that appears only after `--` cannot match, and REVOKE cannot match at all.
_COMMENT = re.compile(r"--[^\n]*")
_GRANT_USAGE = re.compile(
    r"\bGRANT\s+(?P<privileges>[A-Z, ]+?)\s+ON\s+SCHEMA\s+(?P<schemas>[\w, ]+?)\s+TO\s+"
    r"(?P<recipients>[\w, ]+)",
    re.IGNORECASE,
)


def _grants_usage(statement: str, schema: str, role: str) -> bool:
    """Does this one statement grant ``USAGE`` on ``schema`` to ``role``?"""
    for match in _GRANT_USAGE.finditer(_COMMENT.sub("", statement)):
        privileges = {p.strip().upper() for p in match["privileges"].split(",")}
        schemas = {s.strip() for s in match["schemas"].split(",")}
        recipients = {r.strip() for r in match["recipients"].split(",")}
        if {"USAGE", "ALL"} & privileges and schema in schemas and role in recipients:
            return True
    return False


def test_the_grant_matcher_refuses_what_only_looks_like_a_grant() -> None:
    """The matcher's own controls, because the first version of it accepted all four of these.

    Each line below contains every word the previous substring test looked for, and none of them
    grants ``oaf_notify`` ``USAGE`` on ``oaf``. They were reproduced against that earlier
    comprehension before this one was written.
    """
    assert _grants_usage("GRANT USAGE ON SCHEMA oaf TO oaf_notify", "oaf", "oaf_notify")
    assert _grants_usage(
        "GRANT USAGE ON SCHEMA oaf, m03_vault TO oaf_files, oaf_notify", "oaf", "oaf_notify"
    )
    assert _grants_usage("grant usage on schema oaf to oaf_notify", "oaf", "oaf_notify")
    # A revocation.
    assert not _grants_usage("REVOKE USAGE ON SCHEMA oaf FROM oaf_notify", "oaf", "oaf_notify")
    # Another recipient, with the role named only in a trailing comment.
    assert not _grants_usage(
        "GRANT USAGE ON SCHEMA oaf TO oaf_files -- oaf_notify", "oaf", "oaf_notify"
    )
    # A different privilege.
    assert not _grants_usage("GRANT CREATE ON SCHEMA oaf TO oaf_notify", "oaf", "oaf_notify")
    # A different schema.
    assert not _grants_usage("GRANT USAGE ON SCHEMA m03_vault TO oaf_notify", "oaf", "oaf_notify")
    # A role whose name merely starts the same way.
    assert not _grants_usage("GRANT USAGE ON SCHEMA oaf TO oaf_notifying", "oaf", "oaf_notify")


def test_every_schema_usage_pin_names_a_migration_that_executes_that_grant() -> None:
    """The pins' attribution, checked against what each migration runs instead of trusted.

    Fifty-two ``(schema, role)`` pairs were assigned to migrations by hand. A pair attributed to
    the wrong revision is silently wrong in one direction: a later one postpones enforcement (or
    suppresses it for ever, if that revision is never delivered here), an earlier one reports a
    missing grant during a legitimate upgrade. Neither direction is visible to the checks
    themselves, because the unexpected-grant half deliberately uses every pin whatever its
    delivery state.

    So each pin's migration is executed against a recorder and its statements parsed: the grant
    has to be one the migration really runs, on that schema, to that role.
    """
    unreadable: list[str] = []
    checked = 0
    for pin in MANIFEST.schema_usage:
        if pin.migration is None:
            continue  # a fixture or measurement schema, with no migration to read
        module, _, revision = pin.migration.partition("/")
        if _is_external(pin.migration):
            # oaf-api#192: an external module's revisions come from its published chain, which
            # carries digests and a graph and no SQL, so there is nothing here to execute. The
            # branch is on the pin, not on a ``None`` from ``module_scripts`` — that function now
            # answers for an external module too, and reading its answer as "not ours" would send
            # a shipped module down this path the day it stopped parsing.
            unreadable.append(pin.migration)
            continue
        scripts = module_scripts(module)
        assert scripts is not None, f"{pin.migration}: {module} ships no migrations"
        entry = scripts.revisions.get(revision)
        assert entry is not None, f"{pin.migration}: no such revision in {module}"
        assert entry[0] is not None, f"{pin.migration}: no file to read"
        statements = _executed_sql(entry[0])
        checked += 1
        for role in sorted(pin.roles):
            assert any(_grants_usage(s, pin.schema, role) for s in statements), (
                f"{pin.migration} does not execute a GRANT USAGE ON SCHEMA {pin.schema} "
                f"TO {role}, so this pin is attributed to the wrong revision"
            )
    # Every pin this test could not run belongs to a chain another repository ships, and there is
    # no other reason to skip one. Counted rather than named, so adding an external pin does not
    # need this number edited — and floored, so the loop above cannot go vacuous unnoticed.
    assert all(_is_external(m) for m in unreadable), unreadable
    assert checked >= 18, checked


# ------------------------------------------------- the egress writer's pins (oaf-api#191, #18)

# oaf-runner's 0001, as its shipped migration makes it: the schema granted to oaf_app, which is
# the grant oaf-runner#18 exists to move.
M10_AT_0001 = M10_ALLOWLIST_SQL

# oaf-runner's 0002 (oaf-runner#18), as the rulings specify it: the schema and the table's columns
# to oaf_worker, nothing to oaf_app, the writer owner role holding the schema and its two
# definers. Written here because oaf-api owns the guard for m10_runner and this is the state its
# pins describe; oaf-runner's own suite is what proves its migration produces it.
# The two definers M10 sections 2 and 3 declare, named so that the database fixture below and the
# published chain in ``published_m10_chain`` are built from one text. Two copies would let the
# digest agree with a body nothing installs, which is the fault the digest exists to catch.
A143_SQL = """CREATE FUNCTION m10_runner.replace_egress_allowlist(p_entries jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF session_user <> 'oaf_worker' OR NOT oaf.current_credential_is_operator() THEN
    RAISE EXCEPTION 'replace_egress_allowlist: refused' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(4, 0);
END $$"""

# ``position`` is quoted deliberately: it is a reserved word in a RETURNS TABLE column list, and
# M10 section 2 declares A144's first column with that name, so whoever writes the real definer in
# oaf-runner#18 has to quote it too. Unquoted this fails with ``syntax error at or near
# "position"``, which is how it was found here.
A144_SQL = """CREATE FUNCTION m10_runner.egress_allowlist_entries() RETURNS TABLE(
    "position" int, target text, port int, tenants uuid[], route_kinds text[], reason text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF session_user <> 'oaf_worker' OR NOT oaf.current_credential_is_operator() THEN
    RAISE EXCEPTION 'egress_allowlist_entries: refused' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY SELECT a.position, a.target, a.port, a.tenants, a.route_kinds, a.reason
                 FROM m10_runner.egress_allowlist a ORDER BY a.position;
END $$"""

M10_AT_0002 = [
    "SET ROLE oaf_owner",
    "CREATE SCHEMA m10_runner",
    "CREATE TABLE m10_runner.egress_allowlist (position integer PRIMARY KEY, "
    "target text NOT NULL, port integer NOT NULL, tenants uuid[] NOT NULL DEFAULT '{}', "
    "route_kinds text[] NOT NULL, reason text NOT NULL)",
    "CREATE TABLE m10_runner.egress_platform_networks (cidr cidr PRIMARY KEY)",
    "CREATE TABLE m10_runner.alembic_version (version_num varchar(32) PRIMARY KEY)",
    "INSERT INTO m10_runner.alembic_version VALUES ('0002_allowlist_grant_oaf_worker')",
    "REVOKE ALL ON m10_runner.egress_allowlist FROM PUBLIC",
    "GRANT USAGE ON SCHEMA m10_runner TO oaf_worker, oaf_egress_writer",
    "GRANT SELECT (target, port, tenants, route_kinds) ON m10_runner.egress_allowlist "
    "TO oaf_worker",
    "GRANT SELECT (cidr) ON m10_runner.egress_platform_networks TO oaf_worker",
    "GRANT SELECT (position, target, port, tenants, route_kinds, reason), INSERT, DELETE "
    "ON m10_runner.egress_allowlist TO oaf_egress_writer",
    "GRANT SELECT (cidr) ON m10_runner.egress_platform_networks TO oaf_egress_writer",
    A143_SQL,
    A144_SQL,
    "REVOKE ALL ON FUNCTION m10_runner.replace_egress_allowlist(jsonb) FROM PUBLIC",
    "REVOKE ALL ON FUNCTION m10_runner.egress_allowlist_entries() FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION m10_runner.replace_egress_allowlist(jsonb) TO oaf_worker",
    "GRANT EXECUTE ON FUNCTION m10_runner.egress_allowlist_entries() TO oaf_worker",
    # Handing the two functions to their owner needs the momentary grant every migration here
    # uses: Postgres 16 lets a non-superuser hand an object only to a role it can SET ROLE to, and
    # oaf_owner holds ADMIN OPTION alone on oaf_egress_writer -- which is the pin this ticket adds.
    # oaf-runner#18's own migration needs these five statements for the same reason.
    # ... and the new owner needs CREATE on the schema to hold an object there, granted and taken
    # back at once, exactly as oaf/0004_internal_idempotency does for its own definer's owner.
    "GRANT oaf_egress_writer TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m10_runner TO oaf_egress_writer",
    "ALTER FUNCTION m10_runner.replace_egress_allowlist(jsonb) OWNER TO oaf_egress_writer",
    "ALTER FUNCTION m10_runner.egress_allowlist_entries() OWNER TO oaf_egress_writer",
    "REVOKE CREATE ON SCHEMA m10_runner FROM oaf_egress_writer",
    "REVOKE oaf_egress_writer FROM oaf_owner",
    "RESET ROLE",
]


def published_m10_chain() -> dict[str, object]:
    """The chain a database at the fixture's ``0002`` would have published.

    ``0001`` as oaf-runner really ships it -- a table and grants, no definers -- and ``0002`` with
    A143 and A144, their digests taken from ``A143_SQL`` and ``A144_SQL`` by the same function the
    generator uses. This is the stand-in oaf-api#192 asks for: oaf-runner has written neither
    definer yet, so the machinery is proved against a synthetic chain and the real digests arrive
    when oaf-runner#18 lands and the artefact is regenerated.
    """
    return {
        M10_EGRESS_ALLOWLIST.split("/", 1)[1]: {"parents": [], "definers": {}},
        M10_EGRESS_WRITER.split("/", 1)[1]: {
            "parents": [M10_EGRESS_ALLOWLIST.split("/", 1)[1]],
            "definers": {
                "m10_runner.replace_egress_allowlist(jsonb)": _definer_entry(
                    A143_SQL, "m10_runner.replace_egress_allowlist(jsonb)", "v"
                ),
                "m10_runner.egress_allowlist_entries()": _definer_entry(
                    A144_SQL, "m10_runner.egress_allowlist_entries()", "s"
                ),
            },
        },
        # oaf-runner#3's landing revision, described and not delivered (the fixture's head is
        # 0002): without it the 0003 schema usage pin's start would be undescribed and add a note
        # to every test here that is about something else. Its definers are not the subject.
        M10_BOXES.split("/", 1)[1]: {
            "parents": [M10_EGRESS_WRITER.split("/", 1)[1]],
            "definers": {},
        },
        # oaf-runner#56's maintenance-login revision, likewise described and not delivered.
        M10_MAINTENANCE_LOGIN.split("/", 1)[1]: {
            "parents": [M10_BOXES.split("/", 1)[1]],
            "definers": {},
        },
    }


def published_m10_chain_without_definers() -> dict[str, object]:
    """The same chain with ``0002`` publishing no definers — a **synthetic** state, not today's.

    Today oaf-runner has written neither A143 nor A144 *nor the revision*, so the checked-in
    artefact describes ``0001`` alone; this fixture publishes a ``0002`` that exists nowhere, in
    order to reach the case where a revision is described and its definers are not. Called "the
    state today" in an earlier version of this docstring, which was wrong in the direction that
    matters: it invited a reader to treat a hand-built fixture as evidence about the real artefact.

    What it does buy is the one input that makes a pin unanchored while its revision is delivered,
    which is what ``unanchored_pins`` exists to report.
    """
    chain = published_m10_chain()
    chain[M10_EGRESS_WRITER.split("/", 1)[1]] = {
        "parents": [M10_EGRESS_ALLOWLIST.split("/", 1)[1]],
        "definers": {},
    }
    return chain


def at_0002(
    superuser: psycopg.Connection, tmp_path: pathlib.Path, *, definers: bool = True
) -> None:
    """Put the database **and** the published chain at the fixture's ``0002``, together.

    One helper on purpose. The state and the chain that describes it have to move as one: a test
    that ran the SQL without publishing the chain would be simulating a revision this release does
    not describe, and the guard would refuse it — correctly, but in a way that reads like a defect
    in whatever is under test. ``definers=False`` publishes the revision with no definer digests,
    which is the case where a revision is described and its definers are not — **synthetic**, like
    the revision itself: oaf-runner has written neither it nor the two definers, and the artefact
    this release carries describes only their ``0001``.
    """
    publish_chain(
        tmp_path, published_m10_chain() if definers else published_m10_chain_without_definers()
    )
    _run(superuser, M10_AT_0002)


def test_the_egress_writer_role_is_nologin_and_not_bypassrls(owner_conn: Connection) -> None:
    """M10 section 1 says the guard asserts it, so the guard is asserted to assert it.

    ``NOLOGIN`` because nothing may connect as the owner of the allowlist's only writer, and
    **not** ``BYPASSRLS`` because both egress tables are installation-scope with no row-level
    security — so nothing needs it, and a role that bypasses the wall without needing to is a
    crossing nobody asked for.
    """
    pin = next(r for r in ROLES if r.name == EGRESS_WRITER)
    assert pin.login is False
    assert pin.bypassrls is False
    assert pin.superuser is False
    assert pin.member_of == frozenset()
    assert pin.phase == 1  # created by bootstrap, before oaf-runner's migration hands it A143
    assert _findings(owner_conn) == []


@pytest.mark.parametrize(
    ("attribute", "sql"),
    [
        ("login", "ALTER ROLE oaf_egress_writer LOGIN"),
        ("bypassrls", "ALTER ROLE oaf_egress_writer BYPASSRLS"),
    ],
)
def test_guard_fails_when_the_egress_writer_gains_a_login_or_bypassrls(
    attribute: str, sql: str, owner_conn: Connection
) -> None:
    """The control for the pin above: each attribute, turned on, is reported by name."""
    with admin() as c:
        c.execute(sql)
    try:
        _assert_reported(_findings(owner_conn), f"role oaf_egress_writer: {attribute}=True")
    finally:
        with admin() as c:
            c.execute(f"ALTER ROLE oaf_egress_writer NO{attribute.upper()}")


def test_guard_fails_when_the_egress_writers_schema_usage_is_revoked(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """oaf-api#186's defect, refused in the week it was fixed.

    ``oaf/0009`` grants this role ``EXECUTE`` on ``oaf.current_subject()`` and ``USAGE`` on the
    schema it lives in. Take the ``USAGE`` away and both halves of #186's work speak: the pin says
    it is owed, and the derived check says the ``EXECUTE`` beside it is dead letter.
    """
    assert _findings(owner_conn) == []
    superuser.execute("REVOKE USAGE ON SCHEMA oaf FROM oaf_egress_writer")
    findings = _findings(owner_conn)
    _assert_reported(
        findings, "schema oaf: oaf_egress_writer is pinned for USAGE and does not hold it"
    )
    # The derived check needs the pin gone as well to speak -- with a pin in place the grant is
    # promised, which is the whole distinction #186 drew. Both directions, in one test, because
    # the ticket's done-when asks for the derived check by name.
    unpinned = dataclasses.replace(
        MANIFEST,
        schema_usage=tuple(
            dataclasses.replace(pin, roles=pin.roles - {EGRESS_WRITER})
            for pin in MANIFEST.schema_usage
        ),
    )
    _assert_reported(
        _findings(owner_conn, unpinned),
        "oaf_egress_writer holds EXECUTE and cannot enter schema oaf",
        "no USAGE, and no pin promises it",
    )


def test_the_m10_schema_usage_pin_names_the_runners_login_and_not_the_apis() -> None:
    """The correction this ticket exists for, asserted as a property of the pins.

    oaf-api#186 pinned ``oaf_app`` for this schema, copying oaf-runner's shipped ``0001``. That is
    wrong: the runner's login is ``oaf_worker``, and ``oaf_app`` must never be given to it because
    it carries every grant the API holds. Reverting the pin fails here, naming both logins — which
    is what the ticket's done-when asks for.
    """
    by_migration = {
        pin.migration: pin for pin in MANIFEST.schema_usage if pin.schema == "m10_runner"
    }
    assert set(by_migration) == {
        M10_EGRESS_ALLOWLIST,
        M10_EGRESS_WRITER,
        M10_BOXES,
        M10_MAINTENANCE_LOGIN,
    }, sorted(by_migration)
    # Their 0003 (oaf-runner#3): the definer owner and the purge owner, for their own bodies.
    assert by_migration[M10_BOXES].roles == frozenset({M10_DEFINER, "oaf_purge"})
    # Their 0004 (oaf-runner#56): the two maintenance logins, and oaf_app still nowhere.
    assert by_migration[M10_MAINTENANCE_LOGIN].roles == frozenset(
        {"oaf_runner_maintenance", "oaf_files_maintenance"}
    )
    # Their 0001 is the state today: the schema granted to oaf_app alone.
    assert by_migration[M10_EGRESS_ALLOWLIST].roles == frozenset({APP})
    # Their 0002 is the ruled state: the runner's own login, and the writer owner role whose
    # bodies read this schema. oaf_app appears nowhere in it.
    ruled = by_migration[M10_EGRESS_WRITER].roles
    assert ruled == frozenset({WORKER, EGRESS_WRITER}), sorted(ruled)
    assert APP not in ruled, "oaf_app must never be granted to the runner (oaf-runner#18)"


@pytest.mark.parametrize("state", ["absent", "at-0001", "at-0002"])
def test_the_m10_schema_usage_pins_follow_the_runners_head(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path, state: str
) -> None:
    """All three states of a grant mid-transition across two repositories are quiet.

    The reason has **changed** with oaf-api#192, and the old one is worth recording because this
    docstring asserted it until this change: delivery for an external module used to take
    ``set(heads)`` rather than the ancestors, so a pin on their ``0001`` stopped being due the
    moment their head moved — which made these three states quiet by accident and made any
    *fourth* state red. Now their chain is published, ``ancestors`` applies to it exactly as to
    ours, and the three states are quiet because the chain describes them.
    """
    if state == "at-0001":
        publish_chain(tmp_path, published_m10_chain())
        _run(superuser, M10_AT_0001)
    elif state == "at-0002":
        at_0002(superuser, tmp_path)
    assert _findings(owner_conn) == []


def test_guard_fails_when_the_runner_is_at_0002_but_still_grants_the_api_login(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The control for the three states above: the state is what makes them quiet, not the pins.

    oaf-runner at ``0002`` with ``0001``'s grant left in place — the migration half-applied, or a
    hand-made grant — is the thing oaf-runner#18 exists to prevent, and it is reported by name.
    """
    at_0002(superuser, tmp_path)
    assert _findings(owner_conn) == []
    superuser.execute("GRANT USAGE ON SCHEMA m10_runner TO oaf_app")
    _assert_reported(_findings(owner_conn), "schema m10_runner: oaf_app holds USAGE (not pinned)")


def test_a_pinned_grant_survives_a_later_external_revision_that_does_not_touch_it(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The point of publishing the chain: ancestry, so a newer revision is not a cliff.

    oaf-runner shipping a ``0003`` for any reason, keeping the correct grants, used to make every
    pin of theirs undelivered at once — their legitimate ``oaf_worker`` and ``oaf_egress_writer``
    USAGE read as ``holds USAGE (not pinned)``, red in **their** CI, for a change that touched
    nothing we pin. With the chain published, ``0002`` is an ancestor of ``0003`` and the pins stay
    delivered.
    """
    chain = published_m10_chain()
    chain["0003_unrelated"] = {"parents": ["0002_allowlist_grant_oaf_worker"], "definers": {}}
    publish_chain(tmp_path, chain)
    _run(superuser, M10_AT_0002)
    superuser.execute("UPDATE m10_runner.alembic_version SET version_num = '0003_unrelated'")
    assert _findings(owner_conn) == []


def test_revoking_that_grant_at_the_later_revision_is_still_reported(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The control for the test above: the range is not a blanket excuse.

    Ancestry keeps a pin delivered across a later revision, which is the whole point — so the
    thing to prove is that it still *requires* the grant. Revoke it at ``0003`` and the pin speaks.
    """
    chain = published_m10_chain()
    chain["0003_unrelated"] = {"parents": ["0002_allowlist_grant_oaf_worker"], "definers": {}}
    publish_chain(tmp_path, chain)
    _run(superuser, M10_AT_0002)
    superuser.execute("UPDATE m10_runner.alembic_version SET version_num = '0003_unrelated'")
    superuser.execute("REVOKE USAGE ON SCHEMA m10_runner FROM oaf_worker")
    _assert_reported(
        _findings(owner_conn),
        "schema m10_runner: oaf_worker is pinned for USAGE and does not hold it",
    )


def test_the_transition_is_reported_at_both_ends_until_the_chain_describes_it(
    owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """Both ends of the ``0001`` -> ``0002`` transition, reported while undescribed and quiet after.

    oaf-api#191 pinned the egress grants against oaf-runner's ``0002`` before that repository had
    written it, and while the published chain described only ``0001`` the live manifest produced
    **two** notes -- different faults with different consequences, and both were silences before
    they were reported:

    * the ``0002`` pin's **start** was undescribed, so that pin was promised but never due -- it
      quietly stopped asking for the grants it names;
    * the ``0001`` pin's **end** was ``0002`` as well, and an undescribed end never arrives, so
      that pin could not expire -- it went on requiring ``oaf_app``'s USAGE for as long as its own
      start was delivered. The conditional matters: an earlier wording said the pin keeps
      requiring the grant full stop, which is untrue while its start is undelivered, and this test
      asserted that wording.

    The second is newer: the first version of this report read only ``migration`` and never
    ``revoked_by``, so one end of every lifetime was unchecked.

    The checked-in chain now describes ``0002`` (oaf-runner's A143 and A144), so today's real state
    is **no** note, asserted first. The two notes are then asserted against the pre-``0002``
    artefact planted in a temporary directory, so the report is still shown to fire rather than
    only shown to be quiet -- an empty list alone would read the same from a report that never says
    anything. Both halves as the exact list, because the failure mode of this report is a note
    going missing, or one lingering after its cause is gone.

    No definer note, because none of their definers is installed in this database.
    """
    notes = unanchored_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    assert notes == [], notes

    publish_chain_before_0002(tmp_path)
    notes = unanchored_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    tail = "; regenerate the chain once that repository has shipped the revision"
    assert sorted(notes) == sorted(
        [
            "schema m10_runner: the start of the pin for ['oaf_egress_writer', 'oaf_worker'] names "
            "m10_runner/0002_allowlist_grant_oaf_worker, which the published chain does not "
            "describe, so it requires nothing" + tail,
            "schema m10_runner: the end of the pin for ['oaf_app'] names "
            "m10_runner/0002_allowlist_grant_oaf_worker, which the published chain does not "
            "describe, so the pin cannot expire through it, and goes on requiring its grant for "
            "as long as its start is delivered" + tail,
            # oaf-runner#3's 0003 is undescribed by a pre-0002 chain too.
            "schema m10_runner: the start of the pin for ['m10_runner_definer', 'oaf_purge'] names "
            "m10_runner/0003_boxes, which the published chain does not describe, so it requires "
            "nothing" + tail,
            # And oaf-runner#56's 0004.
            "schema m10_runner: the start of the pin for ['oaf_files_maintenance', "
            "'oaf_runner_maintenance'] names m10_runner/0004_maintenance_login, which the "
            "published chain does not describe, so it requires nothing" + tail,
        ]
    ), notes


def test_an_external_modules_definer_body_is_reported_as_not_compared(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The skip is reported, never silent (the condition on oaf-api#191).

    oaf-api ships no migration text for another repository's module, so A143's and A144's expected
    bodies are **unanchored** — the installed body is right there in ``pg_proc``, but there is
    nothing here to compare it against. The guard therefore says so, once per definer, rather than
    finding nothing and letting a reader infer coverage from a green run. oaf-api#192 re-anchors
    it with a pinned digest, after which this list is empty.
    """
    at_0002(superuser, tmp_path, definers=False)
    assert _findings(owner_conn) == []  # it is a report, not a finding
    notes = unanchored_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    assert len(notes) == 2, notes
    for signature in (
        "m10_runner.replace_egress_allowlist(jsonb)",
        "m10_runner.egress_allowlist_entries()",
    ):
        _assert_reported(notes, f"definer {signature}: body not compared")
    for note in notes:
        # Each note has to say *why* it could not compare, or a reader meets a bare "not compared"
        # and cannot tell a gap from a definer nobody checks. It must **not** claim the remaining
        # properties were checked: an undelivered pin returns before those comparisons, so that
        # claim was false in exactly the moved-head case this file tests elsewhere, and this
        # assertion required it.
        assert "carries no digest for it" in note, note
        assert "this line is about the body alone" in note, note
        assert "checked against the live catalogue" not in note, note


def test_no_definer_is_reported_as_unanchored_before_the_runner_has_migrated(
    owner_conn: Connection,
) -> None:
    """The control for the test above: the report is about definers that are really there.

    Without this, a list that was always two entries long — or always empty — would read the same.

    Narrowed with oaf-api#192, and the narrowing is the finding in
    ``test_the_transition_is_reported_at_both_ends_until_the_chain_describes_it``: the report can
    also carry lines about the *schema-usage* pins naming a revision the published chain does not
    describe, whatever is installed. So this asserts no **definer** note rather than an empty list,
    and the name says definer for the same reason: the stronger claim can be false for a reason
    that has nothing to do with definers.
    """
    notes = unanchored_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    assert [n for n in notes if n.startswith("definer ")] == [], notes


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        (
            "ALTER FUNCTION m10_runner.egress_allowlist_entries() OWNER TO oaf_purge",
            "owner oaf_purge (pinned oaf_egress_writer)",
        ),
        (
            "ALTER FUNCTION m10_runner.egress_allowlist_entries() VOLATILE",
            "volatility v (pinned s",
        ),
        (
            "ALTER FUNCTION m10_runner.egress_allowlist_entries() SECURITY INVOKER",
            "missing (its migration",
        ),
        (
            "GRANT EXECUTE ON FUNCTION m10_runner.egress_allowlist_entries() TO oaf_app",
            "executable by ['oaf_app', 'oaf_worker'] (pinned ['oaf_worker'])",
        ),
        (
            "ALTER FUNCTION m10_runner.egress_allowlist_entries() RESET search_path",
            "proconfig [] (pinned ['search_path=pg_catalog'])",
        ),
    ],
)
def test_an_external_definers_other_properties_are_still_checked(
    superuser: psycopg.Connection,
    owner_conn: Connection,
    tmp_path: pathlib.Path,
    mutation: str,
    expected: str,
) -> None:
    """What the unanchored body does **not** excuse, one mutation each.

    This is the control that bounds the skip. The body is the only thing oaf-api cannot check for
    another repository's definer; its owner, its grantees, its ``search_path``, its volatility and
    that it is a definer at all are all readable from the live catalogue, and each is still
    enforced. Without these five, "the body is unanchored" would be indistinguishable from "this
    definer is not checked".

    ``definers=False`` on purpose: the premise of this sweep is a body nothing here can compare,
    which this reaches with a synthetic chain — oaf-runner publishes no ``0002`` at all today, so
    the real artefact cannot produce this state. With the digests published the body is compared
    and this is a different test.
    """
    at_0002(superuser, tmp_path, definers=False)
    assert _findings(owner_conn) == []
    # As the cluster administrator, not as oaf_owner: these functions belong to oaf_egress_writer
    # now, and oaf_owner is deliberately not a member of it -- the momentary grant above was
    # revoked. A mutation is somebody with more privilege than the migrate step, which is the
    # threat these three describe.
    superuser.execute(mutation)
    _assert_reported(_findings(owner_conn), expected)


def _oaf_0009_statements() -> list[str]:
    """Every statement ``oaf/0009``'s ``upgrade()`` executes, in order, by path.

    Loaded the way the attribution test loads each pinned migration, because the module's name
    begins with a digit and cannot be imported with the ``import`` statement at all. Nothing is
    filtered: the two tests below run the whole sequence, including the momentary membership grant
    and its revoke, as the **migrate login** — which is the privilege lifecycle that distinguishes
    the real run from a convenient one, and the first version of these tests skipped it.
    """
    scripts = module_scripts("oaf")
    assert scripts is not None
    # oaf-api#192 widened a revision's file to ``Path | None``, because an external module's
    # revisions come from a published graph and have no file here. ``oaf`` is shipped, so it has
    # one -- asserted rather than assumed, since the day that stops being true this reads as a
    # path of ``None`` rather than as the shipped chain having gone missing.
    path = scripts.revisions["0009_egress_writer_grants"][0]
    assert path is not None, "oaf/0009 has no migration file"
    return _executed_sql(path)


def test_the_oaf_chain_grants_a46_when_it_already_exists(
    install: Install, fresh_db: str, superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The upgrade path, which a fresh database cannot exercise, run as the migrate login.

    On an existing installation M1's chain has already run, so
    ``oaf.current_credential_is_operator()`` is present at the **oaf** pass and its pin — which now
    lists ``oaf_egress_writer`` — is compared exactly there, several modules before M1's ``0008``
    supplies the grant. A fresh install never sees that, because A46 does not exist at the oaf pass
    and so is not checked at all.

    Why the suite did not catch it when this was written: every database a test here reached head
    in a single ``migrate_cli`` run, or was copied from the template that did, and several tests
    *simulate* delivery by writing or dropping ``alembic_version`` rows — which changes what the
    guard believes without running a migration. No test applied one revision's statements and then
    a later revision's. ``tests/db/test_upgrade.py`` now does (oaf-api#194): it builds the database
    of each supported start point and runs the real migrate step forward. This test stays as the
    narrower one, on ``oaf/0009``'s statements alone.

    Run as ``oaf_owner``, the login ``oaf-migrate`` uses, and with **every** statement of the
    revision including the momentary ``GRANT oaf_operator_check … SET TRUE`` and its ``REVOKE``.
    A superuser can ``SET ROLE`` to anything, so running it as one would prove the grant lands and
    nothing about whether the migrate login can get there — and the membership pair is the part
    most likely to behave differently. The guard being clean afterwards is also the assertion that
    no standing membership was left behind: it pins ``oaf_owner``'s ``member_of`` exactly.
    """
    # Revoked as the grantor, with CASCADE: A46 is owned by oaf_operator_check, which granted
    # the privilege. On a freshly migrated database M1's unconditional grant is what made it --
    # this chain's conditional branch was skipped, because A46 did not exist when the oaf pass
    # ran. CASCADE because removing the dependents is also what lets the membership revoke at the
    # end of the sequence below succeed.
    superuser.execute("SET ROLE oaf_operator_check")
    superuser.execute(
        "REVOKE EXECUTE ON FUNCTION oaf.current_credential_is_operator() "
        "FROM oaf_egress_writer CASCADE"
    )
    superuser.execute("RESET ROLE")
    _assert_reported(
        _findings(owner_conn),
        "definer oaf.current_credential_is_operator(): executable by",
    )

    with psycopg.connect(install.url("oaf_owner", fresh_db), autocommit=False) as migrate_login:
        for statement in _oaf_0009_statements():
            migrate_login.execute(statement)
        migrate_login.commit()

    assert _findings(owner_conn) == []


def test_the_oaf_chains_a46_grant_is_skipped_when_it_does_not_exist_yet(
    install: Install, fresh_db: str, superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The other half: with A46 absent the same sequence must do nothing to it and not raise.

    Without the ``to_regprocedure`` guard the fresh path fails with *function
    oaf.current_credential_is_operator() does not exist*, which is where the first version of this
    revision ended up — in the oaf chain, before M1 creates A46. Here A46 is dropped to put the
    database back in that state, and the whole sequence is run as the migrate login again.

    Together with the test above this isolates the conditional: removing the ``to_regprocedure``
    guard turns that one red and leaves this one green, rather than failing both.
    """
    superuser.execute("DROP FUNCTION oaf.current_credential_is_operator() CASCADE")
    assert (
        superuser.execute(
            "SELECT to_regprocedure('oaf.current_credential_is_operator()')"
        ).fetchone()[0]
        is None
    )

    with psycopg.connect(install.url("oaf_owner", fresh_db), autocommit=False) as migrate_login:
        for statement in _oaf_0009_statements():
            migrate_login.execute(statement)  # must not raise
        migrate_login.commit()

    # And the membership the sequence grants itself is gone again, whichever branch it took. The
    # guard pins oaf_owner's member_of exactly, so a leftover membership is a finding -- but it
    # cannot be read from _findings here, because dropping A46 is itself a finding. Asserted
    # directly instead.
    held = superuser.execute(
        "SELECT count(*) FROM pg_auth_members m "
        "JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles g ON g.oid = m.member "
        "WHERE r.rolname = 'oaf_operator_check' AND g.rolname = 'oaf_owner' AND m.set_option"
    ).fetchone()
    assert held is not None and held[0] == 0, "the momentary SET membership was left behind"


def test_guard_names_a_stale_artefact_when_the_runner_moves_past_what_it_describes(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """A head the published chain does not describe is named as a **stale artefact**.

    The old reason for this test is gone and worth recording, because this docstring asserted it
    until oaf-api#192: delivery for an external module used to take the head alone, so *any* new
    revision of theirs made every pin undelivered at once. Now their chain is published and
    ancestry applies — a revision the chain describes is fine, and one it does not cannot be
    placed in the graph at all.

    When that happens the pins of that chain do go undelivered, so objects created by them read as
    *present before its migration has run*. The finding names the cause above those symptoms, and
    it is the only honest thing this repository can say: it does not hold their source and cannot
    tell what their newer revision changed.
    """
    at_0002(superuser, tmp_path)
    assert _findings(owner_conn) == []
    superuser.execute("UPDATE m10_runner.alembic_version SET version_num = '0003_something_later'")
    findings = _findings(owner_conn)
    _assert_reported(
        findings,
        "module m10_runner: at ['0003_something_later'], which the published chain this release "
        "carries does not describe",
        "the artefact is stale, not the grants; regenerate it",
    )
    # And the symptoms it explains are still there as well -- this check names the cause, it does
    # not suppress them. Said plainly because a reader of the output will see both.
    assert any("present before its migration" in f for f in findings), findings


def test_the_stale_head_check_is_quiet_when_the_runner_is_at_a_described_revision(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """Both revision names this release describes are accepted, and absence is quiet too.

    Narrower than it first read, and worth saying so: this stamps the ``0001`` fixture's version
    table as ``0002`` without changing an object or a grant, so it is evidence that ``0002`` is an
    **accepted head name** and nothing about whether an upgrade to it is quiet. That is
    ``test_the_m10_schema_usage_pins_follow_the_runners_head``, which builds each state's real
    objects. Here every other finding is ignored on purpose, so this can pass over a database that
    is wrong in other ways.
    """
    assert _findings(owner_conn) == []  # their chain absent
    # The accepted revisions are the ones the **published chain** describes, so the chain carrying
    # both has to be published here. The checked-in artefact describes only oaf-runner's real
    # ``0001``, and stamping ``0002`` over it is the stale-artefact case, which is the test below.
    publish_chain(tmp_path, published_m10_chain())
    _run(superuser, M10_AT_0001)
    assert not any("does not describe" in f for f in _findings(owner_conn))
    superuser.execute(
        "UPDATE m10_runner.alembic_version SET version_num = '0002_allowlist_grant_oaf_worker'"
    )
    assert not any("does not describe" in f for f in _findings(owner_conn))


def test_a_future_phases_revision_is_not_a_supported_external_head(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """A revision some later-phase pin mentions is not a state the published chain describes.

    The manifest names ``m10_runner/phase2`` on several phase 2 definer pins. The accepted states
    are the revisions the **published chain** describes, not the ones a pin happens to mention —
    so adding a future pin cannot make a head acceptable, and a head at ``phase2`` is reported.
    Before oaf-api#192 the check read the pins, and adding a pin would have silenced it.
    """
    at_0002(superuser, tmp_path)
    assert _findings(owner_conn) == []
    superuser.execute("UPDATE m10_runner.alembic_version SET version_num = 'phase2'")
    _assert_reported(
        _findings(owner_conn),
        "module m10_runner: at ['phase2'], which the published chain this release carries "
        "does not describe",
    )


def test_an_external_module_with_an_empty_version_table_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """A version table recording nothing is not the same as a module that is absent.

    Absent means no table, and every pin of theirs is legitimately not due. A table with no row
    means their objects may be installed with nothing saying which revision made them, and an
    earlier version of the head check was quiet about it because its "unknown heads" list was
    empty.
    """
    at_0002(superuser, tmp_path)
    superuser.execute("DELETE FROM m10_runner.alembic_version")
    _assert_reported(
        _findings(owner_conn),
        "module m10_runner: has a version table recording no revision",
    )


def test_the_unanchored_report_names_a_qualified_signature_whatever_the_search_path_is(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The control for the fix that stopped this report being silent.

    ``regprocedure`` omits the schema of anything already on the search path, so with
    ``m10_runner`` on it the definer prints as ``egress_allowlist_entries()``, matches no
    qualified pin, and is reported by nothing — the report written to end a blind spot inheriting
    the blind spot, by the same trap as oaf-api#186. Reintroducing it without this control would
    pass every other test here, because they all run with the default path.
    """
    at_0002(superuser, tmp_path, definers=False)
    owner_conn.execute(text("SET LOCAL search_path TO m10_runner, public"))
    notes = unanchored_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    assert len(notes) == 2, notes
    for signature in (
        "m10_runner.replace_egress_allowlist(jsonb)",
        "m10_runner.egress_allowlist_entries()",
    ):
        _assert_reported(notes, f"definer {signature}: body not compared")


def test_the_unanchored_report_still_names_a_definer_after_their_head_moves_on(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """Presence is the condition, not delivery — which is what the report promises.

    Their chain moving to a revision this release does not describe does not uninstall anything:
    both bodies are still there and still uncomparable. An earlier version required delivery as
    well, so the report went quiet exactly when their chain had moved and the stale-pin finding
    was already firing — the moment a reader most needs to know the bodies were never compared.
    """
    at_0002(superuser, tmp_path, definers=False)
    assert len(unanchored_pins(owner_conn, MANIFEST, phase=1)) == 2
    owner_conn.rollback()
    superuser.execute("UPDATE m10_runner.alembic_version SET version_num = '0003_something_later'")
    notes = unanchored_pins(owner_conn, MANIFEST, phase=1)
    owner_conn.rollback()
    assert len(notes) == 2, notes


# ------------------------------------------- the digest that re-anchors the body (oaf-api#192)


def test_a_published_digest_anchors_an_external_definers_body(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The point of the ticket: with a digest published, the body is compared and nothing is
    reported as unanchored.

    This is the green direction, and on its own it proves very little — a check that compared
    nothing would pass it too. The two tests below are the ones that give it meaning.
    """
    at_0002(superuser, tmp_path)
    assert _findings(owner_conn) == []
    assert unanchored_pins(owner_conn, MANIFEST, phase=1) == []
    owner_conn.rollback()


def test_a_body_that_differs_from_its_published_digest_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The red direction, which is the whole reason for the digest.

    oaf-api#191 shipped with this gap: the installed body could be replaced entirely while every
    other property was preserved, and the guard said only that it had not looked. Here the
    installed A143 keeps its signature, owner, grantees, volatility and ``search_path`` and loses
    its authorisation check — the shape of the change a digest exists to catch — and the guard
    names it.
    """
    at_0002(superuser, tmp_path)
    assert _findings(owner_conn) == []
    # As the cluster administrator: the function belongs to oaf_egress_writer and oaf_owner is
    # deliberately not a member. Replacing a definer's body is somebody with more privilege than
    # the migrate step, which is the threat this check describes.
    superuser.execute(
        """CREATE OR REPLACE FUNCTION m10_runner.replace_egress_allowlist(p_entries jsonb)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(4, 0);
END $$"""
    )
    findings = _findings(owner_conn)
    _assert_reported(
        findings,
        "definer m10_runner.replace_egress_allowlist(jsonb): body does not match the digest "
        "published for m10_runner/0002_allowlist_grant_oaf_worker",
        "if a later revision of theirs replaced the body, the pin has to name that revision",
    )
    # And nothing else moved, which is what makes this a body finding rather than a side effect of
    # the rewrite: CREATE OR REPLACE keeps the owner and the ACL, so A144 and every other pinned
    # property stay clean and this is the only finding.
    assert len(findings) == 1, findings


def test_reindenting_an_external_body_moves_its_digest_and_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The cost of an exact digest, asserted rather than left for somebody to discover.

    An earlier round of this ticket collapsed runs of whitespace so that reindenting would not
    turn this repository red. That tolerance is gone, because it was **blind to a semantic change
    in the same stroke**: collapsing the newline after ``-- guard`` let the comment swallow the
    authorisation check on the next line, and the guarded and unguarded bodies hashed alike. The
    control for that is ``test_the_digest_separates_a_commented_out_guard_from_a_live_one``.

    So this is the price, written down where it bites: a purely cosmetic reformat over there is
    reported here until the artefact is regenerated. The finding says so, naming the command.
    """
    at_0002(superuser, tmp_path)
    assert _findings(owner_conn) == []
    reflowed = re.sub(r"\n\s*", "\n      ", A143_SQL).replace(
        "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION"
    )
    assert reflowed != A143_SQL.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION")
    superuser.execute(reflowed)
    _assert_reported(
        _findings(owner_conn),
        "definer m10_runner.replace_egress_allowlist(jsonb): body does not match the digest",
        "If that revision's own text changed, regenerate the chain artefact",
    )


def test_a_digest_taken_under_another_normalisation_is_refused_not_compared(
    tmp_path: pathlib.Path,
) -> None:
    """A digest this release cannot compare is refused, rather than compared and failing.

    Comparing two digests taken under different normalisations is meaningless, and the failure it
    would produce reads exactly like a body that really drifted — an operator would go looking for
    a tampered definer. The artefact names its own normalisation so this release can tell the
    difference and say which it is.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    (directory / "m10_runner.json").write_text(
        json.dumps(
            {
                "module": "m10_runner",
                "generated_from": "fixture",
                "normalisation": "collapse-whitespace-v0",
                "revisions": {},
            }
        ),
        encoding="utf-8",
    )
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    with pytest.raises(MigrationTextError, match="regenerate the artefact"):
        migration_text.external_chain("m10_runner")


def test_the_checked_in_artefact_is_the_snapshot_this_release_carries() -> None:
    """A **snapshot** of the artefact in this release. It says nothing about oaf-runner.

    Two names ago this claimed agreement with the generator, which it never invoked; one name ago
    it claimed to describe "what the runner ships", which it cannot: it loads the committed JSON
    and reads it, so it stays green while oaf-runner adds ten revisions and goes red when the
    artefact is correctly regenerated. Both readings were flattering and wrong, in a test whose
    whole subject is a file that can go stale.

    What a snapshot is worth here: regenerating the artefact fails this test, so the regeneration
    arrives in a diff a reviewer has to look at rather than as a quiet data change. Freshness
    against their source is ``scripts/gen_external_chain.py --check``, which needs both checkouts
    and so cannot run in this repository's CI at all; the generator itself is exercised by
    ``test_the_generator_publishes_the_exact_body_of_a_definer_it_reads``.

    A ``generated_from`` that no longer matches their head is **not** a failure — see the
    generator's module docstring — because a pin may legitimately outlive the commit it was
    generated from. The normalisation is not asserted either: ``external_chain`` refuses a
    mismatch, so an assertion would restate the loader rather than test anything, and the control
    for it is ``test_a_digest_taken_under_another_normalisation_is_refused_not_compared``.
    """
    chain = migration_text.external_chain("m10_runner")
    assert chain is not None, "the checked-in artefact is missing"
    assert chain.module == "m10_runner"
    assert chain.generated_from, "the artefact records no provenance"
    # Exactly what oaf-runner's source really has today, so this fails when the artefact is
    # regenerated and says what changed rather than going quietly out of date.
    assert sorted(chain.revisions) == [
        "0001_egress_allowlist",
        "0002_allowlist_grant_oaf_worker",
        "0003_boxes",
        "0004_maintenance_login",
        "0005_no_file_link_walls",
        "0006_chat_delivery_route_kind",
        "0007_sweep_needs_claim",
        "0008_narrow_bypass_reads",
    ], sorted(chain.revisions)
    parents, landing = chain.revisions["0003_boxes"]
    assert parents == ("0002_allowlist_grant_oaf_worker",), parents
    # oaf-runner#3: A86-A88, the live-row check and the module's purge, each body by digest.
    assert {sig: fn.body_digest for sig, fn in landing.items()} == {
        "m10_runner.claim_box_check(integer)": (
            "exact-v1:e20641a87d3f5d4be2269f27a0c161040984f75af82c63ead11657d7700c7d8c"
        ),
        "m10_runner.claim_box_sweep(integer)": (
            "exact-v1:764ada89c86743f4a83d5467913f3e556f41425e72aeb6f775e4d90c90e0d34a"
        ),
        "m10_runner.complete_box_sweep(uuid)": (
            "exact-v1:14576612b84f01dfbccee5273cacbd186ab9560361c95baaf550187d4bbec096"
        ),
        "m10_runner.on_tenant_lifecycle(uuid)": (
            "exact-v1:a519e402428ca5ed558d9eada288686e5485933b88c8fb0d8510798c62d86efa"
        ),
        "m10_runner.purge_tenant_rows(uuid)": (
            "exact-v1:0c81d85e185ae7aae1d9f87844735e46d864e3319493141c1ce2df51a222a340"
        ),
    }, landing
    # oaf-runner#56: A86-A88 and the live-row check replaced in place, each refusing every session
    # user but ``oaf_runner_maintenance``. The purge is granted there, not rewritten.
    parents, login = chain.revisions["0004_maintenance_login"]
    assert parents == ("0003_boxes",), parents
    assert {sig: fn.body_digest for sig, fn in login.items()} == {
        "m10_runner.claim_box_check(integer)": (
            "exact-v1:862f78e19a6cbd583d7975ffa38b4e04e1f91a5086efefb250d0d5e84c9a49ea"
        ),
        "m10_runner.claim_box_sweep(integer)": (
            "exact-v1:17351506c874cc13c33852935b9a42f7d84c54380b63acdc062989705c90f1e0"
        ),
        "m10_runner.complete_box_sweep(uuid)": (
            "exact-v1:ca03740d4cfc9859f68d0b6963e04b9d915c611489a7d060b0288d54d4e4b6fb"
        ),
        "m10_runner.on_tenant_lifecycle(uuid)": (
            "exact-v1:5d3ce1ed27f98abee670e41b5f9ce046843e0f057ffc879ec677a793333a6527"
        ),
    }, login
    assert {sig: fn.language for sig, fn in login.items()} == dict.fromkeys(login, "plpgsql")
    # oaf-runner#55: the file_link refusal on ``boxes``' wall, by ALTER POLICY; no definer.
    assert chain.revisions["0005_no_file_link_walls"] == (("0004_maintenance_login",), {})
    assert chain.revisions["0001_egress_allowlist"] == ((), {})
    parents, definers = chain.revisions["0002_allowlist_grant_oaf_worker"]
    assert parents == ("0001_egress_allowlist",), parents
    # The digests too: a regenerated body moves one, and that is the change a reviewer must see.
    assert {sig: fn.body_digest for sig, fn in definers.items()} == {
        "m10_runner.egress_allowlist_entries()": (
            "exact-v1:709c7f73e2ab8e584159e51db9cf69c158be09000702d9961d4ee0f80fddd73f"
        ),
        "m10_runner.replace_egress_allowlist(jsonb)": (
            "exact-v1:cbeace6a4da5fbb40ba4dd97f99733833ae8762e562933a226298a7c8851d048"
        ),
    }, definers
    # oaf-runner#83: A143 replaced in place to take route kind ``chat_delivery``; A144 untouched.
    parents, chat = chain.revisions["0006_chat_delivery_route_kind"]
    assert parents == ("0005_no_file_link_walls",), parents
    assert {sig: fn.body_digest for sig, fn in chat.items()} == {
        "m10_runner.replace_egress_allowlist(jsonb)": (
            "exact-v1:b0235782a267e1afc70271720087d99a356cff48c3165847243835ad3f9cee01"
        ),
    }, chat
    # oaf-runner#31: A88 replaced in place to complete a row only under a live sweep lease.
    parents, sweep = chain.revisions["0007_sweep_needs_claim"]
    assert parents == ("0006_chat_delivery_route_kind",), parents
    assert {sig: fn.body_digest for sig, fn in sweep.items()} == {
        "m10_runner.complete_box_sweep(uuid)": (
            "exact-v1:538b162354aeae7ecadf86f4b98a744f75c106492ba1b906eb8fa0f31fa9c0a3"
        ),
    }, sweep
    # OpenAgenticFramework#229: grants alone, so no definer.
    assert chain.revisions["0008_narrow_bypass_reads"] == (("0007_sweep_needs_claim",), {})


def test_the_checked_in_m09_artefact_is_the_snapshot_this_release_carries() -> None:
    """The same snapshot for oaf-orchestrator's chain: 0001 describes no definer, 0002 four, 0003
    (S33, oaf-api#327: the run-thread lock and startRun's idempotency rows) none, 0003b
    (oaf-orchestrator#1: the run credential follows the lease) A12 and A74 again, replaced in
    place, 0003c (oaf-orchestrator#1 part 3) A85, the module's purge and A30, 0003d
    (oaf-orchestrator#3) A15 and the purge again, replaced in place, 0003e
    (oaf-orchestrator#2) both replaced in place once more, 0003f (oaf-orchestrator#44) A85
    replaced in place for the consumer's own login, 0003g (oaf-orchestrator#43) none: it
    alters the walls' policies only, 0003h (oaf-orchestrator#48) A101, and 0003i
    (oaf-orchestrator#51) M9's run-event reader A76 and its A77, beside the non-definer trigger
    that stamps ``run_events.xact``, 0003j (oaf-orchestrator#54) A21 replaced in place for
    the run worker's login, 0003k (oaf-orchestrator#61) none: it adds
    ``pending_actions.created_by_user`` only, and 0003l (oaf-orchestrator#60) the purge again,
    replaced in place to empty ``run_settings`` and the tenant's run-cap override, beside the
    non-definer function both run-cap triggers call (pinned in ``TRIGGERS``), and 0003m
    (oaf-orchestrator#67) A12 replaced in place to apply the per-tenant run cap, beside the
    non-definer function the ``runs_retain_until`` trigger calls (pinned in ``TRIGGERS``), and
    0003n (oaf-orchestrator#7) A74, A20 and the purge replaced in place: a waiting run's claim is
    held while its lease is live, and the purge empties ``run_inputs``, and 0003o
    (oaf-kernel#179) none: it adds the two ``runs.workspace_snapshot_*`` columns only, and 0003p
    (oaf-orchestrator#9) none: it adds ``runs.program_counter`` and
    ``run_settings.item_reference_threshold_mb`` only, and 0003r (oaf-orchestrator#9) the purge
    replaced in place to empty the new ``steps`` table, and 0003s (oaf-orchestrator#10) A15
    replaced in place to wake due ``timer`` waits, and 0003t (oaf-orchestrator#93) the
    approval-link binding ``oaf.pending_action_binding(uuid)``, and 0003v (oaf-orchestrator#12)
    no definer: the ``ask_key`` column of a human node's pending action, and 0003w
    (oaf-orchestrator#10) A15 replaced in place so a workflow frontier's child wait resumes its
    parent at once, with the ``waits`` columns of a workflow run's children and event waits and
    ``runs.error_workflow_of``, and 0003x (oaf-kernel#231) the binding dropped and created again
    to answer the run the action holds, and 0003y no definer: ``steps.seq`` (a step row's place
    in its run, for ``listRunSteps``) and ``steps.output_refs``, and 0003z (oaf-orchestrator#6) no
    definer: ``runs.max_spend`` (a run's spend cap, an awaited child's capped at its parent's
    remaining spend) and ``runs.conversation_id`` (an assistant run's conversation), and 0004a
    (oaf-orchestrator#135) no definer: ``operation_ledger.proposed_call``, the arguments an
    approval was granted for, so a resumed box makes that call instead of asking the model again,
    with the ``CHECK`` that keeps them only while the row is ``intended``, and 0004f
    (OpenAgenticFramework#55) the purge and A15 replaced in place for web access, and 0004g
    (OpenAgenticFramework#176) no definer: a listed_only row for every workspace M9 already knows.

    **What this test does not establish.** It reads the checked-in artefact and nothing else, so it
    cannot say the artefact still matches the source it names: ``generated_from`` is asserted to be
    present, not to agree with that commit. A drift check needs both checkouts and so cannot run in
    this repository's CI -- ``scripts/gen_external_chain.py --check`` is how agreement is tested,
    by whoever has both, and its freshness is oaf-orchestrator's obligation. Read as "this release
    claims to carry these revisions", never as "these revisions are what that repository has"."""
    chain = migration_text.external_chain("m09_orchestrator")
    assert chain is not None, "the checked-in artefact is missing"
    assert chain.module == "m09_orchestrator"
    assert chain.generated_from, "the artefact records no provenance"
    assert sorted(chain.revisions) == [
        "0001_runs_and_events",
        "0002_run_engine_definers",
        "0003_run_threads_and_idempotency",
        "0003b_lease_bound_credentials",
        "0003c_lifecycle_purge_queue",
        "0003d_pending_actions",
        "0003e_ledger_and_child_waits",
        "0003f_consumers_login",
        "0003g_no_file_link_walls",
        "0003h_triggered_starts",
        "0003i_run_events_reader",
        "0003j_reaper_on_worker",
        "0003k_pending_created_by_user",
        "0003l_run_settings_and_caps",
        "0003m_run_caps_at_claim",
        "0003n_long_lived_runs",
        "0003o_paused_workspace_snapshot",
        "0003p_workflow_frontier",
        "0003r_steps",
        "0003s_workflow_timer_waits",
        "0003t_pending_action_binding",
        "0003u_run_events_run_id",
        "0003v_workflow_human_asks",
        "0003w_workflow_children_events",
        "0003x_pending_action_run_id",
        "0003y_step_seq",
        "0003z_spend_cap_conversation",
        "0004a_proposed_call",
        "0004b_queue_depth_for_worker",
        "0004c_setting_answer",
        "0004d_change_risk",
        "0004e_run_release_generation",
        "0004f_web_access",
        "0004g_web_access_backfill",
        "0004h_narrow_bypass_reads",
        "0004i_claim_is_current_tenant",
    ], sorted(chain.revisions)
    # 0004i (oaf-orchestrator#30): A20 replaced in place, and nothing else.
    parents, claim = chain.revisions["0004i_claim_is_current_tenant"]
    assert parents == ("0004h_narrow_bypass_reads",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in claim.items()
    } == {
        "oaf.claim_is_current(uuid,bigint)": (
            True,
            "s",
            "exact-v1:79dbe3b0caf3b610f237ee3604fbe06973c49bb4b47e61b73f30bb67a9e0740e",
        ),
    }, claim
    # 0004h (OpenAgenticFramework#229): grants alone, so no definer.
    assert chain.revisions["0004h_narrow_bypass_reads"] == (("0004g_web_access_backfill",), {})
    # 0004g (OpenAgenticFramework#176): an explicit listed_only row for every workspace M9
    # already knows, so a missing mode can read ask; no definer.
    parents, backfill = chain.revisions["0004g_web_access_backfill"]
    assert parents == ("0004f_web_access",), parents
    assert backfill == {}, backfill
    # 0004f (OpenAgenticFramework#55): web_access_settings, the runs' host columns and the
    # host_access card; the purge and A15 replaced in place.
    parents, web = chain.revisions["0004f_web_access"]
    assert parents == ("0004e_run_release_generation",), parents
    assert set(web) == {"m09_orchestrator.purge_tenant_rows(uuid)", "oaf.enqueue_due_waits()"}, web
    # 0004e (OpenAgenticFramework#33-#35): runs.release_generation and one new definer,
    # oaf.generations_in_use(), for M05's collection.
    parents, generation = chain.revisions["0004e_run_release_generation"]
    assert parents == ("0004d_change_risk",), parents
    assert set(generation) == {"oaf.generations_in_use()"}, generation
    # 0004d (OpenAgenticFramework#597): operation_ledger.change_risk, a column, no definer.
    parents, risk = chain.revisions["0004d_change_risk"]
    assert parents == ("0004c_setting_answer",), parents
    assert risk == {}, risk
    # 0004c (OpenAgenticFramework#572): answered_by_kind admits 'setting', no definer.
    parents, setting = chain.revisions["0004c_setting_answer"]
    assert parents == ("0004b_queue_depth_for_worker",), parents
    assert setting == {}, setting
    # 0004b (oaf-orchestrator#147): oaf_worker may execute A30, no definer.
    parents, depth = chain.revisions["0004b_queue_depth_for_worker"]
    assert parents == ("0004a_proposed_call",), parents
    assert depth == {}, depth
    # 0004a (oaf-orchestrator#135): operation_ledger.proposed_call, no definer.
    parents, proposed = chain.revisions["0004a_proposed_call"]
    assert parents == ("0003z_spend_cap_conversation",), parents
    assert proposed == {}, proposed
    # 0003z (oaf-orchestrator#6): runs.max_spend and runs.conversation_id, no definer.
    parents, spend = chain.revisions["0003z_spend_cap_conversation"]
    assert parents == ("0003y_step_seq",), parents
    assert spend == {}, spend
    # 0003y (glue#356, listRunSteps): steps.seq and steps.output_refs, no definer.
    parents, seq = chain.revisions["0003y_step_seq"]
    assert parents == ("0003x_pending_action_run_id",), parents
    assert seq == {}, seq
    # 0003x (oaf-kernel#231): the binding dropped and created again with ``run_id``.
    parents, binding = chain.revisions["0003x_pending_action_run_id"]
    assert parents == ("0003w_workflow_children_events",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in binding.items()
    } == {
        "oaf.pending_action_binding(uuid)": (
            True,
            "s",
            "exact-v1:7a66837c78dcc014191e2dc6a0d403b91b4b7dffdd10617852e7049a16f51fd4",
        ),
    }, binding
    # 0003w (oaf-orchestrator#10): waits.step_key, event_key and input_seq, the narrowed
    # one-open-child index, runs.error_workflow_of, and A15 replaced in place.
    parents, children = chain.revisions["0003w_workflow_children_events"]
    assert parents == ("0003v_workflow_human_asks",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in children.items()
    } == {
        "oaf.enqueue_due_waits()": (
            True,
            "v",
            "exact-v1:62e9ee908df8dc5c7a0f3549a3515022bd76d6c95441af9e089bc1d4e6507561",
        ),
    }, children
    # 0003v (oaf-orchestrator#12): pending_actions.ask_key and the narrowed one-open-action
    # index, no definer; its parent is oaf-orchestrator#88 renumbered to 0003u.
    parents, asks = chain.revisions["0003v_workflow_human_asks"]
    assert parents == ("0003u_run_events_run_id",), parents
    assert asks == {}, asks
    parents, _ = chain.revisions["0003u_run_events_run_id"]
    assert parents == ("0003t_pending_action_binding",), parents
    parents, binding = chain.revisions["0003t_pending_action_binding"]
    assert parents == ("0003s_workflow_timer_waits",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in binding.items()
    } == {
        "oaf.pending_action_binding(uuid)": (
            True,
            "s",
            "exact-v1:159af55d1a4931506fdb7ef75a26b6400cbc74abf275578590e5e34fc8306797",
        ),
    }, binding
    parents, timers = chain.revisions["0003s_workflow_timer_waits"]
    assert parents == ("0003r_steps",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in timers.items()
    } == {
        "oaf.enqueue_due_waits()": (
            True,
            "v",
            "exact-v1:a5a06d1ab0ff3da8a9ab73dc8bdf5c2eb33b2f86606842d863d68bed68b9cece",
        ),
    }, timers
    parents, steps = chain.revisions["0003r_steps"]
    assert parents == ("0003p_workflow_frontier",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in steps.items()
    } == {
        "m09_orchestrator.purge_tenant_rows(uuid)": (
            True,
            "v",
            "exact-v1:f0fa891f266642c3bb09bfd523153677fa3c9ee9475145b574b81af08443482b",
        ),
    }, steps
    parents, snapshot = chain.revisions["0003p_workflow_frontier"]
    assert (parents, snapshot) == (("0003o_paused_workspace_snapshot",), {}), (parents, snapshot)
    parents, snapshot = chain.revisions["0003o_paused_workspace_snapshot"]
    assert (parents, snapshot) == (("0003n_long_lived_runs",), {}), (parents, snapshot)
    parents, held = chain.revisions["0003n_long_lived_runs"]
    assert parents == ("0003m_run_caps_at_claim",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in held.items()
    } == {
        "m09_orchestrator.purge_tenant_rows(uuid)": (
            True,
            "v",
            "exact-v1:cb9cdd35b3d13e2239668ae36721d4749bc39162b0a55f94e7528dcb474b4a93",
        ),
        "oaf.claim_is_current(uuid,bigint)": (
            True,
            "s",
            "exact-v1:de28cd072217560fbc52a66aa6cd1431dc720d326e2dc685dcd9d07327abf030",
        ),
        "oaf.renew_run_lease(uuid,bigint)": (
            True,
            "v",
            "exact-v1:dc20d7cf91b2ed7e8a64593fc9900104ae0d5224314898b457bc1c85e9ac48e3",
        ),
    }, held
    parents, claim = chain.revisions["0003m_run_caps_at_claim"]
    assert parents == ("0003l_run_settings_and_caps",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in claim.items()
    } == {
        "oaf.claim_run()": (
            True,
            "v",
            "exact-v1:08ad3f918f6d3e56c1c8996d9a02bd472b3a11fe85e7f8e7bde8d5d4d91f1744",
        ),
        "m09_orchestrator.runs_retain_until()": (
            False,
            "v",
            "exact-v1:bd95dba873845a16b443d83d0194af948edd97dd6b21b6edba0e22b59693fd75",
        ),
    }, claim
    parents, caps = chain.revisions["0003l_run_settings_and_caps"]
    assert parents == ("0003k_pending_created_by_user",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in caps.items()
    } == {
        "m09_orchestrator.purge_tenant_rows(uuid)": (
            True,
            "v",
            "exact-v1:a645fd7f903b1fcc6a591b77431fdbc67e0fcd14e280cc9a9c7e31ea2f212ba4",
        ),
        "m09_orchestrator.run_caps_operator_only()": (
            False,
            "v",
            "exact-v1:aa28c88a71e09e578a60f54dcccc7bc5c4c986bd097b7684a4e9eaf8837e715f",
        ),
    }, caps
    parents, person = chain.revisions["0003k_pending_created_by_user"]
    assert (parents, person) == (("0003j_reaper_on_worker",), {}), (parents, person)
    parents, reaper = chain.revisions["0003j_reaper_on_worker"]
    assert parents == ("0003i_run_events_reader",), parents
    assert {sig: (fn.language, fn.volatility, fn.body_digest) for sig, fn in reaper.items()} == {
        "oaf.claim_expired_runs()": (
            "plpgsql",
            "v",
            "exact-v1:e7483613ab602261ba8e9571b97cc96d87dd9f51f8479d6d1191674e09a31ea0",
        ),
    }, reaper
    parents, readers = chain.revisions["0003i_run_events_reader"]
    assert parents == ("0003h_triggered_starts",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in readers.items()
    } == {
        "m09_orchestrator.enqueue_event_job(uuid,text)": (
            True,
            "v",
            "exact-v1:94ae3b2d723f781c51909d9f7d777118e360cd085f90e743c7af256eb857d66e",
        ),
        "m09_orchestrator.read_run_events(bigint,integer)": (
            True,
            "s",
            "exact-v1:ba9b4b11ca34115e7c10d1d6525cb9ad134a42a20d054b07549b2952e4c31fe4",
        ),
        "m09_orchestrator.run_events_stamp_xact()": (
            False,
            "v",
            "exact-v1:d5b17eb9365156cee105d96774391977becd5e1631bfe16129864066a80555fa",
        ),
    }, readers
    assert chain.revisions["0001_runs_and_events"] == ((), {})
    assert chain.revisions["0003g_no_file_link_walls"] == (("0003f_consumers_login",), {})
    parents, triggered = chain.revisions["0003h_triggered_starts"]
    assert parents == ("0003g_no_file_link_walls",), parents
    assert {sig: (fn.language, fn.volatility, fn.body_digest) for sig, fn in triggered.items()} == {
        "m09_orchestrator.run_committed(uuid)": (
            "plpgsql",
            "s",
            "exact-v1:0f3f1810dd5f8a2ae237dfadf31b4482246f09b57fef79c5a57da15c47b65533",
        ),
    }, triggered
    assert chain.revisions["0003_run_threads_and_idempotency"] == (
        ("0002_run_engine_definers",),
        {},
    )
    parents, definers = chain.revisions["0002_run_engine_definers"]
    assert parents == ("0001_runs_and_events",), parents
    assert {sig: fn.body_digest for sig, fn in definers.items()} == {
        "oaf.claim_expired_runs()": (
            "exact-v1:69b73df72067b292f1e94e10d684ad846a95ee36471e4910c723bd34854c7a03"
        ),
        "oaf.claim_is_current(uuid,bigint)": (
            "exact-v1:c10657aa60c6716a692e409a8ba947d49c3ae9caa8c720bcae94f55807715d74"
        ),
        "oaf.claim_run()": (
            "exact-v1:4d34243af16521c593b6c87a90f23e5ce7d8388dcfe91cb60b2fcd0ab126af89"
        ),
        "oaf.renew_run_lease(uuid,bigint)": (
            "exact-v1:8d3d0bd6c6f2ec60d5ac9c2aadde8bc3a01536901a0681ec185968506382c228"
        ),
    }, definers
    # The live guard refuses a definer in any other language, and only after the migrate step has
    # run; an artefact describing one would ship an image that cannot accept the chain.
    assert {sig: fn.language for sig, fn in definers.items()} == dict.fromkeys(definers, "plpgsql")
    parents, replaced = chain.revisions["0003b_lease_bound_credentials"]
    assert parents == ("0003_run_threads_and_idempotency",), parents
    assert {sig: fn.body_digest for sig, fn in replaced.items()} == {
        "oaf.claim_run()": (
            "exact-v1:de4990031b8a2134a3bc1e2c1b559399bc60dcc53e96e144f03c4fca8309011e"
        ),
        "oaf.renew_run_lease(uuid,bigint)": (
            "exact-v1:6df85a90eb437764d60322fb037addef2f2eac5b3afef39ea5c375ce1f080a10"
        ),
    }, replaced
    assert {sig: fn.language for sig, fn in replaced.items()} == dict.fromkeys(replaced, "plpgsql")
    parents, added = chain.revisions["0003c_lifecycle_purge_queue"]
    assert parents == ("0003b_lease_bound_credentials",), parents
    assert {sig: fn.body_digest for sig, fn in added.items()} == {
        "m09_orchestrator.on_tenant_lifecycle(uuid)": (
            "exact-v1:fcee4d677ecff1a461c14e0bd8ce4416fb4d4cd9e785f1ed636f03f7ef787b6d"
        ),
        "m09_orchestrator.purge_tenant_rows(uuid)": (
            "exact-v1:01ad37a4f140f55d8994101e8e8e86f74f87c514f76c03155c3b6d754bdcc12a"
        ),
        "oaf.queue_depth()": (
            "exact-v1:53fbfdab16ea4a0d06020a122a44889e70ac1268799982ce189d2f98a9cdee57"
        ),
    }, added
    assert {sig: fn.language for sig, fn in added.items()} == dict.fromkeys(added, "plpgsql")
    parents, pending = chain.revisions["0003d_pending_actions"]
    assert parents == ("0003c_lifecycle_purge_queue",), parents
    assert {sig: fn.body_digest for sig, fn in pending.items()} == {
        "m09_orchestrator.purge_tenant_rows(uuid)": (
            "exact-v1:fb1febb1379c6e2801843becd0b036c86c280eed9a315e2520a89909127891a6"
        ),
        "oaf.enqueue_due_waits()": (
            "exact-v1:7dcb7285103dae6127f49af632557e77e32386c31674dca0b86cdcf48bbd9667"
        ),
    }, pending
    assert {sig: fn.language for sig, fn in pending.items()} == dict.fromkeys(pending, "plpgsql")
    parents, ledger = chain.revisions["0003e_ledger_and_child_waits"]
    assert parents == ("0003d_pending_actions",), parents
    assert {sig: fn.body_digest for sig, fn in ledger.items()} == {
        "m09_orchestrator.purge_tenant_rows(uuid)": (
            "exact-v1:9022c0ae1c654329ec745a296f2f95a13b4ef81a32156ca27f8c19693f0e701b"
        ),
        "oaf.enqueue_due_waits()": (
            "exact-v1:a80e488e46f2c92ec70ccf002844b2d91b8cf000968b286dcccd0286ecf1ee13"
        ),
    }, ledger
    assert {sig: fn.language for sig, fn in ledger.items()} == dict.fromkeys(ledger, "plpgsql")
    parents, consumers = chain.revisions["0003f_consumers_login"]
    assert parents == ("0003e_ledger_and_child_waits",), parents
    assert {sig: fn.body_digest for sig, fn in consumers.items()} == {
        "m09_orchestrator.on_tenant_lifecycle(uuid)": (
            "exact-v1:f62bdd92f133b1196f7829d391d0c48f6ef9f64361251f5183fb19b22ac8102b"
        ),
    }, consumers
    assert {sig: fn.language for sig, fn in consumers.items()} == dict.fromkeys(
        consumers, "plpgsql"
    )


def test_the_checked_in_m11_artefact_names_0010_with_its_digest() -> None:
    """oaf-triggers' 0010 (oaf-orchestrator#104) drops and creates ``oaf.bound_trigger_target()``
    again, its result gaining the row's ``source_node_id``: the artefact places it after 0009 with
    the body digest of that file, and 0009's own digest is unchanged."""
    chain = migration_text.external_chain("m11_triggers")
    assert chain is not None, "the checked-in artefact is missing"
    assert chain.module == "m11_triggers"
    parents, node = chain.revisions["0010_bound_trigger_source_node"]
    assert parents == ("0009_bound_trigger_target",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in node.items()
    } == {
        "oaf.bound_trigger_target()": (
            True,
            "v",
            "exact-v1:14bfca9f31f0148476640cdfb5e49dca56168b0088ae83aa753219324117d797",
        ),
    }, node
    _, pin = chain.revisions["0009_bound_trigger_target"]
    assert pin["oaf.bound_trigger_target()"].body_digest == (
        "exact-v1:290f61e520b6eee367480ede4bf71c295fa3a83bf648868c183cca206e57f57a"
    )
    # The manifest owes 0010's result from 0010 on, and 0009's before it.
    (owed,) = [d for d in MANIFEST.definers if d.signature == "oaf.bound_trigger_target()"]
    assert owed.migration == "m11_triggers/0010_bound_trigger_source_node"
    assert owed.replaces == "m11_triggers/0009_bound_trigger_target"
    assert owed.result is not None and owed.result.endswith("source_node_id text)")


def test_the_checked_in_m11_artefact_names_0011_with_its_digests() -> None:
    """oaf-triggers' 0011 (oaf-triggers#6) brings inbound email: the RCPT and DATA definers and the
    settings row's operator-only trigger function, placed after 0010 with the digests of that
    file; and the manifest owes each from 0011, to the trigger service's firing login alone."""
    chain = migration_text.external_chain("m11_triggers")
    assert chain is not None, "the checked-in artefact is missing"
    parents, node = chain.revisions["0011_inbound_email"]
    assert parents == ("0010_bound_trigger_source_node",), parents
    assert {
        sig: (fn.security_definer, fn.volatility, fn.body_digest) for sig, fn in node.items()
    } == {
        "m11_triggers.inbound_email_operator_only()": (
            False,
            "v",
            "exact-v1:93dfb52ce26bf666c1af3e554e207691c631050ff55e797a03f8b38b8902787e",
        ),
        "oaf.enqueue_email_intake(text,text,text,bytea)": (
            True,
            "v",
            "exact-v1:62214cff10e0a2d09963264831f91e37014936adf266d13d217d9eff1d84a38a",
        ),
        "oaf.resolve_email_address(text,text)": (
            True,
            "s",
            "exact-v1:d725f8e1451da6bf8f9b12438033db015dfa9cd47b2814d45a0f24a104311373",
        ),
    }, node
    owed = {
        d.signature: d
        for d in MANIFEST.definers
        if d.migration == "m11_triggers/0011_inbound_email"
    }
    assert set(owed) == {
        "oaf.enqueue_email_intake(text,text,text,bytea)",
        "oaf.resolve_email_address(text,text)",
    }
    assert all(d.executable_by == frozenset({"oaf_triggers_worker"}) for d in owed.values())
    assert not any(d.signature == "oaf.enqueue_email_intake(text)" for d in MANIFEST.definers)
    (trigger,) = [t for t in MANIFEST.triggers if t.table == "m11_triggers.inbound_email_settings"]
    assert trigger.function == "m11_triggers.inbound_email_operator_only()"
    assert MANIFEST.tables["m11_triggers.email_addresses"].migration == (
        "m11_triggers/0011_inbound_email"
    )


def test_forgetting_external_chains_clears_every_cache_that_reads_the_directory() -> None:
    """Derived, not enumerated: a cache added later and not cleared fails here.

    This is the defect that cost the afternoon. ``forget_external_chains`` cleared two of the
    three caches that read ``EXTERNAL_DIR``, and the third — ``expected_functions`` — kept the
    digests it had read from the real directory. Repointing the directory under it changed no
    answer it had already given, so a test's published chain was ignored and the guard replied
    from the checked-in artefact: a reset helper that reports success while resetting part of its
    subject, which is the same shape as a diagnostic with a mute switch.

    The list is read off the module rather than written out, and the reason is narrower than I
    first claimed: naming all three *would* have caught this defect, since warming them and
    requiring all three empty fails when one is not cleared. What enumeration cannot catch is the
    **fourth** cache — added later, omitted from the helper, and silent. That is what deriving the
    list buys, and it is the only thing it buys.
    """
    cached = {
        name
        for name, obj in vars(migration_text).items()
        if callable(obj) and hasattr(obj, "cache_clear") and hasattr(obj, "cache_info")
    }
    assert cached >= {"external_chain", "module_scripts", "expected_functions"}, cached
    for name in sorted(cached):
        getattr(migration_text, name)("m10_runner")
    warm = {n for n in cached if getattr(migration_text, n).cache_info().currsize}
    assert warm == cached, f"these caches never filled, so this test cannot fail: {cached - warm}"
    forget_external_chains()
    left = {n for n in sorted(cached) if getattr(migration_text, n).cache_info().currsize}
    assert left == set(), f"forget_external_chains does not clear: {sorted(left)}"


def test_the_digest_separates_a_commented_out_guard_from_a_live_one() -> None:
    """The control for a defect this ticket shipped once, stated as the attack it is.

    These two bodies differ by one newline. On the right the ``-- guard`` comment runs on and
    swallows the authorisation check, so the function does its privileged work for anybody — and
    under the whitespace-collapsing reduction this ticket first used, the two hashed **identically**
    and the guard reported nothing.

    That is the exact change a digest exists to catch: a definer whose check is gone, with every
    other pinned property preserved. It is checked here rather than through the database because it
    is a property of the reduction, and because a body this short makes the one-newline difference
    readable.
    """
    guarded = (
        "\nBEGIN\n  -- guard\n  IF NOT allowed() THEN RAISE EXCEPTION 'denied'; END IF;\n"
        "  PERFORM privileged_work();\nEND\n"
    )
    unguarded = (
        "\nBEGIN\n  -- guard IF NOT allowed() THEN RAISE EXCEPTION 'denied'; END IF;\n"
        "  PERFORM privileged_work();\nEND\n"
    )
    assert guarded != unguarded
    assert body_digest(guarded) != body_digest(unguarded)
    # The same shape inside a string literal, which the old reduction also silently rewrote.
    assert body_digest("BEGIN x := 'a  b'; END") != body_digest("BEGIN x := 'a b'; END")


def test_the_generator_publishes_the_exact_body_of_a_definer_it_reads(
    tmp_path: pathlib.Path,
) -> None:
    """The generator, exercised — against a digest this test computes for itself.

    The fixtures elsewhere in this file take their expected digests from ``body_digest``, which is
    the function under test, so they establish that the guard and the fixture agree and nothing
    about what either computes. Here the expected value is ``sha256`` of the body as written,
    spelled out with ``hashlib``, so the generator has to produce that exact string.

    A synthetic migration directory rather than oaf-runner's: the point is the generator's reading
    of a revision, which needs no real repository, and a control that depended on one could not run
    here at all.
    """
    versions = tmp_path / "src" / "oaf_runner" / "migrations" / "versions"
    versions.mkdir(parents=True)
    body = (
        "\nBEGIN\n  -- two  spaces and an indent, both load-bearing for this test"
        "\n  RETURN 1;\nEND\n"
    )
    (versions / "0001_synthetic.py").write_text(
        'revision = "0001_synthetic"\n'
        "down_revision = None\n"
        'STATEMENTS = ("""CREATE FUNCTION m10_runner.probe() RETURNS int\n'
        "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$"
        f"{body}"
        '$$""",)\n',
        encoding="utf-8",
    )
    built = gen_external_chain.build("m10_runner", tmp_path)
    revisions = built["revisions"]
    assert isinstance(revisions, dict)
    definers = revisions["0001_synthetic"]["definers"]
    published = definers["m10_runner.probe()"]["body_digest"]
    expected = "exact-v1:" + hashlib.sha256(body.encode()).hexdigest()
    assert published == expected, (published, expected)
    # And the body itself is nowhere in the artefact, which is the whole point of publishing a
    # digest: this repository must not come to hold another repository's SQL.
    assert "RETURN 1" not in json.dumps(built)
    assert "body" not in definers["m10_runner.probe()"]


def test_a_schema_usage_pin_whose_end_names_an_undescribed_revision_is_reported(
    owner_conn: Connection,
) -> None:
    """The other end of the lifetime, which the first version of this report never read.

    A pin whose ``revoked_by`` names a revision the chain does not describe **never expires**,
    so it goes on requiring its grant after the revision that legitimately removed it. The finding
    an operator then reads is ``pinned for USAGE and does not hold it`` — which points at the grant
    when the fault is in the pin. Both ends are reported, and they say different things because the
    consequences differ.
    """
    pinned = dataclasses.replace(
        MANIFEST,
        schema_usage=tuple(
            dataclasses.replace(pin, revoked_by="m10_runner/0009_typo")
            if pin.migration == M10_EGRESS_ALLOWLIST
            else pin
            for pin in MANIFEST.schema_usage
        ),
    )
    notes = unanchored_pins(owner_conn, pinned, phase=1)
    owner_conn.rollback()
    _assert_reported(
        notes,
        "the end of the pin for ['oaf_app'] names m10_runner/0009_typo",
        "so the pin cannot expire through it, and goes on requiring its grant for as long as its "
        "start is delivered",
    )
    # The start of that same pin is described, so it is not reported -- without this the test would
    # pass on a report that simply named every pin.
    assert not any(M10_EGRESS_ALLOWLIST in n and "the start of" in n for n in notes), notes


def test_an_external_module_with_no_published_chain_at_all_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The suppressor with no control: the chain missing entirely rather than merely stale.

    If the artefact is deleted — or a module is added to ``EXTERNAL_MODULES`` before anybody
    generates one — the guard holds no description of their chain at all. That is not the same as a
    head it cannot place, and it must not read as a module nobody has migrated.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    migration_text.EXTERNAL_DIR = directory  # no artefact in it at all
    forget_external_chains()
    _run(superuser, M10_AT_0002)
    # Matched on the phrase unique to **this** finding. "module m10_runner" plus "published chain"
    # is also true of the stale-artefact finding, which tells an operator to regenerate rather than
    # to create one at all, so the two could have been swapped under the looser matcher.
    _assert_reported(_findings(owner_conn), "and this release carries no published chain")


@pytest.mark.parametrize(
    ("contents", "expected"),
    [
        ("{not json", "cannot parse"),
        ('{"module": "m11_elsewhere", "normalisation": "exact-v1", "revisions": {}}', "describes"),
    ],
)
def test_an_unreadable_artefact_is_refused_by_name(
    tmp_path: pathlib.Path, contents: str, expected: str
) -> None:
    """Two more suppressors of the loader, each with its own control.

    A malformed artefact and one filed under the wrong module both have to refuse rather than
    return ``None``, because ``None`` is how this release says *that module has no published
    chain* — a quieter and more plausible state, which is exactly the wrong thing to say about a
    file that is present and wrong.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    (directory / "m10_runner.json").write_text(contents, encoding="utf-8")
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    with pytest.raises(MigrationTextError, match=expected):
        migration_text.external_chain("m10_runner")


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"definers": {}}, "no 'parents'"),
        ({"parents": ["0001_a"]}, "no 'definers'"),
        ({"parents": "0001_a", "definers": {}}, "parents is str, not list"),
    ],
)
def test_a_revision_entry_missing_a_generated_field_is_refused(
    tmp_path: pathlib.Path, entry: dict[str, object], expected: str
) -> None:
    """An incomplete revision must not load as a plausible one.

    A revision whose ``parents`` were absent used to load as a **root**, and a root is the quiet
    wrong answer: ancestry from it no longer reaches its real ancestors, so a grant pinned to an
    earlier revision silently stops being delivered — and no report fires, because both revision
    names are in the graph and nothing looks absent. That is an enforced-or-reported violation
    reachable by one truncated artefact.

    The generator writes both fields always, so requiring them rejects only a file somebody edited
    or cut short.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    (directory / "m10_runner.json").write_text(
        json.dumps(
            {
                "module": "m10_runner",
                "generated_from": "fixture",
                "normalisation": migration_text.NORMALISATION,
                "revisions": {"0001_a": {"parents": [], "definers": {}}, "0002_b": entry},
            }
        ),
        encoding="utf-8",
    )
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    with pytest.raises(MigrationTextError, match=re.escape(expected)):
        migration_text.external_chain("m10_runner")


@pytest.mark.parametrize(
    "digest",
    ["collapse-whitespace-v0:" + "b" * 64, "exact-v1:nothex", "a" * 64],
)
def test_a_digest_not_taken_under_this_reduction_is_refused_per_entry(
    tmp_path: pathlib.Path, digest: str
) -> None:
    """The top-level normalisation field is not the whole check.

    An artefact declaring ``exact-v1`` while one function's digest carried another reduction's
    prefix was accepted and then **compared**, so the guard reported ``body does not match the
    digest`` — which sends a reader hunting for a tampered definer when the artefact is merely the
    wrong shape. Each digest now has to carry this reduction's prefix and a sha256.

    The third case has no prefix at all, which is the shape a bare ``sha256sum`` would produce.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    (directory / "m10_runner.json").write_text(
        json.dumps(
            {
                "module": "m10_runner",
                "generated_from": "fixture",
                "normalisation": migration_text.NORMALISATION,
                "revisions": {
                    "0001_a": {
                        "parents": [],
                        "definers": {
                            "m10_runner.f()": {
                                "security_definer": True,
                                "language": "plpgsql",
                                "volatility": "s",
                                "proconfig": "search_path=pg_catalog",
                                "body_digest": digest,
                            }
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    with pytest.raises(MigrationTextError, match="regenerate the artefact|not .*followed by a"):
        migration_text.external_chain("m10_runner")


def test_the_schema_lifetime_report_does_not_depend_on_the_definer_pins(
    owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The two halves of the report are independent, which no other test here established.

    ``unanchored_pins`` walks the definer pins and then the schema-usage pins. Every other test of
    the schema half runs with ``MANIFEST``'s external definer pins in place, so an early return
    added to the definer loop would silence the schema notes and all of them would still pass.
    That is a suppressor with no control, so this removes the definer pins entirely and requires
    both schema notes to survive.

    The notes need a pin naming a revision the chain does not describe, and the checked-in chain
    now describes oaf-runner's ``0002``, so this plants the pre-``0002`` artefact that produced
    them; without it there would be nothing to survive and the control would pass on silence.
    """
    publish_chain_before_0002(tmp_path)
    # Empty, not merely free of external pins: a definer loop that returned early on an empty
    # collection would escape a control that left our own pins in place.
    without_definers = dataclasses.replace(MANIFEST, definers=())
    assert without_definers.definers == ()
    notes = unanchored_pins(owner_conn, without_definers, phase=1)
    owner_conn.rollback()
    assert [n for n in notes if n.startswith("definer ")] == [], notes
    _assert_reported(
        notes,
        "the start of the pin for ['oaf_egress_writer', 'oaf_worker']",
        "the end of the pin for ['oaf_app']",
    )


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ([], "not a JSON object"),
        ({"revisions": None}, "'revisions' is NoneType"),
        ({"revisions": {"r": []}}, "not an object"),
        ({"revisions": {"r": {"parents": {}, "definers": {}}}}, "parents is dict"),
        ({"revisions": {"r": {"parents": [1], "definers": {}}}}, "a parent is not a revision name"),
        ({"revisions": {"r": {"parents": [], "definers": []}}}, "definers is list"),
        ({"revisions": {"r": {"parents": [], "definers": {"f()": []}}}}, "f() is not an object"),
    ],
)
def test_a_misshapen_artefact_is_refused_by_name_not_coerced(
    tmp_path: pathlib.Path, document: object, expected: str
) -> None:
    """Every field required and type-checked, because coercion invents a plausible answer.

    There were three separate ways a malformed artefact produced something this release then
    enforced against a live database rather than a refusal, and they shared one cause:
    ``.get(k, default)`` and ``str()``/``bool()`` turn missing or wrong-typed input into a value.
    Two of these used to escape as ``AttributeError`` — fail-closed, but naming nothing a reader
    could act on — and ``revisions`` absent gave an **empty chain**, which this release reads as
    "that module publishes no chain": the quietest wrong answer available.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    if isinstance(document, dict):
        document = {
            "module": "m10_runner",
            "generated_from": "fixture",
            "normalisation": migration_text.NORMALISATION,
            **document,
        }
    (directory / "m10_runner.json").write_text(json.dumps(document), encoding="utf-8")
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    with pytest.raises(MigrationTextError, match=re.escape(expected)):
        migration_text.external_chain("m10_runner")


def test_a_definers_flags_are_not_coerced_from_their_json_type(tmp_path: pathlib.Path) -> None:
    """The sharpest case of the above, which deserves naming on its own.

    ``security_definer`` arriving as the JSON **string** ``"false"`` was read through ``bool()``,
    and ``bool("false")`` is ``True``. So an artefact saying a function is *not* a definer
    published it as one, and the guard would have enforced that. Nothing about the artefact or the
    run would have looked wrong.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    (directory / "m10_runner.json").write_text(
        json.dumps(
            {
                "module": "m10_runner",
                "generated_from": "fixture",
                "normalisation": migration_text.NORMALISATION,
                "revisions": {
                    "r": {
                        "parents": [],
                        "definers": {
                            "m10_runner.f()": {
                                "security_definer": "false",
                                "language": "plpgsql",
                                "volatility": "s",
                                "proconfig": "search_path=pg_catalog",
                                "body_digest": "exact-v1:" + "a" * 64,
                            }
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    with pytest.raises(MigrationTextError, match="security_definer is str, not bool"):
        migration_text.external_chain("m10_runner")


def test_an_expectation_with_no_anchor_cannot_be_constructed() -> None:
    """The one shape that would be neither enforced nor reported.

    ``ExpectedFunction``'s docstring said exactly one of ``body`` and ``body_digest`` is set and
    nothing enforced it. With **neither**, every body comparison is skipped *and* the unanchored
    report stays quiet, because that report asks only whether the signature appears in the
    expectation mapping. That is precisely the silent gap this change exists to close, reachable
    through the constructor the change itself added.

    Enforcing it here is what lets the callers treat membership in the mapping as proof of being
    anchored, rather than each of them re-checking.
    """
    with pytest.raises(MigrationTextError, match="exactly one of body and body_digest"):
        ExpectedFunction(
            signature="m10_runner.f()",
            security_definer=True,
            language="plpgsql",
            volatility="s",
            proconfig="search_path=pg_catalog",
        )
    with pytest.raises(MigrationTextError, match="exactly one of body and body_digest"):
        ExpectedFunction(
            signature="m10_runner.f()",
            security_definer=True,
            language="plpgsql",
            volatility="s",
            proconfig="search_path=pg_catalog",
            body="BEGIN END",
            body_digest="exact-v1:" + "a" * 64,
        )


def test_the_generator_marks_provenance_when_the_source_tree_is_dirty(
    tmp_path: pathlib.Path,
) -> None:
    """A commit that cannot reproduce the artefact must not be recorded as if it could.

    The digests come from the working tree, so generating from an uncommitted edit recorded an
    unchanged ``HEAD`` — a provenance line asserting something false, and the one field whose whole
    job is to say where this came from. Marked rather than refused, because generating from a dirty
    tree is the normal way to develop the paired change in the other repository.
    """
    versions = tmp_path / "src" / "oaf_runner" / "migrations" / "versions"
    versions.mkdir(parents=True)
    (versions / "0001_synthetic.py").write_text(
        'revision = "0001_synthetic"\ndown_revision = None\n', encoding="utf-8"
    )
    for args in (
        ["init", "-q"],
        ["add", "--", "."],
        ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"],
    ):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    assert "-dirty" not in str(gen_external_chain.build("m10_runner", tmp_path)["generated_from"])
    (versions / "0001_synthetic.py").write_text(
        'revision = "0001_synthetic"\ndown_revision = None\n# edited\n', encoding="utf-8"
    )
    assert str(gen_external_chain.build("m10_runner", tmp_path)["generated_from"]).endswith(
        "-dirty"
    )


def _synthetic_runner(tmp_path: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    """A committed git checkout shaped like oaf-runner, holding ``files`` as its revisions."""
    versions = tmp_path / "src" / "oaf_runner" / "migrations" / "versions"
    versions.mkdir(parents=True)
    for name, source_text in files.items():
        (versions / name).write_text(source_text, encoding="utf-8")
    for args in (
        ["init", "-q"],
        ["add", "--", "."],
        ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"],
    ):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    return tmp_path


def test_the_generator_publishes_a_dependency_edge_as_a_parent(tmp_path: pathlib.Path) -> None:
    """``depends_on`` is ancestry too, and publishing only ``down_revision`` lost it silently.

    A revision with ``down_revision = None`` and ``depends_on = "a"`` was published as a **root**.
    Once it is the head, its published ancestry holds only itself — so a grant pinned to ``a`` stops
    being due, revoking that grant escapes the missing-grant check, and nothing explains the gap
    because both revision names are described and neither the stale-artefact finding nor the
    undescribed-pin report fires. A silent loss of enforcement, one field wide.

    Checked at the generator because that is where the edge was dropped: downstream, ``ancestors``
    reads whatever ``parents`` says and cannot know an edge is missing.
    """
    source = _synthetic_runner(
        tmp_path,
        {
            "0001_a.py": 'revision = "0001_a"\ndown_revision = None\n',
            "0002_b.py": ('revision = "0002_b"\ndown_revision = None\ndepends_on = "0001_a"\n'),
        },
    )
    built = gen_external_chain.build("m10_runner", source)
    revisions = built["revisions"]
    assert isinstance(revisions, dict)
    assert revisions["0002_b"]["parents"] == ["0001_a"], revisions
    assert revisions["0001_a"]["parents"] == [], revisions


@pytest.mark.parametrize(
    ("name", "dirty"),
    [
        ("0001_ordinary.py", True),
        # The filter used to test the whole status line for the cache name, so editing a migration
        # whose own filename contained it recorded clean provenance -- a false claim in the one
        # field whose job is to say what this was generated from.
        ("0002_remove___pycache__.py", True),
    ],
)
def test_provenance_marks_an_edited_migration_whatever_it_is_called(
    tmp_path: pathlib.Path, name: str, dirty: bool
) -> None:
    """The cache exclusion reads the path, not the line, and this is the case that distinguishes."""
    source = _synthetic_runner(
        tmp_path, {name: f'revision = "{name[:-3]}"\ndown_revision = None\n'}
    )
    assert "-dirty" not in str(gen_external_chain.build("m10_runner", source)["generated_from"])
    versions = source / "src" / "oaf_runner" / "migrations" / "versions"
    (versions / name).write_text(
        f'revision = "{name[:-3]}"\ndown_revision = None\n# edited\n', encoding="utf-8"
    )
    marked = str(gen_external_chain.build("m10_runner", source)["generated_from"]).endswith(
        "-dirty"
    )
    assert marked is dirty, (name, marked)


def test_a_byte_compiled_cache_does_not_mark_provenance_dirty(tmp_path: pathlib.Path) -> None:
    """The other direction, which is why the exclusion exists at all.

    Reading the revisions imports them, so the generator writes ``versions/__pycache__`` into the
    source tree: without this exclusion a tree that was clean when the command started is dirty by
    the time provenance is taken, and **every** artefact comes out marked. Measured on a checkout
    with no ``.gitignore``, which is what a synthetic one is.
    """
    source = _synthetic_runner(
        tmp_path, {"0001_a.py": 'revision = "0001_a"\ndown_revision = None\n'}
    )
    cache = source / "src" / "oaf_runner" / "migrations" / "versions" / "__pycache__"
    cache.mkdir(exist_ok=True)
    (cache / "0001_a.cpython-312.pyc").write_bytes(b"\x00")
    assert "-dirty" not in str(gen_external_chain.build("m10_runner", source)["generated_from"])


def test_the_generator_writes_a_signature_only_as_the_mapping_key(tmp_path: pathlib.Path) -> None:
    """One place a signature is written, so there is nothing to disagree with the key.

    The entry used to carry its own ``signature`` beside the key. The loader reads the key and
    ignored the copy, so the two could contradict each other with nothing saying so — and the
    claim that every field was validated was false of exactly that one.
    """
    source = _synthetic_runner(
        tmp_path,
        {
            "0001_a.py": 'revision = "0001_a"\ndown_revision = None\n'
            'STATEMENTS = ("""CREATE FUNCTION m10_runner.probe() RETURNS int\n'
            "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$\n"
            'BEGIN RETURN 1; END\n$$""",)\n',
        },
    )
    built = gen_external_chain.build("m10_runner", source)
    revisions = built["revisions"]
    assert isinstance(revisions, dict)
    entry = revisions["0001_a"]["definers"]["m10_runner.probe()"]
    assert "signature" not in entry, entry
    assert set(entry) == {
        "security_definer",
        "language",
        "volatility",
        "proconfig",
        "body_digest",
    }, entry


# ------------------------------------------- a definer replaced under another signature (#124)


def test_the_m03_key_destruction_lives_in_oaf_and_the_old_one_is_gone(
    owner_conn: Connection, superuser: psycopg.Connection
) -> None:
    """``m03_vault/0007_destroy_keys_in_oaf``: the destruction is ``oaf.destroy_tenant_keys_for``,
    owned by the lifecycle role and executable by ``oaf_tenancy`` alone; the ``m03_vault`` one is
    dropped and ``oaf_tenancy`` no longer enters ``m03_vault``. The guard is clean on that state
    (``test_guard_passes_clean_install``); this asserts the state itself."""
    rows = superuser.execute(
        "SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner) FROM pg_proc p "
        "WHERE p.proname = 'destroy_tenant_keys_for' ORDER BY 1"
    ).fetchall()
    assert rows == [("oaf.destroy_tenant_keys_for(uuid)", "oaf_vault_lifecycle")]
    assert superuser.execute(
        "SELECT has_function_privilege('oaf_tenancy', 'oaf.destroy_tenant_keys_for(uuid)', "
        "'EXECUTE'), has_function_privilege('oaf_app', 'oaf.destroy_tenant_keys_for(uuid)', "
        "'EXECUTE'), has_schema_privilege('oaf_tenancy', 'm03_vault', 'USAGE'), "
        "has_schema_privilege('oaf_worker', 'm03_vault', 'USAGE')"
    ).fetchone() == (True, False, False, True)
    pin = {p.signature: p for p in MANIFEST.definers}["m03_vault.destroy_tenant_keys_for(uuid)"]
    assert pin.dropped_by == "m03_vault/0007_destroy_keys_in_oaf"
    assert "m03_vault.destroy_tenant_keys_for(uuid)" not in pending_pins(
        owner_conn, MANIFEST, phase=1
    )
    owner_conn.rollback()


def test_guard_fails_when_a_dropped_definer_is_back(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The other half of ``dropped_by``: once the dropping revision has run, the old function is
    a finding, not an exemption that outlives its reason."""
    _plant_definer(
        superuser,
        "CREATE FUNCTION m03_vault.destroy_tenant_keys_for(p uuid) RETURNS uuid "
        "LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog "
        "AS $$ BEGIN RETURN p; END $$",
        "m03_vault.destroy_tenant_keys_for(uuid)",
    )
    _assert_reported(
        _findings(owner_conn),
        "definer m03_vault.destroy_tenant_keys_for(uuid): present after "
        "m03_vault/0007_destroy_keys_in_oaf dropped it",
    )


def test_guard_fails_when_a_revoked_schema_usage_is_granted_again(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """``revoked_by``: oaf_tenancy's USAGE on m03_vault is promised by nobody once
    ``0007_destroy_keys_in_oaf`` has run, so granting it again is unpinned USAGE."""
    superuser.execute("GRANT USAGE ON SCHEMA m03_vault TO oaf_tenancy")
    _assert_reported(
        _findings(owner_conn), "schema m03_vault: oaf_tenancy holds USAGE (not pinned)"
    )


# ------------------------------------------- a definer replaced in place (``replaces``, #125)

# Each in-place replacement (oaf-api#125's three, oaf-api#210's A24): the signature, its module,
# the revision whose body it replaces, the last revision before the replacing one (where the
# version table is rolled back to), and the module that holds the replaced body.
_REPLACED_IN_PLACE = (
    (
        "m03_vault.create_signup_tenant_key(uuid,bytea,text)",
        "m03_vault",
        "0004_signup_keys",
        "0007_destroy_keys_in_oaf",
        "oaf_api.m03_vault.migrations.versions.0004_signup_keys",
    ),
    (
        "oaf.enqueue_tenant_purge_for(uuid)",
        "m18_files",
        "0001_tombstones",
        "0001_tombstones",
        "oaf_api.m18_files.migrations.versions.0001_tombstones",
    ),
    # A62 again, A25 and A26, which oaf-api#217 replaces for tenant.has_buyers. A62's replaced
    # body is 0013's, which replaced 0012's for the deleted-tenant lock (oaf-api#125).
    (
        "m02_tenancy.delete_current_tenant(text)",
        "m02_tenancy",
        "0013_deletion_lock",
        "0013_deletion_lock",
        "oaf_api.m02_tenancy.migrations.versions.0013_deletion_lock",
    ),
    (
        "oaf.claim_grace_end_purge()",
        "m02_tenancy",
        "0012_deletion_definers",
        "0013_deletion_lock",
        "oaf_api.m02_tenancy.migrations.versions.0012_deletion_definers",
    ),
    (
        "oaf.complete_grace_end_purge(uuid)",
        "m02_tenancy",
        "0012_deletion_definers",
        "0013_deletion_lock",
        "oaf_api.m02_tenancy.migrations.versions.0012_deletion_definers",
    ),
    # A63, which oaf-api#219 replaces so a buyer's restore refuses a deleted publisher.
    (
        "m02_tenancy.restore_current_tenant()",
        "m02_tenancy",
        "0012_deletion_definers",
        "0017_lifecycle_event_types",
        "oaf_api.m02_tenancy.migrations.versions.0012_deletion_definers",
    ),
    # oaf-api#242 (coordinator ruling on #277): the first workspace's tenant key is deferred, so
    # A63 is replaced again -- a database at 0018 owes 0018's body, one at 0017 still 0012's --
    # and so are A56, A141, A106, A107 and A136. A107 is the one whose result type changes, so it
    # is planted by dropping and re-creating it (``_plant_definition``).
    (
        "m02_tenancy.restore_current_tenant()",
        "m02_tenancy",
        "0018_restore_needs_live_parent",
        "0018_restore_needs_live_parent",
        "oaf_api.m02_tenancy.migrations.versions.0018_restore_needs_live_parent",
    ),
    (
        "m02_tenancy.create_personal_tenant(text,text,uuid,text)",
        "m02_tenancy",
        "0002_tenancy_definers",
        "0018_restore_needs_live_parent",
        "oaf_api.m02_tenancy.migrations.versions.0002_tenancy_definers",
    ),
    (
        "m02_tenancy.my_workspaces(uuid,integer)",
        "m02_tenancy",
        "0011_my_workspaces",
        "0018_restore_needs_live_parent",
        "oaf_api.m02_tenancy.migrations.versions.0011_my_workspaces",
    ),
    (
        "oaf.enqueue_signup_key_job(uuid)",
        "m03_vault",
        "0004_signup_keys",
        "0003_rotation_definers",
        "oaf_api.m03_vault.migrations.versions.0004_signup_keys",
    ),
    (
        "m03_vault.create_signup_tenant_key(uuid,bytea,text)",
        "m03_vault",
        "0008_signup_key_lock",
        "0003_rotation_definers",
        "oaf_api.m03_vault.migrations.versions.0008_signup_key_lock",
    ),
    (
        "oaf.login_memberships(uuid)",
        "m01_identity",
        "0010_signup_and_password_login",
        "0018_sign_in_provider",
        "oaf_api.m01_identity.migrations.versions.0010_signup_and_password_login",
    ),
)

# Replaced under a new signature and dropped (oaf-api#158): the family-less forms of the two session
# minting definers. A24 was replaced in place by oaf-api#210 first; that case is below, because at
# head its three-argument form no longer exists to be "replaced in place". Each: the old signature,
# the module and constant-holding revision of the body a database owes until 0012 runs, its owner,
# and the new signature that replaces it.
_DROPPED_BY_0012 = (
    (
        "oaf.mint_session(uuid,text,uuid)",
        "oaf_api.db.migrations.oaf.versions.0001_roles_and_authority",
        "oaf.mint_session(uuid,text,uuid,uuid,timestamp with time zone,text)",
    ),
    (
        "oaf.mint_restore_session(uuid,text,uuid)",
        "oaf_api.m01_identity.migrations.versions.0011_restore_session",
        "oaf.mint_restore_session(uuid,text,uuid,uuid)",
    ),
)


def _earlier_definition(module_path: str, signature: str) -> str:
    """The earlier revision's ``CREATE FUNCTION`` for ``signature``, as a replacement."""
    module = importlib.import_module(module_path)
    name = signature.partition("(")[0]
    # A revision that replaces one function holds it in a constant of its own, not in DEFINERS.
    bodies = getattr(module, "DEFINERS", None) or [
        v for k, v in vars(module).items() if k.isupper() and isinstance(v, str)
    ]
    (found,) = [d for d in bodies if f"FUNCTION {name}(" in d]
    return found.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def _definer_findings(findings: list[str], signature: str) -> list[str]:
    return [f for f in findings if f.startswith(f"definer {signature}:")]


def _plant_definition(superuser: psycopg.Connection, definition: str, signature: str) -> None:
    """``definition`` in place of the function, keeping the pin's owner and grantees.

    ``CREATE OR REPLACE`` keeps both, and is all every case needs but one: A107, whose result type
    oaf-api#242 widened, cannot be replaced across that change, so it is dropped and created again
    and its owner and grants restored from its pin -- which is what the migrations themselves do.
    """
    replacing = definition.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
    try:
        superuser.execute(replacing)
    except psycopg.errors.InvalidFunctionDefinition:
        pin = {p.signature: p for p in MANIFEST.definers}[signature]
        superuser.execute(f"DROP FUNCTION {signature}")
        superuser.execute(replacing)
        superuser.execute(f"ALTER FUNCTION {signature} OWNER TO {pin.owner}")
        superuser.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")
        for role in sorted(pin.executable_by):
            superuser.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {role}")


def test_each_in_place_replacement_is_pinned_to_its_revision_and_the_one_it_replaces() -> None:
    pins = {p.signature: p for p in MANIFEST.definers}
    for signature, module, replaced, _, _ in _REPLACED_IN_PLACE:
        pin = pins[signature]
        assert f"{module}/{replaced}" in (pin.replaces, *pin.replaces_earlier), signature
        assert pin.migration.partition("/")[0] == module, signature
        assert pin.migration not in (pin.replaces, *pin.replaces_earlier), signature


@pytest.mark.parametrize("case", _REPLACED_IN_PLACE, ids=lambda c: c[0].partition("(")[0])
def test_a_replaced_definer_is_owed_as_the_earlier_revision_until_the_later_has_run(
    case: tuple[str, str, str, str, str], superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The state a database upgraded from v0.1.0 is in at each guard pass before the replacing
    chain runs: the earlier body, and a version table that has not reached the replacement.

    Three halves, because ``replaces`` must neither excuse too much nor too little: the earlier
    body is clean **at** the earlier revision; the new body there is a finding (it is not what
    that revision wrote); and once the replacing revision has run, the earlier body is a finding.
    """
    signature, module, _, earlier, module_path = case
    later = {p.signature: p for p in MANIFEST.definers}[signature].migration.partition("/")[2]
    old_body = _earlier_definition(module_path, signature)

    # At head, with the earlier body planted back: a finding.
    _plant_definition(superuser, old_body, signature)
    assert any("body differs" in f for f in _definer_findings(_findings(owner_conn), signature)), (
        "the earlier body passed after the replacing revision had run"
    )

    # Rolled back to the earlier revision, with the earlier body: clean. A grant a later revision
    # of the same chain makes is not there either at that revision (oaf-api#402's files
    # maintenance login on A25 and A26), so it is taken back with the version.
    superuser.execute(
        sql.SQL("UPDATE {}.alembic_version SET version_num = %s").format(sql.Identifier(module)),
        (earlier,),
    )
    pin = {p.signature: p for p in MANIFEST.definers}[signature]
    for role, revision in pin.granted_later:
        if revision.partition("/")[0] == module:
            superuser.execute(
                sql.SQL("REVOKE EXECUTE ON FUNCTION {} FROM {}").format(
                    sql.SQL(signature), sql.Identifier(role)
                )
            )
    # And a grant a later revision takes away is there again (oaf-triggers#24's dequeue).
    for role, revision in pin.revoked_later:
        if revision.partition("/")[0] == module:
            superuser.execute(
                sql.SQL("GRANT EXECUTE ON FUNCTION {} TO {}").format(
                    sql.SQL(signature), sql.Identifier(role)
                )
            )
    assert _definer_findings(_findings(owner_conn), signature) == []

    # Same revision, the new body back in place: not what that revision wrote.
    replacing = importlib.import_module(f"oaf_api.{module}.migrations.versions.{later}")
    (new_body,) = [
        v
        for k, v in vars(replacing).items()
        if k.isupper() and isinstance(v, str) and f"FUNCTION {signature.partition('(')[0]}(" in v
    ]
    _plant_definition(superuser, new_body, signature)
    assert any("body differs" in f for f in _definer_findings(_findings(owner_conn), signature)), (
        "the replacing body passed at the revision before it"
    )


# ------------------------------------- a body its revision shipped before its text was edited

_HAS_BUYERS_MODULE = "oaf_api.m02_tenancy.migrations.versions.0014_has_buyers"


def test_the_bodies_0014_shipped_are_owed_by_digest_and_are_not_its_text_today() -> None:
    """The 2026-12-06 history rewrite edited SQL comments inside 0014's A62 and A26, so a database
    from any release before it holds bodies the text no longer creates, and ``oaf-admin upgrade``
    to the first release after it refused with ``body differs`` (gate run 47649099296). Both pins
    owe the shipped digest at 0014; A25, whose body the edit did not reach, owes nothing extra.

    The digests themselves were taken from the shipped file (oaf-api 9e842e3) with
    ``parse_functions`` and ``body_digest``; the text is not kept here. What this can check without
    it: each is a well-formed digest, bound to 0014 only, and not the digest of 0014's text today
    -- a pin that merely repeated today's body would excuse nothing and read as a fix."""
    pins = {p.signature: p for p in MANIFEST.definers}
    today = parse_functions(
        pathlib.Path(importlib.util.find_spec(_HAS_BUYERS_MODULE).origin).read_text(),
        _HAS_BUYERS_MODULE,
    )
    assert set(M02_HAS_BUYERS_SHIPPED) == {
        "m02_tenancy.delete_current_tenant(text)",
        "oaf.complete_grace_end_purge(uuid)",
    }
    for signature, digest in M02_HAS_BUYERS_SHIPPED.items():
        pin = pins[signature]
        assert pin.migration == M02_HAS_BUYERS, signature
        assert pin.shipped_bodies == ((M02_HAS_BUYERS, digest),), signature
        assert pin.shipped_digests(M02_HAS_BUYERS) == {digest}, signature
        assert pin.shipped_digests(pin.replaces or "") == frozenset(), signature
        assert re.fullmatch(r"exact-v1:[0-9a-f]{64}", digest), signature
        assert body_digest(today[signature].body or "") != digest, signature
    assert pins["oaf.claim_grace_end_purge()"].shipped_bodies == ()
    # ``_pin`` spells the reduction out because ``migration_text`` imports the manifest; this is
    # what fails if ``NORMALISATION`` moves and that spelling does not.
    assert re.fullmatch(r"exact-v1:[0-9a-f]{64}", body_digest("x"))


def test_a_shipped_body_needs_a_revision_the_pin_owns_and_a_digest() -> None:
    from oaf_api.db.guard.manifest import _pin

    good = "exact-v1:" + "0" * 64
    _pin(
        "oaf.f()",
        "oaf_owner",
        set(),
        "v",
        1,
        "m/0002",
        replaces="m/0001",
        shipped_bodies={"m/0001": good},
    )
    with pytest.raises(ValueError, match="shipped_bodies"):
        _pin("oaf.f()", "oaf_owner", set(), "v", 1, "m/0002", shipped_bodies={"m/0001": good})
    with pytest.raises(ValueError, match="shipped_bodies"):
        _pin("oaf.f()", "oaf_owner", set(), "v", 1, "m/0002", shipped_bodies={"m/0002": "0" * 64})


def test_a_body_its_revision_shipped_is_owed_only_by_its_exact_digest_and_only_at_it(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """A62 at head owes 0014. A body 0014 shipped and no longer writes -- planted here as today's
    text with a comment added inside the body, the shape of the rewrite's edit -- is a finding
    against the manifest without that digest, and clean against one carrying it. One byte off
    the shipped body is a finding again, and so is the shipped body once the database is rolled
    back to 0013, where 0013's text decides."""
    signature = "m02_tenancy.delete_current_tenant(text)"
    current = _earlier_definition(_HAS_BUYERS_MODULE, signature)
    shipped = current.replace("BEGIN\n", "BEGIN\n  -- as it shipped\n", 1)
    assert shipped != current
    (shipped_fn,) = parse_functions(repr(shipped), "planted").values()
    digest = body_digest(shipped_fn.body or "")
    allowing = dataclasses.replace(
        MANIFEST,
        definers=tuple(
            dataclasses.replace(p, shipped_bodies=((M02_HAS_BUYERS, digest),))
            if p.signature == signature
            else p
            for p in MANIFEST.definers
        ),
    )
    assert _definer_findings(_findings(owner_conn, allowing), signature) == []

    _plant_definition(superuser, shipped, signature)
    assert _definer_findings(_findings(owner_conn), signature) == [
        f"definer {signature}: body differs from the reviewed migration text"
    ]
    assert _definer_findings(_findings(owner_conn, allowing), signature) == []

    _plant_definition(superuser, shipped.replace("as it shipped", "as it shippeD"), signature)
    assert _definer_findings(_findings(owner_conn, allowing), signature) == [
        f"definer {signature}: body differs from the reviewed migration text"
    ]

    _plant_definition(superuser, shipped, signature)
    superuser.execute("UPDATE m02_tenancy.alembic_version SET version_num = '0013_deletion_lock'")
    assert any(
        "body differs" in f for f in _definer_findings(_findings(owner_conn, allowing), signature)
    ), "0014's shipped body passed at 0013"


def test_every_replacement_chain_is_oldest_first() -> None:
    """``replaces_earlier`` is oldest first and ``replaces`` is the one just before ``migration``,
    because ``due_migration`` walks the chain newest first and stops at the first revision that has
    run. A tuple out of order makes an older revision answer for a database that has run a newer
    one (oaf-api#526: A15 listed 0003e before 0003d, so every database between 0003e and 0003s was
    owed 0003d's body and refused). Revision ids within one module sort in chain order, so the
    chain of each pin must be strictly increasing; a chain that crosses modules has no such order
    and must not have earlier revisions to misorder."""
    checked = 0
    pins: list[tuple[str, DefinerPin | TriggerPin]] = [(p.signature, p) for p in MANIFEST.definers]
    pins += [(f"{t.table}.{t.name}", t) for t in MANIFEST.triggers]
    for where, pin in pins:
        if pin.replaces is None:
            assert pin.replaces_earlier == (), where
            continue
        chain = (*pin.replaces_earlier, pin.replaces, pin.migration)
        modules = {rev.partition("/")[0] for rev in chain}
        if len(modules) > 1:
            assert pin.replaces_earlier == (), (where, chain)
            continue
        names = [rev.partition("/")[2] for rev in chain]
        assert names == sorted(set(names)), (where, chain)
        checked += 1
    assert checked >= 40, checked


# A15's two pre-0003s bodies, planted in place of oaf-orchestrator's (whose SQL this repository does
# not hold): the published chain is rewritten so that 0003d's digest is the first and 0003e's the
# second, and nothing else in it moves.
_A15 = "oaf.enqueue_due_waits()"
_A15_BODY_0003D = " BEGIN RETURN 4; END "
_A15_BODY_0003E = " BEGIN RETURN 5; END "


def _publish_m09_with_a15_bodies(tmp_path: pathlib.Path) -> None:
    directory = tmp_path / "external"
    directory.mkdir(exist_ok=True)
    for artefact in _CHECKED_IN_DIR.glob("*.json"):
        shutil.copy(artefact, directory / artefact.name)
    path = directory / "m09_orchestrator.json"
    chain = json.loads(path.read_text(encoding="utf-8"))
    for revision, body in (
        ("0003d_pending_actions", _A15_BODY_0003D),
        ("0003e_ledger_and_child_waits", _A15_BODY_0003E),
    ):
        definer = chain["revisions"][revision]["definers"][_A15]
        definer["body_digest"] = body_digest(body)
    path.write_text(json.dumps(chain), encoding="utf-8")
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()


def _plant_a15_at(superuser: psycopg.Connection, revision: str, body: str) -> None:
    """M9's version table at ``revision`` and A15 with ``body``, owned and granted as pinned."""
    pin = {p.signature: p for p in MANIFEST.definers}[_A15]
    _run(
        superuser,
        [
            "CREATE SCHEMA IF NOT EXISTS m09_orchestrator AUTHORIZATION oaf_owner",
            # As their migrate step leaves it: the owner's table, so the guard can read it.
            "SET ROLE oaf_owner",
            "CREATE TABLE m09_orchestrator.alembic_version (version_num varchar(32) PRIMARY KEY)",
            f"INSERT INTO m09_orchestrator.alembic_version VALUES ('{revision}')",
            "RESET ROLE",
        ],
    )
    _plant_definer(
        superuser,
        f"CREATE FUNCTION {_A15} RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
        f"SET search_path = pg_catalog AS $${body}$$",
        _A15,
    )
    _run(
        superuser,
        [f"ALTER FUNCTION {_A15} OWNER TO {pin.owner}"]
        + [f"GRANT EXECUTE ON FUNCTION {_A15} TO {role}" for role in sorted(pin.executable_by)],
    )


@pytest.mark.parametrize(
    "revision", ["0003e_ledger_and_child_waits", "0003o_paused_workspace_snapshot"]
)
def test_a15_is_owed_as_0003e_wrote_it_from_0003e_until_0003s(
    revision: str, superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """oaf-api#526: a database whose M9 chain stopped at 0003e, or anywhere before 0003s (the kept
    stack is at 0003o), holds 0003e's A15 and must be accepted with it -- and must not be accepted
    with 0003d's, which 0003e replaced. Both halves fail with ``replaces_earlier`` newest first,
    where 0003d answers for every database that has run it."""
    _publish_m09_with_a15_bodies(tmp_path)
    # 0004f (OpenAgenticFramework#55) replaced it again after 0003w, so 0003s is an earlier step.
    a15 = {p.signature: p for p in MANIFEST.definers}[_A15]
    assert a15.replaces == "m09_orchestrator/0003w_workflow_children_events"
    assert a15.replaces_earlier[-1] == "m09_orchestrator/0003s_workflow_timer_waits"

    _plant_a15_at(superuser, revision, _A15_BODY_0003E)
    assert _definer_findings(_findings(owner_conn), _A15) == []

    superuser.execute(
        f"CREATE OR REPLACE FUNCTION {_A15} RETURNS integer LANGUAGE plpgsql VOLATILE "
        f"SECURITY DEFINER SET search_path = pg_catalog AS $${_A15_BODY_0003D}$$"
    )
    _assert_reported(
        _definer_findings(_findings(owner_conn), _A15),
        f"definer {_A15}: body does not match the digest published for "
        "m09_orchestrator/0003e_ledger_and_child_waits",
    )


def _plant_owned(superuser: psycopg.Connection, definition: str, signature: str) -> None:
    """``definition`` as the minting role would have left it: its owner and its one grantee."""
    _run(
        superuser,
        [
            definition,
            f"ALTER FUNCTION {signature} OWNER TO oaf_minting",
            f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC",
            f"GRANT EXECUTE ON FUNCTION {signature} TO oaf_auth",
        ],
    )


@pytest.mark.parametrize("case", _DROPPED_BY_0012, ids=lambda c: c[0].partition("(")[0])
def test_a_family_less_minting_definer_is_owed_until_0012_and_a_finding_after(
    case: tuple[str, str, str], superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """``DefinerPin.dropped_by`` for the two forms oaf-api#158 replaces.

    Three halves: at head the old form is absent and the new present, with the minting role as
    owner and ``oaf_auth`` its only grantee; the old form planted back at head is a finding; and on
    a database whose M1 chain stands at ``0011`` -- the state an upgrade from v0.1.0 is in at the
    ``oaf`` chain's guard pass -- the old form is owed and clean while the new one is a finding.
    """
    old, module_path, new = case
    present = {
        sig: owner
        for sig, owner in superuser.execute(
            "SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'oaf' AND p.proname = %s",
            (old.partition("(")[0].partition(".")[2],),
        ).fetchall()
    }
    assert present == {new: "oaf_minting"}, present
    for role, held in (("oaf_auth", True), ("oaf_app", False), ("oaf_worker", False)):
        assert superuser.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, new)
        ).fetchone() == (held,), role

    _plant_owned(superuser, _earlier_definition(module_path, old), old)
    _assert_reported(
        _findings(owner_conn),
        f"definer {old}: present after m01_identity/0012_refresh_families dropped it",
    )

    superuser.execute(
        "UPDATE m01_identity.alembic_version SET version_num = '0011_restore_session'"
    )
    findings = _findings(owner_conn)
    assert _definer_findings(findings, old) == [], findings
    _assert_reported(
        findings,
        f"definer {new}: present before its migration m01_identity/0012_refresh_families has run",
    )


def test_a_premature_external_grant_is_reported_before_its_revision_lands(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """An undelivered external pin promises nothing, so a grant arriving early is still reported.

    This is the control for a deliberate difference between our modules and theirs, and it exists
    because merging `main` nearly removed that difference. ``promised`` ignores delivery for our
    own chains — they grant EXECUTE several modules before the matching USAGE and one release
    decides both ends of that window. For an external module we decide neither end, so a pin that
    is not yet delivered must not excuse its grant.

    Without the distinction, ``GRANT USAGE ON SCHEMA m10_runner TO oaf_worker`` at their ``0001``
    is silently accepted: the ``0002`` pin promises the role while being undelivered. Nothing else
    catches it — the unanchored-pin note fires identically whether or not the stray grant is there,
    so it cannot tell the two states apart. A grant to the runner's login arriving before the
    revision that authorises it is the whole subject of oaf-runner#18.
    """
    publish_chain(tmp_path, published_m10_chain())
    _run(superuser, M10_AT_0001)
    assert _findings(owner_conn) == []
    superuser.execute("GRANT USAGE ON SCHEMA m10_runner TO oaf_worker")
    _assert_reported(
        _findings(owner_conn), "schema m10_runner: oaf_worker holds USAGE (not pinned)"
    )


def test_a_shipped_modules_graph_reads_dependency_edges_too(tmp_path: pathlib.Path) -> None:
    """Both graphs read both edge kinds, which is what makes SPEC's claim about ancestry true.

    The generator was taught to publish ``depends_on`` as a parent, and ``module_scripts`` still
    took ours from ``down_revision`` alone — so this release would have honoured a dependency edge
    of theirs and ignored one of ours, while the defect it causes is identical: the revision
    publishes as a root and a grant pinned to its dependency silently stops being due.

    Checked through the shared helper rather than against a real module, because oaf-api ships no
    ``depends_on`` today and a test that waited for one would be a test nobody writes.
    """

    class _Rev:
        def __init__(self, down: object, deps: object) -> None:
            self.down_revision = down
            self.dependencies = deps

    assert migration_text._parents(_Rev(None, None)) == ()
    assert migration_text._parents(_Rev("a", None)) == ("a",)
    assert migration_text._parents(_Rev(None, "a")) == ("a",)
    assert migration_text._parents(_Rev("a", "b")) == ("a", "b")
    assert migration_text._parents(_Rev(("a", "b"), ("c",))) == ("a", "b", "c")
    # And a duplicate across the two kinds is one parent, not two.
    assert migration_text._parents(_Rev("a", "a")) == ("a",)

    # With a script, a ``depends_on`` branch label resolves to the revision it denotes -- the half
    # that was missing here while the comment claimed both paths agreed. A label published as a
    # parent names nothing in the graph, so ancestry would end there in silence.
    class _Script:
        def get_revision(self, name: str) -> object:
            return _Named("0001_real" if name == "tip" else name)

    class _Named:
        def __init__(self, revision: str) -> None:
            self.revision = revision

    assert migration_text._parents(_Rev(None, "tip"), _Script()) == ("0001_real",)
    assert migration_text._parents(_Rev("0002_x", "tip"), _Script()) == ("0001_real", "0002_x")


def test_a_parent_the_artefact_does_not_describe_is_refused(tmp_path: pathlib.Path) -> None:
    """A parent naming nothing in the graph cannot be walked, so ancestry would stop there silently.

    Every pin above that revision then goes undelivered with no finding naming the cause. The
    likeliest way it arrives is Alembic's ``depends_on`` written as a **branch label**: the
    generator resolves labels to revision ids, and this is the check that speaks if it ever does
    not.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    (directory / "m10_runner.json").write_text(
        json.dumps(
            {
                "module": "m10_runner",
                "generated_from": "fixture",
                "normalisation": migration_text.NORMALISATION,
                "revisions": {"0002_b": {"parents": ["0001_a"], "definers": {}}},
            }
        ),
        encoding="utf-8",
    )
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    with pytest.raises(MigrationTextError, match="named as parents but not described"):
        migration_text.external_chain("m10_runner")


def test_an_artefact_cannot_shadow_a_shipped_modules_chain(tmp_path: pathlib.Path) -> None:
    """Only a module this release calls external may be read from ``external/``.

    Without the membership test, dropping an ``external/oaf.json`` beside the real artefact would
    replace a **shipped** module's migration text with digests nobody reviewed. The generator's
    ``--module`` choices are a guard on the writer; this is the one on the reader.
    """
    directory = tmp_path / "external"
    directory.mkdir()
    for module in ("oaf", "m10_runner"):
        (directory / f"{module}.json").write_text(
            json.dumps(
                {
                    "module": module,
                    "generated_from": "fixture",
                    "normalisation": migration_text.NORMALISATION,
                    "revisions": {"0001_x": {"parents": [], "definers": {}}},
                }
            ),
            encoding="utf-8",
        )
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()
    assert migration_text.external_chain("oaf") is None, "a shipped module was read from external/"
    assert migration_text.external_chain("m10_runner") is not None
    # And the shipped module's real chain is still what answers for it.
    scripts = module_scripts("oaf")
    assert scripts is not None
    assert "0001_x" not in scripts.revisions


def test_the_generator_skips_a_non_definer_but_refuses_an_unreadable_definer(
    tmp_path: pathlib.Path,
) -> None:
    """Whose SQL this release gets to have an opinion about.

    oaf-api's parser is strict for oaf-api's own migrations, and rightly: a definition it cannot
    read is a definition nobody pinned. Applied to **another** repository it refused their whole
    migration over an ordinary ``LANGUAGE sql`` helper — measured, and it made the artefact
    unregenerable, which blocks their release for SQL we have no say over.

    So the line is drawn at standing, not at strictness: a definition that does not say
    ``SECURITY DEFINER`` is skipped, and one that does is still an error, because those are what we
    pin and silently dropping one would leave it unanchored with nobody told why.
    """
    helper = '"""CREATE FUNCTION m10_runner.helper() RETURNS int LANGUAGE sql AS $$SELECT 1$$"""'
    source = _synthetic_runner(
        tmp_path,
        {"0001_a.py": f'revision = "0001_a"\ndown_revision = None\nSTATEMENTS = ({helper},)\n'},
    )
    built = gen_external_chain.build("m10_runner", source)
    revisions = built["revisions"]
    assert isinstance(revisions, dict)
    assert revisions["0001_a"]["definers"] == {}, revisions

    bad_definer = (
        '"""CREATE FUNCTION m10_runner.d() RETURNS int LANGUAGE plpgsql '
        'SECURITY DEFINER AS $$BEGIN RETURN 1; END$$"""'
    )
    other = _synthetic_runner(
        tmp_path / "second",
        {
            "0001_a.py": f'revision = "0001_a"\ndown_revision = None\n'
            f"STATEMENTS = ({bad_definer},)\n"
        },
    )
    with pytest.raises(MigrationTextError, match="not in the form the guard reads"):
        gen_external_chain.build("m10_runner", other)


def test_our_own_migrations_are_still_parsed_strictly() -> None:
    """The other half of the line above: ``definers_only`` is opt-in and ours do not opt in.

    If the leniency leaked into the default, a ``CREATE FUNCTION`` in one of **our** migrations
    that the guard cannot read would stop being an error and start being invisible — the parser is
    the guard for our own text, so an unreadable definition there is a definition nobody pinned.
    """
    helper = 'X = """CREATE FUNCTION oaf.helper() RETURNS int LANGUAGE sql AS $$SELECT 1$$"""'
    with pytest.raises(MigrationTextError, match="not in the form the guard reads"):
        parse_functions(helper, "oaf/0001_fixture")
    # And the same text is accepted when a caller asks for definers only.
    assert parse_functions(helper, "oaf/0001_fixture", definers_only=True) == {}


@pytest.mark.parametrize(
    ("clause", "refused"),
    [
        ("SECURITY DEFINER", True),
        # Three spellings Postgres accepts that a literal substring test missed, each measured
        # being skipped before this was inverted. A skipped definer is absent from the artefact,
        # its pin reads as unanchored, and the report then tells an operator to regenerate -- which
        # reproduces the omission exactly.
        ("SECURITY  DEFINER", True),
        ("SECURITY\nDEFINER", True),
        ("SECURITY /*x*/ DEFINER", True),
        # Confidently not a definer: skipped, because this release has no standing over the rest of
        # another repository's SQL.
        ("SECURITY INVOKER", False),
        ("", False),
    ],
)
def test_an_unreadable_definition_is_refused_unless_it_cannot_be_a_definer(
    clause: str, refused: bool
) -> None:
    """``_is_definer_ish`` answers "can I be sure this is not a definer", and errs towards no.

    The question it decides is whether to skip a definition this parser cannot read, so being
    wrong permissively is the dangerous direction: it drops a definer out of the published
    artefact without an error. Both directions are parametrised here because the first version of
    this rule was right about one case out of four.
    """
    body = (
        f"CREATE FUNCTION m10_runner.d() RETURNS int LANGUAGE plpgsql {clause} "
        "AS $$BEGIN RETURN 1; END$$"
    )
    text = f'X = """{body}"""'
    if refused:
        with pytest.raises(MigrationTextError, match="not in the form the guard reads"):
            parse_functions(text, "m10_runner/0001_a", definers_only=True)
    else:
        assert parse_functions(text, "m10_runner/0001_a", definers_only=True) == {}


def test_an_empty_version_table_is_reported_for_their_modules_not_ours(
    superuser: psycopg.Connection, owner_conn: Connection, tmp_path: pathlib.Path
) -> None:
    """The scope of that finding, which I had widened without a case for it.

    An external module's empty version table is indistinguishable from the module being absent,
    which is why the finding exists. I then applied it to every module and could not name a state
    that justified it for ours — while ``alembic downgrade base`` leaves one of our tables present
    and empty with its objects gone, and this would have refused that, stopping a migrate run over
    a legitimate state.
    """
    at_0002(superuser, tmp_path)
    superuser.execute("DELETE FROM m10_runner.alembic_version")
    _assert_reported(
        _findings(owner_conn), "module m10_runner: has a version table recording no revision"
    )
    # Ours, emptied the way a full downgrade leaves it: not a finding. The superuser connection is
    # autocommit, so this restores by re-inserting rather than rolling back a savepoint -- which is
    # what the first version tried, and ``SAVEPOINT can only be used in transaction blocks`` is
    # what it got. Restored in a ``finally`` so a failing assertion cannot leave the next test a
    # database with no recorded revision.
    heads = [r[0] for r in superuser.execute("SELECT version_num FROM oaf.alembic_version")]
    assert heads, "nothing to restore, so this test would leave the database wrong"
    superuser.execute("DELETE FROM oaf.alembic_version")
    try:
        assert not any(
            "module oaf: has a version table recording no revision" in f
            for f in _findings(owner_conn)
        )
    finally:
        for head in heads:
            superuser.execute("INSERT INTO oaf.alembic_version VALUES (%s)", (head,))
        restored = [r[0] for r in superuser.execute("SELECT version_num FROM oaf.alembic_version")]
        assert sorted(restored) == sorted(heads), (restored, heads)


# ---------------------------------------------------- the landing rule (oaf-api#25, rules.md 15)

_FIRING_OUTCOME = "oaf.firing_outcome(uuid)"
_FIRING_OUTCOME_SQL = """CREATE FUNCTION oaf.firing_outcome(p_firing uuid)
RETURNS TABLE (committed boolean, run_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY SELECT false, p_firing;
END
$$"""


def _publish_m11_chain(tmp_path: pathlib.Path) -> None:
    """oaf-triggers' chain as it would publish its landing revision: ``0001_triggers``, carrying
    A100's digest. The other external chains are carried over as checked in."""
    directory = tmp_path / "external"
    directory.mkdir(exist_ok=True)
    for artefact in _CHECKED_IN_DIR.glob("*.json"):
        shutil.copy(artefact, directory / artefact.name)
    (directory / "m11_triggers.json").write_text(
        json.dumps(
            {
                "module": "m11_triggers",
                "generated_from": "fixture",
                "normalisation": migration_text.NORMALISATION,
                "revisions": {
                    PHASE_HEADS["m11_triggers"][2]: {
                        "parents": [],
                        "definers": {
                            _FIRING_OUTCOME: _definer_entry(
                                _FIRING_OUTCOME_SQL, _FIRING_OUTCOME, "v"
                            )
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    migration_text.EXTERNAL_DIR = directory
    forget_external_chains()


def _stamp_m11(superuser: psycopg.Connection, revision: str | None) -> None:
    """oaf-triggers' version table at ``revision``; ``None`` removes it (not landed, not begun)."""
    if revision is None:
        _run(superuser, ["DROP TABLE IF EXISTS m11_triggers.alembic_version"])
        return
    _run(
        superuser,
        [
            "CREATE SCHEMA IF NOT EXISTS m11_triggers AUTHORIZATION oaf_owner",
            "SET ROLE oaf_owner",
            "CREATE TABLE IF NOT EXISTS m11_triggers.alembic_version "
            "(version_num varchar(32) PRIMARY KEY)",
            "DELETE FROM m11_triggers.alembic_version",
            f"INSERT INTO m11_triggers.alembic_version VALUES ('{revision}')",
            "RESET ROLE",
        ],
    )


def test_every_phase_2_module_has_a_landing_revision() -> None:
    """rules.md 15: written once, up front, for every module the phase touches -- here meaning
    every module with a phase 2 pin of either kind, so none of them falls back to the per-revision
    rule alone and passes half-migrated."""
    modules = {p.migration.partition("/")[0] for p in MANIFEST.definers if p.phase == 2} | {
        t.migration.partition("/")[0]
        for t in MANIFEST.tables.values()
        if t.phase == 2 and t.migration is not None
    }
    landed = {m for m, by_phase in PHASE_HEADS.items() if 2 in by_phase}
    assert modules == landed, (sorted(modules - landed), sorted(landed - modules))
    assert MANIFEST.phase_heads is PHASE_HEADS


def test_guard_requires_phase2_pins_only_for_landed_modules(
    tmp_path: pathlib.Path, superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """A100 under a pin naming oaf-triggers' landing revision, in four states of one database.

    Not landed, absent: owed by nothing. Landed, absent: **missing**, which is the half the
    per-revision rule alone gave too, and here only once the module's own table says it landed.
    Landed, present as published: clean -- and the rest of M11's phase 2 pins, still naming the
    placeholder, are not asked for. Present while not landed: refused (the next test's subject,
    asserted here on the same function so the two halves meet).
    """
    _publish_m11_chain(tmp_path)
    head = f"m11_triggers/{PHASE_HEADS['m11_triggers'][2]}"
    # Since oaf-triggers#1 M11's tables, schema grants and other definers are pinned at its real
    # revisions; this test is about A100 alone, so every other M11 pin goes back to the
    # placeholder (never run, so owed by nothing) and A100 names the landing revision.
    placeholder = "m11_triggers/phase2"

    def _m11(migration: str | None) -> bool:
        return migration is not None and migration.startswith("m11_triggers/")

    manifest = dataclasses.replace(
        MANIFEST,
        definers=tuple(
            dataclasses.replace(p, migration=head)
            if p.signature == _FIRING_OUTCOME
            else dataclasses.replace(p, migration=placeholder)
            if _m11(p.migration)
            else p
            for p in MANIFEST.definers
        ),
        tables={
            name: dataclasses.replace(pin, migration=placeholder) if _m11(pin.migration) else pin
            for name, pin in MANIFEST.tables.items()
        },
        schema_usage=tuple(u for u in MANIFEST.schema_usage if not _m11(u.migration)),
    )
    assert _findings(owner_conn, manifest) == []

    _stamp_m11(superuser, PHASE_HEADS["m11_triggers"][2])
    assert _findings(owner_conn, manifest) == [
        f"definer {_FIRING_OUTCOME}: missing (its migration {head} has run)"
    ]

    _run(
        superuser,
        _definer_as("m11_triggers_definer", "oaf_worker", _FIRING_OUTCOME, _FIRING_OUTCOME_SQL),
    )
    assert _findings(owner_conn, manifest) == []

    _stamp_m11(superuser, None)
    assert _findings(owner_conn, manifest) == [
        f"definer {_FIRING_OUTCOME}: a phase 2 definer is present before its module has landed "
        f"at phase 2 ({head} has not run)"
    ]


@pytest.mark.parametrize(
    ("plant", "expected"),
    [
        (
            # M9's A76, owned by its reader role and granted to both logins as pinned: everything
            # about it is right except that its module has not landed. (A15 was the example until
            # oaf-orchestrator#3 pinned it at phase 1, at 0003d.)
            _read_run_events_planted(),
            f"definer {_READ_RUN_EVENTS}: a phase 2 definer is present before its module "
            "has landed at phase 2 (m09_orchestrator/0003h_triggered_starts has not run)",
        ),
        (
            # M9's outbox in M9's own schema, walled as pinned, on a module that has not reached its
            # landing revision. (M18's file_links was the example until oaf-api#29 landed M18, and
            # M9's steps until 0003r pinned it, oaf-orchestrator#9.)
            [
                "CREATE SCHEMA IF NOT EXISTS m09_orchestrator AUTHORIZATION oaf_owner",
                "SET ROLE oaf_owner",
                "CREATE TABLE m09_orchestrator.outbox "
                "(id uuid PRIMARY KEY, tenant_id uuid NOT NULL)",
                f"CREATE POLICY tenant_wall ON m09_orchestrator.outbox USING ({_WALL}) "
                f"WITH CHECK ({_WALL})",
                "ALTER TABLE m09_orchestrator.outbox ENABLE ROW LEVEL SECURITY",
                "ALTER TABLE m09_orchestrator.outbox FORCE ROW LEVEL SECURITY",
                "RESET ROLE",
            ],
            "m09_orchestrator.outbox: a phase 2 table is present before its module has landed at "
            "phase 2 (m09_orchestrator/0003h_triggered_starts has not run)",
        ),
    ],
    ids=["definer", "table"],
)
def test_guard_fails_on_unlanded_module_object_present(
    superuser: psycopg.Connection, owner_conn: Connection, plant: list[str], expected: str
) -> None:
    assert _findings(owner_conn) == []
    _run(superuser, plant)
    assert _findings(owner_conn) == [expected]


def test_guard_accepts_the_pinned_result_shapes(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The clean direction of the two result controls: the same definers with exactly the pinned
    result raise no ``returns`` finding (they are still refused for their phase or landing, which
    is a different line)."""
    _run(
        superuser,
        _definer_as("m11_triggers_definer", "oaf_worker", _FIRING_OUTCOME, _FIRING_OUTCOME_SQL)
        + _definer_as(
            "m09_orchestrator_definer",
            "oaf_maint",
            "oaf.claim_expired_runs()",
            "CREATE FUNCTION oaf.claim_expired_runs() RETURNS TABLE (run_id uuid, tenant_id uuid, "
            "fencing bigint, box_id text, outcome text) LANGUAGE plpgsql VOLATILE "
            "SECURITY DEFINER SET search_path = pg_catalog AS $$ BEGIN RETURN; END $$",
        ),
    )
    findings = _findings(owner_conn)
    assert findings != []
    assert not [f for f in findings if ": returns " in f], findings


def test_guard_accepts_a_bounded_role_within_its_bound(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The clean direction of ``nc-link-lookup-update-grant``: SELECT alone is its bound, which
    is what ``m18_files/0003_files`` grants (oaf-api#29)."""
    findings = _findings(owner_conn)
    assert not [f for f in findings if f.startswith("role m18_link_lookup")], findings
    _run(superuser, ["GRANT SELECT ON m18_files.tenant_tombstones TO m18_link_lookup"])
    _assert_reported(
        _findings(owner_conn),
        "role m18_link_lookup: holds SELECT on m18_files.tenant_tombstones",
    )


def test_guard_cli_is_clean_at_phase_2_on_a_database_no_phase_2_module_has_landed_on(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Task 0i step 4: ``python -m oaf_api.db.guard --phase 2`` on this release's database, where
    no module but M1 (oaf-api#26) has reached its phase 2 revision, exits 0; one phase 2 definer
    of an unlanded module planted, it exits 1 naming it. The URL goes by environment and never
    into the output."""
    env = {"OAF_DATABASE_URL": install.url("oaf_owner", fresh_db), "PATH": "/usr/bin:/bin"}
    cmd = [sys.executable, "-m", "oaf_api.db.guard", "--phase", "2"]
    clean = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert (clean.returncode, clean.stdout.strip()) == (0, "guard at phase 2: clean"), clean
    _run(superuser, _read_run_events_planted())
    dirty = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert dirty.returncode == 1, dirty
    assert f"definer {_READ_RUN_EVENTS}: a phase 2 definer is present before" in dirty.stderr
    password = install.url("oaf_owner", fresh_db).rsplit("@", 1)[0].rsplit(":", 1)[1]
    assert password not in clean.stdout + clean.stderr + dirty.stdout + dirty.stderr


def test_a_column_bound_a_later_revision_narrows_is_owed_only_once_it_has_run(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """``COLUMN_BOUNDED_FROM`` (oaf-orchestrator#51): M9's run-event reader held ``SELECT`` on
    the whole of ``run_events`` from 0001, and 0003i narrows it to six columns. An install at
    0003h still holds the table grant, which is the prior state; at 0003i it is a finding."""
    finding = (
        "role m09_orchestrator_run_events_reader: holds table-level SELECT on "
        "m09_orchestrator.run_events"
    )
    _run(
        superuser,
        [
            "CREATE SCHEMA IF NOT EXISTS m09_orchestrator AUTHORIZATION oaf_owner",
            "SET ROLE oaf_owner",
            "CREATE TABLE m09_orchestrator.run_events (tenant_id uuid, run_id uuid, seq bigint, "
            "id uuid, type text, xact xid8, payload jsonb)",
            "CREATE TABLE IF NOT EXISTS m09_orchestrator.alembic_version "
            "(version_num varchar(32) PRIMARY KEY)",
            "INSERT INTO m09_orchestrator.alembic_version VALUES ('0003h_triggered_starts')",
            "RESET ROLE",
            "GRANT SELECT ON m09_orchestrator.run_events TO m09_orchestrator_run_events_reader",
        ],
    )
    assert not [f for f in _findings(owner_conn) if finding in f]
    _run(
        superuser,
        [
            "UPDATE m09_orchestrator.alembic_version SET version_num = '0003i_run_events_reader'",
        ],
    )
    _assert_reported(_findings(owner_conn), finding)
    # Narrowed as 0003i narrows it: the table finding is gone, and the payload is still refused.
    _run(
        superuser,
        [
            "REVOKE SELECT ON m09_orchestrator.run_events FROM m09_orchestrator_run_events_reader",
            "GRANT SELECT (tenant_id, run_id, seq, id, type, xact, payload) "
            "ON m09_orchestrator.run_events TO m09_orchestrator_run_events_reader",
        ],
    )
    findings = _findings(owner_conn)
    assert not [f for f in findings if finding in f]
    _assert_reported(
        findings,
        "role m09_orchestrator_run_events_reader: holds a privilege on "
        "m09_orchestrator.run_events.payload",
    )
