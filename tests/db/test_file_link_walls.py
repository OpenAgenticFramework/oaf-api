# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The file_link refusal's clauses deparse to the pins the guard compares (oaf-api#391).

Each wall is written by a migration as a clause and pinned in the manifest as Postgres 16's
deparse of it. This writes each clause onto a scratch table and reads it back, so a drift between
the text a migration writes and the string the guard expects is a failing test here rather than a
guard finding on a live database. The behaviour -- a ``file_link`` reads nothing outside M18 -- is
``tests/isolation/test_file_link_wall.py``.
"""

import re

import psycopg
import pytest

from oaf_api.db.guard.manifest import (
    EXTERNAL_MODULES,
    M03_LINK_KEY_DEFINER,
    M09_LONG_LIVED,
    M09_NO_FILE_LINK,
    M09_RUN_SETTINGS,
    M09_STEPS,
    M09_WEB_ACCESS,
    M10_NO_FILE_LINK,
    M11_INBOUND_EMAIL,
    M11_TRIGGERS,
    MANIFEST,
    NO_DELEGATION_NO_LINK_CLAUSE,
    NO_DELEGATION_NO_LINK_WALL,
    OWN_ROW_WALL_NO_LINK,
    OWN_ROW_WALL_NO_LINK_CLAUSE,
    PUT_LINK_ONLY,
    PUT_LINK_ONLY_CLAUSE,
    TENANT_WALL,
    TENANT_WALL_NO_LINK,
    TENANT_WALL_NO_LINK_CLAUSE,
)


@pytest.mark.parametrize(
    ("clause", "pinned"),
    [
        (TENANT_WALL_NO_LINK_CLAUSE, TENANT_WALL_NO_LINK),
        (OWN_ROW_WALL_NO_LINK_CLAUSE, OWN_ROW_WALL_NO_LINK),
        (NO_DELEGATION_NO_LINK_CLAUSE, NO_DELEGATION_NO_LINK_WALL),
        (PUT_LINK_ONLY_CLAUSE, PUT_LINK_ONLY),
    ],
)
def test_each_clause_deparses_to_its_pin(
    superuser: psycopg.Connection, clause: str, pinned: str
) -> None:
    superuser.execute("CREATE TABLE public.t5_link_wall (id uuid, tenant_id uuid)")
    superuser.execute(f"CREATE POLICY w ON public.t5_link_wall USING ({clause})")
    superuser.execute("SET LOCAL search_path TO pg_catalog")
    row = superuser.execute(
        "SELECT pg_get_expr(polqual, polrelid) FROM pg_policy "
        "WHERE polrelid = 'public.t5_link_wall'::regclass"
    ).fetchone()
    superuser.rollback()
    assert row == (pinned,)


def _placeholder(migration: str | None) -> bool:
    """Whether a pin names an external placeholder, ``<module>/phase<N>``, not a landed table."""
    return migration is not None and re.fullmatch(r"m\d{2}_[a-z_]+/phase\d+", migration) is not None


M11_CREATED_ON_THE_REFUSAL = (
    "triggers",
    "webhook_endpoints",
    "schedules",
    "watchers",
    "watcher_seen",
    "trigger_firings",
    "outbox",
    "oaf_internal_idempotency",
)


def test_the_external_walls_that_landed_are_held_to_the_refusal() -> None:
    """The sweep below skips only placeholders, and every external table that has landed is in
    it: M9's thirteen walls, M10's ``boxes`` and M11's nine. A skip that widened to a landed table
    would let its plain wall through unseen, so the set it keeps is named here. M9's first nine
    and M10's were moved onto the refusal by a later revision; M9's ``run_settings`` (0003l,
    oaf-orchestrator#60, on the delegation-refusing wall), M9's ``run_inputs`` (0003n,
    oaf-orchestrator#7), M9's ``steps`` (0003r, oaf-orchestrator#9), M9's ``web_access_settings``
    (0004f, OpenAgenticFramework#55) and M11's were created on it
    (oaf-triggers#1), as was ``email_addresses`` (0011, oaf-triggers#6). M9's two run-cap tables
    are installation scope (``GLOBAL_TABLES``) with no wall, so they are not tenant tables here."""
    landed = {
        name
        for name, pin in MANIFEST.tables.items()
        if name.partition(".")[0] in EXTERNAL_MODULES and not _placeholder(pin.migration)
    }
    assert landed == {
        "m09_orchestrator.runs",
        "m09_orchestrator.run_seq",
        "m09_orchestrator.run_events",
        "m09_orchestrator.oaf_internal_idempotency",
        "m09_orchestrator.run_threads",
        "m09_orchestrator.run_idempotency",
        "m09_orchestrator.pending_actions",
        "m09_orchestrator.operation_ledger",
        "m09_orchestrator.waits",
        "m09_orchestrator.run_settings",
        "m09_orchestrator.run_inputs",
        "m09_orchestrator.steps",
        "m09_orchestrator.web_access_settings",
        "m10_runner.boxes",
        *(f"m11_triggers.{t}" for t in M11_CREATED_ON_THE_REFUSAL),
        "m11_triggers.email_addresses",
    }
    for name in sorted(landed):
        pin = MANIFEST.tables[name]
        if name == "m11_triggers.email_addresses":
            assert (pin.policy, pin.policy_before, pin.policy_by, pin.migration) == (
                TENANT_WALL_NO_LINK,
                None,
                None,
                M11_INBOUND_EMAIL,
            ), name
            continue
        if name.startswith("m11_triggers."):
            assert "IS DISTINCT FROM 'file_link'::text" in pin.policy, name
            assert (pin.policy_before, pin.policy_by, pin.migration) == (
                None,
                None,
                M11_TRIGGERS,
            ), name
            continue
        if name == "m09_orchestrator.run_settings":
            assert (pin.policy, pin.policy_before, pin.policy_by, pin.migration) == (
                NO_DELEGATION_NO_LINK_WALL,
                None,
                None,
                M09_RUN_SETTINGS,
            ), name
            continue
        if name == "m09_orchestrator.steps":
            assert (pin.policy, pin.policy_before, pin.policy_by, pin.migration) == (
                TENANT_WALL_NO_LINK,
                None,
                None,
                M09_STEPS,
            ), name
            continue
        if name == "m09_orchestrator.web_access_settings":
            assert (pin.policy, pin.policy_before, pin.policy_by, pin.migration) == (
                TENANT_WALL_NO_LINK,
                None,
                None,
                M09_WEB_ACCESS,
            ), name
            continue
        if name == "m09_orchestrator.run_inputs":
            assert (pin.policy, pin.policy_before, pin.policy_by, pin.migration) == (
                TENANT_WALL_NO_LINK,
                None,
                None,
                M09_LONG_LIVED,
            ), name
            continue
        assert (pin.policy, pin.policy_before) == (TENANT_WALL_NO_LINK, TENANT_WALL), name
        module = name.partition(".")[0]
        assert (
            pin.policy_by
            == {"m09_orchestrator": M09_NO_FILE_LINK, "m10_runner": M10_NO_FILE_LINK}[module]
        ), name


def test_every_wall_this_repository_migrates_refuses_a_file_link_but_m18s() -> None:
    """The manifest half: every tenant table of a module this repository migrates is pinned on a
    wall that refuses a ``file_link``, by the clause or by naming the kinds it admits, except
    M18's ``files`` and ``outbox``, which admit it for one file (contract M18 section 1).

    Other repositories' modules are held to the same once a table has landed: M9's (0003g,
    oaf-orchestrator#43) and M10's ``boxes`` (0005, oaf-runner#55). A table still on its
    ``<module>/phase<N>`` placeholder is skipped: the migration that creates it owes the clause,
    and its paired pin here is written then."""
    refusal = "IS DISTINCT FROM 'file_link'::text"
    admits_by_name = {"m18_files.files", "m18_files.outbox"}
    # Walls written as a positive list of kinds, none of them ``file_link``.
    listed = {"m03_vault.file_keys", "m06_agents.threads", "m06_agents.thread_messages"}
    listed |= {"m03_vault.minted_tokens", "m03_vault.minting_closed"}  # file_keys' clause (#40)
    listed |= {"m18_files.file_links"}
    listed |= {"m18_files.run_file_grants"}  # file_links' clause (oaf-box#16)
    # M5's secret assignments from release 2 (OpenAgenticFramework#671 slice 1c): a person writes,
    # a session, a key and a run read, a run sets the first use.
    person_writes = {"m05_tools.connection_assignments"}
    # M3's two key tables, which an upload through a link reads under it: a PUT link only.
    put_only = {"m03_vault.tenant_keys", "m03_vault.tenant_key_state"}
    open_tables: list[str] = []
    for name, pin in MANIFEST.tables.items():
        if name.partition(".")[0] in EXTERNAL_MODULES and _placeholder(pin.migration):
            continue
        if name in admits_by_name:
            assert "current_file_link" in pin.policy, name
            continue
        if name in put_only:
            # The wall refuses every link. A FOR SELECT and a FOR UPDATE policy admitted a PUT link
            # from 0019 until 0021 dropped both (oaf-api#405): owed to nothing after it.
            assert pin.policy == NO_DELEGATION_NO_LINK_WALL, name
            assert pin.read_policy == pin.update_policy == PUT_LINK_ONLY, name
            assert pin.read_policy_dropped_by == M03_LINK_KEY_DEFINER, name
            assert pin.update_policy_dropped_by == M03_LINK_KEY_DEFINER, name
            assert pin.read_policy_due(lambda _rev: True) is None, name
            assert pin.update_policy_due(lambda _rev: True) is None, name
            continue
        if name in person_writes:
            # The wall admits the tenant's sessions alone, the read policy refuses a link by the
            # clause, and the FOR UPDATE policy admits the tenant's runs alone.
            assert "current_credential_kind" in pin.policy and "'session'::text" in pin.policy
            assert "file_link" not in pin.policy, name
            assert pin.read_policy is not None and refusal in pin.read_policy, name
            assert pin.update_policy is not None and "'run'::text" in pin.update_policy, name
            assert pin.update_policy_check == pin.update_policy, name
            continue
        policies = [pin.policy] + ([pin.read_policy] if pin.read_policy else [])
        if name in listed:
            assert all("current_credential_kind" in p and "file_link" not in p for p in policies)
            continue
        if not all(refusal in p for p in policies):
            open_tables.append(name)
    assert open_tables == []
