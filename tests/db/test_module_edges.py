# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``check_module_edges``: nothing in one module schema depends on another's objects."""

import psycopg
import pytest
from sqlalchemy.engine import Connection

from oaf_api.db.module_edges import (
    _BLOCK_COMMENT,
    _LINE_COMMENT,
    _QUALIFIED,
    PINNED_MODULE_CALLS,
    _body_edges,
    check_module_edges,
)

TWO_MODULES = [
    "CREATE SCHEMA m98_left",
    "CREATE SCHEMA m99_right",
    "CREATE TABLE m99_right.things (id uuid PRIMARY KEY, tenant_id uuid NOT NULL)",
    "CREATE TABLE m98_left.items (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, thing_id uuid)",
]


def _edges(conn: Connection) -> list[str]:
    try:
        return check_module_edges(conn)
    finally:
        conn.rollback()


def _plant(superuser: psycopg.Connection, statements: list[str]) -> None:
    for statement in [*TWO_MODULES, *statements]:
        superuser.execute(statement)  # type: ignore[arg-type]


def test_module_edges_pass_on_a_migrated_database(owner_conn: Connection) -> None:
    assert _edges(owner_conn) == []


def test_module_edges_allow_calls_into_oaf_definers(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _plant(
        superuser,
        [
            "CREATE POLICY w ON m98_left.items USING (tenant_id = (SELECT oaf.current_tenant()))",
            "CREATE FUNCTION m98_left.mine() RETURNS uuid LANGUAGE plpgsql STABLE "
            "SET search_path = pg_catalog AS $$ BEGIN RETURN oaf.current_tenant(); END $$",
            "CREATE VIEW m98_left.items_v WITH (security_invoker = true) AS "
            "SELECT id FROM m98_left.items WHERE tenant_id = oaf.current_tenant()",
        ],
    )
    assert _edges(owner_conn) == []


def test_module_edges_fails_on_cross_schema_fk(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _plant(
        superuser,
        ["ALTER TABLE m98_left.items ADD FOREIGN KEY (thing_id) REFERENCES m99_right.things (id)"],
    )
    edges = _edges(owner_conn)
    assert any(
        e.startswith("module edge: constraint items_thing_id_fkey on table m98_left.items")
        and e.endswith("-> table m99_right.things")
        for e in edges
    ), edges


def test_module_edges_fails_on_fk_into_the_authority_tables(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _plant(
        superuser,
        [
            "ALTER TABLE m98_left.items ADD COLUMN cred text REFERENCES oaf.credentials (hash)",
        ],
    )
    assert any(e.endswith("-> table oaf.credentials") for e in _edges(owner_conn))


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        (
            "CREATE VIEW m98_left.joined WITH (security_invoker = true) AS "
            "SELECT i.id FROM m98_left.items i JOIN m99_right.things t ON t.id = i.thing_id",
            "-> table m99_right.things",
        ),
        (
            "CREATE FUNCTION m98_left.peek() RETURNS bigint LANGUAGE plpgsql STABLE "
            "SET search_path = pg_catalog AS $$ BEGIN "
            "RETURN (SELECT count(*) FROM m99_right.things); END $$",
            "-> m99_right.things in its body",
        ),
        (
            "CREATE FUNCTION m98_left.peek_sql() RETURNS bigint LANGUAGE sql STABLE "
            "BEGIN ATOMIC SELECT count(*) FROM m99_right.things; END",
            "-> table m99_right.things",
        ),
        (
            "CREATE POLICY w ON m98_left.items USING "
            "(EXISTS (SELECT 1 FROM m99_right.things t WHERE t.id = thing_id))",
            "-> table m99_right.things",
        ),
        (
            "CREATE FUNCTION m98_left.creds() RETURNS bigint LANGUAGE plpgsql STABLE "
            "SET search_path = pg_catalog AS $$ BEGIN "
            "RETURN (SELECT count(*) FROM oaf.credentials); END $$",
            "-> oaf.credentials in its body",
        ),
    ],
    ids=["view", "plpgsql-body", "sql-body", "policy", "body-reads-oaf-table"],
)
def test_module_edges_fails_on_each_cross_schema_dependency(
    superuser: psycopg.Connection, owner_conn: Connection, statement: str, expected: str
) -> None:
    _plant(superuser, [statement])
    edges = _edges(owner_conn)
    assert any(e.endswith(expected) for e in edges), edges


def test_module_edges_ignore_a_qualified_name_in_a_comment(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _plant(
        superuser,
        [
            "CREATE FUNCTION m98_left.quiet() RETURNS int LANGUAGE plpgsql STABLE "
            "SET search_path = pg_catalog AS $$ BEGIN -- not m99_right.things\n RETURN 1; END $$",
        ],
    )
    assert _edges(owner_conn) == []


def test_module_function_naming_an_oaf_table_is_an_edge_unless_pinned(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """A pinned definer may read the ``oaf`` authority table its contract grants it (the migrated
    ``m03_vault.create_tenant_key_for`` reads ``oaf.lifecycle_ops`` and is no finding); the same
    read from a function the manifest does not pin is."""
    _plant(
        superuser,
        [
            "CREATE FUNCTION m98_left.peek() RETURNS uuid LANGUAGE plpgsql STABLE "
            "SET search_path = pg_catalog AS $$ BEGIN "
            "RETURN (SELECT target_tenant_id FROM oaf.lifecycle_ops LIMIT 1); END $$",
        ],
    )
    edges = _edges(owner_conn)
    assert edges == [
        "module edge: function m98_left.peek() (m98_left) -> oaf.lifecycle_ops in its body"
    ]


def test_pinned_definer_reaching_another_module_is_still_an_edge(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    superuser.execute(
        "CREATE OR REPLACE FUNCTION m03_vault.read_outbox(p_after bigint, p_limit integer) "
        # The result type is m03_vault/0025's (oaf-api#472): CREATE OR REPLACE keeps it.
        "RETURNS TABLE (seq bigint, event_id uuid, event_type text, secret_id text, "
        "subject_id text, xact bigint) "
        "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$ BEGIN "
        "RETURN QUERY SELECT 1::bigint, id, 'x', NULL::text, NULL::text, 1::bigint "
        "FROM m98_left.items; "
        "END $$"
    )
    superuser.execute("CREATE SCHEMA m98_left")
    superuser.execute("CREATE TABLE m98_left.items (id uuid)")
    edges = _edges(owner_conn)
    assert any("m03_vault.read_outbox" in e and "m98_left.items" in e for e in edges), edges


def test_only_a_pinned_lifecycle_definer_may_call_m2s_lifecycle_read(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """README *Event consumers* step 3 (R38): M9's pinned ``on_tenant_lifecycle`` may call M2's
    A78, and nothing else of M2's. The same call from a function the manifest does not pin is an
    edge, and so is the pinned definer reading M2's table beside the call."""
    superuser.execute("CREATE SCHEMA IF NOT EXISTS m09_orchestrator")
    superuser.execute(
        "CREATE FUNCTION m09_orchestrator.on_tenant_lifecycle(p_event uuid) RETURNS integer "
        "LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$ "
        "BEGIN PERFORM e.tenant_id FROM m02_tenancy.tenant_lifecycle_event(p_event) AS e; "
        "RETURN 0; END $$"
    )
    superuser.execute(
        "CREATE FUNCTION m09_orchestrator.unpinned(p_event uuid) RETURNS integer "
        "LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$ "
        "BEGIN PERFORM e.tenant_id FROM m02_tenancy.tenant_lifecycle_event(p_event) AS e; "
        "RETURN 0; END $$"
    )
    edges = _edges(owner_conn)
    assert edges == [
        "module edge: function m09_orchestrator.unpinned(uuid) (m09_orchestrator) -> "
        "m02_tenancy.tenant_lifecycle_event in its body"
    ], edges

    superuser.execute(
        "CREATE OR REPLACE FUNCTION m09_orchestrator.on_tenant_lifecycle(p_event uuid) "
        "RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ "
        "BEGIN PERFORM e.tenant_id FROM m02_tenancy.tenant_lifecycle_event(p_event) AS e; "
        "PERFORM 1 FROM m02_tenancy.outbox; RETURN 0; END $$"
    )
    superuser.execute("DROP FUNCTION m09_orchestrator.unpinned(uuid)")
    assert _edges(owner_conn) == [
        "module edge: function m09_orchestrator.on_tenant_lifecycle(uuid) (m09_orchestrator) -> "
        "m02_tenancy.outbox in its body"
    ]


def test_the_lifecycle_allowance_is_a_call_and_not_a_relation_of_the_same_name() -> None:
    """A86's allowance admits a call of A78; the same name read as a relation (no parentheses) is
    still an edge, in the same body or alone."""
    sig = "m10_runner.on_tenant_lifecycle(uuid)"
    allowed = frozenset({"m02_tenancy.tenant_lifecycle_event"})
    call = "SELECT e.tenant_id FROM m02_tenancy.tenant_lifecycle_event(p_event) AS e"
    read = "SELECT t.tenant_id FROM m02_tenancy.tenant_lifecycle_event AS t"
    edge = (
        f"module edge: function {sig} (m10_runner) -> m02_tenancy.tenant_lifecycle_event "
        "in its body"
    )

    assert _body_edges(sig, "m10_runner", call, set(), frozenset(), allowed) == []
    assert _body_edges(sig, "m10_runner", read, set(), frozenset(), allowed) == [edge]
    assert _body_edges(sig, "m10_runner", f"{call}; {read}", set(), frozenset(), allowed) == [edge]
    assert PINNED_MODULE_CALLS[sig] == frozenset({"m02_tenancy.tenant_lifecycle_event(uuid)"})


def test_another_overload_of_the_lifecycle_read_makes_the_allowed_call_an_edge(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The allowance names A78's one signature. With a second overload of the name in the database
    the body's call can no longer be told apart from it, so the pinned definer's call is an edge
    again; dropping the overload makes it quiet (the control)."""
    superuser.execute("CREATE SCHEMA IF NOT EXISTS m09_orchestrator")
    superuser.execute(
        "CREATE FUNCTION m09_orchestrator.on_tenant_lifecycle(p_event uuid) RETURNS integer "
        "LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$ "
        "BEGIN PERFORM e.tenant_id FROM m02_tenancy.tenant_lifecycle_event(p_event) AS e; "
        "RETURN 0; END $$"
    )
    assert _edges(owner_conn) == []

    superuser.execute(
        "CREATE FUNCTION m02_tenancy.tenant_lifecycle_event(p_event text) "
        "RETURNS TABLE (tenant_id uuid, event_type text) LANGUAGE plpgsql STABLE "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN; END $$"
    )
    edges = _edges(owner_conn)
    assert (
        "module edge: function m09_orchestrator.on_tenant_lifecycle(uuid) (m09_orchestrator) -> "
        "m02_tenancy.tenant_lifecycle_event in its body"
    ) in edges, edges


# Every other module schema an object of one schema depends on, as ``pg_depend`` records it: its
# tables' policies, defaults, triggers and keys, its views, and its functions' signatures.
_NAMED_BY_DEPENDENCY = """
SELECT DISTINCT rn.nspname
  FROM pg_depend d
  JOIN pg_namespace rn ON rn.oid = CASE d.refclassid
         WHEN 'pg_class'::regclass THEN (SELECT relnamespace FROM pg_class WHERE oid = d.refobjid)
         WHEN 'pg_proc'::regclass THEN (SELECT pronamespace FROM pg_proc WHERE oid = d.refobjid)
         WHEN 'pg_type'::regclass THEN (SELECT typnamespace FROM pg_type WHERE oid = d.refobjid)
       END
 WHERE d.deptype IN ('n', 'a')
   AND rn.nspname <> %(schema)s
   AND rn.nspname ~ '^(oaf|m[0-9]{2}_[a-z0-9_]+)$'
   AND %(schema)s = (CASE d.classid
         WHEN 'pg_class'::regclass THEN (SELECT relnamespace FROM pg_class WHERE oid = d.objid)
         WHEN 'pg_proc'::regclass THEN (SELECT pronamespace FROM pg_proc WHERE oid = d.objid)
         WHEN 'pg_type'::regclass THEN (SELECT typnamespace FROM pg_type WHERE oid = d.objid)
         WHEN 'pg_constraint'::regclass THEN (SELECT connamespace FROM pg_constraint
                                                WHERE oid = d.objid)
         WHEN 'pg_rewrite'::regclass THEN (SELECT c.relnamespace FROM pg_rewrite r
                                             JOIN pg_class c ON c.oid = r.ev_class
                                            WHERE r.oid = d.objid)
         WHEN 'pg_policy'::regclass THEN (SELECT c.relnamespace FROM pg_policy p
                                            JOIN pg_class c ON c.oid = p.polrelid
                                           WHERE p.oid = d.objid)
         WHEN 'pg_attrdef'::regclass THEN (SELECT c.relnamespace FROM pg_attrdef a
                                             JOIN pg_class c ON c.oid = a.adrelid
                                            WHERE a.oid = d.objid)
         WHEN 'pg_trigger'::regclass THEN (SELECT c.relnamespace FROM pg_trigger t
                                             JOIN pg_class c ON c.oid = t.tgrelid
                                            WHERE t.oid = d.objid)
       END)::regnamespace::text
"""


def _schemas_named_by(superuser: psycopg.Connection, schema: str) -> set[str]:
    """Every other module schema (``oaf`` included) that ``schema``'s objects depend on or that
    its function bodies name, comments aside (plpgsql bodies are not in ``pg_depend``)."""
    named = {
        str(r[0]) for r in superuser.execute(_NAMED_BY_DEPENDENCY, {"schema": schema}).fetchall()
    }
    for (body,) in superuser.execute(
        "SELECT p.prosrc FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "JOIN pg_language l ON l.oid = p.prolang "
        "WHERE n.nspname = %s AND l.lanname IN ('plpgsql', 'sql')",
        (schema,),
    ).fetchall():
        source = _BLOCK_COMMENT.sub(" ", _LINE_COMMENT.sub(" ", str(body)))
        named |= {q.lower() for q, _ in _QUALIFIED.findall(source)} - {schema}
    return named


def test_m08_workflows_names_only_oaf(superuser: psycopg.Connection) -> None:
    """Phase 4 Task 12's edge (oaf-api#70): M8's schema reaches no other module, only ``oaf``.

    Stricter than ``check_module_edges``, which allows a pinned definer the calls its contract
    names: M8 has no such allowance, so the only other schema any of its policies, triggers,
    definers (A76, A77, the purge) or tables may name is the authority schema. ``oaf`` must be
    among them -- every wall calls ``oaf.current_tenant()`` -- or the read saw nothing.
    """
    assert _schemas_named_by(superuser, "m08_workflows") == {"oaf"}


def test_the_m08_edge_check_sees_a_body_naming_another_module(
    superuser: psycopg.Connection,
) -> None:
    """The control: a function in M8's schema whose body reads M6's agents is reported, and so is
    a view over them, each by the schema it reaches."""
    superuser.execute(
        "CREATE FUNCTION m08_workflows.planted() RETURNS bigint LANGUAGE plpgsql STABLE "
        "SET search_path = pg_catalog AS $$ BEGIN "
        "RETURN (SELECT count(*) FROM m06_agents.agents); END $$"
    )
    assert _schemas_named_by(superuser, "m08_workflows") == {"oaf", "m06_agents"}
    superuser.execute("DROP FUNCTION m08_workflows.planted()")
    superuser.execute(
        "CREATE VIEW m08_workflows.planted_v AS SELECT id FROM m15_assistant.conversations"
    )
    assert _schemas_named_by(superuser, "m08_workflows") == {"oaf", "m15_assistant"}
