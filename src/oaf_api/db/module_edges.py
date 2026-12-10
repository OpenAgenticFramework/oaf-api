# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``check_module_edges``: no database object crosses from one module schema into another.

ADR 0010 point 2: a module's tables change on its own release cycle, so nothing in another module
may depend on their shape. A finding is any foreign key, view, policy, column default, trigger or
function whose dependencies cross between two of the module schemas (``m<NN>_<name>`` and ``oaf``),
read from ``pg_depend`` and, for function bodies (which ``pg_depend`` does not track for plpgsql),
from the schema-qualified names in ``prosrc``.

Two edges are allowed, because they are the platform's contract:

* anything in a module calling a function in ``oaf`` (the allowlisted definers, each pinned by the
  coverage guard). A body may name an allowlisted ``oaf`` definer that a later module in the migrate
  order creates (``m01_identity``'s purge calls M2's ``oaf.tenant_purge_claimed``): plpgsql binds
  it at call time, and the guard pins it by signature when its own migration runs;
* a function in ``oaf`` reaching into a module (``oaf`` definers whose semantic owner is a module
  live there by design, and each is pinned by signature and body).

And one in a function body only: a module's **pinned definer** (a manifest entry, so the coverage
guard checks its body against the reviewed migration text) may name the ``oaf`` authority tables
its contract grants it, listed per signature in ``PINNED_OAF_TABLES`` (M03's
``create_tenant_key_for`` and ``oaf.destroy_tenant_keys_for`` read ``oaf.lifecycle_ops``, R21;
M01's ``write_membership_events`` reads ``oaf.memberships``, README A110).
And one more in a function body only, for the lifecycle read path (README *Event consumers*,
step 3; ruling R38): a module's pinned ``on_tenant_lifecycle(uuid)`` definer may call M2's
``m02_tenancy.tenant_lifecycle_event`` (A78), the one function of another module that rule names
for it, listed per signature in ``PINNED_MODULE_CALLS``. The contract routes it there and not
through ``oaf`` on purpose: the target tenant must come from M2's own row, never from the
consumer, and A78 is how a consumer's definer reads it without reading M2's table.

The allowance is for a **call of that exact function**, nothing wider: each entry is a full
signature, every occurrence of the name in the body must be a call (followed by ``(``), and the
database must hold that signature as the name's only overload -- so a table, a view or another
overload that happens to bear the name is still an edge.

Any other ``oaf`` table, any unpinned function, and every other reference into another module is
still a finding.
"""

import re
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

# Pinned module definers and the oaf authority tables their contract lets them read.
PINNED_OAF_TABLES: dict[str, frozenset[str]] = {
    "m03_vault.create_tenant_key_for(uuid,bytea,text)": frozenset({"lifecycle_ops"}),
    # Moved to the oaf schema by m03_vault/0007_destroy_keys_in_oaf (oaf-api#124). The old entry
    # stays while its pin does: a database upgraded from v0.1.0 still holds the m03_vault function
    # at every pass before that revision drops it, and its body reads oaf.lifecycle_ops.
    "m03_vault.destroy_tenant_keys_for(uuid)": frozenset({"lifecycle_ops"}),
    "oaf.destroy_tenant_keys_for(uuid)": frozenset({"lifecycle_ops"}),
    # README A107 (rulings T12, T17): the sign-up row is the authority, so it re-derives the tenant
    # from oaf.lifecycle_ops and marks that row's key_state; it reads oaf.tenant_links to refuse a
    # deleted tenant, whose lifecycle rows survive a self-deletion within the grace.
    "m03_vault.create_signup_tenant_key(uuid,bytea,text)": frozenset(
        {"lifecycle_ops", "tenant_links"}
    ),
    # README A108 (rulings T15, T17): oaf.jobs is reached only through definers (ADR 0014), and
    # every statement of this one names kind = 'create_tenant_key'. It reads the tenant from
    # oaf.lifecycle_ops rather than taking one, and oaf.tenant_links to cancel a deleted tenant's
    # job.
    "m03_vault.dequeue_tenant_key_job()": frozenset({"jobs", "lifecycle_ops", "tenant_links"}),
    # README A126 (ruled 2026-11-02): counts sign-up rows still pending_key, read from
    # oaf.lifecycle_ops, excluding deleted tenants, read from oaf.tenant_links. It reads no jobs.
    "m03_vault.pending_signup_key_count(interval)": frozenset({"lifecycle_ops", "tenant_links"}),
    # README A110 (ruled 2026-11-01): accepts only a membership created in the current
    # transaction, which it reads from the membership row itself.
    "m01_identity.write_membership_events(uuid)": frozenset({"memberships"}),
    # createPasswordResetLink's definer (coordinator design ruling 2026-11-04, oaf-api#232).
    # oaf.memberships is the authority copy of who belongs where, and every one of this body's
    # decisions is a question about it: the caller's own role in the derived tenant, the target's
    # membership bounded to that same tenant, and -- the one no other read can answer and the whole
    # reason the function exists -- whether the target user is a member of **another** tenant. The
    # ruling grants its owner SELECT on that table and nothing else there; it writes none of it.
    "m01_identity.issue_member_reset_token(uuid,text)": frozenset({"memberships"}),
    # README A56-A66 (ruling R21): oaf.tenant_links is the authority copy of the parent link and
    # the lifecycle state, which step 1 verifies the caller against and step 4 keeps in step, and
    # oaf.lifecycle_ops is the verified row of step 3 that M1's and M3's ..._for definers read the
    # target tenant from. The reads and the writes are the same two tables for every one of these:
    # a definer that verified a caller against a row writes that row's own copy back.
    "m02_tenancy.create_personal_tenant(text,text,uuid,text)": frozenset(
        {"tenant_links", "lifecycle_ops"}
    ),
    "m02_tenancy.create_buyer_tenant(text,text)": frozenset({"tenant_links", "lifecycle_ops"}),
    # A signed-in person's own workspace: the same two rows A56 writes.
    "m02_tenancy.create_my_workspace(text,text)": frozenset({"tenant_links", "lifecycle_ops"}),
    # The three reading and suspending definers write no lifecycle row: oaf.lifecycle_ops carries
    # op IN ('create', 'delete', 'restore') and a suspension is none of those.
    "m02_tenancy.list_buyer_tenants(text,integer,text)": frozenset({"tenant_links"}),
    "m02_tenancy.get_buyer_tenant(uuid)": frozenset({"tenant_links"}),
    "m02_tenancy.set_buyer_suspended(uuid,boolean,text)": frozenset({"tenant_links"}),
    "m02_tenancy.set_workspace_suspended_as_operator(uuid,boolean,text)": frozenset(
        {"tenant_links"}
    ),
    "m02_tenancy.set_workspace_publisher_status(uuid,boolean)": frozenset({"tenant_links"}),
    # README A141 (ruled 2026-11-03, oaf-api#131): the caller's own memberships, read from
    # oaf.memberships by the subject, and each sign-up's pending key from oaf.lifecycle_ops, which
    # is what makes a workspace answer ``setting_up``. It writes nothing.
    "m02_tenancy.my_workspaces(uuid,integer)": frozenset({"memberships", "lifecycle_ops"}),
    # The operator's workspace directory: each workspace's member count and owner ids.
    "m02_tenancy.operator_workspace_directory(uuid,integer,text,uuid[])": frozenset(
        {"memberships"}
    ),
    # README A61-A63 (ruling R21; oaf-api#124): the deletion and restore definers verify and keep
    # the same authority row in step and write a delete or restore lifecycle row. The two a tenant
    # runs on itself also read oaf.memberships, because only an owner's session is admitted (C61).
    "m02_tenancy.delete_buyer_tenant(uuid)": frozenset({"tenant_links", "lifecycle_ops"}),
    "m02_tenancy.delete_current_tenant(text)": frozenset(
        {"tenant_links", "lifecycle_ops", "memberships"}
    ),
    "m02_tenancy.restore_current_tenant()": frozenset(
        {"tenant_links", "lifecycle_ops", "memberships"}
    ),
    # README A67-A70 (ruling R21; oaf-api#126): the support-grant definers verify the caller
    # against the buyer's parent link or the grant's authority copy, keep oaf.support_grant_links
    # in step with the grant row, and (A69) read oaf.memberships for the buyer admin's decision
    # (M01 section 1). A70's installation form reads the installation's publisher.
    "m02_tenancy.request_support_grant(uuid,text[],interval,text)": frozenset(
        {"tenant_links", "support_grant_links"}
    ),
    "m02_tenancy.list_requested_support_grants(integer,text)": frozenset(),
    "m02_tenancy.set_support_grant_state(uuid,text)": frozenset(
        {"tenant_links", "support_grant_links", "memberships"}
    ),
    "m02_tenancy.record_delegation(uuid,uuid,uuid,text[],timestamp with time zone)": frozenset(
        {"support_grant_links", "installations"}
    ),
    # oaf-api#138: A70 replaced to record its credential reads the same two rows; the buyer of
    # the publisher's own installation or live grant reads the same two; the buyer's parent's name
    # reads the buyer's parent link.
    "m02_tenancy.record_delegation(uuid,uuid,uuid,text[],text)": frozenset(
        {"support_grant_links", "installations"}
    ),
    "m02_tenancy.delegation_buyer(uuid,uuid)": frozenset({"support_grant_links", "installations"}),
    "m02_tenancy.parent_workspace_name()": frozenset({"tenant_links"}),
    # The buyer a tenancy.buyer.restored event names, checked against the caller's own child link.
    "m02_tenancy.restored_buyer(uuid)": frozenset({"tenant_links"}),
    # oaf-orchestrator 0003c: A85 applies a suspension only while the tenant's authority state is
    # still ``suspended`` (column SELECT granted by m02_tenancy/0022).
    "m09_orchestrator.on_tenant_lifecycle(uuid)": frozenset({"tenant_links"}),
    # oaf-orchestrator 0003d (oaf-orchestrator#3): A15 applies a deadline only for a tenant whose
    # authority state is ``active`` (the column SELECT m02_tenancy/0022 granted A85's owner, which
    # is A15's owner too), so a deadline never resumes a suspended tenant's waiting run.
    "oaf.enqueue_due_waits()": frozenset({"tenant_links"}),
    # oaf-runner 0003_boxes: A86, the same check (column SELECT granted by m02_tenancy/0023).
    "m10_runner.on_tenant_lifecycle(uuid)": frozenset({"tenant_links"}),
    # oaf-triggers 0005 (oaf-triggers#2): A89, the same check (column SELECT granted by
    # m02_tenancy/0029).
    "m11_triggers.on_tenant_lifecycle(uuid)": frozenset({"tenant_links"}),
    # oaf-triggers 0006 (oaf-triggers#3): a watcher item's firing is recorded only while its
    # tenant's authority state is ``active``, read as A80 reads it for a webhook (the column
    # SELECT m02_tenancy/0029 granted M11's definer owner).
    "m11_triggers.record_watcher_firing(uuid,text,jsonb)": frozenset({"tenant_links"}),
}

# Pinned module definers and the functions of **another** module their contract has them call, as
# ``schema.name``. Only the lifecycle read path (README *Event consumers*, step 3; R38).
PINNED_MODULE_CALLS: dict[str, frozenset[str]] = {
    # oaf-orchestrator 0003c (oaf-orchestrator#1 part 3): A85 reads the tenant and type of M2's
    # outbox row through A78, which m02_tenancy/0022 grants its owner.
    "m09_orchestrator.on_tenant_lifecycle(uuid)": frozenset(
        {"m02_tenancy.tenant_lifecycle_event(uuid)"}
    ),
    # oaf-runner 0003_boxes (oaf-runner#3): A86, the same read; m02_tenancy/0023 grants its owner.
    "m10_runner.on_tenant_lifecycle(uuid)": frozenset({"m02_tenancy.tenant_lifecycle_event(uuid)"}),
    # oaf-triggers 0005 (oaf-triggers#2): A89, the same read; m02_tenancy/0030 grants its owner.
    "m11_triggers.on_tenant_lifecycle(uuid)": frozenset(
        {"m02_tenancy.tenant_lifecycle_event(uuid)"}
    ),
}

# Every overload in the database of each function ``PINNED_MODULE_CALLS`` names, by ``schema.name``.
_OVERLOADS = """
SELECT n.nspname || '.' || p.proname AS name,
       n.nspname || '.' || p.proname || '(' || replace(oidvectortypes(p.proargtypes), ', ', ',')
         || ')' AS sig
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE n.nspname || '.' || p.proname = ANY(CAST(:names AS text[]))
"""

# Written without "(?:" in SQL: a colon followed by a word is a bind parameter to SQLAlchemy.
_MODULE = r"(oaf|m[0-9]{2}_[a-z0-9_]+)"

# The schema of a dependent object, for every catalog that holds per-schema objects.
_DEPENDENT_SCHEMA = """CASE d.classid
  WHEN 'pg_class'::regclass THEN (SELECT relnamespace FROM pg_class WHERE oid = d.objid)
  WHEN 'pg_proc'::regclass THEN (SELECT pronamespace FROM pg_proc WHERE oid = d.objid)
  WHEN 'pg_type'::regclass THEN (SELECT typnamespace FROM pg_type WHERE oid = d.objid)
  WHEN 'pg_constraint'::regclass THEN (SELECT connamespace FROM pg_constraint WHERE oid = d.objid)
  WHEN 'pg_rewrite'::regclass THEN (SELECT c.relnamespace FROM pg_rewrite r
                                      JOIN pg_class c ON c.oid = r.ev_class WHERE r.oid = d.objid)
  WHEN 'pg_policy'::regclass THEN (SELECT c.relnamespace FROM pg_policy p
                                     JOIN pg_class c ON c.oid = p.polrelid WHERE p.oid = d.objid)
  WHEN 'pg_attrdef'::regclass THEN (SELECT c.relnamespace FROM pg_attrdef a
                                      JOIN pg_class c ON c.oid = a.adrelid WHERE a.oid = d.objid)
  WHEN 'pg_trigger'::regclass THEN (SELECT c.relnamespace FROM pg_trigger t
                                      JOIN pg_class c ON c.oid = t.tgrelid WHERE t.oid = d.objid)
END"""
_REFERENCED_SCHEMA = """CASE d.refclassid
  WHEN 'pg_class'::regclass THEN (SELECT relnamespace FROM pg_class WHERE oid = d.refobjid)
  WHEN 'pg_proc'::regclass THEN (SELECT pronamespace FROM pg_proc WHERE oid = d.refobjid)
  WHEN 'pg_type'::regclass THEN (SELECT typnamespace FROM pg_type WHERE oid = d.refobjid)
END"""

_EDGES = f"""
WITH d AS (
  SELECT d.classid, d.objid, d.refclassid, d.refobjid,
         {_DEPENDENT_SCHEMA} AS dep_ns, {_REFERENCED_SCHEMA} AS ref_ns
    FROM pg_depend d
   WHERE d.deptype IN ('n', 'a')
)
SELECT pg_describe_object(d.classid, d.objid, 0) AS dependent, dn.nspname AS dep_schema,
       d.classid = 'pg_proc'::regclass AS dep_is_function,
       pg_describe_object(d.refclassid, d.refobjid, 0) AS referenced, rn.nspname AS ref_schema,
       d.refclassid = 'pg_proc'::regclass AS ref_is_function
  FROM d
  JOIN pg_namespace dn ON dn.oid = d.dep_ns
  JOIN pg_namespace rn ON rn.oid = d.ref_ns
 WHERE dn.nspname <> rn.nspname
   AND dn.nspname ~ '^{_MODULE}$' AND rn.nspname ~ '^{_MODULE}$'
 ORDER BY 1, 4
"""

_FUNCTIONS = f"""
SELECT p.oid::regprocedure::text AS sig, n.nspname AS schema, p.prosrc AS body,
       n.nspname || '.' || p.proname || '(' || replace(oidvectortypes(p.proargtypes), ', ', ',')
         || ')' AS pin_sig
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
  JOIN pg_language l ON l.oid = p.prolang
 WHERE n.nspname ~ '^{_MODULE}$' AND n.nspname <> 'oaf' AND l.lanname IN ('plpgsql', 'sql')
 ORDER BY 1
"""

_QUALIFIED = re.compile(
    r'(?<![\w$"])"?(oaf|m[0-9]{2}_[a-z0-9_]+)"?\s*\.\s*"?([a-z_][a-z0-9_$]*)', re.I
)
_LINE_COMMENT = re.compile(r"--[^\r\n]*")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)


def _allowed(
    dep_schema: str, dep_is_function: bool, ref_schema: str, ref_is_function: bool
) -> bool:
    return (ref_schema == "oaf" and ref_is_function) or (dep_schema == "oaf" and dep_is_function)


def check_module_edges(conn: Connection) -> list[str]:
    """One finding per dependency that crosses from one module schema into another."""
    out: list[str] = []
    for r in conn.execute(text(_EDGES)).all():
        if not _allowed(r.dep_schema, r.dep_is_function, r.ref_schema, r.ref_is_function):
            out.append(f"module edge: {r.dependent} ({r.dep_schema}) -> {r.referenced}")
    oaf_functions = {
        row[0]
        for row in conn.execute(
            text(
                "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'oaf'"
            )
        ).all()
    } | _allowlisted_oaf_definers()
    pinned = _pinned_signatures()
    callable_names = _callable_names(conn)
    for fn in conn.execute(text(_FUNCTIONS)).all():
        is_pinned = fn.pin_sig in pinned
        tables = PINNED_OAF_TABLES.get(fn.pin_sig, frozenset()) if is_pinned else frozenset()
        calls = (
            frozenset(
                name
                for name, sig in callable_names.items()
                if sig in PINNED_MODULE_CALLS.get(fn.pin_sig, frozenset())
            )
            if is_pinned
            else frozenset()
        )
        out.extend(_body_edges(fn.sig, fn.schema, fn.body, oaf_functions, tables, calls))
    return out


def _callable_names(conn: Connection) -> dict[str, str]:
    """``schema.name`` -> signature, for each allowed call whose name has exactly that one
    overload in the database. A name with another overload beside it, or none, is left out, so a
    call to it stays an edge."""
    wanted = {sig for sigs in PINNED_MODULE_CALLS.values() for sig in sigs}
    names = sorted({sig.partition("(")[0] for sig in wanted})
    overloads: dict[str, set[str]] = {}
    for row in conn.execute(text(_OVERLOADS), {"names": names}).all():
        overloads.setdefault(row.name, set()).add(row.sig)
    return {
        name: next(iter(sigs))
        for name, sigs in overloads.items()
        if len(sigs) == 1 and next(iter(sigs)) in wanted
    }


def _allowlisted_oaf_definers() -> set[str]:
    """The names of the ``oaf`` definers the manifest pins (list A), created yet or not."""
    from oaf_api.db.guard.manifest import MANIFEST

    return {
        pin.signature.partition("(")[0].removeprefix("oaf.")
        for pin in MANIFEST.definers
        if pin.signature.startswith("oaf.")
    }


def _pinned_signatures() -> set[str]:
    from oaf_api.db.guard.manifest import MANIFEST

    return {pin.signature for pin in MANIFEST.definers}


def _body_edges(
    sig: str,
    schema: str,
    body: Any,
    oaf_functions: set[str],
    oaf_tables: frozenset[str] = frozenset(),
    module_calls: frozenset[str] = frozenset(),
) -> list[str]:
    source = _BLOCK_COMMENT.sub(" ", _LINE_COMMENT.sub(" ", str(body)))
    out: list[str] = []
    for qualifier, name in sorted({(q.lower(), n.lower()) for q, n in _QUALIFIED.findall(source)}):
        if qualifier == schema:
            continue
        if qualifier == "oaf" and (name in oaf_functions or name in oaf_tables):
            continue
        if f"{qualifier}.{name}" in module_calls and _only_called(source, qualifier, name):
            continue
        out.append(f"module edge: function {sig} ({schema}) -> {qualifier}.{name} in its body")
    return out


def _only_called(source: str, qualifier: str, name: str) -> bool:
    """Whether every occurrence of ``qualifier.name`` in ``source`` is a call (followed by ``(``):
    a table or view read under the same name is not the call the allowance is for."""
    found = re.findall(
        rf"\b{re.escape(qualifier)}\s*\.\s*{re.escape(name)}\b(\s*\()?", source, re.IGNORECASE
    )
    return bool(found) and all(paren for paren in found)
