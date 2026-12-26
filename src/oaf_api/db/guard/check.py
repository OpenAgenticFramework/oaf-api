# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0014's product guard: the live catalog against the manifest.

``check(conn, manifest, phase=...)`` returns one line per finding and an empty list when the
database is exactly what the manifest allows. It reads the catalog only; every expected value comes
from the manifest or from the reviewed migration text. It runs:

* in CI (job ``guard``), and
* in the migrate step after every module's upgrade, under the migrate lock (ADR 0010 point 6),
  where any finding makes ``oaf-migrate`` exit non-zero (``migrate_hook``).
"""

import logging
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cache
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    EXTERNAL_MODULES,
    MAINT,
    MANIFEST,
    REQUIRED_MIGRATIONS,
    DefinerPin,
    Manifest,
    TablePin,
    TriggerPin,
)
from oaf_api.db.guard.migration_text import (
    ancestors,
    body_digest,
    expected_functions,
    module_scripts,
)

logger = logging.getLogger(__name__)

SYSTEM_SCHEMAS = "('pg_catalog', 'information_schema')"
_NOT_SYSTEM = f"n.nspname NOT IN {SYSTEM_SCHEMAS} AND n.nspname NOT LIKE 'pg\\_toast%'"
_ROSTER_PREFIX = re.compile(r"oaf_|m\d{2}_")
_TABLE_PRIVILEGES = "SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER"
_COLUMN_PRIVILEGES = "SELECT,INSERT,UPDATE,REFERENCES"


class GuardError(Exception):
    """The guard could not run; never a finding, never a pass."""


class GuardFailed(Exception):
    """The guard ran and found something; the message lists every finding."""


def _rows(conn: Connection, sql: str, params: dict[str, Any] | None = None) -> list[Any]:
    return list(conn.execute(text(sql), params or {}).all())


@dataclass(frozen=True)
class _Delivery:
    """Which migrations this database has applied, per ``<module>/<revision>``."""

    applied: dict[str, set[str] | None]  # module -> applied revisions; None: not shipped
    findings: list[str]

    def done(self, migration: str | None) -> bool:
        if migration is None:
            return True
        module, _, revision = migration.partition("/")
        revisions = self.applied.get(module)
        return revisions is not None and revision in revisions


def _delivery(conn: Connection, migrations: Iterable[str | None]) -> _Delivery:
    applied: dict[str, set[str] | None] = {}
    findings: list[str] = []
    modules = {m.partition("/")[0] for m in migrations if m is not None} | set(REQUIRED_MIGRATIONS)
    for module in sorted(modules):
        scripts = module_scripts(module)
        table = conn.execute(
            text("SELECT to_regclass(:t)::text"), {"t": f"{module}.alembic_version"}
        ).scalar_one()
        heads = (
            [] if table is None else [r[0] for r in _rows(conn, f"SELECT version_num FROM {table}")]
        )
        if table is not None and not heads and module in EXTERNAL_MODULES:
            # The version table exists and records nothing: objects may be installed with nothing
            # saying which revision made them. Distinguished from a module that is simply absent,
            # where there is no table and every pin of it is legitimately not due.
            #
            # **External modules only**, which is where the need was measured: their empty table
            # was indistinguishable from their module being absent. I widened it to every module
            # and could not name a state that justified it for ours -- while
            # ``alembic downgrade base`` leaves one of our tables present and empty with the
            # objects gone, which this would refuse. A widening nobody can name a case for is a
            # false finding waiting for the first person to run a downgrade, and a false finding
            # here stops a migrate run.
            findings.append(
                f"module {module}: has a version table recording no revision, so nothing says "
                "which of its revisions this database is at"
            )
        if scripts is None:
            applied[module] = None
            if heads and module in EXTERNAL_MODULES:
                # External, and no published chain carried for it: oaf-api#192 made the artefact
                # the way their chain is known, so its absence is the finding rather than a
                # silent fallback to "whatever the head says".
                findings.append(
                    f"module {module}: at {heads}, and this release carries no published chain "
                    "for it; generate one with scripts/gen_external_chain.py"
                )
            elif heads:
                findings.append(f"module {module}: migrated to {heads} but not shipped here")
            continue
        # One path for every module, ours and theirs: ancestry, from the package we ship or from
        # the chain they publish. The special case that took set(heads) for an external module --
        # and so made every pin of theirs undelivered the moment they shipped anything new -- is
        # what oaf-api#192 removed.
        done = ancestors(scripts, heads)
        if done is None:
            if module in EXTERNAL_MODULES:
                findings.append(
                    f"module {module}: at {heads}, which the published chain this release carries "
                    f"does not describe (it describes {sorted(scripts.revisions)}) -- the artefact "
                    "is stale, not the grants; regenerate it with scripts/gen_external_chain.py"
                )
            else:
                findings.append(f"module {module}: at {heads}, which this release does not ship")
            done = set()
        required = REQUIRED_MIGRATIONS.get(module)
        if required is not None and required not in done:
            # The guard runs after this module's upgrade, so its delivery state must be there:
            # missing state is a finding, never "not yet applied", and its pins stay required.
            state = "no version table" if table is None else f"at {heads}"
            findings.append(f"module {module}: {state}; required revision {required} not applied")
            done |= ancestors(scripts, [required]) or {required}
        applied[module] = done
    return _Delivery(applied, findings)


def _unlanded(
    manifest: Manifest, delivery: _Delivery, pin_phase: int, migration: str | None
) -> str | None:
    """The landing revision a pin is waiting for, or ``None`` when the landing rule does not hold
    it back (rules.md 15; oaf-api#25).

    A pin of phase N whose module has a landing revision for N (``Manifest.phase_heads``) is held
    back until that module's own version table has reached it: before, the pin is owed by nothing
    and its object must be absent. Phase 1 has no landing revisions, and a pin with no migration (a
    fixture) belongs to no module, so neither is ever held back here.
    """
    if migration is None:
        return None
    module = migration.partition("/")[0]
    head = manifest.phase_heads.get(module, {}).get(pin_phase)
    if head is None:
        return None
    landing = f"{module}/{head}"
    return None if delivery.done(landing) else landing


def module_landed(
    module: str, phase: int, heads: Sequence[str], manifest: Manifest = MANIFEST
) -> bool:
    """Whether ``module``, whose version table records ``heads``, has landed at ``phase``.

    The same answer ``check`` acts on, for a caller outside the guard that has read the version
    table itself (the grace-end purge, which runs on an async engine). A module with no landing
    revision for ``phase`` counts as landed: phase 1, and any module the phase does not touch.
    """
    head = manifest.phase_heads.get(module, {}).get(phase)
    if head is None:
        return True
    scripts = module_scripts(module)
    if scripts is None or not heads:
        return False
    return head in (ancestors(scripts, list(heads)) or set())


def _landing_migrations(manifest: Manifest) -> list[str | None]:
    """Every landing revision, so ``_delivery`` reads those modules' version tables too."""
    return [
        f"{m}/{rev}" for m, by_phase in manifest.phase_heads.items() for rev in by_phase.values()
    ]


# ---------------------------------------------------------------------------------------- roles


def _check_roles(conn: Connection, manifest: Manifest, phase: int) -> list[str]:
    out: list[str] = []
    pins = {p.name: p for p in manifest.roles}
    roles = {
        r.rolname: r
        for r in _rows(
            conn,
            "SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, "
            "rolreplication FROM pg_roles",
        )
    }
    # Per member and role: whether any grant lets the member use the role (SET or INHERIT), and
    # whether it only holds ADMIN OPTION (it may grant the role, itself included, but not use it).
    usable: dict[str, dict[str, bool]] = {}
    admin_only: dict[str, set[str]] = {}
    for member, granted, admin, set_option, inherit in _rows(
        conn,
        "SELECT m.rolname, g.rolname, bool_or(a.admin_option), bool_or(a.set_option), "
        "bool_or(a.inherit_option) FROM pg_auth_members a "
        "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid GROUP BY 1, 2",
    ):
        if set_option or inherit:
            usable.setdefault(member, {})[granted] = inherit
        elif admin:
            admin_only.setdefault(member, set()).add(granted)
    # The cluster's administrators (the superuser, or a managed provider's CREATEROLE admin, which
    # Postgres 16 makes an ADMIN OPTION member of every role it creates) are outside the roster;
    # an ADMIN OPTION grant is all they may keep.
    admins = {n for n, r in roles.items() if n not in pins and (r.rolsuper or r.rolcreaterole)}

    # A membership is pinned at the phase its granted role arrives in: ``oaf_maint`` is a member
    # of every owner role, and a later phase's owner role does not exist yet.
    phases = {p.name: p.phase for p in manifest.roles}
    for pin in manifest.roles:
        got = roles.get(pin.name)
        if pin.phase > phase:
            if got is not None:
                out.append(f"role {pin.name}: a phase {pin.phase} role is present at phase {phase}")
            continue
        if got is None:
            out.append(f"role {pin.name}: missing")
            continue
        want = (pin.login, pin.superuser, pin.createdb, pin.createrole, pin.bypassrls)
        have = (got.rolcanlogin, got.rolsuper, got.rolcreatedb, got.rolcreaterole, got.rolbypassrls)
        names = ("login", "superuser", "createdb", "createrole", "bypassrls")
        for name, w, h in zip(names, want, have, strict=True):
            if w != h:
                out.append(f"role {pin.name}: {name}={h} (pinned {w})")
        if got.rolreplication != pin.replication:
            out.append(
                f"role {pin.name}: replication={got.rolreplication} (pinned {pin.replication})"
            )
        member_of = usable.get(pin.name, {})
        pinned = {g for g in pin.member_of if phases.get(g, 1) <= phase}
        if set(member_of) != pinned:
            out.append(f"role {pin.name}: member of {sorted(member_of)} (pinned {sorted(pinned)})")
        for granted, inherit in sorted(member_of.items()):
            if granted in pinned and inherit != pin.inherit:
                out.append(f"role {pin.name}: inherits {granted}={inherit} (pinned {pin.inherit})")
        admin_of = admin_only.get(pin.name, set())
        # Per phase, as ``member_of`` is: a later phase's owner role does not exist yet, so no
        # grant on it can be owed (oaf-api#25 added the phase 2 owners to ``oaf_owner``'s list).
        pinned_admin = {g for g in pin.admin_of if phases.get(g, 1) <= phase}
        if admin_of != pinned_admin:
            out.append(
                f"role {pin.name}: admin option on {sorted(admin_of)} "
                f"(pinned {sorted(pinned_admin)})"
            )
    for member, granted_roles in sorted(usable.items()):
        if member in pins:
            continue
        for granted in sorted(set(granted_roles) & set(pins)):
            who = "administrator" if member in admins else "member"
            out.append(f"role {granted}: unexpected {who} {member} (can use the role)")
    for member, granted_set in sorted(admin_only.items()):
        if member in pins or member in admins:
            continue
        for granted in sorted(granted_set & set(pins)):
            out.append(f"role {granted}: unexpected member {member} (admin option)")
    for name in sorted(roles):
        if name not in pins and name not in admins and _ROSTER_PREFIX.match(name):
            out.append(f"role {name}: not in the manifest")
    for role in sorted(manifest.application_roles):
        owned = _rows(
            conn,
            "SELECT 'relation ' || c.oid::regclass::text FROM pg_class c "
            "WHERE c.relowner = (SELECT oid FROM pg_roles WHERE rolname = :r) "
            "UNION ALL SELECT 'function ' || p.oid::regprocedure::text FROM pg_proc p "
            "WHERE p.proowner = (SELECT oid FROM pg_roles WHERE rolname = :r) "
            "UNION ALL SELECT 'schema ' || nspname FROM pg_namespace "
            "WHERE nspowner = (SELECT oid FROM pg_roles WHERE rolname = :r) "
            "UNION ALL SELECT 'database ' || datname FROM pg_database "
            "WHERE datname = current_database() "
            "AND datdba = (SELECT oid FROM pg_roles WHERE rolname = :r)",
            {"r": role},
        )
        for (what,) in owned:
            out.append(f"role {role}: application role owns {what}")
    return out


def _extension_member(catalog: str, oid: str) -> str:
    """SQL: whether the object ``oid`` of ``catalog`` belongs to one of ``REQUIRED_EXTENSIONS``.

    Those alone: an object of any other extension is somebody else's, and owner-checked."""
    names = ", ".join(f"'{e}'" for e in REQUIRED_EXTENSIONS)
    return (
        "EXISTS (SELECT 1 FROM pg_depend x JOIN pg_extension e ON e.oid = x.refobjid "
        f"WHERE x.classid = '{catalog}'::regclass AND x.objid = {oid} AND x.deptype = 'e' "
        f"AND x.refclassid = 'pg_extension'::regclass AND e.extname IN ({names}))"
    )


def _check_owners_reachable_by_maint(conn: Connection) -> list[str]:
    """Every role that owns a schema, relation, function or type, and that ``oaf_maint`` cannot
    both ``SET ROLE`` to and inherit: a restore could not recreate those objects as their owner.

    ADR 0010 point 7a (ruled on oaf-api#134). Read from the live catalogue, not from the manifest,
    so an owner nobody pinned is caught as well as a pinned one whose membership went missing --
    the second is also a role finding, the first is only this. INHERIT as well as SET because
    ``pg_restore`` replays each object's ACL as the connected role, and a grantor that only holds
    SET makes every one of those a silent no-op (measured; see ``OBJECT_OWNER_ROLES``).

    An absent ``oaf_maint`` is the role check's finding, not this one's.
    """
    if not conn.execute(
        text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :m)"), {"m": MAINT}
    ).scalar_one():
        return []
    # `pg_temp_N` namespaces, and the temporary objects in them, are made by the server for a
    # session, owned by whoever it chooses, and never restored. Every `pg_` name is reserved to
    # the system, so the whole prefix is left out.
    where = f"{_NOT_SYSTEM} AND n.nspname NOT LIKE 'pg\\_%'"
    # A required extension's own objects (pgvector's types and functions, oaf-api#45) belong to
    # whoever created the extension -- the bootstrap administrator -- and a restore recreates them
    # with ``CREATE EXTENSION``, never one by one as their owner, so they are not this check's. Any
    # other extension's are. A type's implicit array type is not itself a member: it depends on its
    # element type, which is.
    rows = _rows(
        conn,
        "SELECT pg_get_userbyid(o.owner), count(*) FROM ("
        f"  SELECT n.nspowner AS owner FROM pg_namespace n WHERE {where}"
        "  UNION ALL SELECT c.relowner FROM pg_class c"
        f"  JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {where}"
        f"  AND NOT {_extension_member('pg_class', 'c.oid')}"
        "  UNION ALL SELECT p.proowner FROM pg_proc p"
        f"  JOIN pg_namespace n ON n.oid = p.pronamespace WHERE {where}"
        f"  AND NOT {_extension_member('pg_proc', 'p.oid')}"
        "  UNION ALL SELECT t.typowner FROM pg_type t"
        f"  JOIN pg_namespace n ON n.oid = t.typnamespace WHERE {where}"
        f"  AND NOT {_extension_member('pg_type', 't.oid')}"
        f"  AND NOT (t.typelem <> 0 AND {_extension_member('pg_type', 't.typelem')})"
        ") o WHERE o.owner <> (SELECT oid FROM pg_roles WHERE rolname = :m)"
        " AND NOT (pg_has_role(:m, o.owner, 'SET') AND pg_has_role(:m, o.owner, 'USAGE'))"
        " GROUP BY 1 ORDER BY 1",
        {"m": MAINT},
    )
    return [
        f"role {owner}: owns {count} object(s) and {MAINT} cannot SET ROLE to it and inherit it, "
        "so a restore cannot recreate them with their owner (ADR 0010 point 7a)"
        for owner, count in rows
    ]


# ------------------------------------------------------------------------------------- database


#: The extensions bootstrap creates as the administrator, which no migration may (phase 3 plan Gaps
#: 14): pgvector, for M6's ``knowledge_chunks.embedding`` (oaf-api#45).
REQUIRED_EXTENSIONS = ("vector",)


def _check_database(conn: Connection, manifest: Manifest) -> list[str]:
    out: list[str] = []
    for extension in REQUIRED_EXTENSIONS:
        if not conn.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = :e)"), {"e": extension}
        ).scalar_one():
            out.append(
                f"database: extension {extension} missing (bootstrap creates it as the "
                "administrator; the migrate login cannot)"
            )
    for priv in ("CONNECT", "TEMP", "CREATE"):
        if conn.execute(
            text("SELECT has_database_privilege('public', current_database(), :p)"), {"p": priv}
        ).scalar_one():
            out.append(f"database: PUBLIC holds {priv}")
    for role in sorted(manifest.application_roles):
        if not conn.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :r)"), {"r": role}
        ).scalar_one():
            continue  # reported by the role check
        for priv in ("TEMP", "CREATE"):
            if conn.execute(
                text("SELECT has_database_privilege(:r, current_database(), :p)"),
                {"r": role, "p": priv},
            ).scalar_one():
                out.append(f"database: application role {role} holds {priv}")
        for (schema,) in _rows(
            conn,
            f"SELECT n.nspname FROM pg_namespace n WHERE {_NOT_SYSTEM} "
            "AND has_schema_privilege(:r, n.oid, 'CREATE') ORDER BY 1",
            {"r": role},
        ):
            out.append(f"schema {schema}: application role {role} holds CREATE")
    # A tenant or credential setting baked into a role or database default is session scope:
    # the scope must be per transaction (ADR 0014 rule 2, the spike's nc-session-set).
    for who, setting in _rows(
        conn,
        "SELECT coalesce((SELECT rolname FROM pg_roles WHERE oid = s.setrole), 'every role'), "
        "c FROM pg_db_role_setting s, unnest(s.setconfig) c "
        "WHERE s.setdatabase IN (0, (SELECT oid FROM pg_database "
        "WHERE datname = current_database())) AND c ILIKE 'app.%' ORDER BY 1, 2",
    ):
        out.append(
            f"setting {setting.partition('=')[0]}: a default for {who} (scope is per transaction)"
        )
    return out


# ------------------------------------------------------------------------------------ relations


def _check_relations(
    conn: Connection, manifest: Manifest, delivery: _Delivery, phase: int
) -> list[str]:
    out: list[str] = []
    # Why each pin that is not due is not, so a present table says which gate it jumped: a later
    # phase, a module not landed at the table's phase (rules.md 15), or its own migration.
    pending: dict[str, str] = {}
    for n, p in manifest.tables.items():
        landing = _unlanded(manifest, delivery, p.phase, p.migration)
        if p.phase > phase:
            pending[n] = f"a phase {p.phase} table is present at phase {phase}"
        elif landing is not None:
            pending[n] = (
                f"a phase {p.phase} table is present before its module has landed at phase "
                f"{p.phase} ({landing} has not run)"
            )
        elif not delivery.done(p.migration):
            pending[n] = "present before its migration has run"
    due: dict[str, TablePin] = {n: p for n, p in manifest.tables.items() if n not in pending}
    roles = sorted(manifest.application_roles)
    rels = _rows(
        conn,
        "SELECT n.nspname || '.' || c.relname AS name, c.oid, c.relkind, c.relrowsecurity, "
        "c.relforcerowsecurity, coalesce(c.reloptions, '{}') AS opts, "
        "EXISTS (SELECT 1 FROM unnest(CAST(:roles AS text[])) r "
        "        WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) "
        f"        AND (has_table_privilege(r, c.oid, '{_TABLE_PRIVILEGES}') "
        f"        OR has_any_column_privilege(r, c.oid, '{_COLUMN_PRIVILEGES}'))) AS reachable, "
        "(SELECT pn.nspname || '.' || pc.relname FROM pg_inherits i "
        " JOIN pg_class pc ON pc.oid = i.inhparent "
        " JOIN pg_namespace pn ON pn.oid = pc.relnamespace "
        " WHERE i.inhrelid = c.oid LIMIT 1) AS parent "
        f"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        f"WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND {_NOT_SYSTEM} ORDER BY 1",
        {"roles": roles},
    )
    seen: set[str] = set()
    for r in rels:
        seen.add(r.name)
        if r.name in pending:
            out.append(f"{r.name}: {pending[r.name]}")
            continue
        if r.parent is not None and r.parent in due and r.name not in due:
            out.append(f"{r.name}: partition of {r.parent} not in the manifest")
        if r.name in manifest.global_tables and r.relkind in ("r", "p"):
            continue
        if r.reachable and r.name not in due and _admitted(manifest, delivery, r.name):
            # An installation table reached only by the roles it admits is not a reachable table
            # in this check's sense; any other application role on it still is.
            others = sorted(manifest.application_roles - _admitted(manifest, delivery, r.name))
            if not conn.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM unnest(CAST(:roles AS text[])) r "
                    "WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) "
                    f"AND (has_table_privilege(r, CAST(:n AS regclass), '{_TABLE_PRIVILEGES}') "
                    "OR has_any_column_privilege(r, CAST(:n AS regclass), "
                    f"'{_COLUMN_PRIVILEGES}')))"
                ),
                {"roles": others, "n": r.name},
            ).scalar_one():
                continue
        if not (r.reachable or r.name in due):
            continue
        if r.relkind == "v":
            if not any(
                o.lower() in ("security_invoker=true", "security_invoker=on", "security_invoker=1")
                for o in r.opts
            ):
                out.append(f"{r.name}: reachable view without security_invoker")
            continue
        if r.relkind in ("m", "f"):
            kind = "materialized view" if r.relkind == "m" else "foreign table"
            out.append(f"{r.name}: reachable {kind} (row-level security does not apply)")
            continue
        pin = due.get(r.name)
        if pin is None:
            out.append(f"{r.name}: reachable table not in the manifest")
            continue
        if not (r.relrowsecurity and r.relforcerowsecurity):
            out.append(
                f"{r.name}: row level security enabled={r.relrowsecurity} "
                f"forced={r.relforcerowsecurity} (both required)"
            )
        policies = _rows(
            conn,
            "SELECT polname, polpermissive, polcmd, polroles::oid[]::text AS roles, "
            "pg_get_expr(polqual, polrelid) AS qual, "
            "pg_get_expr(polwithcheck, polrelid) AS wcheck FROM pg_policy WHERE polrelid = :o "
            "ORDER BY polname",
            {"o": r.oid},
        )
        # name -> (polcmd, USING, WITH CHECK). The wall is ``FOR ALL`` in both directions; a read
        # policy is ``FOR SELECT``, which Postgres gives no WITH CHECK at all -- so it cannot
        # widen a write, and ``None`` here is pinning that rather than skipping it (oaf-api#235).
        owed = pin.policy_due(delivery.done)
        expected: dict[str, tuple[str, str, str | None]] = {pin.policy_name: ("*", owed, owed)}
        read_owed = pin.read_policy_due(delivery.done)
        if read_owed is not None:
            expected[pin.read_policy_name] = ("r", read_owed, None)
        # An ``UPDATE`` policy, where a table carries one (oaf-api#404): its own USING and WITH
        # CHECK, owed from ``update_policy_by`` on and refused before.
        update_owed = pin.update_policy_due(delivery.done)
        if update_owed is not None:
            expected[pin.update_policy_name] = ("w", *update_owed)
        if sorted(p.polname for p in policies) != sorted(expected):
            out.append(
                f"{r.name}: {len(policies)} policies {[p.polname for p in policies]} "
                f"(pinned {sorted(expected)})"
            )
        for p in policies:
            want = expected.get(p.polname)
            if want is None:
                # Said again per policy, so the name of an extra one is in a finding of its own
                # and not only inside the list above.
                out.append(f"{r.name}.{p.polname}: policy not in the manifest")
                continue
            cmd, qual, wcheck = want
            if not (
                p.polpermissive
                and p.polcmd == cmd
                and p.roles == "{0}"
                and p.qual == qual
                and p.wcheck == wcheck
            ):
                out.append(
                    f"{r.name}.{p.polname}: permissive={p.polpermissive} cmd={p.polcmd} "
                    f"roles={p.roles} using={p.qual!r} check={p.wcheck!r} "
                    f"(pinned cmd={cmd!r} using={qual!r} check={wcheck!r})"
                )
    for name in sorted(set(due) - seen):
        out.append(f"{name}: in the manifest but missing")
    return out


# ------------------------------------------------------------------------------------- definers


def _check_definers(
    conn: Connection, manifest: Manifest, phase: int, delivery: _Delivery
) -> list[str]:
    out: list[str] = []
    pins: dict[str, DefinerPin] = {}
    for pin in manifest.definers:
        if pin.signature in pins:
            out.append(f"definer {pin.signature}: pinned twice in the manifest")
        pins[pin.signature] = pin
    got = {
        r.sig: r
        for r in _rows(
            conn,
            "SELECT p.oid::regprocedure::text AS sig, pg_get_userbyid(p.proowner) AS owner, "
            "coalesce(p.proconfig, '{}') AS config, p.provolatile AS volatility, "
            "p.prosrc AS body, l.lanname AS language, "
            "pg_get_function_result(p.oid) AS result, "
            "CASE WHEN p.proacl IS NULL THEN ARRAY['PUBLIC'] ELSE ARRAY("
            "  SELECT DISTINCT CASE WHEN a.grantee = 0 THEN 'PUBLIC' "
            "                       ELSE pg_get_userbyid(a.grantee) END "
            "  FROM aclexplode(p.proacl) a "
            "  WHERE a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner) END AS grantees "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "JOIN pg_language l ON l.oid = p.prolang "
            f"WHERE p.prosecdef AND {_NOT_SYSTEM}",
        )
    }
    reachable: dict[str, list[str]] = {}
    for sig, role in _rows(
        conn,
        "SELECT p.oid::regprocedure::text, r FROM pg_proc p "
        "JOIN pg_namespace n ON n.oid = p.pronamespace, unnest(CAST(:roles AS text[])) r "
        f"WHERE p.prosecdef AND {_NOT_SYSTEM} "
        "AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) "
        "AND has_function_privilege(r, p.oid, 'EXECUTE') ORDER BY 1, 2",
        {"roles": sorted(manifest.application_roles)},
    ):
        reachable.setdefault(sig, []).append(role)

    for sig, fn in sorted(got.items()):
        found = pins.get(sig)
        if found is not None and found.dropped_by is not None and delivery.done(found.dropped_by):
            # Replaced under another signature and dropped by that revision: owed no longer.
            out.append(f"definer {sig}: present after {found.dropped_by} dropped it")
            continue
        for role in reachable.get(sig, []):
            # Against what is owed so far, as the exact comparison below is: a later revision's
            # grantee reaching the function before that revision has run is not allowlisted yet.
            if found is None or role not in found.grantees_due(delivery.done):
                out.append(f"definer {sig}: executable by {role} (not allowlisted)")
        if found is None:
            out.append(f"definer {sig}: not in the manifest (not in the reviewed migration text)")
            continue
        pin = found
        # Whenever the signature is present, due or not: a result widened to carry a tenant id or
        # a run's input is wrong at every phase (oaf-api#25). Exact either way; while a
        # replacement in place is pending, the exact shape the replaced revision wrote is owed
        # (``DefinerPin.results_earlier``, oaf-api#401).
        want_result = pin.result_due(delivery.done)
        if want_result is not None and fn.result != want_result:
            out.append(f"definer {sig}: returns {fn.result} (pinned {want_result})")
        if pin.phase > phase:
            out.append(f"definer {sig}: a phase {pin.phase} definer is present at phase {phase}")
            continue
        landing = _unlanded(manifest, delivery, pin.phase, pin.migration)
        if landing is not None:
            out.append(
                f"definer {sig}: a phase {pin.phase} definer is present before its module has "
                f"landed at phase {pin.phase} ({landing} has not run)"
            )
            continue
        # A function replaced in place is owed as the earlier revision wrote it until the
        # replacing one has run (``DefinerPin.replaces``); every check below reads that revision.
        owed = pin.due_migration(delivery.done)
        if not delivery.done(owed):
            out.append(f"definer {sig}: present before its migration {pin.migration} has run")
            continue
        want = expected_functions(owed)
        expected = None if want is None else want.get(sig)
        # An external module's expectation may be **unanchored** rather than missing: the body is
        # right there in ``fn.body``, read from pg_proc, but the published chain carries no
        # expectation for this signature, so there is nothing to compare it against. Everything
        # else below is checked from the live catalogue exactly as for our own definers, and the
        # skip is reported by ``unanchored_pins`` rather than being silent.
        #
        # **Why this does not name a cause.** An absent expectation is equally a pin for an object
        # that repository has not written yet, an artefact generated before they wrote it, and an
        # artefact that is simply incomplete. Nothing here can tell those apart -- this repository
        # does not hold their source -- so neither this comment nor the report claims to. An
        # earlier version of both said it meant the first, which is the most reassuring of the
        # three and the one a reader would act on by doing nothing.
        unanchored = expected is None and _is_external(pin.migration)
        if expected is None and not unanchored:
            out.append(f"definer {sig}: not defined as a definer by {owed}")
            continue
        if expected is not None and not expected.security_definer:
            out.append(f"definer {sig}: not defined as a definer by {owed}")
            continue
        if (
            expected is not None
            and expected.body is not None
            and fn.body != expected.body
            # The body the owed revision wrote as it shipped, when its text was edited after the
            # release (``DefinerPin.shipped_bodies``): exact, by digest, for that revision only.
            and body_digest(fn.body) not in pin.shipped_digests(owed)
        ):
            out.append(f"definer {sig}: body differs from the reviewed migration text")
        if expected is not None and expected.body_digest is not None:
            # An external module's expectation is a digest of its body, published in
            # its chain artefact (oaf-api#192). oaf-api holds none of their SQL and still refuses
            # a body they changed without regenerating.
            if body_digest(fn.body) != expected.body_digest:
                out.append(
                    f"definer {sig}: body does not match the digest published for "
                    f"{owed}. If that revision's own text changed, regenerate the chain "
                    "artefact; if a later revision of theirs replaced the body, the pin has to "
                    "name that revision instead, which regenerating alone will not do"
                )
        if fn.language != "plpgsql" or (expected is not None and expected.language != "plpgsql"):
            out.append(f"definer {sig}: language {fn.language} (plpgsql required)")
        if fn.owner != pin.owner:
            out.append(f"definer {sig}: owner {fn.owner} (pinned {pin.owner})")
        if list(fn.config) != [pin.proconfig] or (
            expected is not None and expected.proconfig != pin.proconfig
        ):
            out.append(f"definer {sig}: proconfig {list(fn.config)} (pinned {[pin.proconfig]})")
        if fn.volatility != pin.volatility or (
            expected is not None and expected.volatility != pin.volatility
        ):
            text = "unanchored" if expected is None else expected.volatility
            out.append(
                f"definer {sig}: volatility {fn.volatility} (pinned {pin.volatility}, "
                f"migration text {text})"
            )
        # Exact against what has been granted **so far**: a later revision's grantee is owed once
        # that revision has run, and is a finding if it is present before then.
        due = pin.grantees_due(delivery.done)
        if set(fn.grantees) != due:
            out.append(f"definer {sig}: executable by {sorted(fn.grantees)} (pinned {sorted(due)})")
    for sig, pin in sorted(pins.items()):
        dropped = pin.dropped_by is not None and delivery.done(pin.dropped_by)
        owed = pin.due_migration(delivery.done)
        if (
            sig not in got
            and pin.phase <= phase
            and delivery.done(owed)
            and not dropped
            and _unlanded(manifest, delivery, pin.phase, pin.migration) is None
        ):
            out.append(f"definer {sig}: missing (its migration {pin.migration} has run)")
    return out


# ------------------------------------------------------------------------------- schema usage


def _check_schema_usage(conn: Connection, manifest: Manifest, delivery: _Delivery) -> list[str]:
    """``USAGE`` on every schema, against the pins of the migrations that have run.

    Two directions, and the repository has paid for both:

    * a role holding ``USAGE`` that no pin names — a way into a schema nobody reviewed;
    * a pinned role **not** holding it once its migration has run. That is oaf-api#186:
      ``m03_vault.enqueue_event_job`` and ``m13_observability.enqueue_event_job`` held ``EXECUTE``
      on ``oaf.enqueue_event_job_row`` and could not enter schema ``oaf``, so both raised on every
      call for as long as they had existed. ``EXECUTE`` on a function in a schema you cannot enter
      is dead letter, and the guard pinned the ``EXECUTE`` alone.

    Read from the schema's ACL rather than from ``has_schema_privilege``, which also answers true
    for the owner's implicit privilege and for anything inherited through a role membership. The
    ACL is what a ``GRANT`` writes, so it is what a pin can be read against.
    """
    out: list[str] = []
    # Two different sets, and the difference matters. ``promised`` is every pin, whatever its
    # migration state: a role holding USAGE that some pin names has been reviewed, and whether
    # this database happens to record that migration as applied says nothing about that. ``due``
    # is the delivered pins only, because a grant whose migration has not run is not yet owed.
    # Using the delivered set for both directions reported every reviewed grant as unpinned in any
    # world where the grant exists and its migration is not recorded — which the R21 measurement's
    # stand-in schemas are, and which is how this was found.
    promised: dict[str, set[str]] = {}
    due: dict[str, set[str]] = {}
    for pin in manifest.schema_usage:
        # A pin whose ``revoked_by`` revision has run describes a grant a later migration took
        # away, so it neither requires it nor excuses it: at that point a role still holding it is
        # reported as unpinned, which is what makes a half-applied revocation visible.
        #
        # ``is not None`` explicitly, and not ``delivery.done(pin.revoked_by)`` alone:
        # ``done(None)`` answers **True**, which is right for ``migration=None`` (a fixture pin is
        # always required) and exactly wrong here, where ``None`` means the grant has no end.
        if pin.revoked_by is not None and delivery.done(pin.revoked_by):
            continue
        # ``promised`` ignores delivery **for our own modules only**: our chains grant EXECUTE
        # several modules before the matching USAGE, and that window is legitimate because one
        # release decides both ends of it. An external module keeps the stricter rule, and the
        # reason is not the one oaf-api#192 removed.
        #
        # Two different special cases lived here and only one was a workaround. The workaround was
        # in ``_delivery``: it took ``set(heads)`` for an external module rather than its
        # ancestors, so a pin of theirs stopped being due the moment they moved on. Publishing
        # their chain replaced that with ancestry, and that special case is gone -- one code path.
        #
        # **This** one is a deliberate difference and survives. Dropping it loosened the guard: at
        # their ``0001``, a premature ``GRANT USAGE ... TO oaf_worker`` was excused, because the
        # ``0002`` pin promised the grant while being undelivered. Nothing reported it -- the
        # unanchored-pin note fires identically whether or not the stray grant exists, so it cannot
        # distinguish the two states. A grant to the runner's login arriving before the revision
        # that authorises it is exactly what oaf-runner#18 is about, and we do not control when
        # their revision lands, so an undelivered pin of theirs promises nothing.
        if delivery.done(pin.migration) or not _is_external(pin.migration):
            promised.setdefault(pin.schema, set()).update(pin.roles)
        if delivery.done(pin.migration):
            due.setdefault(pin.schema, set()).update(pin.roles)
    live: dict[str, set[str]] = {}
    owners: dict[str, str] = {}
    for schema, owner, grantee in _rows(
        conn,
        "SELECT n.nspname, pg_get_userbyid(n.nspowner), "
        "CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END "
        "FROM pg_namespace n, aclexplode(n.nspacl) a "
        f"WHERE {_NOT_SYSTEM} AND a.privilege_type = 'USAGE' ORDER BY 1, 3",
    ):
        owners[schema] = owner
        live.setdefault(schema, set()).add(grantee)
    for schema in sorted(set(live) | set(promised) | set(due)):
        # The owner's own entry comes from CREATE SCHEMA, not from a grant anybody decided, and
        # ownership is checked elsewhere; PUBLIC is reported on its own terms below.
        held = {r for r in live.get(schema, set()) if r != owners.get(schema) and r != "PUBLIC"}
        if "PUBLIC" in live.get(schema, set()):
            out.append(f"schema {schema}: PUBLIC holds USAGE")
        for role in sorted(held - promised.get(schema, set())):
            out.append(f"schema {schema}: {role} holds USAGE (not pinned)")
        for role in sorted(due.get(schema, set()) - held):
            if not _rows(conn, "SELECT 1 FROM pg_roles WHERE rolname = :r", {"r": role}):
                continue  # the role itself is missing; the role check reports that
            out.append(
                f"schema {schema}: {role} is pinned for USAGE and does not hold it "
                "(EXECUTE inside a schema a role cannot enter is dead letter)"
            )
    return out


def _check_tableless_roles(conn: Connection, manifest: Manifest) -> list[str]:
    """A tableless role (``Manifest.tableless_roles``) holds no privilege on any relation, column or
    sequence outside the system schemas -- directly, through ``PUBLIC`` or through a membership.

    ``oaf_sweeper`` is the case (oaf-api#24; rules.md, *``oaf_worker`` and ``oaf_sweeper``*): "no
    table grant of any kind". The application-role checks would admit a grant on a pinned, walled
    table, which for a login whose every action is a definer is exactly the over-grant to refuse.
    Read with ``has_*_privilege``, not the ACL, so a privilege reached through ``PUBLIC`` or a
    membership is found as surely as a direct grant.
    """
    out: list[str] = []
    for role in sorted(manifest.tableless_roles):
        if not conn.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :r)"), {"r": role}
        ).scalar_one():
            continue  # reported by the role check
        for (what,) in _rows(
            conn,
            "SELECT CASE WHEN c.relkind = 'S' THEN 'sequence ' ELSE 'relation ' END "
            "|| n.nspname || '.' || c.relname FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND {_NOT_SYSTEM} AND CASE "
            "WHEN c.relkind = 'S' THEN has_sequence_privilege(:r, c.oid, 'USAGE,SELECT,UPDATE') "
            f"ELSE has_table_privilege(:r, c.oid, '{_TABLE_PRIVILEGES}') "
            f"OR has_any_column_privilege(:r, c.oid, '{_COLUMN_PRIVILEGES}') END ORDER BY 1",
            {"r": role},
        ):
            out.append(f"role {role}: holds a privilege on {what} (it may hold none)")
    return out


def _check_bypass_roles_declared(manifest: Manifest) -> list[str]:
    """Every role pinned ``BYPASSRLS`` has a bound, or a stated reason to have none (oaf-api#145).

    Such a role is a hole in the tenant wall, and its grants are what keep the hole narrow.
    ``_check_bounded_roles`` reads only the roles somebody listed, so one that nobody listed could
    be granted anything and pass; 31 of 52 were in that state. An empty bound is a declaration too:
    the role may hold nothing. Whatever its phase, so that a role is bounded when it is pinned and
    not when it arrives. A live role that bypasses the wall and is not pinned to is
    ``_check_roles``' finding.
    """
    return [
        f"role {pin.name}: bypasses row-level security and no bound is declared for it "
        "(BOUNDED_ROLES, or UNBOUNDED_BYPASS_ROLES with the reason)"
        for pin in sorted(manifest.roles, key=lambda p: p.name)
        if pin.bypassrls
        and pin.name not in manifest.bounded_roles
        and pin.name not in manifest.unbounded_bypass_roles
    ]


def _check_bounded_roles(conn: Connection, manifest: Manifest) -> list[str]:
    """Each bounded owner role (``Manifest.bounded_roles``) holds no table, column or sequence
    privilege beyond its pinned upper bound (oaf-api#25).

    The relation checks look at what an **application** role can reach; an owner role is never
    one, so a grant to it was reviewed only through the migration text. List A bounds several of
    them exactly -- ``m18_link_lookup`` "``SELECT`` on ``m18_files.file_links`` only, no
    ``UPDATE``" -- and a definer owner holding more than its bound is one body change away from a
    write nobody reviewed. Read with ``has_*_privilege``, so a privilege through ``PUBLIC`` or a
    membership counts as surely as a direct grant, and per privilege, so a widened grant on an
    allowed table is reported and not only a grant on another table.
    """
    out: list[str] = []
    for role, allowed in sorted(manifest.bounded_roles.items()):
        if not conn.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :r)"), {"r": role}
        ).scalar_one():
            continue  # reported by the role check
        held: dict[str, set[str]] = {}
        for name, priv in _rows(
            conn,
            "SELECT n.nspname || '.' || c.relname, p FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace, "
            "unnest(CAST(:privs AS text[])) p "
            # CASE and not AND: the planner may call a privilege function before the relkind
            # filter, and has_sequence_privilege raises on anything but a sequence.
            f"WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND {_NOT_SYSTEM} AND CASE "
            "WHEN c.relkind IN ('r', 'p', 'v', 'm', 'f') THEN has_table_privilege(:r, c.oid, p) "
            "OR (p = ANY(CAST(:cols AS text[])) AND has_any_column_privilege(:r, c.oid, p)) "
            "ELSE false END "
            "UNION ALL SELECT n.nspname || '.' || c.relname, 'sequence' FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE c.relkind = 'S' AND {_NOT_SYSTEM} AND CASE WHEN c.relkind = 'S' "
            "THEN has_sequence_privilege(:r, c.oid, 'USAGE,SELECT,UPDATE') ELSE false END "
            "ORDER BY 1, 2",
            {
                "r": role,
                "privs": _TABLE_PRIVILEGES.split(","),
                "cols": _COLUMN_PRIVILEGES.split(","),
            },
        ):
            held.setdefault(name, set()).add(priv)
        for name, privs in sorted(held.items()):
            extra = privs - allowed.get(name, frozenset())
            if extra:
                bound = ", ".join(
                    f"{','.join(sorted(v))} on {k}" for k, v in sorted(allowed.items())
                )
                out.append(
                    f"role {role}: holds {','.join(sorted(extra))} on {name} (bounded to {bound})"
                )
    return out


def _check_column_bounded_roles(
    conn: Connection, manifest: Manifest, delivery: _Delivery
) -> list[str]:
    """On each relation ``Manifest.column_bounded_roles`` names for a role, the role holds no
    table-level privilege and no privilege on any column but the pinned ones (oaf-api#402).

    ``_check_bounded_roles`` bounds which relations and which kinds of privilege; it reads a
    column grant and a table grant alike, since either is "SELECT on the table". For a login that
    bypasses the tenant wall that difference is the whole of its least privilege: ``SELECT
    (tenant_id)`` on ``m06_agents.agents`` tells the grace-end purge whether a tenant has a row,
    and ``SELECT`` on the table reads every tenant's agents. Read with ``has_*_privilege``, so a
    privilege through ``PUBLIC`` or a membership counts as surely as a direct grant.

    A bound named in ``Manifest.column_bounded_from`` is owed only once its revision has run.
    """
    out: list[str] = []
    for role, tables in sorted(manifest.column_bounded_roles.items()):
        if not conn.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :r)"), {"r": role}
        ).scalar_one():
            continue  # reported by the role check
        for name, columns in sorted(tables.items()):
            if conn.execute(text("SELECT to_regclass(:n)"), {"n": name}).scalar_one() is None:
                continue  # a table not created yet holds no grant
            since = manifest.column_bounded_from.get(role, {}).get(name)
            if since is not None and not delivery.done(since):
                continue  # the narrowing revision has not run: the earlier grant is owed
            for (priv,) in _rows(
                conn,
                "SELECT p FROM unnest(CAST(:privs AS text[])) p "
                "WHERE has_table_privilege(:r, CAST(:n AS regclass), p) ORDER BY 1",
                {"r": role, "n": name, "privs": _TABLE_PRIVILEGES.split(",")},
            ):
                out.append(
                    f"role {role}: holds table-level {priv} on {name} "
                    f"(bounded to columns {sorted(columns)})"
                )
            for (column,) in _rows(
                conn,
                "SELECT a.attname FROM pg_attribute a "
                "WHERE a.attrelid = CAST(:n AS regclass) AND a.attnum > 0 AND NOT a.attisdropped "
                "AND NOT (a.attname = ANY(CAST(:cols AS text[]))) "
                f"AND has_column_privilege(:r, a.attrelid, a.attnum, '{_COLUMN_PRIVILEGES}') "
                "ORDER BY 1",
                {"r": role, "n": name, "cols": sorted(columns)},
            ):
                out.append(
                    f"role {role}: holds a privilege on {name}.{column} "
                    f"(bounded to columns {sorted(columns)})"
                )
    return out


def _check_column_bounded_privileges(
    conn: Connection, manifest: Manifest, delivery: _Delivery
) -> list[str]:
    """``_check_column_bounded_roles`` for one privilege at a time (oaf-api#405): on each
    relation ``Manifest.column_bounded_privileges`` names for a role, the role holds that
    privilege on no other column and not at table level, whatever else it holds there.

    A168's owner reads ``tenant_keys`` whole and needs ``UPDATE`` on one column of it; a
    table-level ``UPDATE`` there would let a body rewrite a wrapped data key, and
    ``_check_bounded_roles``, which reads a column grant and a table grant alike, cannot tell.

    A bound named in ``Manifest.column_bounded_from`` is owed only once its revision has run, as
    above: the guard runs after each module's pass, so on an upgrade it meets every later module
    still at the grant its narrowing revision takes away (oaf-api#146). One named in
    ``Manifest.column_bounded_privileges_from`` waits the same way and alone: the relation's other
    privileges are owed as before (OpenAgenticFramework#229).
    """
    out: list[str] = []
    for role, tables in sorted(manifest.column_bounded_privileges.items()):
        if not conn.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :r)"), {"r": role}
        ).scalar_one():
            continue  # reported by the role check
        for name, privileges in sorted(tables.items()):
            if conn.execute(text("SELECT to_regclass(:n)"), {"n": name}).scalar_one() is None:
                continue  # a table not created yet holds no grant
            since = manifest.column_bounded_from.get(role, {}).get(name)
            if since is not None and not delivery.done(since):
                continue  # the narrowing revision has not run: the earlier grant is owed
            later = manifest.column_bounded_privileges_from.get(role, {}).get(name, {})
            for priv, columns in sorted(privileges.items()):
                if priv in later and not delivery.done(later[priv]):
                    continue  # the same, for this privilege alone
                if conn.execute(
                    text("SELECT has_table_privilege(:r, CAST(:n AS regclass), :p)"),
                    {"r": role, "n": name, "p": priv},
                ).scalar_one():
                    out.append(
                        f"role {role}: holds table-level {priv} on {name} "
                        f"(bounded to columns {sorted(columns)})"
                    )
                for (column,) in _rows(
                    conn,
                    "SELECT a.attname FROM pg_attribute a "
                    "WHERE a.attrelid = CAST(:n AS regclass) AND a.attnum > 0 "
                    "AND NOT a.attisdropped AND NOT (a.attname = ANY(CAST(:cols AS text[]))) "
                    "AND has_column_privilege(:r, a.attrelid, a.attnum, :p) ORDER BY 1",
                    {"r": role, "n": name, "cols": sorted(columns), "p": priv},
                ):
                    out.append(
                        f"role {role}: holds {priv} on {name}.{column} "
                        f"(bounded to columns {sorted(columns)})"
                    )
    return out


def _admitted(manifest: Manifest, delivery: _Delivery, table: str) -> set[str]:
    """The application roles ``table`` admits as an installation table, as of what has run."""
    logins = manifest.installation_table_logins.get(table, {})
    return {role for role, revision in logins.items() if delivery.done(revision)}


def _check_installation_tables(
    conn: Connection, manifest: Manifest, delivery: _Delivery
) -> list[str]:
    """Each installation table (``Manifest.installation_tables``) is present once its revision has
    run, absent before, and reachable by **no** application role -- directly, through ``PUBLIC``
    or through a membership, at table or column level.

    ``_check_relations`` already reports a reachable table that is not pinned, so a grant here is
    found twice; that is on purpose. This finding says which promise broke (an installation
    table, which only its owner's definers may touch), and the presence check catches the table
    that has gone missing, which no reachability check can see.

    The one exception is ``Manifest.installation_table_logins``: a named application role on a
    named table, admitted once the revision that grants it has run and refused before. What it
    may hold there is bounded by ``_check_bounded_roles``, not here.
    """
    out: list[str] = []
    for name, migration in sorted(manifest.installation_tables.items()):
        roles = sorted(manifest.application_roles - _admitted(manifest, delivery, name))
        oid = conn.execute(text("SELECT to_regclass(:n)"), {"n": name}).scalar_one()
        if oid is None:
            if delivery.done(migration):
                out.append(f"{name}: in the manifest but missing")
            continue
        if not delivery.done(migration):
            out.append(f"{name}: present before its migration has run")
            continue
        for role in roles:
            if not conn.execute(
                text("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :r)"), {"r": role}
            ).scalar_one():
                continue  # reported by the role check
            reached = conn.execute(
                text(
                    f"SELECT has_table_privilege(:r, CAST(:n AS regclass), '{_TABLE_PRIVILEGES}') "
                    "OR has_any_column_privilege(:r, CAST(:n AS regclass), "
                    f"'{_COLUMN_PRIVILEGES}')"
                ),
                {"r": role, "n": name},
            ).scalar_one()
            if reached:
                out.append(f"{name}: installation table reachable by application role {role}")
    return out


def _check_execute_implies_usage(conn: Connection, manifest: Manifest) -> list[str]:
    """Every role granted ``EXECUTE`` on a definer must be able to enter the definer's schema.

    **Derived, with no pin behind it, and that is the point.** The pin above catches a role that
    holds ``USAGE`` nobody reviewed, and it catches a missing grant only where somebody remembered
    to pin it. This catches the whole class without being told: ``EXECUTE`` on a function in a
    schema the grantee cannot enter is dead letter, and nothing else in the guard notices.

    It is the check that would have caught oaf-api#186 the day each definer was written.
    ``m03_vault.enqueue_event_job`` and ``m13_observability.enqueue_event_job`` call
    ``oaf.enqueue_event_job_row``; their owners hold ``EXECUTE`` on it and not ``USAGE`` on schema
    ``oaf``, so both raised ``permission denied for schema oaf`` on every call they had ever
    received. M2 had the same fault, found it by hand and fixed it for M2 alone, and the comments
    M3's and M13's migrations carry say M1's migration grants this USAGE — which is false, M1's
    grant names M1's own role. Three modules, one fault, and a comment no test reaches.

    ``has_schema_privilege`` is the right instrument here and the ACL is not: the question is
    whether the role can really enter the schema, including through a role it is a member of. The
    mirror of that — a role reaching a schema by being granted membership in a role that holds
    ``USAGE`` — needs no check here: ``_check_roles`` pins every role's ``member_of`` **and the
    inherit option of each membership**, so neither a new membership nor an existing one switched
    from ``INHERIT FALSE`` to ``INHERIT TRUE`` is silent. That second half is the one worth naming:
    enabling inheritance on a membership that is already pinned changes no schema ACL and makes
    ``has_schema_privilege`` answer true, so both checks here would stay quiet.

    **What it does not report, and why.** A pair whose ``USAGE`` some ``SchemaUsagePin`` promises
    is left alone. The guard runs after **every** module's upgrade, and this repository grants
    ``EXECUTE`` on an ``oaf`` definer from the ``oaf`` chain while the matching ``USAGE`` comes
    from a module chain that runs several modules later — deliberately, for the reason
    ``oaf/0006_tenancy_current_grants`` gives. Reporting those intervals would make the guard red
    half way through every migration. So the question this asks is not "is the grant there yet" but
    **"has anybody promised it at all"**: a pair that is not in any pin is one nobody has thought
    about, and the pin check above then enforces it once its migration has run. That is also the
    forcing function — to grant ``EXECUTE`` across schemas you have to add a pin, which means
    naming the migration that grants the ``USAGE``, which means writing it.
    """
    promised = {(pin.schema, role) for pin in manifest.schema_usage for role in pin.roles}
    out: list[str] = []
    for schema, signature, role in _rows(
        conn,
        "SELECT n.nspname, p.oid::regprocedure::text, pg_get_userbyid(a.grantee) AS grantee "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, "
        "     aclexplode(p.proacl) a "
        f"WHERE {_NOT_SYSTEM} AND a.privilege_type = 'EXECUTE' AND a.grantee <> 0 "
        # The owner is excluded deliberately, and it was measured rather than assumed. Ownership
        # is not a grant, so there is no dead-letter grant to report; and an owner needs USAGE on
        # the schemas its BODY reads, not on the schema the function happens to live in. Two
        # definers here are owned by a role that cannot enter their schema —
        # oaf.read_installation_key and oaf.read_installation_secret, owned by
        # oaf_installation_secret_reader — and both work, because their bodies read a schema that
        # owner can enter. Including owners would have produced two false positives on the first
        # run. A body that reads across module schemas is refused by check_module_edges, which is
        # what bounds this.
        "AND a.grantee <> p.proowner "
        "AND NOT has_schema_privilege(pg_get_userbyid(a.grantee), n.oid, 'USAGE') "
        "ORDER BY 1, 2, 3",
    ):
        if (schema, role) in promised:
            continue
        out.append(
            f"definer {signature}: {role} holds EXECUTE and cannot enter schema {schema} "
            "(no USAGE, and no pin promises it), so every call raises permission denied for "
            "that schema"
        )
    return out


# The opening (and closing) tag of a dollar-quoted string.
_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")

_POLICY_FUNCTION_GAPS = f"""
WITH owners AS (
  SELECT DISTINCT p.proowner AS oid, pg_get_userbyid(p.proowner) AS name
    FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
   WHERE p.prosecdef AND NOT r.rolbypassrls AND NOT r.rolsuper
),
policy_calls AS (
  SELECT tc.relowner, tc.relforcerowsecurity, pol.polname,
         tn.nspname AS table_schema, tc.relname AS table_name,
         fp.oid AS fn_oid, fp.oid::regprocedure::text AS fn,
         fns.nspname || '.' || fp.proname || '(' ||
           replace(oidvectortypes(fp.proargtypes), ', ', ',') || ')' AS fn_pin,
         fp.proname AS fn_bare
    FROM pg_policy pol
    JOIN pg_class tc ON tc.oid = pol.polrelid
    JOIN pg_namespace tn ON tn.oid = tc.relnamespace
    JOIN pg_depend d ON d.classid = 'pg_policy'::regclass AND d.objid = pol.oid
                    AND d.refclassid = 'pg_proc'::regclass
    JOIN pg_proc fp ON fp.oid = d.refobjid
    JOIN pg_namespace fns ON fns.oid = fp.pronamespace
   WHERE fns.nspname NOT IN {SYSTEM_SCHEMAS}
     AND pol.polroles = '{{0}}'
)
SELECT DISTINCT o.name AS role, c.table_schema, c.table_name, c.polname, c.fn, c.fn_pin, c.fn_bare
  FROM owners o JOIN policy_calls c ON true
 WHERE (c.relowner <> o.oid OR c.relforcerowsecurity)
   AND NOT has_function_privilege(o.name, c.fn_oid, 'EXECUTE')
 ORDER BY 1, 2, 3, 4, 5
"""

_NON_BYPASSING_DEFINERS = """
SELECT p.oid::regprocedure::text AS signature, pg_get_userbyid(p.proowner) AS owner, p.prosrc
  FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
 WHERE p.prosecdef AND NOT r.rolbypassrls AND NOT r.rolsuper
 ORDER BY 2, 1
"""


def _sql_code_only(body: Any) -> str:
    """``body`` with every comment and every string literal replaced by a space.

    **One left-to-right pass, because comments and literals interleave and either one read first
    is wrong.** Stripping comments with a regex first loses a real statement that follows a
    literal containing ``--``; stripping literals first mis-reads an apostrophe inside a comment
    as an opening quote and swallows the code after it. The second is not hypothetical here:
    sixteen reviewed definer bodies in this repository contain an apostrophe inside a comment
    (``-- ... it's ...``), so a literal-first reader would already be wrong on this tree.

    Literals go too, not only comments. A qualified table name inside a ``RAISE`` message or any
    other literal is not a read, and counting it would demand a grant for a table the body never
    touches -- a finding nobody can clear, which is how a check gets deleted. The cost is that a
    table reached only through dynamic SQL built in a literal is invisible, which is already one
    of this check's stated bounds.

    Block comments nest in Postgres, and ``$tag$`` quoting can hold anything at all -- but only
    where a dollar quote can actually open, which is not mid-identifier, because ``$`` is legal
    inside an unquoted name. An ``E''`` literal escapes a quote with a backslash where a plain one
    doubles it, and reading that wrong ends the literal early and lets the scanner treat later
    real code as quoted.
    """
    src = str(body)
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        if src.startswith("--", i):
            end = src.find("\n", i)
            i = n if end < 0 else end
            out.append(" ")
        elif src.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if src.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            out.append(" ")
        elif src[i] == "'":
            # ``E'...'`` -- the prefix is a letter immediately before the quote, and only then
            # does a backslash escape.
            escaping = i > 0 and src[i - 1] in "eE" and (i == 1 or not src[i - 2].isalnum())
            i += 1
            while i < n:
                if escaping and src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src.startswith("''", i):
                    i += 2
                elif src[i] == "'":
                    i += 1
                    break
                else:
                    i += 1
            out.append(" ")
        elif (
            src[i] == "$"
            # A dollar quote opens only at a token boundary. ``$`` is legal *inside* an unquoted
            # identifier, so without this ``foo$tag$bar`` reads as an opening tag with no close
            # and blanks the rest of the body -- losing every read after it, which is the one
            # direction this check must not fail in. A genuine tag written straight after an
            # identifier character is then left as code instead, which can only over-report.
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_$"))
            and (tag := _DOLLAR_TAG.match(src, i)) is not None
        ):
            end = src.find(tag.group(0), tag.end())
            i = n if end < 0 else end + len(tag.group(0))
            out.append(" ")
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


@cache
def _reference(schema: str, table: str) -> re.Pattern[str]:
    """Matches a reference to exactly ``schema.table``, quoted either side or not.

    Built from the **catalog's** names rather than by extracting whatever looks like a qualified
    name from the body, which is the only way a schema or table whose real name needs quoting --
    a hyphen, a space, an upper-case letter -- can be found at all. Extracting first and
    lower-casing, as ``module_edges`` does for its own question, silently misses
    ``oaf_data."ApiKeys"``: the body's token folds to ``apikeys`` and the catalog says ``ApiKeys``,
    so the pair never matches and a missing grant goes unreported.

    ``re.I`` because an unquoted name is folded to lower case by Postgres however it was typed, so
    ``M01_IDENTITY.API_KEYS`` is a reference to ``m01_identity.api_keys``. It makes a *quoted*
    spelling of another case match too, which over-reports in the direction this check already
    accepts rather than missing a read.

    The trailing guard is what stops ``m01_identity.api_keys`` matching inside
    ``m01_identity.api_keys_archive``.
    """

    def part(name: str) -> str:
        bare = re.escape(name)
        # The quotes are literal characters of the pattern: a reference may be written
        # either way, and for a name that needs quoting only the first form appears.
        return f'(?:"{bare}"|{bare})'

    return re.compile(rf'(?<![\w$"]){part(schema)}\s*\.\s*{part(table)}(?![\w$])', re.I)


def _body_reaches(code: str, schema: str, table: str) -> bool:
    """Whether a definer body names ``schema.table``.

    Every definer is ``SET search_path = pg_catalog`` (ADR 0014; pinned as ``proconfig`` on each
    entry and compared at every pass), so a definer that reaches a table **must** name it
    qualified. That is what makes reading the body a sound instrument here rather than a guess:
    an unqualified table name in one of these bodies does not resolve at all.
    """
    return _reference(schema, table).search(code) is not None


def _check_policy_functions_executable(conn: Connection, manifest: Manifest) -> list[str]:
    """A policy that calls a function owes ``EXECUTE`` to every non-bypassing definer owner.

    **Derived, with no pin behind it**, like ``_check_execute_implies_usage`` above and for the
    same reason. A policy is evaluated **as the role reading the table** -- for a
    ``SECURITY DEFINER`` function, its owner -- so a definer owned by a ``NOBYPASSRLS`` role that
    touches a walled table has to be able to call every function that table's policies call. The
    obligation belongs to the *policy*, and the role that owes it is named in neither the policy's
    migration nor the definer's.

    It is the check that would have caught oaf-api#246 in either branch that made it.
    oaf-api#239's ``m01_identity/0014_no_delegation_walls`` rewrote ``tenant_wall`` on M1's eight
    walled tables to ask ``oaf.current_credential_kind()`` as well, granting ``EXECUTE`` to
    nobody; A94 ``oaf.rotate_api_key()``, owned by the ``NOBYPASSRLS`` role ``oaf_minting``, reads
    ``m01_identity.api_keys``. **Neither branch is wrong alone** -- the policy rewrite is correct
    in a tree without A94 and A94 is correct in a tree without the rewrite -- so no single
    branch's CI could find it and both were green. It surfaced in a rebase, as
    ``permission denied for function current_credential_kind`` raised from inside a policy the
    definer's author never wrote. The grant that fixes it is in ``oaf/0013_key_revoker_grants``;
    the issue says ``oaf/0012``, which is what that file was numbered before oaf-api#138 took the
    ordinal.

    **Why the table's owner is not excluded.** RLS does not apply to a table's owner *unless*
    the table is ``FORCE``d -- and ``oaf_owner`` owns every table here, owns definers, and does
    not bypass RLS, so an exclusion would have been the difference between a real check and a
    silent one. Rather than lean on ``_check_relations`` requiring ``FORCE`` on every pinned
    table, the query asks ``relforcerowsecurity`` itself: a policy may sit on a table no pin
    names, and for that one the answer is the catalog's, not the manifest's.

    **What it does not report, and why.** A pair the manifest already promises through a
    ``DefinerPin``'s ``executable_by`` is left alone, exactly as the schema-``USAGE`` check leaves
    a promised pair alone: each ``EXECUTE`` is granted in the chain that creates its function
    (``oaf/0013``'s docstring), which for a module's own policy function can be revisions after
    the policy, and a check that reported that interval would be red half way through a migrate.
    So the question is not "is the grant there yet" but **"has anybody written this obligation
    down at all"** -- and once it is written down, ``_check_definers`` compares it exactly.

    **Bounds, stated rather than discovered later.** The table is found by name in the definer's
    body (``_sql_code_only`` then ``_body_reaches``), so a definer reaching a walled table through
    a view, through dynamic SQL, or through another definer it calls is not seen here. That is the
    same bound ``check_module_edges`` works under, and it is the only direction in which this check
    can be silent, so it is the one worth checking by hand when a policy changes.

    Every command is read, not only the ones a given definer runs: ``polcmd`` is not compared
    against what the body does to the table, because deciding that needs a SQL parser and the
    wrong answer would be a silence. So a ``FOR INSERT`` policy's function is demanded of a
    definer that only reads. On a pinned table that cannot arise -- ``_check_relations`` allows a
    table exactly a ``FOR ALL`` wall and an optional ``FOR SELECT`` read policy, both of which a
    read evaluates -- and on a table no pin names it over-reports, which is cleared by a grant or
    a pin rather than by narrowing the check.

    Only a policy that applies to ``PUBLIC`` (``polroles = '{0}'``) is read. A policy named
    ``TO <role>`` does not apply to a definer owner outside that list, so demanding the ``EXECUTE``
    would be a false positive -- and it cannot hide anything, because ``_check_relations`` requires
    ``roles == "{0}"`` on every pinned table's policies and reports any other value. On a table no
    pin names, a role-targeted policy is invisible to both, which is the one gap here and is worth
    less than a finding nobody can clear.
    """
    promised = {(pin.signature, role) for pin in manifest.definers for role in pin.executable_by}
    gaps = _rows(conn, _POLICY_FUNCTION_GAPS)
    if not gaps:
        return []
    bodies: dict[str, list[tuple[str, str]]] = {}
    for definer in _rows(conn, _NON_BYPASSING_DEFINERS):
        bodies.setdefault(definer.owner, []).append(
            (definer.signature, _sql_code_only(definer.prosrc))
        )
    out: list[str] = []
    for gap in gaps:
        if (gap.fn_pin, gap.role) in promised:
            continue
        table = f"{gap.table_schema}.{gap.table_name}"
        for signature, code in bodies.get(gap.role, []):
            if not _body_reaches(code, gap.table_schema, gap.table_name):
                continue
            out.append(
                f"definer {signature}: its owner {gap.role} reads {table}, whose policy "
                f"{gap.polname} calls {gap.fn}, and holds no EXECUTE on it (and no pin promises "
                f"it), so every call raises permission denied for function {gap.fn_bare} from "
                "inside that policy"
            )
    return out


def _is_external(migration: str | None) -> bool:
    """Whether this migration belongs to a module another repository ships.

    ``None`` -- a fixture or measurement pin with no migration -- is ours, not theirs.
    """
    return migration is not None and migration.partition("/")[0] in EXTERNAL_MODULES


def unanchored_pins(conn: Connection, manifest: Manifest, *, phase: int) -> list[str]:
    """What this release cannot check about an external module, one line each, and why.

    Two kinds: a pinned definer whose body has no published digest, and a schema-USAGE pin whose
    lifetime names an external revision the published chain does not describe. The first line of
    this docstring said "definers" alone while the second kind was already being reported.

    ``check`` returns findings and ``migrate_hook`` raises on any, so this cannot be a finding —
    the state it describes is expected. It is a **report**, and it exists because a silent skip is
    how a gap stops being a gap and becomes a property nobody knows about. ``migrate_hook`` logs
    every line so it appears in the run; ``tests/db/test_guard.py`` asserts them.

    One line per pinned definer of an ``EXTERNAL_MODULES`` module that is **present** in this
    database, whatever their chain's head now says — presence is the condition, because that is
    what makes a body uncomparable.
    oaf-api#192 replaces this with a pinned digest of the expected body, after which the list is
    empty and this function can go.
    """
    # The same narrowing ``check`` does, and for the same reason: ``regprocedure`` omits the schema
    # of anything already on the search path, so without this a definer in a schema the caller can
    # see prints unqualified, matches no pin, and is reported by nothing — a report that goes
    # silent exactly where it is needed. Measured on oaf-api#186, in the first version of that
    # ticket's own control.
    conn.execute(text("SET LOCAL search_path TO pg_catalog"))
    if conn.execute(text("SELECT current_setting('search_path')")).scalar_one() != "pg_catalog":
        raise GuardError("this report needs a transaction (SET LOCAL search_path did not apply)")
    out: list[str] = []
    present = {
        r[0]
        for r in _rows(
            conn,
            "SELECT p.oid::regprocedure::text FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            f"WHERE p.prosecdef AND {_NOT_SYSTEM}",
        )
    }
    # Which revision each body is owed as, as ``_check_definers`` decides it: a pin replaced in
    # place (``DefinerPin.replaces``) is owed as the earlier revision until the replacing one has
    # run, so a database at that earlier revision is anchored by the earlier digest. Only
    # ``done`` is read; the delivery findings are ``check``'s to report.
    delivery = _delivery(
        conn,
        [p.migration for p in manifest.definers]
        + [p.replaces for p in manifest.definers if p.replaces is not None]
        + [rev for p in manifest.definers for rev in p.replaces_earlier],
    )
    for pin in manifest.definers:
        if pin.phase > phase or not _is_external(pin.migration):
            continue
        # Presence only, **not** delivery. An installed definer whose creating revision is no
        # longer the external chain's head -- they moved on, so head-based delivery no longer
        # names it -- is still installed and still uncomparable, and dropping it from this report
        # would make the "one line per installed definer" promise false exactly when their chain
        # has moved and the stale-pin finding is already firing. The report is about what is in
        # the database, which is the one thing it can be sure of.
        if pin.signature not in present:
            continue
        # Per **signature**, as ``_check_definers`` decides it: a migration that defines some other
        # function would otherwise suppress this report for one it does not define.
        want = expected_functions(pin.due_migration(delivery.done))
        if want is not None and pin.signature in want:
            continue
        out.append(
            f"definer {pin.signature}: body not compared — the published chain for "
            f"{pin.migration.partition('/')[0]} carries no digest for it. Either that repository "
            "has not written it yet or the artefact is incomplete or out of date, and this "
            "repository cannot tell which, so regenerate the chain before reading this as the "
            "former. Its owner, grantees, definer-ness, search_path and volatility are compared "
            "by the definer check whenever this pin's migration is delivered, which reports "
            "separately — this line is about the body alone and claims nothing about that check "
            "having run"
        )
    # The same thing one layer out, and a silence found while building oaf-api#192: a pin naming an
    # external revision the published chain does not describe is **promised** (so a grant it names
    # is not reported as unpinned) and never **due** (so a missing one is never required). It
    # therefore stops asking for its grant without saying so. It is a report rather than a finding
    # because it is the honest state of a pin written before that repository shipped the revision —
    # which is exactly where oaf-api#191 left A143, A144 and the 0002 schema-usage pin.
    for usage in manifest.schema_usage:
        # **Both** ends of the pin's lifetime, which the first version of this report got wrong by
        # reading only ``migration``. The two silences are different and both are silences:
        #
        #   ``migration`` undescribed -> the pin is promised but never due, so it stops requiring
        #   its grant;
        #   ``until`` undescribed     -> the pin never expires, so it keeps requiring a grant that
        #   a later revision of theirs may have legitimately removed -- and the finding an operator
        #   then reads is "pinned for USAGE and does not hold it", which points at the grant
        #   instead of at the pin.
        #
        # Neither can be told from a correct pin by looking at the output, which is what puts them
        # in this report rather than in a comment.
        for role, name in (("start", usage.migration), ("end", usage.revoked_by)):
            if not _is_external(name):
                continue
            assert name is not None
            module, _, revision = name.partition("/")
            scripts = module_scripts(module)
            if scripts is not None and revision in scripts.revisions:
                continue
            # The start's consequence is unconditional: undescribed means never delivered, so the
            # pin is never due. The end's is **not**, and saying it was is a claim this function
            # cannot support -- whether the pin requires anything still depends on its start being
            # delivered, which is not known here. So it states what is certainly true (the pin
            # cannot expire through that revision) and makes the rest conditional.
            consequence = (
                "so it requires nothing"
                if role == "start"
                else "so the pin cannot expire through it, and goes on requiring its grant for as "
                "long as its start is delivered"
            )
            out.append(
                f"schema {usage.schema}: the {role} of the pin for {sorted(usage.roles)} names "
                f"{name}, which the published chain does not describe, {consequence}; regenerate "
                "the chain once that repository has shipped the revision"
            )
    return out


# -------------------------------------------------------------------------------------- triggers

# ``pg_trigger.tgtype`` bits (``catalog/pg_trigger.h``).
_TG_ROW, _TG_BEFORE, _TG_INSTEAD = 1, 2, 64
_TG_EVENTS = {"INSERT": 4, "DELETE": 8, "UPDATE": 16, "TRUNCATE": 32}


def _trigger_function_digest(pin: TriggerPin, revision: str | None) -> str | None:
    """The digest the pinned function's body is owed as ``revision`` wrote it, or ``None`` when
    nothing describes it."""
    if revision is None:
        return pin.function_digest
    found = expected_functions(revision)
    expected = None if found is None else found.get(pin.function)
    if expected is None or expected.security_definer:
        return None
    if expected.body_digest is not None:
        return expected.body_digest
    return None if expected.body is None else body_digest(expected.body)


def _check_triggers(conn: Connection, manifest: Manifest, delivery: _Delivery) -> list[str]:
    """Each pinned trigger, once its revision has run: present, enabled for ordinary sessions
    (``tgenabled = 'O'``), at the pinned timing, on exactly the pinned events, for each row, with
    no ``WHEN`` clause and no ``UPDATE OF`` column list, calling the pinned function; and that
    function present, not a definer, in plpgsql, with the body its revision wrote.

    A trigger is not a grant, so nothing else here would notice it go: dropping or disabling one
    changes no privilege, and a ``WHEN`` clause or a column list narrows it without removing it.
    """
    out: list[str] = []
    functions: dict[str, tuple[TriggerPin, str | None]] = {}
    for pin in manifest.triggers:
        # Owed from the revision that created it; a replacement in place changes only the body.
        if delivery.done(pin.migration):
            revision = pin.migration
        elif pin.replaces is not None and delivery.done(pin.replaces):
            revision = pin.replaces
        else:
            continue
        where = f"trigger {pin.table}.{pin.name}"
        schema, _, table = pin.table.partition(".")
        rows = _rows(
            conn,
            "SELECT t.tgtype, t.tgenabled, t.tgfoid::regprocedure::text AS function, "
            "t.tgqual IS NOT NULL AS has_when, array_length(t.tgattr, 1) AS columns "
            "FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = :s AND c.relname = :t AND t.tgname = :g AND NOT t.tgisinternal",
            {"s": schema, "t": table, "g": pin.name},
        )
        if not rows:
            out.append(f"{where}: in the manifest but missing")
            continue
        row = rows[0]
        functions.setdefault(pin.function, (pin, revision))
        if row.tgenabled != "O":
            out.append(f"{where}: enabled={row.tgenabled!r} (pinned 'O')")
        tgtype = int(row.tgtype)
        timing = (
            "INSTEAD OF" if tgtype & _TG_INSTEAD else "BEFORE" if tgtype & _TG_BEFORE else "AFTER"
        )
        events = sorted(e for e, bit in _TG_EVENTS.items() if tgtype & bit)
        if timing != pin.timing:
            out.append(f"{where}: fires {timing} (pinned {pin.timing})")
        if events != sorted(pin.events):
            out.append(f"{where}: fires on {events} (pinned {sorted(pin.events)})")
        if not tgtype & _TG_ROW:
            out.append(f"{where}: fires per statement (pinned per row)")
        if row.has_when:
            out.append(f"{where}: has a WHEN clause (pinned none)")
        if row.columns:
            out.append(f"{where}: fires on a column list (pinned every column)")
        if row.function != pin.function:
            out.append(f"{where}: calls {row.function} (pinned {pin.function})")
    for signature, (pin, revision) in sorted(functions.items(), key=lambda item: item[0]):
        where = f"trigger function {signature}"
        found = _rows(
            conn,
            "SELECT p.prosecdef, p.prosrc AS body, l.lanname AS language "
            "FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang "
            "WHERE p.oid = to_regprocedure(:f)",
            {"f": signature},
        )
        if not found:
            out.append(f"{where}: missing")
            continue
        fn = found[0]
        if fn.prosecdef:
            out.append(f"{where}: is a definer (pinned not)")
        if fn.language != "plpgsql":
            out.append(f"{where}: language {fn.language} (plpgsql required)")
        want = _trigger_function_digest(pin, revision)
        if want is None:
            out.append(f"{where}: not described as a non-definer function by {revision}")
        elif body_digest(fn.body) != want:
            out.append(f"{where}: body does not match what {revision or 'the pin'} wrote")
    return out


# ---------------------------------------------------------------------------------------- check


def check(conn: Connection, manifest: Manifest, *, phase: int) -> list[str]:
    """Every way the database differs from ``manifest`` at ``phase``; empty when it does not.

    Runs inside the caller's transaction and sets ``search_path`` to ``pg_catalog`` for it, so
    every signature and policy expression prints schema-qualified. The caller rolls back.
    """
    conn.execute(text("SET LOCAL search_path TO pg_catalog"))
    if conn.execute(text("SELECT current_setting('search_path')")).scalar_one() != "pg_catalog":
        raise GuardError("the guard needs a transaction (SET LOCAL search_path did not apply)")
    delivery = _delivery(
        conn,
        [p.migration for p in manifest.definers]
        + [rev for p in manifest.definers for _, rev in p.granted_later]
        + [rev for p in manifest.definers for _, rev in p.revoked_later]
        + [p.dropped_by for p in manifest.definers if p.dropped_by is not None]
        + [p.replaces for p in manifest.definers if p.replaces is not None]
        + [rev for p in manifest.definers for rev in p.replaces_earlier]
        + [p.revoked_by for p in manifest.schema_usage if p.revoked_by is not None]
        + [t.migration for t in manifest.tables.values()]
        + [t.policy_by for t in manifest.tables.values() if t.policy_by is not None]
        + [t.read_policy_by for t in manifest.tables.values() if t.read_policy_by is not None]
        + [rev for t in manifest.tables.values() for rev, _ in t.policy_steps]
        + [rev for t in manifest.tables.values() for rev, _ in t.read_policy_steps]
        + [t.update_policy_by for t in manifest.tables.values() if t.update_policy_by is not None]
        + [
            rev
            for t in manifest.tables.values()
            for rev in (t.read_policy_dropped_by, t.update_policy_dropped_by)
            if rev is not None
        ]
        + list(manifest.installation_tables.values())
        + [rev for tables in manifest.column_bounded_from.values() for rev in tables.values()]
        + [
            rev
            for tables in manifest.column_bounded_privileges_from.values()
            for privileges in tables.values()
            for rev in privileges.values()
        ]
        + [t.migration for t in manifest.triggers]
        + _landing_migrations(manifest),
    )
    return [
        *delivery.findings,
        *_check_roles(conn, manifest, phase),
        *_check_owners_reachable_by_maint(conn),
        *_check_database(conn, manifest),
        *_check_relations(conn, manifest, delivery, phase),
        *_check_definers(conn, manifest, phase, delivery),
        *_check_schema_usage(conn, manifest, delivery),
        *_check_execute_implies_usage(conn, manifest),
        *_check_policy_functions_executable(conn, manifest),
        *_check_tableless_roles(conn, manifest),
        *_check_bypass_roles_declared(manifest),
        *_check_bounded_roles(conn, manifest),
        *_check_column_bounded_roles(conn, manifest, delivery),
        *_check_column_bounded_privileges(conn, manifest, delivery),
        *_check_installation_tables(conn, manifest, delivery),
        *_check_triggers(conn, manifest, delivery),
    ]


def check_roles(conn: Connection, manifest: Manifest, *, phase: int) -> list[str]:
    """The guard's role findings alone: what bootstrap leaves, before any migration has run."""
    return _check_roles(conn, manifest, phase)


def check_database(conn: Connection, manifest: Manifest) -> list[str]:
    """The guard's database-level findings alone, for the database ``conn`` is attached to."""
    return _check_database(conn, manifest)


def pending_pins(conn: Connection, manifest: Manifest, *, phase: int) -> list[str]:
    """Pins due by phase whose migration this database has not applied (or that is not shipped).

    ``check`` requires these to be absent. The phase gate (Task 32) requires this list empty.
    """
    delivery = _delivery(
        conn,
        [p.migration for p in manifest.definers]
        + [p.dropped_by for p in manifest.definers if p.dropped_by is not None],
    )
    return sorted(
        p.signature
        for p in manifest.definers
        if p.phase <= phase
        and not delivery.done(p.migration)
        and not (p.dropped_by is not None and delivery.done(p.dropped_by))
    )


def migrate_hook(conn: Connection, module: str) -> None:
    """``oaf-migrate``'s ``guard`` hook: the guard and the module-edge check, or raise.

    Also logs every unanchored body, so a reader of the migrate output meets the gap rather than
    inferring coverage from a guard that found nothing.
    """
    from oaf_api.db.module_edges import check_module_edges

    for note in unanchored_pins(conn, MANIFEST, phase=CURRENT_PHASE):
        logger.warning("coverage guard after %s: %s", module, note)
    findings: Sequence[str] = [
        *check(conn, MANIFEST, phase=CURRENT_PHASE),
        *check_module_edges(conn),
    ]
    if findings:
        raise GuardFailed(
            f"coverage guard after {module}: {len(findings)} finding(s):\n  "
            + "\n  ".join(findings)
        )
