# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the database may contain: ADR 0014's manifest, pinned by hand.

Every value here is written out, never read from the database it is checked against.

* **Roles** (architecture section 2; ADR 0014 *Amendments* item 3; ADR 0010 point 7a): every role
  with its attributes, its memberships and the phase it is created in. A role of a later phase
  must be absent.
* **Tables**: every relation an application role may reach, mapped to the pinned expression of
  its ``FOR ALL`` policy and, where it has one, of its ``FOR SELECT`` read policy (as Postgres 16
  deparses each), plus the allowlist of global tables with no tenant wall. Those are the only two
  policies a table may carry; anything else on it is a finding. Module tasks add their tables here
  in the same change as the migration that creates them.
* **Definers**: every function of contracts README list A (A1-A110, the fourteen
  ``purge_tenant_rows``), ADR 0014's and ADR 0006 A3's, keyed by full signature as
  ``p.oid::regprocedure`` prints it with ``search_path = pg_catalog``. A pin is **due** when its
  phase has been reached *and* its migration has been applied; a due pin must exist and match, and
  every other pin must be absent. The expected body is parsed from the named migration's text.

``migration`` is ``<module>/<revision>``. Revisions not yet written by a module task carry the
plan's name for them; those of later phases carry ``<module>/phase<N>`` until their task names them.
Owners and ``EXECUTE`` lists of later-phase pins follow list A where it names them and are
provisional where it does not (their module task confirms them).
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Literal

from oaf_api.db.migrations import EXTERNAL_MIGRATION_ORDER

Volatility = Literal["i", "s", "v"]


@dataclass(frozen=True, kw_only=True)
class DefinerPin:
    """One ``SECURITY DEFINER`` function. ``owner`` owns it; ``executable_by`` are its grantees."""

    signature: str
    owner: str
    executable_by: frozenset[str]
    proconfig: str = "search_path=pg_catalog"
    volatility: Volatility
    phase: int
    migration: str
    # Grantees whose ``EXECUTE`` a **later** revision than ``migration`` grants: role -> that
    # revision. Each is owed only once its revision has run. Without this an existing database
    # fails the guard at every pass before that revision -- the function is there, the grant is
    # not yet -- while a fresh database, where the function does not exist at those passes, never
    # sees it (oaf-api#194). Every role named here is also in ``executable_by``.
    granted_later: tuple[tuple[str, str], ...] = ()
    # The revision that **drops** this function, when a later one replaces it under another
    # signature: the pin is owed from ``migration`` until ``dropped_by`` has run, and the function
    # must be absent after. Without it a database upgraded from a release that shipped the
    # function fails every pass between the two -- the function is there and nothing pins it --
    # and an earlier chain cannot drop it on the way, because no other module's migration may name
    # this one's schema (oaf-api#124: ``m03_vault.destroy_tenant_keys_for`` moved to ``oaf``).
    dropped_by: str | None = None
    # The earlier revision that created this same signature, when ``migration`` replaces it in
    # place (``CREATE OR REPLACE``) and that earlier revision shipped in a release. From
    # ``replaces`` until ``migration`` has run the function is owed **as ``replaces`` defined
    # it** -- its body and its being present -- and from ``migration`` on as ``migration`` does.
    # Without it a database upgraded from that release fails every guard pass between the two
    # chains, because the function is there while the pin names a revision that has not run yet,
    # and an earlier chain cannot replace it on the way (oaf-api#125: A107 and A43 are in v0.1.0,
    # and their chains run after others' passes). Owner, grants and configuration are the pin's
    # either way: a replacement in place keeps them.
    replaces: str | None = None
    # Earlier revisions still, for a function replaced in place more than once, **oldest first**:
    # ``replaces`` is the one immediately before ``migration``, and these are the ones before that.
    # A database upgraded from a release that shipped one of them, and not ``replaces``, owes that
    # one's body until ``replaces`` has run (oaf-api#242: A107 was ``0004``'s in v0.1.0 and
    # ``0008``'s in v0.2.0, and both releases upgrade to the same head).
    replaces_earlier: tuple[str, ...] = ()
    # What the function returns, exactly as ``pg_get_function_result(oid)`` prints it with
    # ``search_path = pg_catalog`` (oaf-api#25). ``None`` pins nothing. Checked whenever the
    # signature is present, due or not: the shape of a result is a property of the signature, and
    # a body digest alone cannot say "returns only these columns" for a definer whose text this
    # repository does not hold. It is how ``nc-firing-outcome-tenant-return`` and
    # ``nc-sweep-claim-returns-run-input`` fail: a definer whose contract says what it returns,
    # widened to return a tenant id or a run's input.
    result: str | None = None
    # The result owed while a replacement in place is still pending, for a function whose
    # ``replaces`` or ``replaces_earlier`` revision returned a different shape: revision -> what
    # ``pg_get_function_result`` printed after it. Without it a database upgraded from a release
    # that shipped the earlier shape fails every guard pass before ``migration`` runs, on a result
    # that is exactly what that release wrote (oaf-api#401: A9 gained ``expires_at`` in 0030, and
    # v0.7.3 shipped 0022's). A revision not named here owes ``result`` itself.
    results_earlier: tuple[tuple[str, str], ...] = ()
    # Bodies a revision wrote **as it shipped in a release**, when that revision's text was edited
    # afterwards: revision -> the ``exact-v1`` digest of the body the shipped text created. The
    # guard owes a function the body its owed revision's text says, byte for byte, and a database
    # that ran the shipped text holds the shipped body; nothing re-runs a migration that has run,
    # so without this every such database fails ``oaf-admin upgrade`` at the first guard pass,
    # on a body that is exactly what the release wrote. Measured on the 2026-12-06 history
    # rewrite: m02_tenancy/0014's SQL comments were edited (a name taken out, then a line
    # re-wrapped), and the upgrade from the release before it refused with ``body differs``.
    # A digest rather than the text, so the shipped words need not stay in the tree; still exact,
    # so a body that is neither is a finding. Owed only while that revision is the owed one: once
    # a later revision replaces the function, its own text decides.
    shipped_bodies: tuple[tuple[str, str], ...] = ()

    def shipped_digests(self, revision: str) -> frozenset[str]:
        """Digests of the bodies ``revision`` wrote as it shipped, when its text changed after."""
        return frozenset(digest for rev, digest in self.shipped_bodies if rev == revision)

    def result_due(self, done: Callable[[str], bool]) -> str | None:
        """The result this function is owed as, given what ``done`` says has run."""
        if self.result is None:
            return None
        return dict(self.results_earlier).get(self.due_migration(done), self.result)

    def due_migration(self, done: Callable[[str], bool]) -> str:
        """The revision whose text this function is owed as, given what ``done`` says has run."""
        if self.replaces is None or done(self.migration):
            return self.migration
        for earlier in (*self.replaces_earlier, self.replaces)[::-1]:
            if done(earlier):
                return earlier
        return self.migration

    # Grantees a **later** revision takes ``EXECUTE`` away from: role -> that revision. Each is
    # owed from ``migration`` until its revision has run, and is a finding after (oaf-triggers#24:
    # the firing-job dequeue and finish move from ``oaf_worker`` to ``oaf_triggers_worker``).
    # Without it a database upgraded from a release that granted the role fails every pass before
    # the revoking revision, and a fresh one could not say the role must be gone after it. No role
    # named here is in ``executable_by``.
    revoked_later: tuple[tuple[str, str], ...] = ()

    def grantees_due(self, done: Callable[[str], bool]) -> frozenset[str]:
        """``executable_by`` less the later grants whose revision ``done`` says has not run, plus
        the roles a later revision revokes from, until it has run."""
        return (
            self.executable_by - {role for role, rev in self.granted_later if not done(rev)}
        ) | {role for role, rev in self.revoked_later if not done(rev)}


@dataclass(frozen=True, kw_only=True)
class RolePin:
    """One database role.

    ``member_of``: the roles it can use (a grant with SET or INHERIT), exact; ``inherit`` is the
    option on each. ``admin_of``: roles it holds with ADMIN OPTION only (no SET, no INHERIT), so it
    can grant them but not use them, exact.
    """

    name: str
    login: bool
    superuser: bool = False
    createdb: bool = False
    createrole: bool = False
    bypassrls: bool = False
    replication: bool = False
    member_of: frozenset[str] = frozenset()
    inherit: bool = True
    admin_of: frozenset[str] = frozenset()
    phase: int = 1

    @property
    def password_file(self) -> bool:
        """Logins get a password file on the secrets volume, except the operator-held one."""
        return self.login and self.name != MAINT


@dataclass(frozen=True, kw_only=True)
class TablePin:
    """A reachable table and its policies. ``migration`` ``None`` means required unconditionally.

    ``policy`` is the table's ``FOR ALL`` policy, named ``policy_name``: it decides every
    ``INSERT``, ``UPDATE`` and ``DELETE``, in both directions (``USING`` and ``WITH CHECK``). A
    table may carry **one further policy**, ``read_policy``, named ``read_policy_name`` and
    created ``FOR SELECT``, which widens reads alone -- a ``FOR SELECT`` policy has no
    ``WITH CHECK`` to widen a write with, and Postgres cannot be asked for one. Those two are the
    whole of what a table may have -- apart from the pinned ``FOR UPDATE`` policy below, which
    only M3's two key tables carry -- and any other policy, or one of these under another name,
    is a finding (oaf-api#235).

    **Why a table needs two** (oaf-api#235): one policy is one expression for reads and writes, so
    "a delegation may read these rows" and "a delegation may not rewrite them" could not both be
    said. M4's ``providers`` is the case -- contract M04 section 2b admits a publisher's delegation
    to ``get_provider``, and ``oaf_app`` holds ``UPDATE`` on the table, so under a single tenant
    wall a delegation could rewrite the buyer's ``base_url`` or ``secret_id`` and send the buyer's
    provider key to a host the publisher chose. Split, the wall refuses a delegation every write
    and the read policy admits it to the rows section 2b names.

    ``policy_by``: the later revision that replaced the table's policy with ``policy``; until it
    has run, the table is owed ``policy_before``, the expression its creating migration wrote.
    Without it a database upgraded from a release that shipped the earlier policy fails every
    guard pass between the two -- the table is there with the old expression while the pin names
    the new one (oaf-api#126: the delegation refusals on M1's, M2's and M3's tenant tables).
    ``read_policy_by`` is the same gate for the read policy, and is what makes adding one to a
    shipped table a migration rather than a cliff: before it has run the table is owed its one
    policy and no other, and after it, both.
    """

    policy: str
    migration: str | None
    policy_before: str | None = None
    policy_by: str | None = None
    read_policy: str | None = None
    read_policy_by: str | None = None
    policy_name: str = "tenant_wall"
    read_policy_name: str = "tenant_read"
    # The expressions a table carried **between** ``policy_before`` and ``policy``, oldest first:
    # ``(revision, expression it wrote)``. A table whose wall has been replaced twice (the plain
    # wall, then the delegation refusal of oaf-api#126, then the ``file_link`` refusal of
    # oaf-api#391) is owed the newest of these whose revision has run, so a database upgraded
    # from any release in between is owed what that release shipped.
    policy_steps: tuple[tuple[str, str], ...] = ()
    # The same for the read policy: before ``read_policy_by`` has run, the newest step whose
    # revision has run, or no read policy at all if none has.
    read_policy_steps: tuple[tuple[str, str], ...] = ()
    # A third policy, ``FOR UPDATE``, named ``update_policy_name``, with its own USING
    # (``update_policy``) and WITH CHECK (``update_policy_check``), owed once ``update_policy_by``
    # has run and refused before. Only M3's two key tables carry one (oaf-api#404): an upload
    # through a ``PUT`` link locks ``tenant_key_state`` ``FOR SHARE`` (which asks the UPDATE
    # policies' USING) and counts its encryption on ``tenant_keys``, and neither may be any wider
    # than that -- the wall refuses the link every INSERT and DELETE.
    update_policy: str | None = None
    update_policy_check: str | None = None
    update_policy_by: str | None = None
    update_policy_name: str = "link_update"
    # The revisions that later **dropped** the read policy and the ``FOR UPDATE`` policy: from
    # each on, that policy is refused again. M3's two key tables carry both (oaf-api#405), when
    # A168 took over the statements their PUT-link policies admitted; a database upgraded from a
    # release in between is still owed them until that revision has run.
    read_policy_dropped_by: str | None = None
    update_policy_dropped_by: str | None = None
    # The phase the table arrives in. A table of a later phase than the guard's is refused, as a
    # definer is; one of a phase with a landing revision (``PHASE_HEADS``) is owed only once its
    # module has landed at that phase, and refused before (oaf-api#25, rules.md 15).
    phase: int = 1

    def __post_init__(self) -> None:
        if self.read_policy_by is not None and self.read_policy is None:
            raise ValueError("a TablePin with read_policy_by needs read_policy")
        if self.policy_name == self.read_policy_name:
            raise ValueError(f"both policies of a table named {self.policy_name!r}")
        # The half-move, refused at construction rather than left to a per-manifest test: the
        # plain tenant wall already admits every credential of the tenant, so nothing can be
        # wider than it and a read policy beside it is dead letter. A pin in that shape is a
        # split somebody started and did not finish -- the read is there and the wall still lets
        # the delegation write -- which is exactly the state this class exists to make sayable.
        if self.read_policy is not None and self.policy in (TENANT_WALL, TENANT_WALL_NO_LINK):
            raise ValueError("a read policy beside the plain tenant wall widens nothing")
        if self.policy_steps and self.policy_by is None:
            raise ValueError("a TablePin with policy_steps needs policy_by")
        if self.read_policy_steps and self.read_policy_by is None:
            raise ValueError("a TablePin with read_policy_steps needs read_policy_by")
        if (self.update_policy is None) != (self.update_policy_by is None):
            raise ValueError("a TablePin's update_policy and update_policy_by go together")
        if self.update_policy is not None and self.update_policy_check is None:
            raise ValueError("a TablePin's update_policy needs its WITH CHECK pinned too")
        if len({self.policy_name, self.read_policy_name, self.update_policy_name}) != 3:
            raise ValueError("two policies of a table share a name")
        if self.read_policy_dropped_by is not None and self.read_policy is None:
            raise ValueError("a TablePin with read_policy_dropped_by needs read_policy")
        if self.update_policy_dropped_by is not None and self.update_policy is None:
            raise ValueError("a TablePin with update_policy_dropped_by needs update_policy")

    def update_policy_due(self, done: Callable[[str | None], bool]) -> tuple[str, str] | None:
        """``(USING, WITH CHECK)`` of the ``FOR UPDATE`` policy owed, or ``None`` if none is."""
        if self.update_policy is None or self.update_policy_check is None:
            return None
        if not done(self.update_policy_by):
            return None
        if self.update_policy_dropped_by is not None and done(self.update_policy_dropped_by):
            return None
        return self.update_policy, self.update_policy_check

    def policy_due(self, done: Callable[[str | None], bool]) -> str:
        """The expression owed, given what ``done`` says has run."""
        if self.policy_by is not None and not done(self.policy_by):
            if self.policy_before is None:
                raise ValueError("a TablePin with policy_by needs policy_before")
            for revision, expression in reversed(self.policy_steps):
                if done(revision):
                    return expression
            return self.policy_before
        return self.policy

    def read_policy_due(self, done: Callable[[str | None], bool]) -> str | None:
        """The read policy's expression owed, or ``None`` when the table is owed no read policy.

        ``read_policy_by`` not yet run answers ``None``, so the policy is **refused** until its
        migration has run and required after: the one shape under which neither a fresh database
        nor one upgraded from the previous release has a pass where the catalogue and the pin
        disagree.
        """
        if self.read_policy is None:
            return None
        if self.read_policy_dropped_by is not None and done(self.read_policy_dropped_by):
            return None
        if self.read_policy_by is not None and not done(self.read_policy_by):
            for revision, expression in reversed(self.read_policy_steps):
                if done(revision):
                    return expression
            return None
        return self.read_policy


@dataclass(frozen=True, kw_only=True)
class SchemaUsagePin:
    """The roles one migration grants ``USAGE`` on one schema.

    One pin per (migration, schema), so each pin reads against the `GRANT USAGE ON SCHEMA` lines
    of the migration it names, and the delivery gate works exactly as it does for a definer: the
    guard runs after every module's upgrade, so a pin whose migration has not run yet is not
    required. The check unions the delivered pins per schema and compares with the live ACL.

    **Why this is pinned at all** (oaf-api#186): `EXECUTE` on a function in a schema a role cannot
    enter is dead letter. `m03_vault.enqueue_event_job` and `m13_observability.enqueue_event_job`
    held `EXECUTE` on `oaf.enqueue_event_job_row` and raised `permission denied for schema oaf` on
    every call, for as long as both had existed. The guard pinned the `EXECUTE` and could not see
    it. M2 hit the same fault and fixed it for M2 alone; M3's and M13's migrations each carry a
    comment saying M1's migration grants this USAGE, which is **false** — M1's grant names M1's
    own event-job role. A comment no test reaches is what kept it invisible, so the fix is a pin
    and not a third comment.
    """

    schema: str
    roles: frozenset[str]
    # ``None`` means "always required", as it does for a ``TablePin``: a fixture schema built by a
    # test rather than by a migration.
    migration: str | None
    # The revision that revokes it again: owed from ``migration`` until this has run, and
    # promised by nobody after (oaf-api#124: ``oaf_tenancy`` on ``m03_vault``).
    #
    # A grant has a **lifetime**, not a start. For an external module there was no ordering to
    # express the end with until oaf-api#192 published their chain -- delivery took the head alone,
    # so a pin simply stopped being due when they moved on, which hid the need for an end and made
    # every later revision of theirs a cliff. With ancestry, ``migration`` is "from here" and this
    # is "to here", for their chains and ours alike.
    #
    # ``is not None`` at every use, never ``delivery.done(pin.revoked_by)`` alone: ``done(None)``
    # answers **True**, which is right for ``migration=None`` (a fixture pin is always required)
    # and exactly wrong here, where ``None`` means the grant has no end. The same helper, opposite
    # meanings for the same argument.
    revoked_by: str | None = None


TriggerEvent = Literal["INSERT", "UPDATE", "DELETE", "TRUNCATE"]


@dataclass(frozen=True, kw_only=True)
class TriggerPin:
    """A trigger a table's protection depends on, and the function it calls (oaf-api#444).

    A guard trigger is protection only while it exists, is enabled, fires at the pinned timing on
    the pinned events for every row with no ``WHEN`` clause and no column list, and calls the pinned
    function with the body the reviewed migration wrote. Each of those can change without any grant
    changing, so the privilege checks see none of it.

    ``migration`` is the revision that creates the trigger and the function; the function's body is
    compared against what that revision defines (its text for our own chains, the published digest
    for an external one). ``function_digest`` stands in for that only when ``migration`` is
    ``None``, which is a test fixture's pin.
    """

    table: str  # schema.table
    name: str
    timing: Literal["BEFORE", "AFTER"]
    events: frozenset[TriggerEvent]
    function: str  # the regprocedure text, e.g. ``m09_orchestrator.run_caps_operator_only()``
    migration: str | None
    function_digest: str | None = None
    # The earlier revision that created the trigger and its function, when ``migration`` replaces
    # the function in place (``CREATE OR REPLACE``), as ``DefinerPin.replaces``: the trigger is
    # owed from ``replaces`` on, with the body ``replaces`` wrote until ``migration`` has run and
    # the body ``migration`` wrote from then (OpenAgenticFramework#34: the frozen-row triggers).
    replaces: str | None = None
    # Earlier revisions still, **oldest first**, as ``DefinerPin.replaces_earlier``: ``replaces``
    # is the one immediately before ``migration``, and these are the ones before that.
    replaces_earlier: tuple[str, ...] = ()

    @property
    def revisions(self) -> tuple[str | None, ...]:
        """Every revision that wrote the function's body, newest first. The newest one that has
        run is the one body a database owes; with none run the trigger is not due yet."""
        if self.replaces is None:
            return (self.migration,)
        return (self.migration, self.replaces, *reversed(self.replaces_earlier))


@dataclass(frozen=True)
class Manifest:
    roles: tuple[RolePin, ...]
    application_roles: frozenset[str]
    tables: dict[str, TablePin] = field(default_factory=dict)
    global_tables: frozenset[str] = frozenset()
    definers: tuple[DefinerPin, ...] = ()
    schema_usage: tuple[SchemaUsagePin, ...] = ()
    # Roles that may hold no privilege on any relation, column or sequence (``TABLELESS_ROLES``).
    tableless_roles: frozenset[str] = frozenset()
    # Installation-scope tables no application role may reach at all, name -> the revision that
    # creates them (``INSTALLATION_TABLES``): owed present once it has run, and never reachable.
    installation_tables: dict[str, str] = field(default_factory=dict)
    # The one exception to that: installation table -> application role -> the revision that
    # grants it (``INSTALLATION_TABLE_LOGINS``). Admitted from that revision on and refused before
    # it; what it may hold there is its ``bounded_roles`` entry.
    installation_table_logins: dict[str, dict[str, str]] = field(default_factory=dict)
    # Per module schema, the revision that lands it at each phase (``PHASE_HEADS``).
    phase_heads: dict[str, dict[int, str]] = field(default_factory=dict)
    # Owner roles whose table privileges are bounded from above (``BOUNDED_ROLES``): role ->
    # relation -> the privileges it may hold there. Anything else it holds is a finding.
    bounded_roles: dict[str, dict[str, frozenset[str]]] = field(default_factory=dict)
    # Roles whose privileges on some relations are column grants and nothing wider
    # (``COLUMN_BOUNDED_ROLES``): role -> relation -> the columns it may hold a privilege on. A
    # table-level grant there, or a privilege on any other column, is a finding.
    column_bounded_roles: dict[str, dict[str, frozenset[str]]] = field(default_factory=dict)
    # A column bound a **later** revision brings in, by narrowing a table grant an earlier one
    # made (``COLUMN_BOUNDED_FROM``): role -> relation -> that revision. Owed once it has run, and
    # not before: an install between this release's migrate pass and that revision still holds
    # the earlier, wider grant, which is the prior state and not drift.
    column_bounded_from: dict[str, dict[str, str]] = field(default_factory=dict)
    # The same bound for **one privilege** on a relation where the role holds others at table
    # level (``COLUMN_BOUNDED_PRIVILEGES``): role -> relation -> privilege -> the columns it may
    # hold that privilege on. A table-level grant of that privilege, or it on any other column,
    # is a finding.
    column_bounded_privileges: dict[str, dict[str, dict[str, frozenset[str]]]] = field(
        default_factory=dict
    )
    # The same for one privilege, where the relation's other bounds were owed before that revision
    # (``COLUMN_BOUNDED_PRIVILEGES_FROM``): role -> relation -> privilege -> the revision.
    column_bounded_privileges_from: dict[str, dict[str, dict[str, str]]] = field(
        default_factory=dict
    )
    # The roles that bypass the tenant wall and have no ``bounded_roles`` entry, each with the
    # reason (``UNBOUNDED_BYPASS_ROLES``). Any other one without an entry is a finding.
    unbounded_bypass_roles: dict[str, str] = field(default_factory=dict)
    # Triggers a table's protection depends on (``TRIGGERS``): owed present, enabled and exactly as
    # pinned once their revision has run, with the function's body as that revision wrote it.
    triggers: tuple[TriggerPin, ...] = ()


# --------------------------------------------------------------------------------------- roles

OWNER = "oaf_owner"
APP = "oaf_app"
WORKER = "oaf_worker"
AUTH = "oaf_auth"
MAINT = "oaf_maint"
VAULT_SERVICE = "oaf_vault_service"
NOTIFY = "oaf_notify"
FILES = "oaf_files"
# The one-shot installer's login (oaf-api#133, coordinator ruling on #133 2026-11-05). **Not an
# application role**: no service runs as it, it holds nothing on any table, and its whole authority
# is two EXECUTEs that stop working the moment setup is finished.
FIRSTBOOT = "oaf_firstboot"
FLEET = "oaf_fleet"
MINTING = "oaf_minting"
TENANCY = "oaf_tenancy"
CROSSMINT = "oaf_crossmint"
VAULT_LIFECYCLE = "oaf_vault_lifecycle"
VAULT_WEBHOOK = "oaf_vault_webhook"
VAULT_LINK = "oaf_vault_link"
OPERATOR_CHECK = "oaf_operator_check"
SECRET_READER = "oaf_installation_secret_reader"
PURGE = "oaf_purge"
INVITATION_ACCEPT = "oaf_invitation_accept"
# A110's owner (ruled 2026-11-01): the events of an acceptance, in the inviting tenant's outbox.
MEMBERSHIP_EVENTS = "m01_identity_membership_events"
VAULT_JOB_OWNER = "oaf_vault_job_owner"
# The owner of M3's installation-scope definers (contract M03, *Installation-scope writes*; owner
# decision 2026-11-01): the master key's life, which no application role can write directly.
VAULT_INSTALLATION = "oaf_vault_installation"
DATA_MIGRATION = "oaf_data_migration"
# The scheduled-job runner (owner decision D1 option A, OpenAgenticFramework#42): the login of
# ``oaf-sweeper`` (oaf-api#24). It holds CONNECT, USAGE on the schemas its definers live in, and
# EXECUTE on the sweeping definers -- no privilege on any table, column or sequence, which the guard
# checks (``Manifest.tableless_roles``).
SWEEPER = "oaf_sweeper"
# The owner of oaf.sweep_internal_idempotency() (oaf-api#103). The tenant idempotency table is
# FORCE row-level security, which binds its owner too, and the sweep carries no tenant credential:
# an owner that cannot bypass the wall would delete nothing and report success.
INTERNAL_SWEEP = "oaf_internal_sweep"
# The installation-maintenance services' own logins (oaf-api#402; coordinator ruling on
# OpenAgenticFramework/OpenAgenticFramework#71, 2026-11-16). No service logs in as ``oaf_maint``,
# whose password is printed once and stored nowhere (ADR 0010 point 7a): each of these gets a
# password file from bootstrap like every other service login, and exactly the grants its code
# calls. Each is named after the process that logs in as it, as ``oaf_sweeper`` is.
#
# ``oaf-files-maintenance`` (oaf-api#398): the grace-end purge, M18's tombstone purge and health,
# and the installation sweep's read of ``installation_objects``. BYPASSRLS for one reason: the
# grace-end purge asks whether a module with tables and no purge yet holds a row of the tenant
# (``m02_tenancy.purge._holds_rows``), and under the tenant wall a maintenance call with no
# credential sees none, which would read as "nothing there" and strand the rows. Its reach is
# bounded to ``SELECT (tenant_id)`` on exactly those tables (``COLUMN_BOUNDED_ROLES``).
FILES_MAINTENANCE = "oaf_files_maintenance"
# ``oaf-orchestrator-consumers`` (oaf-orchestrator#39): A85 and its cursor row. It reads M2's
# outbox through A76 as ``oaf_worker``, which it keeps; this login is the apply half only.
ORCHESTRATOR_CONSUMERS = "oaf_orchestrator_consumers"
# oaf-runner's maintenance jobs (oaf-runner#52): A86 for the tenancy consumer, A87, A88 and the
# live-row check for the sweeper.
RUNNER_MAINTENANCE = "oaf_runner_maintenance"
#: The logins oaf-api#402 added to a phase 2 install. ``oaf-migrate bootstrap`` adds them to an
#: install that lacks only these (``bootstrap._maintenance_logins_upgrade``).
MAINTENANCE_LOGINS = frozenset({FILES_MAINTENANCE, ORCHESTRATOR_CONSUMERS, RUNNER_MAINTENANCE})
# oaf-triggers' own logins (oaf-triggers#24; coordinator ruling 2026-11-17: triggers gets its own
# logins, as oaf-api#406 gave the other services). ``oaf_triggers_maintenance`` is the tenancy
# lifecycle consumer's apply half: A89 and ``m11_triggers.lifecycle_cursor``, nothing else; it
# reads M2's outbox through A76 as ``oaf_worker``, as M9's consumer does.
# ``oaf_triggers_worker`` is the firing loop's: A81, ``oaf.dequeue_firing_job`` and
# ``oaf.finish_firing_job`` (whose bodies refuse every other session user), and under a firing
# job's credential the reads and the outcome write of its firing. ``oaf_worker`` is shared by four
# services, so it no longer takes a firing job.
TRIGGERS_MAINTENANCE = "oaf_triggers_maintenance"
TRIGGERS_WORKER = "oaf_triggers_worker"
TRIGGERS_LOGINS = frozenset({TRIGGERS_MAINTENANCE, TRIGGERS_WORKER})
# The admission cache's own login (oaf-api#460): the API process polls M1's and M2's outboxes
# through their A76 to invalidate cached admissions, across every tenant and with no credential.
# Those two readers were the API login's, so a tenant's session could call them; a check in their
# bodies on the session's tenant settings is no boundary, because ``oaf_app`` can clear them. So the
# poll has a login of its own, used only by the cache's engine, which holds CONNECT, USAGE on the
# two schemas and EXECUTE on the two readers, and nothing else: no table, no other definer.
ADMISSION = "oaf_admission"
ADMISSION_LOGINS = frozenset({ADMISSION})
#: The logins added to a phase 2 install after it was first deployed, one set per release that
#: added them, oldest first. ``oaf-migrate bootstrap`` adds a set only whole, and only with every
#: later set (``bootstrap._maintenance_logins_upgrade``): an install from before a set lacks it and
#: every set after it, and anything else is a login dropped after deployment.
ADDED_LOGINS: tuple[frozenset[str], ...] = (MAINTENANCE_LOGINS, TRIGGERS_LOGINS, ADMISSION_LOGINS)
# Later phases. The four marked provisional are not named by the contracts ("M9's function
# owner", "a minimal M9 role", "M11's function owner", "a minimal M5 role", "M18's table-owner
# role", M10's sweeper owner); their module task confirms or renames them.
# A143 and A144's owner (M10 section 1, RA1): the egress allowlist's only writer. NOLOGIN
# and deliberately NOT bypassrls -- both egress tables are installation-scope with no
# row-level security, so nothing needs it (oaf-runner#18, ruled 2026-11-03 security check).
EGRESS_WRITER = "oaf_egress_writer"
# A139 and A140's owner (M01 section 2; ruled 2026-11-03, oaf-api#131): the signed-in user's own
# profile read and write. NOLOGIN and NOT bypassrls -- ``m01_identity.users`` and ``two_factor``
# are global tables with no row-level security, so nothing needs it. Column grants only: the
# profile columns and ``two_factor.enrolled_at``, never ``password_hash`` or the sealed seed.
PROFILE_OWNER = "oaf_profile_owner"
# A130's owner (oaf-api#16): revoking an API key revokes the credential and the key row together,
# which no single existing role could do -- oaf_app has no privilege on oaf.credentials. NOLOGIN and
# NOT bypassrls, deliberately: m01_identity.api_keys carries tenant_wall with USING *and* WITH
# CHECK, so a non-bypassing owner cannot see or touch another tenant's key, and that is what lets
# unknown, revoked and other-tenant all answer one 404. Column grants only; it never reads a hash.
KEY_REVOKER = "oaf_key_revoker"
# A133's and A134's owner (oaf-api#16; A134 added by oaf-api#226). NOLOGIN NOBYPASSRLS: the
# installation settings are a one-row global table with no row-level security. Column grants only,
# and no privilege on any m03_vault table, nor any M13 privilege -- A134 asks A142 about a secret
# handle rather than reading an m03_vault table (R24-R38). A142 is in the authority schema this
# role already holds USAGE on, so asking costs it one EXECUTE and nothing on M3's schema; the
# reason A142 is there and not in m03_vault is in m03_vault/0011_sign_in_provider_check.
SETTINGS_WRITER = "oaf_auth_settings_writer"
# The owner of m01_identity.issue_member_reset_token, the one definer behind
# createPasswordResetLink (M01 section 2; coordinator design ruling 2026-11-04, oaf-api#232).
# NOLOGIN and NOT bypassrls -- oaf.memberships and M1's users, operators, two_factor and
# email_tokens all carry no row-level security, so the cross-tenant membership check reads what it
# needs without crossing a wall. Column grants where a column list says anything: SELECT (id,
# email) on users and never password_hash, and on email_tokens INSERT, DELETE and SELECT (user_id,
# purpose, used_at) only -- the DELETE retires the target's older unused resets (M01 amendment 24)
# and the three columns are what its WHERE reads -- so it writes a token hash and cannot read one
# back.
RESET_LINK = "oaf_reset_link"
# The owner of ``oaf.tenant_two_factor_policy(uuid)``, ``oaf.owns_a_publisher_tenant()``
# (oaf-api#228) and ``oaf.current_session_enrolment_required()`` (oaf-api#91, which also adds its
# three column grants). NOLOGIN and BYPASSRLS, because the one table it exists to read --
# m01_identity.tenant_auth_policy -- carries FORCE row-level
# security keyed on the presented credential's tenant, which is the tenant being switched FROM; a
# non-bypassing owner would read nothing for the tenant being switched TO and answer "no second
# factor required" for every tenant. The body confines itself to the caller's own membership.
# Column grants only; it reads no hash but the one its transaction is scoped to.
FACTOR_POLICY = "oaf_factor_policy"
# A131's and A132's owner (M01 section 2; contract M17 sections 2c and 3; oaf-api#242): the first
# admin's rows and the operator's recovery. No application role can write any of them -- M1's
# users, operators, login_methods, login_attempts, two_factor, refresh_tokens and
# second_factor_attempts are granted to ``oaf_auth`` alone and these two operations are served by
# the API as ``oaf_app`` -- so the writes are definers and this owner is what holds the grants.
# NOLOGIN and NOT bypassrls: every table its bodies touch is global or in the authority schema and
# carries no row-level security, so nothing needs it. Column grants where a column list says
# anything, and it reads no hash of any kind -- ``users.password_hash`` is INSERT and UPDATE and
# never SELECT, and ``oaf.credentials`` is reached only through A11. Created by bootstrap, because
# oaf/0015 grants it its authority-schema reads before M1's chain hands it the two definers.
SETUP_WRITER = "oaf_setup_writer"
LINK_LOOKUP = "m18_link_lookup"
LINK_AUDIT = "m13_observability_link_audit"
RUN_EVENTS_READER = "m09_orchestrator_run_events_reader"
M09_DEFINER = "m09_orchestrator_definer"  # provisional
M09_RUN_CHECK = "m09_orchestrator_run_check"  # provisional
M10_DEFINER = "m10_runner_definer"  # provisional
M11_DEFINER = "m11_triggers_definer"  # provisional
# A39's and A96's owner (list A rows 39 and 96; oaf-api#39). BYPASSRLS: the OAuth callback carries
# no tenant credential, so under FORCE row-level security a non-bypassing owner would find no flow.
# Bounded by its grants instead (``BOUNDED_ROLES``): oauth_flows, connections and oauth_apps only,
# by column, and EXECUTE on A95.
M05_OAUTH = "m05_tools_oauth"
# A19's and A82's owner (oaf-api#39): the due-refresh scan reads every tenant's connections with no
# credential, so it bypasses the wall for the reason M05_OAUTH does, and is bounded the same way:
# four connection columns, the tenant's state, and a refresh job's three columns of ``oaf.jobs``.
M05_REFRESH = "m05_tools_refresh"
M18_OWNER = "m18_files_owner"  # provisional

# Every module that writes an outbox (contracts README *Event consumers*), with its first phase.
EMITTING_MODULES: dict[str, int] = {
    "m01_identity": 1,
    "m02_tenancy": 1,
    "m03_vault": 1,
    "m04_providers": 1,
    "m13_observability": 1,
    "m09_orchestrator": 2,
    "m10_runner": 2,
    "m11_triggers": 2,
    "m18_files": 2,
    # Phase 3's events, shipped by this phase 2 release ahead of their phase as M5's purge was
    # (oaf-api#39; ``_PURGE_AHEAD``): its reader and event-job owners are created with the phase 2
    # roster, and its A76 and A77 are pinned at phase 2 from ``M05_DEFINERS``.
    "m05_tools": 2,
    # Phase 3's events, shipped by this phase 2 release ahead of their phase as M6's purge was
    # (oaf-api#45; ``_PURGE_AHEAD``): its reader and event-job owners are created with the phase 2
    # roster, and its A76 and A77 are pinned at phase 2 from ``M06_DEFINERS``.
    "m06_agents": 2,
    # Phase 3's events, shipped by this phase 2 release ahead of their phase as M5's and M6's were
    # (oaf-api#52; ``_PURGE_AHEAD``): its reader and event-job owners are created with the phase 2
    # roster, and its A76 and A77 are pinned at phase 2 from ``M15_DEFINERS``.
    "m15_assistant": 2,
    # Phase 4's events, shipped by this phase 2 release ahead of their phase as M15's were
    # (oaf-api#70; ``_PURGE_AHEAD``): its reader and event-job owners are created with the phase 2
    # roster, and its A76 and A77 are pinned at phase 2 from ``M08_EVENT_DEFINERS``.
    "m08_workflows": 2,
    "m14_templates": 5,
}

# ``oaf_sweeper`` is one since it became a login (oaf-api#24): a service runs as it, so it gets
# every check an application role gets -- it owns nothing, holds no TEMP and no CREATE, and every
# definer it can execute is allowlisted for it by name.
# The maintenance logins are application roles for the same reason (oaf-api#402).
APPLICATION_ROLES = frozenset(
    {APP, WORKER, AUTH, VAULT_SERVICE, NOTIFY, FILES, SWEEPER, ADMISSION}
    | MAINTENANCE_LOGINS
    | TRIGGERS_LOGINS
)
# Roles that must hold no privilege on any table, view, column or sequence at all (oaf-api#24):
# everything they do is a definer's body. Stricter than the application-role checks, which allow a
# grant on a pinned, walled table. The runner's maintenance login calls definers only
# (oaf-runner#56). The orchestrator's is bounded instead (``BOUNDED_ROLES``): it reads and moves
# ``lifecycle_cursor`` directly (oaf-orchestrator#44), admitted on that one installation table by
# ``INSTALLATION_TABLE_LOGINS``.
TABLELESS_ROLES = frozenset({SWEEPER, RUNNER_MAINTENANCE})


def _login(name: str, **kw: object) -> RolePin:
    return RolePin(name=name, login=True, **kw)  # type: ignore[arg-type]


# Every owner a phase 2 migration hands a definer to, in oaf-api's chains (M3's file-key and
# webhook definers, M13's link audit, M18's link lookup, upload completion and A76/A77) and in the
# chains oaf-orchestrator, oaf-runner and oaf-triggers run as ``oaf_owner`` (A76 run events, A101,
# the M10 and M11 function owners, their A76/A77): the ADMIN OPTION grants this release adds to
# ``oaf_owner`` (oaf-api#25). Pinned per phase like ``member_of``: the role check asks for a grant
# on a role only once that role's phase has come. Named as a set because bootstrap's phase
# advance accepts exactly these missing and nothing else (oaf-api#25 review).
OWNER_ADMIN_ADDED_AT_PHASE_2 = frozenset(
    {
        VAULT_LINK,
        VAULT_WEBHOOK,
        LINK_LOOKUP,
        LINK_AUDIT,
        RUN_EVENTS_READER,
        M09_RUN_CHECK,
        M10_DEFINER,
        M11_DEFINER,
        M18_OWNER,
        # oaf-api#39: M5's definer owners, ahead of phase 3 with the module's tables.
        M05_OAUTH,
        M05_REFRESH,
        *(
            f"{module}_{suffix}"
            for module, phase in EMITTING_MODULES.items()
            if phase == 2
            for suffix in ("outbox_reader", "event_jobs")
        ),
    }
)


# Roles pinned at phase 1 that the phase 1 release (v0.7.x) never created: both moved from phase 2
# to phase 1 in oaf-api#29 (see their pins below), so an install bootstrapped by v0.7.3 lacks them
# although its roster is otherwise complete. Bootstrap's phase advance creates these as it creates
# the phase 2 roles; any other missing phase 1 role is damage and the run refuses. Every name here
# must also be in ``OWNER_ADMIN_ADDED_AT_PHASE_2`` (the advance grants ``oaf_owner`` ADMIN OPTION
# on what it creates), which a test enforces.
PHASE_1_ROLES_ADDED_AT_PHASE_2 = frozenset({LINK_AUDIT, M18_OWNER})


def _owner_role(name: str, *, bypassrls: bool, phase: int = 1) -> RolePin:
    return RolePin(name=name, login=False, bypassrls=bypassrls, phase=phase)


ROLES: tuple[RolePin, ...] = (
    # The migrate step's login. No standing membership of any authority role: it holds ADMIN
    # OPTION alone on the owner roles its migrations hand definers to, so a migration can grant
    # itself SET for one ownership change and revoke it again (Postgres 16 lets a non-superuser
    # hand an object only to a role it can SET ROLE to).
    _login(
        OWNER,
        admin_of=frozenset(
            {
                FLEET,
                MINTING,
                CROSSMINT,
                OPERATOR_CHECK,
                PURGE,
                VAULT_LIFECYCLE,
                SECRET_READER,
                INVITATION_ACCEPT,
                MEMBERSHIP_EVENTS,
                # A108's owner: m03_vault/0004_signup_keys is the first migration to hand it a
                # function, and a migration can only hand an object to a role it can SET ROLE to.
                VAULT_JOB_OWNER,
                # A111-A122's owner: m03_vault/0002_installation_writes hands it its definers.
                VAULT_INSTALLATION,
                INTERNAL_SWEEP,
                # A56-A66's owner: m02_tenancy/0002_tenancy_definers is the first migration to
                # hand it a function, and a migration can only hand an object to a role it can
                # SET ROLE to. The same gap as VAULT_JOB_OWNER's above, found the same way.
                TENANCY,
                "m01_identity_outbox_reader",
                "m01_identity_event_jobs",
                "m02_tenancy_outbox_reader",
                "m02_tenancy_event_jobs",
                "m03_vault_outbox_reader",
                "m03_vault_event_jobs",
                # A76 and A77's owners for M4: m04_providers/0001_providers hands them
                # read_outbox and enqueue_event_job, and A31 goes to the fleet role, which is
                # already here; a migration can hand an object only to a role it can SET ROLE to.
                "m04_providers_outbox_reader",
                "m04_providers_event_jobs",
                # A76 and A77's owners for M13: m13_observability/0001_audit_and_email hands them
                # read_outbox and enqueue_event_job, and a migration can hand an object only to a
                # role it can SET ROLE to.
                "m13_observability_outbox_reader",
                "m13_observability_event_jobs",
                # A143 and A144's owner. oaf-runner's own migration hands it those two functions
                # and runs as this login (its scripts/db_setup.sh upgrades m10_runner through the
                # pinned oaf-api image's oaf-migrate), so the same ADMIN OPTION the rows above
                # need applies: Postgres 16 lets a non-superuser hand an object only to a role it
                # can SET ROLE to.
                EGRESS_WRITER,
                # A12, A20, A21 and A74's owner. oaf-orchestrator's m09_orchestrator/0002 hands
                # it those four and runs as this login, the same way oaf-runner's migration does
                # for EGRESS_WRITER above.
                M09_DEFINER,
                # A139 and A140's owner: m01_identity/0009_my_profile hands it both definers.
                PROFILE_OWNER,
                # A130's and A133's owners: m01_identity/0013_keys_and_operator hands each its
                # definer, and a non-superuser may hand an object only to a role it can SET ROLE
                # to (oaf-api#16).
                KEY_REVOKER,
                SETTINGS_WRITER,
                # The reset-link definer's owner: m01_identity/0015_member_reset_token hands it
                # that function, and a migration can hand an object only to a role it can SET
                # ROLE to (oaf-api#232).
                RESET_LINK,
                # The owner of both two-factor definers: m01_identity/0016_two_factor hands them
                # over (oaf-api#228).
                FACTOR_POLICY,
                # A131's and A132's owner: m01_identity/0019_first_admin_rows creates both as
                # this role, and a migration can only act as a role it can SET ROLE to
                # (oaf-api#242).
                SETUP_WRITER,
                # Phase 2 (oaf-api#25): ``OWNER_ADMIN_ADDED_AT_PHASE_2``, below.
                *OWNER_ADMIN_ADDED_AT_PHASE_2,
            }
        ),
    ),
    _login(APP),
    _login(WORKER),
    _login(AUTH),
    # ``member_of`` is filled in below the roster, from ``OBJECT_OWNER_ROLES``: every role that
    # owns objects, not a hand-written list (ADR 0010 point 7a; ruled on oaf-api#134).
    _login(MAINT, createdb=True, bypassrls=True),
    _login(VAULT_SERVICE),
    _login(NOTIFY),
    _login(FILES),
    # ``oaf-admin first-boot``, and nothing else, runs as this login. It needs LOGIN because it
    # needs a password file on the secrets volume -- that is the whole reason it exists, since the
    # two writes first boot makes are closed to every application role and ``oaf_maint``'s password
    # is deliberately not on that volume (ADR 0010 point 7a). Everything else is off: no
    # BYPASSRLS, no CREATEDB, no CREATEROLE, no membership of anything, and it owns nothing. What
    # it can do is two EXECUTEs, **both** of which refuse once ``setup_state.completed_at`` is
    # set. So a leaked copy of this password reads nothing and writes nothing on a running
    # install; what it can still do is change its own password, which any Postgres login may do
    # and which locks first boot out rather than gaining the holder anything.
    _login(FIRSTBOOT),
    _owner_role(FLEET, bypassrls=True),
    _owner_role(MINTING, bypassrls=False),
    _owner_role(TENANCY, bypassrls=True),
    _owner_role(CROSSMINT, bypassrls=True),
    _owner_role(VAULT_LIFECYCLE, bypassrls=True),
    _owner_role(VAULT_WEBHOOK, bypassrls=True),
    _owner_role(VAULT_LINK, bypassrls=True),
    _owner_role(OPERATOR_CHECK, bypassrls=False),
    _owner_role(SECRET_READER, bypassrls=False),
    _owner_role(PURGE, bypassrls=True),
    # A2's owner (ruled 2026-11-01): invitations across tenants, and the rows an acceptance adds.
    _owner_role(INVITATION_ACCEPT, bypassrls=True),
    _owner_role(MEMBERSHIP_EVENTS, bypassrls=True),
    _owner_role(VAULT_JOB_OWNER, bypassrls=False),
    # M10 section 1 (RA1): NOLOGIN, and NOT bypassrls -- both egress tables are
    # installation-scope with no row-level security, so nothing needs it, and the contract
    # says the guard asserts NOLOGIN NOBYPASSRLS for it. Created by bootstrap, because
    # oaf-runner's migration hands it A143 and A144 and the role must already exist.
    _owner_role(EGRESS_WRITER, bypassrls=False),
    # M01 section 2 (A139, A140): NOLOGIN, and NOT bypassrls -- the two tables its bodies read
    # and write carry no row-level security. Created by bootstrap, because oaf/0010 grants it
    # EXECUTE on two context functions before M1's chain hands it the definers.
    _owner_role(PROFILE_OWNER, bypassrls=False),
    _owner_role(KEY_REVOKER, bypassrls=False),
    _owner_role(SETTINGS_WRITER, bypassrls=False),
    # M01 section 2 (oaf-api#232): NOLOGIN, and NOT bypassrls -- every table its body touches is
    # global or in the authority schema and carries no row-level security, so the one read that
    # crosses tenants (is this user a member of any **other** tenant?) needs no wall crossed.
    # Created by bootstrap, because oaf/0014 grants it its authority-schema reads before M1's chain
    # hands it the definer.
    _owner_role(RESET_LINK, bypassrls=False),
    # M01 section 2 (A131, A132; oaf-api#242): NOLOGIN, and NOT bypassrls -- M1's users,
    # operators, login_methods, login_attempts, two_factor, refresh_tokens and
    # second_factor_attempts are global tables with no row-level security, and oaf.memberships and
    # oaf.lifecycle_ops carry none either, so nothing it reads or writes crosses a wall. Created by
    # bootstrap, because oaf/0015 grants it its two authority-schema reads before M1's chain hands
    # it the definers.
    _owner_role(SETUP_WRITER, bypassrls=False),
    _owner_role(FACTOR_POLICY, bypassrls=True),
    # BYPASSRLS because its bodies cross the tenant wall: they read and re-wrap every tenant's
    # tenant_keys rows (FORCE row-level security would show them none, and A111's emptiness check
    # would pass on a vault that has keys) and write NULL-tenant outbox rows (contract M03,
    # *Installation-scope writes*).
    _owner_role(VAULT_INSTALLATION, bypassrls=True),
    # Normally disabled: no login, so nothing can connect as it until an operator enables it.
    _owner_role(DATA_MIGRATION, bypassrls=True),
    # The scheduled-job runner's login (oaf-api#24; owner decision D1 option A). Not an owner role:
    # it owns nothing, is a member of nothing, does not bypass the wall, and holds only EXECUTE on
    # the sweeping definers. Its password file is written by bootstrap like every service login's,
    # mode 0400. An install bootstrapped while it was NOLOGIN is brought into line by the plain
    # ``oaf-migrate bootstrap`` every start runs, which writes the file and alters the role to match
    # (``bootstrap._sweeper_login_upgrade``); any other drift is still refused.
    _login(SWEEPER),
    # oaf-api#402: the maintenance services' logins, phase 2 like the services. Members of
    # nothing, owners of nothing, no CREATEDB or CREATEROLE. Only the files login bypasses the
    # wall, for the row check described at FILES_MAINTENANCE.
    _login(FILES_MAINTENANCE, bypassrls=True, phase=2),
    _login(ORCHESTRATOR_CONSUMERS, phase=2),
    _login(RUNNER_MAINTENANCE, phase=2),
    # oaf-triggers#24: the trigger service's two logins, the same shape. Neither bypasses the
    # wall: the worker reads only under a firing job's credential, and the maintenance login's one
    # relation (the lifecycle cursor) is an installation table with no row-level security.
    _login(TRIGGERS_MAINTENANCE, phase=2),
    _login(TRIGGERS_WORKER, phase=2),
    # oaf-api#460: the admission cache's poll of M1's and M2's A76, and nothing else.
    _login(ADMISSION, phase=2),
    # Bypasses the tenant wall for oaf.sweep_internal_idempotency() alone (oaf-api#103), which is
    # all it owns; its SELECT and DELETE reach only the two idempotency tables.
    _owner_role(INTERNAL_SWEEP, bypassrls=True),
    *(
        _owner_role(f"{module}_{suffix}", bypassrls=True, phase=phase)
        for module, phase in EMITTING_MODULES.items()
        for suffix in ("outbox_reader", "event_jobs")
    ),
    _owner_role(LINK_LOOKUP, bypassrls=True, phase=2),
    # Phase 1 since oaf-api#29, as the vault's link owner is: A104's owner takes the tenant from
    # oaf.current_tenant(), a phase 1 pin, and a pin may name only roles of its phase or earlier.
    _owner_role(LINK_AUDIT, bypassrls=True),
    # Phase 1 since the thin slice: m09_orchestrator's 0001 grants it SELECT on run_events and
    # event_epoch, and a GRANT to a role that does not exist fails the migrate step.
    _owner_role(RUN_EVENTS_READER, bypassrls=True, phase=1),
    # Phase 1 since oaf-api#290: it is A13's only grantee and A13 lands with the thin slice.
    # BYPASSRLS since it owns A12, A20, A21 and A74 (oaf-api#294): oaf.claim_run() picks the oldest
    # queued run across tenants with no tenant credential, so under the wall it would claim
    # nothing and report success. Its grants bound it (``BOUNDED_ROLES``, the list to read), and
    # EXECUTE on A13. NOLOGIN.
    _owner_role(M09_DEFINER, bypassrls=True, phase=1),
    # A101's owner. BYPASSRLS (oaf-orchestrator#48): M11's ``oaf.firing_outcome`` asks it with no
    # tenant credential in scope, so under ``runs``' wall ``oaf.current_tenant()`` is NULL and it
    # would answer ``false`` for every committed run -- M11 would then record ``abandoned`` and
    # reopen a firing whose run exists. Its one grant bounds it (``BOUNDED_ROLES``,
    # ``COLUMN_BOUNDED_ROLES``): SELECT (id) on ``m09_orchestrator.runs``, and the function answers
    # a boolean only.
    _owner_role(M09_RUN_CHECK, bypassrls=True, phase=2),
    # BYPASSRLS since it owns A86-A88 (oaf-runner#3): m10_runner.claim_box_sweep(int) leases every
    # tenant's ``stopping`` boxes with no tenant credential, as oaf.claim_run() reads every
    # tenant's queued runs (see M09_DEFINER), so under the wall it would claim nothing and report
    # success. Its grants bound it (``BOUNDED_ROLES``): SELECT and four columns of UPDATE on
    # m10_runner.boxes, and EXECUTE on A78. Bootstrap alters an existing role to its pin.
    # Still phase 2, though m02_tenancy/0022 grants it EXECUTE on the phase 1 A78: that revision
    # ships in a phase 2 release, whose bootstrap creates the role before any migration runs, and
    # moving the role to phase 1 would make an install bootstrapped at phase 1 read its absence as
    # damage instead of the prior state the phase advance completes.
    _owner_role(M10_DEFINER, bypassrls=True, phase=2),
    # BYPASSRLS since it owns A79, A80, A97, A100 and A14 (oaf-triggers#1, 0002_oaf_definers):
    # oaf.resolve_webhook_endpoint finds an endpoint by its token, oaf.enqueue_webhook_firing counts
    # and inserts a firing and oaf.firing_outcome revokes and records, all with no tenant credential
    # in scope, so under FORCE row-level security a non-bypassing owner would see no row and answer
    # "unknown" for every hook. Its grants bound it (``BOUNDED_ROLES``). Bootstrap alters an
    # existing role to its pin. Still phase 2.
    _owner_role(M11_DEFINER, bypassrls=True, phase=2),
    # Phase 1 since oaf-api#29 for the same reason: A102's owner is NOBYPASSRLS, so M18's walls
    # call oaf.current_tenant() and oaf.current_credential_kind() (phase 1 pins) as this role.
    _owner_role(M18_OWNER, bypassrls=False),
    # oaf-api#39: ahead of phase 3, as M5's tables are; both bypass the wall (see each name).
    _owner_role(M05_OAUTH, bypassrls=True, phase=2),
    _owner_role(M05_REFRESH, bypassrls=True, phase=2),
)

#: **Every role that may own an object**: the migrate login, which owns the module schemas and
#: their tables, and every ``NOLOGIN`` role of the roster, each of which exists to own definers.
#:
#: ADR 0010 point 7a makes ``oaf_maint`` "a member of the roles that own objects, so a restore can
#: recreate objects with their original owners", and names three. That list predates the
#: definer-owner roles: on a live install ``oaf_maint`` could ``SET ROLE`` to 3 of the 33 roles that
#: owned something, and ``pg_restore`` stopped at the first ``ALTER FUNCTION ... OWNER TO`` naming
#: one of the other 30 (measured 2026-11-14, oaf-api#134). The ruling there: the purpose is the
#: rule, not the list. So the set is **derived from the roster** and a new owner role is covered the
#: moment it is pinned, and the guard (``_check_owners_reachable_by_maint``) refuses any object
#: owned by a role ``oaf_maint`` cannot use, pinned or not.
#:
#: **With INHERIT, not SET alone**, and that is measured too. ``pg_restore`` replays each object's
#: ``GRANT`` and ``REVOKE`` as the connected role, and Postgres checks a grantor's ownership through
#: *inherited* privileges. Under SET-only memberships every one of those statements on a definer
#: is a silent no-op -- ``pg_restore`` exits 0 and every definer is left ``EXECUTE`` to ``PUBLIC``
#: with its real grantees gone. With INHERIT the restored catalogue matches the source exactly.
#: Nothing is widened by it in practice: ``oaf_maint`` already inherits ``oaf_owner``, which owns
#: every module schema and so may alter or drop anything in them, and it already bypasses RLS.
OBJECT_OWNER_ROLES: frozenset[str] = frozenset({OWNER} | {r.name for r in ROLES if not r.login})

ROLES = tuple(replace(r, member_of=OBJECT_OWNER_ROLES) if r.name == MAINT else r for r in ROLES)

# --------------------------------------------------------------------------------------- tables

# The tenant wall as a module migration writes it, and the Postgres 16 deparse it is pinned as.
TENANT_WALL_CLAUSE = "tenant_id = (SELECT oaf.current_tenant())"
TENANT_WALL = "(tenant_id = ( SELECT oaf.current_tenant() AS current_tenant))"
# M2's ``tenants`` is walled on its own key: the row IS the tenant, so a tenant sees one row
# (contract M02 section 1; ADR 0014 measured ``tenants rows visible=1``).
OWN_ROW_WALL = "(id = ( SELECT oaf.current_tenant() AS current_tenant))"

# The support-grant clause (M02 OQ 4, measured by the R21 gate 2026-10-31): the policy of a buyer
# table a support grant may read. Full-scope kinds see their tenant's rows; a delegation sees them
# only while oaf.current_support_grants() names one of its grants. A module applies it to its own
# table in the migration that creates it, written as SUPPORT_GRANT_CLAUSE, and pins the table with
# SUPPORT_GRANT_WALL, the Postgres 16 deparse of the same text. No phase 1 table carries it (ruled
# 2026-11-01 on oaf-api#126); tests/db/test_support_grant_clause.py proves it on a test-only table.
SUPPORT_GRANT_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND ((SELECT oaf.current_credential_kind()) "
    "IN ('session','api_key','run') OR cardinality((SELECT oaf.current_support_grants())) > 0)"
)
SUPPORT_GRANT_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "((( SELECT oaf.current_credential_kind() AS current_credential_kind) = "
    "ANY (ARRAY['session'::text, 'api_key'::text, 'run'::text])) OR "
    "(cardinality(( SELECT oaf.current_support_grants() AS current_support_grants)) > 0)))"
)

# A tenant table no delegation reads or writes (coordinator ruling on oaf-api#126, 2026-11-04):
# the tenant wall, and the presented credential is not a ``delegation``. A delegation's derived
# tenant is its buyer, so under the plain wall it read every one of the buyer's rows; M02
# *PublisherAccess* names none of these tables as a delegation's reach.
#
# Written here as a module migration writes it, next to the deparse it is pinned as -- the pair
# ``SUPPORT_GRANT_CLAUSE``/``SUPPORT_GRANT_WALL`` already is, and the four revisions of
# oaf-api#126 that wrote this one each carried their own copy of the text.
# ``test_delegation_read_only`` proves this clause deparses to ``NO_DELEGATION_WALL``, so a drift
# between the two is a failing test rather than a guard finding on a live database.
NO_DELEGATION_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
)
# Postgres 16's deparse of the clause above.
NO_DELEGATION_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    "'delegation'::text))"
)

# **No wall but M18's admits a ``file_link``** (oaf-api#391; contract M18 section 1, ADR 0014
# amendment 1). A link reaches one file and one method; M18's ``files`` and ``outbox`` admit it for
# that file, and every other tenant table is invisible to it at the database. The walls above
# decide on the tenant (and the refusing one on a delegation), so each tenant table this
# repository migrates carries this clause AND-ed onto its wall and onto a read policy that would
# otherwise admit the kind. ``oaf.current_tenant()`` is unchanged: M18's own walls, M3's and M13's
# link definers and the storage adapter read the tenant through it under a link.
#
# Written here as a migration writes it, next to each wall's Postgres 16 deparse;
# ``tests/db/test_file_link_walls.py`` proves each clause deparses to its pin. The tables of other
# repositories' modules (``EXTERNAL_MODULES``) are not here yet: their own migrations owe it.
FILE_LINK_REFUSAL_CLAUSE = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
TENANT_WALL_NO_LINK_CLAUSE = f"{TENANT_WALL_CLAUSE} AND {FILE_LINK_REFUSAL_CLAUSE}"
OWN_ROW_WALL_NO_LINK_CLAUSE = f"id = (SELECT oaf.current_tenant()) AND {FILE_LINK_REFUSAL_CLAUSE}"
NO_DELEGATION_NO_LINK_CLAUSE = f"{NO_DELEGATION_CLAUSE} AND {FILE_LINK_REFUSAL_CLAUSE}"
_FILE_LINK_REFUSAL = (
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    "'file_link'::text)"
)
TENANT_WALL_NO_LINK = (
    f"((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND {_FILE_LINK_REFUSAL})"
)
OWN_ROW_WALL_NO_LINK = (
    f"((id = ( SELECT oaf.current_tenant() AS current_tenant)) AND {_FILE_LINK_REFUSAL})"
)
# M3's ``tenant_keys`` and ``tenant_key_state`` (``m03_vault/0019``): their walls refuse every
# link, and a ``FOR SELECT`` and a ``FOR UPDATE`` policy admit a ``PUT`` link to the tenant's rows,
# for the statements an upload through a link runs under it -- reading the current key, the
# ``FOR SHARE`` lock on the key state, and counting the encryption. The key state's UPDATE policy
# checks ``false``, so the lock is all a link gets there. Postgres 16's deparse beside each.
# ``m03_vault/0021_link_key_definer`` (oaf-api#405) drops both policies from both tables: A168
# runs those statements instead, and the pins keep them only for a database between the two.
PUT_LINK_ONLY_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND EXISTS (SELECT 1 FROM oaf.current_file_link() l WHERE l.method = 'PUT')"
)
PUT_LINK_ONLY = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND (EXISTS ( SELECT 1\n"
    "   FROM oaf.current_file_link() l(link_id, file_id, method, issuer_kind, "
    "issuer_subject_id)\n"
    "  WHERE (l.method = 'PUT'::text))))"
)
NEVER = "false"
NO_DELEGATION_NO_LINK_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    f"'delegation'::text) AND {_FILE_LINK_REFUSAL})"
)
# ---------------------------------------------------------------------------------------------
# Writing or rewriting one of the clauses above: a policy that calls a function owes EXECUTE on
# that function to every NOBYPASSRLS role that owns a definer reaching the table (oaf-api#246).
#
# A policy is evaluated as the role reading the table -- for a SECURITY DEFINER function, its
# owner -- and every definer owner in this manifest is NOBYPASSRLS. So the set of roles a table's
# policies oblige changes whenever somebody adds a call to a clause here, and it changes for
# definers in other modules' chains whose own migrations are untouched and still correct. That is
# how oaf-api#246 happened: oaf-api#239 added ``oaf.current_credential_kind()`` to the wall on M1's
# eight walled tables, A94 ``oaf.rotate_api_key()`` is owned by ``oaf_minting`` and reads
# ``m01_identity.api_keys``, and neither branch was wrong alone -- both were green and the
# combination raised *permission denied for function current_credential_kind* from inside the
# policy, where it reads as a fault in A94's body.
#
# ``_check_policy_functions_executable`` derives this and reports any pair no ``DefinerPin``
# promises, so the usual case needs nothing of you but the grant. It finds the table by the name in
# the definer's body: a definer that reaches a walled table through a view, through dynamic SQL or
# through another definer it calls is past what it can see, and for those you own the obligation.
# Grant the EXECUTE in the chain that creates the function, per ``oaf/0013_key_revoker_grants``.
# ---------------------------------------------------------------------------------------------

# The revisions that move each module's tables onto it.
M01_NO_DELEGATION = "m01_identity/0014_no_delegation_walls"
M02_NO_DELEGATION = "m02_tenancy/0015_support_grant_definers"
M03_NO_DELEGATION = "m03_vault/0010_no_delegation_walls"
M04_NO_DELEGATION = "m04_providers/0002_no_delegation_walls"
# The revision that splits each delegation-readable M4 table into a wall and a read policy.
M04_READ_ONLY_DELEGATION = "m04_providers/0003_delegation_read_only"
# The revisions that add the file_link refusal to each module's walls (oaf-api#391).
OAF_NO_FILE_LINK = "oaf/0023_no_file_link_walls"
M01_NO_FILE_LINK = "m01_identity/0031_no_file_link_walls"
M02_NO_FILE_LINK = "m02_tenancy/0024_no_file_link_walls"
M03_NO_FILE_LINK = "m03_vault/0019_no_file_link_walls"
# A168 (oaf-api#405): an upload's key read and count under a PUT link, and the PUT-link policies
# of 0019 on M3's two key tables dropped. After 0020_files_maintenance_login.
M03_LINK_KEY_DEFINER = "m03_vault/0021_link_key_definer"
# A91 (oaf-api#429): an inbound webhook's signing secret by handle, with its own access record.
# After 0021_link_key_definer.
M03_WEBHOOK_SIGNING = "m03_vault/0022_webhook_signing"
M04_NO_FILE_LINK = "m04_providers/0004_no_file_link_walls"
M05_NO_FILE_LINK = "m05_tools/0002_no_file_link_walls"
M06_NO_FILE_LINK = "m06_agents/0003_no_file_link_walls"
M12_NO_FILE_LINK = "m12_outside_doors/0002_no_file_link_walls"
M13_NO_FILE_LINK = "m13_observability/0005_no_file_link_walls"
# Alert rules and alerts (oaf-api#37); also replaces M13's purge_tenant_rows in place.
M13_ALERTS = "m13_observability/0008_alerts"
# oaf-api#64: ``oaf.enqueue_alert_job(uuid)``, which queues an alert's workflow job from this
# module's alert and rule rows, and the minting role's reach to the columns it reads.
M13_ALERT_JOBS = "m13_observability/0015_alert_jobs"
# Notification channels, verification sends and the Mattermost adapter's settings (oaf-api#63);
# also replaces M13's purge_tenant_rows in place again.
M13_NOTIFICATIONS = "m13_observability/0012_notifications"
# What M13 sent for a pending action, and the Mattermost ids a delivery posts with (oaf-api#63);
# also replaces M13's purge_tenant_rows in place again.
M13_DELIVERIES = "m13_observability/0013_notification_deliveries"


def _plain_no_link(created_by: str, link_refused_by: str) -> TablePin:
    """The plain tenant wall less a ``file_link`` (oaf-api#391): a delegation still reaches it."""
    return TablePin(
        policy=TENANT_WALL_NO_LINK,
        migration=created_by,
        policy_before=TENANT_WALL,
        policy_by=link_refused_by,
    )


def _no_delegation(created_by: str, refused_by: str, link_refused_by: str) -> TablePin:
    """Created on the plain wall, moved onto the delegation refusal by ``refused_by``
    (oaf-api#126), then onto the file_link refusal as well by ``link_refused_by`` (oaf-api#391)."""
    return TablePin(
        policy=NO_DELEGATION_NO_LINK_WALL,
        migration=created_by,
        policy_before=TENANT_WALL,
        policy_steps=((refused_by, NO_DELEGATION_WALL),),
        policy_by=link_refused_by,
    )


def _delegation_reads_only(created_by: str, split_by: str, link_refused_by: str) -> TablePin:
    """A tenant table a delegation **reads and does not write** (oaf-api#235).

    The wall refuses a delegation in both directions, so every ``INSERT``, ``UPDATE`` and
    ``DELETE`` it decides; the read policy is the plain tenant wall, ``FOR SELECT``, which is
    exactly the reach the table had before the split. So no credential loses a read and a
    delegation loses every write. Since oaf-api#391 both policies also refuse a ``file_link``.
    """
    return TablePin(
        policy=NO_DELEGATION_NO_LINK_WALL,
        migration=created_by,
        policy_before=TENANT_WALL,
        policy_steps=((split_by, NO_DELEGATION_WALL),),
        policy_by=link_refused_by,
        read_policy=TENANT_WALL_NO_LINK,
        read_policy_steps=((split_by, TENANT_WALL),),
        read_policy_by=link_refused_by,
    )


def _delegation_reads_only_from_creation(created_by: str, link_refused_by: str) -> TablePin:
    """``_delegation_reads_only`` for a table **created** with both policies (M5's and M6's), so
    it has no release on the plain wall; the file_link refusal came later (oaf-api#391)."""
    return TablePin(
        policy=NO_DELEGATION_NO_LINK_WALL,
        migration=created_by,
        policy_before=NO_DELEGATION_WALL,
        policy_by=link_refused_by,
        read_policy=TENANT_WALL_NO_LINK,
        read_policy_steps=((created_by, TENANT_WALL),),
        read_policy_by=link_refused_by,
    )


def support_grant_read_pin(created_by: str | None, *, split_by: str | None = None) -> TablePin:
    """A buyer table a **support grant may read** and no delegation may write (oaf-api#235).

    The support-grant clause was one expression for reads and writes too, so a table adopting it
    would have admitted a delegation holding a live grant to **rewrite** the rows the grant let it
    read. This is that clause in the half it was written for: the wall refuses a delegation every
    write, and the clause decides reads alone.

    No phase 1 table carries it (ruled 2026-11-01 on oaf-api#126), so nothing calls this yet;
    ``tests/db/test_support_grant_clause.py`` proves it on a test-only table, which is what "the
    split is available before the first table adopts it" has to mean for a shape with no caller.
    ``split_by`` is for a table that shipped its one policy first; a new table leaves it ``None``.
    """
    return TablePin(
        policy=NO_DELEGATION_WALL,
        migration=created_by,
        policy_before=TENANT_WALL if split_by is not None else None,
        policy_by=split_by,
        read_policy=SUPPORT_GRANT_WALL,
        read_policy_by=split_by,
    )


M01_TABLES = "m01_identity/0001_identity"
M02_TABLES = "m02_tenancy/0001_tenancy"

# The schema holding this callee's two internal-call idempotency tables (ADR 0020 amendment 7).
# Written out here, as everything in this file is; ``test_internal_idempotency`` asserts the names
# below are the ones ``oaf_kernel.internal.idempotency.guard_entries`` expects, so a kernel rename
# fails a test instead of quietly moving the pin.
IDEMPOTENCY_SCHEMA = "oaf"
IDEMPOTENCY_TENANT_TABLE = "oaf.oaf_internal_idempotency"
IDEMPOTENCY_INSTALLATION_TABLE = "oaf.oaf_internal_idempotency_installation"
# Its policy is not called ``tenant_wall``: the kernel's own SQL creates it and names it after the
# table. Written out here like everything else, and bound to the kernel's constant by
# ``test_internal_idempotency``, so a rename over there fails a test rather than this pin.
IDEMPOTENCY_TENANT_POLICY = "oaf_internal_idempotency_tenant"

# oaf-orchestrator's own revisions (EXTERNAL_MODULES). 0001 creates the run tables; 0002 creates
# the four claim, lease and reaper definers (A12, A74, A20, A21) and owns them to M09_DEFINER.
M09_RUNS_AND_EVENTS = "m09_orchestrator/0001_runs_and_events"
M09_ENGINE_DEFINERS = "m09_orchestrator/0002_run_engine_definers"
# oaf-orchestrator S33 (oaf-orchestrator#33, oaf-api#327): the per-thread run lock and the
# startRun idempotency rows, and runs' thread columns.
M09_RUN_THREADS = "m09_orchestrator/0003_run_threads_and_idempotency"
# oaf-orchestrator#1 part 2: A12 and A74 replaced in place, so the run credential follows the
# lease -- A12 mints it to the lease expiry, A74 renews it through oaf.renew_run_credential to
# exactly the new lease expiry. Named ``0003b`` because ``0004_orchestrator`` stays M09's phase 2
# landing (``PHASE_HEADS``); this revision lands no phase 2 object.
M09_LEASE_BOUND_CREDENTIALS = "m09_orchestrator/0003b_lease_bound_credentials"
# oaf-orchestrator#1 part 3: A85 ``on_tenant_lifecycle``, the module's ``purge_tenant_rows``
# (oaf-api#372) and A30 ``oaf.queue_depth``, with the lifecycle consumer's cursor row. Phase 1
# pins at this revision, as A12, A20, A21 and A74 are at 0002: ``0004_orchestrator`` stays the
# phase 2 landing (``PHASE_HEADS``), and a tenant's purge stays claimed while this module holds
# its rows with no purge (oaf-api#368), so the purge cannot wait for that landing.
M09_LIFECYCLE_PURGE_QUEUE = "m09_orchestrator/0003c_lifecycle_purge_queue"
# oaf-orchestrator#3 (P2-4, pending actions): ``pending_actions``, A15 ``oaf.enqueue_due_waits``
# (the deadline wake-up, keyed on the action rows until ``waits`` lands) and the module's
# ``purge_tenant_rows`` replaced in place to empty the new table. Phase 1 pins at this revision,
# as 0003c's are: ``0004_orchestrator`` stays the phase 2 landing (``PHASE_HEADS``) and owes the
# rest of the module's phase 2 objects.
M09_PENDING_ACTIONS = "m09_orchestrator/0003d_pending_actions"
# oaf-orchestrator#2 (P2-3b, the operation ledger and child runs): ``operation_ledger`` and
# ``waits``, A15 replaced in place to settle child waits (the module's own ``waits`` rows; still
# active tenants only), and the purge replaced in place again to empty both tables. Phase 1 pins at
# this revision, as 0003d's are: ``0004_orchestrator`` stays the phase 2 landing (``PHASE_HEADS``)
# and owes the rest of the module's phase 2 objects (``steps``, ``run_inputs``, ``run_settings``,
# the outbox, A76 and A101).
M09_LEDGER_CHILD_WAITS = "m09_orchestrator/0003e_ledger_and_child_waits"
# oaf-orchestrator#44 (oaf-api#402's follow-up): the lifecycle consumer's apply half moves from
# ``oaf_maint`` to ``oaf_orchestrator_consumers``. USAGE on the schema for it and for
# ``oaf_files_maintenance``, ``SELECT, UPDATE`` on ``lifecycle_cursor`` for it, A85 replaced in
# place to refuse every session user but it and granted to it, and the module's purge granted to
# the files-maintenance login. Phase 1 pins at this revision, as 0003e's are: ``0004_orchestrator``
# stays the phase 2 landing (``PHASE_HEADS``).
M09_CONSUMERS_LOGIN = "m09_orchestrator/0003f_consumers_login"
# oaf-runner#56 (oaf-api#402's follow-up), after M10's landing at ``0003_boxes``: the maintenance
# jobs move from ``oaf_maint`` to ``oaf_runner_maintenance``. USAGE on the schema for it and for
# ``oaf_files_maintenance``, A86-A88 and the live-row check replaced in place to refuse every
# session user but it and granted to it, and the module's purge granted to the files-maintenance
# login. Its pins are owed once it has run, by ancestry, like any later revision of a landed module.
M10_MAINTENANCE_LOGIN = "m10_runner/0004_maintenance_login"
# oaf-orchestrator#43 and oaf-runner#55 (oaf-api#391's follow-ups): the file_link refusal of
# oaf-api#404 on the walls those chains wrote. Each ``ALTER POLICY``s its tables' walls from the
# plain tenant wall to ``TENANT_WALL_NO_LINK``; names, roles and the tenant term are unchanged.
# M09's is ``0003g`` for 0003c's reason (``0004_orchestrator`` stays the phase 2 landing); M10's
# follows its landing, ``0003_boxes``, by ancestry as 0004 does.
M09_NO_FILE_LINK = "m09_orchestrator/0003g_no_file_link_walls"
M10_NO_FILE_LINK = "m10_runner/0005_no_file_link_walls"
# oaf-runner#83 (oaf-kernel#231): the egress allowlist takes route kind ``chat_delivery``, M13's
# chat delivery. The ``route_kinds`` CHECK is dropped and added again with the nine, and A143 is
# replaced in place as its owner with the ninth kind in its list; owner, grants, configuration and
# volatility unchanged. Follows ``0005`` by ancestry, as 0004 and 0005 follow the landing.
M10_CHAT_DELIVERY = "m10_runner/0006_chat_delivery_route_kind"
# oaf-runner#31: A88 is replaced in place as its owner to complete a row only under a live sweep
# lease; signature, owner, grants, configuration and volatility unchanged. Follows ``0006``.
M10_SWEEP_NEEDS_CLAIM = "m10_runner/0007_sweep_needs_claim"
# oaf-orchestrator#48: M9's triggered starts. A101 ``m09_orchestrator.run_committed(uuid)``, owned
# by ``M09_RUN_CHECK`` and executable by M11's definer owner alone, with USAGE on M9's schema for
# both; and two indexes on ``runs`` (no table, wall or other grant changes). A101 is a phase 2 pin,
# so this revision is M9's phase 2 landing (``PHASE_HEADS``), in place of the never-written
# ``0004_orchestrator``.
M09_TRIGGERED_STARTS = "m09_orchestrator/0003h_triggered_starts"
# oaf-triggers#1: M11's phase 2 landing (``PHASE_HEADS``) and its definers. ``0001_triggers``
# creates the seven tenant tables with their walls (the file_link refusal written in from creation)
# and the kernel's idempotency pair; ``0002_oaf_definers`` creates A79, A80, A97, A100, A14, M11's
# A76 and its purge. A81, A16, A89 and A77 keep the ``m11_triggers/phase2`` placeholder, so they
# stay refused if present and owed by nothing until oaf-triggers#2 and #3 write them.
M11_TRIGGERS = "m11_triggers/0001_triggers"
# The two context functions A14 asks, granted to its owner in the chains that own them.
OAF_M11_TENANT = "oaf/0024_triggers_definer_tenant"
# oaf-orchestrator#30: M9's definer owner may call ``oaf.current_tenant()``, for A20's branch.
OAF_M09_TENANT = "oaf/0035_orchestrator_definer_tenant"
M01_M11_KIND = "m01_identity/0033_triggers_definer_kind"
M11_DEFINERS = "m11_triggers/0002_oaf_definers"
# oaf-triggers#1 slice 3: the webhook handler (``oaf_worker``) reads its firing's tenant through
# A97, so the firing's bound credential is used with the tenant the definer read from the firing
# row and never one from the request. A grant only: no body changes, 0002's digests hold.
M11_HANDLER_TENANT = "m11_triggers/0003_handler_firing_tenant"
# oaf-orchestrator#51 (0003i): M9's A76 for its run events, ``read_run_events(bigint, int)``, owned
# by ``RUN_EVENTS_READER``, which gains ``SELECT`` on four columns of ``runs`` to name a failed
# workflow run's workflow (oaf-api#423 ruling 1); M9's A77, owned by its event-job role. Both are
# ``oaf_worker``'s alone, and each body refuses every other login.
M09_RUN_EVENTS_READER = "m09_orchestrator/0003i_run_events_reader"
# oaf-orchestrator#54 (0003j): A21 ``oaf.claim_expired_runs()`` replaced in place for the run
# worker's login, which the architecture names for the expired-run sweep, and granted to it; the
# body takes a transaction-scoped advisory lock first, so one worker sweeps at a time.
# ``oaf_maint`` keeps 0002's grant (as on A85 at 0003f) and the body now refuses it.
M09_REAPER_ON_WORKER = "m09_orchestrator/0003j_reaper_on_worker"
# oaf-orchestrator#60 (0003l): ``run_settings`` (the tenant's retention) behind the tenant wall
# less a ``file_link`` from creation; the installation's ``run_cap_default`` and
# ``run_cap_overrides``, each behind a non-definer trigger that refuses any writer but an operator
# session (A46); and the purge replaced in place to empty ``run_settings`` and the tenant's
# override. Owed from this revision; ``run_settings`` is no longer a ``phase2`` placeholder.
M09_RUN_SETTINGS = "m09_orchestrator/0003l_run_settings_and_caps"
# oaf-orchestrator#67 (0003m): A12 replaced in place to pass over a tenant at its run cap (the
# override, else the installation default) and to count that tenant again under a per-tenant
# advisory lock before it leases; and a non-definer ``BEFORE INSERT OR UPDATE`` trigger on ``runs``
# that writes ``retain_until`` from the tenant's retention on the write that ends a run. The definer
# owner gains SELECT on both cap tables and ``run_settings``; ``oaf_worker`` SELECT on
# ``run_settings``.
M09_RUN_CAPS_AT_CLAIM = "m09_orchestrator/0003m_run_caps_at_claim"
# oaf-orchestrator#7 (0003n): ``run_inputs``, a long-lived run's input queue, behind the tenant wall
# less a ``file_link`` from creation; A74 and A20 replaced in place to hold a claim on a ``waiting``
# run as well (a run whose engine cannot resume keeps its box and its claim while it waits), the
# lease still required live on the wall clock; and the purge replaced in place to empty
# ``run_inputs``. Owed from this revision; ``run_inputs`` is no longer a ``phase2`` placeholder.
M09_LONG_LIVED = "m09_orchestrator/0003n_long_lived_runs"
# oaf-orchestrator#9 (0003r): ``steps``, a workflow run's step records (phase 4's ``port`` and
# ``skip_reason`` with them), behind the tenant wall less a ``file_link`` from creation; and the
# purge replaced in place to empty ``steps``. Owed from this revision; ``steps`` is no longer a
# ``phase2`` placeholder.
M09_STEPS = "m09_orchestrator/0003r_steps"
# oaf-orchestrator#10 (0003s): timer waits of workflow runs. A15 replaced in place to wake each due
# ``timer`` wait once; ``waits`` gains a check (a timer carries ``wake_at``) and an index.
M09_TIMER_WAITS = "m09_orchestrator/0003s_workflow_timer_waits"
# oaf-orchestrator#93 (0003t): ``oaf.pending_action_binding(uuid)``, what M1 reads before it mints
# an approval link (oaf-api#62), and an index on ``pending_actions (id)`` for that lookup.
M09_PENDING_ACTION_BINDING = "m09_orchestrator/0003t_pending_action_binding"
# oaf-orchestrator#87 (0003u): M9's A76 for its run events dropped and created again, its result
# gaining a lifecycle event's ``run_id`` and the run's kind; owner and grantee unchanged.
M09_RUN_EVENTS_RUN_ID = "m09_orchestrator/0003u_run_events_run_id"
# oaf-orchestrator#10 (0003w): child runs and event waits of workflow runs. ``waits`` gains
# ``step_key``, ``event_key`` and ``input_seq``, ``runs`` gains ``error_workflow_of``, and A15 is
# replaced in place so that a child wait a workflow frontier wrote resumes its parent at once.
M09_CHILDREN_EVENTS = "m09_orchestrator/0003w_workflow_children_events"
# oaf-kernel#231 (0003x): ``oaf.pending_action_binding(uuid)`` dropped and created again, its result
# gaining ``run_id``, the run the action holds, which M1's mint compares with a notifying run.
M09_PENDING_ACTION_RUN_ID = "m09_orchestrator/0003x_pending_action_run_id"
# oaf-orchestrator#147 (0004b): A30 ``oaf.queue_depth()`` granted to the run worker's login, which
# pauses an idle long-lived run early while a run waits for a worker; no definer changes.
M09_QUEUE_DEPTH_FOR_WORKER = "m09_orchestrator/0004b_queue_depth_for_worker"
# OpenAgenticFramework#33-#35 (0004e): ``runs.release_generation``, and
# ``oaf.generations_in_use()``, the generations live runs name, for M05's collection. Owned by
# the fleet owner like A30, which gains ``SELECT (release_generation)`` on ``runs``.
M09_RUN_RELEASE_GENERATION = "m09_orchestrator/0004e_run_release_generation"
# OpenAgenticFramework#55 (0004f): web access. ``web_access_settings`` (the workspace's mode)
# behind the tenant wall less a ``file_link`` from creation; four ``runs`` columns and the
# ``host_access`` card on ``pending_actions``; the purge replaced in place to empty the new table;
# and A15 replaced in place so a card's deadline rejects the card and records its host without
# moving the run. Owner, grantee, configuration, volatility and result of both unchanged.
M09_WEB_ACCESS = "m09_orchestrator/0004f_web_access"
# oaf-orchestrator#30 (0004i): A20 replaced in place, a caller with a tenant credential answered
# about that tenant's runs only.
M09_CLAIM_TENANT = "m09_orchestrator/0004i_claim_is_current_tenant"
# oaf-triggers#16 (0004): M11's A76 replaced in place (dropped and created again: its result gains
# ``subject_id``, the stopped watcher's id) and M11's A77, owned by its event-job role.
M11_ALERT_READER = "m11_triggers/0004_watcher_alert_reader"
# The A92 grant and the authority schema's USAGE for those two A77 owners, in M1's chain, which
# created A92 (``m01_identity/0034``).
M01_ALERT_EVENT_JOBS = "m01_identity/0034_alert_event_jobs"
# A170 ``oaf.current_credential_person()`` (oaf-orchestrator#61): the user behind the credential in
# scope, for M9's creator rule. Owned by A130's owner, which gains ``SELECT (created_by)`` on
# ``api_keys``; executable by ``oaf_app`` alone.
M01_CREDENTIAL_PERSON = "m01_identity/0035_credential_person"
# oaf-api#421: firing jobs carry their binding. A169 ``oaf.enqueue_firing_job_row`` (M11's definer
# owner alone), the firing-job dequeue that mints a ``job`` bound to its row and its finish, and
# ``oaf.dequeue_job()`` replaced in place so it never takes a firing job.
OAF_FIRING_JOBS = "oaf/0025_firing_jobs"
# A169's one grantee, M11's definer owner (a phase 2 role), granted by the next revision.
OAF_FIRING_JOB_GRANT = "oaf/0026_firing_job_row_grant"
# A95 replaced in place: a webhook or test-button firing's scope carries its key once A97
# answers it.
M01_FIRING_KEY = "m01_identity/0036_firing_key_binding"
# oaf-triggers#3: M11's definer owner reads the bound job credential in scope, so the watcher item
# firing refuses a poll credential bound to another trigger.
M01_M11_JOB_BINDING = "m01_identity/0037_triggers_definer_binding"
# A78 and USAGE on M2's schema for M11's definer owner, which A89 reads M2's row through.
M02_TRIGGERS_LIFECYCLE = "m02_tenancy/0030_triggers_lifecycle_grant"
# oaf-triggers#2 (0005): A81 ``oaf.enqueue_due_schedules()`` and A89
# ``m11_triggers.on_tenant_lifecycle(uuid)``, with their schedule arithmetic; A97 dropped and
# created again (its result gains ``firing_key``, the key M9 sees); the lifecycle cursor.
M11_SCHEDULES = "m11_triggers/0005_schedules_and_lifecycle"
# oaf-triggers#3 (0006): A16 ``oaf.enqueue_watcher_polls()`` and
# ``m11_triggers.record_watcher_firing(uuid, text, jsonb)``, the sample watcher's poll jobs (through
# A169) and per-item firings.
M11_WATCHERS = "m11_triggers/0006_watchers"
# oaf-triggers#24: the firing-job dequeue and finish replaced in place to refuse every session user
# but ``oaf_triggers_worker``, granted to it and revoked from ``oaf_worker``; the two context
# functions the walls of M11's tables call, and the authority schema's USAGE, for it.
OAF_TRIGGERS_LOGINS = "oaf/0027_triggers_logins"
# oaf-api#39: oaf.jobs.connection_id for OAuth refresh jobs, and oaf.dequeue_job() replaced in
# place to leave them to their own worker (oaf-api#43).
OAF_OAUTH_REFRESH_JOBS = "oaf/0028_oauth_refresh_jobs"
# oaf-api#43: the OAuth refresh job's own dequeue, whose credential is bound to the job row and its
# one connection, and its finish; both the API login's alone, which runs beside the vault.
OAF_OAUTH_REFRESH_DEQUEUE = "oaf/0029_oauth_refresh_dequeue"
# oaf-api#65: oaf.dequeue_job() replaced in place so a plain job's credential names its job's kind
# (``bound_scope`` ``job_kind``), which M18's files wall reads to admit the sweep job alone.
OAF_JOB_KIND_MARKER = "oaf/0030_job_kind_marker"
# oaf-api#64: the alert workflow job (oaf.jobs' alert columns), its dequeue, whose credential is
# bound to the alert's rule and that rule's one workflow, and its finish; oaf.dequeue_job()
# replaced in place to leave alert jobs to them.
OAF_ALERT_JOBS = "oaf/0031_alert_jobs"
# oaf-api#566: a watcher poll's job carries the connection it polls, into its bound scope.
OAF_WATCHER_POLL_CONNECTION = "oaf/0032_watcher_poll_connection"
#: And the grant of A169's new signature, in its own revision as 0026 was: a phase 2 grantee on
#: this phase 1 chain is a ``granted_later``, which must name a revision after the creating one.
OAF_WATCHER_POLL_ROW_GRANT = "oaf/0033_watcher_poll_row_grant"
#: ``oaf.dequeue_firing_job``'s result before oaf/0032 added the connection, which is what a
#: database at 0025 or 0027 owes (``results_earlier``).
_FIRING_DEQUEUE_RESULT = (
    "TABLE(job_id uuid, job_tenant_id uuid, trigger_id uuid, firing_key text, "
    "secret_id uuid, attempts integer, credential text)"
)
# ``oaf.current_credential_kind()`` for it, in the chain that last replaced the function.
M01_TRIGGERS_WORKER_KIND = "m01_identity/0038_triggers_worker_kind"
# oaf-triggers#24 (0007): A89 replaced in place to refuse every session user but
# ``oaf_triggers_maintenance`` and granted to it (``oaf_maint`` keeps 0005's grant, oaf-api#406
# ruling 2), the lifecycle cursor for it; A81, A16 and ``record_watcher_firing`` moved from
# ``oaf_worker`` to ``oaf_triggers_worker`` with the schedule and watcher loops' reads and writes;
# USAGE on the schema for both.
M11_TRIGGERS_LOGINS = "m11_triggers/0007_triggers_logins"
# oaf-kernel#216 (0009): ``oaf.bound_trigger_target()``, the calling firing credential's bound
# trigger and the target its row pins, held FOR SHARE, for M9's triggered start on its listener.
M11_BOUND_TARGET = "m11_triggers/0009_bound_trigger_target"
# oaf-orchestrator#104 (0010): ``oaf.bound_trigger_target()`` dropped and created again, its result
# gaining the row's ``source_node_id``, the workflow trigger node M9 starts the run at; owner,
# grantee, configuration and volatility unchanged.
M11_BOUND_SOURCE_NODE = "m11_triggers/0010_bound_trigger_source_node"
# oaf-triggers#6 (0011): inbound email. ``email_addresses`` (tenant, the plain wall less a
# ``file_link``: the intake job reads the allowlist), the installation's ``inbound_email_settings``
# behind an operator-only trigger, ``oaf.resolve_email_address(text, text)`` (the listener's RCPT
# step) and A17 ``oaf.enqueue_email_intake(text, text, text, bytea)`` (its DATA step), both to
# ``oaf_triggers_worker``.
M11_INBOUND_EMAIL = "m11_triggers/0011_inbound_email"
# oaf-triggers#7 (0012): connector watchers -- ``watchers.source`` admits ``gmail.new_message``
# and ``github.new_issue`` (not ``imap.new_message``, which has no poller by design),
# ``watchers.params`` holds each kind's settings, and A16 is dropped and created again so it stops
# skipping
# connection watchers and passes the watcher's connection into A169's sixth argument (``oaf/0032``).
# The drop takes A16's grant with it, so ``0012`` grants ``EXECUTE`` to ``oaf_triggers_worker``
# again -- the grantee ``0007`` moved it to, which is why the pin below sits at this revision with
# no ``granted_later``.
M11_CONNECTOR_WATCHERS = "m11_triggers/0012_connector_watchers"
# OpenAgenticFramework#656 (0013): A14 ``oaf.enqueue_trigger_run(uuid, text)`` -- the test button
# and "Run now" -- is dropped and created again so a trigger a person stopped still runs once by
# hand; only a trigger the suspension turned off is ``trigger.disabled``. Same arguments, result,
# owner and configuration; the drop takes its grant with it and 0013 grants ``EXECUTE`` to
# ``oaf_app`` again, the one grantee 0002 gave it.
M11_RUN_NOW_STOPPED = "m11_triggers/0013_run_now_stopped_trigger"
# oaf-triggers#13 (0014): A81 ``oaf.enqueue_due_schedules()`` is dropped and created again so one
# tenant's unusable schedule is skipped instead of ending the batch for every tenant. Same
# signature, result, owner and configuration; the drop takes its grant with it and 0014 grants
# ``EXECUTE`` to ``oaf_triggers_worker`` again, the grantee 0007 moved it to.
M11_SCHEDULE_BATCH = "m11_triggers/0014_schedule_batch_isolation"
#: The phase 2 event-job owners whose A77 calls A92: M9's and M11's, for M13's alert consumers.
ALERT_EVENT_JOB_ROLES = frozenset({"m09_orchestrator_event_jobs", "m11_triggers_event_jobs"})

# M1's tenant tables a delegation does not reach (oaf-api#126): membership, sharing, keys, run
# scopes and the tenant's sign-in policy are the buyer's own administration.
M01_NO_DELEGATION_TABLES = (
    "invitations",
    "teams",
    "team_members",
    "resources",
    "shares",
    "api_keys",
    "run_scopes",
    "tenant_auth_policy",
)
M03_VAULT_TABLES = ("tenant_keys", "tenant_key_state", "secrets", "secret_access_log", "outbox")

TABLES: dict[str, TablePin] = {
    # M3 (Task 17): the tenant tables of contract M03 section 1. The installation tables
    # (master_keys, installation_keys, installation_secrets) are reachable by no application role.
    # Sealed material, wrapped keys and their use: no delegation (oaf-api#126).
    **{
        f"m03_vault.{t}": _no_delegation(
            "m03_vault/0001_vault", M03_NO_DELEGATION, M03_NO_FILE_LINK
        )
        for t in M03_VAULT_TABLES
    },
    # The two an upload through a link read under the link from 0019 (oaf-api#391): a PUT link
    # read the tenant's rows, took the key state's lock and counted on the key row. Since 0021
    # (oaf-api#405) A168 does those statements and both policies are gone, so each table has its
    # wall alone, which refuses every link; the pins below are what a database between the two
    # revisions is owed.
    **{
        f"m03_vault.{t}": replace(
            _no_delegation("m03_vault/0001_vault", M03_NO_DELEGATION, M03_NO_FILE_LINK),
            read_policy=PUT_LINK_ONLY,
            read_policy_by=M03_NO_FILE_LINK,
            read_policy_dropped_by=M03_LINK_KEY_DEFINER,
            update_policy=PUT_LINK_ONLY,
            update_policy_check=check,
            update_policy_by=M03_NO_FILE_LINK,
            update_policy_dropped_by=M03_LINK_KEY_DEFINER,
        )
        for t, check in (("tenant_keys", PUT_LINK_ONLY), ("tenant_key_state", NEVER))
    },
    **{
        f"m01_identity.{table}": _no_delegation(M01_TABLES, M01_NO_DELEGATION, M01_NO_FILE_LINK)
        for table in M01_NO_DELEGATION_TABLES
    },
    # Written in the transaction of a change and read by no application role.
    "m01_identity.outbox": _plain_no_link(M01_TABLES, M01_NO_FILE_LINK),
}
TABLES["m12_outside_doors.rate_limit_counters"] = _plain_no_link(
    "m12_outside_doors/0001_rate_limit_counters", M12_NO_FILE_LINK
)
# M13 (Task 15): the tenant audit stream and this module's own outbox. The operator stream, the
# email queue and the one delivery-setting row carry no tenant and are on the allowlist below.
TABLES.update(
    {
        f"m13_observability.{table}": _plain_no_link(
            "m13_observability/0001_audit_and_email", M13_NO_FILE_LINK
        )
        for table in ("audit_entries", "outbox")
    }
)
# M13's alert rules, alerts and per-event keys (oaf-api#37): created on the wall that refuses a
# delegation and a file_link and admits a job, the kind the event worker raises an alert under
# (README C30).
TABLES.update(
    {
        f"m13_observability.{table}": TablePin(
            policy=NO_DELEGATION_NO_LINK_WALL, migration=M13_ALERTS, phase=2
        )
        for table in ("alert_rules", "alerts", "alert_events")
    }
)
# M4 (Task 24): contract M04 section 1. Every table of this module is behind the wall -- there is
# no installation-scope provider row -- and the model table it enriches a catalogue from is a file
# in the package, not a table.
# A delegation reads the providers, models, defaults and usage M04 section 2b admits it to (a
# publisher installing into its buyer, phase 5), and not the spend limits, which only the buyer's
# own session or key reads (oaf-api#126). No application role reads the outbox, and from
# oaf-api#235 no delegation writes it.
#
# Those four are **read-only** to a delegation (oaf-api#235): section 2b admits it to eight read
# operations of this module and to no write, while ``oaf_app`` holds UPDATE and DELETE on
# ``providers``, ``models`` and ``model_defaults`` and INSERT on ``usage_records``. Under one
# policy covering both directions the database permitted what only the service refused -- and
# ``providers.base_url`` and ``providers.secret_id`` decide where the buyer's provider key is
# sent, so a publisher rewriting them is the buyer's key going to a host of the publisher's
# choosing. ``usage_records`` is in the same revision for the same reason: a usage row is written
# under a ``run`` and read by ``query_usage``, so a delegation's INSERT is a forged entry on the
# buyer's spend with no operation behind it.
TABLES.update(
    {
        f"m04_providers.{table}": _delegation_reads_only(
            "m04_providers/0001_providers", M04_READ_ONLY_DELEGATION, M04_NO_FILE_LINK
        )
        for table in ("providers", "models", "model_defaults", "usage_records")
    }
)
# Written in the transaction of a change and read by no application role -- and written by no
# delegation (oaf-api#235). ``oaf_app`` holds INSERT on it, so under the plain wall a delegation
# could plant an M4 event in the buyer's outbox with no change behind it; the refusing wall puts
# that refusal in the database rather than in the service. The readers bypass the wall.
TABLES["m04_providers.outbox"] = _no_delegation(
    "m04_providers/0001_providers", M04_READ_ONLY_DELEGATION, M04_NO_FILE_LINK
)
TABLES.update(
    {
        f"m04_providers.{table}": _no_delegation(
            "m04_providers/0001_providers", M04_NO_DELEGATION, M04_NO_FILE_LINK
        )
        for table in ("spend_limits", "spend_limit_notices")
    }
)
# M6 (the thin slice's S3, oaf-api#291): contract M06 section 1's ``agents``, ``agent_versions``
# and ``edit_locks``. One migration creates all three **with both policies already on them**, so
# unlike M1's, M3's and M4's tables there is no ``policy_before``/``policy_by`` pair to carry: a
# module that ships the split in its first revision has no release in which the plain wall was
# live, and nothing to gate.
#
# Read-only to a delegation, the shape oaf-api#235 built: section 3 admits one to ``listAgents``,
# ``getAgent``, ``listAgentVersions`` and ``getAgentVersion`` and to no write, while ``oaf_app``
# holds UPDATE and DELETE on ``agents`` and ``edit_locks`` and INSERT on ``agent_versions``. Under
# one policy covering both directions a publisher's delegation in a buyer workspace could rewrite
# the buyer's draft, take its edit lock, or -- the sharpest of the three -- insert a row in
# ``agent_versions``, which is the document a run executes.
#
# Its ``outbox`` and the rest of section 1 arrived with phase 3 Task 3a (``M06_TABLES``, below),
# which also made the three walls refuse the ``job`` credential every write: section 1 admits it on
# ``agents`` and ``agent_versions`` **for reading** (``current_published`` under a trigger firing's
# job), which their read policy still gives it, and on ``edit_locks`` not at all, so that table's
# read policy refuses it too. Its ``purge_tenant_rows`` came ahead of that phase (``M06_PURGE``,
# oaf-api#372).
M06_TABLES = "m06_agents/0006_agents_phase3"
# A76, A77 and the purge replaced in place to empty the new tables (oaf-api#45).
M06_DEFINERS = "m06_agents/0007_agents_definers"
M06_EVENT_JOBS = "m06_agents_event_jobs"
M06_EVENT_OWNERS = frozenset({"m06_agents_outbox_reader", M06_EVENT_JOBS})
# Agent tests (oaf-api#51): pending results and the run-end release definer.
M06_AGENT_TESTS = "m06_agents/0012_agent_tests"
# A92's EXECUTE and the authority schema for M6's A77 owner, in M1's chain (oaf-api#45).
M01_AGENTS_EVENT_JOBS = "m01_identity/0040_agents_event_jobs"
# Approval-link credentials (oaf-api#62): A23 and oaf.current_approval_link().
M01_APPROVAL_LINK = "m01_identity/0045_approval_link"
# Both replaced in place (oaf-api#63, oaf-kernel#231): M9's status word ``open``, and a notifying
# run only for the action it holds.
M01_APPROVAL_LINK_OWNER = "m01_identity/0046_approval_link_owner"
NO_DELEGATION_NO_JOB_NO_LINK_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    "'delegation'::text) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    f"'job'::text) AND {_FILE_LINK_REFUSAL})"
)
# M13's notification channels, verification sends and Mattermost settings (oaf-api#63): the
# routes are a member's session and an admin's session or key, and notify_pending_action runs under
# the notifying session, key or run, so the wall refuses a delegation, a job and a file_link.
TABLES.update(
    {
        f"m13_observability.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M13_NOTIFICATIONS, phase=2
        )
        for table in ("notification_channels", "verification_sends", "mattermost_settings")
    }
)
# notify_pending_action's deliveries (oaf-api#63): ids, the channel and the time, never a link's
# token or hash; behind the same wall.
TABLES["m13_observability.notification_deliveries"] = TablePin(
    policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M13_DELIVERIES, phase=2
)
TENANT_WALL_NO_JOB_NO_LINK = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    f"'job'::text) AND {_FILE_LINK_REFUSAL})"
)
TABLES.update(
    {
        f"m06_agents.{table}": replace(
            _delegation_reads_only_from_creation("m06_agents/0001_agents", M06_NO_FILE_LINK),
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL,
            policy_steps=((M06_NO_FILE_LINK, NO_DELEGATION_NO_LINK_WALL),),
            policy_by=M06_TABLES,
        )
        for table in ("agents", "agent_versions")
    }
)
TABLES["m06_agents.edit_locks"] = replace(
    _delegation_reads_only_from_creation("m06_agents/0001_agents", M06_NO_FILE_LINK),
    policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    policy_steps=((M06_NO_FILE_LINK, NO_DELEGATION_NO_LINK_WALL),),
    policy_by=M06_TABLES,
    read_policy=TENANT_WALL_NO_JOB_NO_LINK,
    read_policy_steps=(
        ("m06_agents/0001_agents", TENANT_WALL),
        (M06_NO_FILE_LINK, TENANT_WALL_NO_LINK),
    ),
    read_policy_by=M06_TABLES,
)
# M6's threads (slices 3 and 4, S32, oaf-api#326; contract M06 *Threads in slices 3 and 4*). The
# wall is the **owner's**, not only the tenant's: a person's credential reaches only the threads
# its user created, and only those threads' turns, in both directions; a run reaches threads and
# only its own run's turns; a delegation nothing. ``tenant_read`` widens reads alone to every
# thread of the tenant for a session whose user is a workspace admin or owner. Created this way in
# their first revision, so there is no ``policy_before``/``policy_by`` pair. Postgres 16's deparse.
M06_THREADS_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND (((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text])) AND (creator_user_id = ('usr_'::text "
    "|| replace((( SELECT oaf.current_subject() AS current_subject))::text, "
    "'-'::text, ''::text)))) OR (( SELECT oaf.current_credential_kind() AS "
    "current_credential_kind) = 'run'::text)))"
)
M06_THREAD_MESSAGES_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND (((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text])) AND (thread_id IN ( SELECT t.id\n"
    "   FROM m06_agents.threads t\n"
    "  WHERE (t.creator_user_id = ('usr_'::text || replace((( SELECT "
    "oaf.current_subject() AS current_subject))::text, '-'::text, ''::text)))))) OR "
    "((( SELECT oaf.current_credential_kind() AS current_credential_kind) = "
    "'run'::text) AND (run_id = ('run_'::text || replace((( SELECT "
    "oaf.current_subject() AS current_subject))::text, '-'::text, ''::text))))))"
)
M06_THREADS_ADMIN_READ = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND (( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = 'session'::text) "
    "AND (EXISTS ( SELECT 1\n"
    "   FROM oaf.member_profiles() p(membership_id, user_id, role, email, name, "
    "language)\n"
    "  WHERE ((p.user_id = ( SELECT oaf.current_subject() AS current_subject)) AND "
    "(p.role = ANY (ARRAY['admin'::text, 'owner'::text]))))))"
)
# Memory (oaf-api#50, phase 3 Task 4a; ``M06_MEMORY``): an API key also owns the threads its own
# key id created (``key_…`` in ``creator_user_id``, plan Gaps 16), on both walls; and
# ``thread_messages``' walls bind a ``run`` to the thread its recorded scope names, through M1's
# ``oaf.current_run_thread()``: it reads every turn of that thread and no other, and writes only
# under its own run id into it. Postgres 16's deparse.
M06_MEMORY = "m06_agents/0010_memory"
M06_THREADS_WALL_MEMORY = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND (((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text])) AND ((creator_user_id = ('usr_'::text || "
    "replace((( SELECT oaf.current_subject() AS current_subject))::text, '-'::text, "
    "''::text))) OR ((( SELECT oaf.current_credential_kind() AS current_credential_kind) = "
    "'api_key'::text) AND (creator_user_id = ('key_'::text || replace((( SELECT "
    "oaf.current_credential_id() AS current_credential_id))::text, '-'::text, "
    "''::text)))))) OR (( SELECT oaf.current_credential_kind() AS current_credential_kind) = "
    "'run'::text)))"
)
M06_THREAD_MESSAGES_WALL_MEMORY = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND (((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text])) AND (thread_id IN ( SELECT t.id\n"
    "   FROM m06_agents.threads t\n"
    "  WHERE ((t.creator_user_id = ('usr_'::text || replace((( SELECT "
    "oaf.current_subject() AS current_subject))::text, '-'::text, ''::text))) OR ((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = 'api_key'::text) AND "
    "(t.creator_user_id = ('key_'::text || replace((( SELECT oaf.current_credential_id() AS "
    "current_credential_id))::text, '-'::text, ''::text)))))))) OR ((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = 'run'::text) AND (run_id = "
    "('run_'::text || replace((( SELECT oaf.current_subject() AS current_subject))::text, "
    "'-'::text, ''::text))) AND (('thr_'::text || replace((thread_id)::text, '-'::text, "
    "''::text)) = ( SELECT oaf.current_run_thread() AS current_run_thread)))))"
)
M06_THREAD_MESSAGES_READ_MEMORY = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND (((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = 'session'::text) AND (EXISTS "
    "( SELECT 1\n"
    "   FROM oaf.member_profiles() p(membership_id, user_id, role, email, name, "
    "language)\n"
    "  WHERE ((p.user_id = ( SELECT oaf.current_subject() AS current_subject)) AND "
    "(p.role = ANY (ARRAY['admin'::text, 'owner'::text])))))) OR ((( SELECT "
    "oaf.current_credential_kind() AS current_credential_kind) = 'run'::text) AND "
    "(('thr_'::text || replace((thread_id)::text, '-'::text, ''::text)) = ( SELECT "
    "oaf.current_run_thread() AS current_run_thread)))))"
)
TABLES["m06_agents.threads"] = TablePin(
    policy=M06_THREADS_WALL_MEMORY,
    migration="m06_agents/0002_threads",
    policy_before=M06_THREADS_WALL,
    policy_by=M06_MEMORY,
    read_policy=M06_THREADS_ADMIN_READ,
)
TABLES["m06_agents.thread_messages"] = TablePin(
    policy=M06_THREAD_MESSAGES_WALL_MEMORY,
    migration="m06_agents/0002_threads",
    policy_before=M06_THREAD_MESSAGES_WALL,
    policy_by=M06_MEMORY,
    read_policy=M06_THREAD_MESSAGES_READ_MEMORY,
    read_policy_by=M06_MEMORY,
    read_policy_steps=(("m06_agents/0002_threads", M06_THREADS_ADMIN_READ),),
)
# M6's phase 3 tables (oaf-api#45, phase 3 Task 3a), shipped by this phase 2 release ahead of their
# phase as the module's purge was, and pinned at phase 2 from their revision (the module landed at
# phase 2 with ``M06_PURGE``). The rest of section 1. Every wall refuses a delegation and a
# ``file_link``; ``agent_test_results``, ``knowledge_sets`` and ``outbox`` admit the ``job``
# credential, and **no other M06 table admits it** (section 1, the ruling of 2026-10-29; C5).
M06_JOB_TABLES = ("agent_test_results", "knowledge_sets", "outbox")
M06_NO_JOB_TABLES = (
    "agent_test_snapshots",
    "version_references",
    "knowledge_sources",
    "knowledge_set_sources",
    "knowledge_chunks",
    "notes",
    "agent_tests",
)
TABLES.update(
    {
        f"m06_agents.{table}": TablePin(
            policy=NO_DELEGATION_NO_LINK_WALL, migration=M06_TABLES, phase=2
        )
        for table in M06_JOB_TABLES
    }
)
TABLES.update(
    {
        f"m06_agents.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M06_TABLES, phase=2
        )
        for table in M06_NO_JOB_TABLES
    }
)
# M15 (oaf-api#52, phase 3 Task 8): contract M15 section 1, shipped by this phase 2 release ahead of
# its phase as M5's and M6's tables were, so pinned at phase 2 from their revision. Every wall
# refuses a delegation and a ``file_link``; ``conversations`` (the ``run.run.*`` job closes a
# conversation whose run ended) and ``outbox`` admit the ``job`` credential, and **no other M15
# table admits it** (section 1, the ruling of 2026-10-29; C5). Who owns a row is the service's
# rule, over ``user_id``; the wall is the tenant's.
M15_TABLES = "m15_assistant/0001_assistant"
# A76, A77 and the purge (oaf-api#52).
M15_DEFINERS = "m15_assistant/0002_assistant_definers"
# OpenAgenticFramework#572: the workspace's assistant settings, on the refusing wall, and M15's
# purge replaced in place to empty them.
M15_SETTINGS = "m15_assistant/0006_workspace_settings"
M15_EVENT_JOBS = "m15_assistant_event_jobs"
M15_EVENT_OWNERS = frozenset({"m15_assistant_outbox_reader", M15_EVENT_JOBS})
# A92's EXECUTE and the authority schema for M15's A77 owner, in M1's chain (oaf-api#52).
M01_ASSISTANT_EVENT_JOBS = "m01_identity/0043_assistant_event_jobs"
M15_JOB_TABLES = ("conversations", "outbox")
M15_NO_JOB_TABLES = ("onboarding_profiles", "turns", "changes")
TABLES.update(
    {
        f"m15_assistant.{table}": TablePin(
            policy=NO_DELEGATION_NO_LINK_WALL, migration=M15_TABLES, phase=2
        )
        for table in M15_JOB_TABLES
    }
)
TABLES.update(
    {
        f"m15_assistant.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M15_TABLES, phase=2
        )
        for table in M15_NO_JOB_TABLES
    }
)
TABLES["m15_assistant.workspace_settings"] = TablePin(
    policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M15_SETTINGS, phase=2
)
# OpenAgenticFramework#55: an agent's host grants. Every write refuses a delegation, a ``job`` and
# a ``file_link``; reads are the tenant's less a ``file_link``, the read policy ``agent_versions``
# has, so a trigger firing's ``job`` reads the grants of the agent it runs. The revision also
# replaces M6's purge in place to empty the table (``_PURGE_AHEAD``).
M06_HOST_GRANTS = "m06_agents/0020_host_grants"
TABLES["m06_agents.host_grants"] = TablePin(
    policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    migration=M06_HOST_GRANTS,
    phase=2,
    read_policy=TENANT_WALL_NO_LINK,
)
# M8 (oaf-api#57, phase 4 Task 1): contract M08 section 1's tenant tables, shipped by this phase 2
# release ahead of their phase as M6's phase 3 tables were, and pinned at phase 2 from their one
# revision (which also writes the module's purge, so the module lands at phase 2 with it). Every
# wall refuses a delegation and a ``file_link``; ``workflows`` and ``workflow_versions`` read back
# to a delegation and the ``job`` (section 3's delegation reads; ``current_published`` and
# ``trigger_nodes`` under a trigger firing's job), ``edit_locks`` to a delegation only. **Only
# ``workflow_test_results`` and ``outbox`` admit the job for writing** (section 1, C5).
M08_WORKFLOWS = "m08_workflows/0001_workflows"
# oaf-api#60: the tests and their runs; the worker enters the schema for the ``run.run.*`` job.
M08_WORKFLOW_TESTS = "m08_workflows/0002_workflow_tests"
M08_JOB_TABLES = ("workflow_test_results", "outbox")
M08_NO_JOB_TABLES = (
    "workflow_test_snapshots",
    "version_references",
    "pinned_samples",
    "workflow_tests",
)
TABLES.update(
    {
        f"m08_workflows.{table}": TablePin(
            policy=NO_DELEGATION_NO_LINK_WALL, migration=M08_WORKFLOWS, phase=2
        )
        for table in M08_JOB_TABLES
    }
)
TABLES.update(
    {
        f"m08_workflows.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M08_WORKFLOWS, phase=2
        )
        for table in M08_NO_JOB_TABLES
    }
)
TABLES.update(
    {
        f"m08_workflows.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL,
            migration=M08_WORKFLOWS,
            read_policy=TENANT_WALL_NO_LINK,
            phase=2,
        )
        for table in ("workflows", "workflow_versions")
    }
)
TABLES["m08_workflows.edit_locks"] = TablePin(
    policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    migration=M08_WORKFLOWS,
    read_policy=TENANT_WALL_NO_JOB_NO_LINK,
    phase=2,
)
# oaf-api#53: the draft edit history the assistant's undo of ``updateWorkflowDraft`` restores from
# (the audit names fields, never values). The wall of every M08 table that refuses the job; the
# purge reaches it through the cascade from ``workflows``.
M08_DRAFT_EDITS = "m08_workflows/0005_draft_edits"
TABLES["m08_workflows.draft_edits"] = TablePin(
    policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M08_DRAFT_EDITS, phase=2
)
# OpenAgenticFramework#628: the publish gate's test-run record. The wall of the M08 tables that
# admit the job (the ``run.run.*`` job finishes a row); the purge reaches it through the cascade
# from ``workflows``.
M08_TEST_RUNS = "m08_workflows/0008_test_runs_and_build_target"
TABLES["m08_workflows.workflow_test_runs"] = TablePin(
    policy=NO_DELEGATION_NO_LINK_WALL, migration=M08_TEST_RUNS, phase=2
)
# oaf-api#70 (phase 4 Task 12): M8's A76 and A77, ahead of phase 4 with its tables, as M15's were.
M08_EVENT_DEFINERS = "m08_workflows/0006_workflow_event_definers"
M08_EVENT_JOBS = "m08_workflows_event_jobs"
M08_EVENT_OWNERS = frozenset({"m08_workflows_outbox_reader", M08_EVENT_JOBS})
# A92's EXECUTE and the authority schema for M8's A77 owner, in M1's chain (oaf-api#70).
M01_WORKFLOW_EVENT_JOBS = "m01_identity/0047_workflow_event_jobs"
# M5 (slice 2's S12, oaf-api#307): contract M05 section 1's ``connections``, created with both
# policies already on it, as M6's tables are -- no ``policy_before``/``policy_by`` pair, because
# no release ever had the plain wall live on it.
#
# Read-only to a delegation: section 3 admits one to ``listConnections`` and ``getConnection`` and
# to no write, while ``oaf_app`` holds INSERT and DELETE. A connection names the repository a
# tenant's token is pushed to and the vault handle of that token, so a delegation that could
# insert one could aim the buyer's own credential at a repository of the publisher's choosing.
#
# Its ``outbox`` and its readers arrived with the rest of section 1 (``M05_TOOLS``, below). Its
# ``purge_tenant_rows`` came ahead of that phase (``M05_PURGE``, oaf-api#372). Its wall admits the
# ``job`` credential, which section 1 lists ``connections`` under, unchanged.
TABLES["m05_tools.connections"] = _delegation_reads_only_from_creation(
    "m05_tools/0001_connections", M05_NO_FILE_LINK
)
# M5's phase 3 tables (oaf-api#39, phase 3 Task 1a), shipped by this phase 2 release ahead of their
# phase as the module's purge was, and pinned at phase 2 from their revision (the module landed at
# phase 2 with ``M05_PURGE``). The rest of section 1 but the two OpenAPI tables (phase 4). Every
# wall refuses a delegation and a ``file_link``; ``oauth_apps`` and ``outbox`` admit the ``job``
# credential as ``connections`` does, and **no other M05 table admits it** (section 1, the ruling of
# 2026-10-29): those refuse it in their wall. The installation tables are global (below).
M05_TOOLS = "m05_tools/0005_tools"
# A76, A77, A39, A96, A19, A82 and the purge replaced in place to empty the new tables.
M05_DEFINERS = "m05_tools/0006_tools_definers"
M05_KINDS_SEED = "m05_tools/0007_connection_kinds_seed"
# oaf-api#41 (phase 3 Task 1): the operator-authorised writes of M5's installation tables -- the
# extension install and the trust policy -- each refusing a non-operator credential in its body.
M05_TRUST = "m05_tools/0009_trust_and_install"
# oaf-api#43 (phase 3 Task 2a): the OAuth app and flow grants, A82 for the API login's refresh
# loop, and the refresh binding the refresh dequeue reads.
M05_OAUTH_CONNECTIONS = "m05_tools/0013_oauth_connections"
M05_EVENT_JOBS = "m05_tools_event_jobs"
M05_EVENT_OWNERS = frozenset({"m05_tools_outbox_reader", M05_EVENT_JOBS})
# A92 and A95 for M5's two owners, granted in the chain that owns both functions.
M01_M05_GRANTS = "m01_identity/0039_m05_definer_grants"
NO_DELEGATION_NO_JOB_NO_LINK_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    "'delegation'::text) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    f"'job'::text) AND {_FILE_LINK_REFUSAL})"
)
M05_JOB_TABLES = ("oauth_apps", "outbox")
M05_NO_JOB_TABLES = (
    "tenant_packages",
    "tenant_tool_versions",
    "mcp_servers",
    "mcp_snapshots",
    "oauth_flows",
)
TABLES.update(
    {
        f"m05_tools.{table}": TablePin(
            policy=NO_DELEGATION_NO_LINK_WALL, migration=M05_TOOLS, phase=2
        )
        for table in M05_JOB_TABLES
    }
)
TABLES.update(
    {
        f"m05_tools.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M05_TOOLS, phase=2
        )
        for table in M05_NO_JOB_TABLES
    }
)
# oaf-api#66 (phase 4 Task 5j): the two OpenAPI tables, behind the same wall (no ``job``, no
# delegation, no ``file_link``). Shipped by this release ahead of their phase, as M5's phase 3
# tables were, so pinned at phase 2 from their revision, which also replaces the purge in place
# to empty them (``_PURGE_AHEAD`` below).
M05_OPENAPI = "m05_tools/0018_openapi_imports"
# oaf-api#554: ``connections.last_refresh_run`` and A19 for the API login (on-use OAuth refresh).
M05_LAST_REFRESH_RUN = "m05_tools/0019_connection_last_refresh_run"
#: oaf-api#556: the migrate step's route to a platform package (owner only).
M05_PLATFORM_INSTALL = "m05_tools/0020_platform_install"
M05_OPENAPI_TABLES = ("openapi_imports", "openapi_snapshots")
TABLES.update(
    {
        f"m05_tools.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M05_OPENAPI, phase=2
        )
        for table in M05_OPENAPI_TABLES
    }
)
# OpenAgenticFramework#598 (part B): the API catalogue's two tenant tables, behind the same wall,
# pinned at phase 2 from their revision, which also replaces the purge in place to empty them.
M05_API_CATALOGUE = "m05_tools/0021_api_catalogue"
M05_API_CATALOGUE_TABLES = ("api_catalogue_settings", "catalogue_import_claims")
TABLES.update(
    {
        f"m05_tools.{table}": TablePin(
            policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL, migration=M05_API_CATALOGUE, phase=2
        )
        for table in M05_API_CATALOGUE_TABLES
    }
)
# OpenAgenticFramework#671 (slice 1b, release 1): ``connection_assignments``, behind the same
# wall (no ``job``, no delegation, no ``file_link``: item 2), pinned at phase 2 from its revision.
# The revision also adds ``connections.assignment_required`` with release 1's
# ``CHECK (NOT assignment_required)``; the purge needs no change, because a connection's
# assignments are deleted with it (``ON DELETE CASCADE``).
M05_ASSIGNMENTS = "m05_tools/0023_connection_assignments"
# Release 2 (slice 1c, ``0025_assignment_writes``): the login gains INSERT and DELETE, and the wall
# is split so the database says what M05's item 2 says. ``tenant_wall`` admits the tenant's sessions
# alone (a signed-in person assigns and removes, owner decision 5); ``tenant_read`` is release 1's
# wall, for reads (a session, a key and a run); ``run_first_use`` (FOR UPDATE) admits the tenant's
# runs, whose column grant is the two first-use columns. A database still at release 1 is owed
# release 1's one wall and nothing else.
M05_ASSIGNMENT_WRITES = "m05_tools/0025_assignment_writes"
_SESSION_ONLY_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) = 'session'::text))"
)
_RUN_ONLY_UPDATE = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) = 'run'::text))"
)
TABLES["m05_tools.connection_assignments"] = TablePin(
    policy=_SESSION_ONLY_WALL,
    migration=M05_ASSIGNMENTS,
    policy_before=NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    policy_by=M05_ASSIGNMENT_WRITES,
    read_policy=NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    read_policy_by=M05_ASSIGNMENT_WRITES,
    update_policy=_RUN_ONLY_UPDATE,
    update_policy_check=_RUN_ONLY_UPDATE,
    update_policy_by=M05_ASSIGNMENT_WRITES,
    update_policy_name="run_first_use",
    phase=2,
)
# The idempotency rows of mutating internal calls that take a credential (oaf-api#103). The tenant
# is in the primary key and behind the wall, so a stored response never crosses a tenant.
TABLES[IDEMPOTENCY_TENANT_TABLE] = TablePin(
    policy=TENANT_WALL_NO_LINK,
    migration="oaf/0004_internal_idempotency",
    policy_before=TENANT_WALL,
    policy_by=OAF_NO_FILE_LINK,
    policy_name=IDEMPOTENCY_TENANT_POLICY,
)
# M9 (oaf-orchestrator 0001): the run table, its per-run event counter and the event store, each
# behind the plain tenant wall with the one policy ``tenant_wall`` (ENABLE + FORCE), as the
# migration writes them. Plain and not the delegation-refusing wall: contract M9 section 1 admits
# the ``job`` credential to these three, and the orchestrator's plan (P5-10) adds delegations on
# run endpoints later, so no delegation refusal is owed or pinned yet. ``event_epoch`` is the
# installation-scope row and is in the allowlist below. The migration also creates the two
# internal-call idempotency tables in this schema, named and walled as the kernel's SQL writes them.
#
# Every M9 wall below was written as the plain wall and moved onto ``TENANT_WALL_NO_LINK`` by
# ``M09_NO_FILE_LINK`` (oaf-orchestrator#43): a ``file_link`` reads none of them.
TABLES.update(
    {
        f"m09_orchestrator.{table}": _plain_no_link(M09_RUNS_AND_EVENTS, M09_NO_FILE_LINK)
        for table in ("runs", "run_seq", "run_events")
    }
)
TABLES["m09_orchestrator.oaf_internal_idempotency"] = TablePin(
    policy=TENANT_WALL_NO_LINK,
    migration=M09_RUNS_AND_EVENTS,
    policy_before=TENANT_WALL,
    policy_by=M09_NO_FILE_LINK,
    policy_name=IDEMPOTENCY_TENANT_POLICY,
)
# M9's 0003 (oaf-orchestrator S33, oaf-api#327; contract M09 section 1, S30-2 and S30-3):
# ``run_threads``, the row every thread transition locks (SELECT, INSERT and UPDATE to the API and
# worker logins), and ``run_idempotency``, the ``Idempotency-Key`` rows of ``startRun`` (SELECT,
# INSERT and DELETE to the API login only). Each ENABLE + FORCE with the one plain ``tenant_wall``,
# as 0001's tables, for the same reason: no delegation refusal is owed on run tables yet (P5-10).
TABLES.update(
    {
        f"m09_orchestrator.{table}": _plain_no_link(M09_RUN_THREADS, M09_NO_FILE_LINK)
        for table in ("run_threads", "run_idempotency")
    }
)
# M9's 0003d (oaf-orchestrator#3): ``pending_actions``, ENABLE + FORCE with the one plain
# ``tenant_wall`` (the ``job`` credential the contract lists for it is admitted by the same wall),
# SELECT, INSERT and UPDATE to the API and worker logins, SELECT and UPDATE to A15's owner, SELECT
# and DELETE to the purge owner. Taken out of ``PHASE2_TABLES`` below: it lands ahead of 0004.
TABLES["m09_orchestrator.pending_actions"] = _plain_no_link(M09_PENDING_ACTIONS, M09_NO_FILE_LINK)
# M9's 0003e (oaf-orchestrator#2): ``operation_ledger`` and ``waits``, each ENABLE + FORCE with the
# one plain ``tenant_wall``, SELECT, INSERT and UPDATE to the API and worker logins, SELECT and
# DELETE to the purge owner; ``waits`` also SELECT and UPDATE to A15's owner. Taken out of
# ``PHASE2_TABLES`` below: they land ahead of 0004.
TABLES.update(
    {
        f"m09_orchestrator.{table}": _plain_no_link(M09_LEDGER_CHILD_WAITS, M09_NO_FILE_LINK)
        for table in ("operation_ledger", "waits")
    }
)
# M9's 0003l (oaf-orchestrator#60): ``run_settings``, ENABLE + FORCE with the one wall, created on
# the refusing wall: no delegation (contract M09 section 3 admits only a session or an API key to
# the run settings) and no ``file_link`` (0003g said the tables still to land owed the clause), so
# no ``policy_before``/``policy_by`` pair. SELECT, INSERT and UPDATE to the API login, SELECT and
# DELETE to the purge owner. Taken out of ``PHASE2_TABLES`` below: it lands ahead of 0004.
TABLES["m09_orchestrator.run_settings"] = TablePin(
    policy=NO_DELEGATION_NO_LINK_WALL, migration=M09_RUN_SETTINGS
)
# M9's 0003n (oaf-orchestrator#7): ``run_inputs``, ENABLE + FORCE with the one wall, created on the
# ``file_link``-refusing wall (0003g said the tables still to land owed the clause), so no
# ``policy_before``/``policy_by`` pair. The run tables' wall, not the delegation-refusing one:
# contract M09 section 3 admits a delegation to ``sendRunInput``. SELECT, INSERT and UPDATE to the
# API login, SELECT to the worker's, SELECT and DELETE to the purge owner. Taken out of
# ``PHASE2_TABLES`` below: it lands ahead of 0004.
TABLES["m09_orchestrator.run_inputs"] = TablePin(
    policy=TENANT_WALL_NO_LINK, migration=M09_LONG_LIVED
)
# M9's 0003r (oaf-orchestrator#9): ``steps``, ENABLE + FORCE with the one wall, created on the
# ``file_link``-refusing wall, so no ``policy_before``/``policy_by`` pair. The run tables' wall:
# contract M09 section 3 admits a delegation to ``getStepItems``. SELECT, INSERT and UPDATE to the
# API login and to the worker's (each records the steps it runs), SELECT and DELETE to the purge
# owner. Taken out of ``PHASE2_TABLES`` below: it lands ahead of 0004.
TABLES["m09_orchestrator.steps"] = TablePin(policy=TENANT_WALL_NO_LINK, migration=M09_STEPS)
# M9's 0004f (OpenAgenticFramework#55): ``web_access_settings``, ENABLE + FORCE with the one
# wall, created on the ``file_link``-refusing wall, so no ``policy_before``/``policy_by`` pair.
# The tenant's wall: every credential that starts a run reads the mode at the start (a session, an
# API key, a run starting a child, a trigger's job). SELECT, INSERT and UPDATE to the API login,
# SELECT to the worker's, SELECT and DELETE to the purge owner.
TABLES["m09_orchestrator.web_access_settings"] = TablePin(
    policy=TENANT_WALL_NO_LINK, migration=M09_WEB_ACCESS
)
# Phase 2 tenant tables (oaf-api#25): M09, M10 (``boxes``, ``box_routes``, ``outbox``; the
# remote-runner tables stay phase 6), M11 (less phase 4's ``email_addresses``) and M18, section 1
# of each contract. Each is owed only once its module has landed at phase 2 (``PHASE_HEADS``)
# **and** the revision its pin names has run, and is refused before -- so the placeholder
# ``<module>/phase2`` here makes every one of them absent-required until the module task that
# creates it names its revision.
#
# The policy pinned is the plain tenant wall, as for M9's phase 1 tables. Where a contract widens
# a table's wall (M18's ``files`` admits the ``file_link`` credential, several admit ``job``), the
# module task replaces the expression with the one its migration writes; until then the guard
# fails **closed** on that table rather than accepting a policy nobody has read. The
# installation-scope tables of these sections (M9's run caps, M18's ``installation_objects``,
# M11's phase 4 ``inbound_email_settings``) are not pinned here: reachable by an application role
# while unpinned is already a finding, and their module task pins them with the grants it writes.
PHASE2_TABLES: dict[str, tuple[str, ...]] = {
    "m09_orchestrator": ("outbox",),
    "m10_runner": ("boxes", "box_routes", "outbox"),
    "m11_triggers": (
        "triggers",
        "webhook_endpoints",
        "schedules",
        "watchers",
        "watcher_seen",
        "trigger_firings",
        "outbox",
    ),
}
TABLES.update(
    {
        f"{module}.{table}": TablePin(policy=TENANT_WALL, migration=f"{module}/phase2", phase=2)
        for module, tables in PHASE2_TABLES.items()
        for table in tables
    }
)
# The phase 2 tables a module task has created, by the revision that created them: the placeholder
# above replaced by the real name, the plain tenant wall kept (each was read against the migration).
PHASE2_TABLES_LANDED: dict[str, str] = {
    # oaf-runner#3: ENABLE + FORCE and one policy, tenant_wall, USING and WITH CHECK the wall.
    "m10_runner.boxes": "m10_runner/0003_boxes",
}
TABLES.update(
    {
        name: TablePin(policy=TENANT_WALL, migration=migration, phase=2)
        for name, migration in PHASE2_TABLES_LANDED.items()
    }
)
# oaf-runner#55: ``boxes`` moved onto ``TENANT_WALL_NO_LINK`` by ``M10_NO_FILE_LINK``.
TABLES["m10_runner.boxes"] = TablePin(
    policy=TENANT_WALL_NO_LINK,
    migration=PHASE2_TABLES_LANDED["m10_runner.boxes"],
    policy_before=TENANT_WALL,
    policy_by=M10_NO_FILE_LINK,
    phase=2,
)
# M11 (oaf-triggers#1, ``0001_triggers``): contract M11 section 1's job admission (ruling of
# 2026-10-29) with oaf-api#404's file_link refusal, both written in at creation, so there is no
# ``policy_before``/``policy_by`` pair. ``webhook_endpoints`` and ``schedules`` are never reached by
# a job; ``triggers`` is read by one and written by none, so its wall refuses a job and a
# ``FOR SELECT`` policy admits it to read; the other four admit the job. Postgres 16's deparse.
M11_NO_JOB_NO_LINK_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) IS DISTINCT FROM "
    f"'job'::text) AND {_FILE_LINK_REFUSAL})"
)
TABLES.update(
    {
        f"m11_triggers.{table}": TablePin(
            policy=M11_NO_JOB_NO_LINK_WALL, migration=M11_TRIGGERS, phase=2
        )
        for table in ("webhook_endpoints", "schedules")
    }
)
TABLES["m11_triggers.triggers"] = TablePin(
    policy=M11_NO_JOB_NO_LINK_WALL,
    migration=M11_TRIGGERS,
    read_policy=TENANT_WALL_NO_LINK,
    phase=2,
)
TABLES.update(
    {
        f"m11_triggers.{table}": TablePin(
            policy=TENANT_WALL_NO_LINK, migration=M11_TRIGGERS, phase=2
        )
        for table in ("watchers", "watcher_seen", "trigger_firings", "outbox")
    }
)
# oaf-triggers#6 (0011): an email trigger's address and sender allowlist. The intake job reads it
# under its bound credential, so its wall is the plain one less a ``file_link`` from creation.
TABLES["m11_triggers.email_addresses"] = TablePin(
    policy=TENANT_WALL_NO_LINK, migration=M11_INBOUND_EMAIL, phase=2
)
# The kernel's idempotency table in M11's schema, its wall moved onto the refusal in the same
# revision that creates it, so it was never live on the kernel's plain wall.
TABLES["m11_triggers.oaf_internal_idempotency"] = TablePin(
    policy=TENANT_WALL_NO_LINK,
    migration=M11_TRIGGERS,
    policy_name=IDEMPOTENCY_TENANT_POLICY,
    phase=2,
)

# M2 (Task 19): contract M02 section 1. ``purge_schedule`` is absent deliberately -- no application
# role holds a privilege on it, so it is not reachable and carries no policy; it is written by the
# deletion and restore definers and read by the grace-end purge definers. M18's
# ``tenant_tombstones`` is absent for the same reason (ADR 0006 A6).
TABLES["m02_tenancy.tenants"] = TablePin(
    policy=OWN_ROW_WALL_NO_LINK,
    migration=M02_TABLES,
    policy_before=OWN_ROW_WALL,
    policy_by=M02_NO_FILE_LINK,
)
TABLES.update(
    {
        f"m02_tenancy.{table}": _no_delegation(M02_TABLES, M02_NO_DELEGATION, M02_NO_FILE_LINK)
        for table in ("support_grants", "delegations", "exports")
    }
)
TABLES["m02_tenancy.outbox"] = _plain_no_link(M02_TABLES, M02_NO_FILE_LINK)

# The installation tables of contract M03 section 1 that no application role may reach: the master
# keys, the installation data keys and secrets, and the sealed-value reports of OQ 7. Only the
# definers of their owner roles read or write them. Pinned so a grant on one is named as what it is,
# and so a table that has gone missing is a finding rather than a quiet pass.
INSTALLATION_TABLES: dict[str, str] = {
    "m03_vault.master_keys": "m03_vault/0001_vault",
    "m03_vault.installation_keys": "m03_vault/0001_vault",
    "m03_vault.installation_secrets": "m03_vault/0001_vault",
    "m03_vault.installation_key_holders": "m03_vault/0016_installation_key_holders",
    # M9's lifecycle consumer's cursor (oaf-orchestrator 0003c): one row, one transaction id of
    # M2's outbox, read and moved by the maintenance login alone. No tenant column, no event.
    "m09_orchestrator.lifecycle_cursor": M09_LIFECYCLE_PURGE_QUEUE,
    # M11's (oaf-triggers#2, 0005), the same shape: read and moved by the maintenance login alone.
    "m11_triggers.lifecycle_cursor": M11_SCHEDULES,
}
# The application roles admitted on an installation table, and the revision that grants each.
# ``oaf_orchestrator_consumers`` reads and moves the lifecycle cursor (oaf-orchestrator#44, the
# same ``SELECT, UPDATE`` 0003c gave ``oaf_maint``); its ``BOUNDED_ROLES`` entry says that is all.
# Any other application role on any installation table, or this one before 0003f, is a finding.
INSTALLATION_TABLE_LOGINS: dict[str, dict[str, str]] = {
    "m09_orchestrator.lifecycle_cursor": {ORCHESTRATOR_CONSUMERS: M09_CONSUMERS_LOGIN},
    # oaf-triggers#24 (0007): M11's, likewise, for the trigger service's maintenance login.
    "m11_triggers.lifecycle_cursor": {TRIGGERS_MAINTENANCE: M11_TRIGGERS_LOGINS},
}

GLOBAL_TABLES = frozenset(
    {
        "m01_identity.users",
        "m01_identity.login_methods",
        "m01_identity.refresh_tokens",
        "m01_identity.login_attempts",
        "m01_identity.email_tokens",
        "m01_identity.two_factor",
        # oaf-api#228: a pending login's second step, keyed by the user; no tenant column.
        "m01_identity.second_factor_attempts",
        "m01_identity.operators",
        "m01_identity.installation_auth_settings",
        "m01_identity.auth_counters",
        # The singleton lock row of ADR 0016 point 3b: key ids and a version number, no tenant
        # and no key material. oaf_app holds SELECT and UPDATE (id) for its FOR SHARE lock.
        "m03_vault.vault_state",
        # The idempotency rows of no-tenant internal calls (oaf-api#103): no tenant column, so no
        # wall to pin. Its key is (service, operation, key) and it holds no tenant's data.
        IDEMPOTENCY_INSTALLATION_TABLE,
        # M13 (Task 15). The operator stream is readable only through
        # m13_observability.list_installation_audit, which refuses anyone but the installation
        # operator; application roles hold INSERT on it and nothing else. The email queue holds no
        # tenant column at all — an address being verified belongs to no tenant yet — and no link
        # in clear. email_delivery is the installation's one delivery-setting row.
        "m13_observability.installation_audit",
        "m13_observability.outgoing_email",
        # M18's link-signing key, sealed by M3 under the installation key (oaf-api#29): one row,
        # no tenant data, nothing readable without the installation key.
        "m18_files.link_signing_key",
        # M18's installation objects (oaf-api#30, ADR 0006 rule 8): signed code by identity
        # digest, no tenant column and outside tenant RLS. oaf_app holds SELECT and nothing else,
        # so no tenant credential can write installation scope; the maintenance login writes it.
        "m18_files.installation_objects",
        "m13_observability.email_delivery",
        # The module event worker's cursor per (consumer, emitter) and the event type of each job
        # it queued (oaf-api#14): transaction ids, event types and job ids, no tenant column.
        # Only oaf_worker holds anything on them: SELECT, INSERT (and UPDATE on the cursors).
        "m13_observability.event_cursors",
        "m13_observability.event_jobs",
        # M5's installation tables (oaf-api#39; contract M05 section 1, ADR 0006 rule 8): the
        # connection kinds, installation packages and their tool versions, and the trust policy.
        # No tenant column and outside tenant RLS. ``oaf_app`` holds SELECT and nothing else, so no
        # tenant credential can write installation scope; operator-authorised paths write them.
        "m05_tools.connection_kinds",
        "m05_tools.installation_packages",
        "m05_tools.installation_tool_versions",
        "m05_tools.approved_publishers",
        "m05_tools.trust_roots",
        "m05_tools.revocation_lists",
        # The API catalogue (OpenAgenticFramework#598): shipped entries pinned by digest, written
        # only by migrations; ``oaf_app`` holds SELECT alone.
        "m05_tools.api_catalogue",
        # Release generations (OpenAgenticFramework#33): each release's engine descriptors and
        # ``oaf`` package digests, no tenant column. Written by its owner, the migrate login, in
        # ``oaf-release-record``; ``oaf_app`` holds SELECT alone.
        "m05_tools.installation_release_generations",
        # The OpenTelemetry export row (oaf-api#36): endpoint, protocol and the switch, no
        # tenant column and no header secret. oaf_app holds SELECT and UPDATE (the operator's
        # routes, behind M1's check), oaf_auth SELECT alone (read at start).
        "m13_observability.telemetry_settings",
        # M10 (oaf-runner Task 16): the operator's egress allowlist. Installation-scoped (R18,
        # R30): no tenant column, so no wall to pin. oaf-runner's own migration creates it and
        # grants oaf_app SELECT, INSERT and DELETE; oaf-runner serves its changes only to service
        # ``api`` after the gateway's operator check (Ruling N2).
        "m10_runner.egress_allowlist",
        # M10 section 1 (RA2; ruled 2026-11-03 security check): the platform-internal ranges, so
        # A143 can refuse an entry overlapping one inside the database rather than only in the
        # runner. Installation-scoped -- a cidr primary key and nothing else, no tenant column and
        # so no wall to pin. Written only by oaf-runner's migrate step as the owner, which
        # replaces the rows at every migrate; no application role writes it and oaf_worker holds
        # SELECT (cidr) alone. oaf-runner#18 creates it; pinned here because oaf-api owns the
        # guard for m10_runner (oaf-api#191).
        "m10_runner.egress_platform_networks",
        # M9 (oaf-orchestrator 0001): the event store's failover epoch (ADR 0015 rule 8), one row
        # for the whole installation behind a CHECK that allows no second. No tenant column, so no
        # wall to pin; oaf_app and oaf_worker hold SELECT and nothing else.
        "m09_orchestrator.event_epoch",
        # The idempotency rows of no-tenant internal calls, in M9's schema (ADR 0020 amendment 7).
        "m09_orchestrator.oaf_internal_idempotency_installation",
        # M9 (oaf-orchestrator#60, 0003l): the operator's run caps (contract M09 section 1, ruling
        # R9). ``run_cap_default`` is one row behind a CHECK that allows no second, with no tenant
        # column. ``run_cap_overrides`` is keyed by the tenant the operator names -- the object of
        # ``setWorkspaceRunCap``, not the caller's tenant -- so it is installation scope and sits
        # outside the tenant wall, and the tenant purge deletes that tenant's row. oaf_app holds
        # SELECT and UPDATE on the first and SELECT, INSERT and UPDATE on the second, no DELETE;
        # each table's ``BEFORE INSERT OR UPDATE`` trigger (SECURITY INVOKER) raises 42501 unless
        # A46 says the credential in scope is the operator's session.
        "m09_orchestrator.run_cap_default",
        "m09_orchestrator.run_cap_overrides",
        # And in M11's (oaf-triggers 0001_triggers).
        "m11_triggers.oaf_internal_idempotency_installation",
        # M11 (oaf-triggers#6, 0011): the installation's mail domain, one row behind a CHECK that
        # allows no second, no tenant column. oaf_app holds SELECT and UPDATE (mail_domain,
        # updated_at), no INSERT or DELETE; oaf_triggers_worker and M11's definer owner SELECT.
        # Its ``BEFORE INSERT OR UPDATE`` trigger (SECURITY INVOKER) raises 42501 unless A46 says
        # the credential in scope is the operator's session.
        "m11_triggers.inbound_email_settings",
    }
)

# ------------------------------------------------------------------------------------ definers

OAF_0001 = "oaf/0001_roles_and_authority"
# Replaces oaf.dequeue_job and oaf.mint_delegation (oaf-api#12 G1, G2).
OAF_0003 = "oaf/0003_tenant_bound_values"
# Event jobs' own dequeue and finish; oaf.dequeue_job() stops taking them (oaf-api#14).
OAF_EVENT_JOBS = "oaf/0020_event_job_completion"
# oaf.current_tenant() and USAGE on this schema for A99 and A103's owner (oaf-api#28).
OAF_VAULT_LINK = "oaf/0021_vault_link_grants"
M01_DEFINERS = "m01_identity/0002_authority_definers"
M01_ADD_MEMBERSHIP = "m01_identity/0003_add_membership"
# The internal-call idempotency tables and their sweeping definer (oaf-api#103).
OAF_0004 = "oaf/0004_internal_idempotency"
# The writer of oaf.service_identities (oaf-api#154).
OAF_0007 = "oaf/0007_register_service_identity"
# USAGE on the authority schema for the event-job owners that were granted EXECUTE on
# oaf.enqueue_event_job_row without it (oaf-api#186).
OAF_0008 = "oaf/0008_event_job_schema_usage"
# A130's owner reaches the four oaf.current_* readers, and both of oaf-api#16's new owners
# get USAGE here: granted in this chain because it is the chain that creates them.
OAF_KEY_REVOKER = "oaf/0013_key_revoker_grants"
# A142's owner's USAGE on the authority schema, for the A46 call in its body (oaf-api#226).
OAF_SIGN_IN_CHECK = "oaf/0015_sign_in_check_usage"
# Replaces A2, A22, A40, A41 and creates A110 (oaf-api#12 G1-G3).
M01_TENANT_BOUND = "m01_identity/0004_tenant_bound_values"
# A94, the buyer key that rotates itself (oaf-api#16). Reserved as ``0005`` before the chain
# reached it and renumbered to the head at build time: 0005 is the hole this left, 0008 went to
# the egress writer, and the pin and the revision must agree or the guard reads the definer as
# present before its migration has run.
M01_KEYS = "m01_identity/0013_keys_and_operator"
# oaf-api#228: oaf.session_of, oaf.tenant_two_factor_policy and second_factor_attempts. Head
# computed from the scripts: 0015_member_reset_token (oaf-api#232), on 0013_keys_and_operator.
M01_TWO_FACTOR = "m01_identity/0016_two_factor"
# oaf.tenant_two_factor_policy replaced in place so an owner may switch into their own suspended
# workspace (security review on oaf-api#262). Head computed from the scripts: 0016_two_factor.
M01_OWNER_SUSPENDED = "m01_identity/0017_owner_switches_suspended"
# A134, the sign-in provider writer, and A142's owner's EXECUTE on A46 (oaf-api#226). Head
# computed from the scripts on origin/main: 0017_owner_switches_suspended (oaf-api#262).
M01_SIGN_IN_PROVIDER = "m01_identity/0018_sign_in_provider"
# A131 and A132, the first admin's rows and the operator's recovery (oaf-api#242). Re-parented onto
# 0018_sign_in_provider (oaf-api#270) when that landed first: the coordinator's brief said whichever
# lands second re-parents, and this one did. Head computed from the scripts, not from filenames.
M01_FIRST_ADMIN = "m01_identity/0019_first_admin_rows"
# A134 replaced in place so Microsoft names its tenant, and ``login_methods.issuer`` (coordinator
# rulings on oaf-api#279). Parents on this PR's 0020_redirect_login_secrets, which parents on
# 0019_first_admin_rows; head computed from the scripts.
M01_LOGIN_METHOD_ISSUER = "m01_identity/0021_login_method_issuer"
# A13, A9, the three broker-token definers and oaf.revoke_current_run_credential (oaf-api#290, the
# thin slice's S2). Head computed from the scripts: 0021_login_method_issuer.
M01_RUN_CREDENTIALS = "m01_identity/0022_run_credentials"
# oaf-api#50: ``oaf.current_run_thread()``, for M6's thread walls.
M01_CURRENT_RUN_THREAD = "m01_identity/0042_current_run_thread"
# OpenAgenticFramework#627: ``oaf.current_run_on_behalf_of()``, so a service that resolves a
# forwarded run credential itself names the actor M01's source table names.
M01_CURRENT_RUN_ON_BEHALF_OF = "m01_identity/0048_current_run_on_behalf_of"
# OpenAgenticFramework/oaf-ui#28: ``invitations.code_hash`` and ``code_guesses``, and
# ``oaf.take_invitation_code_guess``, for the invitation code of an install with no email delivery.
M01_INVITATION_CODE = "m01_identity/0049_invitation_code"
# The installation's workspace-creation setting: ``workspace_creation``,
# ``oaf.write_workspace_creation`` and ``oaf.may_create_workspace``, for ``createMyWorkspace``.
M01_WORKSPACE_CREATION = "m01_identity/0050_workspace_creation"
# The operator's user directory (``listUserDirectory``): every user with their memberships, read
# only, behind the operator check.
M01_USER_DIRECTORY = "m01_identity/0051_operator_user_directory"
# oaf-api#91: ``tenant_auth_policy.require_two_factor_since`` and
# ``oaf.current_session_enrolment_required()``, so a workspace that requires two-factor holds its
# unenrolled members to enrolment instead of to a code prompt they cannot answer.
M01_TWO_FACTOR_SINCE = "m01_identity/0053_two_factor_required_since"
# oaf-api#20: revoking sessions, delegations or a tenant's credentials writes its event. Six
# definers replaced in place, and the one that writes the rows across the tenant wall.
M01_REVOKED_EVENTS = "m01_identity/0055_revoked_events"
# The operator's workspace directory (``listWorkspaceDirectory``): every workspace with its member
# count and owner ids, read only, behind the operator check.
M02_WORKSPACE_DIRECTORY = "m02_tenancy/0033_operator_ws_directory"
# A13 replaced in place and handed to the cross-tenant minter (oaf-api#298).
M01_CLAIM_CREDENTIAL = "m01_identity/0023_run_credential_for_a_claim"
# M1's phase 2 landing revision (oaf-api#26, ``PHASE_HEADS``): A13 ends the run's previous claim,
# A9 answers an unbound token, and oaf.renew_run_credential follows the lease. Head computed from
# the scripts: 0024_commit_safe_outbox.
M01_RUN_CLAIMS = "m01_identity/0025_run_credentials"
# A9 answers the broker token's own expiry, for the broker's grant cache (oaf-runner#4,
# oaf-kernel#150). Head computed from the scripts: 0029_m18_owner_file_link.
M01_BROKER_EXPIRY = "m01_identity/0030_broker_token_expiry"
# The egress writer's USAGE on the authority schema and its two EXECUTEs (oaf-api#191, for
# oaf-runner#18). In M1's chain because M1 creates A46 and the oaf chain runs before it; head
# computed from the scripts, not from filenames.
M01_EGRESS_WRITER = "m01_identity/0008_egress_writer_grants"
# Sign-up, verification, password login and reset (oaf-api#128): A136-A138, and A110's EXECUTE for
# oaf_invitation_accept.
M01_SIGNUP = "m01_identity/0010_signup_and_password_login"
# A24 replaced in place to answer which check refused (oaf-api#210, createRestoreSession); after
# 0010, head computed from the scripts.
M01_RESTORE = "m01_identity/0011_restore_session"
# Refresh families reach their access tokens (oaf-api#158): mint_session and A24 dropped and
# re-created with the family, A127 and A128, and the minting role's family check. After 0011, head
# computed from the scripts. Needs oaf/0011_session_refresh_family's column, which the oaf chain
# runs first.
M01_FAMILY = "m01_identity/0012_refresh_families"
# The same role's USAGE on the authority schema and its EXECUTE on oaf.current_subject(),
# which are this chain's to grant: each EXECUTE goes in the chain that creates its function,
# because a pin's executable_by is compared exactly at every pass.
OAF_0009 = "oaf/0009_egress_writer_grants"
# The profile owner's USAGE on the authority schema and its EXECUTE on oaf.current_subject() and
# oaf.current_credential_kind(), plus oaf_tenancy's EXECUTE on oaf.current_subject() for A141
# (oaf-api#131). In this chain because both functions are this chain's: a pin's executable_by is
# compared exactly at every pass, so each EXECUTE goes in the chain that creates its function.
OAF_0010 = "oaf/0010_profile_grants"
# A139 and A140, the signed-in user's own profile (oaf-api#131); also drops A7, withdrawn.
M01_MY_PROFILE = "m01_identity/0009_my_profile"
M02_DEFINERS = "m02_tenancy/0002_tenancy_definers"
# USAGE on this module's schema for oaf_worker, which held EXECUTE on its two reader
# definers without it (oaf-api#186, found by the derived check that ticket adds). 0010 and
# not 0003: that number was then reserved for oaf-api#124, which landed as 0012 below.
M02_WORKER_USAGE = "m02_tenancy/0010_worker_schema_usage"
# A141, the caller's own memberships for listMyMemberships (oaf-api#131).
M02_MY_WORKSPACES = "m02_tenancy/0011_my_workspaces"
# M2's definers arrive in three migrations, not one, so each sub-issue lands on its own: the
# guard refuses a pinned definer that is absent once its migration has run, and all three sets
# naming one migration would have made oaf-api#122, #124 and #126 land together. Same shape as
# M01's four constants and M03's two.
# oaf-api#124: A61-A63, A25-A27. Numbered above the chain head it found (0011), not at the 0003
# it was once reserved: a pin is a pointer to the revision that delivers it, not a reservation.
M02_DELETION = "m02_tenancy/0012_deletion_definers"
# oaf-api#126: A67-A70 and A109. Numbered above the chain head it found (0014), not at the 0004
# it was once reserved: a pin is a pointer to the revision that delivers it, not a reservation.
M02_SUPPORT = "m02_tenancy/0015_support_grant_definers"
# A62 replaced in place to take the deleted-tenant lock it shares with A107 (oaf-api#125, ruled
# 2026-11-01). Head computed from the scripts: 0012 was the chain's head.
M02_DELETION_LOCK = "m02_tenancy/0013_deletion_lock"
# A62, A25 and A26 replaced in place for tenant.has_buyers (oaf-api#217). Head: 0013.
M02_HAS_BUYERS = "m02_tenancy/0014_has_buyers"
# What 0014 wrote as it shipped, in every release that carried it before the 2026-12-06 history
# rewrite (its text was unchanged from its merge, e73e4d4, to 9e842e3, the last api glue pinned
# before the rewrite). The rewrite edited SQL comments inside A62's and A26's bodies, and #732
# re-wrapped one of them, so the text now creates different bodies and a database from any of those
# releases holds these (``DefinerPin.shipped_bodies``). A25's body was not touched. Each digest is
# ``migration_text.body_digest`` of the body ``parse_functions`` reads from the shipped file.
M02_HAS_BUYERS_SHIPPED = {
    "m02_tenancy.delete_current_tenant(text)": (
        "exact-v1:47deda1c266dd9c394190223ae71274734b7498a5083bc8ae3870c51d8085bb6"
    ),
    "oaf.complete_grace_end_purge(uuid)": (
        "exact-v1:a15758a9dacfeb4e4099700e6afc5924170cd25e1c25eed4ab2f3d3d24cf41dc"
    ),
}
# A63 replaced in place to refuse a buyer's restore under a deleted publisher, and the count of
# purges that hold behind a buyer row (oaf-api#219, coordinator ruling 2026-11-05 option A). Head
# computed from the scripts: 0017.
M02_RESTORE_PARENT = "m02_tenancy/0018_restore_needs_live_parent"
# oaf-api#242, coordinator ruling on #277: A56, A63 and A141 for the first workspace's deferred
# tenant key. Head computed from the scripts on origin/main: 0018_restore_needs_live_parent (#274).
M02_FIRST_WORKSPACE_KEY = "m02_tenancy/0019_first_key_deferred"
# oaf-api#138 (coordinator rulings S1, S3, 2026-11-04): oaf.mint_delegation mints 15 minutes,
# oaf.minted_delegation for A70, the minting role's read of oaf.credential_grants and
# oaf_tenancy's EXECUTE on oaf.current_credential_id(). Head computed from the scripts: 0011.
OAF_0012 = "oaf/0012_delegation_credentials"
# oaf-api#138 (S1, S4 and a worker ruling): A70 replaced under a new signature to record its
# credential, oaf.current_delegation_actions(), parent_workspace_name() and delegation_buyer().
# Head computed from the scripts: 0015.
M02_DELEGATION = "m02_tenancy/0016_delegation_credentials"
# A78 replaced in place: the four lifecycle types by short name, every other type refused
# (oaf-api#252). Head computed from the scripts: 0016.
M02_LIFECYCLE_TYPES = "m02_tenancy/0017_lifecycle_event_types"
# A76 dropped and created again for M1 and M2 under the same signature: whole finished transactions
# after a transaction cursor, the commit-safe watermark (oaf-api#185, owner ruling 2026-11-13).
# Heads computed from the scripts: 0023_run_credential_for_a_claim and 0019_first_key_deferred.
M01_COMMIT_SAFE_OUTBOX = "m01_identity/0024_commit_safe_outbox"
M02_COMMIT_SAFE_OUTBOX = "m02_tenancy/0020_commit_safe_outbox"
# M3's A76 in the commit-safe shape, returning the secret id of a vault.secret.* event for the
# broker's cache (oaf-api#393). Head computed from the scripts: 0017_file_keys.
M03_OUTBOX_IDS = "m03_vault/0018_outbox_secret_ids"
# oaf-api#472: M3's, M4's and M5's A76 name the event's subject for M13's alert consumers.
M03_OUTBOX_CONNECTION_IDS = "m03_vault/0025_outbox_connection_ids"
M04_OUTBOX_SUBJECT_IDS = "m04_providers/0008_outbox_subject_ids"
M05_OUTBOX_SUBJECT_IDS = "m05_tools/0015_outbox_subject_ids"
# file_link and bound job credentials: A93, A95, A98's oaf.current_file_link(), A105, the two
# self-scoped readers/revokers authorize and the OAuth callback need, and the scope-setting
# function's FOR SHARE hand-off (oaf-api#27). Head computed from the scripts: 0025_run_credentials,
# M1's landing revision at phase 2 (oaf-api#26).
M01_LINK_AND_BOUND_JOB = "m01_identity/0026_link_and_bound_job"
# oaf.current_file_link() for A99 and A103's owner (oaf-api#28); after 0026.
M01_VAULT_LINK_GRANT = "m01_identity/0027_vault_link_file_link"
# The service-token overlap ends after one hour, a service token can be revoked, and an expired one
# is swept (oaf-api#172). Head computed from the scripts: 0027_vault_link_file_link.
M01_SERVICE_OVERLAP = "m01_identity/0028_service_identity_overlap"
# The buyer a tenancy.buyer.restored event names, for the publisher's event job (worker ruling,
# Phase 1 exit run): M13's buyer_restored mail names the buyer. Head computed from the scripts:
# 0020_commit_safe_outbox.
M02_RESTORED_BUYER = "m02_tenancy/0021_restored_buyer"
# oaf-orchestrator#1 part 3: A78 granted to M9's definer owner, the owner of A85, which reads the
# tenant and type of one M2 outbox row through it (README *Event consumers*, step 3).
M02_LIFECYCLE_READ_FOR_M09 = "m02_tenancy/0022_lifecycle_read_for_m09"
# A78 for M10's tenancy consumer (oaf-runner#3): USAGE on this schema and EXECUTE on A78 for
# m10_runner_definer, which owns A86 and reads the event's tenant through A78. Head computed from
# the scripts: 0022_lifecycle_read_for_m09 (oaf-api#386).
M02_RUNNER_LIFECYCLE = "m02_tenancy/0023_runner_lifecycle_grant"
# oaf-api#232 (coordinator design ruling 2026-11-04): the reset-link owner's USAGE on the authority
# schema, its EXECUTE on the three context functions its body asks about the caller, and its SELECT
# on oaf.memberships for the cross-tenant membership check. In this chain because all four objects
# are this chain's: a pin's executable_by is compared exactly at every pass, so each EXECUTE goes in
# the chain that creates its function. Head computed from the scripts: 0013_key_revoker_grants.
OAF_RESET_LINK = "oaf/0014_reset_link_grants"
# oaf-api#242: what A131's and A132's owner reads of the authority schema -- the owner membership
# A3 wrote earlier in the same transaction, and the lifecycle row that bounds that read to a tenant
# created by this transaction. In this chain because both tables are this chain's, and a module
# migration may not grant on a schema it does not own. Head computed from the scripts:
# 0016_worker_subject_grants (oaf-api#275), which landed first and which this was re-parented onto.
OAF_SETUP_WRITER = "oaf/0017_setup_writer_grants"
# oaf-api#242, coordinator ruling on #277: ``oaf.lifecycle_ops``'s key-state CHECK admits a row by
# ``setup``, so the first workspace's tenant key can be deferred as a sign-up's is. Head computed
# from the scripts: 0017_setup_writer_grants.
OAF_SETUP_KEY_PENDING = "oaf/0018_setup_key_pending"
# m01_identity.issue_member_reset_token, the one definer behind createPasswordResetLink
# (oaf-api#232). Head computed from the scripts: 0013_keys_and_operator.
M01_RESET_TOKEN = "m01_identity/0015_member_reset_token"
M03_VAULT = "m03_vault/0001_vault"
# The sign-up definers (oaf-api#116) landed first, on 0004 with 0001_vault as their parent.
M03_SIGNUP = "m03_vault/0004_signup_keys"
# The installation-scope writes (oaf-api#115): A111, A120-A122, after 0004. 0003 is oaf-api#117's.
M03_INSTALLATION = "m03_vault/0002_installation_writes"
# The vault reads (oaf-api#118, ruled 2026-11-02): A125, A126, after 0002.
M03_READS = "m03_vault/0005_vault_reads"
# The cross-tenant key destruction moved to the oaf schema (oaf-api#124, contract M03 *Another
# tenant's key*): creates oaf.destroy_tenant_keys_for, drops the m03_vault one v0.1.0 shipped and
# revokes oaf_tenancy's USAGE on m03_vault, which only that call needed.
M03_DESTROY_IN_OAF = "m03_vault/0007_destroy_keys_in_oaf"
# A107 replaced in place to take the same deleted-tenant lock (oaf-api#125); after 0007.
M03_SIGNUP_LOCK = "m03_vault/0008_signup_key_lock"
# A71 dropped and created again to answer the create row's ``by`` too (oaf-api#212, contract M03
# *Where another tenant's key change is audited*); after 0008.
M03_KEY_STREAM = "m03_vault/0009_key_entry_stream"
# A142, the sign-in provider secret check (oaf-api#226). This chain's, because the table it reads
# is this module's; in the ``oaf`` schema, because A134 is in M1's chain and may not name this
# module's schema. Head computed from the scripts on origin/main: 0010_no_delegation_walls.
M03_SIGN_IN_CHECK = "m03_vault/0011_sign_in_provider_check"
# The rotation definers (oaf-api#117): A112-A119, same owner as A111. The stem 0003 was reserved for
# them; they follow the chain's head (0011_sign_in_provider_check) rather than their number.
M03_ROTATION = "m03_vault/0003_rotation_definers"
# oaf-api#242, coordinator ruling on #277: A106 and A107 accept the first workspace's ``setup`` row,
# and A107 answers the row's creator. Head computed from the scripts on origin/main:
# 0003_rotation_definers (oaf-api#117).
M03_SETUP_KEY_WORKER = "m03_vault/0012_setup_key_worker"
# The master-key check (oaf-api#118 round 1): A111 and A112 take it and store it, and the one
# read restore compares it through. After 0012_setup_key_worker (oaf-api#277 landed first).
M03_KEY_CHECK = "m03_vault/0013_master_key_check"
# The tenant-key rotation's definers A158-A160 (oaf-api#348). Head computed by walking the chain on
# origin/main: 0013_master_key_check. oaf-api#119's 0014_installation_rotation_version is announced
# off the same head; whichever lands second re-parents onto the other.
M03_TENANT_ROTATION = "m03_vault/0015_tenant_key_rotation"
# A122 also returns the active installation-key version (oaf-api#119): the installation rotation
# binds that version + 1 into its wrap, and oaf_vault_service holds no grant on vault_state,
# correctly for class V, so it could not read the number otherwise. After
# 0015_tenant_key_rotation, which landed first (oaf-api#348).
M03_INSTALLATION_VERSION = "m03_vault/0014_installation_version_read"
# M03 OQ 7 (oaf-api#137): installation_key_holders and its two definers A123 and A124, same owner
# as A111. Head computed by walking the chain on origin/main: 0014_installation_version_read.
M03_HOLDERS = "m03_vault/0016_installation_key_holders"
# M3's phase 2 landing (oaf-api#28, ``PHASE_HEADS``): ``file_keys`` and its wall, A99 and A103, and
# A72 and this module's purge replaced in place to delete the file keys before the key versions.
# After 0016_installation_key_holders.
M03_FILE_KEYS = "m03_vault/0017_file_keys"
# M3 phase 2 (oaf-api#28): ``file_keys`` admits ``session``, ``api_key``, ``run`` and ``job``, and
# neither ``file_link`` (its one file only through A99 and A103) nor ``delegation`` (which sees no
# tenant key since oaf-api#126; the migration's docstring has the ruling). The clause is
# ``0017_file_keys``' ``FILE_KEY_CLAUSE``; this is its Postgres 16 deparse.
FILE_KEY_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) = "
    "ANY (ARRAY['session'::text, 'api_key'::text, 'run'::text, 'job'::text])))"
)
TABLES["m03_vault.file_keys"] = TablePin(policy=FILE_KEY_WALL, migration=M03_FILE_KEYS, phase=2)
# M3 phase 3 (oaf-api#40), shipped by this phase 2 release ahead of its phase as M5's tables are,
# and pinned at phase 2 from its revision (the module landed at phase 2 with ``M03_FILE_KEYS``):
# ``minted_tokens`` and its wall (``file_keys``' clause: ``session``, ``api_key``, ``run``,
# ``job``), the installation root's two definers, and A72 and this module's purge replaced in
# place to delete the minted records before the key versions. After 0022_webhook_signing.
M03_MINTED = "m03_vault/0023_minted_tokens"
TABLES["m03_vault.minted_tokens"] = TablePin(policy=FILE_KEY_WALL, migration=M03_MINTED, phase=2)
# Run end's mark (oaf-api#461 round 1): the same wall, same revision.
TABLES["m03_vault.minting_closed"] = TablePin(policy=FILE_KEY_WALL, migration=M03_MINTED, phase=2)
M04_PROVIDERS = "m04_providers/0001_providers"
M05_CONNECTIONS = "m05_tools/0001_connections"
M06_AGENTS = "m06_agents/0001_agents"
M12_COUNTERS = "m12_outside_doors/0001_rate_limit_counters"
M13_AUDIT = "m13_observability/0001_audit_and_email"
M17_SETUP = "m17_setup/0001_setup"
# The first-boot writer's login, its one definer and its grants (oaf-api#133).
M17_FIRST_BOOT = "m17_setup/0002_first_boot_writer"
# A135 (``oaf.check_setup_token(text, text)``) and ``oaf_setup_writer``'s EXECUTE on A32
# (oaf-api#242). In this chain because A135's body reads this module's ``setup_state`` -- the
# data-access lint refuses another module's schema in another module's file -- and because A32 is
# this chain's function. Head computed from the scripts: 0002_first_boot_writer.
M17_TOKEN_PURPOSE = "m17_setup/0003_setup_token_purpose"
# The first-run mint replaced in place to record setup step 1 in the same statement (glue
# OpenAgenticFramework#69, coordinator ruling): nothing else could record it, and A34's order rule
# refused every later step while it was pending. Head computed from the scripts: 0003.
M17_FIRST_BOOT_STEP_ONE = "m17_setup/0004_first_boot_records_step_one"
# A34 replaced in place for phase 2's step 6 (oaf-api#33): step 6 may be recorded, in its turn,
# and the finish needs it. Head computed from the scripts: 0004_first_boot_records_step_one.
M17_RUNNER_CHECK = "m17_setup/0005_runner_check_step"
# `oaf-admin upgrade` registers the service tokens a new release adds, as oaf_maint, and the
# first-boot writer tells "no identity yet" from "another hash" on a finished install (oaf-api#439).
# Head computed from the scripts: 0005_runner_check_step.
M17_UPGRADE_TOKENS = "m17_setup/0006_upgrade_registers_tokens"
M18_TOMBSTONES = "m18_files/0001_tombstones"
# A43 replaced in place to refuse a lifecycle row naming the caller's own tenant (oaf-api#125).
M18_PURGE_FOR_SELF = "m18_files/0002_purge_for_refuses_self"
# M18's phase 2 landing (oaf-api#29, ``PHASE_HEADS``): files, file_links and outbox with their
# walls, A84, A102, its A76 and its purge_tenant_rows. After 0002_purge_for_refuses_self.
M18_FILES = "m18_files/0003_files"
# M18 Task 1c (oaf-api#30): files.purged_at, the outbox's installation stream, the tombstone's
# claim columns, installation_objects, A3's sweep and tenant-purge definers and purge_health.
# After 0003_files.
M18_RETENTION = "m18_files/0004_retention_and_purge"
# M13's phase 2 landing, the M13 half of the file pair (oaf-api#29): A104 and its oaf entry point.
# After 0003_smtp_settings.
M13_LINK_AUDIT = "m13_observability/0004_link_audit"
# oaf-api#402: the files-maintenance login's grants, one grant-only revision per chain that owns
# what it calls or reads (each EXECUTE is given in the chain that creates its function).
M01_FILES_MAINTENANCE = "m01_identity/0032_files_maintenance_login"
M02_FILES_MAINTENANCE = "m02_tenancy/0025_files_maintenance_login"
# oaf-api#415: a file_link's own workspace state for M1's admission, read from tenant_links.
M02_LINK_TENANT_STATE = "m02_tenancy/0027_link_tenant_state"
# ``m02_tenancy.create_my_workspace``: a signed-in person creates a workspace of their own.
M02_CREATE_MY_WORKSPACE = "m02_tenancy/0032_create_my_workspace"
M03_FILES_MAINTENANCE = "m03_vault/0020_files_maintenance_login"
M04_FILES_MAINTENANCE = "m04_providers/0005_files_maintenance_login"
M05_FILES_MAINTENANCE = "m05_tools/0003_files_maintenance_login"
M06_FILES_MAINTENANCE = "m06_agents/0004_files_maintenance_login"
# M5's and M6's purge_tenant_rows, brought ahead of phase 3 so a workspace with their rows can be
# purged (oaf-api#372). Each grants EXECUTE to the maintenance role and the files-maintenance login
# in the revision that creates it.
M05_PURGE = "m05_tools/0004_purge_tenant_rows"
M06_PURGE = "m06_agents/0005_purge_tenant_rows"
M12_FILES_MAINTENANCE = "m12_outside_doors/0003_files_maintenance_login"
M13_FILES_MAINTENANCE = "m13_observability/0006_files_maintenance_login"
# The OpenTelemetry export row (oaf-api#36): oaf-auth reads it at start, so oaf_auth enters M13's
# schema for that one table's SELECT.
M13_TELEMETRY = "m13_observability/0007_telemetry_settings"
M18_FILES_MAINTENANCE = "m18_files/0005_files_maintenance_login"
# M13's platform health reads purge_health under the API's login (oaf-api#36; contract M18 section
# 2: callers oaf-api (M13)).
M18_HEALTH_FOR_API = "m18_files/0006_purge_health_for_api"
# oaf-api#41 (phase 3 Task 1): an installation object's row written on the operator's request,
# for M5's extension install served by the API. After 0007_outbox_api_reach.
M18_OPERATOR_OBJECTS = "m18_files/0008_operator_install_objects"
# The files wall admits a job as the sweep (plain) or as an email firing for its own trigger's
# files only (oaf-api#65, phase 4 Task 5i). After 0008_operator_install_objects.
M18_PHASE4 = "m18_files/0009_phase4"
# oaf.current_job_binding() for the logins that read files behind that wall (oaf-api#65).
M01_M18_JOB_BINDING = "m01_identity/0044_m18_job_binding"
#: Per module whose ``purge_tenant_rows`` this repository creates, the revision that grants it to
#: the files-maintenance login. m09_orchestrator's and m10_runner's are granted by their own
#: repositories' chains (oaf-orchestrator#44, oaf-runner#56); before those revisions the guard
#: refuses the login holding them.
FILES_MAINTENANCE_PURGE_GRANTS: dict[str, str] = {
    "m01_identity": M01_FILES_MAINTENANCE,
    "m03_vault": M03_FILES_MAINTENANCE,
    "m04_providers": M04_FILES_MAINTENANCE,
    "m12_outside_doors": M12_FILES_MAINTENANCE,
    "m13_observability": M13_FILES_MAINTENANCE,
    "m18_files": M18_FILES_MAINTENANCE,
    "m09_orchestrator": M09_CONSUMERS_LOGIN,
    "m10_runner": M10_MAINTENANCE_LOGIN,
}
#: The tables of modules that had tenant tables and no purge, read by the grace-end purge's row
#: check (``m02_tenancy.purge._holds_rows``), with the revision that grants their ``tenant_id``
#: column to the files-maintenance login. Kept after M5's and M6's purges landed (oaf-api#372): a
#: database below those revisions still reaches the row check for them.
FILES_MAINTENANCE_ROW_CHECK: dict[str, str] = {
    "m05_tools.connections": M05_FILES_MAINTENANCE,
    "m06_agents.agents": M06_FILES_MAINTENANCE,
    "m06_agents.agent_versions": M06_FILES_MAINTENANCE,
    "m06_agents.edit_locks": M06_FILES_MAINTENANCE,
    "m06_agents.threads": M06_FILES_MAINTENANCE,
    "m06_agents.thread_messages": M06_FILES_MAINTENANCE,
}
# oaf.current_file_link() and current_credential_kind() for A102's owner, and A98 for the worker
# (oaf-api#29); after 0028_service_identity_overlap.
M01_M18_OWNER_LINK = "m01_identity/0029_m18_owner_file_link"
# What A102's and A104's owners need of the authority schema (oaf-api#29); after 0021.
OAF_M18_LINK = "oaf/0022_m18_link_grants"
# M18 (oaf-api#29): contract M18 section 1, the clauses ``m18_files/0003_files`` writes, here as
# their Postgres 16 deparse. ``files`` admits the full-scope kinds and ``job`` (C5) and a ``PUT``
# link's one row; its ``FOR SELECT`` policy adds a ``GET`` link's one row for reading only.
# ``file_links`` admits neither ``job`` nor ``file_link``; ``outbox`` admits a ``PUT`` link for rows
# about its own file. The installation-scope ``installation_objects`` is Task 1c's and absent.
M18_FILES_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "((( SELECT oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text, 'run'::text, 'delegation'::text, 'job'::text])) "
    "OR (id = ( SELECT l.file_id\n   FROM oaf.current_file_link() l(link_id, file_id, method, "
    "issuer_kind, issuer_subject_id)\n  WHERE (l.method = 'PUT'::text)))))"
)
M18_FILES_READ = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(id = ( SELECT l.file_id\n   FROM oaf.current_file_link() l(link_id, file_id, method, "
    "issuer_kind, issuer_subject_id))))"
)
M18_LINKS_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text, 'run'::text, 'delegation'::text])))"
)
M18_OUTBOX_WALL = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "((( SELECT oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text, 'run'::text, 'delegation'::text, 'job'::text])) "
    "OR (file_id = ( SELECT l.file_id\n   FROM oaf.current_file_link() l(link_id, file_id, "
    "method, issuer_kind, issuer_subject_id)\n  WHERE (l.method = 'PUT'::text)))))"
)
# oaf-api#65: a job passes the files wall only as the sweep job (a plain job whose credential
# ``oaf.dequeue_job()`` marked ``file_sweep``, every row) or as an ``email_firing`` job on its own
# trigger's rows; every other job, bound or plain, is refused. The deparse of
# ``m18_files/0009_phase4``'s clause.
M18_FILES_WALL_PHASE4 = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    "((( SELECT oaf.current_credential_kind() AS current_credential_kind) = ANY "
    "(ARRAY['session'::text, 'api_key'::text, 'run'::text, 'delegation'::text])) "
    "OR ((( SELECT oaf.current_credential_kind() AS current_credential_kind) = 'job'::text) "
    "AND ( SELECT ((b.source_kind IS NULL) AND ((b.scope ->> 'job_kind'::text) = "
    "'file_sweep'::text))\n   FROM oaf.current_job_binding() "
    "b(source_kind, scope, live)\n  WHERE b.live)) "
    "OR ((owner_kind = 'trigger'::text) AND (owner_id = ( SELECT ('trg_'::text || "
    "replace((b.scope ->> 'trigger_id'::text), '-'::text, ''::text))\n   "
    "FROM oaf.current_job_binding() b(source_kind, scope, live)\n  "
    "WHERE (b.live AND (b.source_kind = 'email_firing'::text))))) "
    "OR (id = ( SELECT l.file_id\n   FROM oaf.current_file_link() l(link_id, file_id, method, "
    "issuer_kind, issuer_subject_id)\n  WHERE (l.method = 'PUT'::text)))))"
)
TABLES["m18_files.files"] = TablePin(
    policy=M18_FILES_WALL_PHASE4,
    migration=M18_FILES,
    policy_before=M18_FILES_WALL,
    policy_by=M18_PHASE4,
    read_policy=M18_FILES_READ,
    phase=2,
)
TABLES["m18_files.file_links"] = TablePin(policy=M18_LINKS_WALL, migration=M18_FILES, phase=2)
TABLES["m18_files.outbox"] = TablePin(policy=M18_OUTBOX_WALL, migration=M18_FILES, phase=2)
# oaf-box#16: the files a start hands to the run it starts, behind the ``file_links`` wall. Its rows
# go with their file (``ON DELETE CASCADE``), so M18's purge empties it unchanged.
M18_RUN_FILE_GRANTS = "m18_files/0011_run_file_grants"
TABLES["m18_files.run_file_grants"] = TablePin(
    policy=M18_LINKS_WALL, migration=M18_RUN_FILE_GRANTS, phase=2
)

# oaf-runner's own revisions, which this release does not ship (EXTERNAL_MODULES). 0002 is
# oaf-runner#18's: it moves the schema's USAGE from oaf_app to oaf_worker, adds the writer
# owner role's grants, and creates A143 and A144.
M10_EGRESS_ALLOWLIST = "m10_runner/0001_egress_allowlist"
M10_EGRESS_WRITER = "m10_runner/0002_allowlist_grant_oaf_worker"
# oaf-runner#3: M10's phase 2 landing (``PHASE_HEADS``). ``boxes`` and its wall, A86-A88 owned by
# m10_runner_definer, and m10_runner.purge_tenant_rows owned by the purge owner. ``box_routes`` and
# ``outbox`` (and so M10's A76 and A77) are not in it: their pins keep the ``m10_runner/phase2``
# placeholder, which never runs, so both stay refused if present and owed by nothing.
M10_BOXES = "m10_runner/0003_boxes"

# The migration that writes a phase 1 module's per-module definers (A76, A77, purge_tenant_rows).
_MODULE_MIGRATION = {
    "m01_identity": M01_DEFINERS,
    "m02_tenancy": M02_DEFINERS,
    "m03_vault": M03_VAULT,
    "m04_providers": M04_PROVIDERS,
    "m12_outside_doors": M12_COUNTERS,
    "m13_observability": M13_AUDIT,
}

# Module schemas with tenant tables, each with its own purge_tenant_rows (list A), and their phase.
PURGING_MODULES: dict[str, int] = {
    "m01_identity": 1,
    "m03_vault": 1,
    "m04_providers": 1,
    "m12_outside_doors": 1,
    "m13_observability": 1,
    "m09_orchestrator": 2,
    "m10_runner": 2,
    "m11_triggers": 2,
    "m18_files": 2,
    "m05_tools": 3,
    "m06_agents": 3,
    "m15_assistant": 3,
    "m08_workflows": 4,
    "m14_templates": 5,
}

# Tenant rows kept on purpose past a tenant's purge (ADR 0006 A6): M18's tombstone is what stops a
# purged tenant id being reused, so the grace-end purge does not count it as a row it is leaving
# behind when it decides whether a module with no purge definer yet can be passed over.
PURGE_KEEPS = frozenset({"m18_files.tenant_tombstones"})

# Modules whose purge has a part that is not a database row, run by the grace-end purge right after
# the module's purge_tenant_rows (``run_grace_end_purge``'s module steps). The run refuses to start
# without a step for each, so no caller can complete a tenant whose objects are still stored: M18's
# stored objects and its tombstone (oaf-api#30, review round 2 on oaf-api#398).
PURGE_STEPS = frozenset({"m18_files"})

# Every purge_tenant_rows is owned by the purge owner (ADR 0006 A3), with no per-module list and
# no fallback. The tenant tables are FORCE row-level security and owned by oaf_owner, which is not
# BYPASSRLS, and the maintenance call carries no tenant credential, so a purge definer owned by
# oaf_owner sees none of the rows: it deletes nothing and reports success. A per-module list with
# oaf_owner as the default let a module added to PURGING_MODULES inherit that owner silently
# (oaf-api#109); with one owner for all of them there is nothing to forget. A module whose
# migration creates its purge definer under any other owner fails the guard on the owner pin.
# Each module still brings its own SELECT, DELETE grants for oaf_purge and a purge test.

# oaf-api#460: A76 and A77 out of a tenant session's reach. Each module's revision takes ``EXECUTE``
# on its A76 and A77 from ``oaf_app``; M1's and M2's also grant their A76 to the admission cache's
# own login (``ADMISSION``), the one API-process caller. M18 has no A77 yet.
OUTBOX_API_REACH: dict[str, str] = {
    "m01_identity": "m01_identity/0041_outbox_api_reach",
    "m02_tenancy": "m02_tenancy/0031_outbox_api_reach",
    "m03_vault": "m03_vault/0024_outbox_api_reach",
    "m04_providers": "m04_providers/0007_outbox_api_reach",
    "m05_tools": "m05_tools/0008_outbox_api_reach",
    "m13_observability": "m13_observability/0009_outbox_api_reach",
    "m18_files": "m18_files/0007_outbox_api_reach",
}
# The A76s the admission cache polls (``m01_identity/resolver.py``, ``m02_tenancy/outbox.py``):
# their revision grants ``EXECUTE`` to the cache's own login as it takes it from ``oaf_app``.
_OUTBOX_ADMISSION_READERS = frozenset({"m01_identity", "m02_tenancy"})
# M11's A76, written by oaf-triggers with the API login among its grantees and no tenant filter:
# that repository's revision takes ``EXECUTE`` from ``oaf_app`` (oaf-triggers#27). M11's A77 was
# written for the worker alone, so it is not in ``_EVENT_JOBS_REVOKED``.
M11_OUTBOX_API_REACH = "m11_triggers/0008_outbox_api_reach"
# The A77s ``OUTBOX_API_REACH`` takes from ``oaf_app``: every module there but M18, which has none.
_EVENT_JOBS_REVOKED = frozenset(OUTBOX_API_REACH) - {"m18_files"}

# The emitting modules whose A76 a later revision recreated (oaf-api#185), and that revision.
_COMMIT_SAFE_OUTBOX = {
    "m01_identity": M01_COMMIT_SAFE_OUTBOX,
    "m02_tenancy": M02_COMMIT_SAFE_OUTBOX,
    "m03_vault": M03_OUTBOX_IDS,
}

# The modules whose purge_tenant_rows a later revision replaced in place, and that revision: M3's
# deletes its file keys before the key versions they reference (oaf-api#28).
_PURGE_REPLACED = {"m03_vault": M03_MINTED, "m13_observability": M13_DELIVERIES}
# Of those, the ones replaced more than once: the replacement immediately before
# ``_PURGE_REPLACED``'s, and the ones before that, oldest first (``DefinerPin.replaces``,
# ``replaces_earlier``). M3's 0017 added the file keys (oaf-api#28) and 0023 the minted-token
# records (oaf-api#40).
# M13's 0008 added the alert tables (oaf-api#37), 0012 the notification tables and 0013 the
# deliveries (oaf-api#63).
_PURGE_REPLACED_FROM = {"m03_vault": M03_FILE_KEYS, "m13_observability": M13_NOTIFICATIONS}
_PURGE_REPLACED_EARLIER = {
    "m03_vault": (M03_VAULT,),
    "m13_observability": (M13_AUDIT, M13_ALERTS),
}
# The modules whose purge_tenant_rows ships before their purging phase, and the revision it ships
# at: pinned at phase 1 from there. ``PURGING_MODULES`` keeps the module's own phase, which is what
# the grace-end purge's fail-closed rule reads for a database that has not reached that revision.
# m09_orchestrator's purge lands at 0003c, ahead of its phase 2 landing (oaf-api#372).
# Replaced in place again by 0004f (OpenAgenticFramework#55) to empty ``web_access_settings``.
_PURGE_EARLY = {"m09_orchestrator": M09_WEB_ACCESS}
# M5's and M6's purges, shipped by this phase 2 release ahead of their phase 3 (oaf-api#372): pinned
# at phase 2 from their revision. Each revision also grants EXECUTE to the files-maintenance login
# (a phase 2 role), so that grantee is owed with the function rather than through
# ``granted_later``, which refuses a grant at the creating revision itself.
_PURGE_AHEAD = {
    "m05_tools": M05_API_CATALOGUE,
    # OpenAgenticFramework#55: replaced in place by M06_HOST_GRANTS to empty host_grants.
    "m06_agents": M06_HOST_GRANTS,
    # oaf-api#52: M15's purge lands with its tables, ahead of phase 3, granted to both callers in
    # the revision that creates it.
    # OpenAgenticFramework#572: replaced in place by M15_SETTINGS to empty workspace_settings.
    "m15_assistant": M15_SETTINGS,
    # oaf-api#57: M8's, with its tables in the module's first revision (phase 4's, shipped ahead).
    "m08_workflows": M08_WORKFLOWS,
}
# M5's was replaced in place by ``M05_DEFINERS`` to empty the module's phase 3 tables (oaf-api#39),
# and again by ``M05_OPENAPI`` to empty the OpenAPI tables (oaf-api#66): owed as ``M05_DEFINERS``
# wrote it until that revision has run, and as ``M05_PURGE`` wrote it before that.
# M6's was replaced in place by ``M06_DEFINERS`` to empty the module's phase 3 tables (oaf-api#45),
# and again by ``M06_HOST_GRANTS`` to empty the host grants (OpenAgenticFramework#55): owed as
# ``M06_DEFINERS`` wrote it until that revision has run, and as ``M06_PURGE`` wrote it before that.
# The phase 2 modules whose landing writes a purge granted to the files-maintenance login in the
# same revision that creates it (oaf-triggers#1): pinned at that revision with both grantees, and
# no ``granted_later``, which refuses a grant at the creating revision itself.
_PURGE_WITH_FILES_MAINTENANCE = {"m11_triggers": M11_DEFINERS}
# The early purges a later revision replaced in place, and the revision that first created each:
# a database before the replacement owes that revision's body (OpenAgenticFramework#55: 0004f
# adds ``web_access_settings`` to the purge 0003r replaced).
_PURGE_EARLY_REPLACES = {
    "m09_orchestrator": M09_STEPS,
    "m05_tools": M05_OPENAPI,
    "m06_agents": M06_DEFINERS,
    "m15_assistant": M15_DEFINERS,
}
# And the replacements before that, oldest first (``DefinerPin.replaces_earlier``): 0003r replaced
# 0003n's body (oaf-orchestrator#9), which replaced 0003l's (oaf-orchestrator#7), which replaced
# 0003e's (oaf-orchestrator#60), which replaced 0003d's (oaf-orchestrator#2), which replaced
# 0003c's (oaf-orchestrator#3).
_PURGE_EARLY_REPLACES_EARLIER = {
    "m09_orchestrator": (
        M09_LIFECYCLE_PURGE_QUEUE,
        M09_PENDING_ACTIONS,
        M09_LEDGER_CHILD_WAITS,
        M09_RUN_SETTINGS,
        M09_LONG_LIVED,
    ),
    # M5's: ``M05_PURGE`` wrote it, ``M05_DEFINERS`` replaced it for the phase 3 tables
    # (oaf-api#39), and ``M05_OPENAPI`` replaced it again for the OpenAPI tables (oaf-api#66).
    # And ``M05_API_CATALOGUE`` again for the catalogue's tables (OpenAgenticFramework#598).
    "m05_tools": (M05_PURGE, M05_DEFINERS),
    # M6's: ``M06_PURGE`` wrote it, ``M06_DEFINERS`` replaced it for the phase 3 tables
    # (oaf-api#45), and ``M06_HOST_GRANTS`` replaced it again for the host grants
    # (OpenAgenticFramework#55).
    "m06_agents": (M06_PURGE,),
}
# The later-phase modules whose purge_tenant_rows a module task has created, and its revision: the
# ``<module>/phase<N>`` placeholder replaced by the real name.
_PURGE_LANDED = {"m10_runner": M10_BOXES}

_PHASE1_EVENT_JOBS = frozenset(f"{m}_event_jobs" for m, p in EMITTING_MODULES.items() if p == 1)


# Per-module definers a phase 2 module's landing revision already writes (oaf-api#29): M18's A76
# and purge_tenant_rows land with ``0003_files``; its A77 (``event_jobs``) needs M1's A92 grant and
# stays with the placeholder, refused until it is written.
_PHASE2_MODULE_MIGRATION: dict[tuple[str, str], str] = {
    ("m18_files", "outbox"): M18_FILES,
    ("m18_files", "purge"): M18_FILES,
    # oaf-triggers#1: M11's A76 lands with its definers; its A77 keeps the placeholder (it needs
    # M1's A92 grant, as M18's does).
    ("m11_triggers", "outbox"): M11_DEFINERS,
    # oaf-orchestrator#51 and oaf-triggers#16: M9's and M11's A77, for M13's alert consumers. M9's
    # A76 here (``read_outbox``, the non-run outbox) is still unwritten; its run-event reader has
    # its own pin.
    ("m09_orchestrator", "event_jobs"): M09_RUN_EVENTS_READER,
    ("m11_triggers", "event_jobs"): M11_ALERT_READER,
    # oaf-api#39: M5's A76 and A77, ahead of phase 3 with its tables.
    ("m05_tools", "outbox"): M05_DEFINERS,
    ("m05_tools", "event_jobs"): M05_DEFINERS,
    # oaf-api#45: M6's A76 and A77, ahead of phase 3 with its tables.
    ("m06_agents", "outbox"): M06_DEFINERS,
    ("m06_agents", "event_jobs"): M06_DEFINERS,
    # oaf-api#52: M15's A76 and A77, ahead of phase 3 with its tables.
    ("m15_assistant", "outbox"): M15_DEFINERS,
    ("m15_assistant", "event_jobs"): M15_DEFINERS,
    # oaf-api#70: M8's A76 and A77, ahead of phase 4 with its tables.
    ("m08_workflows", "outbox"): M08_EVENT_DEFINERS,
    ("m08_workflows", "event_jobs"): M08_EVENT_DEFINERS,
}

# The modules whose A76 a later revision replaced in place with a different result, as
# ``_COMMIT_SAFE_OUTBOX`` above: revision, the result after it, and the result the replaced
# revision wrote (owed until the replacement has run). oaf-triggers#16: M11's reader names the
# stopped watcher.
_OUTBOX_REPLACED_RESULT: dict[str, tuple[str, str, str]] = {
    "m11_triggers": (
        M11_ALERT_READER,
        "TABLE(seq bigint, event_id uuid, event_type text, subject_id text, xact bigint)",
        "TABLE(seq bigint, event_id uuid, event_type text, xact bigint)",
    ),
}

# oaf-api#472: the A76s recreated again to return the event's subject id beside its type, for M13's
# alert consumers: module -> (revision, the revisions it replaces oldest first, the result after
# it, and the result each replaced revision wrote, owed until the replacement has run). M3's was
# ``0001``'s, then ``0018``'s (``_COMMIT_SAFE_OUTBOX``); M4's ``0001``'s, made commit-safe here;
# M5's ``0006``'s.
_A76_EARLY = "TABLE(seq bigint, event_id uuid, event_type text)"
_A76_COMMIT_SAFE = "TABLE(seq bigint, event_id uuid, event_type text, xact bigint)"
_A76_SUBJECT = "TABLE(seq bigint, event_id uuid, event_type text, subject_id text, xact bigint)"
_OUTBOX_SUBJECT_IDS: dict[str, tuple[str, tuple[str, ...], str, dict[str, str]]] = {
    "m03_vault": (
        M03_OUTBOX_CONNECTION_IDS,
        (M03_VAULT, M03_OUTBOX_IDS),
        "TABLE(seq bigint, event_id uuid, event_type text, secret_id text, subject_id text, "
        "xact bigint)",
        {
            M03_VAULT: _A76_EARLY,
            M03_OUTBOX_IDS: "TABLE(seq bigint, event_id uuid, event_type text, secret_id text, "
            "xact bigint)",
        },
    ),
    "m04_providers": (
        M04_OUTBOX_SUBJECT_IDS,
        (M04_PROVIDERS,),
        _A76_SUBJECT,
        {M04_PROVIDERS: _A76_EARLY},
    ),
    "m05_tools": (
        M05_OUTBOX_SUBJECT_IDS,
        (M05_DEFINERS,),
        _A76_SUBJECT,
        {M05_DEFINERS: _A76_COMMIT_SAFE},
    ),
}


def _outbox_pin(module: str, phase: int) -> DefinerPin:
    """A76 of ``module``: who owns and runs it, and which revision's text and result it is owed as
    (the first revision, or the replacements ``_COMMIT_SAFE_OUTBOX``, ``_OUTBOX_REPLACED_RESULT``
    and ``_OUTBOX_SUBJECT_IDS`` list)."""
    grantees, revoked = _outbox_pin_grants(module)
    admission = (
        {ADMISSION: OUTBOX_API_REACH[module]} if module in _OUTBOX_ADMISSION_READERS else None
    )
    signature = f"{module}.read_outbox(bigint,integer)"
    owner = f"{module}_outbox_reader"
    if module in _OUTBOX_SUBJECT_IDS:
        migration, replaced, result, earlier = _OUTBOX_SUBJECT_IDS[module]
        return _pin(
            signature,
            owner,
            grantees,
            "s",
            phase,
            migration,
            replaces=replaced[-1],
            replaces_earlier=replaced[:-1],
            granted_later=admission,
            revoked_later=revoked,
            result=result,
            results_earlier=earlier,
        )
    if module in _OUTBOX_REPLACED_RESULT:
        migration, result, first_result = _OUTBOX_REPLACED_RESULT[module]
        return _pin(
            signature,
            owner,
            grantees,
            "s",
            phase,
            migration,
            replaces=_migration_for(module, phase),
            granted_later=admission,
            revoked_later=revoked,
            result=result,
            results_earlier={_migration_for(module, phase): first_result},
        )
    return _pin(
        signature,
        owner,
        grantees,
        "s",
        phase,
        _COMMIT_SAFE_OUTBOX.get(module, _migration_for(module, phase)),
        replaces=_migration_for(module, phase) if module in _COMMIT_SAFE_OUTBOX else None,
        granted_later=admission,
        revoked_later=revoked,
    )


# The A77s granted to the module event worker alone, each body refusing every other login
# (oaf-orchestrator#51, oaf-triggers#16). Since oaf-api#460 every module's A77 is the worker's
# alone; these two were written that way, the rest lose ``oaf_app`` by ``OUTBOX_API_REACH``.
_EVENT_JOBS_WORKER_ONLY = frozenset({"m09_orchestrator", "m11_triggers"})

# M6's A76 and A77 were written for the event worker alone (oaf-api#45), so neither is in
# ``OUTBOX_API_REACH``: the default below pins both to the worker with nothing to revoke.


def _outbox_pin_grants(module: str) -> tuple[frozenset[str], dict[str, str] | None]:
    """A76's grantees and the revision that takes ``oaf_app`` away, if one does (oaf-api#460).

    A76 reads every tenant's outbox, so it is the event worker's alone, and the admission cache's
    login's for the two it polls; M11's loses ``oaf_app`` at oaf-triggers' own revision. A module
    written from now on gets the worker alone."""
    if module == "m11_triggers":
        return frozenset({WORKER}), {APP: M11_OUTBOX_API_REACH}
    if module in _OUTBOX_ADMISSION_READERS:
        return frozenset({ADMISSION, WORKER}), {APP: OUTBOX_API_REACH[module]}
    if module in OUTBOX_API_REACH:
        return frozenset({WORKER}), {APP: OUTBOX_API_REACH[module]}
    return frozenset({WORKER}), None


def _event_jobs_pin_grants(module: str) -> tuple[frozenset[str], dict[str, str] | None]:
    """A77's grantees and the revision that takes ``oaf_app`` away, if one does (oaf-api#460).

    A77 finds any tenant's event by id, so it is the event worker's alone."""
    if module in _EVENT_JOBS_REVOKED:
        return frozenset({WORKER}), {APP: OUTBOX_API_REACH[module]}
    return frozenset({WORKER}), None


def _migration_for(module: str, phase: int, kind: str = "outbox") -> str:
    if phase == 1:
        return _MODULE_MIGRATION[module]
    return _PHASE2_MODULE_MIGRATION.get((module, kind), f"{module}/phase{phase}")


def _pin(
    signature: str,
    owner: str,
    executable_by: set[str] | frozenset[str],
    volatility: Volatility,
    phase: int,
    migration: str,
    granted_later: dict[str, str] | None = None,
    dropped_by: str | None = None,
    replaces: str | None = None,
    replaces_earlier: tuple[str, ...] = (),
    result: str | None = None,
    results_earlier: dict[str, str] | None = None,
    revoked_later: dict[str, str] | None = None,
    shipped_bodies: dict[str, str] | None = None,
) -> DefinerPin:
    later = tuple(sorted((granted_later or {}).items()))
    stray = {role for role, _ in later} - set(executable_by)
    if stray:
        raise ValueError(f"{signature}: granted_later names roles not in executable_by: {stray}")
    revoked = tuple(sorted((revoked_later or {}).items()))
    kept = {role for role, _ in revoked} & set(executable_by)
    if kept:
        raise ValueError(f"{signature}: revoked_later names roles still in executable_by: {kept}")
    earlier = tuple(sorted((results_earlier or {}).items()))
    unknown = {rev for rev, _ in earlier} - {replaces, *replaces_earlier}
    if earlier and (result is None or unknown):
        raise ValueError(f"{signature}: results_earlier names revisions it does not replace")
    shipped = tuple(sorted((shipped_bodies or {}).items()))
    # ``migration_text.NORMALISATION``, spelled out: that module imports this one. A digest taken
    # under another reduction is refused here rather than compared as if it were this one.
    malformed = [d for _, d in shipped if not re.fullmatch(r"exact-v1:[0-9a-f]{64}", d)]
    unrelated = {rev for rev, _ in shipped} - {migration, replaces, *replaces_earlier}
    if malformed or unrelated:
        raise ValueError(
            f"{signature}: shipped_bodies names a revision it does not own or a bad digest"
        )
    return DefinerPin(
        signature=signature,
        owner=owner,
        executable_by=frozenset(executable_by),
        volatility=volatility,
        phase=phase,
        migration=migration,
        granted_later=later,
        dropped_by=dropped_by,
        replaces=replaces,
        replaces_earlier=replaces_earlier,
        result=result,
        results_earlier=earlier,
        revoked_later=revoked,
        shipped_bodies=shipped,
    )


TS = "timestamp with time zone"


# ------------------------------------------------------------------------------- schema usage

# Every ``USAGE`` grant on every schema, by the migration that makes it. The schema owner's own
# entry is not pinned: ``CREATE SCHEMA`` writes it, it is not a grant anybody decided, and the
# guard checks ownership separately.
#
# Read these against the ``GRANT USAGE ON SCHEMA`` lines of the migration each pin names. A role
# that holds USAGE and is in no pin is reported, and so is a pinned role that does not hold it
# once its migration has run — the second direction being the one oaf-api#186 was.
# The event-job owners whose USAGE on the authority schema oaf/0008 makes (oaf-api#186). M1's
# and M2's already hold it, from their own modules' migrations. Named here rather than in the
# migration so the pin and the GRANT cannot drift apart: the migration imports this.
EVENT_JOB_ROLES_NEEDING_OAF_USAGE = frozenset(
    _PHASE1_EVENT_JOBS - {"m01_identity_event_jobs", "m02_tenancy_event_jobs"}
)

SCHEMA_USAGE: tuple[SchemaUsagePin, ...] = (
    # oaf/0001: the logins that reach the authority schema directly.
    SchemaUsagePin(
        schema="oaf", roles=frozenset({APP, WORKER, AUTH, FLEET, MINTING}), migration=OAF_0001
    ),
    # oaf/0004: the internal-idempotency sweeper and the definer's owner.
    SchemaUsagePin(schema="oaf", roles=frozenset({SWEEPER, INTERNAL_SWEEP}), migration=OAF_0004),
    # oaf/0008 (oaf-api#186): the three event-job owners that hold EXECUTE on A92 and could not
    # enter the schema it lives in. M4's role exists from the phase 1 roster, so its grant is made
    # here rather than waiting for a module that is not built.
    SchemaUsagePin(schema="oaf", roles=EVENT_JOB_ROLES_NEEDING_OAF_USAGE, migration=OAF_0008),
    # m01/0002: the owners of M1's definers, each needing the authority schema for its own body.
    SchemaUsagePin(
        schema="oaf",
        roles=frozenset({TENANCY, CROSSMINT, OPERATOR_CHECK, PURGE, "m01_identity_event_jobs"}),
        migration=M01_DEFINERS,
    ),
    SchemaUsagePin(
        schema="m01_identity",
        roles=frozenset(
            {
                WORKER,
                CROSSMINT,
                OPERATOR_CHECK,
                PURGE,
                "m01_identity_outbox_reader",
                "m01_identity_event_jobs",
            }
        ),
        migration=M01_DEFINERS,
    ),
    # m01/0001: the two logins that read M1's tables.
    SchemaUsagePin(schema="m01_identity", roles=frozenset({APP, AUTH}), migration=M01_TABLES),
    # oaf-api#460: the admission cache's login enters the two schemas whose A76 it polls.
    SchemaUsagePin(
        schema="m01_identity",
        roles=frozenset({ADMISSION}),
        migration=OUTBOX_API_REACH["m01_identity"],
    ),
    SchemaUsagePin(
        schema="m02_tenancy",
        roles=frozenset({ADMISSION}),
        migration=OUTBOX_API_REACH["m02_tenancy"],
    ),
    # m01/0022 (oaf-api#290): A13's grantee, which holds EXECUTE on that one function and could
    # not otherwise enter the schema it lives in (oaf-api#186).
    SchemaUsagePin(schema="oaf", roles=frozenset({M09_DEFINER}), migration=M01_RUN_CREDENTIALS),
    # m01/0025 (oaf-api#27): the owners that hold EXECUTE on A93 (A84's), A95 and A105 (M11's
    # function owner) and A98's oaf.current_file_link() (A104's), each entering the schema those
    # functions live in.
    SchemaUsagePin(
        schema="oaf",
        roles=frozenset({LINK_LOOKUP, M11_DEFINER, LINK_AUDIT}),
        migration=M01_LINK_AND_BOUND_JOB,
    ),
    # oaf-orchestrator 0001: the two logins that start and drive runs, the run-event reader's
    # owner and the definer owner, each on M9's own schema. The definer owner's USAGE on schema
    # ``oaf`` (their 0002) is the pin above.
    SchemaUsagePin(
        schema="m09_orchestrator",
        roles=frozenset({APP, WORKER, RUN_EVENTS_READER, M09_DEFINER}),
        migration=M09_RUNS_AND_EVENTS,
    ),
    # oaf-orchestrator 0003c: the maintenance login (A85, the purge, the lifecycle cursor), the
    # purge owner (its tenant tables) and the fleet owner (A30's two columns of ``runs``).
    SchemaUsagePin(
        schema="m09_orchestrator",
        roles=frozenset({MAINT, PURGE, FLEET}),
        migration=M09_LIFECYCLE_PURGE_QUEUE,
    ),
    # oaf-orchestrator#44 (0003f): the consumer's apply login (A85 and the cursor) and the
    # files-maintenance login (the module's purge).
    SchemaUsagePin(
        schema="m09_orchestrator",
        roles=frozenset({ORCHESTRATOR_CONSUMERS, FILES_MAINTENANCE}),
        migration=M09_CONSUMERS_LOGIN,
    ),
    # oaf-orchestrator#48 (0003h): A101's owner (its one table) and M11's definer owner, which
    # calls A101 from ``oaf.firing_outcome`` and must enter the schema the function lives in.
    SchemaUsagePin(
        schema="m09_orchestrator",
        roles=frozenset({M09_RUN_CHECK, M11_DEFINER}),
        migration=M09_TRIGGERED_STARTS,
    ),
    # oaf-orchestrator#51 (0003i): M9's A77 owner, for the event rows it reads.
    SchemaUsagePin(
        schema="m09_orchestrator",
        roles=frozenset({"m09_orchestrator_event_jobs"}),
        migration=M09_RUN_EVENTS_READER,
    ),
    # m01/0034: M9's and M11's A77 owners enter the schema A92 lives in, without which their
    # EXECUTE on it is dead letter (oaf-api#186).
    SchemaUsagePin(schema="oaf", roles=ALERT_EVENT_JOB_ROLES, migration=M01_ALERT_EVENT_JOBS),
    # m02/0022: A85's owner enters M2's schema for A78 alone.
    SchemaUsagePin(
        schema="m02_tenancy", roles=frozenset({M09_DEFINER}), migration=M02_LIFECYCLE_READ_FOR_M09
    ),
    # m02/0030 (oaf-triggers#2): A89's owner, likewise.
    SchemaUsagePin(
        schema="m02_tenancy", roles=frozenset({M11_DEFINER}), migration=M02_TRIGGERS_LIFECYCLE
    ),
    # m01/0003 and m01/0004: one owner role each, both schemas.
    SchemaUsagePin(
        schema="oaf", roles=frozenset({INVITATION_ACCEPT}), migration=M01_ADD_MEMBERSHIP
    ),
    SchemaUsagePin(
        schema="m01_identity", roles=frozenset({INVITATION_ACCEPT}), migration=M01_ADD_MEMBERSHIP
    ),
    SchemaUsagePin(schema="oaf", roles=frozenset({MEMBERSHIP_EVENTS}), migration=M01_TENANT_BOUND),
    SchemaUsagePin(
        schema="m01_identity", roles=frozenset({MEMBERSHIP_EVENTS}), migration=M01_TENANT_BOUND
    ),
    # m02: the two logins, then the definer owners. M2's event-job owner takes the authority
    # schema here, in its own migration, which is the fault oaf-api#186 is about having been
    # fixed for M2 alone.
    SchemaUsagePin(schema="m02_tenancy", roles=frozenset({APP, AUTH}), migration=M02_TABLES),
    SchemaUsagePin(
        schema="m02_tenancy",
        roles=frozenset({TENANCY, "m02_tenancy_outbox_reader", "m02_tenancy_event_jobs"}),
        migration=M02_DEFINERS,
    ),
    SchemaUsagePin(
        schema="oaf", roles=frozenset({"m02_tenancy_event_jobs"}), migration=M02_DEFINERS
    ),
    SchemaUsagePin(schema="m02_tenancy", roles=frozenset({WORKER}), migration=M02_WORKER_USAGE),
    # The grace-end purge's owner reads and empties this schema's tables (A25-A27).
    SchemaUsagePin(schema="m02_tenancy", roles=frozenset({PURGE}), migration=M02_DELETION),
    # m03/0001: the vault's own roles, and the two that reach the authority schema from it.
    # oaf_tenancy's own pin: it entered m03_vault only to call the m03_vault key destruction,
    # which M03_DESTROY_IN_OAF replaces with an oaf definer and revokes the USAGE with.
    SchemaUsagePin(
        schema="m03_vault",
        roles=frozenset({TENANCY}),
        migration=M03_VAULT,
        revoked_by=M03_DESTROY_IN_OAF,
    ),
    SchemaUsagePin(
        schema="m03_vault",
        roles=frozenset(
            {
                APP,
                WORKER,
                PURGE,
                VAULT_LIFECYCLE,
                SECRET_READER,
                "m03_vault_outbox_reader",
                "m03_vault_event_jobs",
            }
        ),
        migration=M03_VAULT,
    ),
    SchemaUsagePin(
        schema="oaf", roles=frozenset({VAULT_LIFECYCLE, NOTIFY, FILES}), migration=M03_VAULT
    ),
    SchemaUsagePin(
        schema="m03_vault", roles=frozenset({VAULT_INSTALLATION}), migration=M03_INSTALLATION
    ),
    # m03/0017 and oaf/0021 (oaf-api#28): A99 and A103's owner, in its own schema and in the
    # authority schema whose two scope readers its bodies call.
    SchemaUsagePin(schema="m03_vault", roles=frozenset({VAULT_LINK}), migration=M03_FILE_KEYS),
    SchemaUsagePin(schema="oaf", roles=frozenset({VAULT_LINK}), migration=OAF_VAULT_LINK),
    # m03/0022 (oaf-api#429): A91's owner, in its own schema only (it calls no ``oaf`` function).
    SchemaUsagePin(
        schema="m03_vault", roles=frozenset({VAULT_WEBHOOK}), migration=M03_WEBHOOK_SIGNING
    ),
    SchemaUsagePin(schema="oaf", roles=frozenset({VAULT_INSTALLATION}), migration=M03_INSTALLATION),
    SchemaUsagePin(
        schema="m03_vault",
        roles=frozenset({VAULT_JOB_OWNER, VAULT_SERVICE}),
        migration=M03_SIGNUP,
    ),
    SchemaUsagePin(schema="oaf", roles=frozenset({VAULT_JOB_OWNER}), migration=M03_SIGNUP),
    # m04: the login that serves it, the worker (which enters only to run the two
    # event-plumbing definers), this module's readers, the purge owner, and the fleet role, whose
    # A31 reads two of these tables.
    SchemaUsagePin(
        schema="m04_providers",
        roles=frozenset(
            {
                APP,
                WORKER,
                PURGE,
                FLEET,
                "m04_providers_outbox_reader",
                "m04_providers_event_jobs",
            }
        ),
        migration=M04_PROVIDERS,
    ),
    # m05 and m06 at their first revisions: the login that serves each, and nothing else. No
    # worker and no reader, because neither writes an outbox in this release; each arrives with
    # the phase-3 task that creates the table or the definer it is for. The purge owner's USAGE
    # comes with each module's early purge (oaf-api#372), pinned below.
    SchemaUsagePin(schema="m05_tools", roles=frozenset({APP}), migration=M05_CONNECTIONS),
    SchemaUsagePin(schema="m06_agents", roles=frozenset({APP}), migration=M06_AGENTS),
    # m12 and m13: the login that serves them, each module's readers, and the purge owner.
    SchemaUsagePin(
        schema="m12_outside_doors", roles=frozenset({APP, PURGE}), migration=M12_COUNTERS
    ),
    SchemaUsagePin(
        schema="m13_observability",
        roles=frozenset(
            {
                APP,
                WORKER,
                PURGE,
                "m13_observability_outbox_reader",
                "m13_observability_event_jobs",
            }
        ),
        migration=M13_AUDIT,
    ),
    # oaf-api#64: the minting role reads an alert and its rule in ``oaf.enqueue_alert_job``.
    SchemaUsagePin(
        schema="m13_observability", roles=frozenset({MINTING}), migration=M13_ALERT_JOBS
    ),
    # m18: tombstones are swept by the purge owner and nothing else reads them at phase 1.
    SchemaUsagePin(schema="m18_files", roles=frozenset({PURGE}), migration=M18_TOMBSTONES),
    # m18 phase 2 (oaf-api#29): the API, the worker (A76), A84's and A102's owners, A76's owner.
    SchemaUsagePin(
        schema="m18_files",
        roles=frozenset({APP, WORKER, LINK_LOOKUP, M18_OWNER, "m18_files_outbox_reader"}),
        migration=M18_FILES,
    ),
    # m13 phase 2 (oaf-api#29): A104's owner, and A102's owner, its one caller.
    SchemaUsagePin(
        schema="m13_observability",
        roles=frozenset({LINK_AUDIT, M18_OWNER}),
        migration=M13_LINK_AUDIT,
    ),
    # oaf (oaf-api#29): A102's owner calls the context functions and A104's entry point.
    SchemaUsagePin(schema="oaf", roles=frozenset({M18_OWNER}), migration=OAF_M18_LINK),
    # m17: the commands' own role, and nothing else. No application role is given this schema at
    # all -- the API reaches the three installation tables only through A32-A35 and A51-A55, which
    # live in the authority schema -- so there is no oaf_app pin here to leave out by mistake.
    SchemaUsagePin(schema="m17_setup", roles=frozenset({MAINT}), migration=M17_SETUP),
    # The first-boot login reaches two functions in the authority schema and nothing else. USAGE
    # there is what Postgres requires to reach them at all -- EXECUTE inside a schema a role
    # cannot enter is dead letter (oaf-api#186) -- and it carries no privilege on any object.
    SchemaUsagePin(schema="oaf", roles=frozenset({FIRSTBOOT}), migration=M17_FIRST_BOOT),
    # m10_runner is another repository's schema, migrated by its own oaf-migrate run (see
    # EXTERNAL_MODULES). Two pins, because this grant is mid-transition across two repositories.
    #
    # Their 0001 grants the schema to oaf_app, which oaf-api#186 pinned this morning — and which
    # is wrong, for the same reason oaf-runner#18 exists: the runner's login is oaf_worker, not
    # oaf_app (the glue rules, and the compose generator emits oaf_worker for the runner). oaf_app
    # must never be given to the runner, because it carries every grant the API holds.
    #
    # Their 0002 (oaf-runner#18) moves it to oaf_worker and adds the writer owner role, which
    # needs the schema for its own bodies — they read egress_allowlist and
    # egress_platform_networks, and EXECUTE inside a schema a role cannot enter is dead letter
    # (oaf-api#186). If oaf-runner forgets that grant the pin below reports it, which is the point
    # of pinning it here rather than trusting their migration.
    #
    # Keeping both pins is what makes the window between the two merges quiet, and since
    # oaf-api#192 it says so directly: their 0001 grants oaf_app the schema and their 0002 revokes
    # it, so the first pin holds **from** 0001 **until** 0002. Before the chain was published
    # there was no ordering to write that with, and the window stayed quiet only because delivery
    # for an external module took the head alone -- which made any revision after 0002 a cliff.
    # test_the_m10_schema_usage_pins_follow_the_runners_head measures all three states, and
    # test_a_pinned_grant_survives_a_later_external_revision_that_does_not_touch_it the fourth.
    SchemaUsagePin(
        schema="m10_runner",
        roles=frozenset({APP}),
        migration=M10_EGRESS_ALLOWLIST,
        revoked_by=M10_EGRESS_WRITER,
    ),
    SchemaUsagePin(
        schema="m10_runner",
        roles=frozenset({WORKER, EGRESS_WRITER}),
        migration=M10_EGRESS_WRITER,
    ),
    # oaf-runner#3: A86-A88's owner and the purge owner, each for its own bodies' table.
    SchemaUsagePin(
        schema="m10_runner",
        roles=frozenset({M10_DEFINER, PURGE}),
        migration=M10_BOXES,
    ),
    # oaf-runner#56 (0004): the maintenance jobs' login (A86-A88, the live-row check) and the
    # files-maintenance login (the module's purge).
    SchemaUsagePin(
        schema="m10_runner",
        roles=frozenset({RUNNER_MAINTENANCE, FILES_MAINTENANCE}),
        migration=M10_MAINTENANCE_LOGIN,
    ),
    # A86 reads its event's tenant through A78 and the tenant's state from oaf.tenant_links
    # (M02_RUNNER_LIFECYCLE grants both schemas).
    SchemaUsagePin(
        schema="m02_tenancy", roles=frozenset({M10_DEFINER}), migration=M02_RUNNER_LIFECYCLE
    ),
    SchemaUsagePin(schema="oaf", roles=frozenset({M10_DEFINER}), migration=M02_RUNNER_LIFECYCLE),
    # The egress writer reaches two oaf helpers (A46 and oaf.current_subject), so it needs the
    # authority schema too — granted by oaf/0009 in this repository, because oaf-runner cannot
    # grant on a schema it does not own. A46's own EXECUTE is in m01_identity/0008 instead:
    # each EXECUTE goes in the chain that creates its function, because a pin's executable_by
    # is compared exactly at every pass of the guard.
    SchemaUsagePin(schema="oaf", roles=frozenset({EGRESS_WRITER}), migration=OAF_0009),
    # oaf-api#131: the profile owner reaches oaf.current_subject() and oaf.current_credential_kind()
    # from A139 and A140, granted by oaf/0010, and reads M1's users and two_factor from m01/0009.
    SchemaUsagePin(schema="oaf", roles=frozenset({PROFILE_OWNER}), migration=OAF_0010),
    SchemaUsagePin(
        schema="m01_identity", roles=frozenset({PROFILE_OWNER}), migration=M01_MY_PROFILE
    ),
    # oaf-api#232: the reset-link owner reads oaf.memberships and the three context functions from
    # the authority schema (granted by oaf/0014), and M1's users, operators, two_factor and
    # email_tokens from its own (granted by m01_identity/0015).
    SchemaUsagePin(schema="oaf", roles=frozenset({RESET_LINK}), migration=OAF_RESET_LINK),
    SchemaUsagePin(schema="m01_identity", roles=frozenset({RESET_LINK}), migration=M01_RESET_TOKEN),
    # oaf-api#158: the minting role reads refresh_tokens (family_id, user_id) for the family check
    # of oaf.mint_session and A24, and nothing else in this schema.
    SchemaUsagePin(schema="m01_identity", roles=frozenset({MINTING}), migration=M01_FAMILY),
    # oaf-api#16: A130 reads oaf.credentials and m01_identity.api_keys and calls four oaf
    # readers; A133 reads and writes the installation settings and calls A46.
    SchemaUsagePin(
        schema="oaf", roles=frozenset({KEY_REVOKER, SETTINGS_WRITER}), migration=OAF_KEY_REVOKER
    ),
    # oaf-api#226: A142's body calls A46, so its owner needs to enter the authority schema.
    SchemaUsagePin(schema="oaf", roles=frozenset({SECRET_READER}), migration=OAF_SIGN_IN_CHECK),
    SchemaUsagePin(
        schema="m01_identity",
        roles=frozenset({KEY_REVOKER, SETTINGS_WRITER}),
        migration=M01_KEYS,
    ),
    # oaf-api#228: the policy reader reads oaf.credentials, oaf.memberships and oaf.tenant_links,
    # and m01_identity.tenant_auth_policy, by column.
    SchemaUsagePin(schema="oaf", roles=frozenset({FACTOR_POLICY}), migration=M01_TWO_FACTOR),
    SchemaUsagePin(
        schema="m01_identity", roles=frozenset({FACTOR_POLICY}), migration=M01_TWO_FACTOR
    ),
    # oaf-api#242: A131's and A132's owner reads oaf.memberships and oaf.lifecycle_ops from the
    # authority schema (granted by oaf/0015, which also carries this USAGE because EXECUTE or
    # SELECT inside a schema a role cannot enter is dead letter), and M1's seven global tables
    # from its own (granted by m01_identity/0018).
    SchemaUsagePin(schema="oaf", roles=frozenset({SETUP_WRITER}), migration=OAF_SETUP_WRITER),
    SchemaUsagePin(
        schema="m01_identity", roles=frozenset({SETUP_WRITER}), migration=M01_FIRST_ADMIN
    ),
    # oaf-api#402: the files-maintenance login enters each schema whose definer it calls or whose
    # ``tenant_id`` column it reads, granted beside that grant. The authority schema with M2's,
    # whose A25, A26 and held-by-buyers count are the first things a pass calls.
    SchemaUsagePin(
        schema="oaf", roles=frozenset({FILES_MAINTENANCE}), migration=M02_FILES_MAINTENANCE
    ),
    SchemaUsagePin(
        schema="m01_identity", roles=frozenset({FILES_MAINTENANCE}), migration=M01_FILES_MAINTENANCE
    ),
    SchemaUsagePin(
        schema="m03_vault", roles=frozenset({FILES_MAINTENANCE}), migration=M03_FILES_MAINTENANCE
    ),
    SchemaUsagePin(
        schema="m04_providers",
        roles=frozenset({FILES_MAINTENANCE}),
        migration=M04_FILES_MAINTENANCE,
    ),
    SchemaUsagePin(
        schema="m05_tools", roles=frozenset({FILES_MAINTENANCE}), migration=M05_FILES_MAINTENANCE
    ),
    SchemaUsagePin(
        schema="m06_agents", roles=frozenset({FILES_MAINTENANCE}), migration=M06_FILES_MAINTENANCE
    ),
    # oaf-api#372: the purge owner, on the two modules whose purge_tenant_rows landed early.
    SchemaUsagePin(schema="m05_tools", roles=frozenset({PURGE}), migration=M05_PURGE),
    SchemaUsagePin(schema="m06_agents", roles=frozenset({PURGE}), migration=M06_PURGE),
    # oaf-api#57: M8's first revision. The API login that serves it, and the purge owner and the
    # files-maintenance login for its purge_tenant_rows. The event owners enter it with A76 and
    # A77 (oaf-api#70, below).
    SchemaUsagePin(
        schema="m08_workflows",
        roles=frozenset({APP, PURGE, FILES_MAINTENANCE}),
        migration=M08_WORKFLOWS,
    ),
    # oaf-api#60: the worker, for the ``run.run.*`` job that records a workflow test run's outcome
    # (``workflow_test_results`` and ``outbox`` only, by column grants).
    SchemaUsagePin(schema="m08_workflows", roles=frozenset({WORKER}), migration=M08_WORKFLOW_TESTS),
    # oaf-api#39: the worker (A76, A77, A19 and A82 live in or read this schema) and M5's definer
    # owners, each on the schemas its body enters.
    SchemaUsagePin(
        schema="m05_tools",
        roles=frozenset({WORKER, *M05_EVENT_OWNERS, M05_OAUTH, M05_REFRESH}),
        migration=M05_DEFINERS,
    ),
    SchemaUsagePin(
        schema="oaf",
        roles=frozenset({"m05_tools_event_jobs", M05_OAUTH, M05_REFRESH}),
        migration=M05_DEFINERS,
    ),
    # oaf-api#45: the worker (A76 and A77 live in this schema) and M6's event owners; A77's owner
    # enters the authority schema for A92 by M1's 0040.
    SchemaUsagePin(
        schema="m06_agents",
        roles=frozenset({WORKER, *M06_EVENT_OWNERS}),
        migration=M06_DEFINERS,
    ),
    SchemaUsagePin(
        schema="oaf", roles=frozenset({M06_EVENT_JOBS}), migration=M01_AGENTS_EVENT_JOBS
    ),
    # oaf-api#52: the API login and the worker (the ``run.run.*`` job's conversation update) enter
    # M15's schema with its tables; its event owners and the purge owner with their definers; A77's
    # owner enters the authority schema for A92 by M1's 0042.
    SchemaUsagePin(schema="m15_assistant", roles=frozenset({APP, WORKER}), migration=M15_TABLES),
    SchemaUsagePin(
        schema="m15_assistant",
        roles=frozenset({*M15_EVENT_OWNERS, PURGE, FILES_MAINTENANCE}),
        migration=M15_DEFINERS,
    ),
    SchemaUsagePin(
        schema="oaf", roles=frozenset({M15_EVENT_JOBS}), migration=M01_ASSISTANT_EVENT_JOBS
    ),
    # oaf-api#70: M8's event owners enter its schema with their definers; A77's owner enters the
    # authority schema for A92 by M1's 0047.
    SchemaUsagePin(schema="m08_workflows", roles=M08_EVENT_OWNERS, migration=M08_EVENT_DEFINERS),
    SchemaUsagePin(
        schema="oaf", roles=frozenset({M08_EVENT_JOBS}), migration=M01_WORKFLOW_EVENT_JOBS
    ),
    # oaf-api#45 (phase 3 plan Gaps 14): pgvector lives in ``public``, which bootstrap takes from
    # PUBLIC. Bootstrap, as the administrator, creates the extension and grants USAGE to the
    # migrate login (a column of type ``public.halfvec``) and the API login (reading and writing
    # one, and the search operators). No migration makes this grant, so it is always required.
    SchemaUsagePin(schema="public", roles=frozenset({OWNER, APP}), migration=None),
    SchemaUsagePin(
        schema="m12_outside_doors",
        roles=frozenset({FILES_MAINTENANCE}),
        migration=M12_FILES_MAINTENANCE,
    ),
    SchemaUsagePin(
        schema="m13_observability",
        roles=frozenset({FILES_MAINTENANCE}),
        migration=M13_FILES_MAINTENANCE,
    ),
    SchemaUsagePin(schema="m13_observability", roles=frozenset({AUTH}), migration=M13_TELEMETRY),
    SchemaUsagePin(
        schema="m18_files", roles=frozenset({FILES_MAINTENANCE}), migration=M18_FILES_MAINTENANCE
    ),
    # oaf-triggers#1 (0001_triggers): the two logins, the definer owner, A76's owner and the purge
    # owner, each for its own grants on M11's schema; 0002 adds the files-maintenance login for the
    # module's purge.
    SchemaUsagePin(
        schema="m11_triggers",
        roles=frozenset({APP, WORKER, M11_DEFINER, "m11_triggers_outbox_reader", PURGE}),
        migration=M11_TRIGGERS,
    ),
    SchemaUsagePin(
        schema="m11_triggers", roles=frozenset({FILES_MAINTENANCE}), migration=M11_DEFINERS
    ),
    # oaf-triggers#2 (0005): the maintenance login, for A89 and the lifecycle cursor.
    SchemaUsagePin(schema="m11_triggers", roles=frozenset({MAINT}), migration=M11_SCHEDULES),
    # oaf-triggers#24 (0007): the trigger service's two logins, for A89 and the cursor, and for
    # A81 and the firing loop's reads and outcome write.
    SchemaUsagePin(
        schema="m11_triggers",
        roles=frozenset({TRIGGERS_MAINTENANCE, TRIGGERS_WORKER}),
        migration=M11_TRIGGERS_LOGINS,
    ),
    # oaf/0027 (oaf-triggers#24): the firing loop's login, for the dequeue, the finish and the
    # context functions M11's walls call.
    SchemaUsagePin(schema="oaf", roles=frozenset({TRIGGERS_WORKER}), migration=OAF_TRIGGERS_LOGINS),
    # oaf-triggers#16 (0004): M11's A77 owner, for the outbox rows it reads.
    SchemaUsagePin(
        schema="m11_triggers",
        roles=frozenset({"m11_triggers_event_jobs"}),
        migration=M11_ALERT_READER,
    ),
    # A79 and A80 read the tenant's state from oaf.tenant_links (m02_tenancy/0029); M11's owner
    # already enters ``oaf`` (m01/0025).
)

DEFINERS: tuple[DefinerPin, ...] = (
    # Round 0 (ADR 0014; ADR 0020): oaf/0001. enqueue_job (M9/M11) and buyer_health (M14) are
    # round-0 exceptions, present from phase 1.
    # M03 (Another tenant's key): the lifecycle owner, for A72's own-tenant refusal
    # (granted by oaf/0002_vault_lifecycle_grant). PURGE joins it for the same kind of reason
    # (granted by m18_files/0001_tombstones): ADR 0006 A6 has oaf.enqueue_tenant_purge() take the
    # tenant from the deleting credential's derived tenant and never from an argument, so its owner
    # has to be able to ask what that tenant is. Neither owner can log in, and this function
    # answers only the caller's own scope, so the grant widens no role's reach.
    # TENANCY joins for the same kind of reason, and for both of the next two functions (granted
    # by oaf/0006_tenancy_current_grants): R21 step 0 asks every caller's credential kind and step
    # 1 compares the caller's derived tenant against the target's authority row, so the owner of
    # M2's cross-tenant definers has to be able to ask both. It cannot log in and both answer only
    # about the caller's own credential, so neither grant widens a role's reach.
    # KEY_REVOKER: A130 takes the caller's tenant from it (granted by oaf/0012, oaf-api#16).
    # MINTING: not for A94's body but for the *policy* on the table A94 touches -- tenant_wall on
    # m01_identity.api_keys calls this function, and a policy is evaluated as the reader, which for
    # a definer is its owner. oaf_minting is NOBYPASSRLS on purpose, so it is the role that must be
    # able to call it (granted by oaf/0012, oaf-api#16).
    # RESET_LINK joins for the same kind of reason (granted by oaf/0014, oaf-api#232): the reset
    # link's definer bounds the caller's and the target's membership reads to the derived tenant,
    # and asks of every **other** tenant whether the target user is a member there, so its owner
    # has to be able to ask which tenant the caller's is. It cannot log in, and this function
    # answers only the caller's own scope.
    _pin(
        "oaf.current_tenant()",
        OWNER,
        {
            APP,
            WORKER,
            AUTH,
            FLEET,
            VAULT_LIFECYCLE,
            PURGE,
            TENANCY,
            KEY_REVOKER,
            MINTING,
            RESET_LINK,
            VAULT_LINK,
            M18_OWNER,
            LINK_AUDIT,
            M11_DEFINER,
            TRIGGERS_WORKER,
            M09_DEFINER,
        },
        "s",
        1,
        OAF_0001,
        # A102's owner (its walls and its body) and A104's (its tenant), oaf-api#29; A14's owner
        # (oaf-triggers#1), whose test button takes the caller's tenant from it.
        granted_later={
            M18_OWNER: OAF_M18_LINK,
            LINK_AUDIT: OAF_M18_LINK,
            M11_DEFINER: OAF_M11_TENANT,
            M09_DEFINER: OAF_M09_TENANT,
            # The trigger service's firing login: M11's walls, under a firing job's credential
            # (oaf-triggers#24).
            TRIGGERS_WORKER: OAF_TRIGGERS_LOGINS,
        },
    ),
    _pin("oaf.current_installations()", OWNER, {APP, WORKER, AUTH}, "s", 1, OAF_0001),
    # PROFILE_OWNER: A139 and A140 check the kind first (granted by oaf/0010, oaf-api#131).
    # MINTING: as for oaf.current_tenant() above, this is the *policy* on the table A94 touches
    # rather than A94's body -- oaf-api#239 rewrote tenant_wall to ask the credential kind as well,
    # and a policy is evaluated as the reader, which for a definer is its owner.
    # RESET_LINK: the reset link's definer checks the kind first too (granted by oaf/0014,
    # oaf-api#232).
    # Replaced in place by m01/0025 (oaf-api#27): a bound webhook_firing credential's row is
    # taken FOR SHARE when the scope is set, through oaf.hold_firing_credential() below.
    _pin(
        "oaf.current_credential_kind()",
        OWNER,
        {
            APP,
            WORKER,
            AUTH,
            FLEET,
            TENANCY,
            PROFILE_OWNER,
            KEY_REVOKER,
            MINTING,
            RESET_LINK,
            M18_OWNER,
            M11_DEFINER,
            TRIGGERS_WORKER,
        },
        "s",
        1,
        M01_LINK_AND_BOUND_JOB,
        replaces=OAF_0001,
        # A102's owner: its body asks the kind, and M18's walls ask it as that owner (oaf-api#29).
        # Granted in this pin's own chain, after the revision that replaced the function. A14's
        # owner (oaf-triggers#1): the test button admits a session or an API key only.
        # The trigger service's firing login (oaf-triggers#24): the kernel's scoped transaction
        # and M11's walls ask the kind under a firing job's credential.
        granted_later={
            M18_OWNER: M01_M18_OWNER_LINK,
            M11_DEFINER: M01_M11_KIND,
            TRIGGERS_WORKER: M01_TRIGGERS_WORKER_KIND,
        },
    ),
    # A110's owner checks the new member is the caller (granted by oaf/0003).
    # EGRESS_WRITER: A143 reads it for created_by, granted by oaf/0009 (oaf-api#191).
    # PROFILE_OWNER and TENANCY: A139, A140 and A141 take the user from it, never from an
    # argument (granted by oaf/0010, oaf-api#131).
    # KEY_REVOKER: A130 asks who the session's user is, to read that user's membership role
    # (granted by oaf/0012, oaf-api#16).
    # RESET_LINK: the reset link's definer takes the caller's own membership from it rather than
    # trusting a role the route claims (granted by oaf/0014, oaf-api#232).
    # WORKER: oaf-runner logs in as oaf_worker (oaf-runner#18) and every request of its asks the
    # authority schema who is calling -- proxy_fetch and updateEgressAllowlist both read the
    # subject and the credential of the credential in scope, and with oaf_app's grant alone both
    # calls were permission denied and the route answered 500. Granted by oaf/0016, in this chain
    # because this function is this chain's: a pin's executable_by is compared exactly at every
    # pass, so each EXECUTE goes in the chain that creates its function (oaf-api#275). Like
    # KEY_REVOKER it therefore needs no granted_later, and no constant names that revision -- the
    # grant is inside the oaf chain itself, so the pass that guards this pin has already run it.
    _pin(
        "oaf.current_subject()",
        OWNER,
        {
            APP,
            WORKER,
            MEMBERSHIP_EVENTS,
            EGRESS_WRITER,
            PROFILE_OWNER,
            TENANCY,
            KEY_REVOKER,
            RESET_LINK,
        },
        "s",
        1,
        OAF_0001,
    ),  # A1
    _pin(
        "oaf.current_credential_id()",
        OWNER,
        # WORKER: the runner's login, for the same reason as oaf.current_subject() above (granted
        # by oaf/0016, oaf-api#275, for oaf-runner#18).
        {APP, WORKER, TENANCY, KEY_REVOKER},
        "s",
        1,
        OAF_0001,
        # oaf.current_delegation_actions() asks it which credential is presented (oaf-api#138).
        # KEY_REVOKER and WORKER need no granted_later: each EXECUTE is granted inside the oaf
        # chain itself, so the pass that guards this pin has already run it.
        granted_later={TENANCY: OAF_0012},
    ),  # A98 (first)
    # The family-less form, dropped by m01_identity/0012 when the six-argument form replaces it
    # (oaf-api#158): owed from the baseline until then, absent after.
    _pin(
        "oaf.mint_session(uuid,text,uuid)",
        MINTING,
        {AUTH},
        "v",
        1,
        OAF_0001,
        dropped_by=M01_FAMILY,
    ),
    # Dropped by m01/0013 (oaf-api#16), which replaces it with the form that takes the expiry:
    # this one hardcoded ninety days and ignored what the caller asked for, so an hour-long key
    # kept a credential that resolved for ninety days. Owed from the baseline until then.
    _pin(
        "oaf.mint_api_key(text)",
        MINTING,
        {APP},
        "v",
        1,
        OAF_0001,
        dropped_by=M01_KEYS,
    ),
    _pin("oaf.enqueue_job()", MINTING, {APP}, "v", 1, OAF_0001),
    # Created by oaf/0001, replaced by oaf/0003 (bearer value format; the delegation's subject),
    # by oaf/0020, which leaves event jobs to oaf.dequeue_event_job (oaf-api#14), and by oaf/0025,
    # which leaves firing jobs to oaf.dequeue_firing_job (oaf-api#421), by oaf/0028, which leaves
    # OAuth refresh jobs to their own dequeue (oaf-api#39), and by oaf/0030, which marks the
    # credential with the job's kind (oaf-api#65), and by oaf/0031, which leaves alert jobs to
    # oaf.dequeue_alert_job (oaf-api#64).
    _pin(
        "oaf.dequeue_job()",
        MINTING,
        {WORKER},
        "v",
        1,
        OAF_ALERT_JOBS,
        replaces=OAF_JOB_KIND_MARKER,
        replaces_earlier=(OAF_0003, OAF_EVENT_JOBS, OAF_FIRING_JOBS, OAF_OAUTH_REFRESH_JOBS),
    ),
    # oaf-api#64: an alert's workflow job. The dequeue and finish are the event worker's alone;
    # the enqueue is created by M13's chain, which owns the rows it reads.
    _pin(
        "oaf.dequeue_alert_job()",
        MINTING,
        {WORKER},
        "v",
        1,
        OAF_ALERT_JOBS,
        result=(
            "TABLE(job_id uuid, job_tenant_id uuid, alert_id uuid, workflow_id uuid, "
            "attempts integer, credential text)"
        ),
    ),
    _pin(
        "oaf.finish_alert_job(uuid,boolean)",
        MINTING,
        {WORKER},
        "v",
        1,
        OAF_ALERT_JOBS,
        result="text",
    ),
    _pin("oaf.enqueue_alert_job(uuid)", MINTING, {WORKER}, "v", 2, M13_ALERT_JOBS, result="uuid"),
    # oaf-api#421: A169, written only by M11's enqueue definers; the firing worker's dequeue,
    # whose credential is bound to the job row, and its finish, only under that credential.
    # Phase 1 as every definer of this chain is (A169's grantee is granted as 0024's was).
    _pin(
        "oaf.enqueue_firing_job_row(uuid,text,uuid,text,uuid)",
        MINTING,
        {M11_DEFINER},
        "v",
        1,
        OAF_FIRING_JOBS,
        granted_later={M11_DEFINER: OAF_FIRING_JOB_GRANT},
        dropped_by=OAF_WATCHER_POLL_CONNECTION,
        result="uuid",
    ),  # A169, until 0032 replaces it under a six-argument signature
    # oaf-api#566: the same A169 with ``p_connection``, which a watcher poll's job carries into its
    # bound scope. Dropped and recreated rather than replaced in place: a sixth parameter with a
    # default leaves the five-argument form callable **and ambiguous**, and M11's pinned bodies
    # call it with five. Its grant is this revision's, because the drop took 0026's with it.
    _pin(
        "oaf.enqueue_firing_job_row(uuid,text,uuid,text,uuid,uuid)",
        MINTING,
        {M11_DEFINER},
        "v",
        1,
        OAF_WATCHER_POLL_CONNECTION,
        # The grant is 0033's, not 0032's, exactly as 0025's was 0026's: ``m11_triggers_definer``
        # is a phase 2 role and this chain's definers are pinned phase 1, so the grant is recorded
        # here as ``granted_later`` -- which the roster check reads to excuse the later-phase
        # grantee, and which must name a revision **after** the creating one. Both halves are
        # asserted in ``tests/db/test_manifest.py``, and CI is what caught me granting in 0032.
        granted_later={M11_DEFINER: OAF_WATCHER_POLL_ROW_GRANT},
        result="uuid",
    ),  # A169
    # Replaced in place by oaf/0027 (oaf-triggers#24) to refuse every session user but the
    # trigger service's own firing login, which 0027 grants them and revokes from ``oaf_worker``.
    # Replaced in place again by oaf/0032 (oaf-api#566): the bound scope and the answer carry the
    # connection a connector watcher polls, so the result's pinned shape gains a column.
    _pin(
        "oaf.dequeue_firing_job(text)",
        MINTING,
        {TRIGGERS_WORKER},
        "v",
        1,
        OAF_WATCHER_POLL_CONNECTION,
        replaces=OAF_TRIGGERS_LOGINS,
        replaces_earlier=(OAF_FIRING_JOBS,),
        # 0032 drops and recreates this signature rather than replacing it in place -- a
        # ``RETURNS TABLE`` cannot gain a column in place -- and grants the trigger worker again.
        # ``granted_later`` stays at 0027 even so: it says *when the grant is owed from*, and that
        # is 0027 both before and after. Pointing it at 0032 would stop the guard expecting the
        # grant on a database at 0027 with this revision pending -- so **removing** the real grant
        # would have satisfied the check (found in review).
        granted_later={TRIGGERS_WORKER: OAF_TRIGGERS_LOGINS},
        revoked_later={WORKER: OAF_TRIGGERS_LOGINS},
        result=(
            "TABLE(job_id uuid, job_tenant_id uuid, trigger_id uuid, firing_key text, "
            "secret_id uuid, connection_id uuid, attempts integer, credential text)"
        ),
        # And the result it is owed as **before** 0032 runs, for both earlier revisions: without
        # these the guard would demand ``connection_id`` of a database at 0027 and report the
        # unchanged, legitimate function as a finding (found in the same round).
        results_earlier={
            OAF_FIRING_JOBS: _FIRING_DEQUEUE_RESULT,
            OAF_TRIGGERS_LOGINS: _FIRING_DEQUEUE_RESULT,
        },
    ),
    _pin(
        "oaf.finish_firing_job(uuid,boolean)",
        MINTING,
        {TRIGGERS_WORKER},
        "v",
        1,
        OAF_TRIGGERS_LOGINS,
        replaces=OAF_FIRING_JOBS,
        granted_later={TRIGGERS_WORKER: OAF_TRIGGERS_LOGINS},
        revoked_later={WORKER: OAF_TRIGGERS_LOGINS},
    ),
    # The module event worker's queue (oaf-api#14): one consumer's event jobs, and the finish only
    # the job's own credential may call.
    _pin("oaf.dequeue_event_job(text)", MINTING, {WORKER}, "v", 1, OAF_EVENT_JOBS),
    # oaf-api#43: the OAuth refresh job's dequeue and finish, the API login's alone.
    _pin(
        "oaf.dequeue_oauth_refresh_job()",
        MINTING,
        {APP},
        "v",
        1,
        OAF_OAUTH_REFRESH_DEQUEUE,
        result=(
            "TABLE(job_id uuid, job_tenant_id uuid, connection_id uuid, attempts integer, "
            "credential text)"
        ),
    ),
    _pin(
        "oaf.finish_oauth_refresh_job(uuid,boolean)",
        MINTING,
        {APP},
        "v",
        1,
        OAF_OAUTH_REFRESH_DEQUEUE,
        result="text",
    ),
    _pin("oaf.finish_event_job(uuid,boolean)", MINTING, {WORKER}, "v", 1, OAF_EVENT_JOBS),
    # 15 minutes since oaf-api#138 (coordinator ruling S3); one hour as OAF_0003 wrote it.
    _pin("oaf.mint_delegation(text,uuid)", MINTING, {APP}, "v", 1, OAF_0012, replaces=OAF_0003),
    # A70's lookup of the delegation this transaction minted (oaf-api#138, ruling S1).
    _pin("oaf.minted_delegation(text,uuid,uuid)", MINTING, {TENANCY}, "s", 1, OAF_0012),
    _pin("oaf.buyer_health()", FLEET, {APP}, "s", 1, OAF_0001),
    _pin("oaf.verify_service_token(text)", OWNER, {APP, WORKER, AUTH}, "s", 1, OAF_0001),  # A10
    # The 24-hour sweep of both internal-call idempotency tables (ADR 0020 amendment 7). Owned by
    # the sweep owner, which bypasses the tenant wall: the scheduled call carries no tenant
    # credential, so an oaf_owner-owned body would match no row in the tenant table. Executable by
    # the scheduled-job runner alone, which holds nothing on either table (owner decision D1 A).
    _pin("oaf.sweep_internal_idempotency()", INTERNAL_SWEEP, {SWEEPER}, "v", 1, OAF_0004),
    # The one writer of oaf.service_identities (oaf-api#154; ADR 0020 point 3), for M17's operator
    # command. Executable by the maintenance role alone and never by oaf_app: the public API runs
    # as oaf_app, and a grant there would let code running in it register a token of its choosing
    # and call the internal listener as any service. Widening this set is the defect it guards.
    # Replaced in place by m01/0027 (oaf-api#172): the row kept beside the new one expires one
    # hour after the registration at the latest, so the overlap ends.
    _pin(
        "oaf.register_service_identity(text,text)",
        OWNER,
        {MAINT},
        "v",
        1,
        M01_SERVICE_OVERLAP,
        replaces=OAF_0007,
    ),
    # M1, phase 1 (Task 21a, Task 21, Task 22). A2's signature was ruled 2026-11-01: the token
    # hash only; tenant, role and teams from the invitation row.
    # A2, A22, A40, A41: created by 0002/0003, replaced by 0004 (oaf-api#12 G1-G3).
    _pin("oaf.add_membership(text)", INVITATION_ACCEPT, {APP}, "v", 1, M01_TENANT_BOUND),  # A2
    # INVITATION_ACCEPT is granted by M01_SIGNUP (M01 section 1); A138 does not call it yet.
    # Owed only once M01_SIGNUP has run: on a database upgraded from v0.1.0, A110 is present at
    # the oaf pass and M01_SIGNUP has not run yet (oaf-api#194).
    _pin(
        "m01_identity.write_membership_events(uuid)",
        MEMBERSHIP_EVENTS,
        {APP, INVITATION_ACCEPT},
        "v",
        1,
        M01_TENANT_BOUND,
        granted_later={INVITATION_ACCEPT: M01_SIGNUP},
    ),  # A110
    # oaf-api#128. A136: login's tenant choice, owned by the minting role. A137, A138: the invited
    # sign-up, owned by oaf_invitation_accept; each refuses any login but oaf_auth in its body too.
    _pin(
        "oaf.login_memberships(uuid)",
        MINTING,
        {AUTH},
        "s",
        1,
        M01_FIRST_ADMIN,
        replaces=M01_SIGNUP,
    ),  # A136
    _pin("oaf.check_signup_invitation(text,text)", INVITATION_ACCEPT, {AUTH}, "s", 1, M01_SIGNUP),
    _pin(
        "oaf.accept_invitation_at_signup(uuid,text)", INVITATION_ACCEPT, {AUTH}, "v", 1, M01_SIGNUP
    ),  # A138
    # Not in contracts list A, and said so (oaf-ui#28): the invitation code's guess counter for an
    # install with no email delivery. A138's owner and executor; refuses any login but oaf_auth in
    # its body too, answers the code hash only for the unverified invitee and takes one guess of
    # five. It accepts nothing: ``confirmInvitationCode`` still accepts through A138.
    _pin(
        "oaf.take_invitation_code_guess(uuid,text)",
        INVITATION_ACCEPT,
        {AUTH},
        "v",
        1,
        M01_INVITATION_CODE,
    ),
    # A179: the operator's user directory (listUserDirectory). Refuses in its body
    # unless A46 says the session is the operator's; reads global tables and oaf.memberships, none
    # of which carry row-level security, so its owner does not bypass the wall.
    _pin(
        "oaf.operator_user_directory(uuid,integer,text,uuid[])",
        OPERATOR_CHECK,
        {APP},
        "s",
        1,
        M01_USER_DIRECTORY,
    ),
    # A3: executed by oaf_tenancy, owned by the minting role (Ruling I8).
    _pin("oaf.create_owner_membership(uuid)", MINTING, {TENANCY}, "v", 1, M01_DEFINERS),  # A3
    _pin("oaf.set_member_role(uuid,text)", OWNER, {APP}, "v", 1, M01_DEFINERS),  # A4
    _pin("oaf.remove_membership(uuid)", OWNER, {APP}, "v", 1, M01_DEFINERS),  # A5
    _pin("oaf.member_profiles()", OWNER, {APP}, "s", 1, M01_DEFINERS),  # A6
    # A7 oaf.my_memberships() is withdrawn (ruled 2026-11-03): A141 replaces it, and
    # m01_identity/0009_my_profile drops it, so it is pinned nowhere and must be absent.
    # A139 and A140 (oaf-api#131): the session's own profile, the user from oaf.current_subject().
    _pin("oaf.my_profile()", PROFILE_OWNER, {APP}, "s", 1, M01_MY_PROFILE),  # A139
    _pin(
        "oaf.update_my_profile(text,text,text)", PROFILE_OWNER, {APP}, "v", 1, M01_MY_PROFILE
    ),  # A140
    # A131 and A132 (M01 section 2, ``SetupHooks``; contract M17 sections 2c and 3; oaf-api#242):
    # the first admin's rows, and the operator's recovery. In ``oaf`` rather than m01_identity
    # because each is the authority's own write across what no application role may touch, and
    # because A131 reads two authority tables. EXECUTE to oaf_app alone: the setup link is
    # accepted at M17's routes and nowhere else, and no other process serves them.
    _pin(
        "oaf.create_first_admin_rows(uuid,text,text,text,text,text,text,text)",
        SETUP_WRITER,
        {APP},
        "v",
        1,
        M01_FIRST_ADMIN,
    ),  # A131
    _pin(
        "oaf.reset_operator_rows(text,text,text,text,text)",
        SETUP_WRITER,
        {APP},
        "v",
        1,
        M01_FIRST_ADMIN,
    ),  # A132
    # createPasswordResetLink's one definer (M01 section 2, coordinator design ruling 2026-11-04,
    # oaf-api#232). In m01_identity rather than oaf: it reads and writes M1's own global tables,
    # and the one authority-schema row it needs is a read, not a write. EXECUTE to oaf_app alone --
    # the route is M1's, and no other process decides who may be handed a reset link.
    _pin(
        "m01_identity.issue_member_reset_token(uuid,text)",
        RESET_LINK,
        {APP},
        "v",
        1,
        M01_RESET_TOKEN,
    ),
    # oaf-api#20. Writes one ``identity.*.revoked`` row in the tenant it is given, so its only
    # executor is the owner of the six definers below that revoke (A8, A11, A42, A44, A127, A128):
    # no application role may name a tenant to it. Its owner gains no grant.
    _pin(
        "m01_identity.write_revoked_event(uuid,text,jsonb,jsonb)",
        MEMBERSHIP_EVENTS,
        {OWNER},
        "v",
        1,
        M01_REVOKED_EVENTS,
    ),
    _pin(
        "oaf.revoke_tenant_credentials()",
        OWNER,
        {APP},
        "v",
        1,
        M01_REVOKED_EVENTS,
        replaces=M01_DEFINERS,
    ),  # A8
    # A11. ``oaf_setup_writer`` joins its grantees from m01_identity/0018: A132 revokes the
    # recovered operator's sessions through this function rather than carrying a second copy of
    # that statement (oaf-api#242).
    _pin(
        "oaf.revoke_all_sessions(uuid)",
        OWNER,
        {AUTH, SETUP_WRITER},
        "v",
        1,
        M01_REVOKED_EVENTS,
        granted_later={SETUP_WRITER: M01_FIRST_ADMIN},
        replaces=M01_DEFINERS,
    ),  # A11
    _pin("oaf.mint_buyer_api_key(uuid)", CROSSMINT, {APP}, "v", 1, M01_TENANT_BOUND),  # A22
    # A24's three-argument form: replaced in place by 0011, then dropped by 0012 when the form
    # carrying the cookie's family replaces it (oaf-api#158).
    _pin(
        "oaf.mint_restore_session(uuid,text,uuid)",
        MINTING,
        {AUTH},
        "v",
        1,
        M01_RESTORE,
        replaces=M01_DEFINERS,
        dropped_by=M01_FAMILY,
    ),  # A24
    # oaf-api#158 (M01 section 2, Amendments (2026-11-03, run-ahead) items 4 to 7). Every
    # argument of both minting definers is required; the family must be the user's.
    _pin(
        f"oaf.mint_session(uuid,text,uuid,uuid,{TS},text)",
        MINTING,
        {AUTH},
        "v",
        1,
        M01_FAMILY,
    ),
    _pin(
        "oaf.mint_restore_session(uuid,text,uuid,uuid)", MINTING, {AUTH}, "v", 1, M01_FAMILY
    ),  # A24
    _pin(
        "oaf.revoke_session_family(uuid)",
        OWNER,
        {AUTH},
        "v",
        1,
        M01_REVOKED_EVENTS,
        replaces=M01_FAMILY,
    ),  # A127
    _pin(
        "oaf.revoke_session(text)",
        OWNER,
        {AUTH},
        "v",
        1,
        M01_REVOKED_EVENTS,
        replaces=M01_FAMILY,
    ),  # A128
    # Restore sessions are admitted to the restore and reads only, whatever the tenant's state
    # (oaf-api#210): the predicate authorize and M1's writes ask.
    _pin("oaf.current_credential_is_restore()", OPERATOR_CHECK, {APP}, "s", 1, M01_RESTORE),
    _pin("oaf.mint_delegation_for_grant(text,uuid)", MINTING, {APP}, "v", 1, M01_TENANT_BOUND),
    _pin("oaf.mint_install_delegation(text,uuid)", MINTING, {APP}, "v", 1, M01_TENANT_BOUND),
    _pin(
        "oaf.revoke_delegations(uuid,uuid)",
        OWNER,
        {APP},
        "v",
        1,
        M01_REVOKED_EVENTS,
        replaces=M01_DEFINERS,
    ),  # A42
    _pin(
        "oaf.revoke_tenant_credentials_for(uuid)",
        OWNER,
        {TENANCY},
        "v",
        1,
        M01_REVOKED_EVENTS,
        replaces=M01_DEFINERS,
    ),  # A44
    _pin(
        "oaf.purge_tenant_authority_rows(uuid)",
        OWNER,
        {MAINT, FILES_MAINTENANCE},
        "v",
        1,
        M01_DEFINERS,
        granted_later={FILES_MAINTENANCE: M01_FILES_MAINTENANCE},
    ),  # A45
    _pin(
        "oaf.current_credential_is_operator()",
        OPERATOR_CHECK,
        # OWNER: A36's owner (m01_identity/0003). VAULT_INSTALLATION: A111-A125's owner, for
        # class O (m01_identity/0006). VAULT_JOB_OWNER: A126's owner, likewise (m01_identity/0007).
        # EGRESS_WRITER: A143 and A144 check it first in their bodies, so the operator credential
        # the api forwards is the only one that may replace or read the whole allowlist; granted
        # by m01_identity/0008 (oaf-api#191, for oaf-runner#18). SETTINGS_WRITER: A133 refuses a
        # non-operator from inside its own body, so its owner has to be able to ask; granted by
        # m01_identity/0013 (oaf-api#16). SECRET_READER: A142's body refuses unless the credential
        # in scope is the operator's (contract M03 section 1), so its owner has to be able to ask;
        # granted by m01_identity/0016 (oaf-api#226). Like every grantee above it that grant is
        # made inside M1's own chain, so the pass that guards A46 has run it -- no granted_later,
        # unlike the four oaf.current_* readers this ticket also joins, which live in the oaf
        # chain.
        {
            APP,
            AUTH,
            TENANCY,
            OWNER,
            VAULT_INSTALLATION,
            VAULT_JOB_OWNER,
            EGRESS_WRITER,
            SETTINGS_WRITER,
            SECRET_READER,
        },
        "s",
        1,
        M01_DEFINERS,
        granted_later={SETTINGS_WRITER: M01_KEYS, SECRET_READER: M01_SIGN_IN_PROVIDER},
    ),  # A46
    _pin(
        "oaf.enqueue_event_job_row(uuid,text,uuid)",
        MINTING,
        _PHASE1_EVENT_JOBS
        | ALERT_EVENT_JOB_ROLES
        | {"m05_tools_event_jobs", "m06_agents_event_jobs", M15_EVENT_JOBS, M08_EVENT_JOBS},
        "v",
        1,
        M01_DEFINERS,
        # M9's and M11's A77 owners (oaf-orchestrator#51, oaf-triggers#16), by M1's 0034; M5's by
        # M1's 0039 (oaf-api#39); M6's by M1's 0040 (oaf-api#45).
        granted_later={
            **{role: M01_ALERT_EVENT_JOBS for role in ALERT_EVENT_JOB_ROLES},
            M05_EVENT_JOBS: M01_M05_GRANTS,
            M06_EVENT_JOBS: M01_AGENTS_EVENT_JOBS,
            M15_EVENT_JOBS: M01_ASSISTANT_EVENT_JOBS,
            M08_EVENT_JOBS: M01_WORKFLOW_EVENT_JOBS,
        },
    ),  # A92: later modules' event-job owners are added in their phase
    _pin("oaf.rotate_api_key()", MINTING, {APP}, "v", 1, M01_KEYS),  # A94
    # oaf-api#16. A94's successor form of the minting definer: the expiry is the caller's, refused
    # outside (now, now + 1 year]. A different signature from the one it replaces, so the old pin
    # above carries dropped_by rather than this one carrying replaces.
    _pin(f"oaf.mint_api_key(text,{TS})", MINTING, {APP}, "v", 1, M01_KEYS),
    # A129. STABLE: it reads. The operator step-up recency source; NULL for anything that is not a
    # live, non-restore operator session, so no caller can tell those apart.
    _pin("oaf.current_session_second_factor_at()", OPERATOR_CHECK, {APP}, "s", 1, M01_KEYS),  # A129
    _pin("oaf.revoke_api_key(uuid)", KEY_REVOKER, {APP}, "v", 1, M01_KEYS),  # A130
    # A170 (oaf-orchestrator#61). STABLE: it reads. No argument: the credential in scope or NULL, so
    # it names no other key. M9's listeners call it as ``oaf_app`` when a pending action is created
    # and answered.
    _pin("oaf.current_credential_person()", KEY_REVOKER, {APP}, "s", 2, M01_CREDENTIAL_PERSON),
    _pin("oaf.write_signup_policy(text,text[])", SETTINGS_WRITER, {APP}, "v", 1, M01_KEYS),  # A133
    # A176 and A177: the operator's workspace-creation setting, written as A133 writes the sign-up
    # policy, and the predicate M2's create_my_workspace (A178) asks so that M2 reads no M1 table.
    # Same owner and the same kind of column grant as A133.
    _pin(
        "oaf.write_workspace_creation(text)", SETTINGS_WRITER, {APP}, "v", 1, M01_WORKSPACE_CREATION
    ),
    _pin(
        "oaf.may_create_workspace()",
        SETTINGS_WRITER,
        {APP, TENANCY},
        "s",
        1,
        M01_WORKSPACE_CREATION,
    ),
    # oaf-api#228 (coordinator rulings, 2026-11-05). STABLE: both read. session_of answers who a
    # presented session is, for oaf-auth, which reads no credential itself; the policy answers
    # for the presenting session's own membership only.
    _pin("oaf.session_of(text)", OWNER, {AUTH}, "s", 1, M01_TWO_FACTOR),
    # Answers for an active tenant, or a suspended one the caller owns (M01_OWNER_SUSPENDED).
    _pin(
        "oaf.tenant_two_factor_policy(uuid)",
        FACTOR_POLICY,
        {AUTH},
        "s",
        1,
        M01_OWNER_SUSPENDED,
        replaces=M01_TWO_FACTOR,
    ),
    # removeTwoFactor's publisher half (security review round 1 on oaf-api#265): whether the
    # presenting session's own user owns a publisher tenant in any state.
    _pin("oaf.owns_a_publisher_tenant()", FACTOR_POLICY, {AUTH}, "s", 1, M01_TWO_FACTOR),
    # oaf-api#91. STABLE: it reads. Whether the session in scope is held to enrolment by its own
    # tenant's policy, for the resolver's gate; ``false`` for anything that is not a live
    # non-restore session, so no caller tells those apart. ``oaf_app`` alone: the question is
    # asked of a bearer, and oaf-auth's cookie gate has no credential hash for the body to read.
    _pin(
        "oaf.current_session_enrolment_required()",
        FACTOR_POLICY,
        {APP},
        "s",
        1,
        M01_TWO_FACTOR_SINCE,
    ),
    # A134 (oaf-api#226). The sign-in provider writer, which refuses a handle A142 does not vouch
    # for. Same owner and the same column grants as A133, so it adds no table privilege; what it
    # adds is one EXECUTE on A142, granted in A142's own chain. Replaced in place by 0021, which
    # requires Microsoft's tenant issuer.
    _pin(
        "oaf.write_sign_in_provider(text,text,text,uuid)",
        SETTINGS_WRITER,
        {APP},
        "v",
        1,
        M01_LOGIN_METHOD_ISSUER,
        replaces=M01_SIGN_IN_PROVIDER,
    ),  # A134
    # Run credentials and broker tokens (oaf-api#290, the thin slice's S2). All five were pinned
    # phase 2; the coordinator's ruling of 2026-11-09 re-pinned exactly these to phase 1 rather
    # than raise CURRENT_PHASE, which would have made bootstrap create every phase-2 role. The
    # grantees are the roles whose processes call them, not the earlier provisional guesses:
    #
    # * APP, not WORKER, for the four M1 operations oaf-api serves. ``oaf-orchestrator`` and
    #   ``oaf-runner`` call those operations, and they reach them through the internal listener
    #   (ADR 0020); the processes that run the SQL are the API and that listener, both of which
    #   connect as the API's login. Neither of those repositories touches this schema.
    # * M09_DEFINER for A13, as pinned, which is A12's owner: nothing in a process calls A13: its
    #   only caller is ever a definer, and a grant to an application role is exactly what
    #   ``test_mint_run_credential_not_executable_by_application_roles`` refuses. Its role moves to
    #   phase 1 with it (above) so bootstrap creates it; it is NOLOGIN, NOBYPASSRLS, and holds
    #   nothing else.
    # A9 replaced in place by M1's landing revision (oaf-api#26): an unbound token answers its row
    # with no run credential hash, so the service refuses it as ``auth.broker_token_unbound``.
    # Replaced again by 0030 (oaf-runner#4): the token's own expiry is one more column, and the
    # result is pinned so a column that could carry anything more is a finding.
    _pin(
        "oaf.resolve_broker_token(text)",
        OWNER,
        {APP},
        "s",
        1,
        M01_BROKER_EXPIRY,
        replaces=M01_RUN_CLAIMS,
        replaces_earlier=(M01_RUN_CREDENTIALS,),
        result=(
            "TABLE(tenant_id uuid, run_id uuid, bound_source text, tenant_state text, "
            f"run_credential_hash text, expires_at {TS})"
        ),
        # 0022 (in v0.7.3) and 0025 returned the same columns less ``expires_at`` (oaf-api#401).
        results_earlier={
            rev: "TABLE(tenant_id uuid, run_id uuid, bound_source text, tenant_state text, "
            "run_credential_hash text)"
            for rev in (M01_RUN_CREDENTIALS, M01_RUN_CLAIMS)
        },
    ),  # A9
    # A13's owner moved to CROSSMINT in 0023: its caller holds no credential, so the run's tenant
    # is read from the run scope by run id, across tenants (oaf-api#298). Replaced in place again
    # by 0025 (oaf-api#26): the claim revokes the run's earlier credentials and broker tokens.
    _pin(
        f"oaf.mint_run_credential(uuid,{TS})",
        CROSSMINT,
        {M09_DEFINER},
        "v",
        1,
        M01_RUN_CLAIMS,
        replaces=M01_CLAIM_CREDENTIAL,
        replaces_earlier=(M01_RUN_CREDENTIALS,),
    ),  # A13
    _pin("oaf.issue_broker_token(text,uuid)", MINTING, {APP}, "v", 1, M01_RUN_CREDENTIALS),
    _pin("oaf.bind_broker_token(uuid,text)", OWNER, {APP}, "v", 1, M01_RUN_CREDENTIALS),
    _pin("oaf.revoke_broker_tokens(uuid)", OWNER, {APP}, "v", 1, M01_RUN_CREDENTIALS),
    # Not in contracts list A, and said so rather than left to be discovered (oaf-api#290). The M1
    # operation ``revoke_run_credential`` is in that slice, ``oaf_app`` holds no privilege on
    # ``oaf.credentials``, and no listed definer revokes a run credential -- so the operation had
    # no database half. Written in the one shape that cannot reach anything but its own caller: no
    # arguments, so it revokes the credential in scope or nothing. The pull request asks the
    # coordinator to add it to list A or rename it.
    _pin("oaf.revoke_current_run_credential()", OWNER, {APP}, "v", 1, M01_RUN_CREDENTIALS),
    # Not in contracts list A either, and said so (oaf-api#50): the thread a ``run`` credential's
    # recorded scope names, for M6's ``thread_messages`` walls, which may not read M1's schema. No
    # argument: the credential in scope or nothing; NULL for anything but a run with a thread.
    _pin("oaf.current_run_thread()", OWNER, {APP}, "s", 1, M01_CURRENT_RUN_THREAD),
    # Not in contracts list A either, and said so (OpenAgenticFramework#627): the user a ``run``
    # credential acts for, for the services outside this repository that resolve a forwarded
    # credential and must name M01's actor (M13 refuses any other, R5). No argument: the
    # credential in scope or nothing; NULL for anything but a run acting for a user.
    _pin("oaf.current_run_on_behalf_of()", OWNER, {APP}, "s", 1, M01_CURRENT_RUN_ON_BEHALF_OF),
    # Not in contracts list A either, and said so (oaf-api#26). A74 extends the lease and "in the
    # same statement" the claim's run credential (M01 section 2, M09 I3); A74's owner holds no
    # privilege on ``oaf.credentials``, so the extension is this M1 definer, which A74's body calls.
    # A12's owner (also A74's) is the one grantee, as for A13. Phase 2: it is what lands M1.
    _pin(f"oaf.renew_run_credential(uuid,{TS})", OWNER, {M09_DEFINER}, "v", 2, M01_RUN_CLAIMS),
    # M1, phase 2 (oaf-api#27): file_link and bound job credentials.
    _pin(
        f"oaf.mint_file_link_credential(uuid,uuid,uuid,uuid,text,{TS})",
        MINTING,
        {LINK_LOOKUP},
        "v",
        2,
        M01_LINK_AND_BOUND_JOB,
        result="TABLE(credential text, credential_id uuid)",
    ),  # A93
    _pin(
        "oaf.mint_bound_job_credential(text,uuid)",
        MINTING,
        {M11_DEFINER, M05_OAUTH},
        "v",
        2,
        M01_FIRING_KEY,
        replaces=M01_LINK_AND_BOUND_JOB,
        # M5's OAuth owner, by M1's 0039 (oaf-api#39).
        granted_later={M05_OAUTH: M01_M05_GRANTS},
    ),  # A95: the firing key in the scope since oaf-api#421
    # VAULT_LINK: A99 and A103 read the link's file from it (oaf-api#28), granted by this chain's
    # M01_VAULT_LINK_GRANT.
    _pin(
        "oaf.current_file_link()",
        OWNER,
        {APP, LINK_AUDIT, VAULT_LINK, M18_OWNER, WORKER},
        "s",
        2,
        M01_LINK_AND_BOUND_JOB,
        # M18_OWNER: A102 and M18's walls read the link from it; WORKER: it reads M18's job
        # tables, whose walls call it (oaf-api#29).
        granted_later={
            VAULT_LINK: M01_VAULT_LINK_GRANT,
            M18_OWNER: M01_M18_OWNER_LINK,
            WORKER: M01_M18_OWNER_LINK,
        },
        result=(
            "TABLE(link_id uuid, file_id uuid, method text, issuer_kind text, "
            "issuer_subject_id uuid)"
        ),
    ),  # A98
    _pin(
        "oaf.revoke_firing_credentials(uuid)",
        MINTING,
        {M11_DEFINER},
        "v",
        2,
        M01_LINK_AND_BOUND_JOB,
    ),  # A105
    # Not in list A, said so rather than left to be discovered (oaf-api#27), each in the shape of
    # oaf.revoke_current_run_credential(): no argument, the credential in scope or nothing.
    # authorize's step 1 reads the bound job's scope (oaf_app holds nothing on oaf.credentials),
    # and the OAuth callback's credential is spent by M1 when the token store completes or the
    # callback ends.
    # M18_OWNER and WORKER (oaf-api#65): M18's files wall reads it, as A102's owner and as the
    # sweep's login read files behind that wall.
    _pin(
        "oaf.current_job_binding()",
        OWNER,
        {APP, M11_DEFINER, M18_OWNER, WORKER},
        "s",
        2,
        M01_LINK_AND_BOUND_JOB,
        granted_later={
            M11_DEFINER: M01_M11_JOB_BINDING,
            M18_OWNER: M01_M18_JOB_BINDING,
            WORKER: M01_M18_JOB_BINDING,
        },
        result="TABLE(source_kind text, scope jsonb, live boolean)",
    ),
    _pin(
        "oaf.revoke_current_bound_job_credential()",
        OWNER,
        {APP},
        "v",
        2,
        M01_LINK_AND_BOUND_JOB,
    ),
    # The scope-setting function's locking read (M01 A95, m3-3). Only
    # oaf.current_credential_kind() calls it, as their shared owner; no grantee.
    _pin("oaf.hold_firing_credential()", OWNER, set(), "v", 2, M01_LINK_AND_BOUND_JOB),
    # Not in list A, said so (oaf-api#172): the contract has register_service_identity and nothing
    # that drops a hash, and ADR 0020 point 3's overlap never ended. The revoker is the writer's
    # twin and executable by the maintenance role alone for the writer's reason; the sweep removes
    # rows whose overlap has passed and is executable by the scheduled-job runner alone, which
    # holds nothing on the table.
    _pin("oaf.revoke_service_identity(text,text)", OWNER, {MAINT}, "v", 2, M01_SERVICE_OVERLAP),
    _pin("oaf.sweep_expired_service_identities()", OWNER, {SWEEPER}, "v", 2, M01_SERVICE_OVERLAP),
    # Approval links (oaf-api#62; R16, P4S-37): A23 and the self-scoped reader authorize's step
    # 1 needs, both the minting role's, which holds M9's EXECUTE on oaf.pending_action_binding
    # (oaf-orchestrator#93). Only M13's in-process handle calls A23; oaf_app is the grantee
    # because M13 runs in the API process.
    # Both replaced in place at 0046 (oaf-api#63, oaf-kernel#231): M9's status word ``open``, and
    # A23 refuses a run that does not hold the action; owner, grantee, configuration, volatility
    # and result unchanged. A database before 0046 owes 0045's bodies.
    _pin(
        f"oaf.mint_approval_link(uuid,uuid,{TS})",
        MINTING,
        {APP},
        "v",
        2,
        M01_APPROVAL_LINK_OWNER,
        replaces=M01_APPROVAL_LINK,
        result="text",
    ),  # A23
    _pin(
        "oaf.current_approval_link()",
        MINTING,
        {APP},
        "s",
        2,
        M01_APPROVAL_LINK_OWNER,
        replaces=M01_APPROVAL_LINK,
        result="TABLE(pending_action_id uuid, pending boolean, membership_id uuid, role text)",
    ),
    _pin("oaf.bind_run_credential(uuid,text)", OWNER, {WORKER}, "v", 6, "m01_identity/phase6"),
    # M2, phase 1 (Task 19): A56-A60, A64-A66, A78 here; A61-A63 and A25-A27 with the deletion
    # transaction (M02_DELETION), A67-A70 and A109 with the support grants (M02_SUPPORT); A29 is
    # phase 5 (below).
    _pin(
        "oaf.claim_grace_end_purge()",
        PURGE,
        {MAINT, FILES_MAINTENANCE},
        "v",
        1,
        M02_HAS_BUYERS,
        replaces=M02_DELETION,
        granted_later={FILES_MAINTENANCE: M02_FILES_MAINTENANCE},
    ),
    _pin(
        "oaf.complete_grace_end_purge(uuid)",
        PURGE,
        {MAINT, FILES_MAINTENANCE},
        "v",
        1,
        M02_HAS_BUYERS,
        replaces=M02_DELETION,
        granted_later={FILES_MAINTENANCE: M02_FILES_MAINTENANCE},
        shipped_bodies={
            M02_HAS_BUYERS: M02_HAS_BUYERS_SHIPPED["oaf.complete_grace_end_purge(uuid)"]
        },
    ),
    _pin("oaf.tenant_purge_claimed(uuid)", PURGE, {MAINT, OWNER}, "s", 1, M02_DELETION),
    # oaf-api#219: how many due purges A25 is passing over because a buyer row still names the
    # tenant as its parent. The purge run reads it and logs it, so the hold is reported rather
    # than silent. The maintenance role alone, as the three above.
    _pin(
        "oaf.count_purges_held_by_buyers()",
        PURGE,
        {MAINT, FILES_MAINTENANCE},
        "s",
        1,
        M02_RESTORE_PARENT,
        granted_later={FILES_MAINTENANCE: M02_FILES_MAINTENANCE},
    ),
    # Phase 5, not phase 1, for two reasons both read from the contract: M02 section 1 calls it
    # "proposed, see Open questions 3", and a phase 1 guard must not require an operation the design
    # has not agreed to build; and its only caller is M14 "at install" (M02 section 3's caller
    # table), which is phase 5. The pin stays so nobody forgets it exists.
    _pin("oaf.record_installation_access(uuid,uuid)", TENANCY, {APP}, "v", 5, "m02_tenancy/phase5"),
    _pin(
        "m02_tenancy.create_personal_tenant(text,text,uuid,text)",
        TENANCY,
        {AUTH, APP},
        "v",
        1,
        M02_FIRST_WORKSPACE_KEY,
        replaces=M02_DEFINERS,
    ),
    # A178, a signed-in person's own workspace (createMyWorkspace): session only, the owner is the
    # subject, the installation's setting asked inside the body; written as a sign-up's workspace.
    _pin(
        "m02_tenancy.create_my_workspace(text,text)",
        TENANCY,
        {APP},
        "v",
        1,
        M02_CREATE_MY_WORKSPACE,
    ),
    _pin("m02_tenancy.create_buyer_tenant(text,text)", TENANCY, {APP}, "v", 1, M02_DEFINERS),
    _pin("m02_tenancy.list_buyer_tenants(text,integer,text)", TENANCY, {APP}, "s", 1, M02_DEFINERS),
    _pin("m02_tenancy.get_buyer_tenant(uuid)", TENANCY, {APP}, "s", 1, M02_DEFINERS),
    _pin(
        "m02_tenancy.set_buyer_suspended(uuid,boolean,text)", TENANCY, {APP}, "v", 1, M02_DEFINERS
    ),
    _pin("m02_tenancy.delete_buyer_tenant(uuid)", TENANCY, {APP}, "v", 1, M02_DELETION),
    _pin(
        "m02_tenancy.delete_current_tenant(text)",
        TENANCY,
        {APP},
        "v",
        1,
        M02_HAS_BUYERS,
        replaces=M02_DELETION_LOCK,
        shipped_bodies={
            M02_HAS_BUYERS: M02_HAS_BUYERS_SHIPPED["m02_tenancy.delete_current_tenant(text)"]
        },
    ),
    _pin(
        "m02_tenancy.restore_current_tenant()",
        TENANCY,
        {APP},
        "v",
        1,
        M02_FIRST_WORKSPACE_KEY,
        replaces=M02_RESTORE_PARENT,
        replaces_earlier=(M02_DELETION,),
    ),
    # A141 (oaf-api#131): the caller's own memberships, never a tenant id.
    _pin(
        "m02_tenancy.my_workspaces(uuid,integer)",
        TENANCY,
        {APP},
        "s",
        1,
        M02_FIRST_WORKSPACE_KEY,
        replaces=M02_MY_WORKSPACES,
    ),
    _pin(
        "m02_tenancy.set_workspace_suspended_as_operator(uuid,boolean,text)",
        TENANCY,
        {APP},
        "v",
        1,
        M02_DEFINERS,
    ),
    _pin(
        "m02_tenancy.set_workspace_publisher_status(uuid,boolean)",
        TENANCY,
        {APP},
        "v",
        1,
        M02_DEFINERS,
    ),
    _pin(
        "m02_tenancy.list_workspaces_for_operator(text,integer,text)",
        TENANCY,
        {APP},
        "s",
        1,
        M02_DEFINERS,
    ),
    # A180: the operator's workspace directory (listWorkspaceDirectory): A66's rows plus each
    # workspace's member count and owner ids, gated the same way.
    _pin(
        "m02_tenancy.operator_workspace_directory(uuid,integer,text,uuid[])",
        TENANCY,
        {APP},
        "s",
        1,
        M02_WORKSPACE_DIRECTORY,
    ),
    _pin(
        "m02_tenancy.request_support_grant(uuid,text[],interval,text)",
        TENANCY,
        {APP},
        "v",
        1,
        M02_SUPPORT,
    ),
    _pin(
        "m02_tenancy.list_requested_support_grants(integer,text)",
        TENANCY,
        {APP},
        "s",
        1,
        M02_SUPPORT,
    ),
    _pin("m02_tenancy.set_support_grant_state(uuid,text)", TENANCY, {APP}, "v", 1, M02_SUPPORT),
    # A109 (R21 measurement 2026-10-31, M02 OQ 4): the live delegation's approved, unexpired
    # support grants, called by SUPPORT_GRANT_CLAUSE. Owned by oaf_owner, as the R21 measurement had
    # it and as the other oaf.current_* helpers are (coordinator ruling on oaf-api#126, 2026-11-04).
    # oaf_app alone until a table carries the clause: that module adds its readers (granted_later).
    _pin("oaf.current_support_grants()", OWNER, {APP}, "s", 1, M02_SUPPORT),
    # A70 as oaf-api#126 wrote it, dropped by oaf-api#138 for the form that records its credential.
    _pin(
        f"m02_tenancy.record_delegation(uuid,uuid,uuid,text[],{TS})",
        TENANCY,
        {APP},
        "v",
        1,
        M02_SUPPORT,
        dropped_by=M02_DELEGATION,
    ),
    # oaf-api#138: A70 tied to its credential (S1, S3), the presented delegation's own actions
    # (S1; owned by oaf_tenancy because the table's FORCE wall binds oaf_owner), the buyer's
    # parent's name (S4), and the buyer of the publisher's own installation or live grant.
    _pin(
        "m02_tenancy.record_delegation(uuid,uuid,uuid,text[],text)",
        TENANCY,
        {APP},
        "v",
        1,
        M02_DELEGATION,
    ),
    _pin("oaf.current_delegation_actions()", TENANCY, {APP}, "s", 1, M02_DELEGATION),
    _pin("m02_tenancy.parent_workspace_name()", TENANCY, {APP}, "s", 1, M02_DELEGATION),
    _pin("m02_tenancy.delegation_buyer(uuid,uuid)", TENANCY, {APP}, "s", 1, M02_DELEGATION),
    # oaf-api#415: the state of a file_link's own workspace, file_link credentials only.
    _pin("oaf.link_tenant_state()", TENANCY, {APP}, "s", 1, M02_LINK_TENANT_STATE),
    # The buyer of one tenancy.buyer.restored event in the caller's own outbox, its own child, for
    # the publisher's event job and nobody else (job credentials only).
    _pin("m02_tenancy.restored_buyer(uuid)", TENANCY, {WORKER}, "s", 1, M02_RESTORED_BUYER),
    # A test snapshot's retention let go at its run's end, for M6's run-end event job under its
    # ``job`` credential, which version_references' wall refuses (the C5 exception ruled on
    # oaf-api#491): deletes only that snapshot's own references in the caller's tenant, once none
    # of its result rows is pending. The purge owner already holds what the body touches.
    _pin(
        "m06_agents.release_test_snapshot_references(uuid)",
        PURGE,
        {WORKER},
        "v",
        2,
        M06_AGENT_TESTS,
    ),
    _pin(
        "m02_tenancy.tenant_lifecycle_event(uuid)",
        "m02_tenancy_outbox_reader",
        {MAINT, M09_DEFINER, M10_DEFINER, M11_DEFINER},
        "s",
        1,
        M02_LIFECYCLE_TYPES,
        granted_later={
            M09_DEFINER: M02_LIFECYCLE_READ_FOR_M09,
            M10_DEFINER: M02_RUNNER_LIFECYCLE,
            M11_DEFINER: M02_TRIGGERS_LIFECYCLE,
        },
        replaces=M02_DEFINERS,
    ),  # A78: the on_tenant_lifecycle owners join in their phase (M9's at m02/0022, M10's at 0023)
    # M18's phase 1 piece (Task 19): tombstones and the purge enqueue (ADR 0006 A3, A6).
    _pin("oaf.enqueue_tenant_purge()", PURGE, {TENANCY}, "v", 1, M18_TOMBSTONES),
    _pin(
        "oaf.enqueue_tenant_purge_for(uuid)",
        PURGE,
        {TENANCY},
        "v",
        1,
        M18_PURGE_FOR_SELF,
        replaces=M18_TOMBSTONES,
    ),  # A43
    _pin(
        "oaf.tenant_id_tombstoned(uuid)", PURGE, {APP, AUTH, TENANCY}, "s", 1, M18_TOMBSTONES
    ),  # A28
    # M3, phase 1 (Tasks 17, 18).
    _pin("oaf.read_installation_secret(uuid)", SECRET_READER, {FILES, NOTIFY}, "s", 1, M03_VAULT),
    _pin("oaf.read_installation_key(integer)", SECRET_READER, {NOTIFY}, "s", 1, M03_VAULT),  # A50
    _pin(
        "oaf.write_installation_secret(text,text,integer,bytea,bytea)",
        OWNER,
        {APP, MAINT},
        "v",
        1,
        M03_VAULT,
    ),  # A36
    _pin(
        "m03_vault.create_tenant_key_for(uuid,bytea,text)",
        VAULT_LIFECYCLE,
        {APP},
        "v",
        1,
        M03_KEY_STREAM,
        replaces=M03_VAULT,
    ),  # A71
    # A72: created by 0001_vault in m03_vault, replaced in oaf by M03_DESTROY_IN_OAF (oaf-api#124),
    # which drops the first one; owed between the two and absent after.
    _pin(
        "m03_vault.destroy_tenant_keys_for(uuid)",
        VAULT_LIFECYCLE,
        {TENANCY},
        "v",
        1,
        M03_VAULT,
        dropped_by=M03_DESTROY_IN_OAF,
    ),
    # Replaced in place by M03_FILE_KEYS (oaf-api#28): the file keys go before the key versions;
    # and again by M03_MINTED (oaf-api#40): the minted-token records go before them too.
    _pin(
        "oaf.destroy_tenant_keys_for(uuid)",
        VAULT_LIFECYCLE,
        {TENANCY},
        "v",
        1,
        M03_MINTED,
        replaces=M03_FILE_KEYS,
        replaces_earlier=(M03_DESTROY_IN_OAF,),
    ),  # A72
    # The installation root (oaf-api#40, P3S-1): its row read and its one row made on first use,
    # both by M3's installation login only. A36's owner, which owns the installation tables; in
    # the authority schema, where that login already has USAGE. Ahead of phase 3 with
    # ``minted_tokens``. Neither returns or takes a tenant.
    _pin(
        "oaf.installation_root_key()",
        OWNER,
        {NOTIFY},
        "s",
        2,
        M03_MINTED,
        result=(
            "TABLE(secret_id uuid, key_version integer, nonce bytea, ciphertext bytea, "
            "master_key_id text, wrapped_dek bytea)"
        ),
    ),
    _pin(
        "oaf.create_installation_root_key(integer,bytea,bytea)",
        OWNER,
        {NOTIFY},
        "v",
        2,
        M03_MINTED,
        result="uuid",
    ),
    _pin(
        "oaf.enqueue_signup_key_job(uuid)",
        MINTING,
        {AUTH, TENANCY},
        "v",
        1,
        M03_SETUP_KEY_WORKER,
        replaces=M03_SIGNUP,
    ),  # A106
    _pin(
        "m03_vault.create_signup_tenant_key(uuid,bytea,text)",
        VAULT_LIFECYCLE,
        {VAULT_SERVICE},
        "v",
        1,
        M03_SETUP_KEY_WORKER,
        replaces=M03_SIGNUP_LOCK,
        replaces_earlier=(M03_SIGNUP,),
    ),  # A107
    _pin(
        "m03_vault.dequeue_tenant_key_job()",
        VAULT_JOB_OWNER,
        {VAULT_SERVICE},
        "v",
        1,
        M03_SIGNUP,
    ),  # A108
    # M3 installation-scope writes (contract M03, *Installation-scope writes*).
    _pin(
        "m03_vault.create_initial_master_key(text,text,bytea,interval,boolean)",
        VAULT_INSTALLATION,
        {APP},
        "v",
        1,
        M03_INSTALLATION,
        dropped_by=M03_KEY_CHECK,
    ),  # A111 before the key check
    _pin(
        "m03_vault.create_initial_master_key(text,text,bytea,interval,boolean,bytea)",
        VAULT_INSTALLATION,
        {APP},
        "v",
        1,
        M03_KEY_CHECK,
    ),  # A111
    _pin(
        "m03_vault.register_master_key(text)",
        VAULT_INSTALLATION,
        {APP, VAULT_SERVICE},
        "v",
        1,
        M03_ROTATION,
        dropped_by=M03_KEY_CHECK,
    ),  # A112 before the key check
    _pin(
        "m03_vault.register_master_key(text,bytea)",
        VAULT_INSTALLATION,
        {APP, VAULT_SERVICE},
        "v",
        1,
        M03_KEY_CHECK,
    ),  # A112
    _pin(
        "m03_vault.activate_master_key(text,interval)",
        VAULT_INSTALLATION,
        {APP, VAULT_SERVICE},
        "v",
        1,
        M03_ROTATION,
    ),  # A113
    _pin(
        "m03_vault.master_rewrap_batch(text,uuid,integer,integer)",
        VAULT_INSTALLATION,
        {VAULT_SERVICE},
        "s",
        1,
        M03_ROTATION,
    ),  # A114
    _pin(
        "m03_vault.rewrap_tenant_key(uuid,integer,text,text,bytea)",
        VAULT_INSTALLATION,
        {VAULT_SERVICE},
        "v",
        1,
        M03_ROTATION,
    ),  # A115
    _pin(
        "m03_vault.rewrap_installation_key(integer,text,text,bytea)",
        VAULT_INSTALLATION,
        {VAULT_SERVICE},
        "v",
        1,
        M03_ROTATION,
    ),  # A116
    _pin(
        "m03_vault.begin_installation_key_rotation(integer,bytea,text)",
        VAULT_INSTALLATION,
        {APP, VAULT_SERVICE},
        "v",
        1,
        M03_ROTATION,
    ),  # A117
    _pin(
        "m03_vault.installation_reencrypt_batch(uuid,integer)",
        VAULT_INSTALLATION,
        {VAULT_SERVICE},
        "s",
        1,
        M03_ROTATION,
    ),  # A118
    _pin(
        "m03_vault.reencrypt_installation_secret(uuid,integer,bytea,integer,bytea,bytea)",
        VAULT_INSTALLATION,
        {VAULT_SERVICE},
        "v",
        1,
        M03_ROTATION,
    ),  # A119
    _pin(
        "m03_vault.confirm_master_key_backup(text)",
        VAULT_INSTALLATION,
        {APP},
        "v",
        1,
        M03_INSTALLATION,
    ),  # A120
    _pin(
        "m03_vault.destroy_retired_master_key(text,interval,interval)",
        VAULT_INSTALLATION,
        {APP},
        "v",
        1,
        M03_INSTALLATION,
    ),  # A121
    _pin(
        "m03_vault.rotation_counts()",
        VAULT_INSTALLATION,
        {APP, VAULT_SERVICE},
        "s",
        1,
        M03_INSTALLATION_VERSION,
        replaces=M03_INSTALLATION,
    ),  # A122
    # M03 OQ 7 writes (oaf-api#137; README list A rows 123 and 124).
    _pin(
        "m03_vault.report_sealed_values(text,jsonb,integer)",
        VAULT_INSTALLATION,
        {APP},
        "v",
        1,
        M03_HOLDERS,
    ),  # A123
    _pin(
        "m03_vault.destroy_retired_installation_key(integer)",
        VAULT_INSTALLATION,
        {APP, VAULT_SERVICE},
        "v",
        1,
        M03_HOLDERS,
    ),  # A124
    # M3 vault reads (contract M03, *Vault reads*; ruled 2026-11-02).
    _pin(
        "m03_vault.master_key_status(text)",
        VAULT_INSTALLATION,
        {APP, VAULT_SERVICE},
        "s",
        1,
        M03_READS,
    ),  # A125
    _pin(
        "m03_vault.master_key_check(text)",
        VAULT_INSTALLATION,
        {VAULT_SERVICE},
        "s",
        1,
        M03_KEY_CHECK,
    ),  # the key check restore compares (list A number pending in the contract)
    _pin(
        "m03_vault.pending_signup_key_count(interval)",
        VAULT_JOB_OWNER,
        {APP, VAULT_SERVICE},
        "s",
        1,
        M03_READS,
    ),  # A126
    # A158-A160 (oaf-api#348): the tenant-key rotation's re-encryption pair and the gated delete
    # of an old version. Owned by oaf_owner, which does not bypass row-level security, so every
    # statement in them is held to the tenant wall like oaf_app's own; each body takes the tenant
    # from oaf.current_tenant(), never an argument, and admits session_user oaf_app alone.
    _pin(
        "m03_vault.tenant_reencrypt_batch(uuid,integer)", OWNER, {APP}, "s", 1, M03_TENANT_ROTATION
    ),  # A158
    _pin(
        "m03_vault.reencrypt_tenant_secret(uuid,integer,bytea,integer,bytea,bytea)",
        OWNER,
        {APP},
        "v",
        1,
        M03_TENANT_ROTATION,
    ),  # A159
    _pin(
        "m03_vault.delete_tenant_key_version(integer)", OWNER, {APP}, "v", 1, M03_TENANT_ROTATION
    ),  # A160
    # A142 (oaf-api#226). Is this handle an installation secret of purpose ``sign_in_provider``,
    # stored under the name ``sign_in_provider_<provider>`` for the provider A134 is writing?
    # Owned by the installation-secret reader, "same owner as oaf.read_installation_secret(uuid)"
    # (contract M03 section 1), and in the authority schema beside it: A134 is in M1's chain and
    # may not name this module's schema. Its body refuses 42501 unless session_user is oaf_app and
    # the credential is the operator's. STABLE: it reads one row and writes none. EXECUTE to A134's
    # owner alone -- oaf_app reaches the answer only through A134.
    _pin(
        "oaf.is_sign_in_provider_secret(uuid,text)",
        SECRET_READER,
        {SETTINGS_WRITER},
        "s",
        1,
        M03_SIGN_IN_CHECK,
    ),  # A142
    # M3, phase 2. A91 (oaf-api#429): VOLATILE, because the read writes its own access record
    # (``0022_webhook_signing``'s docstring has the ruling).
    _pin(
        "m03_vault.read_webhook_signing_secret(uuid,uuid,uuid)",
        VAULT_WEBHOOK,
        {APP},
        "v",
        2,
        M03_WEBHOOK_SIGNING,
        result=(
            "TABLE(tenant_id uuid, key_version integer, nonce bytea, ciphertext bytea, "
            "master_key_id text, wrapped_dek bytea)"
        ),
    ),  # A91
    # A99 and A103 (oaf-api#28). A103 takes the wrapped key M3 made (the key version, nonce and
    # wrapped key); the file is still the credential's, never an argument.
    _pin(
        "m03_vault.file_key_for_link()",
        VAULT_LINK,
        {APP},
        "s",
        2,
        M03_FILE_KEYS,
        result=(
            "TABLE(file_id uuid, key_version integer, nonce bytea, wrapped_key bytea, "
            "master_key_id text, wrapped_dek bytea)"
        ),
    ),  # A99
    _pin(
        "m03_vault.create_file_key_for_link(integer,bytea,bytea)",
        VAULT_LINK,
        {APP},
        "v",
        2,
        M03_FILE_KEYS,
    ),  # A103
    # A168 (oaf-api#405): a PUT link's read of the tenant's current key (count 0, FOR SHARE on
    # the key state) and its encryption count (a block, in a transaction of its own), so neither
    # key table admits a link directly. Same owner as A99 and A103.
    _pin(
        "m03_vault.current_key_for_link(integer)",
        VAULT_LINK,
        {APP},
        "v",
        2,
        M03_LINK_KEY_DEFINER,
        result=(
            "TABLE(key_version integer, master_key_id text, wrapped_dek bytea, encryptions bigint)"
        ),
    ),  # A168
    # M4, M13, M17, phase 1.
    _pin("oaf.provider_error_rates()", FLEET, {APP}, "s", 1, M04_PROVIDERS),  # A31
    _pin(
        "m13_observability.list_installation_audit(integer,text)",
        OWNER,
        {APP},
        "s",
        1,
        M13_AUDIT,
    ),  # A73
    # A32. ``oaf_setup_writer`` joins its grantees from m17_setup/0003: A132 consumes the recovery
    # link itself rather than leaving it to the route (ruled 2026-11-03, security check), and
    # inside that body ``session_user`` is still ``oaf_app``, which is what this one checks.
    _pin(
        "oaf.consume_setup_token(text,text)",
        OWNER,
        {APP, SETUP_WRITER},
        "v",
        1,
        M17_SETUP,
        granted_later={SETUP_WRITER: M17_TOKEN_PURPOSE},
    ),  # A32
    # A33: oaf_app asks it directly, and two definer owners ask it from inside their own bodies --
    # TENANCY when it creates the first admin's tenant under the setup link, VAULT_INSTALLATION
    # when A111 creates the first master key (M3's installation-writes migration leaves that grant
    # to this one, which is where the function is created).
    _pin(
        "oaf.check_setup_token(text)",
        OWNER,
        {APP, TENANCY, VAULT_INSTALLATION},
        "s",
        1,
        M17_SETUP,
    ),  # A33
    # A135: A33's overload that checks the purpose as well (contract M17 section 2c, M01 section
    # 2; oaf-api#242). Owned by OWNER, as A33 is -- it reads ``m17_setup.setup_state``, which that
    # role owns -- and created in M17's chain, because the data-access lint refuses another
    # module's schema in another module's file. Two grantees: oaf_app asks it before it opens the
    # first-run transaction, and SETUP_WRITER asks it from inside A131.
    _pin(
        "oaf.check_setup_token(text,text)",
        OWNER,
        {APP, SETUP_WRITER},
        "s",
        1,
        M17_TOKEN_PURPOSE,
    ),  # A135
    # Replaced in place by 0005 (oaf-api#33): step 6 is recordable in its turn and the finish needs
    # it. Owner, grantee, configuration and volatility are 0001's, unchanged.
    _pin(
        "oaf.record_setup_step(text,integer,text)",
        OWNER,
        {APP},
        "v",
        1,
        M17_RUNNER_CHECK,
        replaces=M17_SETUP,
    ),  # A34
    # Step 6's own writer (oaf-api#33): the latest runner check sets step 6 done or back to
    # pending until the finish, and an older-started result never overwrites a newer one.
    # Unnumbered, as the first-boot writer is: M17 open question 1 leaves its A-numbers to the
    # consolidation. Operator credential only, checked inside the body.
    _pin(
        f"oaf.record_runner_check(boolean,{TS})",
        OWNER,
        {APP},
        "v",
        1,
        M17_RUNNER_CHECK,
    ),
    _pin("oaf.write_install_settings(text,text[],text)", OWNER, {APP}, "v", 1, M17_SETUP),  # A35
    _pin("oaf.read_public_origins()", OWNER, {APP, AUTH}, "s", 1, M17_SETUP),  # A51
    _pin("oaf.read_setup_status()", OWNER, {APP}, "s", 1, M17_SETUP),  # A52
    _pin("oaf.read_install_checks()", OWNER, {APP}, "s", 1, M17_SETUP),  # A53
    _pin("oaf.list_maintenance_records(text,integer,text)", OWNER, {APP}, "s", 1, M17_SETUP),  # A54
    _pin("oaf.get_maintenance_record(uuid)", OWNER, {APP}, "s", 1, M17_SETUP),  # A55
    # The first-boot writer's one write (oaf-api#133). **Unnumbered on purpose**: M17's contract
    # open question 1 defers "the exact set, owners and grants" of this module's definers to the
    # Task 12 consolidation, so the A-number is allocated there rather than invented here. The
    # glue follow-up that carries the login change asks for it.
    #
    # It mints a **first_run** token and only while ``setup_state.completed_at IS NULL``, which is
    # the whole security property of the role that executes it: after the finish this function
    # changes nothing, so the password on the secrets volume stops being able to do anything. The
    # gate is here, in SQL, and not in the command -- a check in a client is not a gate on a
    # credential that sits on a volume.
    # Replaced by 0004 to record setup step 1 when setup is open (and never move a stamp already
    # there); owner, grantee, configuration and volatility are 0002's, unchanged.
    _pin(
        "oaf.create_first_run_setup_token(text)",
        OWNER,
        {FIRSTBOOT},
        "v",
        1,
        M17_FIRST_BOOT_STEP_ONE,
        replaces=M17_FIRST_BOOT,
    ),
    # The gate on the other half of first boot. M1's ``register_service_identity`` is **ungated**
    # by design -- an operator rotates a token with it at any time -- so granting it to a login
    # whose password lives on the install's secrets volume would have left that password able to
    # register a hash of the holder's choosing on a **finished** install and authenticate to the
    # internal listener as that service, with the legitimate token still working beside it. A
    # review round found that; this wrapper is the fix, and M1's own grantees are unchanged.
    # Replaced in place by 0006 (oaf-api#439): on a finished install it answers ``pending_upgrade``
    # for a service with no live identity at all, so first boot can let the install start while
    # ``upgrade`` registers it. It still writes nothing after the finish; owner, grantee,
    # configuration and volatility are 0002's, unchanged.
    _pin(
        "oaf.first_boot_register_service(text,text)",
        OWNER,
        {FIRSTBOOT},
        "v",
        1,
        M17_UPGRADE_TOKENS,
        replaces=M17_FIRST_BOOT,
    ),
    # ``oaf-admin upgrade``'s registration of a token the new release adds (oaf-api#439). Registers
    # only for a service with no live identity, under M1's table lock, and never rotates one that
    # exists. The maintenance role alone, which already holds M1's ungated writer, so this narrows
    # what that role does on upgrade and widens nothing. Unnumbered, as the first-boot writer is.
    _pin("oaf.upgrade_register_service(text,text)", OWNER, {MAINT}, "v", 1, M17_UPGRADE_TOKENS),
    # M9 (written and migrated by M9's repository; oaf-orchestrator#22 ships 0001 and 0002).
    # The four claim, lease and reaper definers are in 0002 and are phase 1 now: they are present
    # in a database this release migrates, and the guard refuses a definer of a later phase. The
    # rest are not written yet and stay at phase 2 under the unshipped placeholder.
    # A12 and A21 return what oaf-orchestrator's 0002 declares (read from that revision's text,
    # oaf-api#25): ids, the fencing generation, the lease and the run credential A12 mints -- never
    # the claimed run's tenant data, its input or its output.
    # Both replaced in place by 0003b (oaf-orchestrator#1): owner, grantee, configuration and
    # volatility are 0002's, unchanged; a database migrated before 0003b owes 0002's bodies.
    # A12 replaced in place again by 0003m (oaf-orchestrator#67) to apply the per-tenant run cap;
    # owner, grantee, configuration, volatility and result unchanged. A database before 0003m owes
    # 0003b's body, and one before 0003b owes 0002's.
    _pin(
        "oaf.claim_run()",
        M09_DEFINER,
        {WORKER},
        "v",
        1,
        M09_RUN_CAPS_AT_CLAIM,
        replaces=M09_LEASE_BOUND_CREDENTIALS,
        replaces_earlier=(M09_ENGINE_DEFINERS,),
        result=(
            f"TABLE(run_id uuid, tenant_id uuid, fencing bigint, attempt integer, "
            f"lease_expires_at {TS}, run_token text, run_token_hash text)"
        ),
    ),  # A12
    # A15, phase 1 at 0003d (oaf-orchestrator#3): applies passed pending-action deadlines once
    # each, for active tenants only (``oaf.tenant_links``' two columns, M2's 0022), and answers a
    # count. Replaced in place at 0003e (oaf-orchestrator#2) to settle child waits as well: a
    # child that ended resolves its parent's wait, and a parent that ended ends its awaited
    # children. Still active tenants only, still the worker's login alone. Replaced in place
    # again at 0003s (oaf-orchestrator#10) to wake each due ``timer`` wait of a workflow run once,
    # and at 0003w (oaf-orchestrator#10) so that a child wait a workflow frontier wrote resumes
    # its parent at once; owner, grantee, configuration, volatility and result unchanged. And
    # at 0004f (OpenAgenticFramework#55): a ``host_access`` card past its deadline is rejected and
    # its host recorded in ``runs.denied_hosts``, and it never moves its run. A database before
    # 0004f owes 0003w's body, one before 0003w owes 0003s's, one before 0003s owes 0003e's, and
    # one before 0003e owes 0003d's.
    _pin(
        "oaf.enqueue_due_waits()",
        M09_DEFINER,
        {WORKER},
        "v",
        1,
        M09_WEB_ACCESS,
        replaces=M09_CHILDREN_EVENTS,
        replaces_earlier=(M09_PENDING_ACTIONS, M09_LEDGER_CHILD_WAITS, M09_TIMER_WAITS),
        result="integer",
    ),  # A15
    # oaf-orchestrator#93 (0003t): one pending action's tenant, its own status word, whether its
    # deadline is still live and the creating person, by the action id alone and never a tenant
    # argument; M1 compares the tenant with its caller's. The minting role's alone, the shape of
    # M11's ``oaf.firing_binding``; an id two tenants share is refused. Any other shape fails
    # closed. Dropped and created again at 0003x (oaf-kernel#231) to answer ``run_id``, the run
    # the action holds; owner, grantee, configuration and volatility unchanged. A database before
    # 0003x owes 0003t's body and result.
    _pin(
        "oaf.pending_action_binding(uuid)",
        M09_DEFINER,
        {MINTING},
        "s",
        2,
        M09_PENDING_ACTION_RUN_ID,
        replaces=M09_PENDING_ACTION_BINDING,
        result=(
            "TABLE(tenant_id uuid, status text, live boolean, created_by_subject uuid, run_id uuid)"
        ),
        results_earlier={
            M09_PENDING_ACTION_BINDING: (
                "TABLE(tenant_id uuid, status text, live boolean, created_by_subject uuid)"
            ),
        },
    ),
    # Granted to the listener login as well as the worker's: oaf-runner calls it through the
    # internal listener (ADR 0020), which runs as oaf_app. A boolean about one run: any run for a
    # caller with no tenant credential (the listener), and since 0004i (oaf-orchestrator#30) only
    # its own tenant's for a caller with one.
    # Replaced in place at 0003n (oaf-orchestrator#7) to call a ``waiting`` run's claim current
    # while its lease is live (a wait that kept its box), the lease read on ``clock_timestamp()``
    # rather than ``now()``; owner, grantees and volatility unchanged.
    # A database before 0003n owes 0002's body, and one before 0004i owes 0003n's.
    _pin(
        "oaf.claim_is_current(uuid,bigint)",
        M09_DEFINER,
        {APP, WORKER},
        "s",
        1,
        M09_CLAIM_TENANT,
        replaces=M09_LONG_LIVED,
        replaces_earlier=(M09_ENGINE_DEFINERS,),
    ),  # A20
    # A21, phase 1 at 0002. Replaced in place at 0003j (oaf-orchestrator#54) to refuse every
    # session user but the run worker's, which 0003j grants it, and to sweep one worker at a time;
    # ``oaf_maint`` keeps 0002's grant (0003j ruling 1).
    _pin(
        "oaf.claim_expired_runs()",
        M09_DEFINER,
        {MAINT, WORKER},
        "v",
        1,
        M09_REAPER_ON_WORKER,
        replaces=M09_ENGINE_DEFINERS,
        granted_later={WORKER: M09_REAPER_ON_WORKER},
        result="TABLE(run_id uuid, tenant_id uuid, fencing bigint, box_id text, outcome text)",
    ),  # A21
    # A30: counts only. Phase 1 at 0003c, owned by the fleet owner, which reads ``runs``'s
    # ``status`` and ``queued_at`` columns and nothing else there. The run worker's login gains it
    # at 0004b (oaf-orchestrator#147).
    _pin(
        "oaf.queue_depth()",
        FLEET,
        {APP, WORKER},
        "s",
        1,
        M09_LIFECYCLE_PURGE_QUEUE,
        granted_later={WORKER: M09_QUEUE_DEPTH_FOR_WORKER},
    ),
    # Digests only, installation-wide, for M05's ``collect_release_generations`` through M9's
    # ``generations_in_use`` (OpenAgenticFramework#35), served by the internal listener's login.
    _pin(
        "oaf.generations_in_use()",
        FLEET,
        {APP},
        "s",
        1,
        M09_RUN_RELEASE_GENERATION,
    ),
    # Replaced in place again at 0003n (oaf-orchestrator#7) to renew a ``waiting`` run's lease
    # while its claim holds it; owner, grantee and volatility unchanged. A database before 0003n
    # owes 0003b's body, and one before 0003b owes 0002's.
    _pin(
        "oaf.renew_run_lease(uuid,bigint)",
        M09_DEFINER,
        {WORKER},
        "v",
        1,
        M09_LONG_LIVED,
        replaces=M09_LEASE_BOUND_CREDENTIALS,
        replaces_earlier=(M09_ENGINE_DEFINERS,),
    ),  # A74
    # A85, phase 1 at 0003c (oaf-orchestrator#1 part 3): marks a suspended or deleted tenant's
    # runs, taking the tenant from M2's row through A78, as installation maintenance. Replaced in
    # place at 0003f (oaf-orchestrator#44) to refuse every session user but the consumer's own
    # login, which 0003f grants it; ``oaf_maint`` keeps 0003c's grant (oaf-api#406 ruling 2).
    _pin(
        "m09_orchestrator.on_tenant_lifecycle(uuid)",
        M09_DEFINER,
        {MAINT, ORCHESTRATOR_CONSUMERS},
        "v",
        1,
        M09_CONSUMERS_LOGIN,
        replaces=M09_LIFECYCLE_PURGE_QUEUE,
        granted_later={ORCHESTRATOR_CONSUMERS: M09_CONSUMERS_LOGIN},
    ),  # A85
    _pin(
        "m09_orchestrator.run_committed(uuid)",
        M09_RUN_CHECK,
        {M11_DEFINER},
        "s",
        2,
        M09_TRIGGERED_STARTS,
    ),  # A101
    # oaf-orchestrator#51 (0003i): the worker's alone, refused to every other login by its body.
    # Its result is pinned because oaf-api holds no M9 SQL: an id, a type, the cursor and the
    # workflow id of a failed workflow run, never a payload. Dropped and created again at 0003u
    # (oaf-orchestrator#87) to name a lifecycle event's run and the run's kind, read from the same
    # tenant's run row; owner, grantee, configuration and volatility unchanged, still never a
    # payload. A database before 0003u owes 0003i's body and result.
    _pin(
        "m09_orchestrator.read_run_events(bigint,integer)",
        RUN_EVENTS_READER,
        {WORKER},
        "s",
        2,
        M09_RUN_EVENTS_RUN_ID,
        replaces=M09_RUN_EVENTS_READER,
        result=(
            "TABLE(xact bigint, event_id uuid, event_type text, subject_id text, run_id uuid, "
            "run_kind text)"
        ),
        results_earlier={
            M09_RUN_EVENTS_READER: (
                "TABLE(xact bigint, event_id uuid, event_type text, subject_id text)"
            ),
        },
    ),  # A76 (run events)
    # M10.
    # A143 and A144 (M10 sections 1 and 2; RA1, RA2; ruled 2026-11-03 security check). Created by
    # oaf-runner#18 in its own chain; pinned here because oaf-api owns the guard for m10_runner.
    # Owner oaf_egress_writer, executable by oaf_worker alone — the runner's login, which opens the
    # scoped transaction under the operator credential the api forwards (ADR 0020); each body
    # checks session_user and oaf.current_credential_is_operator() before anything else.
    #
    # Their bodies are anchored by a **digest** in the published chain, not by migration text:
    # oaf-api ships none of an external module's SQL (oaf-api#192). Until oaf-runner writes these
    # two the chain carries no digest for them, and ``unanchored_pins`` reports that rather than
    # letting a green run imply the bodies were compared.
    # A143 is replaced in place at 0006 (oaf-runner#83) to take route kind ``chat_delivery``; a
    # database before 0006 owes 0002's body.
    _pin(
        "m10_runner.replace_egress_allowlist(jsonb)",
        EGRESS_WRITER,
        {WORKER},
        "v",
        1,
        M10_CHAT_DELIVERY,
        replaces=M10_EGRESS_WRITER,
    ),  # A143
    _pin(
        "m10_runner.egress_allowlist_entries()",
        EGRESS_WRITER,
        {WORKER},
        "s",
        1,
        M10_EGRESS_WRITER,
    ),  # A144
    # A86-A88 (oaf-runner#3, M10_BOXES): installation maintenance only. A87 returns the
    # contract's sweeper row and nothing else: no tenant, no run, no address. All four replaced in
    # place at 0004 (oaf-runner#56) to refuse every session user but the runner's maintenance
    # login, which 0004 grants them; ``oaf_maint`` keeps 0003's grants (oaf-api#406 ruling 2).
    *(
        _pin(
            signature,
            M10_DEFINER,
            {MAINT, RUNNER_MAINTENANCE},
            "v",
            2,
            M10_MAINTENANCE_LOGIN,
            replaces=M10_BOXES,
            granted_later={RUNNER_MAINTENANCE: M10_MAINTENANCE_LOGIN},
            result=result,
        )
        for signature, result in (
            ("m10_runner.on_tenant_lifecycle(uuid)", None),  # A86
            (
                "m10_runner.claim_box_sweep(integer)",
                "TABLE(box_id uuid, backend_ref text, reason text)",
            ),  # A87
            # The sweeper's live-row check (oaf-runner#3 review): leases rows still creating or
            # running so one whose container the daemon no longer holds is completed by A88. Ids
            # and references only.
            ("m10_runner.claim_box_check(integer)", "TABLE(box_id uuid, backend_ref text)"),
        )
    ),
    # A88 is replaced once more, at 0007 (oaf-runner#31); a database before 0007 owes 0004's body.
    _pin(
        "m10_runner.complete_box_sweep(uuid)",
        M10_DEFINER,
        {MAINT, RUNNER_MAINTENANCE},
        "v",
        2,
        M10_SWEEP_NEEDS_CLAIM,
        replaces=M10_MAINTENANCE_LOGIN,
        replaces_earlier=(M10_BOXES,),
        granted_later={RUNNER_MAINTENANCE: M10_MAINTENANCE_LOGIN},
    ),  # A88
    _pin(
        "oaf.consume_runner_registration(text)",
        M10_DEFINER,
        {WORKER},
        "v",
        6,
        "m10_runner/phase6",
    ),  # A37
    _pin("oaf.assign_remote_job(uuid)", M10_DEFINER, {WORKER}, "v", 6, "m10_runner/phase6"),
    # M11 (written and migrated by M11's repository).
    # A16 (oaf-triggers#3): every due watcher across tenants, keyed on the watcher rows; it answers
    # a count only, never a tenant, a trigger or a URL.
    _pin(
        "oaf.enqueue_watcher_polls()",
        M11_DEFINER,
        {TRIGGERS_WORKER},
        "v",
        2,
        M11_CONNECTOR_WATCHERS,
        # 0012 drops and creates it again, so the body this pin's digest compares against is that
        # revision's (oaf-triggers#7). Its result is unchanged, so there is no ``results_earlier``.
        replaces=M11_WATCHERS,
        result="TABLE(enqueued integer)",
        # No ``granted_later`` or ``revoked_later``: 0006 granted it to ``oaf_worker``, 0007 moved
        # it to the trigger service's firing login (oaf-triggers#24), and **0012 is later than
        # both**. The drop takes every grant with it and 0012 grants exactly one, so at this
        # revision the grantee list is the whole truth rather than a state owed from a later one.
    ),
    # oaf-triggers#3: one watcher item's firing, under the poll job's credential, on a watcher
    # trigger of that credential's own tenant only; it answers no tenant.
    _pin(
        "m11_triggers.record_watcher_firing(uuid,text,jsonb)",
        M11_DEFINER,
        {TRIGGERS_WORKER},
        "v",
        2,
        M11_WATCHERS,
        result=(
            "TABLE(status text, run_id uuid, max_running integer, max_starts_per_minute integer)"
        ),
        granted_later={TRIGGERS_WORKER: M11_TRIGGERS_LOGINS},
        revoked_later={WORKER: M11_TRIGGERS_LOGINS},
    ),
    # A79 (oaf-triggers#1): the live endpoint a token names, and never its tenant or trigger, so
    # the handler learns nothing about the tenant from a URL. Any other shape fails closed.
    _pin(
        "oaf.resolve_webhook_endpoint(text)",
        M11_DEFINER,
        {WORKER},
        "s",
        2,
        M11_DEFINERS,
        result=(
            "TABLE(endpoint_id uuid, auth_mode text, header_key_hash text, secret_id text, "
            "response_mode text, timeout_s integer)"
        ),
    ),
    # A80 (oaf-triggers#1): the decision, the firing, its pre-allocated run, the trigger and its
    # max_running for M9's start, the bound credential, and a wait in seconds. No tenant id.
    _pin(
        "oaf.enqueue_webhook_firing(uuid,text,jsonb)",
        M11_DEFINER,
        {WORKER},
        "v",
        2,
        M11_DEFINERS,
        result=(
            "TABLE(status text, firing_id uuid, run_id uuid, trigger_id uuid, credential text, "
            "max_running integer, retry_after_s integer)"
        ),
    ),  # A80
    # A81 (oaf-triggers#2): every due schedule across tenants, keyed on the schedule rows; it
    # answers counts only, never a tenant, a trigger or a key.
    _pin(
        "oaf.enqueue_due_schedules()",
        M11_DEFINER,
        {TRIGGERS_WORKER},
        "v",
        2,
        M11_SCHEDULE_BATCH,
        # 0014 drops and creates it again (oaf-triggers#13), so the body this pin's digest
        # compares against is that revision's. Its result is unchanged, so there is no
        # ``results_earlier``.
        replaces=M11_SCHEDULES,
        result="TABLE(fired integer, missed integer, limited integer)",
        # No ``granted_later`` or ``revoked_later``: 0005 granted it to ``oaf_worker``, 0007
        # moved it to the trigger service's firing login (oaf-triggers#24), and **0014 is later
        # than both**. The drop takes every grant with it and 0014 grants exactly one, as 0012
        # did for A16.
    ),
    # A100 returns "only committed / not committed and the run id" (list A; M11 *Triggered
    # starts*), so its result is pinned: never a tenant id, never the firing's input. The column
    # names were provisional and oaf-triggers#1 confirms them; the guard fails closed on any other
    # shape (oaf-api#25, ``nc-firing-outcome-tenant-return``).
    _pin(
        "oaf.firing_outcome(uuid)",
        M11_DEFINER,
        {WORKER},
        "v",
        2,
        M11_DEFINERS,
        result="TABLE(committed boolean, run_id uuid)",
    ),  # A100
    _pin(
        "oaf.firing_binding(uuid)",
        M11_DEFINER,
        {MINTING, WORKER},
        "s",
        2,
        M11_SCHEDULES,
        replaces=M11_DEFINERS,
        # The handler's read of its firing's tenant (M11_HANDLER_TENANT): it mints nothing
        # through it, and it is keyed on the firing's random id, like A100 granted to the same
        # login.
        granted_later={WORKER: M11_HANDLER_TENANT},
        # What A95 reads (oaf-api#27): the firing's tenant and trigger, and whether the row was
        # inserted or reopened in the current transaction; since oaf-triggers#2 also its key as
        # M9 sees it (oaf-api#421). Any other shape fails closed. In ``oaf``, not
        # ``m11_triggers``, because A95 names it and ADR 0010's lint lets M1 name only its own
        # schema and ``oaf`` (ruling on oaf-api#27; the shape of A100).
        result=(
            "TABLE(tenant_id uuid, trigger_id uuid, this_transaction boolean, firing_key text)"
        ),
        results_earlier={
            M11_DEFINERS: "TABLE(tenant_id uuid, trigger_id uuid, this_transaction boolean)"
        },
    ),  # A97
    _pin(
        "m11_triggers.on_tenant_lifecycle(uuid)",
        M11_DEFINER,
        {MAINT, TRIGGERS_MAINTENANCE},
        "v",
        2,
        M11_TRIGGERS_LOGINS,
        replaces=M11_SCHEDULES,
        granted_later={TRIGGERS_MAINTENANCE: M11_TRIGGERS_LOGINS},
        result="integer",
    ),  # A89 (oaf-triggers#2): installation maintenance, the tenant from M2's row; replaced in
    # place at 0007 (oaf-triggers#24) to refuse every session user but the trigger service's
    # maintenance login, which 0007 grants it; ``oaf_maint`` keeps 0005's grant (oaf-api#406
    # ruling 2).
    # Phase 2 since oaf-api#25: the trigger test button is in the phase 2 plan's M11 section 1 and
    # in Task 0i's definer list (A14 with A16 under M11's function owner).
    # Confirmed by oaf-triggers#1: the firing, its pre-allocated run and its bound credential.
    _pin(
        "oaf.enqueue_trigger_run(uuid,text)",
        M11_DEFINER,
        {APP},
        "v",
        2,
        M11_RUN_NOW_STOPPED,
        # 0013 drops and creates it again (OpenAgenticFramework#656), so the digest compares
        # against that revision's body. Its result is unchanged, so there is no ``results_earlier``.
        replaces=M11_DEFINERS,
        result="TABLE(firing_id uuid, run_id uuid, credential text)",
    ),  # A14
    # oaf-kernel#216 (oaf-triggers 0009): the pin of the trigger the calling job credential is
    # bound to, from M1's binding and never an argument, in the caller's tenant only; the four pin
    # columns and never a tenant. Dropped and created again at 0010 (oaf-orchestrator#104) to
    # answer the row's ``source_node_id`` too, the node M9 starts a workflow run at; owner,
    # grantee, configuration and volatility unchanged, still never a tenant. A database before
    # 0010 owes 0009's body and result. Any other shape fails closed.
    _pin(
        "oaf.bound_trigger_target()",
        M11_DEFINER,
        {APP},
        "v",
        2,
        M11_BOUND_SOURCE_NODE,
        replaces=M11_BOUND_TARGET,
        result=(
            "TABLE(trigger_id uuid, target_kind text, target_id text, target_version integer, "
            "source_node_id text)"
        ),
        results_earlier={
            M11_BOUND_TARGET: (
                "TABLE(trigger_id uuid, target_kind text, target_id text, target_version integer)"
            ),
        },
    ),
    # A17 (oaf-triggers#6, 0011): the SMTP listener's DATA step, with no credential, keyed on the
    # address row its local part finds; it takes the envelope sender, the firing key and the
    # message beside the local part (the contract's ``(text)``: the listener has no other way to
    # hand the message to the job, and A169 needs the key). It answers one word, never a tenant.
    _pin(
        "oaf.enqueue_email_intake(text,text,text,bytea)",
        M11_DEFINER,
        {TRIGGERS_WORKER},
        "v",
        2,
        M11_INBOUND_EMAIL,
        result="text",
    ),
    # oaf-triggers#6 (0011): the listener's RCPT step, with no credential: one word (``off``,
    # ``unknown``, ``sender_not_allowed`` or ``accept``), never a tenant or a trigger.
    _pin(
        "oaf.resolve_email_address(text,text)",
        M11_DEFINER,
        {TRIGGERS_WORKER},
        "s",
        2,
        M11_INBOUND_EMAIL,
        result="text",
    ),
    # M18 (phase 2).
    # ADR 0006 A3, written by oaf-api#30.
    _pin("oaf.enqueue_sweep_jobs()", MINTING, {WORKER}, "v", 2, M18_RETENTION, result="integer"),
    _pin(
        "oaf.claim_tenant_purge()",
        PURGE,
        {MAINT, FILES_MAINTENANCE},
        "v",
        2,
        M18_RETENTION,
        result="uuid",
        granted_later={FILES_MAINTENANCE: M18_FILES_MAINTENANCE},
    ),
    _pin(
        "oaf.complete_tenant_purge(uuid)",
        PURGE,
        {MAINT, FILES_MAINTENANCE},
        "v",
        2,
        M18_RETENTION,
        result="void",
        granted_later={FILES_MAINTENANCE: M18_FILES_MAINTENANCE},
    ),
    # Not in list A by name, said so rather than left to be discovered (oaf-api#30): section 2's
    # purge_health counts, and the stalled-purge installation event, under the purge owner that
    # alone reads the tombstones. Counts only; its callers are the maintenance login and, since
    # oaf-api#36, the API's login for M13's platform health (M18 section 2's second caller).
    _pin(
        "m18_files.purge_health()",
        PURGE,
        {MAINT, FILES_MAINTENANCE, APP},
        "v",
        2,
        M18_RETENTION,
        result="TABLE(stalled bigint, failed_attempts bigint)",
        granted_later={FILES_MAINTENANCE: M18_FILES_MAINTENANCE, APP: M18_HEALTH_FOR_API},
    ),
    _pin(
        "oaf.redeem_file_link(uuid,text)",
        LINK_LOOKUP,
        {APP},
        "v",
        2,
        M18_FILES,
        result=(
            "TABLE(credential text, file_id uuid, method text, max_size bigint, "
            "created_at timestamp with time zone)"
        ),
    ),  # A84
    _pin(
        "oaf.complete_link_upload(uuid,bigint,text)",
        M18_OWNER,
        {APP},
        "v",
        2,
        M18_FILES,
        result="void",
    ),  # A102
    _pin(
        "m13_observability.record_link_audit(text)",
        LINK_AUDIT,
        {M18_OWNER},
        "v",
        2,
        M13_LINK_AUDIT,
        result="void",
    ),  # A104
    # Not in list A, said so rather than left to be discovered (oaf-api#29): A104's entry point in
    # the authority schema, because A102 is written in M18's chain and the data-access lint refuses
    # the name of M13's schema there. Same owner and same one caller as A104, and a body that is
    # the call to A104 and nothing else; ``m13_observability/0004_link_audit`` has the ruling.
    _pin("oaf.record_link_audit(text)", LINK_AUDIT, {M18_OWNER}, "v", 2, M13_LINK_AUDIT),
    # M5 (phase 3), shipped ahead of it at phase 2 with the module's tables (oaf-api#39).
    # A39: the flow's id, connection, app, PKCE verifier handle, token endpoint, where to go after,
    # and the bound job credential -- never a tenant id (R28).
    # Dropped and created again by m05_tools/0013 (oaf-api#43): its answer gains the flow's
    # per-flow PKCE secret.
    _pin(
        "m05_tools.consume_oauth_flow(text)",
        M05_OAUTH,
        {APP},
        "v",
        2,
        M05_OAUTH_CONNECTIONS,
        replaces=M05_DEFINERS,
        result=(
            "TABLE(flow_id uuid, connection_id uuid, oauth_app_id uuid, pkce_verifier_id uuid, "
            "token_endpoint text, redirect_after text, credential text, pkce_secret bytea)"
        ),
        results_earlier={
            M05_DEFINERS: (
                "TABLE(flow_id uuid, connection_id uuid, oauth_app_id uuid, pkce_verifier_id "
                "uuid, token_endpoint text, redirect_after text, credential text)"
            )
        },
    ),
    _pin(
        "oaf.oauth_flow_binding(uuid)",
        M05_OAUTH,
        {MINTING},
        "s",
        2,
        M05_DEFINERS,
        # What A95 reads (oaf-api#27): the flow's tenant, its two secret handles, and whether it
        # was consumed in the current transaction. In ``oaf`` for the reason A97 is.
        result=(
            "TABLE(tenant_id uuid, client_secret_id uuid, connection_secret_id uuid, "
            "this_transaction boolean)"
        ),
    ),  # A96
    # A19 and A82: owned by M5's refresh owner, which reads the connections with no credential
    # (oaf-api#39); list A names no owner for either, and the minting role cannot see the rows.
    # The API login since oaf-api#554: the internal listener queues an on-use refresh
    # (``request_token_refresh``) and runs it beside the vault, as the refresh loop does.
    _pin(
        "oaf.enqueue_oauth_refresh(uuid)",
        M05_REFRESH,
        {WORKER, APP},
        "v",
        2,
        M05_DEFINERS,
        granted_later={APP: M05_LAST_REFRESH_RUN},
        result="boolean",
    ),
    _pin(
        "oaf.enqueue_due_oauth_refreshes()",
        M05_REFRESH,
        {WORKER, APP},
        "v",
        2,
        M05_DEFINERS,
        granted_later={APP: M05_OAUTH_CONNECTIONS},
        result="integer",
    ),
    # oaf-api#43: what the refresh dequeue binds its credential to -- one connection's token-set
    # handle and its app's client-secret handle. Executable by the minting role alone, as A96 is.
    _pin(
        "oaf.oauth_refresh_binding(uuid,uuid)",
        M05_REFRESH,
        {MINTING},
        "s",
        2,
        M05_OAUTH_CONNECTIONS,
        result="TABLE(connection_secret_id uuid, client_secret_id uuid)",
    ),
    # oaf-api#41: the operator's writes of M5's installation scope. Owned by the tables' owner,
    # executable by the API login, and each body refuses unless A46 says the credential in scope is
    # the installation operator's. Not in list A: these are M5's own operator paths that
    # ``m05_tools/0005_tools`` deferred to this task ("the operator's definers").
    _pin(
        "m05_tools.install_package(text,text,text,text,jsonb,text,text[],text[],jsonb,jsonb,text)",
        OWNER,
        {APP},
        "v",
        2,
        M05_TRUST,
        result="TABLE(package_id uuid, created boolean)",
    ),
    _pin(
        "m05_tools.ensure_trust_root(text,text,boolean,text)",
        OWNER,
        {APP},
        "v",
        2,
        M05_TRUST,
        result="void",
    ),
    _pin(
        "m05_tools.pin_trust_root(text,text,text)", OWNER, {APP}, "v", 2, M05_TRUST, result="void"
    ),
    _pin("m05_tools.unpin_trust_root(text)", OWNER, {APP}, "v", 2, M05_TRUST, result="void"),
    _pin(
        "m05_tools.approve_publisher(text,text,text)",
        OWNER,
        {APP},
        "v",
        2,
        M05_TRUST,
        result="void",
    ),
    _pin(
        "m05_tools.revoke_publisher_approval(text)", OWNER, {APP}, "v", 2, M05_TRUST, result="void"
    ),
    _pin(
        "m05_tools.store_revocation_list(text,text,text)",
        OWNER,
        {APP},
        "v",
        2,
        M05_TRUST,
        result="void",
    ),
    # oaf-api#556: the migrate step's route to a platform package (``oaf/builtin``,
    # ``oaf/assistant``). Owned by the tables' owner -- the migrate login -- and executable by no
    # other role: the API login gains nothing, and the body refuses any other session login too.
    _pin(
        "m05_tools.install_platform_package(text,text,text,text,jsonb,text,text[],text[],jsonb,"
        "jsonb,text)",
        OWNER,
        set(),
        "v",
        2,
        M05_PLATFORM_INSTALL,
        result="TABLE(package_id uuid, created boolean)",
    ),
    # oaf-api#41: M18's operator path to an installation object's row (see its revision).
    _pin(
        "m18_files.record_installation_object(uuid,text,text,bigint,text)",
        OWNER,
        {APP},
        "v",
        2,
        M18_OPERATOR_OBJECTS,
        result="TABLE(object_id uuid, inserted boolean, size bigint)",
    ),
    # M12, M14 (phase 5).
    _pin(
        "oaf.enqueue_webhook_delivery(uuid)", MINTING, {APP}, "v", 5, "m12_outside_doors/phase5"
    ),  # A18
    _pin("oaf.publish_catalogue_entry(uuid)", OWNER, {APP}, "v", 5, "m14_templates/phase5"),  # A83
    _pin(
        "m14_templates.on_tenant_lifecycle(uuid)", OWNER, {MAINT}, "v", 5, "m14_templates/phase5"
    ),  # A90
    # A76, A77: each emitting module's reader and event-job definers. M1's and M2's A76 were
    # recreated by a later revision (oaf-api#185): owed as their first revision defined them until
    # that one has run.
    *(
        pin
        for module, phase in EMITTING_MODULES.items()
        for pin in (
            _outbox_pin(module, phase),
            _pin(
                f"{module}.enqueue_event_job(uuid,text)",
                f"{module}_event_jobs",
                _event_jobs_pin_grants(module)[0],
                "v",
                phase,
                _migration_for(module, phase, "event_jobs"),
                revoked_later=_event_jobs_pin_grants(module)[1],
            ),
        )
    ),
    # The fourteen purge_tenant_rows (list A; maintenance role only).
    *(
        _pin(
            f"{module}.purge_tenant_rows(uuid)",
            PURGE,
            (
                {MAINT, FILES_MAINTENANCE}
                if module in FILES_MAINTENANCE_PURGE_GRANTS
                or module in _PURGE_AHEAD
                or module in _PURGE_WITH_FILES_MAINTENANCE
                else {MAINT}
            ),
            "v",
            1 if module in _PURGE_EARLY else 2 if module in _PURGE_AHEAD else phase,
            _PURGE_EARLY.get(
                module,
                _PURGE_AHEAD.get(
                    module,
                    _PURGE_REPLACED.get(
                        module,
                        _PURGE_WITH_FILES_MAINTENANCE.get(
                            module,
                            _PURGE_LANDED.get(module, _migration_for(module, phase, "purge")),
                        ),
                    ),
                ),
            ),
            replaces=_PURGE_EARLY_REPLACES.get(
                module,
                _PURGE_REPLACED_FROM.get(
                    module,
                    _migration_for(module, phase, "purge") if module in _PURGE_REPLACED else None,
                ),
            ),
            replaces_earlier=_PURGE_EARLY_REPLACES_EARLIER.get(
                module, _PURGE_REPLACED_EARLIER.get(module, ())
            ),
            granted_later=(
                {FILES_MAINTENANCE: FILES_MAINTENANCE_PURGE_GRANTS[module]}
                if module in FILES_MAINTENANCE_PURGE_GRANTS
                else None
            ),
        )
        for module, phase in PURGING_MODULES.items()
    ),
)

# rules.md 15, the landing rule (Gaps G7; oaf-api#25). Per module schema, the revision that lands
# the module at each phase. A module is **landed** at phase N once its own version table has
# reached that revision (by ancestry, through its shipped package or its published chain). Before
# that, every phase N pin of the module -- definer or table -- is refused if present and owed if
# absent by nothing; after it, each is owed once the revision it names has run, exactly as phase 1
# pins are. So four repositories can land phase 2 at four different times without a second change
# here, and a module that is half-way through its landing fails rather than passing on the pins it
# happens to have.
#
# Written once, up front, for every module phase 2 touches. Each name is the revision the phase 2
# plan gives the module's landing task, renumbered onto the chain as it stands (m18_files and
# m09_orchestrator already used the plan's first numbers). **A wrong name fails closed**: the module
# then never counts as landed, its phase 2 objects are refused, and the fix is this one line. The
# landing task confirms its own name.
PHASE_HEADS: dict[str, dict[int, str]] = {
    "m01_identity": {2: "0025_run_credentials"},  # oaf-api#26
    "m03_vault": {2: "0017_file_keys"},  # oaf-api#28
    "m13_observability": {2: "0004_link_audit"},  # oaf-api#29 (M13's half of its pair)
    "m18_files": {2: "0003_files"},  # oaf-api#29
    # oaf-orchestrator#48: A101 is M9's first phase 2 object (its owner and its grantee are phase 2
    # roles), so the revision that creates it lands the module at phase 2. ``0004_orchestrator``
    # was the name reserved for that landing and was never written; the module's phase 2 tables
    # (``PHASE2_TABLES``) and its A76/A77 still name the placeholder and stay absent-required.
    "m09_orchestrator": {2: M09_TRIGGERED_STARTS.partition("/")[2]},
    "m10_runner": {2: "0003_boxes"},  # oaf-runner, phase 2 Task 2
    "m11_triggers": {2: "0001_triggers"},  # oaf-triggers, phase 2 Task 6
    # oaf-api#372: M5's and M6's only phase 2 pin is the purge brought ahead of phase 3, so the
    # revision that creates it is the module's phase 2 landing.
    "m05_tools": {2: M05_PURGE.partition("/")[2]},
    "m06_agents": {2: M06_PURGE.partition("/")[2]},
    # oaf-api#52: M15 lands whole, ahead of phase 3, with the revision that creates its tables.
    "m15_assistant": {2: M15_TABLES.partition("/")[2]},
    # oaf-api#57: M8's tables and purge, ahead of phase 4, land in its first revision.
    "m08_workflows": {2: M08_WORKFLOWS.partition("/")[2]},
}

# The revisions that narrow what a role bypassing the wall may read to the columns its bodies name
# (oaf-api#145, oaf-api#146). ``COLUMN_BOUNDED_FROM`` owes each narrow bound from its revision on:
# an install that has not run it yet still holds the wider grant, which is its prior state.
NARROW_BYPASS_READS: dict[str, str] = {
    "m01_identity": "m01_identity/0054_narrow_bypass_reads",
    "m02_tenancy": "m02_tenancy/0034_narrow_bypass_reads",
    "m03_vault": "m03_vault/0027_narrow_bypass_reads",
    "m04_providers": "m04_providers/0009_narrow_bypass_reads",
    "m05_tools": "m05_tools/0030_narrow_bypass_reads",
    "m06_agents": "m06_agents/0023_narrow_bypass_reads",
    "m08_workflows": "m08_workflows/0014_narrow_bypass_reads",
    "m12_outside_doors": "m12_outside_doors/0005_narrow_bypass_reads",
    "m13_observability": "m13_observability/0016_narrow_bypass_reads",
    "m15_assistant": "m15_assistant/0011_narrow_bypass_reads",
    "m18_files": "m18_files/0012_narrow_bypass_reads",
    "oaf": "oaf/0034_narrow_sweep_reads",
    # The other repositories' (OpenAgenticFramework#229). Each runs after this one's migrate step.
    "m09_orchestrator": "m09_orchestrator/0004h_narrow_bypass_reads",
    "m10_runner": "m10_runner/0008_narrow_bypass_reads",
    "m11_triggers": "m11_triggers/0015_narrow_bypass_reads",
}

# What ``oaf_purge`` empties by ``DELETE ... WHERE tenant_id = ...``: ``DELETE``, and ``SELECT`` on
# ``tenant_id``.
_PURGED_BY_TENANT: dict[str, tuple[str, ...]] = {
    "m01_identity": (
        "api_keys",
        "invitations",
        "outbox",
        "resources",
        "run_scopes",
        "shares",
        "team_members",
        "teams",
        "tenant_auth_policy",
    ),
    "m02_tenancy": ("exports",),
    "m03_vault": (
        "file_keys",
        "minted_tokens",
        "minting_closed",
        "outbox",
        "secret_access_log",
        "secrets",
        "tenant_key_state",
        "tenant_keys",
    ),
    "m04_providers": (
        "model_defaults",
        "models",
        "outbox",
        "providers",
        "spend_limit_notices",
        "spend_limits",
        "usage_records",
    ),
    "m05_tools": (
        "api_catalogue_settings",
        "catalogue_import_claims",
        "connections",
        "mcp_servers",
        "mcp_snapshots",
        "oauth_apps",
        "oauth_flows",
        "openapi_imports",
        "openapi_snapshots",
        "outbox",
        "tenant_packages",
        "tenant_tool_versions",
    ),
    "m06_agents": (
        "agent_tests",
        "agent_versions",
        "agents",
        "edit_locks",
        "host_grants",
        "knowledge_chunks",
        "knowledge_set_sources",
        "knowledge_sets",
        "knowledge_sources",
        "notes",
        "outbox",
        "thread_messages",
        "threads",
    ),
    "m08_workflows": (
        "edit_locks",
        "outbox",
        "pinned_samples",
        "version_references",
        "workflow_test_results",
        "workflow_test_snapshots",
        "workflow_tests",
        "workflow_versions",
        "workflows",
    ),
    "m12_outside_doors": ("rate_limit_counters",),
    "m13_observability": (
        "alert_events",
        "alert_rules",
        "alerts",
        "audit_entries",
        "mattermost_settings",
        "notification_channels",
        "notification_deliveries",
        "outbox",
        "verification_sends",
    ),
    "m15_assistant": (
        "changes",
        "conversations",
        "onboarding_profiles",
        "outbox",
        "turns",
        "workspace_settings",
    ),
    "m18_files": (
        "file_links",
        "files",
        "run_file_grants",
    ),
}
# The tables whose condition names another column too: M2's completion deletes a publisher's rows
# in its buyers' tenants, its claim reads the tenant's own row, and M6's
# ``release_test_snapshot_references`` finds a finished test's references.
_PURGE_READS: dict[str, frozenset[str]] = {
    **{
        f"{schema}.{table}": frozenset({"tenant_id"})
        for schema, tables in _PURGED_BY_TENANT.items()
        for table in tables
    },
    "m02_tenancy.tenants": frozenset({"id", "parent_id", "state"}),
    "m02_tenancy.support_grants": frozenset({"tenant_id", "publisher_tenant_id"}),
    "m02_tenancy.delegations": frozenset({"tenant_id", "publisher_tenant_id"}),
    "m02_tenancy.outbox": frozenset({"tenant_id"}),
    "m06_agents.agent_test_snapshots": frozenset({"tenant_id", "id"}),
    "m06_agents.agent_test_results": frozenset({"tenant_id", "snapshot_id", "passed"}),
    "m06_agents.version_references": frozenset({"tenant_id", "referrer_kind", "referrer_id"}),
    "m18_files.outbox": frozenset({"tenant_id"}),
}
# The other repositories' tables. ``email_addresses`` goes by its trigger's cascade, which runs as
# the table's owner, so the purge keeps ``DELETE`` there and reads nothing.
_PURGED_EXTERNAL: dict[str, tuple[str, ...]] = {
    "m09_orchestrator": (
        "oaf_internal_idempotency",
        "operation_ledger",
        "pending_actions",
        "run_cap_overrides",
        "run_events",
        "run_idempotency",
        "run_inputs",
        "run_seq",
        "run_settings",
        "run_threads",
        "runs",
        "steps",
        "waits",
        "web_access_settings",
    ),
    "m10_runner": ("boxes",),
    "m11_triggers": (
        "email_addresses",
        "outbox",
        "schedules",
        "trigger_firings",
        "triggers",
        "watcher_seen",
        "watchers",
        "webhook_endpoints",
    ),
}
_PURGE_READS_EXTERNAL: dict[str, frozenset[str]] = {
    f"{schema}.{table}": frozenset({"tenant_id"} if table != "email_addresses" else ())
    for schema, tables in _PURGED_EXTERNAL.items()
    for table in tables
}

# What the definers of the other repositories read, by column (OpenAgenticFramework#229), taken
# from the bodies in force at each narrowing revision. None where a body only inserts.
_M09_DEFINER_READS: dict[str, frozenset[str]] = {
    "m09_orchestrator.runs": frozenset(
        {
            "attempt",
            "box_id",
            "denied_hosts",
            "fencing",
            "id",
            "lease_expires_at",
            "lease_owner",
            "max_attempts",
            "max_run_time_s",
            "parent_deadline",
            "queued_at",
            "started_at",
            "status",
            "status_reason",
            "tenant_id",
        }
    ),
    "m09_orchestrator.run_seq": frozenset({"run_id", "seq", "tenant_id"}),
    "m09_orchestrator.run_events": frozenset(),
    "m09_orchestrator.event_epoch": frozenset({"epoch"}),
    "m09_orchestrator.pending_actions": frozenset(
        {
            "created_by_subject",
            "created_by_user",
            "deadline",
            "deadline_outcome",
            "host",
            "id",
            "kind",
            "run_id",
            "status",
            "tenant_id",
        }
    ),
    "m09_orchestrator.waits": frozenset(
        {
            "created_at",
            "id",
            "kind",
            "run_id",
            "state",
            "step_key",
            "target_id",
            "tenant_id",
            "wake_at",
        }
    ),
    "m09_orchestrator.run_settings": frozenset({"retention_days", "tenant_id"}),
    "m09_orchestrator.run_cap_default": frozenset({"cap", "id"}),
    "m09_orchestrator.run_cap_overrides": frozenset({"cap", "tenant_id"}),
}
_M10_DEFINER_BOXES = frozenset(
    {"backend_ref", "exit_reason", "id", "status", "sweep_claimed_at", "tenant_id", "updated_at"}
)
_M11_DEFINER_READS: dict[str, frozenset[str]] = {
    "m11_triggers.triggers": frozenset(
        {
            "disabled_by_suspension",
            "enabled",
            "id",
            "kind",
            "max_running",
            "max_starts_per_minute",
            "source_node_id",
            "target_id",
            "target_kind",
            "target_version",
            "tenant_id",
        }
    ),
    "m11_triggers.webhook_endpoints": frozenset(
        {
            "auth_mode",
            "header_key_hash",
            "hook_token",
            "id",
            "response_mode",
            "secret_id",
            "tenant_id",
            "timeout_s",
            "trigger_id",
        }
    ),
    "m11_triggers.schedules": frozenset(
        {
            "cron",
            "daily_at",
            "every_minutes",
            "last_fired_slot",
            "missed",
            "next_fire_at",
            "tenant_id",
            "time_zone",
            "trigger_id",
        }
    ),
    "m11_triggers.watchers": frozenset(
        {"connection_id", "interval_s", "next_poll_at", "status", "tenant_id", "trigger_id"}
    ),
    "m11_triggers.watcher_seen": frozenset({"item_key", "tenant_id", "trigger_id"}),
    "m11_triggers.trigger_firings": frozenset(
        {
            "admissions",
            "bound_txid",
            "credential_expires_at",
            "fired_at",
            "firing_key",
            "id",
            "limit_hit",
            "outcome",
            "run_id",
            "source",
            "tenant_id",
            "trigger_id",
        }
    ),
    "m11_triggers.email_addresses": frozenset(
        {"local_part", "sender_allowlist", "tenant_id", "trigger_id"}
    ),
    "m11_triggers.inbound_email_settings": frozenset({"mail_domain"}),
}

# Every role that bypasses the tenant wall has an entry in ``BOUNDED_ROLES`` or is named here with
# the reason it cannot have one; the guard refuses one that has neither (oaf-api#145).
UNBOUNDED_BYPASS_ROLES: dict[str, str] = {
    MAINT: "a member of every role that owns an object, so that a restore can recreate each one "
    "(ADR 0010 point 7a), and so it reaches whatever they do; its password is on no volume",
}

# Owner roles whose table privileges list A bounds from above (oaf-api#25): role -> relation -> the
# privileges it may hold there, and nothing anywhere else. The application-role checks never see an
# owner role, and a definer owner that can ``UPDATE`` what it should only read is a body away from
# a write nobody reviewed. Upper bounds only -- a missing grant breaks the definer's own tests.
#   A84's owner: ``SELECT`` on ``m18_files.file_links`` only, **no UPDATE** (Ruling T9).
#   A101's owner: ``SELECT`` on ``m09_orchestrator.runs`` only, and of that ``id`` alone
#   (``COLUMN_BOUNDED_ROLES``).
#   A104's owner: ``INSERT`` on ``m13_observability.audit_entries`` only.
#   A99 / A103's owner: ``SELECT`` on ``m03_vault.file_keys`` and ``tenant_keys``, ``INSERT`` on
#   ``file_keys``; for A168 (oaf-api#405) also ``UPDATE (encryptions)`` on ``tenant_keys`` and
#   ``SELECT``, ``UPDATE (tenant_id)`` on ``tenant_key_state`` (``FOR SHARE`` asks an UPDATE).
#   Which columns those UPDATEs reach is ``COLUMN_BOUNDED_PRIVILEGES`` below.
BOUNDED_ROLES: dict[str, dict[str, frozenset[str]]] = {
    LINK_LOOKUP: {"m18_files.file_links": frozenset({"SELECT"})},
    # A86-A88's owner (oaf-runner#3): it bypasses the wall, so its reach is bounded here.
    M10_DEFINER: {
        "m10_runner.boxes": frozenset({"SELECT", "UPDATE"}),
        # A86's current-state check: SELECT (tenant_id, state) only (m02_tenancy/0023).
        "oaf.tenant_links": frozenset({"SELECT"}),
    },
    M09_RUN_CHECK: {"m09_orchestrator.runs": frozenset({"SELECT"})},
    # M9's run-event reader (oaf-orchestrator#51): it bypasses the wall, so its reach is bounded
    # here -- the event store, the epoch row, and four columns of ``runs`` (below).
    RUN_EVENTS_READER: {
        "m09_orchestrator.run_events": frozenset({"SELECT"}),
        "m09_orchestrator.event_epoch": frozenset({"SELECT"}),
        "m09_orchestrator.runs": frozenset({"SELECT"}),
    },
    # M9's and M11's A77 owners (oaf-orchestrator#51, oaf-triggers#16): each reads its own event
    # rows' id and tenant and nothing else (below).
    "m09_orchestrator_event_jobs": {"m09_orchestrator.run_events": frozenset({"SELECT"})},
    "m11_triggers_event_jobs": {"m11_triggers.outbox": frozenset({"SELECT"})},
    # M5's definer owners (oaf-api#39): each bypasses the wall, so its reach is bounded here, and by
    # column below. A39/A96's owner: the three tables list A row 39 names, and the two columns of
    # ``oauth_flows`` it writes when it consumes a flow. A19/A82's owner: the connections it scans,
    # whether a tenant is active, and the refresh job it inserts. M5's A76 and A77 owners: the
    # outbox.
    M05_OAUTH: {
        "m05_tools.oauth_flows": frozenset({"SELECT", "UPDATE"}),
        "m05_tools.connections": frozenset({"SELECT"}),
        "m05_tools.oauth_apps": frozenset({"SELECT"}),
    },
    M05_REFRESH: {
        "m05_tools.connections": frozenset({"SELECT"}),
        # oaf-api#43: the refresh binding's join to the app's client-secret handle.
        "m05_tools.oauth_apps": frozenset({"SELECT"}),
        "oaf.tenant_links": frozenset({"SELECT"}),
        "oaf.jobs": frozenset({"SELECT", "INSERT"}),
    },
    "m05_tools_outbox_reader": {"m05_tools.outbox": frozenset({"SELECT"})},
    "m05_tools_event_jobs": {"m05_tools.outbox": frozenset({"SELECT"})},
    # M6's A76 and A77 owners (oaf-api#45): the outbox, and of it A77's two columns (below).
    "m06_agents_outbox_reader": {"m06_agents.outbox": frozenset({"SELECT"})},
    "m06_agents_event_jobs": {"m06_agents.outbox": frozenset({"SELECT"})},
    # M15's A76 and A77 owners (oaf-api#52): the outbox, and of it A77's two columns (below).
    "m15_assistant_outbox_reader": {"m15_assistant.outbox": frozenset({"SELECT"})},
    "m15_assistant_event_jobs": {"m15_assistant.outbox": frozenset({"SELECT"})},
    # M8's A76 and A77 owners (oaf-api#70): the outbox, and of it A77's two columns (below).
    "m08_workflows_outbox_reader": {"m08_workflows.outbox": frozenset({"SELECT"})},
    "m08_workflows_event_jobs": {"m08_workflows.outbox": frozenset({"SELECT"})},
    # A79, A80, A97, A100 and A14's owner (oaf-triggers#1): it bypasses the wall, so its reach is
    # bounded here. UPDATE on ``triggers`` is the one column a FOR UPDATE lock needs
    # (``COLUMN_BOUNDED_PRIVILEGES``); it reads the tenant's state, two columns, from
    # ``oaf.tenant_links`` (m02_tenancy/0029).
    # oaf-triggers#2 (0005): A81 reads and moves the schedules' cursor columns, and A89 turns a
    # tenant's triggers off and on (``COLUMN_BOUNDED_PRIVILEGES``).
    M11_DEFINER: {
        "m11_triggers.triggers": frozenset({"SELECT", "UPDATE"}),
        "m11_triggers.webhook_endpoints": frozenset({"SELECT"}),
        "m11_triggers.schedules": frozenset({"SELECT", "UPDATE"}),
        # oaf-triggers#3 (0006): A16 reads the watchers and moves their next poll; the item firing
        # reads what was seen.
        "m11_triggers.watchers": frozenset({"SELECT", "UPDATE"}),
        "m11_triggers.watcher_seen": frozenset({"SELECT"}),
        "m11_triggers.trigger_firings": frozenset({"SELECT", "INSERT", "UPDATE"}),
        "m11_triggers.outbox": frozenset({"INSERT"}),
        "oaf.tenant_links": frozenset({"SELECT"}),
        # oaf-triggers#6 (0011): A17 and the RCPT step read the address and the mail domain.
        "m11_triggers.email_addresses": frozenset({"SELECT"}),
        "m11_triggers.inbound_email_settings": frozenset({"SELECT"}),
    },
    # oaf-orchestrator#44: the consumer's apply login reads and moves the lifecycle cursor, and
    # reaches no other relation; everything else it does is A85's body.
    ORCHESTRATOR_CONSUMERS: {"m09_orchestrator.lifecycle_cursor": frozenset({"SELECT", "UPDATE"})},
    # oaf-triggers#24: the trigger service's maintenance login, the same: M11's cursor and nothing
    # else; everything else it does is A89's body.
    TRIGGERS_MAINTENANCE: {"m11_triggers.lifecycle_cursor": frozenset({"SELECT", "UPDATE"})},
    LINK_AUDIT: {"m13_observability.audit_entries": frozenset({"INSERT"})},
    VAULT_LINK: {
        "m03_vault.file_keys": frozenset({"SELECT", "INSERT"}),
        "m03_vault.tenant_keys": frozenset({"SELECT", "UPDATE"}),
        "m03_vault.tenant_key_state": frozenset({"SELECT", "UPDATE"}),
    },
    # A91's owner (oaf-api#429): it bypasses the wall, so its reach is bounded here. The secret and
    # its key's wrap, the access record the read writes, and ``last_used_at``
    # (``COLUMN_BOUNDED_PRIVILEGES``). No other module's table (R24).
    VAULT_WEBHOOK: {
        "m03_vault.secrets": frozenset({"SELECT", "UPDATE"}),
        "m03_vault.tenant_keys": frozenset({"SELECT"}),
        "m03_vault.secret_access_log": frozenset({"INSERT"}),
    },
    # oaf-api#402: the files-maintenance login reads, and writes nothing. The installation sweep
    # asks whether an object's row exists; the purge's row check asks whether a tenant has a row.
    FILES_MAINTENANCE: {
        "m18_files.installation_objects": frozenset({"SELECT"}),
        **{table: frozenset({"SELECT"}) for table in FILES_MAINTENANCE_ROW_CHECK},
    },
    # oaf-api#145: the rest of the roles that bypass the wall, each at what its bodies use, measured
    # from the catalogue of a migrated install.
    FLEET: {
        "m04_providers.providers": frozenset({"SELECT"}),
        "m04_providers.usage_records": frozenset({"SELECT"}),
        "m09_orchestrator.runs": frozenset({"SELECT"}),
        "oaf.tenant_links": frozenset({"SELECT"}),
    },
    TENANCY: {
        "m02_tenancy.delegations": frozenset({"INSERT", "SELECT"}),
        "m02_tenancy.outbox": frozenset({"INSERT", "SELECT"}),
        "m02_tenancy.purge_schedule": frozenset({"DELETE", "INSERT", "SELECT"}),
        "m02_tenancy.support_grants": frozenset({"INSERT", "SELECT", "UPDATE"}),
        "m02_tenancy.tenants": frozenset({"INSERT", "SELECT", "UPDATE"}),
        "oaf.installations": frozenset({"SELECT"}),
        "oaf.lifecycle_ops": frozenset({"INSERT", "SELECT"}),
        "oaf.memberships": frozenset({"SELECT"}),
        "oaf.support_grant_links": frozenset({"INSERT", "SELECT", "UPDATE"}),
        "oaf.tenant_links": frozenset({"INSERT", "SELECT", "UPDATE"}),
    },
    CROSSMINT: {
        "m01_identity.api_keys": frozenset({"INSERT"}),
        "m01_identity.installation_auth_settings": frozenset({"SELECT"}),
        "m01_identity.run_scopes": frozenset({"SELECT"}),
        "oaf.broker_tokens": frozenset({"SELECT", "UPDATE"}),
        "oaf.credentials": frozenset({"INSERT", "SELECT", "UPDATE"}),
        "oaf.lifecycle_ops": frozenset({"SELECT"}),
    },
    VAULT_LIFECYCLE: {
        "m03_vault.file_keys": frozenset({"DELETE", "SELECT"}),
        "m03_vault.minted_tokens": frozenset({"DELETE", "SELECT"}),
        "m03_vault.secrets": frozenset({"DELETE", "SELECT"}),
        "m03_vault.tenant_key_state": frozenset({"DELETE", "INSERT", "SELECT"}),
        "m03_vault.tenant_keys": frozenset({"DELETE", "INSERT", "SELECT"}),
        "m03_vault.vault_state": frozenset({"SELECT", "UPDATE"}),
        "m03_vault.wrap_seq": frozenset({"sequence"}),
        "oaf.lifecycle_ops": frozenset({"SELECT", "UPDATE"}),
        "oaf.tenant_links": frozenset({"SELECT"}),
    },
    INVITATION_ACCEPT: {
        "m01_identity.invitations": frozenset({"SELECT", "UPDATE"}),
        "m01_identity.team_members": frozenset({"INSERT"}),
        "m01_identity.users": frozenset({"SELECT"}),
        "oaf.credentials": frozenset({"SELECT"}),
        "oaf.memberships": frozenset({"INSERT", "SELECT"}),
        "oaf.tenant_links": frozenset({"SELECT", "UPDATE"}),
    },
    MEMBERSHIP_EVENTS: {
        "m01_identity.invitations": frozenset({"SELECT"}),
        "m01_identity.outbox": frozenset({"INSERT", "SELECT"}),
        "oaf.memberships": frozenset({"SELECT"}),
    },
    FACTOR_POLICY: {
        "m01_identity.tenant_auth_policy": frozenset({"SELECT"}),
        "m01_identity.two_factor": frozenset({"SELECT"}),
        "oaf.credentials": frozenset({"SELECT"}),
        "oaf.memberships": frozenset({"SELECT"}),
        "oaf.tenant_links": frozenset({"SELECT"}),
    },
    VAULT_INSTALLATION: {
        "m03_vault.installation_key_holders": frozenset({"INSERT", "SELECT", "UPDATE"}),
        "m03_vault.installation_keys": frozenset({"DELETE", "INSERT", "SELECT", "UPDATE"}),
        "m03_vault.installation_secrets": frozenset({"SELECT", "UPDATE"}),
        "m03_vault.master_keys": frozenset({"INSERT", "SELECT", "UPDATE"}),
        "m03_vault.outbox": frozenset({"INSERT"}),
        "m03_vault.tenant_keys": frozenset({"SELECT", "UPDATE"}),
        "m03_vault.vault_state": frozenset({"INSERT", "SELECT", "UPDATE"}),
    },
    # Normally disabled, owns nothing and is granted nothing.
    DATA_MIGRATION: {},
    INTERNAL_SWEEP: {
        "oaf.oaf_internal_idempotency": frozenset({"DELETE", "SELECT"}),
        "oaf.oaf_internal_idempotency_installation": frozenset({"DELETE", "SELECT"}),
    },
    "m01_identity_outbox_reader": {"m01_identity.outbox": frozenset({"SELECT"})},
    "m01_identity_event_jobs": {"m01_identity.outbox": frozenset({"SELECT"})},
    "m02_tenancy_outbox_reader": {"m02_tenancy.outbox": frozenset({"SELECT"})},
    "m02_tenancy_event_jobs": {"m02_tenancy.outbox": frozenset({"SELECT"})},
    "m03_vault_outbox_reader": {"m03_vault.outbox": frozenset({"SELECT"})},
    "m03_vault_event_jobs": {"m03_vault.outbox": frozenset({"SELECT"})},
    "m04_providers_outbox_reader": {"m04_providers.outbox": frozenset({"SELECT"})},
    "m04_providers_event_jobs": {"m04_providers.outbox": frozenset({"SELECT"})},
    "m13_observability_outbox_reader": {"m13_observability.outbox": frozenset({"SELECT"})},
    "m13_observability_event_jobs": {"m13_observability.outbox": frozenset({"SELECT"})},
    # Owners of nothing yet, so of no grant either: the revision that hands one its first definer
    # declares its bound here.
    "m09_orchestrator_outbox_reader": {},
    "m10_runner_outbox_reader": {},
    "m10_runner_event_jobs": {},
    "m18_files_event_jobs": {},
    "m14_templates_outbox_reader": {},
    "m14_templates_event_jobs": {},
    "m11_triggers_outbox_reader": {"m11_triggers.outbox": frozenset({"SELECT"})},
    "m18_files_outbox_reader": {"m18_files.outbox": frozenset({"SELECT"})},
    # M9's definers' owner (A12, A13's caller, A20, A21, A74 and the approval and wait bodies), at
    # the grants its chain makes: the run and its events, the two tables a run can wait on, the
    # run caps and settings a claim reads, and whether a tenant is active.
    M09_DEFINER: {
        "m09_orchestrator.event_epoch": frozenset({"SELECT"}),
        "m09_orchestrator.pending_actions": frozenset({"SELECT", "UPDATE"}),
        "m09_orchestrator.run_cap_default": frozenset({"SELECT"}),
        "m09_orchestrator.run_cap_overrides": frozenset({"SELECT"}),
        "m09_orchestrator.run_events": frozenset({"INSERT", "SELECT"}),
        "m09_orchestrator.run_seq": frozenset({"INSERT", "SELECT", "UPDATE"}),
        "m09_orchestrator.run_settings": frozenset({"SELECT"}),
        "m09_orchestrator.runs": frozenset({"SELECT", "UPDATE"}),
        "m09_orchestrator.waits": frozenset({"SELECT", "UPDATE"}),
        "oaf.tenant_links": frozenset({"SELECT"}),
    },
    # The purge's owner (ADR 0006 A3). ``DELETE`` wherever a tenant has rows, and what the claim,
    # the completion and the health check write. Which columns it reads, in this repository's
    # tables, is in ``COLUMN_BOUNDED_PRIVILEGES``.
    PURGE: {
        **{table: frozenset({"SELECT", "DELETE"}) for table in _PURGE_READS},
        **{
            f"{schema}.{table}": frozenset({"SELECT", "DELETE"})
            for schema, tables in _PURGED_EXTERNAL.items()
            for table in tables
        },
        "m02_tenancy.outbox": frozenset({"SELECT", "INSERT", "DELETE"}),
        "m02_tenancy.purge_schedule": frozenset({"SELECT", "UPDATE", "DELETE"}),
        "m18_files.outbox": frozenset({"SELECT", "INSERT", "DELETE"}),
        "m18_files.tenant_tombstones": frozenset({"SELECT", "INSERT", "UPDATE"}),
        "oaf.lifecycle_ops": frozenset({"SELECT"}),
        "oaf.tenant_links": frozenset({"SELECT"}),
    },
}

# oaf-api#402: and those reads are column grants, never the whole row. The login bypasses the
# wall, so a table-level SELECT on ``m06_agents.agents`` would read every tenant's agents; what the
# row check needs is ``tenant_id`` and nothing else, and the sweep's lookup reads ``id`` and
# ``kind``.
COLUMN_BOUNDED_ROLES: dict[str, dict[str, frozenset[str]]] = {
    # oaf-triggers#1: M11's owner bypasses the wall, and A79 and A80 ask only whether a tenant is
    # active. Two columns of the authority copy (m02_tenancy/0029), never the whole row.
    M11_DEFINER: {"oaf.tenant_links": frozenset({"tenant_id", "state"})},
    FILES_MAINTENANCE: {
        "m18_files.installation_objects": frozenset({"id", "kind"}),
        **{table: frozenset({"tenant_id"}) for table in FILES_MAINTENANCE_ROW_CHECK},
    },
    # oaf-orchestrator#48: A101's owner bypasses the wall, so ``SELECT (id)`` -- the one column
    # A101 reads -- is the whole of its least privilege; a table-level SELECT would read every
    # tenant's runs whole.
    M09_RUN_CHECK: {"m09_orchestrator.runs": frozenset({"id"})},
    # oaf-orchestrator#51: the reader names a failed workflow run's workflow from its row; the
    # join key and the definition reference, never the run's input or output.
    RUN_EVENTS_READER: {
        "m09_orchestrator.runs": frozenset({"tenant_id", "id", "definition_kind", "definition_id"}),
        # The event store, narrowed at 0003i from 0001's table-wide grant: the ids, the type, the
        # transaction id and the order and join columns. Never the payload, actor or time.
        "m09_orchestrator.run_events": frozenset(
            {"tenant_id", "run_id", "seq", "id", "type", "xact"}
        ),
    },
    "m09_orchestrator_event_jobs": {"m09_orchestrator.run_events": frozenset({"tenant_id", "id"})},
    "m11_triggers_event_jobs": {"m11_triggers.outbox": frozenset({"id", "tenant_id"})},
    # oaf-api#39: M5's owners read by column. A39/A96's never a secret value (there is none) and
    # never a column it does not name; A19/A82's the four the scan decides on.
    M05_OAUTH: {
        "m05_tools.oauth_flows": frozenset(
            {
                "id",
                "tenant_id",
                "state_hash",
                "connection_id",
                "oauth_app_id",
                "pkce_verifier_id",
                "token_endpoint",
                "redirect_after",
                "created_at",
                "expires_at",
                "consumed_at",
                "consumed_xact",
                # oaf-api#43: the flow's PKCE secret, which A39 answers since m05_tools/0013.
                "pkce_secret",
            }
        ),
        "m05_tools.connections": frozenset({"id", "tenant_id", "secret_id"}),
        "m05_tools.oauth_apps": frozenset({"id", "tenant_id", "client_secret_id"}),
    },
    M05_REFRESH: {
        # oaf-api#43: and the two the refresh binding reads (the token-set handle and the app).
        "m05_tools.connections": frozenset(
            {
                "id",
                "tenant_id",
                "oauth_app",
                "status",
                "oauth_token_expires_at",
                "secret_id",
                "oauth_app_id",
            }
        ),
        "m05_tools.oauth_apps": frozenset({"id", "tenant_id", "client_secret_id"}),
        "oaf.tenant_links": frozenset({"tenant_id", "state"}),
        # A refresh job's three columns, and what ON CONFLICT reads of its arbiter index (the key
        # and the predicate's two columns); each privilege narrowed below.
        "oaf.jobs": frozenset({"tenant_id", "connection_id", "kind", "state"}),
    },
    "m05_tools_event_jobs": {"m05_tools.outbox": frozenset({"id", "tenant_id"})},
    "m06_agents_event_jobs": {"m06_agents.outbox": frozenset({"id", "tenant_id"})},
    "m15_assistant_event_jobs": {"m15_assistant.outbox": frozenset({"id", "tenant_id"})},
    "m08_workflows_event_jobs": {"m08_workflows.outbox": frozenset({"id", "tenant_id"})},
    # oaf-api#145. The four readers that name ``payload`` take an id from it, by key.
    FLEET: {
        "m04_providers.providers": frozenset({"id", "kind", "tenant_id"}),
        "m04_providers.usage_records": frozenset({"at", "provider_id", "status", "tenant_id"}),
        "m09_orchestrator.runs": frozenset({"queued_at", "release_generation", "status"}),
    },
    TENANCY: {
        "oaf.installations": frozenset({"installation_id", "publisher_tenant_id", "tenant_id"}),
        "oaf.memberships": frozenset({"id", "role", "tenant_id", "user_id"}),
    },
    CROSSMINT: {
        "m01_identity.run_scopes": frozenset({"run_id", "tenant_id"}),
        "oaf.broker_tokens": frozenset({"revoked", "run_id", "tenant_id"}),
    },
    INVITATION_ACCEPT: {
        "m01_identity.invitations": frozenset(
            {
                "accepted_at",
                "code_guesses",
                "code_hash",
                "email",
                "expires_at",
                "id",
                "revoked_at",
                "role",
                "team_ids",
                "tenant_id",
                "token_hash",
            }
        ),
        "m01_identity.team_members": frozenset({"membership_id", "team_id", "tenant_id"}),
        "m01_identity.users": frozenset({"disabled_at", "email", "email_verified_at", "id"}),
        "oaf.credentials": frozenset(
            {"expires_at", "hash", "kind", "revoked", "subject_id", "tenant_id"}
        ),
        "oaf.memberships": frozenset({"id", "role", "tenant_id", "user_id"}),
        "oaf.tenant_links": frozenset({"state", "tenant_id"}),
    },
    MEMBERSHIP_EVENTS: {
        "m01_identity.invitations": frozenset({"accepted_at", "id", "tenant_id"}),
    },
    FACTOR_POLICY: {
        "m01_identity.tenant_auth_policy": frozenset(
            {"require_two_factor", "require_two_factor_since", "tenant_id"}
        ),
        "m01_identity.two_factor": frozenset({"enrolled_at", "user_id"}),
        "oaf.credentials": frozenset(
            {
                "auth_method",
                "auth_time",
                "expires_at",
                "hash",
                "kind",
                "revoked",
                "subject_id",
                "tenant_id",
            }
        ),
        "oaf.memberships": frozenset({"role", "tenant_id", "user_id"}),
        "oaf.tenant_links": frozenset({"is_publisher", "state", "tenant_id"}),
    },
    "m01_identity_outbox_reader": {
        "m01_identity.outbox": frozenset(
            {"event_id", "id", "payload", "tenant_id", "type", "xact"}
        ),
    },
    "m01_identity_event_jobs": {"m01_identity.outbox": frozenset({"event_id", "tenant_id"})},
    "m02_tenancy_outbox_reader": {
        "m02_tenancy.outbox": frozenset({"id", "seq", "tenant_id", "type", "xact"})
    },
    "m02_tenancy_event_jobs": {"m02_tenancy.outbox": frozenset({"id", "tenant_id"})},
    "m03_vault_outbox_reader": {
        "m03_vault.outbox": frozenset({"id", "payload", "seq", "type", "xact"})
    },
    "m03_vault_event_jobs": {"m03_vault.outbox": frozenset({"id", "tenant_id"})},
    "m04_providers_outbox_reader": {
        "m04_providers.outbox": frozenset({"id", "payload", "seq", "type", "xact"})
    },
    "m04_providers_event_jobs": {"m04_providers.outbox": frozenset({"id", "tenant_id"})},
    "m13_observability_outbox_reader": {
        "m13_observability.outbox": frozenset({"id", "seq", "type"})
    },
    "m13_observability_event_jobs": {"m13_observability.outbox": frozenset({"id", "tenant_id"})},
    "m18_files_outbox_reader": {"m18_files.outbox": frozenset({"id", "seq", "type", "xact"})},
    M09_DEFINER: {
        "oaf.tenant_links": frozenset({"state", "tenant_id"}),
    },
    M10_DEFINER: {
        "oaf.tenant_links": frozenset({"state", "tenant_id"}),
    },
    "m05_tools_outbox_reader": {
        "m05_tools.outbox": frozenset({"id", "payload", "seq", "type", "xact"})
    },
    "m06_agents_outbox_reader": {"m06_agents.outbox": frozenset({"id", "seq", "type", "xact"})},
    "m08_workflows_outbox_reader": {
        "m08_workflows.outbox": frozenset({"id", "seq", "type", "xact"})
    },
    "m15_assistant_outbox_reader": {
        "m15_assistant.outbox": frozenset({"id", "seq", "type", "xact"})
    },
    "m11_triggers_outbox_reader": {
        "m11_triggers.outbox": frozenset({"id", "seq", "trigger_id", "type", "xact"})
    },
}

# The column bounds above that a later revision introduces by narrowing an earlier table grant:
# role -> relation -> that revision (``Manifest.column_bounded_from``). It holds for a relation's
# entry in either column table, ``COLUMN_BOUNDED_ROLES`` or ``COLUMN_BOUNDED_PRIVILEGES``.
COLUMN_BOUNDED_FROM: dict[str, dict[str, str]] = {
    RUN_EVENTS_READER: {
        "m09_orchestrator.run_events": M09_RUN_EVENTS_READER,
        "m09_orchestrator.event_epoch": NARROW_BYPASS_READS["m09_orchestrator"],
    },
    M09_DEFINER: dict.fromkeys(_M09_DEFINER_READS, NARROW_BYPASS_READS["m09_orchestrator"]),
    # The sign-up revision narrowed A2's owner from the three tables whole to columns.
    INVITATION_ACCEPT: {
        "m01_identity.invitations": M01_SIGNUP,
        "m01_identity.team_members": M01_SIGNUP,
        "oaf.memberships": M01_SIGNUP,
    },
    PURGE: {
        table: NARROW_BYPASS_READS[table.split(".")[0]]
        for table in (*_PURGE_READS, *_PURGE_READS_EXTERNAL)
    },
    FLEET: {
        "m04_providers.providers": NARROW_BYPASS_READS["m04_providers"],
        "m04_providers.usage_records": NARROW_BYPASS_READS["m04_providers"],
    },
    INTERNAL_SWEEP: {
        IDEMPOTENCY_TENANT_TABLE: NARROW_BYPASS_READS["oaf"],
        IDEMPOTENCY_INSTALLATION_TABLE: NARROW_BYPASS_READS["oaf"],
    },
    **{
        f"{module}_outbox_reader": {f"{module}.outbox": NARROW_BYPASS_READS[module]}
        for module in (
            "m01_identity",
            "m03_vault",
            "m04_providers",
            "m05_tools",
            "m06_agents",
            "m08_workflows",
            "m11_triggers",
            "m13_observability",
            "m15_assistant",
            "m18_files",
        )
    },
    **{
        f"{module}_event_jobs": {f"{module}.outbox": NARROW_BYPASS_READS[module]}
        for module in ("m01_identity", "m03_vault", "m04_providers", "m13_observability")
    },
}

# The same for one privilege alone (``Manifest.column_bounded_privileges_from``): these relations'
# ``UPDATE`` bounds are older than the revision that narrows ``SELECT``, and an install that has not
# run it still owes them (OpenAgenticFramework#229).
COLUMN_BOUNDED_PRIVILEGES_FROM: dict[str, dict[str, dict[str, str]]] = {
    M10_DEFINER: {"m10_runner.boxes": {"SELECT": NARROW_BYPASS_READS["m10_runner"]}},
    M11_DEFINER: {
        table: {"SELECT": NARROW_BYPASS_READS["m11_triggers"]} for table in _M11_DEFINER_READS
    },
}

# oaf-api#405: A168's owner bypasses the wall and reads both key tables whole, so its UPDATEs are
# where its least privilege lives. ``encryptions`` is the count; ``tenant_id`` on the key state is
# only what ``FOR SHARE`` asks for, and is never the version a rotation moves.
COLUMN_BOUNDED_PRIVILEGES: dict[str, dict[str, dict[str, frozenset[str]]]] = {
    M11_DEFINER: {
        **{table: {"SELECT": columns} for table, columns in _M11_DEFINER_READS.items()},
        "m11_triggers.triggers": {
            "SELECT": _M11_DEFINER_READS["m11_triggers.triggers"],
            "UPDATE": frozenset({"updated_at", "enabled", "disabled_by_suspension"}),
        },
        "m11_triggers.schedules": {
            "SELECT": _M11_DEFINER_READS["m11_triggers.schedules"],
            "UPDATE": frozenset({"next_fire_at", "last_fired_slot"}),
        },
        "m11_triggers.watchers": {
            "SELECT": _M11_DEFINER_READS["m11_triggers.watchers"],
            "UPDATE": frozenset({"next_poll_at"}),
        },
    },
    VAULT_LINK: {
        "m03_vault.tenant_keys": {"UPDATE": frozenset({"encryptions"})},
        "m03_vault.tenant_key_state": {"UPDATE": frozenset({"tenant_id"})},
    },
    VAULT_WEBHOOK: {"m03_vault.secrets": {"UPDATE": frozenset({"last_used_at"})}},
    # oaf-api#39: consuming a flow writes when and in which transaction, nothing else; a refresh
    # job is its tenant, its kind and its connection.
    M05_OAUTH: {"m05_tools.oauth_flows": {"UPDATE": frozenset({"consumed_at", "consumed_xact"})}},
    M05_REFRESH: {
        "oaf.jobs": {
            "INSERT": frozenset({"tenant_id", "kind", "connection_id"}),
            "SELECT": frozenset({"connection_id", "kind", "state"}),
        }
    },
    # oaf-api#145, oaf-api#146.
    TENANCY: {
        "m02_tenancy.outbox": {
            "SELECT": frozenset({"id", "payload", "tenant_id", "type"}),
        },
        "m02_tenancy.support_grants": {
            "UPDATE": frozenset(
                {"approved_at", "approved_by", "expires_at", "revoked_at", "revoked_by", "state"}
            ),
        },
        "m02_tenancy.tenants": {
            "UPDATE": frozenset(
                {
                    "deleted_at",
                    "is_publisher",
                    "purge_after",
                    "state",
                    "suspended_at",
                    "suspended_by",
                }
            ),
        },
        "oaf.support_grant_links": {
            "UPDATE": frozenset({"expires_at", "state"}),
        },
        "oaf.tenant_links": {
            "UPDATE": frozenset(
                {"deleted_at", "is_publisher", "purge_after", "state", "suspended_by"}
            ),
        },
    },
    CROSSMINT: {
        "oaf.broker_tokens": {
            "SELECT": frozenset({"revoked", "run_id", "tenant_id"}),
            "UPDATE": frozenset({"revoked"}),
        },
        "oaf.credentials": {
            "SELECT": frozenset({"kind", "revoked", "subject_id", "tenant_id"}),
            "UPDATE": frozenset({"revoked"}),
        },
    },
    VAULT_LIFECYCLE: {
        "m03_vault.file_keys": {
            "SELECT": frozenset({"tenant_id"}),
        },
        "m03_vault.minted_tokens": {
            "SELECT": frozenset({"tenant_id"}),
        },
        "m03_vault.secrets": {
            "SELECT": frozenset({"tenant_id"}),
        },
        "oaf.lifecycle_ops": {
            "UPDATE": frozenset({"key_state"}),
        },
    },
    INVITATION_ACCEPT: {
        "m01_identity.invitations": {
            "UPDATE": frozenset({"accepted_at", "code_guesses"}),
        },
        "oaf.memberships": {
            "INSERT": frozenset({"id", "role", "tenant_id", "user_id"}),
            "SELECT": frozenset({"id", "tenant_id", "user_id"}),
        },
        "oaf.tenant_links": {
            "SELECT": frozenset({"state", "tenant_id"}),
            "UPDATE": frozenset({"tenant_id"}),
        },
    },
    MEMBERSHIP_EVENTS: {
        "m01_identity.outbox": {
            "SELECT": frozenset({"payload", "tenant_id", "type"}),
        },
    },
    VAULT_INSTALLATION: {
        "m03_vault.installation_keys": {
            "UPDATE": frozenset(
                {"encryptions", "master_key_id", "retired_at", "state", "wrapped_dek"}
            ),
        },
        "m03_vault.installation_secrets": {
            "UPDATE": frozenset({"ciphertext", "key_version", "nonce"}),
        },
        "m03_vault.tenant_keys": {
            "UPDATE": frozenset({"master_key_id", "wrapped_dek"}),
        },
    },
    INTERNAL_SWEEP: {
        "oaf.oaf_internal_idempotency": {
            "SELECT": frozenset({"created_at"}),
        },
        "oaf.oaf_internal_idempotency_installation": {
            "SELECT": frozenset({"created_at"}),
        },
    },
    # OpenAgenticFramework#229.
    M09_DEFINER: {table: {"SELECT": columns} for table, columns in _M09_DEFINER_READS.items()},
    RUN_EVENTS_READER: {"m09_orchestrator.event_epoch": {"SELECT": frozenset()}},
    M10_DEFINER: {
        "m10_runner.boxes": {
            "SELECT": _M10_DEFINER_BOXES,
            "UPDATE": frozenset({"exit_reason", "status", "sweep_claimed_at", "updated_at"}),
        },
    },
    PURGE: {
        **{table: {"SELECT": columns} for table, columns in _PURGE_READS.items()},
        **{table: {"SELECT": columns} for table, columns in _PURGE_READS_EXTERNAL.items()},
        "m02_tenancy.purge_schedule": {"UPDATE": frozenset({"claimed_at"})},
        "m18_files.outbox": {
            "SELECT": frozenset({"tenant_id"}),
            "INSERT": frozenset({"tenant_id", "file_id", "type", "payload"}),
        },
        "m18_files.tenant_tombstones": {
            "UPDATE": frozenset(
                {
                    "attempts",
                    "claimed_at",
                    "first_claimed_at",
                    "last_error",
                    "purged_at",
                    "stalled_at",
                }
            )
        },
        "oaf.tenant_links": {"SELECT": frozenset({"tenant_id"})},
    },
}

# oaf-orchestrator#60 (0003l): the operator check on the two run-cap tables. ``oaf_app`` holds the
# write grants the operator routes need, so these triggers are what keeps a tenant session on that
# login from writing a cap; a dropped, disabled or narrowed trigger, or a loosened function, would
# reopen the tables with no grant changing. The function is not a definer (no SECURITY clause): it
# runs as the writer and asks A46.
M09_CAPS_OPERATOR_ONLY = "m09_orchestrator.run_caps_operator_only()"
TRIGGERS: tuple[TriggerPin, ...] = tuple(
    TriggerPin(
        table=f"m09_orchestrator.{table}",
        name=f"{table}_operator_only",
        timing="BEFORE",
        events=frozenset({"INSERT", "UPDATE"}),
        function=M09_CAPS_OPERATOR_ONLY,
        migration=M09_RUN_SETTINGS,
    )
    for table in ("run_cap_default", "run_cap_overrides")
) + (
    # oaf-triggers#6 (0011): the operator check on the mail domain, the same shape: ``oaf_app``
    # holds the UPDATE the operator route needs, so this trigger is what keeps a tenant session on
    # that login from setting it.
    TriggerPin(
        table="m11_triggers.inbound_email_settings",
        name="inbound_email_settings_operator_only",
        timing="BEFORE",
        events=frozenset({"INSERT", "UPDATE"}),
        function="m11_triggers.inbound_email_operator_only()",
        migration=M11_INBOUND_EMAIL,
    ),
    # oaf-orchestrator#67 (0003m): ``retain_until`` written on the write that ends a run. Not a
    # wall, but a dropped or disabled trigger would leave every later run without a retention date
    # and no grant would change, so it is pinned the same way. Not a definer: it reads
    # ``run_settings`` as whoever ends the run.
    TriggerPin(
        table="m09_orchestrator.runs",
        name="runs_retain_until",
        timing="BEFORE",
        events=frozenset({"INSERT", "UPDATE"}),
        function="m09_orchestrator.runs_retain_until()",
        migration=M09_RUN_CAPS_AT_CLAIM,
    ),
)
# oaf-api#39: a registered tool schema version is never rewritten or deleted (ADR 0002 rule 7;
# ruling 8 of oaf-kernel#167), so it cannot be deleted and registered again with another
# descriptor; a tenant's rows go only with its claimed purge. No role holds UPDATE or DELETE on
# either table but the purge owner on the tenant one, and the trigger refuses both from the owner
# too; dropped or disabled, nothing else would say so.
TRIGGERS += tuple(
    TriggerPin(
        table=f"m05_tools.{table}",
        name="tool_version_immutable",
        timing="BEFORE",
        events=frozenset({"UPDATE", "DELETE"}),
        function="m05_tools.tool_version_immutable()",
        migration=M05_TOOLS,
    )
    for table in ("installation_tool_versions", "tenant_tool_versions")
)
# oaf-kernel#192: a registered MCP server's ``url`` and ``connection_id`` never change under its id,
# so the host a broker route was answered with is the host M3 later releases the server's
# connection's secret for. No application login holds UPDATE on either column; the trigger refuses
# the change from the owner too, and dropped or disabled, nothing else would say so.
TRIGGERS += (
    TriggerPin(
        table="m05_tools.mcp_servers",
        name="mcp_server_endpoint_immutable",
        timing="BEFORE",
        events=frozenset({"UPDATE"}),
        function="m05_tools.mcp_server_endpoint_immutable()",
        migration="m05_tools/0017_mcp_endpoint_immutable",
    ),
)
_M06_FROZEN_EVENTS: tuple[tuple[str, frozenset[TriggerEvent]], ...] = (
    ("agent_versions", frozenset({"UPDATE", "DELETE"})),
    ("agent_test_snapshots", frozenset({"UPDATE"})),
)
# oaf-api#45: a published agent version, and a test's frozen draft, is never rewritten (rules 10),
# and a published version is never deleted, so its key cannot be written again with other content;
# a tenant's versions go only with its claimed purge, as M5's tool versions do. No role holds UPDATE
# on either table or DELETE on versions but the purge owner, and the trigger refuses both from the
# owner and the cascade from an agent too; dropped or disabled, nothing else would say so.
TRIGGERS += tuple(
    TriggerPin(
        table=f"m06_agents.{table}",
        name="frozen_definition_immutable",
        timing="BEFORE",
        events=events,
        function="m06_agents.frozen_definition_immutable()",
        # The backfills' updates: a missing generation from 0017 on (OpenAgenticFramework#34), a
        # version's missing content hash from 0024 on (oaf-api#132).
        migration="m06_agents/0024_version_content_hash",
        replaces="m06_agents/0017_frozen_release_generation",
        replaces_earlier=(M06_TABLES,),
    )
    for table, events in _M06_FROZEN_EVENTS
)

# oaf-api#45: a set's recorded source is a source of the set's tenant and agent (a chunk's key
# names one of those rows). No foreign key can say it, so the trigger is the whole check; dropped
# or disabled, nothing else would say so.
TRIGGERS += (
    TriggerPin(
        table="m06_agents.knowledge_set_sources",
        name="knowledge_set_source",
        timing="BEFORE",
        events=frozenset({"INSERT", "UPDATE"}),
        function="m06_agents.knowledge_set_source()",
        migration=M06_TABLES,
    ),
)
# oaf-api#49: a finished knowledge set never changes (ADR 0005 rule 2). No chunk or recorded source
# is written to a set that is not building, and a ready or failed set row is never updated, by any
# writer, the owner included; dropped or disabled, only the service's own check would remain.
M06_KNOWLEDGE = "m06_agents/0011_knowledge"
TRIGGERS += (
    *(
        TriggerPin(
            table=f"m06_agents.{table}",
            name="knowledge_set_building",
            timing="BEFORE",
            events=frozenset({"INSERT", "UPDATE"}),
            function="m06_agents.knowledge_set_building()",
            migration=M06_KNOWLEDGE,
        )
        for table in ("knowledge_chunks", "knowledge_set_sources")
    ),
    TriggerPin(
        table="m06_agents.knowledge_sets",
        name="knowledge_set_finished",
        timing="BEFORE",
        events=frozenset({"UPDATE"}),
        function="m06_agents.knowledge_set_finished()",
        migration=M06_KNOWLEDGE,
    ),
)

_M08_FROZEN_EVENTS: tuple[tuple[str, frozenset[TriggerEvent]], ...] = (
    ("workflow_versions", frozenset({"UPDATE", "DELETE"})),
    ("workflow_test_snapshots", frozenset({"UPDATE"})),
)
# oaf-api#57: a published workflow version, and a test's frozen draft, is never rewritten, and a
# published version is never deleted but with its tenant's claimed purge, as M6's.
TRIGGERS += tuple(
    TriggerPin(
        table=f"m08_workflows.{table}",
        name="frozen_workflow_immutable",
        timing="BEFORE",
        events=events,
        function="m08_workflows.frozen_workflow_immutable()",
        # OpenAgenticFramework#34: the backfill's one update is admitted from here on.
        migration="m08_workflows/0010_frozen_release_generation",
        replaces=M08_WORKFLOWS,
    )
    for table, events in _M08_FROZEN_EVENTS
)

MANIFEST = Manifest(
    roles=ROLES,
    application_roles=APPLICATION_ROLES,
    tables=TABLES,
    global_tables=GLOBAL_TABLES,
    definers=DEFINERS,
    schema_usage=SCHEMA_USAGE,
    tableless_roles=TABLELESS_ROLES,
    installation_tables=INSTALLATION_TABLES,
    installation_table_logins=INSTALLATION_TABLE_LOGINS,
    phase_heads=PHASE_HEADS,
    bounded_roles=BOUNDED_ROLES,
    column_bounded_roles=COLUMN_BOUNDED_ROLES,
    column_bounded_from=COLUMN_BOUNDED_FROM,
    column_bounded_privileges_from=COLUMN_BOUNDED_PRIVILEGES_FROM,
    column_bounded_privileges=COLUMN_BOUNDED_PRIVILEGES,
    unbounded_bypass_roles=UNBOUNDED_BYPASS_ROLES,
    triggers=TRIGGERS,
)

# The phase this release is in: the migrate step checks against it, and bootstrap creates the
# roster up to it. 2 since oaf-api#25: the landing rule above is what makes it safe on a database
# where no module has reached its phase 2 revision yet -- every phase 2 object is then refused and
# none is owed -- which is why oaf-api#290 could not raise it and this change can.
CURRENT_PHASE = 2

# Revisions that must be applied whenever the guard runs. The migrate step runs ``oaf`` first and
# the guard after it, so a missing ``oaf`` version table or baseline is a finding.
REQUIRED_MIGRATIONS = {"oaf": "0001_roles_and_authority"}

# Module schemas another repository migrates, with its own ``oaf-migrate`` run after this chain
# (ADR 0010; oaf-runner's m10_runner, Task 16). This release ships none of their scripts, so the
# guard takes the revisions their version table records as applied instead of reporting them as
# "not shipped here". That decides only which of their pins are due: a pin whose migration is not
# among those revisions (every m10_runner pin, named ``m10_runner/phase<N>``) must still be absent,
# and their tables are still checked like any other.
EXTERNAL_MODULES = frozenset(EXTERNAL_MIGRATION_ORDER)
