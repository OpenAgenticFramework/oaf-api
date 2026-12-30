# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresAgents``: M6's service over its own schema (contract M06 sections 2 and 3).

Every transaction opens through the kernel's ``scoped_transaction(engine, ctx)``, so the tenant
wall is the database's and not a filter in a handler.

**What is served** (the thin slice's S3, then oaf-api#47's first slice): ``createAgent``,
``getAgent``, ``listAgents``, ``updateAgentDraft``, ``publishAgent``, ``stopAgent``,
``copyAgent``, ``deleteAgent``, the versions routes and the four lock operations; section 2's
``get_frozen``, ``current_published``, ``add_references``, ``release_references``,
``newer_versions`` and ``count_versions_using_provider``. oaf-api#47's second slice adds child
agents and the knowledge set at publish, test snapshots (``freeze_draft_for_test``,
``get_test_snapshot``) and ``approval_view``. Still to come, each named in oaf-api#47:
specialisations; agent tests and the test-run routes; the meta assistant's ``run
(on-behalf-of)`` and its approved actions; fallback lists; export and upgrade compatibility;
templates. Slices 3
and 4 (S30-1) add conversation memory to the draft and the frozen definition here, and the threads
subset in ``threads.py``.

**Two checks, and they are not the same check.** The credential *kind* an operation admits is the
contract's own column, refused with ``auth.credential_kind_not_accepted``; the caller's *role* is
M1's, checked with ``authorize`` on the action section 3 marks the operation with. ``ACTIONS`` is
the kernel's declaration, registered with M1's registry at app start -- an unregistered action is
refused, so adding an operation here without declaring its action fails closed.

**The edit lock** (P3S-9). ``oaf_kernel.editlock`` decides (120 s lease, renewed every 30 s,
expired locks free to anyone, admin takeover) and ``locks.PostgresLockStore`` compare-and-sets on
``edit_locks.version``. ``createAgent``'s and ``copyAgent``'s caller start holding it. Every draft
write and publish re-checks a **live** lock with the service clock: a holder whose lease ran out
gets ``agent.lock_not_held``. The meta assistant's run instead **takes** the lock on each draft
write and on its confirmed publish (free, lapsed or its user's own), because nothing renews its
lease while a person approves (oaf-api#602, ``_take_for_assistant``).

**The re-check holds the lock row to the commit.** Inside the transaction that writes, after every
other lock it takes (the agent row, and for publish M4's defaults row: always in that order, so no
two of these paths wait on each other in a cycle), the ``edit_locks`` row is read ``FOR UPDATE``
and only then is the clock read and the holder and lease checked. A takeover, acquire, renewal or
release writes that same row, so it either commits first and the write sees the new holder, or
waits for the write to commit. A publish that waited on the defaults row past its lease reads the
clock after the wait and is refused.

**A published agent has a draft too** (OpenAgenticFramework#597): edits go to the draft of the
next version while the live version keeps serving, and publish makes the next version. So the lock
and the draft writes refuse no state but a deleted one. ``authorize`` decides
whether this caller has any standing on this agent at all: ``agent.edit`` is ``shareable``, so
below admin a caller reaches what it created or what is shared with it and anything else is
``auth.forbidden``. Only then does the lock speak. Collapsing the last two would tell a builder
with no access to "wait for the lock", which is a wait that could never end.

**What publish freezes, and what it refuses.** ``publishAgent`` resolves the model through M4,
runs M7's ``validate_settings`` against the release's engine descriptor, and refuses a draft that
names a bound connection of its own with ``agent.setting_unsupported`` -- a definition carrying
one would reach a box that cannot honour it.

**Child agents and knowledge (slice 2 of oaf-api#47).** Each child agent the draft names is pinned
to its current published version (``agent.child_not_published`` otherwise, also for one the
publisher cannot read), and the pin is recorded in ``version_references`` in the publish's own
transaction, so the child cannot be deleted while the parent version pins it. The child rows are
held ``FOR SHARE`` until the commit, so a concurrent stop or delete of a child either commits
first (and the publish is refused) or waits. A draft's knowledge set must be ``ready``
(``agent.knowledge_not_ready``), and its mode is decided by ADR 0005 rule 1 against the smallest
known context window of the pinned models.

**Lock order, every path.** Publish, stop and delete first take the agent's own lifecycle lock
(``_LOCK_LIFECYCLE``, shared with M11; only the agent being changed, never a child's, so no path
waits on a second agent's lifecycle lock). Then agent rows (by id, the one written ``FOR
UPDATE``, children ``FOR SHARE``), then M4's defaults row (publish only), then the
``edit_locks`` row. The four lock operations take the agent row ``FOR SHARE`` and then the lock
row, in one transaction, and read the clock after both, so a lock is never acquired on an agent
a concurrent publish or delete is changing, a renewal is judged by the time after its wait, and a
takeover audits the holder it actually replaced.

**Slice 2 (S10-5, S10-6): tools and one connection.** A draft names tools of M5's built-in
catalogue, each at an exact schema version (``updateAgentDraft`` resolves one left out to the
newest, and refuses an unknown one with ``tool.version_not_found``). Publish pins them with
``M05.pin_tools`` and freezes each pin with its ``approval_off`` and ``safe_after_untrusted``. The
agent's one bound connection is the ``git`` engine setting's, checked with ``M05.check_usable``
and recorded as ``bound_connection_ids``. Refused with ``agent.setting_unsupported``: a built-in
``files.*`` or ``git.*`` tool with no ``git`` setting (``tools[n]``), a tool needing a
connection kind the bound connection is not (``tools[n]``), and a ``git`` setting that is
malformed or names a connection that is not ``github_token`` (``engine_settings.git``). Tools on a
model without the ``tools`` capability are ``agent.model_lacks_capability``.

Zero tests is a pass: there is nothing to run and nothing to override. The frozen definition is
written in the same transaction as the state change, so an agent is never published without the
version it points at.
"""

import hashlib
import json
import logging
import math
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, cast

from oaf_kernel.agent_input import input_schema_problem
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    RunScope,
    Target,
    TargetRef,
    serving_bound_targets,
    serving_operation,
)
from oaf_kernel.contracts.m04_providers import ModelDefaults
from oaf_kernel.contracts.m05_tools import (
    AssignmentTarget,
    ConnectionInfo,
    NewerTool,
    PinnedTool,
    ToolDescriptor,
    ToolRef,
)
from oaf_kernel.contracts.m06_agents import (
    ERROR_CODES,
    IDLE_PAUSE_DEFAULT_S,
    AgentConfiguration,
    AgentDefinitionDoc,
    AgentEngineSettings,
    AgentLimits,
    AgentVersionRef,
    ApprovalView,
    ChangeClass,
    FrozenAgent,
    HostGrant,
    HostGrantCreate,
    KnowledgeMode,
    MemorySettings,
    ModelChoice,
    ModelSettings,
    NewerAgent,
    PinnedAgentTool,
    Referrer,
    check_allowed_host,
    check_host_name,
    default_limits,
)
from oaf_kernel.contracts.m06_agents import (
    AgentExample as KernelExample,
)
from oaf_kernel.contracts.m07_engines import (
    EngineDescriptor,
    get_engine_in,
    validate_settings,
)
from oaf_kernel.contracts.m09_orchestrator import (
    ConfirmedCall,
    LedgerEntry,
    PendingAction,
    classify_call,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import scoped_transaction
from oaf_kernel.editlock import (
    LOCK_LEASE,
    MAX_ATTEMPTS,
    Acquire,
    LockConflict,
    LockState,
    NotHeld,
    Refuse,
    Renew,
    decide_acquire,
    decide_renew,
    decide_takeover,
    is_expired,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, parse_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import MAX_LIMIT, PageParams, decode_cursor, encode_cursor
from oaf_kernel.providers.structured import check_schema as _runtime_check_schema
from oaf_kernel.providers.types import ModelInfo, ProviderProtocol
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.change_risk import approval_covers
from oaf_api.m05_tools.catalogue import ASSISTANT_ONLY, assistant_only
from oaf_api.m05_tools.release_generations import (
    CurrentGeneration,
    current_generation_or_none,
    hold_generation,
    recorded,
)
from oaf_api.m06_agents.draft_access import DRAFT_ACTIONS, draft_readers, permitted
from oaf_api.m06_agents.export import export_agents
from oaf_api.m06_agents.host_grants import (
    delete_grant,
    grant_hosts,
    insert_grant,
    listed_hosts,
    select_grants,
)
from oaf_api.m06_agents.locks import (
    held_lock,
    insert_free_lock,
    load_lock,
    read_lock,
    release_lock_if,
    store_lock_if,
)
from oaf_api.m06_agents.robots import hold_robots, pick_seed, suggest_seeds
from oaf_api.m06_agents.specialisations import SPECIALISATIONS, seed_for
from oaf_api.m06_agents.types import (
    AGENT_ACTIONS,
    MEMORY_PREVIEW_CHARS,
    Agent,
    AgentAction,
    AgentDraftChange,
    AgentMemory,
    AgentModelChoice,
    AgentPage,
    AgentRobot,
    AgentRobots,
    AgentRobotSeeds,
    AgentSummary,
    AgentTool,
    AgentToolChoice,
    AgentVersion,
    AgentVersionPage,
    AgentVersionSummary,
    DraftExample,
    Engine,
    EngineChoice,
    EnginePage,
    GitSetting,
    Lock,
    MigrationCandidate,
    MigrationCandidateStatus,
    NewerToolVersion,
    NewerVersion,
    NewerVersions,
    SpecialisationPage,
    WorkflowMemoryEntry,
)
from oaf_api.trigger_pin import bound_trigger_pin, pins
from oaf_api.trigger_repair import MARK_PENDING, PendingMoves

__all__ = [
    "AgentAudit",
    "Authorizes",
    "ConnectionChecks",
    "Engines",
    "FileReads",
    "ModelLookup",
    "PostgresAgents",
    "ToolLookup",
]

logger = logging.getLogger(__name__)

SCHEMA = "m06_agents"

# The actions of M06 section 3, as the kernel declares them.
READ = "agent.read"
EDIT = "agent.edit"
PUBLISH = "agent.publish"
STOP = "agent.stop"
DELETE = "agent.delete"
COPY = "agent.copy"
TAKEOVER = "agent.lock_takeover"
TEST = "agent.test"
#: Starting a run of a published version: M09's ``startRun`` asks M1 for it under the caller's
#: credential (the kernel's M06 ``ACTIONS``).
RUN = "agent.run"

#: Section 3's draft-side operationIds and the action each checks: the route table M1 confines the
#: assistant's run (``allowed_operations``) and an undo context by (oaf-api#53; M8's
#: ``OPERATION_ACTIONS``, the same). Declared with the registry in ``app.py``.
OPERATION_ACTIONS: dict[str, str] = {
    "listAgents": READ,
    "getAgent": READ,
    "listAgentVersions": READ,
    "getAgentVersion": READ,
    "getAgentNewerVersions": READ,
    "createAgent": EDIT,
    "updateAgentDraft": EDIT,
    "acquireAgentLock": EDIT,
    "renewAgentLock": EDIT,
    "releaseAgentLock": EDIT,
    "takeOverAgentLock": TAKEOVER,
    "publishAgent": PUBLISH,
    "startAgentTestRun": TEST,
    "stopAgent": STOP,
    "copyAgent": COPY,
    "deleteAgent": DELETE,
    # Free robots for the New agent dialog and "Another robot": a person's create or edit, with
    # no target, the right ``createAgent`` asks for.
    "suggestAgentRobots": EDIT,
    # The robots of agents a screen names (runs, approvals, a diagram), readable or not: what a
    # member of the workspace may do with ``listAgents``, the right asked with no target.
    "lookupAgentRobots": READ,
}

#: The reads of section 3 whose Kinds column lists ``run (on-behalf-of)`` and that read the
#: user's own view of agents (oaf-api#562): the assistant's ``agents.list``, ``agents.get`` and
#: ``agents.get.version``. ``agent.read``'s ``pinned_child`` scope describes a run's children, not
#: what its user may see, so M1 decides these for the assistant's run by its user's ceiling alone
#: (``ActionRegistry.declare_user_reads``). ``listAgentVersions`` is not one: no tool wraps it.
USER_READS: dict[str, str] = {
    "listAgents": READ,
    "getAgent": READ,
    "getAgentVersion": READ,
}

#: What M05 may ask M1 about the assistant's **user** while its run serves these (oaf-api#686,
#: ``ActionRegistry.declare_user_checks``): the connections the draft binds are the person's to
#: use, and reading their kind and runner fitness is ``connection.read`` on the same connections.
USER_CHECKS: dict[str, frozenset[str]] = {
    "publishAgent": frozenset({"connection.use", "connection.read"}),
    "startAgentTestRun": frozenset({"connection.use", "connection.read"}),
}

#: An agent test's boundary prefix (rules 7).
TEST_PREFIX = "atst"
#: A test snapshot's boundary prefix, the one the kernel's fake M6 and M9's ``version_ref`` use.
SNAPSHOT_PREFIX = "snap"

#: The engine setting a reasoning strategy is (M07 ruling 2; the kernel's fake M6 spells it so).
REASONING_SETTING = "reasoning_strategy"

#: Gaps 4 (P3S-10): a new agent's limits. The run time is the one-shot default; a draft leaves it
#: unset and the frozen definition takes the default of its kind.
DEFAULT_LIMITS = default_limits(long_lived=False)
#: The ``version_references.referrer_kind`` a test snapshot retains its child versions under.
SNAPSHOT_REFERRER = "test_snapshot"

# Credential kinds each operation admits (section 3's Kinds column; section 2's table for the two
# reads). One table rather than a check per method: the narrow ones are narrow on purpose and
# collapsing them would quietly widen them.
#
# ``run`` on a draft write or a lock operation is the meta assistant's ``run (on-behalf-of)``
# (oaf-api#53): M1's ``authorize`` admits a run only on behalf of a user and only for an operation
# in its list (R12), so a plain run credential is refused there. No other write admits ``run``.
_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_ASSISTED: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
_LOCK: frozenset[CredentialKind] = frozenset({"session", "run"})
_WITH_DELEGATION: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})
#: The three reads the assistant's tools wrap (``agents.list``, ``agents.get``,
#: ``agents.get.version``; section 3 lists ``run (on-behalf-of)`` for each, oaf-api#562). As on the
#: writes, M1 admits a run only on behalf of a user, only while serving an operation in its list,
#: and with that user's permissions as the ceiling, so a plain run is refused there.
_ASSISTED_READ: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation", "run"})
KINDS: dict[str, frozenset[CredentialKind]] = {
    "list_agents": _ASSISTED_READ,
    "get_agent": _ASSISTED_READ,
    "create_agent": _ASSISTED,
    "update_agent_draft": _ASSISTED,
    # The meta assistant's ``run (on-behalf-of)`` publishes and freezes a test snapshot only with
    # an approved action for exactly that call (section 3, R14, R26; ``_consume_approval``).
    "publish_agent": _ASSISTED,
    # ``migrateAgentGeneration`` (OpenAgenticFramework#35): a person's act; no assistant tool
    # wraps it, so a run is not admitted.
    "migrate_agent_generation": _PUBLIC,
    # Section 2: a run reaches a pinned child, and a trigger firing is a job (ruling R6) that
    # reaches the one agent version its own trigger pins (``trigger_pin``, oaf-kernel#218).
    "get_frozen": frozenset({"run", "session", "api_key", "delegation", "job"}),
    "current_published": frozenset({"run", "session", "api_key", "delegation", "job"}),
    # Section 2, phase 3: M4's ``deleteProvider`` asks it, under the caller's own credential, and
    # that operation admits these two.
    "count_versions_using_provider": _PUBLIC,
    # M5's ``getConnection`` asks it under the caller's own credential (oaf-ui#138).
    "agents_naming_connection": frozenset({"session", "api_key", "delegation"}),
    # The lock operations (section 3 *Edit lock*): a person at a screen, and the meta assistant's
    # ``run (on-behalf-of)``, which holds the lock as its user (oaf-api#53). Take-over stays a
    # person's.
    "acquire_lock": _LOCK,
    "renew_lock": _LOCK,
    "release_lock": _LOCK,
    "take_over_lock": frozenset({"session"}),
    "stop_agent": _PUBLIC,
    # A person's (OpenAgenticFramework#597): the assistant never makes another version live.
    "rollback_agent": _PUBLIC,
    # M9's gate, under the assistant's own run (OpenAgenticFramework#597): a read, writes nothing.
    "classify_change": frozenset({"run"}),
    "copy_agent": _PUBLIC,
    "delete_agent": _PUBLIC,
    # ``suggestAgentRobots``: a person's screen, or their API key. No assistant tool wraps it; the
    # assistant's creates get a free robot from ``createAgent`` itself.
    "suggest_robots": _PUBLIC,
    # ``lookupAgentRobots``: the kinds of ``listAgents``. No assistant tool wraps it.
    "lookup_robots": _ASSISTED_READ,
    "list_versions": _WITH_DELEGATION,
    "get_version": _ASSISTED_READ,
    "newer_versions_of_draft": _PUBLIC,
    # Section 2: M8 and M14 record what their published versions pin, in process, under the
    # publisher's credential; ``newer_versions`` is read by the same screens.
    "add_references": _PUBLIC,
    # M8's publish, in its own write transaction, under the publisher's credential: a person's,
    # or the meta assistant's ``run (on-behalf-of)`` after a confirmation (contract M08).
    "add_references_in": frozenset({"session", "api_key", "run"}),
    # M8's ``deleteWorkflow``, in its own transaction (session, api_key).
    "release_references_in": _PUBLIC,
    "release_references": _PUBLIC,
    "newer_versions": _WITH_DELEGATION,
    # Section 2 (slice 2 of oaf-api#47). ``freeze_draft_for_test`` sits behind the test-run
    # routes; their ``run (on-behalf-of)`` waits with the meta assistant (oaf-api#53), so only a
    # person's credentials freeze. ``get_test_snapshot`` is M9's read at every claim, under the
    # test run's own ``run`` credential or the starter's. ``approval_view`` is M9's, inside
    # ``createPendingAction``.
    "freeze_draft_for_test": _ASSISTED,
    "get_test_snapshot": frozenset({"run", "session", "api_key"}),
    "approval_view": frozenset({"run", "session", "api_key"}),
    "list_specialisations": _PUBLIC,
    # The release's engine catalogue (oaf-api#487): platform data, read by the same screen that
    # reads the specialisations, so the same kinds.
    "list_engines": _PUBLIC,
    # The run's starter, or the run itself at its end, lets go of a snapshot's child versions.
    "release_test_snapshot": frozenset({"run", "session", "api_key"}),
    # M2's owner export (section 2): the owner's own session, checked against ``tenancy.export``.
    "export_for_tenant": frozenset({"session"}),
    # OpenAgenticFramework#55: M9's call when a person answers **Always for this agent**, under
    # that person's session, so the edit-rights check is theirs.
    "add_host_grant": frozenset({"session"}),
    # ``listAgentHostGrants`` and ``revokeAgentHostGrant``: a person's, or their API key's.
    "list_host_grants": _PUBLIC,
    "revoke_host_grant": _PUBLIC,
}

#: ``startRun``'s credential kinds (contract M09, section 3), the operation M1's ``agent.run`` is
#: asked for. Its ``run`` kind is a run starting one of its own pinned children, never a caller
#: starting this agent, so it is not one here.
_START_RUN_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})

#: ``allowed_actions``: each answer, the credential kinds its operation admits (``KINDS``) and the
#: action M1 is asked on the agent, as that operation asks them. ``draft`` and ``copy`` are
#: decided by ``draft_readers``' rule and ``may_copy``.
_ALLOWED: tuple[tuple[AgentAction, frozenset[CredentialKind], str], ...] = (
    ("edit", KINDS["update_agent_draft"], EDIT),
    ("test", KINDS["freeze_draft_for_test"], TEST),
    ("run", _START_RUN_KINDS, RUN),
    ("publish", KINDS["publish_agent"], PUBLISH),
    ("stop", KINDS["stop_agent"], STOP),
    ("delete", KINDS["delete_agent"], DELETE),
)

#: M2's owner action the export is checked with (contract M02, ``tenancy.export``).
EXPORT_ACTION = "tenancy.export"

#: The agent's lifecycle lock, shared with M11 (oaf-triggers ``agent_targets.AGENT_LIFECYCLE_KEY``,
#: the same expression character for character). ``publishAgent``'s write, ``stopAgent`` and
#: ``deleteAgent`` take it as their first statement and hold it to the commit; M11 takes it before
#: it creates or enables an agent trigger, or follows a publish, and reads ``current_published``
#: while holding it. So M11 never writes a trigger against a state of the agent that a publish or
#: stop is about to replace: the change commits first and M11 reads it, or M11 commits first and
#: the change's own ``set_triggers_enabled_for`` call finds that trigger. Advisory locks are per
#: database, which is what makes this hold across the two services. Taken before the agent row,
#: and no path here takes it after any row lock, so it adds no lock-order cycle. Keyed on the
#: scope's tenant (two tenants never wait on each other) and the canonical ``agt_`` id.
_LOCK_LIFECYCLE = text(
    "SELECT pg_advisory_xact_lock(hashtextextended('oaf.agent_lifecycle:' || "
    "current_setting('app.tenant_id') || ':' || :agent, 0))"
)


#: ``_LOCK_TRIGGER_MOVE`` below without the wait: a repair skips an agent being moved now.
_TRY_TRIGGER_MOVE = text(
    "SELECT pg_try_advisory_xact_lock(hashtextextended('oaf.agent_trigger_move:' || "
    "current_setting('app.tenant_id') || ':' || :agent, 0))"
)

#: The agent's entry-point move lock (OpenAgenticFramework#597, ``_follow_live``): held from the
#: re-read of the live version until M11 answers, so two moves of one agent never cross. Taken by
#: nothing else, in a transaction that holds no other lock, so it can wait in no cycle.
_LOCK_TRIGGER_MOVE = text(
    "SELECT pg_advisory_xact_lock(hashtextextended('oaf.agent_trigger_move:' || "
    "current_setting('app.tenant_id') || ':' || :agent, 0))"
)


async def _hold_lifecycle(conn: AsyncConnection, agent_id: str) -> None:
    """Take the agent's lifecycle lock for the rest of this transaction (``_LOCK_LIFECYCLE``).
    A malformed id is ``agent.not_found``, the answer the row read would give."""
    canonical = from_uuid(_names_nothing(agent_id), "agt")
    await conn.execute(_LOCK_LIFECYCLE, {"agent": canonical})


#: Section 4's event types this task writes.
EVENT_CREATED = "agents.agent.created"
EVENT_DELETED = "agents.agent.deleted"
EVENT_PUBLISHED = "agents.version.published"
EVENT_STOPPED = "agents.agent.stopped"
EVENT_ROLLED_BACK = "agents.version.rolled_back"

_AGENT_COLUMNS = (
    "id, name, prompt, guidelines, model_provider_id, model_name, engine_id, engine_version, "
    "engine_settings, max_run_time_s, state, current_version, draft_revision, created_by, "
    "created_at, updated_at, "
    # Read with the row rather than asked for one at a time: an extra round trip each is a chance
    # to read a row the publish is no longer about.
    "tools, child_agents, bound_connection_ids, knowledge_set_id, "
    # Memory: conversation (slices 3 and 4, S30-1) and notes with their scope (oaf-api#50) are
    # served and frozen; ``summary_only`` refuses conversation memory at publish.
    "memory_conversation, memory_notes, notes_scope, summary_only, "
    # The rest of the profile (slice 3 of oaf-api#47; the avatar, oaf-api#487).
    "avatar_file_id, "
    # The robot's seed and key (``robots.py``): metadata, read with the row, never draft content.
    "avatar_seed, robot_key, "
    "specialisation, role, purpose, background_knowledge, examples, reasoning_strategy, "
    "creativity, max_tokens, fallback, runner_labels, allowed_hosts, output_schema, max_steps, "
    "max_spend, long_lived, idle_pause_s, "
    # The input the agent declares (OpenAgenticFramework#593).
    "input_schema, "
    # Changing a published agent (OpenAgenticFramework#597).
    "first_published_at, last_live_version"
)

# The draft fields the slice can set, mapped to the column each writes. A whitelist, because the
# names go into an UPDATE statement: a field that is not here cannot reach the database, whatever
# a request body carries.
_SETTABLE: dict[str, tuple[str, ...]] = {
    "name": ("name",),
    "prompt": ("prompt",),
    "guidelines": ("guidelines",),
    "model": ("model_provider_id", "model_name"),
    "engine": ("engine_id", "engine_version"),
    "engine_settings": ("engine_settings",),
    "tools": ("tools",),
    "memory": ("memory_conversation", "memory_notes", "notes_scope"),
    "max_run_time": ("max_run_time_s",),
    "child_agents": ("child_agents",),
    "role": ("role",),
    "purpose": ("purpose",),
    "avatar_file_id": ("avatar_file_id",),
    "avatar_seed": ("avatar_seed", "robot_key"),
    "background_knowledge": ("background_knowledge",),
    "examples": ("examples",),
    "reasoning_strategy": ("reasoning_strategy",),
    "creativity": ("creativity",),
    "max_tokens": ("max_tokens",),
    "fallback": ("fallback",),
    "connections": ("bound_connection_ids",),
    "runner_labels": ("runner_labels",),
    "allowed_hosts": ("allowed_hosts",),
    "output_schema": ("output_schema",),
    "input_schema": ("input_schema",),
    "summary_only": ("summary_only",),
    "max_steps": ("max_steps",),
    "max_spend": ("max_spend",),
    "long_lived": ("long_lived",),
    "idle_pause": ("idle_pause_s",),
}

#: The json-array draft columns ``_assignments`` writes as json, from the field that names each.
_JSON_LISTS: dict[str, str] = {
    "examples": "examples",
    "connections": "bound_connection_ids",
    "runner_labels": "runner_labels",
    "allowed_hosts": "allowed_hosts",
}

#: The descriptor setting an engine lists when it renders a run's conversation (M07, the minimal
#: engine from ``minimal@0.3.0``; M06 *Publish in slices 3 and 4*, S30-1).
CONVERSATION_SETTING = "memory.conversation"
#: The descriptor setting an engine lists when it reads and saves an agent's notes (oaf-api#50).
NOTES_SETTING = "memory.notes"

#: The engine setting that names the run's checkout and its one connection (S10-4, S10-6).
GIT_SETTING = "git"
#: Built-in tools that work only on a checkout, so only on an agent with the ``git`` setting
#: (S10-6). Only a built-in: a package tool whose id starts the same way, such as ``oaf/builtin``'s
#: ``files.save_artifact``, stores through M18 and needs no checkout (OpenAgenticFramework#740).
CHECKOUT_TOOL_PREFIXES = ("files.", "git.")


def _needs_checkout(descriptor: ToolDescriptor) -> bool:
    """A built-in ``files.*`` or ``git.*`` tool: it runs over the run's checkout (S10-6)."""
    return descriptor.source == "builtin" and descriptor.tool_id.startswith(CHECKOUT_TOOL_PREFIXES)


#: The one connection kind the ``git`` setting may name in slice 2 (S10-1, S10-4).
GIT_CONNECTION_KIND = "github_token"

#: ``details.reason`` on the ``agent.setting_unsupported`` an installation turns off, as opposed
#: to one the engine cannot do or a stored value that is the wrong shape (oaf-api#704). Only this
#: cause has an operator action, so only this cause carries a ``reason``.
INSTALLATION_SETTING_OFF = "installation_setting_off"
#: The environment variable that turns ``input_schema`` on, named in that refusal's ``details``
#: so the answer carries the fix. ``Settings.agent_input_schema`` under its ``OAF_`` prefix.
INPUT_SCHEMA_FLAG = "OAF_AGENT_INPUT_SCHEMA"


def _numeric_version(version: str) -> tuple[int, ...] | None:
    """``"1.2.3"`` as ``(1, 2, 3)``; ``None`` for anything that is not dot-separated digits."""
    parts = version.split(".")
    if not all(part and part.isascii() and part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


#: The engine a draft starts on when the release ships several (M06 *createAgent*; glue#378).
DEFAULT_ENGINE_ID = "minimal"


def _default_engine(descriptors: tuple[Any, ...]) -> Any | None:
    """The draft's default engine, at its newest version: the release's only engine id, or
    ``minimal`` when the release names several and ``minimal`` is one of them.

    ``None`` when the release names no engine, several engine ids none of which is ``minimal``,
    or versions of the chosen id that do not order (a creator then picks, rather than this
    guessing which one is newest).
    """
    if len({d.engine_id for d in descriptors}) > 1:
        descriptors = tuple(d for d in descriptors if d.engine_id == DEFAULT_ENGINE_ID)
    if not descriptors:
        return None
    if len(descriptors) == 1:
        return descriptors[0]
    keyed: list[tuple[tuple[int, ...], Any]] = []
    for descriptor in descriptors:
        key = _numeric_version(descriptor.version)
        if key is None:
            return None
        keyed.append((key, descriptor))
    return max(keyed, key=lambda pair: pair[0])[1]


class Authorizes(Protocol):
    """The permission check, M1's. Named by module number rather than by its package: the
    database-access lint reads every name in this file and would take the package path for a
    reference to another module's schema (oaf-kernel#56).

    **Every call here names its target**, which is what makes the four actions behave as section 3
    declares them. M06's ``ActionSpec``s are ``shareable=True``, and ``agent.read`` and
    ``agent.run`` carry ``run_scope="pinned_child"``; both of those are decided from the target and
    neither can be decided without one. Passing ``None`` would silently admit every credential the
    role gate admits -- and would make a ``run`` credential's reach **wider** than the contract,
    because the scope check is the only thing that bounds it.

    ``register_resource`` is how an agent becomes a shareable thing M1 knows the creator of
    (``M01.register_resource``: "agents are shareable things (creator, team shares)"). Without it
    ``_may_use`` finds no creator and a builder could not read the agent it had just made.
    """

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]: ...

    async def reach(self, ctx: TenantContext, action: str, kind: str) -> frozenset[str] | None: ...

    async def register_resource(self, ctx: TenantContext, ref: TargetRef) -> None: ...


class AgentAudit(Protocol):
    """M13's tenant audit stream, the one call this module makes into it."""

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


#: How many of the tenant's providers a refused draft ``model`` names (OpenAgenticFramework#573).
MODEL_REFUSAL_PROVIDERS = 20


class ModelLookup(Protocol):
    """What this module uses of M4 at publish: the chosen model, and the protocol its provider
    speaks. Both are needed, and for different checks -- the model for what the engine can do with
    it, the protocol for whether the engine can speak to it at all."""

    async def get_model(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelInfo: ...

    async def get_provider_protocol(
        self, ctx: TenantContext, provider_id: str
    ) -> ProviderProtocol: ...

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        """M4's ``get_defaults``: a new agent's model, and the tenant's fallback order."""
        ...

    async def list_provider_names(self, ctx: TenantContext) -> list[tuple[str, str]]:
        """M4's ``listProviders`` as ``(id, name)``, at most ``MODEL_REFUSAL_PROVIDERS`` of them:
        what a refused draft ``model`` names so its caller can correct it
        (OpenAgenticFramework#573)."""
        ...


class ToolLookup(Protocol):
    """What this module uses of M5's catalogue (contract M06 *Depends on*: ``M05.describe_tool``,
    ``M05.pin_tools``): the descriptor of one schema version, the newest one of a tool (a draft
    that names no version), and the pins publish freezes. Slice 2's catalogue is the static
    built-in one (S10-2)."""

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor: ...

    async def latest_tool(self, ctx: TenantContext, tool_id: str) -> ToolDescriptor: ...

    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]: ...

    async def newer_versions(self, ctx: TenantContext, pins: list[PinnedTool]) -> list[NewerTool]:
        """``getAgentNewerVersions``' tool half: a newer schema version for each pin, offered."""
        ...


class ConnectionChecks(Protocol):
    """What publish uses of M5's connections (S10-6): ``check_usable`` -- the publisher holds
    ``connection.use`` on the ``git`` setting's connection -- and ``get_connection`` for its kind.
    Neither carries a secret or a handle back into this module's rows."""

    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None: ...

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo: ...

    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None:
        """ADR 0017 point 12: none of these enters the box when the agent runs on runner labels
        (``connection.enters_box_on_remote_runner``)."""
        ...


class ProviderPins(Protocol):
    """M4's ``hold_providers_for_pin``: inside publish's write transaction, take the tenant's
    model-defaults row lock and check the pinned providers still exist (oaf-api#47, carried from
    oaf-api#456), so a publish and ``deleteProvider`` are serialised."""

    async def hold_providers_for_pin(
        self, conn: AsyncConnection, ctx: TenantContext, provider_ids: Sequence[str]
    ) -> None: ...


class ApprovedActions(Protocol):
    """``M09.consume_approved_action`` (section 1's dependency table), and ``get_pending_action``
    for the check that comes before a test run is started (``freeze_approved_draft_for_test``)."""

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None: ...

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction: ...

    async def get_operation(self, ctx: TenantContext, key: str) -> LedgerEntry:
        """M09 ``getOperation`` under the run's own credential: the write boundary's record of
        what the gate classified and how it was answered (OpenAgenticFramework#597)."""
        ...


#: Who may have answered an ``assistant_change`` for it to be used (M09 R25): a person, a
#: permitted API caller, or the workspace's *act without asking* setting at creation
#: (OpenAgenticFramework#572), never its deadline. M9's own rule (``CONSUMABLE_BY``), read here
#: only to refuse early, so it must admit every answer M9's use admits.
_APPROVED_BY: frozenset[str] = frozenset({"session", "api_key", "approval_link", "setting"})


@dataclass(frozen=True)
class TestSnapshot:
    """A draft frozen for ``startAgentTestRun``: the snapshot, and for the meta assistant's run
    the call and content hash its approval is used up for once M9 has started the run
    (``use_test_approval``). ``call`` is ``None`` for a person's credential, which needs none."""

    snapshot_id: str
    call: ConfirmedCall | None = None
    content_hash: str | None = None


class FollowsTriggers(Protocol):
    """M11's ``set_triggers_enabled_for`` (contract M11 section 2; ``TriggersInternalV1`` on
    ``oaf-triggers``' internal listener, oaf-triggers#30): publish turns the agent's triggers on
    at the new version, stop and delete turn them off. Called **after** the change commits and
    never inside the transaction holding the lifecycle lock, which M11 takes too."""

    async def set_triggers_enabled_for(
        self, ctx: TenantContext, target: TriggerTarget, enabled: bool
    ) -> int: ...


class RunScopes(Protocol):
    """M1's ``run_scope``: the recorded scope of the calling run credential's own run (ruling R37).
    ``get_test_snapshot`` admits a ``run`` credential only for the snapshot its scope names."""

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope: ...


class Engines(Protocol):
    """The engine descriptors of this release (M07 section 1; slice amendment S0-7, the descriptor
    file named by ``OAF_ENGINES_DESCRIPTOR``)."""

    def descriptors(self) -> Sequence[EngineDescriptor]: ...


class FileReads(Protocol):
    """M18's ``get_file`` under the caller's own credential (contract M06 *Depends on*), which is
    how an avatar is admitted (oaf-api#487). It decides ``file.read`` on the file and its owner,
    and answers ``file.not_found`` alike for a file that does not exist and one the caller may not
    read -- the same reader, asked the same way, as a knowledge file source."""

    async def get_file(self, ctx: TenantContext, file_id: str) -> Any: ...


#: The resource kind M1 records an agent under, and the kind a share names (``M01.ACTIONS``).
RESOURCE_KIND = "agent"


def _target(agent_id: str) -> Target:
    """One agent as M1's ``authorize`` takes it: the thing a share names and the thing a run's
    ``child_refs`` is matched against."""
    return Target(ref=TargetRef(kind=RESOURCE_KIND, id=agent_id))


class _VersionAppeared(Exception):
    """A roll back's version appeared after its connections were checked (``_rollback_once``)."""


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _assignment_target(row: Any) -> AssignmentTarget:
    """The agent as M5's ``check_usable`` takes it (OpenAgenticFramework#671): never a version,
    so its assignment covers every version, test run and roll back of it."""
    return AssignmentTarget(target_kind="agent", target_id=from_uuid(row.id, "agt"))


def _json(value: Any) -> str:
    return json.dumps(value)


def _names_nothing(value: str) -> uuid.UUID:
    """The UUID inside an ``agt_`` id, or ``agent.not_found``.

    A malformed id names nothing this tenant has, which is the same fact as an id that names
    nothing, so it is the same answer: ``request.bad_id`` here would tell a caller which of its
    two mistakes it made about a row it may not see either way. The same reading M3 gives a
    malformed secret id and M4 a malformed provider id.
    """
    try:
        return to_uuid(value, "agt")
    except ApiError:
        raise ApiError("agent.not_found", status=404) from None


def _model_of(row: Any) -> AgentModelChoice | None:
    if row.model_provider_id is None:
        return None
    return AgentModelChoice(
        provider_id=from_uuid(row.model_provider_id, "prv"), model_name=row.model_name
    )


def _engine_of(row: Any) -> EngineChoice | None:
    if row.engine_id is None:
        return None
    return EngineChoice(engine_id=row.engine_id, version=row.engine_version)


def _public_engine(descriptor: EngineDescriptor) -> Engine:
    """One descriptor as ``listEngines`` answers it (oaf-api#487).

    Every set is sorted on the way out: a descriptor holds ``frozenset``s, whose iteration order
    is not the file's and not stable between processes, and an unordered list in a public document
    would make two reads of one release differ.
    """
    return Engine(
        engine_id=descriptor.engine_id,
        version=descriptor.version,
        supported_settings=sorted(descriptor.supported_settings),
        supported_provider_protocols=sorted(descriptor.supported_provider_protocols),
        optional_events=sorted(descriptor.optional_events),
        can_resume=descriptor.can_resume,
        needs_workspace=descriptor.needs_workspace,
        needs_git_checkout=descriptor.needs_git_checkout,
    )


def _avatar_of(row: Any) -> str | None:
    """The agent's avatar as a boundary id (``fil_``), or ``None`` (oaf-api#487).

    The column is a plain ``uuid`` and names no foreign key into M18 (rules 4): the id is M18's to
    resolve, and a reader fetches the file through M18's own routes under their own credential.
    """
    return None if row.avatar_file_id is None else from_uuid(row.avatar_file_id, "fil")


def _stored_tools(row: Any) -> list[AgentTool]:
    """The draft's tools as ``updateAgentDraft`` wrote them, or ``agent.setting_unsupported``
    (setting ``tools``) for a stored list that is not that shape.

    A row can reach the table some other way -- a template installed by a later task, a planted
    row -- and a list this module cannot read is refused, never read as empty: reading it as
    empty would publish an agent without tools its draft names.
    """
    try:
        return [AgentTool.model_validate(t) for t in (row.tools or [])]
    except (ValidationError, TypeError):
        raise ApiError(
            "agent.setting_unsupported", status=400, details={"setting": "tools"}
        ) from None


def _agent(row: Any, lock: Lock | None) -> Agent:
    return Agent(
        id=from_uuid(row.id, "agt"),
        name=row.name,
        specialisation=row.specialisation,
        role=row.role,
        purpose=row.purpose,
        avatar_file_id=_avatar_of(row),
        avatar_seed=row.avatar_seed,
        background_knowledge=row.background_knowledge,
        prompt=row.prompt,
        guidelines=row.guidelines,
        examples=[DraftExample(**e) for e in (row.examples or [])],
        model=_model_of(row),
        reasoning_strategy=row.reasoning_strategy,
        creativity=None if row.creativity is None else float(row.creativity),
        max_tokens=row.max_tokens,
        fallback=_stored_fallback(row),
        engine=_engine_of(row),
        engine_settings=AgentEngineSettings(**(row.engine_settings or {})),
        tools=_stored_tools(row),
        child_agents=[c for c in (row.child_agents or []) if isinstance(c, str)],
        connections=[c for c in (row.bound_connection_ids or []) if isinstance(c, str)],
        runner_labels=list(row.runner_labels or []),
        allowed_hosts=list(row.allowed_hosts or []),
        output_schema=row.output_schema,
        input_schema=row.input_schema,
        summary_only=row.summary_only,
        memory=AgentMemory(
            conversation=row.memory_conversation,
            notes=row.memory_notes,
            notes_scope=row.notes_scope,
        ),
        max_run_time=row.max_run_time_s,
        max_steps=row.max_steps,
        max_spend=row.max_spend,
        long_lived=row.long_lived,
        idle_pause=row.idle_pause_s,
        state=row.state,
        current_version=row.current_version,
        first_published_at=row.first_published_at,
        last_live_version=row.last_live_version,
        revision=row.draft_revision,
        lock=lock,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _public_lock(state: LockState | None) -> Lock | None:
    if state is None:
        return None
    return Lock(
        holder=state.holder_user_id,
        acquired_at=state.acquired_at,
        renewed_at=state.renewed_at,
        expires_at=state.renewed_at + LOCK_LEASE,
    )


def _changed_fields(
    before: Agent, after: Agent, fields: Sequence[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A draft update's audit ``before`` and ``after``: the fields the request carried, each with
    its old and its new value (carried from oaf-kernel#171: M15's undo of an assistant draft edit
    rebuilds the inverse from the ``before`` values), plus the revision each side was at."""
    old = before.model_dump(mode="json")
    new = after.model_dump(mode="json")
    names = sorted({_PUBLIC_FIELD.get(f, f) for f in fields})
    return (
        {"revision": old["revision"], **{n: old.get(n) for n in names}},
        {"revision": new["revision"], **{n: new.get(n) for n in names}},
    )


#: The version a caller who may not see the draft is shown (``_shown_version``), as the ``FROM``
#: and ``WHERE`` of a read of ``v`` beside ``agents``: the live one, or for a stopped agent the one
#: that was live.
_SHOWN_VERSION = (
    f"FROM {SCHEMA}.agent_versions v "
    f"WHERE v.tenant_id = {SCHEMA}.agents.tenant_id AND v.agent_id = {SCHEMA}.agents.id "
    f"AND v.version = CASE WHEN {SCHEMA}.agents.state = 'published' "
    f"AND {SCHEMA}.agents.current_version IS NOT NULL THEN {SCHEMA}.agents.current_version "
    f"ELSE {SCHEMA}.agents.last_live_version END"
)
_SHOWN_DEFINITION = f"(SELECT v.definition {_SHOWN_VERSION})"

#: ``agents_naming_connection``'s one statement: each agent whose draft names connection ``:c``
#: (``draft_hit``: its connections or its ``git`` setting's) or whose shown version does
#: (``shown_hit``, read as ``shown_definition``). The live version is that same version while the
#: agent is published, so ``live_hit`` needs no second read of ``agent_versions``. ``OFFSET 0``
#: keeps ``named`` from being inlined: inlined, the planner copies ``_SHOWN_DEFINITION`` into each
#: expression that reads ``shown_definition``, up to seven lookups per row instead of one.
_NAMING_CONNECTION = text(
    "SELECT id, name, draft_hit, shown_hit, shown_definition, "
    "  state = 'published' AND current_version IS NOT NULL AND shown_hit AS live_hit "
    "FROM (SELECT *, coalesce(shown_definition -> 'bound_connection_ids', '[]'::jsonb) "
    "    @> jsonb_build_array(CAST(:c AS text)) "
    f"  OR shown_definition -> 'engine_settings' -> '{GIT_SETTING}' ->> 'connection_id' = :c "
    "    AS shown_hit "
    "  FROM (SELECT id, name, state, current_version, created_at, "
    "    coalesce(bound_connection_ids, '[]'::jsonb) @> jsonb_build_array(CAST(:c AS text)) "
    f"    OR engine_settings -> '{GIT_SETTING}' ->> 'connection_id' = :c AS draft_hit, "
    f"    {_SHOWN_DEFINITION} AS shown_definition "
    f"    FROM {SCHEMA}.agents WHERE state <> 'deleted' OFFSET 0) named"
    ") hits WHERE draft_hit OR shown_hit ORDER BY created_at, id"
)


def _listing(where: str, search: bool, drafts: str = "TRUE") -> str:
    """``listAgents``'s one statement: the agents ``where`` keeps that the caller is shown, each
    with ``shown_definition`` and ``shown_content_hash``. ``drafts`` is the SQL condition for the
    agents whose draft the caller may see: those are always shown, any other only when it has a
    shown version. With ``search``, the name the caller is shown must match ``:q``: the draft's
    (``q_draft``) or the shown version's (``q_shown``). All of it is decided before ``LIMIT``, so a
    row left out never counts towards a page.

    The shown version is read once per row, its definition and its hash together: while the agent
    is published it is the live version. The lateral's ``LIMIT 1`` keeps it one lookup by key per
    row, never a join over every version. ``OFFSET 0`` keeps the outer filter out of ``listed``.
    The inner ``ORDER BY`` lets the ``(tenant_id, created_at, id)`` index hand rows over in page
    order, so ``LIMIT`` still ends the scan early instead of reading every agent before a sort."""
    q_draft = q_shown = "TRUE"
    if search:
        q_draft = "name ILIKE :q"
        q_shown = "COALESCE(shown_definition -> 'configuration' ->> 'name' ILIKE :q, FALSE)"
    return (
        f"SELECT *, {q_draft} AS q_draft, {q_shown} AS q_shown "
        f"FROM (SELECT {_AGENT_COLUMNS}, shown_definition, shown_content_hash, "
        f"{drafts} AS sees_draft "
        f"FROM {SCHEMA}.agents LEFT JOIN LATERAL (SELECT v.definition AS shown_definition, "
        f"v.content_hash AS shown_content_hash {_SHOWN_VERSION} LIMIT 1) shown ON TRUE"
        f"{where} ORDER BY created_at, id OFFSET 0) listed "
        f"WHERE CASE WHEN sees_draft THEN {q_draft} "
        f"ELSE shown_definition IS NOT NULL AND {q_shown} END "
        "ORDER BY created_at, id LIMIT :limit"
    )


#: How many rows one ``listAgents`` page reads at most (``list_agents``), and so what it costs: M1
#: decides each row on its own.
_LIST_SCAN = MAX_LIMIT + 1


#: ``listAgents``'s ``created_by`` value for the caller's own agents (oaf-api#125).
CREATED_BY_ME = "me"


def _created_by(value: str, ctx: TenantContext) -> str:
    """The actor id a ``listAgents`` ``created_by`` names: the caller for ``me``, else the value,
    checked as any id received from outside is (rules section 7, ``parse_id``). Any actor prefix
    is accepted, since an agent's author can be a user, an API key or a run; a malformed value is
    400 ``request.bad_id`` rather than a page that is empty because of a typo."""
    if value == CREATED_BY_ME:
        return ctx.actor.id
    return parse_id(value, value.partition("_")[0])


#: ``AgentDraftChange`` field -> the ``Agent`` field that shows it, where the two names differ.
_PUBLIC_FIELD: dict[str, str] = {}


def _summary(row: Any) -> AgentSummary:
    """One ``listAgents`` row, from the agent's row and the version read with it (the live one
    while the agent is published), so a page costs one statement rather than a ``getAgent`` per
    agent."""
    return AgentSummary(
        id=from_uuid(row.id, "agt"),
        name=row.name,
        state=row.state,
        current_version=row.current_version,
        avatar_file_id=_avatar_of(row),
        avatar_seed=row.avatar_seed,
        created_by=row.created_by,
        unpublished_changes=(
            row.state == "published"
            and row.current_version is not None
            and row.shown_definition is not None
            and _unpublished(row, row.shown_content_hash)
        ),
        updated_at=row.updated_at,
    )


def _published_summary(row: Any) -> AgentSummary | None:
    """A listed row for a caller who may not see the draft (``getAgent``'s ``_as_published``):
    the name and avatar of the version ``_shown_version`` names, and never
    ``unpublished_changes``. ``None``, not listed, for a row never published or whose shown
    version cannot be read: the draft's own values are never the fallback."""
    config = _shown_configuration(row.shown_definition)
    if config is None:
        return None
    return _summary(row).model_copy(
        update={
            "name": config.name,
            "avatar_file_id": config.avatar_file_id,
            "unpublished_changes": False,
        }
    )


def _shown_configuration(definition: Any) -> AgentConfiguration | None:
    """The configuration (name, avatar) of the version ``_SHOWN_DEFINITION`` read, for a caller
    who may not see the draft. ``None`` when there is no such version or it cannot be read back:
    the draft's own values are never the fallback."""
    if definition is None:
        return None
    try:
        return FrozenAgent.model_validate(definition).configuration
    except ValidationError:
        return None


def _naming_users(
    rows: Sequence[Any], allowed: set[str], readers: set[str]
) -> tuple[list[tuple[str, str]], int]:
    """``agents_naming_connection``'s answer from its rows, each with ``draft_hit`` (the draft
    names the connection), ``live_hit`` (the live version does) and ``shown_hit`` (the version a
    caller who may not see the draft is shown does, read as ``shown_definition``).

    An agent the caller may not read is only counted, by today's rule (draft or live). One whose
    draft the caller may see (``readers``) is listed by the same rule, under the draft's name. Any
    other is listed only when its shown version names the connection, under that version's name,
    as ``getAgent`` and ``listAgents`` show it; a use by its draft alone is neither listed nor
    counted, so the answer tells such a caller nothing about the draft. A shown version that
    cannot be read back is only counted."""
    listed: list[tuple[str, str]] = []
    hidden = 0
    for row in rows:
        agent_id = from_uuid(row.id, "agt")
        if agent_id not in allowed:
            hidden += bool(row.draft_hit or row.live_hit)
        elif agent_id in readers:
            if row.draft_hit or row.live_hit:
                listed.append((agent_id, row.name))
        elif row.shown_hit:
            config = _shown_configuration(row.shown_definition)
            if config is None:
                hidden += 1
            else:
                listed.append((agent_id, config.name))
    return listed, hidden


def _snapshot(model: Any | None) -> dict[str, Any] | None:
    """What goes in an audit entry's ``before`` or ``after``: the public view, as JSON.

    An ``Agent`` carries no secret -- a draft holds a provider id and never a key (rules 6) -- so
    there is nothing here to redact; ``AuditEntry`` redacts anyway on the way in.
    """
    if model is None or isinstance(model, dict):
        return model
    return dict(model.model_dump(mode="json"))


#: The credential kinds that see a migration candidate's tests on ``listAgentVersions``: those
#: ``listAgentTestResults`` admits. A delegation reads versions but not test outcomes, so its
#: rows carry ``migration_candidate`` null rather than the counts and ``snapshot_id`` it could
#: not open. The wall of the test tables already refuses a delegation (migration 0006); this says
#: so in the service too, and sends no statement for it.
_SEES_TEST_STANDING = frozenset({"session", "api_key"})


async def _migration_candidates(
    conn: AsyncConnection, agent_id: uuid.UUID, versions: Sequence[int]
) -> dict[int, MigrationCandidate]:
    """The newest migration candidate of each of ``versions``, with its tests' standing
    (oaf-ui#138): one statement for the page, whatever its size. Only the agent's current tests
    count; one of them with no outcome on the candidate makes it ``outdated``, as
    ``migrateAgentGeneration`` would then freeze again."""
    if not versions:
        return {}
    rows = (
        await conn.execute(
            text(
                "WITH current_tests AS ("
                f"  SELECT id FROM {SCHEMA}.agent_tests WHERE agent_id = :a"
                "), newest AS ("
                "  SELECT DISTINCT ON (migration_source_version) id, migration_source_version, "
                "  release_generation, created_at "
                f"  FROM {SCHEMA}.agent_test_snapshots "
                "  WHERE agent_id = :a AND migration_source_version = ANY(:vs) "
                "  ORDER BY migration_source_version, created_at DESC, id DESC"
                ") "
                "SELECT n.id, n.migration_source_version, n.release_generation, n.created_at, "
                "  (SELECT count(*) FROM current_tests) AS tests, "
                "  count(DISTINCT r.test_id) AS ran, "
                "  count(*) FILTER (WHERE r.passed) AS passed, "
                "  count(*) FILTER (WHERE NOT r.passed) AS failed, "
                "  count(*) FILTER (WHERE r.id IS NOT NULL AND r.passed IS NULL) AS pending "
                "FROM newest n "
                f"LEFT JOIN {SCHEMA}.agent_test_results r "
                "  ON r.agent_id = :a AND r.snapshot_id = :prefix || replace(n.id::text, '-', '') "
                "  AND r.test_id IN (SELECT id FROM current_tests) "
                "GROUP BY n.id, n.migration_source_version, n.release_generation, n.created_at"
            ),
            {"a": agent_id, "vs": list(versions), "prefix": f"{SNAPSHOT_PREFIX}_"},
        )
    ).all()
    found: dict[int, MigrationCandidate] = {}
    for r in rows:
        status: MigrationCandidateStatus = (
            "outdated"
            if r.ran < r.tests
            else "pending"
            if r.pending
            else "failed"
            if r.failed
            else "passed"
        )
        found[r.migration_source_version] = MigrationCandidate(
            snapshot_id=from_uuid(r.id, SNAPSHOT_PREFIX),
            target_generation=r.release_generation,
            status=status,
            tests_passed=r.passed,
            tests_failed=r.failed,
            tests_pending=r.pending,
            created_at=r.created_at,
        )
    return found


class PostgresAgents:
    """M6's ``AgentDefinitions`` and its slice section 3 operations, over ``m06_agents``."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: AgentAudit,
        authorizer: Authorizes,
        models: ModelLookup,
        engines: Engines,
        *,
        tools: ToolLookup,
        connections: ConnectionChecks,
        pins: ProviderPins | None = None,
        scopes: RunScopes | None = None,
        platform_names: frozenset[str] = frozenset(),
        clock: Callable[[], datetime] | None = None,
        triggers: FollowsTriggers | None = None,
        input_schemas: bool = False,
        generations: CurrentGeneration | None = None,
    ) -> None:
        """``tools`` and ``connections`` are M5's (slice 2, S10-6) and required: a process that
        built M6 without them would refuse every tool for a reason nobody could see.

        ``triggers`` is M11 (oaf-triggers#30). Without it publish and stop do not reach the
        agent's triggers, and ``current_published`` refusing a stopped agent is what stops them,
        as on the factory-first path; the process says so at start."""
        self._engine = engine
        self._audit = audit
        self._authorizer = authorizer
        self._models = models
        self._engines = engines
        self._tools = tools
        self._connections = connections
        self._pins = pins
        self._scopes = scopes
        # M18, bound after construction (``use_files``): this service is built before M18 in
        # ``create_app``, because M18's own files need no agent.
        self._files: FileReads | None = None
        # The installation's own service names: never an agent's allowed host (6.10).
        self._platform_names = platform_names
        self._clock = clock or (lambda: datetime.now(UTC))
        self._triggers = triggers
        # M05's release generations (OpenAgenticFramework#34, ruling U6-11). ``create_app`` always
        # binds them: a draft is checked against the current generation's descriptors and the
        # frozen object records that generation, and a frozen row without one is
        # ``platform.internal``. Unbound, as in harnesses built before the generations existed,
        # the descriptor file decides and nothing is recorded.
        self._generations = generations
        # Whether a draft may declare a non-null ``input_schema`` (``Settings.agent_input_schema``,
        # OpenAgenticFramework#593 rollout order).
        self._input_schemas = input_schemas
        # A test seam (OpenAgenticFramework#597): awaited after a change commits and before its
        # entry-point move re-reads the agent (``_follow_live``). ``None`` in every process.
        self._before_follow: Callable[[], Awaitable[None]] | None = None
        #: The moves a publish or a roll back still owes M11 (oaf-api#16).
        self.pending_moves = PendingMoves(
            engine,
            authorizer,
            bound=triggers is not None,
            kind="agent",
            prefix="agt",
            table=f"{SCHEMA}.agents",
            action=PUBLISH,
            try_lock=_TRY_TRIGGER_MOVE,
            send=self._send_pending,
            record=self._record_repair,
        )
        #: A test's hook between the roll back's connection check and its lifecycle lock.
        self._before_rollback_lock: Callable[[], Awaitable[None]] | None = None
        # M9's ``consume_approved_action``, bound after construction (``use_approvals``): the
        # client is built after this service in ``create_app``. Unbound, the assistant's publish
        # and test run refuse (503) rather than going ahead unconfirmed.
        self._approvals: ApprovedActions | None = None

    def use_approvals(self, approvals: "ApprovedActions") -> None:
        """Bind M9's approved actions: what the meta assistant's publish and test run use up."""
        self._approvals = approvals

    def use_files(self, files: FileReads) -> None:
        """Bind M18 after construction: M18 is built over M1 and this service is built before it,
        so the process wires the two in that order and hands M18 back here. Until it is bound, a
        draft write that names an avatar refuses (``_file_reads``) rather than storing a file id
        nobody checked the caller could read."""
        self._files = files

    def _file_reads(self) -> FileReads:
        """M18's reader, or ``platform.unavailable``. **Fail closed**: "I could not ask M18" is
        not "the caller may read this file", and storing the id anyway would make an avatar a way
        to point an agent at a file its builder cannot see."""
        if self._files is None:
            logger.error("an avatar was refused: no M18 bound to check the file is readable")
            raise ApiError("platform.unavailable", status=503)
        return self._files

    async def _readable_avatar(self, ctx: TenantContext, file_id: str) -> None:
        """Refuse an avatar the caller cannot read, before anything is written.

        Asked of M18 under the caller's own credential, so a malformed id, a missing file and an
        unreadable one (another tenant's included) are one answer -- the reading
        ``addKnowledgeSource`` already gives a file source.
        """
        try:
            to_uuid(file_id, "fil")
            await self._file_reads().get_file(ctx, file_id)
        except ApiError as exc:
            if exc.code not in ("request.bad_id", "file.not_found", "auth.forbidden"):
                raise
            raise ApiError("file.not_found", status=404) from None

    # --- plumbing ---------------------------------------------------------------------------

    def _known_platform_names(self) -> frozenset[str]:
        """The installation's service names, which an allowed host may never name. **Fail
        closed**: a service built without them cannot tell an internal name from a public one, so
        it refuses to take or freeze any allowed host (``platform.unavailable``) rather than check
        against nothing. ``create_app`` always passes them (``platform_service_names``)."""
        if not self._platform_names:
            logger.error("allowed hosts refused: no platform service names configured")
            raise ApiError("platform.unavailable", status=503)
        return self._platform_names

    def now(self) -> datetime:
        return self._clock()

    @staticmethod
    def _admit(operation: str, ctx: TenantContext) -> None:
        if ctx.credential not in KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def _follow_triggers(
        self, ctx: TenantContext, agent_id: str, version: int, enabled: bool
    ) -> bool:
        """Tell M11 the agent was published at ``version`` (``enabled``) or that ``version`` was
        stopped, after the change has committed (``FollowsTriggers``).

        **Best effort, and said out loud when it fails.** The change has already committed, so
        answering the caller with an error would report a publish or stop that happened as one
        that did not. A failed stop leaves no trigger able to start the stopped agent, because
        ``current_published`` refuses it at every firing (M06 section 4); a failed publish leaves
        the triggers on the previous version, where they start nothing, until the move is sent
        again (``pending_moves``). Only the error's type is logged: the answer could carry the
        caller's request. Returns whether M11 answered.
        """
        if self._triggers is None:
            return False
        try:
            await self._triggers.set_triggers_enabled_for(
                ctx, TriggerTarget(kind="agent", id=agent_id, version=version), enabled
            )
        except Exception as exc:  # noqa: BLE001 -- the change committed; see the docstring
            code = exc.code if isinstance(exc, ApiError) else type(exc).__name__
            logger.error(
                "M11 did not follow the agent's %s: %s", "publish" if enabled else "stop", code
            )
            return False
        return True

    async def _send_pending(self, ctx: TenantContext, agent_id: str, version: int) -> None:
        """One pending move, sent again (``pending_moves``): M11's refusal reaches the caller."""
        if self._triggers is None:
            raise ApiError("platform.unavailable", status=503)
        try:
            await self._triggers.set_triggers_enabled_for(
                ctx, TriggerTarget(kind="agent", id=agent_id, version=version), True
            )
        except ApiError:
            raise
        except Exception as exc:  # M11 did not answer
            logger.warning("M11 did not answer a pending move: %s", type(exc).__name__)
            raise ApiError("platform.unavailable", status=503) from None

    async def _record_repair(
        self, ctx: TenantContext, agent_id: str, entry: dict[str, Any]
    ) -> None:
        await self._record(ctx, "agents.triggers.reconciled", agent_id, None, entry)

    async def _follow_live(
        self, ctx: TenantContext, agent_id: str, *, stopped_version: int | None = None
    ) -> None:
        """Move the agent's entry points to the version live **now**, after a publish, a roll
        back or a stop has committed (OpenAgenticFramework#597).

        Two publishes can commit in one order and reach M11 in the other, which would leave the
        triggers on the older version. So the move re-reads the agent and sends what is live at
        that moment, holding the agent's **move lock** (``_LOCK_TRIGGER_MOVE``) from the read
        until M11 answers: moves of one agent are serial, and each sends the state as it stood
        after every change that committed before it. Not the row lock and not the lifecycle
        lock: M11 takes the lifecycle lock inside ``set_triggers_enabled_for``, and a publish
        holding it waits on the row, so holding either across the call could wait in a cycle
        through M11. A stopped agent sends ``(stopped_version, False)``; a move that finds the
        agent stopped (or gone) after a publish sends nothing, the stop's own move having said it.
        """
        if self._triggers is None:
            return
        if self._before_follow is not None:
            await self._before_follow()
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    _LOCK_TRIGGER_MOVE, {"agent": from_uuid(_names_nothing(agent_id), "agt")}
                )
                found = (
                    await conn.execute(
                        text(f"SELECT state, current_version FROM {SCHEMA}.agents WHERE id = :id"),
                        {"id": _names_nothing(agent_id)},
                    )
                ).first()
                if found is not None and found.state == "published" and found.current_version:
                    version = int(found.current_version)
                    if await self._follow_triggers(ctx, agent_id, version, True):
                        await self.pending_moves.settle(conn, agent_id, version)
                elif stopped_version is not None:
                    await self._follow_triggers(ctx, agent_id, stopped_version, False)
        except Exception as exc:  # noqa: BLE001 -- the change committed (``_follow_triggers``)
            code = exc.code if isinstance(exc, ApiError) else type(exc).__name__
            logger.error("the agent's entry points were not moved: %s", code)

    async def _record(
        self,
        ctx: TenantContext,
        action: str,
        target_id: str,
        before: Any | None,
        after: Any | None,
    ) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="agent",
                target_id=target_id,
                before=_snapshot(before),
                after=_snapshot(after),
                at=self.now(),
                request_id=ctx.request_id,
            ),
        )

    @staticmethod
    async def _emit(
        conn: AsyncConnection, ctx: TenantContext, event_type: str, payload: dict[str, Any]
    ) -> None:
        """One section 4 event, in the transaction of the change (R10): it commits with it or not
        at all. Consumers read it through A76; no application role reads this table."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
            ),
            {
                "t": _ten(ctx),
                "type": event_type,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": _json(payload),
            },
        )

    @staticmethod
    async def _load(
        conn: AsyncConnection, agent_id: str, *, for_update: bool = False, for_share: bool = False
    ) -> Any:
        """One agent of ctx's tenant. Another tenant's is not found, because the wall hides it and
        this read adds no predicate of its own.

        ``for_update`` takes a row lock, and **every write path uses it**. Without it two
        transactions publishing the same agent both read ``draft_revision`` N, both pass
        ``If-Match``, both compute version 1 from ``MAX(version) + 1``, and the second insert
        fails on the primary key -- a 500 for what is a double-clicked Publish button. With the
        row locked the second waits, re-reads the revision the first bumped, and is refused
        ``agent.stale_draft``, which is the answer the caller can act on.

        ``FOR UPDATE`` and not an advisory lock: the row is the thing being changed, the lock ends
        with the transaction whatever happens to it, and it is the same row the ``UPDATE`` below
        would take a lock on anyway -- only too late to help.
        """
        found = (
            await conn.execute(
                text(
                    f"SELECT {_AGENT_COLUMNS} FROM {SCHEMA}.agents "
                    "WHERE id = :id AND state <> 'deleted'"
                    + (" FOR UPDATE" if for_update else " FOR SHARE" if for_share else "")
                ),
                {"id": _names_nothing(agent_id)},
            )
        ).first()
        if found is None:
            raise ApiError("agent.not_found", status=404)
        return found

    @staticmethod
    async def _lock_of(conn: AsyncConnection, row_id: uuid.UUID) -> Lock | None:
        """The stored lock as the public ``Lock``, expired or not: ``getAgent`` shows who last
        held it and when it ran out, and every write decides with ``_held_by_caller``. A released
        lock is no lock."""
        return _public_lock(await held_lock(conn, row_id))

    async def _held_by_caller(
        self, conn: AsyncConnection, ctx: TenantContext, row_id: uuid.UUID
    ) -> Lock | None:
        """Refuse a draft write the caller does not hold a **live** lock for (P3S-9).

        Two different refusals, because they are two different situations for the person in front
        of the screen: somebody else holds a live lock (``agent.locked``, with the holder in the
        details so the UI can name them), or nobody does -- no lock, or one whose 120 s lease ran
        out, the caller's own included -- and this caller must acquire it first
        (``agent.lock_not_held``). The lease ends at exactly ``renewed_at + 120 s``, the kernel's
        ``is_expired``; this module holds no second copy of the rule.

        **Call it last, after every other lock the transaction takes, and write only after it.**
        The lock row is held ``FOR UPDATE`` to the commit, and the clock is read once the row is
        granted, so time spent waiting on any lock counts against the lease.

        **The meta assistant's run takes the lock instead** (``_take_for_assistant``, oaf-api#602):
        nothing renews its lease while a person approves one of its calls, nor between its turns
        (since oaf-ui#113 viewing a draft renews nothing), so its write after any wait longer than
        the lease was refused ``agent.lock_not_held``, and its user's Done released the lock it
        was writing under. Another user's live lock still refuses it with ``agent.locked``.

        The lock as it now stands when the assistant's write took it (so the caller audits an
        acquire), else ``None``.
        """
        if ctx.credential == "run":
            return await self._take_for_assistant(conn, ctx, row_id)
        state = await load_lock(conn, row_id, for_update=True)
        if state is None or is_expired(state, self.now()):
            raise ApiError("agent.lock_not_held", status=409)
        if state.holder_user_id != ctx.actor.id:
            raise ApiError("agent.locked", status=409, details={"holder": state.holder_user_id})
        return None

    async def _not_held_by_another(
        self, conn: AsyncConnection, ctx: TenantContext, row_id: uuid.UUID
    ) -> None:
        """Step 1 of the meta assistant's confirmed publish: ``agent.locked`` when another user
        holds a live lock; a lapsed lock, a free one or the user's own passes, because step 3
        takes it (``_take_for_assistant``)."""
        state = await load_lock(conn, row_id, for_update=False)
        if state is None or is_expired(state, self.now()):
            return
        if state.holder_user_id != ctx.actor.id:
            raise ApiError("agent.locked", status=409, details={"holder": state.holder_user_id})

    async def _take_for_assistant(
        self, conn: AsyncConnection, ctx: TenantContext, row_id: uuid.UUID
    ) -> Lock | None:
        """The meta assistant's draft writes and its confirmed publish hold the edit lock by
        **taking** it, as ``acquireAgentLock`` would for its user, in the write's own transaction
        (OpenAgenticFramework#76, oaf-api#602; section 3: the run's lock holder is the on-behalf-of
        user, who may acquire a free or lapsed lock and renews their own).

        The 120 s lease is renewed by a person's screen every 30 s; nothing renews it while the
        assistant waits for the person to approve, so it lapsed in every approval round longer
        than the lease and the approved publish was refused ``agent.lock_not_held``. The approval
        already pins the revision and content hash, and taking the lock keeps the one rule that
        matters here: another user's live lock still refuses with ``agent.locked``, and nothing is
        published over it. Rolled back with everything else if the publish is refused.

        The lock as it now stands when it was not already the user's live lock (so the caller
        audits an acquire), else ``None``."""
        await insert_free_lock(conn, _ten(ctx), row_id, ctx.actor.id)
        found = await read_lock(conn, row_id, for_update=True)
        state = None if found is None else found[0]
        now = self.now()
        held = state is not None and not is_expired(state, now)
        decision = decide_acquire(state, ctx.actor.id, now)
        if isinstance(decision, Refuse):
            raise ApiError("agent.locked", status=409, details={"holder": decision.holder})
        try:
            await store_lock_if(conn, _ten(ctx), row_id, decision.expected_version, decision.state)
        except LockConflict:
            raise ApiError("agent.locked", status=409) from None
        return None if held else _public_lock(decision.state)

    async def _reversal_of_create(
        self, conn: AsyncConnection, ctx: TenantContext, row: Any, if_match: int
    ) -> None:
        """``delete_agent(if_match=...)``'s refusals, in this transaction (see its docstring)."""
        published = (
            await conn.execute(
                text(f"SELECT 1 FROM {SCHEMA}.agent_versions WHERE agent_id = :a LIMIT 1"),
                {"a": row.id},
            )
        ).first()
        if published is not None or row.state == "published":
            raise ApiError("agent.published_read_only", status=409)
        await self._held_by_caller(conn, ctx, row.id)
        self._fresh(row, if_match)

    @staticmethod
    def _fresh(row: Any, if_match: int | None) -> None:
        """Refuse a draft write against a revision that is no longer current.

        ``None`` is refused as a stale draft and not accepted as "whatever is there now": a write
        with no ``If-Match`` is exactly the write this check exists to stop, and treating a missing
        header as a wildcard would make the header optional in practice while the contract calls it
        required.
        """
        if if_match is None or if_match != row.draft_revision:
            raise ApiError("agent.stale_draft", status=412)

    # --- section 3: the slice's routes ------------------------------------------------------

    async def list_agents(
        self,
        ctx: TenantContext,
        state: str | None,
        q: str | None,
        params: PageParams,
        *,
        created_by: str | None = None,
    ) -> AgentPage:
        """``created_by`` keeps the agents one actor made (oaf-api#125); ``me`` names the caller,
        ``ctx.actor.id``, which is what ``createAgent`` records. It narrows the rows the per-agent
        decision below is applied to and never widens them, so it shows no agent the unfiltered
        list would not.

        What the caller may read is part of the statement (M1's ``reach``), so neither a page nor
        its cursor depends on an agent the caller may not see (oaf-api#131). M1 still decides each
        row read (``filter_authorized``). A row it drops, whose access ended since ``reach`` was
        read, or a shown version that cannot be read back, is made up for by reading on, at most
        ``_LIST_SCAN`` rows per page. Only past that many such rows is a page short with a cursor
        at the last row read, and that row too was one ``reach`` named."""
        self._admit("list_agents", ctx)
        await self._authorizer.authorize(ctx, READ)
        after = _keyset(params, ctx)
        # A deleted agent's row is kept (its versions are never deleted) and is never listed.
        clauses = ["state <> 'deleted'"]
        values: dict[str, Any] = {}
        if state is not None:
            clauses.append("state = :state")
            values["state"] = state
        if created_by is not None:
            clauses.append("created_by = :created_by")
            values["created_by"] = _created_by(created_by, ctx)
        # ``q`` matches the name the caller is shown: the draft's for a caller who may see it,
        # the shown version's for one who may not, so a search never tells the latter anything
        # about a draft's name.
        if q:
            values["q"] = f"%{q}%"
        readable = await self._authorizer.reach(ctx, READ, "agent")
        if readable is not None:
            clauses.append("id = ANY(CAST(:readable AS uuid[]))")
            values["readable"] = [to_uuid(agent_id, "agt") for agent_id in readable]
        drafts = "TRUE"
        seen: set[str] = set()
        for action in DRAFT_ACTIONS:
            reached = await self._authorizer.reach(ctx, action, "agent")
            if reached is None:
                break
            seen |= reached
        else:
            drafts = "id = ANY(CAST(:drafts AS uuid[]))"
            values["drafts"] = [to_uuid(agent_id, "agt") for agent_id in seen]
        shown: list[tuple[Any, AgentSummary]] = []
        read = 0
        more = True
        while more and len(shown) <= params.limit and read < _LIST_SCAN:
            values["limit"] = min(params.limit + 1, _LIST_SCAN - read)
            where = list(clauses)
            if after is not None:
                where.append("(created_at, id) > (:at, :id)")
                values["at"], values["id"] = after
            statement = _listing(" WHERE " + " AND ".join(where), bool(q), drafts)
            async with scoped_transaction(self._engine, ctx) as conn:
                rows = (await conn.execute(text(statement), values)).all()
            more = len(rows) == values["limit"]
            if not rows:
                break
            read += len(rows)
            after = (rows[-1].created_at.isoformat(), str(rows[-1].id))
            shown += await self._listed(ctx, rows)
        cursor = None
        if len(shown) > params.limit:
            last = shown[params.limit - 1][0]
            cursor = encode_cursor({"at": last.created_at.isoformat(), "id": str(last.id)}, ctx)
        elif more and after is not None:
            cursor = encode_cursor({"at": after[0], "id": after[1]}, ctx)
        return AgentPage(items=[item for _, item in shown[: params.limit]], next_cursor=cursor)

    async def _listed(
        self, ctx: TenantContext, rows: Sequence[Any]
    ) -> list[tuple[Any, AgentSummary]]:
        """The ``rows`` the caller is shown, each with its ``listAgents`` item, by the per-agent
        decision ``getAgent`` makes (``agent.read`` is shareable, so below admin a caller reaches
        what it created or what is shared with it)."""
        allowed = {
            t.ref.id
            for t in await self._authorizer.filter_authorized(
                ctx, READ, [_target(from_uuid(r.id, "agt")) for r in rows]
            )
        }
        readers = await self.draft_readers(ctx, list(allowed))
        listed: list[tuple[Any, AgentSummary]] = []
        for r in rows:
            agent_id = from_uuid(r.id, "agt")
            if agent_id not in allowed:
                continue
            if agent_id in readers:
                if r.q_draft:
                    listed.append((r, _summary(r)))
            elif r.q_shown and (item := _published_summary(r)) is not None:
                listed.append((r, item))
        return listed

    async def get_agent(self, ctx: TenantContext, agent_id: str) -> Agent:
        """The draft for a caller who may edit or test the agent. For one who may only read or use
        it, the same shape filled from its published content (``_as_published``), and
        ``agent.not_found`` while it has never been published: such a caller sees no draft."""
        self._admit("get_agent", ctx)
        await self._authorizer.authorize(ctx, READ, _target(agent_id))
        sees_draft = await self.sees_draft(ctx, agent_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            if not sees_draft:
                return await _as_published(conn, row)
            agent = _agent(row, await self._lock_of(conn, row.id))
            return await _with_unpublished(conn, row, agent)

    async def list_specialisations(self, ctx: TenantContext) -> SpecialisationPage:
        """``listAgentSpecialisations`` (6.6): the five agent types, each in ``en`` and ``es``.
        The same answer for every tenant: platform text, so a caller needs only to be one who may
        create an agent's draft at all (``agent.edit``)."""
        self._admit("list_specialisations", ctx)
        await self._authorizer.authorize(ctx, EDIT)
        return SpecialisationPage(items=[s.model_copy(deep=True) for s in SPECIALISATIONS])

    async def list_engines(self, ctx: TenantContext) -> EnginePage:
        """``listEngines`` (oaf-api#487): the engines this release ships, each with the settings
        and provider protocols it supports, in the descriptor file's own order.

        The same answer for every tenant -- a release's engines are installation data, not a
        tenant's -- so a caller needs only to be one who may edit an agent's draft at all
        (``agent.edit``), which is who the catalogue is for: the screen that picks an engine and
        then shows only the settings that engine supports.

        Read from the descriptors this process holds, which it read once at start
        (``load_descriptors``), so the catalogue and what ``publishAgent`` checks a draft against
        are the same list and cannot answer differently.
        """
        self._admit("list_engines", ctx)
        await self._authorizer.authorize(ctx, EDIT)
        return EnginePage(items=[_public_engine(d) for d in self._engines.descriptors()])

    async def create_agent(
        self,
        ctx: TenantContext,
        name: str,
        specialisation: str | None,
        *,
        language: str = "en",
        avatar_seed: str | None = None,
    ) -> Agent:
        """A new draft, with the caller holding its edit lock (slice amendment S0-5).

        The lock row is written in the same transaction as the agent, so an agent never exists
        without the lock its creator was told they hold.

        **The engine defaults to the release's only one, else to ``minimal``.** A release whose
        descriptor names exactly one engine leaves the creator nothing to choose, so the draft
        starts on it and publishing needs no engine write. One engine shipped at several versions
        (an image keeps its older version beside the new one) is still one engine: the draft
        starts on its newest version. A release with several engine ids starts the draft on
        ``minimal`` at its newest version (glue#378), so "Try an agent" still publishes with no
        engine write; an engine the draft write names replaces it. With no engine, or several ids
        none of which is ``minimal``, the draft starts with no engine and the caller sets one;
        publishing without it answers ``request.validation``.

        **The rest of a new draft (slice 3 of oaf-api#47).** A ``specialisation`` seeds the prompt,
        guidelines and examples in ``language`` (``agent.specialisation_not_found`` for one that
        is not listed). The model is the tenant's ``new_agent_model`` (M4's defaults), when it has
        one. The limits are Gaps 4's: 50 steps, and a run time left to the default of the agent's
        kind (15 minutes one-shot, 24 hours long-lived), resolved when it is frozen, so turning a
        draft long-lived later moves its default with it.

        **Its robot is one no live agent of the workspace uses** (``robots.pick_seed``):
        ``avatar_seed`` when its robot is free, else a free one, chosen and written under the
        workspace's robot lock. Every way of making an agent but ``copyAgent`` comes through here.
        """
        self._admit("create_agent", ctx)
        await self._authorizer.authorize(ctx, EDIT)
        seed = None
        if specialisation is not None:
            seed = seed_for(specialisation, language)
            if seed is None:
                # **The refusal names what would have worked.** A caller that guessed was being
                # told only that it guessed: measured on glue#76, 66 refusals in one run, every one
                # carrying the code and nothing else, with the same rejected value each time.
                # oaf-api#573 enumerated the ids in the published document, which helps a caller
                # before it asks; this helps the one that has already been refused, and the two are
                # independent -- a caller may hold an older document or a generated client.
                #
                # Derived from ``SPECIALISATIONS`` -- the tuple ``seed_for`` itself iterates,
                # which is what makes this list and the accepted set one thing rather than two --
                # and not from ``types.SPECIALISATION_IDS``, the schema's copy. A third copy of this
                # list is what #573's own equality control exists to prevent. A round pointed out
                # that the earlier wording here, "the tuple validated against two lines above", was
                # not true of the code beside it: the line above calls ``seed_for`` and checks its
                # result, so naming the function is what tells a maintainer where the coupling is.
                raise ApiError(
                    "agent.specialisation_not_found",
                    status=400,
                    details={"accepted": [known.id for known in SPECIALISATIONS]},
                )
        defaults = await self._models.get_defaults(ctx)
        # OpenAgenticFramework#573: the tenant's new-agent default, else the model its assistant
        # runs on. Without the fallback a tenant that never set ``new_agent_model`` got agents with
        # no model, and the assistant had to type a provider id itself -- measured live as two
        # characters dropped, a wrong field name, then an agent that could not answer.
        # ``setModelDefaults`` refuses either default unless it can call tools (oaf-api#27); one
        # stored before that may not, and the person can change the model like any draft field.
        model = defaults.new_agent_model or defaults.assistant_model
        descriptors = tuple(self._engines.descriptors())
        only = _default_engine(descriptors)
        async with scoped_transaction(self._engine, ctx) as conn:
            robot_seed, robot = await pick_seed(conn, _ten(ctx), avatar_seed)
            row = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.agents (tenant_id, name, specialisation, "
                        "prompt, guidelines, examples, model_provider_id, model_name, "
                        "max_steps, engine_id, engine_version, avatar_seed, robot_key, "
                        "created_by) "
                        "VALUES (:t, :name, :spec, :prompt, :guidelines, :examples, :provider, "
                        ":model, :max_steps, :engine_id, :engine_version, :seed, :robot, :by) "
                        f"RETURNING {_AGENT_COLUMNS}"
                    ),
                    {
                        "t": _ten(ctx),
                        "seed": robot_seed,
                        "robot": robot,
                        "name": name,
                        "spec": specialisation,
                        "prompt": "" if seed is None else seed.prompt,
                        "guidelines": None if seed is None else seed.guidelines,
                        "examples": _json(
                            [] if seed is None else [e.model_dump() for e in seed.examples]
                        ),
                        "provider": None if model is None else to_uuid(model.provider_id, "prv"),
                        "model": None if model is None else model.model_name,
                        "max_steps": DEFAULT_LIMITS.max_steps,
                        "engine_id": None if only is None else only.engine_id,
                        "engine_version": None if only is None else only.version,
                        "by": ctx.actor.id,
                    },
                )
            ).one()
            now = self.now()
            await store_lock_if(conn, _ten(ctx), row.id, None, LockState(ctx.actor.id, now, now, 1))
            agent = _agent(row, await self._lock_of(conn, row.id))
            await self._emit(
                conn,
                ctx,
                EVENT_CREATED,
                {"agent_id": agent.id, "name": agent.name, "specialisation": specialisation},
            )
        # M1 learns the creator, so the agent is a shareable thing with somebody behind it. After
        # the transaction, not inside it: ``register_resource`` opens its own scope, and M6 may not
        # write another module's table (rules 4). The insert is ``ON CONFLICT DO NOTHING``, so a
        # retry is harmless -- and an agent whose registration failed is readable by its tenant's
        # admins, which is who would be asked to fix it.
        await self._authorizer.register_resource(ctx, TargetRef(kind=RESOURCE_KIND, id=agent.id))
        await self._record(ctx, "agents.agent.created", agent.id, None, agent)
        return agent

    async def suggest_robots(
        self, ctx: TenantContext, count: int, differ_from: str | None = None
    ) -> AgentRobotSeeds:
        """``suggestAgentRobots``: up to ``count`` seeds whose robots no live agent of the
        caller's workspace uses now, each a different robot and, with ``differ_from``, each with
        another hue and another head than that seed's robot (``robots.suggest_seeds``). Checked as
        ``createAgent`` is: ``agent.edit`` with no target. Nothing is reserved or written; the
        answer says only that some agent uses a robot, never which."""
        self._admit("suggest_robots", ctx)
        await self._authorizer.authorize(ctx, EDIT)
        async with scoped_transaction(self._engine, ctx) as conn:
            seeds = await suggest_seeds(conn, _ten(ctx), count, differ_from)
        return AgentRobotSeeds(seeds=seeds)

    async def lookup_robots(self, ctx: TenantContext, ids: Sequence[str]) -> AgentRobots:
        """``lookupAgentRobots``: the seed of each agent of the caller's workspace that ``ids``
        names, whether or not the caller may read the agent, and deleted agents too, so the
        same agent draws the same robot on every screen, a run or an approval of an agent the
        person cannot open included. It answers the robot and nothing else: no name, no state,
        no draft. An id naming no agent of the workspace (another workspace's included) is left
        out, which is also the answer for one that never existed; a malformed one is
        ``request.bad_id``. Checked as ``listAgents`` is: ``agent.read`` with no target."""
        self._admit("lookup_robots", ctx)
        await self._authorizer.authorize(ctx, READ)
        wanted = list(dict.fromkeys(from_uuid(to_uuid(i, "agt"), "agt") for i in ids))
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT id, avatar_seed FROM {SCHEMA}.agents "
                        "WHERE tenant_id = :t AND id = ANY(:ids)"
                    ),
                    {"t": _ten(ctx), "ids": [to_uuid(i, "agt") for i in wanted]},
                )
            ).all()
        found = {from_uuid(r.id, "agt"): r.avatar_seed for r in rows}
        return AgentRobots(
            items=[AgentRobot(id=i, avatar_seed=found[i]) for i in wanted if i in found]
        )

    async def readable_revision(self, ctx: TenantContext, agent_id: str) -> int:
        """The agent's draft revision for a caller who may read it (``agent.read``), whether or
        not it may see the draft: the number ``getAgent`` answers as its ``ETag`` either way, and
        no draft content. For M15's undo, which compares it before the reversing call is decided
        for the user's permission now, so a user who lost edit rights is refused by that call
        rather than told the change was superseded."""
        self._admit("get_agent", ctx)
        await self._authorizer.authorize(ctx, READ, _target(agent_id))
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
        return int(row.draft_revision)

    async def ever_published_of(self, ctx: TenantContext, agent_id: str) -> bool | None:
        """Whether the agent has ever been published -- any version, so a stopped agent still
        has been -- behind the tenant wall and without M1: in process only, for M15's
        ``build_waiver.unpublished`` (OpenAgenticFramework#591), read under the assistant's own run,
        which is refused the version listing. It answers one fact about a target the conversation's
        recorded create already names. ``None`` when the agent is gone or cannot be read, which
        M15 treats as "not a first-build target", never as unpublished."""
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, agent_id)
                if row.state == "deleted":
                    return None
                found = (
                    await conn.execute(
                        text(f"SELECT 1 FROM {SCHEMA}.agent_versions WHERE agent_id = :t LIMIT 1"),
                        {"t": row.id},
                    )
                ).first()
        except ApiError as exc:
            if exc.status in (400, 404):
                return None
            raise
        return found is not None or row.state == "published"

    async def draft_revision_of(self, ctx: TenantContext, agent_id: str) -> int | None:
        """The agent's draft revision, behind the tenant wall and without M1: in process only,
        for M15's ``undoable`` of a change the assistant's own run recorded (oaf-api#53), whose
        run is refused ``getAgent`` (``agent.read`` is ``pinned_child``). It answers one number
        about a target the change already names, never the agent. ``None`` when it is gone."""
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, agent_id)
        except ApiError as exc:
            if exc.status in (400, 404):
                return None
            raise
        return None if row.state == "deleted" else int(row.draft_revision)

    async def robot_of(self, ctx: TenantContext, agent_id: str) -> str | None:
        """The agent's robot (``avatar_seed``) now, for M15's undo: a robot change alone moves no
        draft revision (``_robot_only``), so the undo compares the robot as well as the revision
        before it reverses a change. For a person, checked as ``readable_revision`` is
        (``agent.read``); for the assistant's own run, behind the tenant wall only, as
        ``draft_revision_of`` is. It answers one value about a target the change already names.
        ``None`` when the agent is gone."""
        if ctx.credential != "run":
            self._admit("get_agent", ctx)
            await self._authorizer.authorize(ctx, READ, _target(agent_id))
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, agent_id)
        except ApiError as exc:
            if exc.status in (400, 404):
                return None
            raise
        return None if row.state == "deleted" else str(row.avatar_seed)

    async def update_agent_draft(
        self,
        ctx: TenantContext,
        agent_id: str,
        if_match: int | None,
        change: AgentDraftChange,
        *,
        body: Mapping[str, Any] | None = None,
        ledger_key: str | None = None,
    ) -> Agent:
        """One draft write, under the caller's lock and against the revision they last read.

        The order of the refusals is the order the person needs them in: a published agent cannot
        be edited at all, then the lock says whether this caller may, then ``If-Match`` says
        whether what they are editing is still what they read.
        """
        changes = change.changes()
        # oaf-api#488: the tool list -- and with it each tool's ``approval_off`` and
        # ``safe_after_untrusted`` -- is a person's to change, never a run's. Checked before the
        # kind gate, so the refusal holds the day ``run (on-behalf-of)`` is admitted for draft
        # writes (the meta assistant, oaf-api#52), and audited, because an assistant asking to
        # turn off an approval is something its person should be able to see.
        if ctx.credential == "run" and "tools" in changes:
            # oaf-api#488 refused this outright, and that blocked ``agents.add_tool`` entirely:
            # the assistant's whole job is building an agent, and an agent with no tool does
            # nothing. Measured on a live build -- 39 x ``PATCH /v1/agents/{id}`` 403, audited as
            # ``agents.tool.change_refused`` 39 times, the assistant retrying until the provider
            # rejected the key, so the run died as ``engine.llm_error`` three layers from the
            # cause.
            #
            # **What the refusal was protecting is only the two flags.** ``ToolChoice`` carries
            # four fields, and ``approval_off`` / ``safe_after_untrusted`` are the ones that let a
            # caller decide a tool runs UNATTENDED. A run that could set either could switch off
            # its own gate, which is the escalation #488 named. Choosing *which* tool a draft asks
            # for is not that: with both flags false every write/act call still opens a
            # ``tool_approval`` for a person, and publish is approved and shows the tools, so a
            # person sees the list twice before it can act.
            #
            # So a run may add a tool and may never grant a switched-off approval.
            if ctx.source != "assistant":
                # Narrower than the ruling, deliberately. The ruling is "never its own agent", and
                # a run's own agent has no identity here to compare against: on this path
                # ``actor`` is the **user** the assistant acts for (``actor_kind=user``,
                # ``source=assistant``), and M6 cannot resolve a run to its agent without a call
                # into M9 that does not exist. Permitting only an assistant-sourced run closes
                # the same hole and cannot be wrong; the positive check belongs with the meta
                # assistant (oaf-api#52).
                await self._record(
                    ctx, "agents.tool.change_refused", agent_id, None, {"fields": ["tools"]}
                )
                raise ApiError("auth.forbidden", status=403)
            # Every entry, not the first, and duplicates kept: a list whose second copy of a tool
            # carries the flag is the same grant as a list whose first does.
            offered = changes["tools"] or []
            flagged = [
                t.tool_id
                for t in offered
                if getattr(t, "approval_off", False) or getattr(t, "safe_after_untrusted", False)
            ]
            if flagged:
                await self._record(
                    ctx,
                    "agents.tool.approval_change_refused",
                    agent_id,
                    None,
                    {"fields": ["tools"], "tools": flagged},
                )
                raise ApiError("agent.tool_approval_not_a_runs_to_set", status=403)
        # oaf-box#60, ruled on the issue: the assistant may set ``allowed_hosts`` on a draft, the
        # way it sets tools, because outbound access takes effect only through a person's
        # approval (the test-run and publish cards list the hosts, ``approval_view``). Three
        # limits hold here: only the assistant's run, never a host its agent's published version
        # lacks (``_assistant_hosts``), and every host it adds is audited.
        assistant_hosts = ctx.credential == "run" and "allowed_hosts" in changes
        if assistant_hosts and ctx.source != "assistant":
            await self._record(
                ctx,
                "agents.allowed_hosts.change_refused",
                agent_id,
                None,
                {"fields": ["allowed_hosts"]},
            )
            raise ApiError("auth.forbidden", status=403)
        self._admit("update_agent_draft", ctx)
        await self._authorizer.authorize(ctx, EDIT, _target(agent_id))
        if "tools" in changes:
            # Resolved against the catalogue holding no connection, as publish resolves M4: the
            # stored list then names exact versions, so publish pins what the draft shows.
            changes["tools"] = await self._resolve_tool_choices(ctx, changes["tools"])
        if "child_agents" in changes:
            changes["child_agents"] = _child_choices(agent_id, changes["child_agents"])
        if "allowed_hosts" in changes:
            # Refused at the write, so the person sees it where they typed it (6.10), and again
            # at publish, where the installation's names are whatever they are then.
            changes["allowed_hosts"] = _host_choices(
                changes["allowed_hosts"], self._known_platform_names()
            )
        if changes.get("avatar_file_id") is not None:
            # The avatar is an M18 file the **caller** must be able to read, checked before
            # anything is written: otherwise a file id is a way to put another tenant's picture,
            # or one this builder may not see, on an agent its viewers can read. Clearing it
            # (``null``) asks M18 nothing, because no file is named.
            await self._readable_avatar(ctx, changes["avatar_file_id"])
        if "connections" in changes:
            changes["connections"] = _id_choices("connections", "conn", changes["connections"])
        if "runner_labels" in changes:
            changes["runner_labels"] = _label_choices(changes["runner_labels"])
        if "fallback" in changes:
            changes["fallback"] = _fallback_choices(changes["fallback"])
        if changes.get("input_schema") is not None:
            # OpenAgenticFramework#593 point 1: off until every reader of a frozen version is on
            # the kernel that has the field (the contract's rollout order), then the kernel's check.
            if not self._input_schemas:
                raise _setting_off("input_schema", INPUT_SCHEMA_FLAG)
            _check_input_schema(changes["input_schema"])
        if changes.get("output_schema") is not None:
            # Checked on the write, as ``input_schema`` is: a schema the provider will refuse must
            # not become a stored draft, let alone a frozen version (oaf-api#708).
            _check_output_schema(changes["output_schema"])
        if changes.get("model") is not None:
            await self._known_model(ctx, agent_id, changes["model"])
        # The write boundary (M09 *Changing a target that has been published*): what a run's
        # write changes is classified against the body as sent, which is what the gate
        # classified, never the resolved values below.
        sent = (
            dict(body) if body is not None else change.model_dump(mode="json", exclude_unset=True)
        )
        try:
            return await self._write_draft(
                ctx, agent_id, if_match, changes, assistant_hosts, sent=sent, ledger_key=ledger_key
            )
        except _HostsWidened as widened:
            # Audited after the refused transaction rolled back, so the entry is kept.
            await self._record(
                ctx,
                "agents.allowed_hosts.widen_refused",
                agent_id,
                None,
                {"hosts": widened.hosts, "version": widened.version},
            )
            # The catalogued code that says what is missing: a person's own edit. Its details
            # name the field and the version, so a caller can tell it from a missing approval.
            raise ApiError(
                "agent.confirmation_required",
                status=403,
                details={"field": "allowed_hosts", "version": widened.version},
            ) from None

    async def _known_model(self, ctx: TenantContext, agent_id: str, model: Any) -> None:
        """A draft's ``model`` names a model M4 knows, or the write is refused with what to send
        instead (M06 amendment 2026-11-27, OpenAgenticFramework#573).

        Measured on a live assistant build: a provider id with two characters dropped answered a
        bare ``request.bad_id``, and a well-formed id naming no provider was stored silently until
        publish refused it. Either way the caller learned nothing it could correct from, and the
        assistant gave up with no model on the agent. So the refusal names the providers.

        A model equal to the stored one is not checked: a draft whose provider was removed later
        can still save its other fields (the screen sends the whole draft), and publish refuses it.
        """
        # Compared first, so an unchanged model asks M4 nothing: a prompt-only save of the whole
        # draft never depends on M4 answering.
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, agent_id)
        except ApiError:
            row = None  # the write itself answers for a missing agent
        if row is not None and _model_of(row) == AgentModelChoice(
            provider_id=model.provider_id, model_name=model.model_name
        ):
            return
        outside = _as_person(ctx)
        try:
            await self._models.get_model(outside, model.provider_id, model.model_name)
            return
        except ApiError as exc:
            if exc.code not in ("request.bad_id", "provider.not_found", "model.not_found"):
                raise
            reason = "model_not_found" if exc.code == "model.not_found" else "provider_not_found"
        try:
            providers = await self._models.list_provider_names(outside)
        except ApiError:
            # The refusal must not turn into another one: without the list it still says why.
            providers = []
        raise ApiError(
            "request.validation",
            status=400,
            details={
                "field": "model",
                "reason": reason,
                "expected_fields": ["provider_id", "model_name"],
                "providers": [{"id": pid, "name": name} for pid, name in providers],
            },
        )

    async def _write_draft(
        self,
        ctx: TenantContext,
        agent_id: str,
        if_match: int | None,
        changes: dict[str, Any],
        assistant_hosts: bool,
        *,
        sent: Mapping[str, Any],
        ledger_key: str | None,
    ) -> Agent:
        """``update_agent_draft``'s transaction, once every check that needs no row has passed.

        A new ``avatar_seed`` takes the workspace's robot lock before the row lock (``robots.py``)
        and is stored only if its robot is free; otherwise a free one is, and answered.

        **A robot-only write moves no revision** (the robot is metadata, not draft
        content). A write whose only field is ``avatar_seed`` leaves ``draft_revision`` where it
        was, so an assistant approval bound to the revision (``_content_digest``) and the test
        outcomes recorded at it (``failing_tests``) stay valid, and an editor's ``If-Match`` still
        holds; ``getAgent``'s ETag carries the robot, so a poll still sees the change. Any other
        field beside it bumps the revision as every draft write does."""
        async with scoped_transaction(self._engine, ctx) as conn:
            if "avatar_seed" in changes:
                await hold_robots(conn, _ten(ctx))
            row = await self._load(conn, agent_id, for_update=True)
            lock_taken = await self._held_by_caller(conn, ctx, row.id)
            self._fresh(row, if_match)
            before = _agent(row, await self._lock_of(conn, row.id))
            approved = await self._change_risk_admits(ctx, row, before, sent, ledger_key)
            hosts_added: list[str] = []
            if assistant_hosts:
                hosts_added = await self._assistant_hosts(
                    conn, row.id, before, changes, approved=approved
                )
            robot: int | None = None
            if "avatar_seed" in changes:
                # Under the lock taken above: the pick holds it again, which is a no-op.
                changes["avatar_seed"], robot = await pick_seed(
                    conn, _ten(ctx), changes["avatar_seed"], exclude=row.id
                )
            assignments, values = _assignments(changes, robot=robot)
            values["id"] = row.id
            bump = "" if _robot_only(changes) else ", draft_revision = draft_revision + 1"
            updated = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.agents SET {assignments}, updated_at = now(){bump} "
                        f"WHERE id = :id RETURNING {_AGENT_COLUMNS}"
                    ),
                    values,
                )
            ).one()
            after = await _with_unpublished(
                conn, updated, _agent(updated, await self._lock_of(conn, updated.id))
            )
            old, new = _changed_fields(before, after, list(changes))
            # The audit entries go on this connection, so they commit with the write or not at
            # all: M13's log joins a connection published for this same context. Turning off a
            # tool's approval, or marking it safe after untrusted input, is its own entry (section
            # 2 *Depends on*; the done-when of oaf-api#47), beside the update.
            published = current_connection.set(conn)
            try:
                if lock_taken is not None:
                    # Taken by the assistant's write itself (``_take_for_assistant``): audited as
                    # an acquire is, so the record says who held the draft when it was written.
                    await self._record(ctx, "agents.lock.acquired", after.id, None, lock_taken)
                for flag, tool_id in _tool_flags_turned_on(before, after):
                    await self._record(
                        ctx, f"agents.tool.{flag}", after.id, None, {"tool": tool_id}
                    )
                # One entry per host the assistant added (oaf-box#60): what a person approves
                # on the card, findable afterwards host by host.
                for host in hosts_added:
                    await self._record(
                        ctx, "agents.allowed_host.added", after.id, None, {"host": host}
                    )
                await self._audit.record_audit(
                    ctx,
                    AuditEntry(
                        tenant_id=ctx.tenant_id,
                        actor=ctx.actor,
                        source=ctx.source,
                        action="agents.agent.updated",
                        target_kind="agent",
                        target_id=after.id,
                        before=old,
                        after=new,
                        at=self.now(),
                        request_id=ctx.request_id,
                    ),
                )
            finally:
                current_connection.reset(published)
        return after

    async def _change_risk_admits(
        self,
        ctx: TenantContext,
        row: Any,
        before: Agent,
        sent: Mapping[str, Any],
        ledger_key: str | None,
    ) -> bool:
        """M09's write boundary for a run's draft write (OpenAgenticFramework#597), under the
        agent's row lock in the write's own transaction: whether a person's approval (or the
        workspace setting) admitted a **risky** change of an agent that has ever been published.

        ``False`` when there is nothing to check: not a run, never published, or no risky
        element. Otherwise the ledger entry the write names (``Idempotency-Key``) must be this
        run's (``getOperation`` under its own credential answers only its own), still
        ``intended``, of a tool that makes this write, and its ``change_risk`` must authorise,
        name this agent, be at this revision and list **every** changed element with the same
        value. Anything else is ``agent.change_needs_approval``, nothing written. One approval
        writes once: the revision moves with the write, so a second write under the same key is
        stale (``_fresh`` runs first). A robot-only write moves no revision (``_robot_only``), so
        a second one under the same key is admitted while the entry is still ``intended``, and it
        can only store the approved seed again, which the first write already stored."""
        if ctx.credential != "run" or row.first_published_at is None:
            return False
        elements = classify_call("updateAgentDraft", _draft_json(before), sent, "agent_id")
        if not any(e.risky for e in elements):
            return False
        refused = ApiError("agent.change_needs_approval", status=409)
        if ledger_key is None or self._approvals is None:
            raise refused
        try:
            entry = await self._approvals.get_operation(ctx, ledger_key)
        except ApiError:
            raise refused from None
        if not approval_covers(
            entry, before.id, int(row.draft_revision), elements, "updateAgentDraft"
        ):
            raise refused
        return True

    async def _assistant_hosts(
        self,
        conn: AsyncConnection,
        row_id: Any,
        before: Agent,
        changes: dict[str, Any],
        *,
        approved: bool = False,
    ) -> list[str]:
        """The hosts an assistant's draft write adds, in its order, after refusing a widening.

        **Never wider than the published version.** An agent with a published version (a stopped
        agent whose draft is being changed again) may lose hosts through the assistant, never
        gain one that version lacks: widening what a live agent once reached is a person's edit.
        Read under the agent's row lock that publish also takes, so no publish lands between this
        read and the write. A draft never published has no such limit: its hosts reach nothing
        until a person approves its test run or its publish, and both cards list them.
        """
        wanted: list[str] = changes["allowed_hosts"] or []
        if approved:
            # A person approved exactly these hosts at this revision (``_change_risk_admits``,
            # OpenAgenticFramework#597): the card that widens a published agent's reach.
            return [h for h in wanted if h not in before.allowed_hosts]
        latest = (
            await conn.execute(
                text(
                    f"SELECT version, definition -> 'allowed_hosts' AS hosts FROM "
                    f"{SCHEMA}.agent_versions WHERE agent_id = :a ORDER BY version DESC LIMIT 1"
                ),
                {"a": row_id},
            )
        ).first()
        if latest is not None:
            published = set(latest.hosts or [])
            widened = [h for h in wanted if h not in published]
            if widened:
                raise _HostsWidened(widened, int(latest.version))
        return [h for h in wanted if h not in before.allowed_hosts]

    async def _resolve_tool_choices(
        self, ctx: TenantContext, choices: list[AgentToolChoice] | None
    ) -> list[AgentTool]:
        """Each tool a draft write names, at an exact schema version of the built-in catalogue.

        A tool the catalogue does not have is ``tool.version_not_found``, the code contract M06
        gives ``updateAgentDraft`` for "any other" tool (S10-6), and so is a version it does not
        have. A tool named twice is ``request.validation``: two configurations of one tool would
        leave which ``approval_off`` holds to the order of a list.
        """
        if not choices:
            return []
        seen: set[str] = set()
        resolved: list[AgentTool] = []
        for n, choice in enumerate(choices):
            if choice.tool_id in seen:
                raise ApiError("request.validation", status=400, details={"field": f"tools[{n}]"})
            seen.add(choice.tool_id)
            try:
                if choice.schema_version is None:
                    tool = await self._tools.latest_tool(ctx, choice.tool_id)
                else:
                    tool = await self._tools.describe_tool(
                        ctx, ToolRef(tool_id=choice.tool_id, schema_version=choice.schema_version)
                    )
            except ApiError as exc:
                if exc.code in ("tool.not_found", "tool.version_not_found"):
                    raise ApiError(
                        "tool.version_not_found", status=404, details={"field": f"tools[{n}]"}
                    ) from None
                raise
            _refuse_assistant_only(n, tool)
            resolved.append(
                AgentTool(
                    tool_id=tool.tool_id,
                    schema_version=tool.schema_version,
                    approval_off=choice.approval_off,
                    safe_after_untrusted=choice.safe_after_untrusted,
                )
            )
        return resolved

    async def publish_agent(
        self,
        ctx: TenantContext,
        agent_id: str,
        if_match: int | None,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
    ) -> AgentVersion:
        """``publishAgent``; ``publish_with_revision`` says how it works."""
        published, _ = await self.publish_with_revision(
            ctx,
            agent_id,
            if_match,
            override_reason=override_reason,
            approved_action_id=approved_action_id,
        )
        return published

    async def publish_with_revision(
        self,
        ctx: TenantContext,
        agent_id: str,
        if_match: int | None,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
    ) -> tuple[AgentVersion, Agent]:
        """Freeze the draft as version N and make it the live one; answered with the agent after
        the move, whose draft revision and robot are the ETag ``publishAgent`` answers.

        **Three steps, and the split is deliberate.** The draft is read and checked; the model and
        the engine are resolved **holding no connection**; then one transaction re-checks and
        writes. Resolving inside the write transaction would hold M6's connection while asking M4
        for two reads, and M4 opens its own transaction on the same engine -- a connection held
        while a second is acquired, which is how a pool deadlocks under concurrent publishes.

        **The re-check is what makes the split safe, and it is not a formality.** Every accepted
        draft write of content bumps ``draft_revision``, so if the revision still matches in step 3
        the draft has not moved and the resolved model and engine are still the ones it names (a
        robot change alone moves no revision: the robot is not frozen, so it changes nothing that
        was resolved). If it moved,
        the answer is ``agent.stale_draft`` -- the same answer the caller would have got had they
        been a moment later, and the publish writes nothing.

        The write itself is one transaction: the frozen definition and the state change land
        together or not at all, so an agent is never ``published`` pointing at a version that does
        not exist.

        **The agent's tests** (6.8; oaf-api#51) are checked in that transaction, under the agent's
        row lock: every test must have a passing outcome recorded against the draft revision
        being published (``failing_tests``). Otherwise ``agent.tests_failed``, with the failing
        test ids, unless ``override_reason`` is given: then the publish goes ahead, the override
        is audited with the reason and the failing ids (``agents.tests.overridden``), and
        ``agents.version.published`` says ``tests_overridden``.

        **The meta assistant's run** (section 3, R14, R26) names ``approved_action_id``: without
        one the answer is ``agent.confirmation_required`` before anything is read. The action is
        used up last in step 3's transaction (``_consume_approval``), at the revision being
        published and the draft's content hash, so a refusal there rolls the version back and a
        retry after a fix can use the same approval. Its edit lock is **taken** in step 3 rather
        than required live (``_take_for_assistant``, OpenAgenticFramework#76): the lease lapses
        while the person approves, and another user's live lock still refuses.
        """
        self._admit("publish_agent", ctx)
        self._need_approval(ctx, approved_action_id)
        await self._authorizer.authorize(ctx, PUBLISH, _target(agent_id))

        # 1. the draft, and every refusal that can be made from it alone.
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            if ctx.credential == "run":
                # The confirmed publish takes the lock in step 3 (``_take_for_assistant``).
                await self._not_held_by_another(conn, ctx, row.id)
            else:
                await self._held_by_caller(conn, ctx, row.id)
            self._fresh(row, if_match)
            before = _agent(row, await self._lock_of(conn, row.id))
        _refuse_deferred_settings(row)

        # 2. M4 and M7, with nothing held.
        resolved = await self._resolve(ctx, row)

        # 3. re-check under a row lock, then write. The lifecycle lock first (``_LOCK_LIFECYCLE``):
        #    M11 creating or enabling a trigger of this agent waits for this commit, or this waits
        #    for M11's.
        async with scoped_transaction(self._engine, ctx) as conn:
            await _hold_lifecycle(conn, agent_id)
            current = await self._lock_agents(conn, agent_id, resolved.children, write=True)
            self._fresh(current, if_match)
            children, knowledge = await self._pins_under_lock(conn, current, resolved)
            frozen = _frozen(
                current, resolved, children, knowledge, input_schemas=self._input_schemas
            )
            await hold_generation(conn, frozen.release_generation)
            # Serialised against ``deleteProvider`` in this same transaction: M4's defaults row
            # lock, and the pinned providers re-checked under it. Fails closed without M4 bound:
            # "I could not take the lock" is not "nothing can delete the provider".
            if self._pins is None:
                logger.error("publishAgent refused: no M4 bound to hold the pinned providers")
                raise ApiError("platform.unavailable", status=503)
            await self._pins.hold_providers_for_pin(
                conn, _as_person(ctx), sorted(frozen.model.provider_ids)
            )
            # The edit lock last: agent row, defaults row, lock row is the one order every path
            # takes them in, and the lease is judged by the clock after the defaults wait.
            if ctx.credential == "run":
                lock_taken = await self._take_for_assistant(conn, ctx, current.id)
            else:
                await self._held_by_caller(conn, ctx, current.id)
                lock_taken = None
            failing = await failing_tests(conn, current.id, current.draft_revision)
            if failing and override_reason is None:
                raise ApiError("agent.tests_failed", status=409, details={"failing_tests": failing})
            overridden = bool(failing)
            next_version = (
                await conn.execute(
                    text(
                        "SELECT COALESCE(MAX(version), 0) + 1 AS next FROM "
                        f"{SCHEMA}.agent_versions WHERE agent_id = :a"
                    ),
                    {"a": current.id},
                )
            ).one()
            version = int(next_version.next)
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.agent_versions (tenant_id, agent_id, version, "
                        "definition, created_by, release_generation, content_hash) "
                        "VALUES (:t, :a, :v, :d, :by, :g, :h) RETURNING created_at"
                    ),
                    {
                        "t": _ten(ctx),
                        "a": current.id,
                        "v": version,
                        "d": _json(frozen.model_dump(mode="json")),
                        "by": ctx.actor.id,
                        "g": frozen.release_generation,
                        "h": _content_hash(current),
                    },
                )
            ).one()
            # The child pins, recorded with the version that makes them (rules 10, 13): from this
            # commit the child versions cannot be deleted while this version can run.
            await self._record_pins(
                conn, ctx, "agent", from_uuid(current.id, "agt"), version, children
            )
            published = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.agents SET state = 'published', current_version = :v, "
                        "last_live_version = :v, "
                        "first_published_at = COALESCE(first_published_at, now()), "
                        f"updated_at = now(), {MARK_PENDING}, "
                        "draft_revision = draft_revision + 1 "
                        f"WHERE id = :id RETURNING {_AGENT_COLUMNS}"
                    ),
                    {"v": version, "id": current.id},
                )
            ).one()
            after = _agent(published, await self._lock_of(conn, published.id))
            # The approval last: its refusal rolls everything above back.
            await self._consume_approval(ctx, approved_action_id, "publishAgent", current)
            await self._emit(
                conn,
                ctx,
                EVENT_PUBLISHED,
                {"agent_id": after.id, "version": version, "tests_overridden": overridden},
            )
        if lock_taken is not None:
            # Taken by the confirmed publish itself (``_take_for_assistant``): audited as an
            # acquire is, so the record says who held the draft when it was published.
            await self._record(ctx, "agents.lock.acquired", after.id, None, lock_taken)
        if overridden:
            await self._record(
                ctx,
                "agents.tests.overridden",
                after.id,
                None,
                {"reason": override_reason, "failing_tests": failing, "version": version},
            )
        await self._record(ctx, "agents.version.published", after.id, before, after)
        # After the commit, outside the lifecycle lock (``_LOCK_LIFECYCLE``): the version live
        # when the move is made, never this one after a later publish (``_follow_live``).
        await self._follow_live(ctx, after.id)
        answer = AgentVersion(
            agent_id=after.id,
            version=version,
            definition=frozen,
            created_by=ctx.actor.id,
            created_at=created.created_at,
        )
        # The agent as publish left it (its draft revision moved): the ETag ``publishAgent``
        # answers with, so a client holding the profile need not re-read it to keep polling.
        return answer, after

    @staticmethod
    async def _record_pins(
        conn: AsyncConnection,
        ctx: TenantContext,
        kind: str,
        referrer_id: str,
        referrer_version: int,
        children: Sequence[AgentVersionRef],
    ) -> None:
        """``version_references`` rows for the child versions ``referrer`` pins, in ``conn``'s
        transaction; idempotent per pin. The child rows are already held ``FOR SHARE``."""
        for child in children:
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.version_references (tenant_id, referrer_kind, "
                    "referrer_id, referrer_version, agent_id, version) "
                    "VALUES (:t, :k, :rid, :rv, :a, :v) ON CONFLICT DO NOTHING"
                ),
                {
                    "t": _ten(ctx),
                    "k": kind,
                    "rid": referrer_id,
                    "rv": referrer_version,
                    "a": to_uuid(child.id, "agt"),
                    "v": child.version,
                },
            )

    async def _lock_agents(
        self, conn: AsyncConnection, agent_id: str, children: Sequence[str], *, write: bool
    ) -> Any:
        """The agent's row and its child agents' rows, locked **in id order**: the agent's ``FOR
        UPDATE`` when ``write`` (publish) and ``FOR SHARE`` otherwise (a test snapshot), each
        child's ``FOR SHARE``. One order for every path that holds more than one agent row, so two
        publishes that name each other wait rather than deadlock. Returns the agent's row; the
        children are re-read under their locks by ``_pins_under_lock``."""
        own = _names_nothing(agent_id)
        row: Any = None
        for target in sorted({own, *(to_uuid(c, "agt") for c in children)}):
            if target == own:
                row = await self._load(conn, agent_id, for_update=write, for_share=not write)
            else:
                await conn.execute(
                    text(f"SELECT 1 FROM {SCHEMA}.agents WHERE id = :id FOR SHARE"),
                    {"id": target},
                )
        return row

    async def _pins_under_lock(
        self, conn: AsyncConnection, row: Any, resolved: "_Resolved"
    ) -> tuple[tuple[AgentVersionRef, ...], tuple[str, KnowledgeMode] | None]:
        """The child agents and the knowledge set as they are pinned, read inside the writing
        transaction after ``_lock_agents`` took the child rows.

        A child is pinned to its current published version; a deleted, stopped or never-published
        child is ``agent.child_not_published`` (naming it), the same answer ``_resolve`` gave one
        the caller cannot read. The children re-read here are the draft's own (``_fresh`` has
        already said the draft is the one ``resolved`` was built from).

        A knowledge set must be ``ready`` (``agent.knowledge_not_ready`` while building, or when it
        failed or is gone), and its mode is ADR 0005 rule 1 against the pinned models' smallest
        known context window. A ready set is immutable, so a plain read is enough: nothing can
        make it not ready between this read and the commit.
        """
        children: list[AgentVersionRef] = []
        for child in _stored_children(row):
            found = (
                await conn.execute(
                    text(
                        f"SELECT state, current_version FROM {SCHEMA}.agents "
                        "WHERE id = :id AND state <> 'deleted'"
                    ),
                    {"id": to_uuid(child, "agt")},
                )
            ).first()
            if found is None or found.state != "published" or found.current_version is None:
                raise _child_not_published(child)
            children.append(AgentVersionRef(id=child, version=int(found.current_version)))
        knowledge: tuple[str, KnowledgeMode] | None = None
        if row.knowledge_set_id is not None:
            built = (
                await conn.execute(
                    text(f"SELECT status, token_count FROM {SCHEMA}.knowledge_sets WHERE id = :k"),
                    {"k": row.knowledge_set_id},
                )
            ).first()
            if built is None or built.status != "ready":
                raise ApiError("agent.knowledge_not_ready", status=409)
            limit = knowledge_prompt_limit(resolved.context_windows)
            mode: KnowledgeMode = "prompt" if built.token_count <= limit else "indexed"
            knowledge = (from_uuid(row.knowledge_set_id, "kset"), mode)
        return tuple(children), knowledge

    async def _generation_descriptors(
        self, ctx: TenantContext
    ) -> tuple[Sequence[EngineDescriptor], str | None]:
        """The descriptors a draft is checked against and the generation it records: the current
        generation's, from one read, or the descriptor file and none when no generations are
        bound (OpenAgenticFramework#34 point 1)."""
        if self._generations is None:
            return self._engines.descriptors(), None
        current = await self._generations.current_release_generation(ctx)
        return current.engine_descriptors, current.generation

    def _served(self, found: Any) -> FrozenAgent:
        """A stored frozen row as ``get_frozen`` and ``get_test_snapshot`` serve it. With
        generations bound, a row that still has none is ``platform.internal``: a missed backfill
        fails loudly instead of falling back to the current release (M06 point 1)."""
        if self._generations is not None and found.release_generation is None:
            logger.error("a frozen agent row has no release generation: was the backfill run?")
            raise ApiError("platform.internal", status=500)
        return recorded(FrozenAgent.model_validate(found.definition), found.release_generation)

    async def _resolve(self, ctx: TenantContext, row: Any) -> "_Resolved":
        """The model, its provider's protocol and the engine descriptor the draft names.

        Every one of these is another module's answer -- M4's catalogue, M4's provider, M7's
        descriptor file -- and none of them is read from a table of theirs (rules 4). It holds no
        connection of M6's, which is the whole point of being its own step.

        **Zero tests is a pass.** The full contract runs the agent's tests unless overridden; the
        slice has none, so there is nothing to pass, nothing to fail and no override to audit --
        which is a different thing from a test suite that happened to be empty.
        """
        # M4's and M5's checks run for the person (R20): the meta assistant's run reaches them as
        # its on-behalf-of user, whose permissions are the ceiling; the children stay the run's.
        outside = _as_person(ctx)
        # The agent itself is M5's assignment target at publish and at the test freeze, which
        # share this step (M06 amendment of 2026-11-29, OpenAgenticFramework#671).
        target = _assignment_target(row)
        if row.model_provider_id is None:
            raise ApiError("request.validation", status=400, details={"field": "model"})
        if row.engine_id is None:
            raise ApiError("request.validation", status=400, details={"field": "engine"})
        provider_id = from_uuid(row.model_provider_id, "prv")
        settings = AgentEngineSettings(**(row.engine_settings or {}))
        # One read of the current generation: the descriptors the draft is checked against and the
        # generation the frozen object records cannot name two releases (M06 point 1).
        descriptors, generation = await self._generation_descriptors(ctx)
        # M4 decides whether the model exists at all, and what its provider speaks.
        model = await self._models.get_model(outside, provider_id, row.model_name)
        protocol = await self._models.get_provider_protocol(outside, provider_id)
        # M7's own check, against the release's descriptor: the settings the engine supports, and
        # the provider protocols it can speak (``engine.provider_unsupported``, slice amendment
        # S0-3). ``protocol`` is passed rather than left ``None``, which is what makes the second
        # half of this check run at all.
        descriptor = get_engine_in(descriptors, row.engine_id, row.engine_version)
        # The reasoning strategy is an engine setting as well as a model mode (M07 ruling 2): an
        # engine that does not list it cannot honour it, and an unsupported setting is the
        # agent's refusal (``agent.setting_unsupported``, naming the settings).
        asked = dict(settings.__pydantic_extra__ or {})
        if row.reasoning_strategy is not None:
            asked[REASONING_SETTING] = row.reasoning_strategy
        try:
            validate_settings(
                descriptor, AgentEngineSettings.model_validate(asked), model, protocol=protocol
            )
        except ApiError as exc:
            if exc.code == "engine.setting_unsupported":
                raise ApiError(
                    "agent.setting_unsupported", status=400, details=dict(exc.details or {})
                ) from None
            raise
        # The fallback list (6.4): the draft's, or the tenant's order at publish for
        # ``use_tenant``, resolved now so the frozen definition never defers to a setting that can
        # change under it. Each model must exist, and M7's check runs for each as for the pinned
        # one: the engine must support the settings and speak the model's provider.
        asked_settings = AgentEngineSettings.model_validate(asked)
        fallback = await self._fallback_models(outside, row, descriptor, asked_settings)
        models = [(row.model_name, model), *((m.model_name, info) for m, info in fallback)]
        # A reasoning strategy is a mode of every model that may answer: a fallback answering in
        # the pinned model's place runs the same definition.
        if row.reasoning_strategy is not None:
            for name, info in models:
                if row.reasoning_strategy not in info.capabilities.reasoning_modes:
                    raise ApiError(
                        "agent.model_lacks_capability",
                        status=400,
                        details={"capability": "reasoning_modes", "model": name},
                    )
        # Conversation memory (S30-1): only on an engine that renders the conversation, and never
        # on a summary-only agent, whose turns would otherwise be stored.
        if row.memory_conversation and (
            row.summary_only or CONVERSATION_SETTING not in descriptor.supported_settings
        ):
            raise _unsupported(CONVERSATION_SETTING)
        # Notes (oaf-api#50): only on an engine that says it reads and saves them.
        if row.memory_notes and NOTES_SETTING not in descriptor.supported_settings:
            raise _unsupported(NOTES_SETTING)
        # Slice 2 (S10-5, S10-6): the tools and the one connection. The refusals a draft decides
        # alone come first, then the model, then M5's two answers about the connection.
        tools = _stored_tools(row)
        git = _git_setting(settings)
        described = [await self._describe(outside, n, tool) for n, tool in enumerate(tools)]
        for n, described_tool in enumerate(described):
            _refuse_assistant_only(n, described_tool)
            if _needs_checkout(described_tool) and git is None:
                raise _unsupported(f"tools[{n}]")
            # A write/act tool publishes with approval on or off (oaf-api#547). Slice 2 refused it
            # unless ``approval_off`` was set, because there was no approval gate yet (S10-5,
            # "must be undone (phase 3 5d)"). The gate is M9's ``begin_operation``, which reads the
            # frozen ``approval_off`` and opens a ``tool_approval`` when it is false: approval is on
            # by default, enforced at run time, so publish has nothing to refuse here.
        # Every model that may answer -- the pinned one and each fallback -- must have what the
        # agent needs of it: tool calling for tools, structured output for an output schema.
        # Structured output is the kernel's on every provider (ADR 0001 rule 4): the native
        # JSON-Schema mode or one forced tool call whose input schema is the output schema,
        # validated against the schema either way (M06 amendment 2026-11-25, oaf-api#587). Which
        # mode runs is the engine's; the minimal engine always uses the forced tool call. So a
        # model has it when it has either.
        # Requiring the native mode alone refused every model the catalogue does not mark native --
        # every Anthropic model and everything behind OpenRouter -- for an agent the engine runs.
        for name, info in models:
            if tools and not info.capabilities.tools:
                raise ApiError(
                    "agent.model_lacks_capability",
                    status=400,
                    details={"capability": "tools", "model": name},
                )
            structured = info.capabilities.structured_output_native or info.capabilities.tools
            if row.output_schema is not None and not structured:
                raise ApiError(
                    "agent.model_lacks_capability",
                    status=400,
                    details={"capability": "structured_output", "model": name},
                )
        bound: frozenset[str] = frozenset()
        kinds: set[str] = set()
        if git is not None:
            # ``connection.use`` on it, M1's decision through M5 (``connection.use_forbidden``),
            # then its kind: slice 2's ``git`` setting names a ``github_token`` connection only.
            await self._connections.check_usable(outside, [git.connection_id], target)
            git_info = await self._connections.get_connection(outside, git.connection_id)
            if git_info.kind != GIT_CONNECTION_KIND:
                raise _unsupported(f"engine_settings.{GIT_SETTING}")
            bound = frozenset({git_info.connection_id})
            kinds = {git_info.kind}
        # The draft's own connections (slice 3 of oaf-api#47): the publisher must be able to use
        # each (``connection.use_forbidden``), and on runner labels none may enter the box
        # (``connection.enters_box_on_remote_runner``, ADR 0017 point 12).
        own = _stored_connections(row)
        if own:
            await self._connections.check_usable(outside, list(own), target)
            for connection_id in own:
                kinds.add((await self._connections.get_connection(outside, connection_id)).kind)
            bound = bound | frozenset(own)
        labels = tuple(row.runner_labels or ())
        if labels and bound:
            await self._connections.check_bindable_on_runner(outside, sorted(bound), True)
        for n, about in enumerate(described):
            # A tool that acts through a connection needs a bound one of its kind.
            if about.connection_kind is not None and about.connection_kind not in kinds:
                raise _unsupported(f"tools[{n}]")
        # Allowed hosts (6.10), checked again against the installation's names as they are now.
        hosts = tuple(
            check_allowed_host(h, self._known_platform_names()) for h in row.allowed_hosts or ()
        )
        hosts += tuple(
            check_allowed_host(h, self._known_platform_names())
            for h in _catalogue_hosts(described)
            if h not in hosts
        )
        pins = await self._tools.pin_tools(
            outside, [ToolRef(tool_id=t.tool_id, schema_version=t.schema_version) for t in tools]
        )
        # The child agents (slice 2 of oaf-api#47): each one the publisher may read. Asked here,
        # holding no connection, because M1's answer opens its own; the write transaction then
        # re-reads each under its row lock. One the caller cannot read is answered exactly as one
        # that is not published, so the refusal tells a stranger nothing about it.
        # Bound to the children this draft pins (``target_pins``, oaf-api#525): the assistant's
        # run serving ``publishAgent`` or ``startAgentTestRun`` is admitted these reads and no
        # other agent's, even one its user can see.
        children = _stored_children(row)
        with serving_bound_targets("target_pins", children):
            for child in children:
                try:
                    await self._authorizer.authorize(ctx, READ, _target(child))
                except ApiError as exc:
                    if exc.code in ("auth.forbidden", "agent.not_found"):
                        raise _child_not_published(child) from None
                    raise
        return _Resolved(
            provider_id=provider_id,
            release_generation=generation,
            children=children,
            context_windows=tuple(info.context_window for _, info in models),
            fallback=tuple(m for m, _ in fallback),
            allowed_hosts=hosts,
            descriptor=descriptor,
            settings=settings,
            tools=tuple(
                PinnedAgentTool(
                    pin=pin,
                    approval_off=tool.approval_off,
                    safe_after_untrusted=tool.safe_after_untrusted,
                )
                for pin, tool in zip(pins, tools, strict=True)
            ),
            bound_connection_ids=bound,
        )

    async def _fallback_models(
        self,
        ctx: TenantContext,
        row: Any,
        descriptor: EngineDescriptor,
        settings: AgentEngineSettings,
    ) -> list[tuple[ModelChoice, ModelInfo]]:
        """The resolved fallback list with each model's catalogue entry. ``use_tenant`` is the
        tenant's order now (M4's defaults); a model that does not exist is M4's
        ``model.not_found``, and a provider the engine does not speak is
        ``engine.provider_unsupported``, as for the pinned model."""
        stored = _stored_fallback(row)
        named: list[Any] = (
            list((await self._models.get_defaults(ctx)).fallback_order)
            if stored == "use_tenant"
            else list(stored)
        )
        choices = [ModelChoice(provider_id=m.provider_id, model_name=m.model_name) for m in named]
        resolved: list[tuple[ModelChoice, ModelInfo]] = []
        for choice in choices:
            info = await self._models.get_model(ctx, choice.provider_id, choice.model_name)
            protocol = await self._models.get_provider_protocol(ctx, choice.provider_id)
            try:
                validate_settings(descriptor, settings, info, protocol=protocol)
            except ApiError as exc:
                if exc.code == "engine.setting_unsupported":
                    raise ApiError(
                        "agent.setting_unsupported", status=400, details=dict(exc.details or {})
                    ) from None
                raise
            resolved.append((choice, info))
        return resolved

    async def _describe(self, ctx: TenantContext, n: int, tool: AgentTool) -> ToolDescriptor:
        """The catalogue's descriptor for the version the draft stored, re-asked at publish: a
        version a later release dropped is ``tool.version_not_found`` rather than a pin against
        nothing."""
        try:
            return await self._tools.describe_tool(
                ctx, ToolRef(tool_id=tool.tool_id, schema_version=tool.schema_version)
            )
        except ApiError as exc:
            if exc.code in ("tool.not_found", "tool.version_not_found"):
                raise ApiError(
                    "tool.version_not_found", status=404, details={"field": f"tools[{n}]"}
                ) from None
            raise

    # --- section 3: the edit lock (P3S-9) ---------------------------------------------------

    async def gate(self, ctx: TenantContext, action: str, agent_id: str) -> None:
        """``action`` on the agent, worded as ``agent.not_found`` for a caller who may not read it.

        A person is asked ``agent.read`` first, because a role holding ``action`` tenant-wide is
        admitted for any id. The meta assistant's run is asked ``action`` first and ``agent.read``
        only to word a refusal: M1 admits the run only to the action the served operation checks
        (oaf-kernel#168 ruling 1), as ``acquire_lock`` does, and its user's sight of the agent was
        checked when the person's approval view was read (``approval_view``, R26)."""
        if ctx.credential != "run":
            await self._visible(ctx, agent_id)
            await self._authorizer.authorize(ctx, action, _target(agent_id))
            return
        try:
            await self._authorizer.authorize(ctx, action, _target(agent_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                await self._visible(ctx, agent_id)
            raise

    async def draft_readers(self, ctx: TenantContext, agent_ids: Sequence[str]) -> set[str]:
        """The agents among ``agent_ids`` whose draft the caller may see (``draft_access``)."""
        return await draft_readers(self._authorizer, ctx, agent_ids)

    async def sees_draft(self, ctx: TenantContext, agent_id: str) -> bool:
        """Whether the caller may see ``agent_id``'s draft (``draft_readers``)."""
        return agent_id in await self.draft_readers(ctx, [agent_id])

    async def allowed_actions(self, ctx: TenantContext, agent_id: str) -> list[AgentAction]:
        """What the caller may do with ``agent_id`` now (``Agent.allowed_actions``), for a caller
        ``getAgent`` has already admitted. Each answer is the check its operation makes: the
        credential kinds the operation admits, then M1's action on this agent (``permitted``).
        ``draft`` is ``draft_readers``' rule over the same answers (edit or test rights, whatever
        the credential kind), and ``copy`` is ``may_copy``.

        The meta assistant's run is answered with its user's rights (``permitted``), as its sight
        of the draft is; the run itself is further held to the operations its conversation allows.
        A suspended tenant and an owner's restore session admit reads only, so they answer an
        empty list: such a caller sees the published view, as any reader does."""
        granted: set[AgentAction] = set()
        raw: set[str] = set()
        for name, kinds, action in _ALLOWED:
            if not await permitted(self._authorizer, ctx, action, [agent_id]):
                continue
            raw.add(action)
            if ctx.credential in kinds:
                granted.add(name)
        if any(action in raw for action in DRAFT_ACTIONS):
            granted.add("draft")
        # The draft's sight is already answered above, so ``may_copy`` does not ask M1 again.
        if ctx.credential in KINDS["copy_agent"] and await self.may_copy(
            ctx, agent_id, sees_draft="draft" in granted
        ):
            granted.add("copy")
        return [name for name in AGENT_ACTIONS if name in granted]

    async def may_copy(
        self, ctx: TenantContext, agent_id: str, *, sees_draft: bool | None = None
    ) -> bool:
        """``copyAgent``'s standing: ``agent.copy`` (not shareable, so asked with no target),
        ``agent.read`` on the original and sight of its draft (``sees_draft``), because the copy
        is the draft. A caller that has just decided the draft's sight by the same rule passes it
        as ``sees_draft``; a caller without it is never admitted, so M1 is not asked."""
        if sees_draft is False:
            return False
        try:
            await self._authorizer.authorize(ctx, COPY)
            await self._authorizer.authorize(ctx, READ, _target(agent_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                return False
            raise
        if sees_draft is None:
            return await self.sees_draft(ctx, agent_id)
        return sees_draft

    async def gate_draft(self, ctx: TenantContext, agent_id: str) -> None:
        """The gate of a read of the draft's own data (its tests, results and knowledge):
        ``agent.not_found`` for a caller who may not read the agent, ``auth.forbidden`` for one
        who may read it but neither edit nor test it, as every other permission refusal."""
        await self._visible(ctx, agent_id)
        if not await self.sees_draft(ctx, agent_id):
            raise ApiError("auth.forbidden", status=403)

    async def _visible(self, ctx: TenantContext, agent_id: str) -> None:
        """``agent.not_found`` for an agent the caller may not even read (M06AgentsSuite's
        ``test_second_editor_gets_locked_error``): a lock answer must not tell a stranger that the
        agent exists, or who is editing it. A reader without ``agent.edit`` still gets
        ``auth.forbidden`` from the check that follows."""
        try:
            await self._authorizer.authorize(ctx, READ, _target(agent_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError("agent.not_found", status=404) from None
            raise

    async def _lock_operation(
        self,
        ctx: TenantContext,
        agent_id: str,
        decide: Callable[[LockState | None, datetime], Acquire | Renew | Refuse | NotHeld],
    ) -> tuple[Acquire | Renew | Refuse | NotHeld, Lock | None]:
        """One lock decision and its store, in **one** transaction (carried P2s of oaf-api#47).

        The agent row is taken ``FOR SHARE`` and checked to be a draft, then the lock row ``FOR
        UPDATE``, and only then is the clock read and the kernel asked to decide. So an acquire
        waits for a publish or a delete holding the agent row and then sees what it did; a renewal
        that waited on the lock row is judged by the time after the wait; and a takeover's audit
        names the holder it actually replaced, read under the same row lock. The store is still the
        compare-and-set (``store_lock_if``); a lost round (two first acquires of a lock row that
        does not exist yet) is tried again, up to the kernel's ``MAX_ATTEMPTS``, and then answered
        as the lock being somebody else's to hold right now.

        Returns the decision and the lock as callers were shown it before (``None`` when free).
        """
        for _ in range(MAX_ATTEMPTS):
            try:
                async with scoped_transaction(self._engine, ctx) as conn:
                    row = await self._load(conn, agent_id, for_share=True)
                    # A row to lock before the clock is read, even on a first acquisition: a free
                    # placeholder, inserted only if no row exists. A concurrent first acquirer's
                    # insert makes this one wait here; if that one rolls back, this one inserts,
                    # and either way the clock below is read after the wait.
                    await insert_free_lock(conn, _ten(ctx), row.id, ctx.actor.id)
                    found = await read_lock(conn, row.id, for_update=True)
                    now = self.now()
                    state = None if found is None else found[0]
                    previous = None if found is None or found[1] else _public_lock(found[0])
                    decision = decide(state, now)
                    if isinstance(decision, Acquire | Renew):
                        await store_lock_if(
                            conn, _ten(ctx), row.id, decision.expected_version, decision.state
                        )
                    return decision, previous
            except LockConflict:
                continue
        raise ApiError("agent.locked", status=409)

    async def acquire_lock(self, ctx: TenantContext, agent_id: str) -> Lock:
        """``acquireAgentLock``: free, the caller's own, or expired -- the caller holds it.
        Otherwise ``agent.locked`` with the holder. The kernel's ``decide_acquire`` decides and
        the store compare-and-sets, so of two callers racing for a free lock exactly one is told it
        holds it."""
        self._admit("acquire_lock", ctx)
        await self._edit_lock_authorized(ctx, agent_id)
        user = ctx.actor.id
        decision, _ = await self._lock_operation(
            ctx, agent_id, lambda state, now: decide_acquire(state, user, now)
        )
        if isinstance(decision, Refuse):
            raise ApiError("agent.locked", status=409, details={"holder": decision.holder})
        assert isinstance(decision, Acquire)
        lock = _public_lock(decision.state)
        assert lock is not None
        # Every write is audited (section 3): who took the lock, and as which source. The meta
        # assistant's record of its forward call finds this entry (M15); a renewal is not a new
        # holder and is not audited.
        await self._record(ctx, "agents.lock.acquired", agent_id, None, lock)
        return lock

    async def _edit_lock_authorized(self, ctx: TenantContext, agent_id: str) -> None:
        """``agent.edit`` first and ``agent.read`` only to word a refusal, for all three lock
        operations: the assistant's run is admitted only to the action the operation it serves
        checks (M1, oaf-kernel#168 ruling 1), so asking ``agent.read`` first refused it the lock
        (M8's ``_authorized``, the same) -- and, until oaf-api#602, every renewal and release, as
        ``agent.not_found``: the shipped prompt told it to release the lock when done, and every
        release failed."""
        try:
            await self._authorizer.authorize(ctx, EDIT, _target(agent_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                await self._visible(ctx, agent_id)
            raise

    async def renew_lock(self, ctx: TenantContext, agent_id: str) -> Lock:
        """``renewAgentLock``: the holder of a live lock extends it; anyone else, or a holder whose
        lease ran out (by the clock read after any wait for the lock row), gets
        ``agent.lock_not_held``."""
        self._admit("renew_lock", ctx)
        await self._edit_lock_authorized(ctx, agent_id)
        user = ctx.actor.id
        decision, _ = await self._lock_operation(
            ctx, agent_id, lambda state, now: decide_renew(state, user, now)
        )
        if isinstance(decision, NotHeld):
            raise ApiError("agent.lock_not_held", status=409)
        assert isinstance(decision, Renew)
        lock = _public_lock(decision.state)
        assert lock is not None
        return lock

    async def release_lock(self, ctx: TenantContext, agent_id: str) -> None:
        """``releaseAgentLock``: the holder of a live lock frees it. The row is held ``FOR UPDATE``
        while the holder and lease are checked, then marked released over the version read, which
        still grows: the row is never deleted (``locks``' docstring says why)."""
        self._admit("release_lock", ctx)
        await self._edit_lock_authorized(ctx, agent_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            state = await load_lock(conn, row.id, for_update=True)
            now = self.now()
            if state is None or state.holder_user_id != ctx.actor.id or is_expired(state, now):
                raise ApiError("agent.lock_not_held", status=409)
            if not await release_lock_if(conn, row.id, state.version, now):
                raise ApiError("agent.lock_not_held", status=409)

    async def take_over_lock(self, ctx: TenantContext, agent_id: str) -> Lock:
        """``takeOverAgentLock``: a tenant admin takes the lock whoever holds it (``agent.lock_
        takeover``, admin; ``auth.forbidden`` below). Audited, with the previous holder as read
        under the lock row the takeover writes."""
        self._admit("take_over_lock", ctx)
        await self._authorizer.authorize(ctx, TAKEOVER, _target(agent_id))
        admin = ctx.actor.id
        decision, previous = await self._lock_operation(
            ctx, agent_id, lambda state, now: decide_takeover(state, admin, now)
        )
        assert isinstance(decision, Acquire)
        lock = _public_lock(decision.state)
        assert lock is not None
        await self._record(ctx, "agents.lock.taken_over", agent_id, previous, lock)
        return lock

    # --- section 3: stop, copy, delete ------------------------------------------------------

    async def stop_agent(
        self, ctx: TenantContext, agent_id: str, *, cancel_running: bool = False
    ) -> Agent:
        """``stopAgent``: the agent is a draft again and ``current_published`` refuses it, so a
        late trigger cannot start a run; every version it published keeps working for whatever
        pins it (6.6).

        **``cancel_running`` fails closed** until M9's ``cancel_runs_of`` is wired here: a stop
        that said it cancelled runs it never reached would be the worse answer. M11's
        ``set_triggers_enabled_for`` is trimmed on the factory-first path (oaf-api#47 ruling);
        ``current_published`` refusing a stopped agent is what stops a trigger meanwhile.

        The stop holds the agent's lifecycle lock to its commit (``_LOCK_LIFECYCLE``), so M11
        cannot create or enable a trigger of the agent between this stop's check and its commit.
        """
        self._admit("stop_agent", ctx)
        await self._authorizer.authorize(ctx, STOP, _target(agent_id))
        if cancel_running:
            logger.error("stopAgent refused: cancel_running needs M9's cancel_runs_of")
            raise ApiError("platform.unavailable", status=503)
        async with scoped_transaction(self._engine, ctx) as conn:
            await _hold_lifecycle(conn, agent_id)  # before the row: ``_LOCK_LIFECYCLE``
            row = await self._load(conn, agent_id, for_update=True)
            if row.state != "published" or row.current_version is None:
                raise ApiError("agent.not_published", status=409)
            before = _agent(row, await self._lock_of(conn, row.id))
            stopped = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.agents SET state = 'draft', current_version = NULL, "
                        "updated_at = now(), draft_revision = draft_revision + 1 "
                        f"WHERE id = :id RETURNING {_AGENT_COLUMNS}"
                    ),
                    {"id": row.id},
                )
            ).one()
            after = _agent(stopped, await self._lock_of(conn, stopped.id))
            await self._emit(
                conn,
                ctx,
                EVENT_STOPPED,
                {
                    "agent_id": after.id,
                    "version": row.current_version,
                    "cancel_running": cancel_running,
                },
            )
        await self._record(ctx, "agents.agent.stopped", after.id, before, after)
        await self._follow_live(ctx, after.id, stopped_version=row.current_version)
        return after

    async def rollback_agent(self, ctx: TenantContext, agent_id: str, version: int) -> Agent:
        """``rollbackAgent`` (OpenAgenticFramework#597): make a retained version live again. The
        draft is untouched; the entry points follow after the commit (``_follow_live``).

        ``agent.not_published`` unless a version is live (a stopped agent is published again
        by publishing); ``agent.version_not_found`` for a version it never had. Asking for the
        version already live changes and records nothing, but the move is sent again: it is how
        a person reconnects the entry points to the live version. Checked against
        ``agent.publish``, the action that makes a version live, and a person's only.

        **The version's connections are checked as publish checks them** (owner decision of
        2 Dec 2026 on OpenAgenticFramework#671; M06 amendment of 2026-11-29): the person must
        hold ``connection.use`` on every connection the version binds, and each restricted one
        must be assigned to this agent (``M05.check_usable`` with the agent as target). Before
        anything changes, holding nothing, as publish asks M5; a version is immutable, so what it
        binds cannot move in between. This refuses a roll back that worked before for a person
        who has since lost ``connection.use`` on one of them.
        """
        self._admit("rollback_agent", ctx)
        await self._authorizer.authorize(ctx, PUBLISH, _target(agent_id))
        for _ in range(MAX_ATTEMPTS):
            checked = await self._rollback_usable(ctx, agent_id, version)
            if self._before_rollback_lock is not None:
                await self._before_rollback_lock()
            try:
                return await self._rollback_once(ctx, agent_id, version, checked)
            except _VersionAppeared:
                continue
        # A version is never deleted, so the second attempt finds it and checks it.
        logger.error("agent roll back: the version kept appearing after its check; 503")
        raise ApiError("platform.unavailable", status=503)

    async def _rollback_once(
        self, ctx: TenantContext, agent_id: str, version: int, checked: bool
    ) -> Agent:
        """One attempt of the roll back under the lifecycle lock. ``checked`` says whether the
        version existed when ``_rollback_usable`` checked its connections: the check is made
        holding nothing (a pooled connection held while M5 takes another is how a pool
        deadlocks), and this attempt is refused (``_VersionAppeared``, and tried again) when the
        version it is about to make live was not there to be checked. A version never changes,
        so one that was checked stays checked."""
        async with scoped_transaction(self._engine, ctx) as conn:
            await _hold_lifecycle(conn, agent_id)  # before the row: ``_LOCK_LIFECYCLE``
            row = await self._load(conn, agent_id, for_update=True)
            if row.state != "published" or row.current_version is None:
                raise ApiError("agent.not_published", status=409)
            found = (
                await conn.execute(
                    text(
                        f"SELECT 1 FROM {SCHEMA}.agent_versions "
                        "WHERE agent_id = :a AND version = :v"
                    ),
                    {"a": row.id, "v": version},
                )
            ).first()
            if found is None:
                raise ApiError("agent.version_not_found", status=404)
            if not checked:
                # The version did not exist when its connections were checked and does now
                # (a publish committed in between): check it before it can go live.
                raise _VersionAppeared
            before = await _with_unpublished(
                conn, row, _agent(row, await self._lock_of(conn, row.id))
            )
            if version == row.current_version:
                after = None
            else:
                moved = (
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.agents SET current_version = :v, "
                            f"last_live_version = :v, updated_at = now(), {MARK_PENDING}, "
                            "draft_revision = draft_revision + 1 "
                            f"WHERE id = :id RETURNING {_AGENT_COLUMNS}"
                        ),
                        {"v": version, "id": row.id},
                    )
                ).one()
                after = await _with_unpublished(
                    conn, moved, _agent(moved, await self._lock_of(conn, moved.id))
                )
                await self._emit(
                    conn,
                    ctx,
                    EVENT_ROLLED_BACK,
                    {
                        "agent_id": after.id,
                        "version": version,
                        "from_version": int(row.current_version),
                    },
                )
        if after is not None:
            await self._record(ctx, "agents.agent.rolled_back", after.id, before, after)
        await self._follow_live(ctx, before.id)
        return before if after is None else after

    async def _rollback_usable(self, ctx: TenantContext, agent_id: str, version: int) -> bool:
        """``M05.check_usable`` over the connections ``version`` binds, with the agent as target
        (``rollback_agent``). A version that binds none asks M5 nothing; a version the agent never
        had is left to the write transaction, which answers ``agent.version_not_found``; whether
        the version was there to be checked is returned, and ``_rollback_once`` refuses to make
        live one that was not. Asked of
        the version whatever the agent's state, because the state is read again under the row lock
        and a version never changes: a check that depended on the state read here could be
        skipped by a publish committed in between. So a stopped agent whose version names a
        connection the person may no longer use answers that refusal before
        ``agent.not_published``."""
        row_id = _names_nothing(agent_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        "SELECT definition -> 'bound_connection_ids' AS bound "
                        f"FROM {SCHEMA}.agent_versions WHERE agent_id = :a AND version = :v"
                    ),
                    {"a": row_id, "v": version},
                )
            ).first()
        if found is None:
            return False
        bound = [c for c in (found.bound or []) if isinstance(c, str)]
        if bound:
            target = AssignmentTarget(target_kind="agent", target_id=from_uuid(row_id, "agt"))
            await self._connections.check_usable(_as_person(ctx), bound, target)
        return True

    async def classify_change(
        self, ctx: TenantContext, agent_id: str, operation_id: str, body: dict[str, Any]
    ) -> ChangeClass:
        """M06 section 2 ``classify_change`` (OpenAgenticFramework#597): what a proposed draft
        write would change against the current draft, each element classified by M09's
        ``classify_call`` (the one list; no copy here), and whether the agent has ever been
        published. Writes nothing.

        M9's gate, under the assistant's own run, for an agent its user can read: the user's
        ``agent.read`` is asked as for ``getAgent`` (``agent.not_found`` when it cannot)."""
        self._admit("classify_change", ctx)
        try:
            # As the assistant's ``agents.get`` reads it: ``getAgent`` is in the run's allowed
            # operations and decided by its user's own read access (``USER_READS``).
            with serving_operation("getAgent"):
                await self._authorizer.authorize(ctx, READ, _target(agent_id))
        except ApiError as exc:
            if exc.code in ("auth.forbidden", "request.bad_id"):
                raise ApiError("agent.not_found", status=404) from None
            raise
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            current = _agent(row, None)
        elements = classify_call(operation_id, _draft_json(current), body, "agent_id")
        ever = row.first_published_at is not None
        return ChangeClass(
            elements=elements,
            card=ever and any(e.risky for e in elements),
            ever_published=ever,
            revision=int(row.draft_revision),
        )

    async def copy_agent(
        self,
        ctx: TenantContext,
        agent_id: str,
        name: str | None,
        *,
        avatar_seed: str | None = None,
    ) -> Agent:
        """``copyAgent``: a new draft of the caller's with the original's draft content; the
        original is untouched. The copy names the same knowledge set, which is not owned by any
        one agent's lifetime (``knowledge_sets`` has no foreign key to ``agents``), so deleting the
        original never reaches it. ``agent.copy`` is not shareable: the copy is the caller's own,
        so reading the original's draft is the only standing it needs there: ``agent.read`` and
        edit or test rights on it (``may_copy``), since the copy is the draft.

        **The copy never keeps the original's robot**: ``avatar_seed`` when its robot is free and
        it is not the original's seed, else a free one (``robots.pick_seed``)."""
        self._admit("copy_agent", ctx)
        if not await self.may_copy(ctx, agent_id):
            raise ApiError("auth.forbidden", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            original = await self._load(conn, agent_id)
            proposed = None if avatar_seed == original.avatar_seed else avatar_seed
            robot_seed, robot = await pick_seed(conn, _ten(ctx), proposed)
            row = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.agents (tenant_id, name, specialisation, role, "
                        "purpose, avatar_file_id, prompt, background_knowledge, guidelines, "
                        "examples, model_provider_id, model_name, reasoning_strategy, creativity, "
                        "max_tokens, fallback, engine_id, engine_version, engine_settings, tools, "
                        "child_agents, bound_connection_ids, max_steps, max_run_time_s, "
                        "max_spend, memory_conversation, memory_notes, notes_scope, "
                        "output_schema, runner_labels, allowed_hosts, knowledge_set_id, "
                        "knowledge_mode, summary_only, long_lived, idle_pause_s, input_schema, "
                        "avatar_seed, robot_key, created_by) "
                        "SELECT tenant_id, COALESCE(:name, left(name || ' (copy)', 120)), "
                        "specialisation, role, purpose, avatar_file_id, prompt, "
                        "background_knowledge, guidelines, examples, model_provider_id, "
                        "model_name, reasoning_strategy, creativity, max_tokens, fallback, "
                        "engine_id, engine_version, engine_settings, tools, child_agents, "
                        "bound_connection_ids, max_steps, max_run_time_s, max_spend, "
                        "memory_conversation, memory_notes, notes_scope, output_schema, "
                        "runner_labels, allowed_hosts, knowledge_set_id, knowledge_mode, "
                        "summary_only, long_lived, idle_pause_s, input_schema, :seed, :robot, "
                        ":by "
                        f"FROM {SCHEMA}.agents WHERE id = :id RETURNING {_AGENT_COLUMNS}"
                    ),
                    {
                        "name": name,
                        "by": ctx.actor.id,
                        "id": original.id,
                        "seed": robot_seed,
                        "robot": robot,
                    },
                )
            ).one()
            now = self.now()
            await store_lock_if(conn, _ten(ctx), row.id, None, LockState(ctx.actor.id, now, now, 1))
            agent = _agent(row, await self._lock_of(conn, row.id))
            await self._emit(
                conn,
                ctx,
                EVENT_CREATED,
                {"agent_id": agent.id, "name": agent.name, "specialisation": None},
            )
        await self._authorizer.register_resource(ctx, TargetRef(kind=RESOURCE_KIND, id=agent.id))
        await self._record(ctx, "agents.agent.created", agent.id, None, agent)
        await self._record(ctx, "agents.agent.copied", agent_id, None, {"copy": agent.id})
        return agent

    async def delete_agent(
        self, ctx: TenantContext, agent_id: str, *, if_match: int | None = None
    ) -> None:
        """``deleteAgent``: refused with ``agent.referenced`` (details: every referrer) while any
        published workflow, agent or template version pins one of its versions (rules 10, 13).

        **The row is kept, in state ``deleted``** (carried from oaf-api#459): a published version
        is never deleted, so neither is the agent that owns it, and every version number it ever
        published stays retired. A deleted agent is not found by any route. Its lock is released
        (the row stays, as every released lock's does).

        The agent row is locked ``FOR UPDATE`` first; ``add_references`` takes ``FOR SHARE`` on
        the agents it pins, so a reference recorded concurrently either commits first (and this
        refuses) or waits and finds the agent gone.

        ``if_match`` (in process only; M15's undo of an assistant's create, oaf-api#53) makes the
        delete the reversal of a create, decided in this transaction under the row lock: refused
        once the agent has any published version (``agent.published_read_only``), unless the
        caller holds the live edit lock, and unless the draft is still at ``if_match``
        (``agent.stale_draft``). The public route passes none.
        """
        self._admit("delete_agent", ctx)
        await self._authorizer.authorize(ctx, DELETE, _target(agent_id))
        async with scoped_transaction(self._engine, ctx) as conn:
            await _hold_lifecycle(conn, agent_id)  # before the row: ``_LOCK_LIFECYCLE``
            row = await self._load(conn, agent_id, for_update=True)
            if if_match is not None:
                await self._reversal_of_create(conn, ctx, row, if_match)
            referrers = (
                await conn.execute(
                    text(
                        "SELECT DISTINCT referrer_kind, referrer_id, referrer_version "
                        f"FROM {SCHEMA}.version_references WHERE agent_id = :a "
                        "ORDER BY referrer_kind, referrer_id, referrer_version"
                    ),
                    {"a": row.id},
                )
            ).all()
            if referrers:
                raise ApiError(
                    "agent.referenced",
                    status=ERROR_CODES["agent.referenced"],
                    details={
                        "referrers": [
                            {
                                "kind": r.referrer_kind,
                                "id": r.referrer_id,
                                "version": r.referrer_version,
                            }
                            for r in referrers
                        ]
                    },
                )
            before = _agent(row, await self._lock_of(conn, row.id))
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.agents SET state = 'deleted', deleted_at = now(), "
                    "current_version = NULL, updated_at = now(), "
                    "draft_revision = draft_revision + 1 WHERE id = :id"
                ),
                {"id": row.id},
            )
            await release_lock_if(conn, row.id, None, self.now())
            # Nothing pins this agent (the check above), so none of its versions can run again,
            # and the child versions they pinned are released with it (rules 10, 13).
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.version_references "
                    "WHERE referrer_kind = 'agent' AND referrer_id = :rid"
                ),
                {"rid": before.id},
            )
            await self._emit(conn, ctx, EVENT_DELETED, {"agent_id": before.id})
        await self._record(ctx, "agents.agent.deleted", before.id, before, None)
        if row.current_version is not None:  # a published agent deleted: its triggers stop
            await self._follow_triggers(ctx, before.id, row.current_version, False)

    # --- section 3: versions ----------------------------------------------------------------

    async def list_versions(
        self, ctx: TenantContext, agent_id: str, params: PageParams
    ) -> AgentVersionPage:
        """``listAgentVersions``, newest first; the cursor is the last version shown."""
        self._admit("list_versions", ctx)
        await self._authorizer.authorize(ctx, READ, _target(agent_id))
        before = _version_cursor(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT version, created_by, created_at, release_generation "
                        f"FROM {SCHEMA}.agent_versions "
                        "WHERE agent_id = :a AND (CAST(:before AS integer) IS NULL "
                        "OR version < :before) ORDER BY version DESC LIMIT :limit"
                    ),
                    {"a": row.id, "before": before, "limit": params.limit + 1},
                )
            ).all()
            page = rows[: params.limit]
            candidates = (
                await _migration_candidates(conn, row.id, [r.version for r in page])
                if ctx.credential in _SEES_TEST_STANDING
                else {}
            )
        cursor = (
            encode_cursor({"v": page[-1].version}, ctx)
            if len(rows) > params.limit and page
            else None
        )
        current = await current_generation_or_none(self._generations, ctx)
        return AgentVersionPage(
            current_release_generation=current,
            items=[
                AgentVersionSummary(
                    version=r.version,
                    created_by=r.created_by,
                    created_at=r.created_at,
                    release_generation=r.release_generation,
                    migration_candidate=candidates.get(r.version),
                )
                for r in page
            ],
            next_cursor=cursor,
        )

    async def get_version(self, ctx: TenantContext, agent_id: str, version: int) -> AgentVersion:
        """``getAgentVersion``: one frozen version, read-only; ``agent.version_not_found``."""
        self._admit("get_version", ctx)
        await self._authorizer.authorize(ctx, READ, _target(agent_id))
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            found = (
                await conn.execute(
                    text(
                        f"SELECT version, definition, created_by, created_at, release_generation "
                        f"FROM {SCHEMA}.agent_versions WHERE agent_id = :a AND version = :v"
                    ),
                    {"a": row.id, "v": version},
                )
            ).first()
        if found is None:
            raise ApiError("agent.version_not_found", status=404)
        return AgentVersion(
            agent_id=from_uuid(row.id, "agt"),
            version=found.version,
            definition=recorded(
                FrozenAgent.model_validate(found.definition), found.release_generation
            ),
            created_by=found.created_by,
            created_at=found.created_at,
        )

    async def newer_versions_of_draft(self, ctx: TenantContext, agent_id: str) -> NewerVersions:
        """``getAgentNewerVersions``: the child agents with a newer published version than the one
        the agent's latest published version pins (6.6). A draft names its children by id and
        pins nothing until it is published, so "the draft's pins" are the ones its last publish
        made; an agent never published has none. The tools are M5's ``newer_versions`` over the
        same version's tool pins, offered and never applied."""
        self._admit("newer_versions_of_draft", ctx)
        await self._authorizer.authorize(ctx, READ, _target(agent_id))
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            latest = (
                await conn.execute(
                    text(
                        f"SELECT definition FROM {SCHEMA}.agent_versions WHERE agent_id = :a "
                        "ORDER BY version DESC LIMIT 1"
                    ),
                    {"a": row.id},
                )
            ).first()
        # Only the pins are read, not the whole definition: this route answers child agents and
        # tools and nothing else of the version.
        definition = {} if latest is None else (latest.definition or {})
        refs = [AgentVersionRef.model_validate(c) for c in definition.get("child_agents") or []]
        offers = await self.newer_versions(ctx, refs)
        tool_pins = [PinnedTool.model_validate(t["pin"]) for t in definition.get("tools") or []]
        tool_offers = await self._tools.newer_versions(ctx, tool_pins) if tool_pins else []
        return NewerVersions(
            child_agents=[
                NewerVersion(agent_id=o.current.id, pinned=o.current.version, newer=o.newer.version)
                for o in offers
            ],
            tools=[
                NewerToolVersion(
                    tool_id=o.current.tool_id,
                    pinned=o.current.schema_version,
                    newer=o.newer.schema_version,
                )
                for o in tool_offers
            ],
        )

    # --- section 2: references and newer versions -------------------------------------------

    async def add_references(
        self, ctx: TenantContext, referrer: Referrer, refs: list[AgentVersionRef]
    ) -> None:
        """Record that a published workflow, agent or template version pins these agent
        versions. Each must exist and be readable by the caller; idempotent per pin."""
        self._admit("add_references", ctx)
        for ref in refs:
            await self._authorizer.authorize(ctx, READ, _target(ref.id))
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._write_references(conn, ctx, referrer, refs)

    async def add_references_in(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        referrer: Referrer,
        refs: Sequence[AgentVersionRef],
    ) -> None:
        """``add_references`` **in the caller's transaction**, for M8's publish (P4S-27: the
        version and its agent pins commit together or not at all), as M4's
        ``hold_providers_for_pin`` takes its row lock in M6's. The rows written are still M6's
        and only M6 writes them (rules 4); ``conn`` is the caller's ``scoped_transaction`` under
        the same credential, so the wall is the same one.

        It asks M1 nothing: the caller resolved every ref through ``current_published`` under
        the same credential first, which is M6's ``agent.read`` check, and asking again here
        would open a second connection while ``conn`` is held. Admits the meta assistant's
        ``run (on-behalf-of)`` as the publisher's credential (contract M08 *Depends on*)."""
        self._admit("add_references_in", ctx)
        await self._write_references(conn, ctx, referrer, refs)

    async def release_references_in(
        self, conn: AsyncConnection, ctx: TenantContext, referrer: Referrer
    ) -> None:
        """``release_references`` in the caller's transaction, for M8's ``deleteWorkflow``: a
        deleted workflow's versions pin nothing, and its agent pins go with the delete."""
        self._admit("release_references_in", ctx)
        await conn.execute(
            text(
                f"DELETE FROM {SCHEMA}.version_references WHERE referrer_kind = :k "
                "AND referrer_id = :rid AND referrer_version = :rv"
            ),
            {"k": referrer.kind, "rid": referrer.id, "rv": referrer.version},
        )

    async def workflow_memory_in(
        self, conn: AsyncConnection, workflow_id: str
    ) -> list[WorkflowMemoryEntry]:
        """What a workflow remembers (``memory.py``), newest first, in the transaction in which M8
        decided that the caller may read it."""
        rows = (
            await conn.execute(
                text(
                    f"SELECT key, left(text, {MEMORY_PREVIEW_CHARS}) AS preview, "
                    "length(text) AS characters, run_id, created_at "
                    f"FROM {SCHEMA}.notes WHERE workflow_id = :w ORDER BY created_at DESC, key"
                ),
                {"w": to_uuid(workflow_id, "wf")},
            )
        ).all()
        return [
            WorkflowMemoryEntry(
                key=r.key,
                preview=r.preview,
                characters=r.characters,
                run_id=r.run_id,
                saved_at=r.created_at,
            )
            for r in rows
        ]

    async def forget_workflow_in(
        self, conn: AsyncConnection, workflow_id: str, key: str | None = None
    ) -> None:
        """Delete one key a workflow remembers, or all of them, in the transaction in which M8
        decided that the caller may."""
        await conn.execute(
            text(
                f"DELETE FROM {SCHEMA}.notes WHERE workflow_id = :w "
                "AND (CAST(:k AS text) IS NULL OR key = :k)"
            ),
            {"w": to_uuid(workflow_id, "wf"), "k": key},
        )

    @staticmethod
    async def _write_references(
        conn: AsyncConnection,
        ctx: TenantContext,
        referrer: Referrer,
        refs: Sequence[AgentVersionRef],
    ) -> None:
        for ref in sorted(set(refs), key=lambda r: (r.id, r.version)):
            held = (
                await conn.execute(
                    text(
                        f"SELECT a.id FROM {SCHEMA}.agents a JOIN {SCHEMA}.agent_versions v "
                        "ON v.tenant_id = a.tenant_id AND v.agent_id = a.id "
                        "WHERE a.id = :a AND v.version = :v AND a.state <> 'deleted' "
                        "FOR SHARE OF a"
                    ),
                    {"a": _names_nothing(ref.id), "v": ref.version},
                )
            ).first()
            if held is None:
                raise ApiError("agent.version_not_found", status=404)
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.version_references (tenant_id, referrer_kind, "
                    "referrer_id, referrer_version, agent_id, version) "
                    "VALUES (:t, :k, :rid, :rv, :a, :v) ON CONFLICT DO NOTHING"
                ),
                {
                    "t": _ten(ctx),
                    "k": referrer.kind,
                    "rid": referrer.id,
                    "rv": referrer.version,
                    "a": held.id,
                    "v": ref.version,
                },
            )

    async def release_references(self, ctx: TenantContext, referrer: Referrer) -> None:
        """Drop a referrer's pins once it can no longer run (its own version deleted)."""
        self._admit("release_references", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.version_references WHERE referrer_kind = :k "
                    "AND referrer_id = :rid AND referrer_version = :rv"
                ),
                {"k": referrer.kind, "rid": referrer.id, "rv": referrer.version},
            )

    async def newer_versions(
        self, ctx: TenantContext, refs: list[AgentVersionRef]
    ) -> list[NewerAgent]:
        """For each pinned ref whose agent's live version is newer, the offer; applies nothing.
        An agent the caller cannot read, or one that is not published, offers nothing."""
        self._admit("newer_versions", ctx)
        offers: list[NewerAgent] = []
        for ref in refs:
            try:
                live = await self.current_published(ctx, ref.id)
            except ApiError:
                continue
            if live.version > ref.version:
                offers.append(NewerAgent(current=ref, newer=live))
        return offers

    # --- section 2: AgentDefinitions --------------------------------------------------------

    async def _firing_pins(
        self, ctx: TenantContext, agent_id: str, version: int | None = None
    ) -> bool:
        """True when the ``job`` credential in scope is a live trigger firing of this tenant whose
        trigger pins this agent (and this version, when one is given) now (oaf-kernel#218). The
        trigger is the credential's binding, read through M11's definer, never the caller's word;
        any other job, and every other credential, is False."""
        if ctx.credential != "job":
            return False
        async with scoped_transaction(self._engine, ctx) as conn:
            pin = await bound_trigger_pin(conn)
        return pins(pin, "agent", agent_id, version)

    async def get_frozen(self, ctx: TenantContext, ref: AgentVersionRef) -> FrozenAgent:
        """The frozen definition of agent X version N (section 2).

        **The returned value aliases nothing stored**, which the contract makes the store's
        obligation: every call reads the row back from Postgres and validates a new ``FrozenAgent``
        from it, so the mappings a caller could edit in place -- ``output_schema`` and the extras
        of ``AgentEngineSettings`` -- belong to that caller's value alone. There is no in-memory
        row here to copy, which is the same guarantee by a shorter route.
        """
        self._admit("get_frozen", ctx)
        if ctx.credential == "job":
            # Only the version the firing's own trigger pins (oaf-kernel#218), decided before the
            # row is read, so a version it may not read refuses alike whether or not it exists.
            # A plain job, and a firing of a trigger pinning anything else, are refused.
            if not await self._firing_pins(ctx, ref.agent_id, ref.version):
                raise ApiError("auth.forbidden", status=403)
        else:
            await self._authorizer.authorize(ctx, READ, _target(ref.agent_id))
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT definition, release_generation FROM {SCHEMA}.agent_versions "
                        "WHERE agent_id = :a AND version = :v"
                    ),
                    {"a": _names_nothing(ref.agent_id), "v": ref.version},
                )
            ).first()
            # A deleted agent's row is kept, so the versions something still pins answer here.
            exists = (
                found is not None
                or (
                    await conn.execute(
                        text(f"SELECT 1 FROM {SCHEMA}.agents WHERE id = :a"),
                        {"a": _names_nothing(ref.agent_id)},
                    )
                ).first()
                is not None
            )
        if not exists:
            raise ApiError("agent.not_found", status=404)
        if found is None:
            raise ApiError("agent.version_not_found", status=404)
        return self._served(found)

    # --- section 2: test snapshots and the approval view (slice 2 of oaf-api#47) -------------

    async def freeze_draft_for_test(
        self,
        ctx: TenantContext,
        agent_id: str,
        *,
        inside: Callable[[AsyncConnection, Any, str], Awaitable[None]] | None = None,
        approved_action_id: str | None = None,
    ) -> str:
        """Freeze the current draft into an immutable test snapshot, every pin resolved now; its
        ``snap_`` id.

        ``inside`` runs in the transaction that writes the snapshot, after it, with the agent's
        row held ``FOR SHARE`` at the snapshot's revision: ``runAgentTests`` reads the test cases
        and writes their pending rows there, so the cases graded are the snapshot's revision's
        (a test write moves the revision under ``FOR UPDATE`` of the same row, so it waits), and
        the rows are committed with the snapshot, before any run starts. If it raises, nothing
        is frozen. Behind the test-run routes (6.6): what a test run executes and resumes on,
        so a durable resume never sees a later draft.

        The same three steps as publish and the same checks, minus what only publish does: no
        lock or ``If-Match`` (a test reads the draft, it does not write it), no provider hold and
        no references (a snapshot pins nothing that must outlive it). The draft is read, resolved
        holding no connection, then re-read under ``FOR SHARE`` with the children's rows; if a
        write moved the revision in between, the round is taken again from the new draft (up to
        ``MAX_ATTEMPTS``, then ``agent.stale_draft``), so the snapshot is always of one revision.

        The meta assistant's run (``startAgentTestRun``, section 3) names ``approved_action_id``,
        used up in the snapshot's transaction at the snapshot's revision and content hash: a
        refusal freezes nothing.
        """
        frozen = await self._freeze_for_test(
            ctx, agent_id, inside=inside, approved_action_id=approved_action_id, use_now=True
        )
        return frozen.snapshot_id

    async def freeze_approved_draft_for_test(
        self, ctx: TenantContext, agent_id: str, *, approved_action_id: str | None
    ) -> TestSnapshot:
        """``startAgentTestRun``'s freeze (OpenAgenticFramework#76): ``freeze_draft_for_test``,
        except that the meta assistant's approval is **checked** in the snapshot's transaction
        and **used up only after M9 has started the run** (``use_test_approval``).

        A refused start then leaves the person's approval usable for the retry, where using it
        first spent it on a run that never existed. The check reads the action from M9
        (``get_pending_action``) and refuses, freezing nothing, whatever ``consume_approved_action``
        would refuse: not approved by a person, another call or revision, already used, or a draft
        whose content hash moved. M9's use stays the authority, after the start.
        """
        return await self._freeze_for_test(
            ctx, agent_id, inside=None, approved_action_id=approved_action_id, use_now=False
        )

    async def use_test_approval(
        self, ctx: TenantContext, approved_action_id: str | None, snapshot: TestSnapshot
    ) -> None:
        """Use up the approval ``freeze_approved_draft_for_test`` checked, at the snapshot's
        revision and content hash: what the person approved is what was frozen and started."""
        if snapshot.call is None or snapshot.content_hash is None:
            return
        await self._use_approval(ctx, approved_action_id, snapshot.call, snapshot.content_hash)

    async def _freeze_for_test(
        self,
        ctx: TenantContext,
        agent_id: str,
        *,
        inside: Callable[[AsyncConnection, Any, str], Awaitable[None]] | None,
        approved_action_id: str | None,
        use_now: bool,
    ) -> TestSnapshot:
        """The freeze both callers share. ``use_now``: the approval is used up in the snapshot's
        transaction (``freeze_draft_for_test``); otherwise it is only checked there and the call
        it is for is returned (``freeze_approved_draft_for_test``)."""
        self._admit("freeze_draft_for_test", ctx)
        self._need_approval(ctx, approved_action_id)
        await self.gate(ctx, TEST, agent_id)
        for _ in range(MAX_ATTEMPTS):
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._load(conn, agent_id)
            _refuse_deferred_settings(row)
            resolved = await self._resolve(ctx, row)
            async with scoped_transaction(self._engine, ctx) as conn:
                current = await self._lock_agents(conn, agent_id, resolved.children, write=False)
                if current.draft_revision != row.draft_revision:
                    continue
                children, knowledge = await self._pins_under_lock(conn, current, resolved)
                frozen = _frozen(
                    current, resolved, children, knowledge, input_schemas=self._input_schemas
                )
                await hold_generation(conn, frozen.release_generation)
                created = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.agent_test_snapshots (tenant_id, agent_id, "
                            "draft_revision, definition, created_by, release_generation) "
                            "VALUES (:t, :a, :r, :d, :by, :g) RETURNING id"
                        ),
                        {
                            "t": _ten(ctx),
                            "a": current.id,
                            "r": current.draft_revision,
                            "d": _json(frozen.model_dump(mode="json")),
                            "by": ctx.actor.id,
                            "g": frozen.release_generation,
                        },
                    )
                ).one()
                snapshot_id = from_uuid(created.id, SNAPSHOT_PREFIX)
                # The child versions the snapshot pinned are retained while its run can resolve
                # them, as a published version's are: a child deleted during the test is refused
                # (``agent.referenced``, naming the snapshot) until the snapshot is released.
                await self._record_pins(conn, ctx, SNAPSHOT_REFERRER, snapshot_id, 1, children)
                if inside is not None:
                    await inside(conn, current, snapshot_id)
                if use_now:
                    await self._consume_approval(
                        ctx, approved_action_id, "startAgentTestRun", current
                    )
                    return TestSnapshot(snapshot_id)
                approved = self._approved_call(ctx, "startAgentTestRun", current)
                if approved is not None:
                    await self._check_approval(ctx, approved_action_id, *approved)
            if approved is None:
                return TestSnapshot(snapshot_id)
            return TestSnapshot(snapshot_id, call=approved[0], content_hash=approved[1])
        raise ApiError("agent.stale_draft", status=412)

    async def get_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> FrozenAgent:
        """The frozen draft a test run executes, the same on every claim and resume of that run.

        Read access is the snapshot's agent's (section 2, amended by oaf-kernel#169): a person's
        credential needs ``agent.read`` on it, and a ``run`` credential reaches only the snapshot
        its own recorded scope names (``agent:<agt_…>:<snap_…>``, the ``version_ref`` M9 records
        for a test run), and the meta assistant's run reaches one only as ``startAgentTestRun``
        does: ``agent.test`` on its agent for its user (OpenAgenticFramework#76). Every other
        answer -- an unknown or malformed id, another tenant's, one
        the caller may not read -- is ``agent.version_not_found``, the code of a frozen
        definition that is not there. Like ``get_frozen``, each call validates a new value from
        the stored row, so nothing returned aliases what is stored.
        """
        self._admit("get_test_snapshot", ctx)
        missing = ApiError("agent.version_not_found", status=404)
        try:
            snapshot = to_uuid(snapshot_id, SNAPSHOT_PREFIX)
        except ApiError:
            raise missing from None
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT agent_id, definition, release_generation "
                        f"FROM {SCHEMA}.agent_test_snapshots WHERE id = :s"
                    ),
                    {"s": snapshot},
                )
            ).first()
        if found is None:
            raise missing
        agent_id = from_uuid(found.agent_id, "agt")
        canonical = from_uuid(snapshot, SNAPSHOT_PREFIX)
        if ctx.credential == "run" and ctx.actor.kind == "user":
            # The meta assistant's run, which M1 resolves to act as its user (R12): M9 reads the
            # snapshot under it once, to start the test run ``startAgentTestRun`` asked for (M09
            # section 2, "a test run through M06/M08, started for the on-behalf-of user";
            # OpenAgenticFramework#76). Admitted as that operation is: ``agent.test`` on this
            # agent, decided by M1 for the user, so it reads no snapshot its user could not test.
            try:
                with serving_operation("startAgentTestRun"):
                    await self._authorizer.authorize(ctx, TEST, _target(agent_id))
            except ApiError as exc:
                if exc.code in ("auth.forbidden", "agent.not_found"):
                    raise missing from None
                raise
        elif ctx.credential == "run":
            if self._scopes is None:
                logger.error("get_test_snapshot refused a run credential: no M1 run scopes bound")
                raise missing
            try:
                scope = await self._scopes.run_scope(ctx, ctx.actor.id)
            except ApiError:
                raise missing from None
            if scope.version_ref != f"agent:{agent_id}:{canonical}":
                raise missing
        else:
            # A person's credential: the snapshot is the draft, so read access to it is the
            # draft's (``sees_draft``: edit or test rights), not ``agent.read`` alone.
            try:
                await self._authorizer.authorize(ctx, READ, _target(agent_id))
            except ApiError as exc:
                if exc.code in ("auth.forbidden", "agent.not_found"):
                    raise missing from None
                raise
            if not await self.sees_draft(ctx, agent_id):
                raise missing
        return self._served(found)

    async def release_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> None:
        """Drop a test snapshot's retention of the child versions it pinned, once its run has
        ended or the snapshot has expired; the snapshot itself is kept (P3S-13). Idempotent: an
        unknown, already released or another tenant's snapshot releases nothing. For M9's run
        end (the ``run.run.*`` event job) and the snapshot retention decided in phase 4."""
        self._admit("release_test_snapshot", ctx)
        try:
            canonical = from_uuid(to_uuid(snapshot_id, SNAPSHOT_PREFIX), SNAPSHOT_PREFIX)
        except ApiError:
            return
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.version_references "
                    "WHERE referrer_kind = :k AND referrer_id = :rid"
                ),
                {"k": SNAPSHOT_REFERRER, "rid": canonical},
            )

    def _need_approval(self, ctx: TenantContext, approved_action_id: str | None) -> None:
        """The meta assistant's run names an approved action, and M9 is there to use it up."""
        if ctx.credential != "run":
            return
        if approved_action_id is None:
            raise ApiError("agent.confirmation_required", status=403)
        if self._approvals is None:
            logger.error("assistant publish or test run refused: no M9 bound for approved actions")
            raise ApiError("platform.unavailable", status=503)

    async def _consume_approval(
        self,
        ctx: TenantContext,
        approved_action_id: str | None,
        operation_id: Literal["publishAgent", "startAgentTestRun"],
        row: Any,
    ) -> None:
        """M9's ``consume_approved_action`` for the meta assistant's run (section 3): exactly
        this operation on this agent at ``row``'s draft revision, with the content hash
        ``approval_view`` gave the person who approved it. A draft that moved since answers
        ``pending_action.changed_since_approval``; every other refusal is
        ``agent.confirmation_required``. Nothing for any other credential."""
        approved = self._approved_call(ctx, operation_id, row)
        if approved is not None:
            await self._use_approval(ctx, approved_action_id, *approved)

    @staticmethod
    def _approved_call(
        ctx: TenantContext,
        operation_id: Literal["publishAgent", "startAgentTestRun"],
        row: Any,
    ) -> tuple[ConfirmedCall, str] | None:
        """The call an approval must confirm for ``row``, and the content hash it must carry;
        ``None`` for any credential but a run's, which needs no approval."""
        if ctx.credential != "run":
            return None
        call = ConfirmedCall(
            operation_id=operation_id,
            target_kind="agent",
            target_id=from_uuid(row.id, "agt"),
            revision=int(row.draft_revision),
        )
        return call, f"sha256:{_content_digest(row)}"

    async def _use_approval(
        self,
        ctx: TenantContext,
        approved_action_id: str | None,
        call: ConfirmedCall,
        content_hash: str,
    ) -> None:
        """M9's ``consume_approved_action``, its refusals in M06's words (``_consume_approval``)."""
        if ctx.credential != "run":
            return
        assert approved_action_id is not None and self._approvals is not None
        try:
            await self._approvals.consume_approved_action(
                ctx, approved_action_id, call, content_hash
            )
        except ApiError as exc:
            if exc.code == "pending_action.changed_since_approval":
                raise
            raise ApiError("agent.confirmation_required", status=403) from None

    async def _check_approval(
        self,
        ctx: TenantContext,
        approved_action_id: str | None,
        call: ConfirmedCall,
        content_hash: str,
    ) -> None:
        """Refuse, without using it, an approval ``consume_approved_action`` would refuse for
        ``call`` (``freeze_approved_draft_for_test``): read from M9 under the run's own
        credential, which sees only its own run's actions. The same two answers as using it."""
        if ctx.credential != "run":
            return
        assert approved_action_id is not None and self._approvals is not None
        try:
            action = await self._approvals.get_pending_action(ctx, approved_action_id)
        except ApiError:
            raise ApiError("agent.confirmation_required", status=403) from None
        approved = action.confirms
        if (
            action.kind != "assistant_change"
            or action.status != "approved"
            or action.answered_by_kind not in _APPROVED_BY
            or approved is None
            or not _confirms(approved, call)
            or action.used_at is not None
        ):
            raise ApiError("agent.confirmation_required", status=403)
        if action.content_hash != content_hash:
            raise ApiError("pending_action.changed_since_approval", status=409)

    # --- host grants (OpenAgenticFramework#55) ---------------------------------------------
    #
    # A grant is a site the agent may reach beyond its frozen ``allowed_hosts``, stored when a
    # person answers **Always for this agent** on M9's ``host_access`` card. Not part of the
    # version, so none of these touches the draft, the lock or a published version. None is in
    # ``OPERATION_ACTIONS`` or ``USER_READS``: the assistant's run reaches no grant.

    async def list_host_grants(self, ctx: TenantContext, agent_id: str) -> list[HostGrant]:
        """``listAgentHostGrants``: the agent's grants, oldest first, for whoever may read it."""
        self._admit("list_host_grants", ctx)
        await self.gate(ctx, READ, agent_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            return await select_grants(conn, row.id)

    async def revoke_host_grant(self, ctx: TenantContext, agent_id: str, host: str) -> None:
        """``revokeAgentHostGrant``: remove one grant; the agent's next run no longer reaches the
        host. Edit rights on the agent; ``agent.host_grant_not_found`` when there is none. A host
        that is not a plain lowercase name is refused rather than read as another spelling."""
        self._admit("revoke_host_grant", ctx)
        try:
            check_host_name(host)
        except ValueError:
            raise ApiError("request.validation", status=400, details={"field": "host"}) from None
        await self.gate(ctx, EDIT, agent_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            if not await delete_grant(conn, row.id, host):
                raise ApiError("agent.host_grant_not_found", status=404)
        await self._record(ctx, "agents.host_grant.revoked", agent_id, {"host": host}, None)

    async def get_frozen_for_run(self, ctx: TenantContext, ref: AgentVersionRef) -> FrozenAgent:
        """``get_frozen`` as M9 reads it over the listener: the same admission and refusals, and
        ``allowed_hosts`` is the frozen list followed by the agent's grants (M06 amendment of
        2026-12-19, point 1), cut at the broker's route cap. M9 builds the box's routes from it,
        so a granted host is listed with no republish, and a revoked one is gone at the next
        read. The stored version, the in-process ``get_frozen`` and every public read are
        unchanged. The grants are read under the same credential, so a firing's ``job`` and a
        pinned child's ``run`` get theirs."""
        frozen = await self.get_frozen(ctx, ref)
        async with scoped_transaction(self._engine, ctx) as conn:
            granted = await grant_hosts(conn, to_uuid(ref.agent_id, "agt"))
        return self._with_grants(frozen, granted)

    async def get_test_snapshot_for_run(self, ctx: TenantContext, snapshot_id: str) -> FrozenAgent:
        """``get_test_snapshot`` as M9 reads it over the listener, with the snapshot's agent's
        grants after its listed hosts, as ``get_frozen_for_run``."""
        frozen = await self.get_test_snapshot(ctx, snapshot_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            agent = (
                await conn.execute(
                    text(f"SELECT agent_id FROM {SCHEMA}.agent_test_snapshots WHERE id = :s"),
                    {"s": to_uuid(snapshot_id, SNAPSHOT_PREFIX)},
                )
            ).scalar_one()
            granted = await grant_hosts(conn, agent)
        return self._with_grants(frozen, granted)

    def _with_grants(self, frozen: FrozenAgent, granted: tuple[str, ...]) -> FrozenAgent:
        """``frozen`` with its grants after its listed hosts. A grant naming the installation's
        own names as they are now is left out, as publish would refuse it."""
        names = self._known_platform_names()
        usable: list[str] = []
        for host in granted:
            try:
                check_allowed_host(host, names)
            except ApiError:
                logger.warning("a host grant names the installation and is not listed")
                continue
            usable.append(host)
        return frozen.model_copy(
            update={"allowed_hosts": listed_hosts(frozen.allowed_hosts, usable)}
        )

    async def add_host_grant(self, ctx: TenantContext, request: HostGrantCreate) -> HostGrant:
        """M9's call when a person answers **Always for this agent**, under that person's
        session, so the edit-rights check is theirs. One grant per (agent, host): a repeat, or
        two answers at once, return the first grant, and only the call that stored it is
        audited."""
        self._admit("add_host_grant", ctx)
        # The check every published host gets: never one of the installation's own names.
        try:
            check_allowed_host(request.host, self._known_platform_names())
        except ApiError as exc:
            if exc.code == "platform.unavailable":
                raise
            raise ApiError("request.validation", status=400, details={"field": "host"}) from None
        await self.gate(ctx, EDIT, request.agent_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, request.agent_id)
            grant, created = await insert_grant(
                conn, _ten(ctx), row.id, request.host, ctx.actor.id, request.from_run_id
            )
        if created:
            await self._record(
                ctx,
                "agents.host_grant.added",
                request.agent_id,
                None,
                {"host": grant.host, "from_run_id": grant.from_run_id},
            )
        return grant

    # --- the owner export (oaf-api#55) ------------------------------------------------------

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[AgentDefinitionDoc]:
        """M2's owner export (6.2): every agent of the tenant that is not deleted and every
        version it published, secret-free (``export.py``). The kind is refused at once; the owner
        role is M1's, checked before the first read."""
        self._admit("export_for_tenant", ctx)
        return self._export(ctx)

    async def _export(self, ctx: TenantContext) -> AsyncIterator[AgentDefinitionDoc]:
        await self._authorizer.authorize(ctx, EXPORT_ACTION)
        async for doc in export_agents(self._engine, ctx):
            yield doc

    async def approval_view(self, ctx: TenantContext, agent_id: str, revision: int) -> ApprovalView:
        """Ruling R26: what M9 records when an ``assistant_change`` is created.

        ``agent.stale_draft`` unless ``revision`` is the current draft revision. ``content_hash``
        is SHA-256 over the canonical JSON of the whole draft **and its revision**, so any later
        write changes it. ``diff`` is field-level, one line per changed field
        (``<field>: <before> -> <after>``, values as canonical JSON), against the agent's latest
        published version -- the one a stopped agent's draft was taken from -- or against nothing
        when it was never published. Rendered here from stored values, never from the caller.
        ``allowed_hosts`` is listed even when unchanged (``allowed_hosts (unchanged): [...]``),
        so the outbound hosts are on every approval card (oaf-box#60).
        """
        self._admit("approval_view", ctx)
        await self._authorizer.authorize(ctx, READ, _target(agent_id))
        # The view is the whole draft: a person's credential needs edit or test rights on it, and
        # so does a run acting as a user (the assistant's), by that user's rights now. Any other
        # run is held to its operation by M1, as before.
        acts_for_person = ctx.credential != "run" or ctx.actor.kind == "user"
        if acts_for_person and not await self.sees_draft(ctx, agent_id):
            raise ApiError("auth.forbidden", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
            # Against the last published version (OpenAgenticFramework#597): the live one, or for
            # a stopped agent the one live when it stopped, which after a roll back is not always
            # the highest number. A row with no recorded one falls back to the highest.
            latest = (
                await conn.execute(
                    text(
                        f"SELECT definition FROM {SCHEMA}.agent_versions WHERE agent_id = :a "
                        "ORDER BY (version = :live) DESC, version DESC LIMIT 1"
                    ),
                    {"a": row.id, "live": row.last_live_version},
                )
            ).first()
        if revision != row.draft_revision:
            raise ApiError("agent.stale_draft", status=412)
        draft = _draft_view(_agent(row, None))
        digest = _content_digest(row)
        before: dict[str, Any] = (
            {}
            if latest is None
            else _published_view(FrozenAgent.model_validate(latest.definition), draft)
        )
        lines = [
            f"{name}: {_canonical(before.get(name))} -> {_canonical(draft[name])}"
            for name in _DRAFT_FIELDS
            if before.get(name) != draft[name]
        ]
        if before.get("allowed_hosts") == draft["allowed_hosts"]:
            # oaf-box#60: the hosts are on every card, changed or not. A test run and a publish
            # both reach them, and the person approving either is the one approving the hosts.
            lines.append(f"allowed_hosts (unchanged): {_canonical(draft['allowed_hosts'])}")
        return ApprovalView(content_hash=f"sha256:{digest}", diff="\n".join(lines))

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        """The live version for entry points; ``agent.not_published`` when draft or stopped."""
        self._admit("current_published", ctx)
        # A trigger firing's job reads it for the agent its own trigger pins, so M9 can check the
        # pin is still live (oaf-kernel#218); every other caller is ``agent.read``'s.
        if not await self._firing_pins(ctx, agent_id):
            await self._authorizer.authorize(ctx, READ, _target(agent_id))
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, agent_id)
        if row.state != "published" or row.current_version is None:
            raise ApiError("agent.not_published", status=409)
        return AgentVersionRef(agent_id=from_uuid(row.id, "agt"), version=row.current_version)

    async def agents_naming_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> tuple[list[tuple[str, str]], int]:
        """The agents, as ``(id, name)`` oldest first, whose draft or live version names
        ``connection_id`` (oaf-ui#138): the draft's connections or its ``git`` setting's, or what
        the live version binds; ``listTargetConnections``' reading, the other way round. A caller
        who may not see an agent's draft is answered from the version it is shown instead
        (``_naming_users``). One statement, then one ``filter_authorized`` and one
        ``draft_readers``: an agent the caller may not read is left out and only counted (the
        second value; the tenant wall keeps the count to the caller's own workspace). A deleted
        agent is never listed or counted."""
        self._admit("agents_naming_connection", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (await conn.execute(_NAMING_CONNECTION, {"c": connection_id})).all()
        if not rows:
            return [], 0
        allowed = {
            t.ref.id
            for t in await self._authorizer.filter_authorized(
                ctx, READ, [_target(from_uuid(r.id, "agt")) for r in rows]
            )
        }
        readers = await self.draft_readers(ctx, list(allowed))
        return _naming_users(rows, allowed, readers)

    async def count_versions_using_provider(self, ctx: TenantContext, provider_id: str) -> int:
        """How many published versions of ctx's tenant use ``provider_id`` (section 2, phase 3):
        its pinned model, any model of its fallback list, or its ``provider_ids`` scope names it.
        Every row of ``agent_versions`` is a published version, and a stopped agent's versions
        still count: a version is never deleted while anything that can run references it, so
        this errs towards "in use".

        No ``authorize``: the one caller is M4's ``deleteProvider``, which has already checked
        ``provider.manage``, and the answer is a count inside the caller's own tenant wall.
        """
        self._admit("count_versions_using_provider", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT count(*) AS n FROM {SCHEMA}.agent_versions v "
                        "WHERE coalesce(v.definition -> 'model' -> 'provider_ids', '[]'::jsonb) "
                        "  @> jsonb_build_array(CAST(:p AS text)) "
                        "OR v.definition -> 'model' -> 'model' ->> 'provider_id' = :p "
                        "OR EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce("
                        "  v.definition -> 'model' -> 'fallback', '[]'::jsonb)) f "
                        "  WHERE f ->> 'provider_id' = :p)"
                    ),
                    {"p": provider_id},
                )
            ).one()
        return int(found.n)


def _confirms(approved: ConfirmedCall, call: ConfirmedCall) -> bool:
    """M9's comparison of an approved call with the one being made (oaf-kernel#204): the request
    digest only when the approval carries one, the operation, target and revision always."""
    if approved.request_digest is not None and call.request_digest != approved.request_digest:
        return False
    unbound = {"request_digest": None}
    return approved.model_copy(update=unbound) == call.model_copy(update=unbound)


@dataclass(frozen=True)
class _Resolved:
    """What publish learned from M4 and M7 before it took a connection to write with."""

    provider_id: str
    descriptor: EngineDescriptor
    settings: AgentEngineSettings
    tools: tuple[PinnedAgentTool, ...] = ()
    bound_connection_ids: frozenset[str] = frozenset()
    #: The child agents the draft names, each readable by the publisher (pinned under lock later).
    children: tuple[str, ...] = ()
    #: The context windows of the pinned models (ADR 0005 rule 1). The model alone until fallback
    #: lists are served, which is also every model the frozen definition pins.
    context_windows: tuple[int | None, ...] = ()
    #: The resolved fallback list (6.4) and the allowed hosts as checked at publish (6.10).
    fallback: tuple[ModelChoice, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    #: The current release generation the draft was checked against (OpenAgenticFramework#34);
    #: ``None`` only when no generations are bound.
    release_generation: str | None = None


def _child_not_published(agent_id: str) -> ApiError:
    return ApiError("agent.child_not_published", status=409, details={"agent_id": agent_id})


def _frozen(
    row: Any,
    resolved: _Resolved,
    children: tuple[AgentVersionRef, ...] = (),
    knowledge: tuple[str, KnowledgeMode] | None = None,
    *,
    input_schemas: bool = False,
) -> FrozenAgent:
    """The draft as a ``FrozenAgent``: the row that is about to be frozen, and what was resolved
    for it. Pure, so what is written is a function of the two and of nothing else."""
    long_lived = bool(row.long_lived)
    kind_default = default_limits(long_lived=long_lived)
    return FrozenAgent(
        release_generation=resolved.release_generation,
        configuration=AgentConfiguration(
            name=row.name,
            prompt=row.prompt,
            specialisation=row.specialisation,
            role=row.role,
            purpose=row.purpose,
            avatar_file_id=_avatar_of(row),
            background_knowledge=row.background_knowledge,
            guidelines=row.guidelines,
        ),
        examples=tuple(KernelExample(**e) for e in (row.examples or [])),
        model=ModelSettings(
            model=ModelChoice(provider_id=resolved.provider_id, model_name=row.model_name),
            reasoning_strategy=row.reasoning_strategy,
            creativity=None if row.creativity is None else float(row.creativity),
            max_tokens=row.max_tokens,
            fallback=resolved.fallback,
            # Every provider the model and its fallbacks name: M3 refuses a broker request for
            # any other (ruling R22), so this field is the run's whole provider scope.
            provider_ids=frozenset(
                {resolved.provider_id, *(m.provider_id for m in resolved.fallback)}
            ),
        ),
        engine_id=resolved.descriptor.engine_id,
        engine_version=resolved.descriptor.version,
        engine_settings=resolved.settings,
        tools=resolved.tools,
        child_agents=children,
        knowledge_set_id=None if knowledge is None else knowledge[0],
        knowledge_mode=None if knowledge is None else knowledge[1],
        memory=MemorySettings(
            conversation=row.memory_conversation,
            notes=row.memory_notes,
            notes_scope=row.notes_scope,
        ),
        output_schema=_frozen_output_schema(row.output_schema),
        input_schema=_frozen_input_schema(row.input_schema, enabled=input_schemas),
        # Gaps 4: a run time the draft left unset is the default of its kind, decided here.
        limits=AgentLimits(
            max_steps=row.max_steps,
            max_run_time_s=(
                row.max_run_time_s
                if row.max_run_time_s is not None
                else kind_default.max_run_time_s
            ),
            max_spend=row.max_spend,
            idle_pause_s=row.idle_pause_s or IDLE_PAUSE_DEFAULT_S,
        ),
        runner_labels=frozenset(row.runner_labels or ()),
        allowed_hosts=resolved.allowed_hosts,
        bound_connection_ids=resolved.bound_connection_ids,
        summary_only=bool(row.summary_only),
        long_lived=long_lived,
    )


def _unsupported(setting: str) -> ApiError:
    return ApiError("agent.setting_unsupported", status=400, details={"setting": setting})


def _refuse_assistant_only(n: int, tool: ToolDescriptor) -> None:
    """``agent.setting_unsupported`` naming the tool when it is the assistant's own: every run of
    the agent would fail as it starts (oaf-api#175). Asked when the draft is written and again at
    publish, for a draft written before this check."""
    if assistant_only(tool):
        raise ApiError(
            "agent.setting_unsupported",
            status=400,
            details={
                "setting": f"tools[{n}]",
                "reason": ASSISTANT_ONLY,
                "tool_id": tool.tool_id,
                "tool_name": tool.name,
            },
        )


def _setting_off(setting: str, flag: str) -> ApiError:
    """The ``agent.setting_unsupported`` cause the installation can fix (oaf-api#704).

    Three different things answer this code: the engine does not list the setting, a stored value
    is the wrong shape, and this one -- the platform has the setting turned off, deliberately,
    and an operator turns it on. Only the last has an action, and with ``{"setting": <name>}``
    alone a caller cannot tell it from the other two: it reads the code's message, which names
    the engine, and sends the person to change the agent instead of the deployment. So this
    refusal carries ``reason`` (which the others do not, so the discriminator is its presence)
    and the environment variable to set, and never names the engine, which is not the cause.
    """
    return ApiError(
        "agent.setting_unsupported",
        status=400,
        details={"setting": setting, "reason": INSTALLATION_SETTING_OFF, "flag": flag},
    )


#: The details of the kernel's schema refusal that may be passed on. A path traverses the schema's
#: own keys and indices, so `at` carries author-chosen NAMES (which is the point -- "a fault inside
#: some property" is not actionable) but no schema VALUE. `keyword` is a closed vocabulary.
_KEPT_DETAILS = frozenset({"at", "keyword"})


def _check_output_schema(schema: Any) -> None:
    """``request.validation`` (400) when ``schema`` may not be stored as an agent's
    ``output_schema``; nothing is written.

    **This defers to the kernel's ``check_schema``, which is the check the RUN performs.** Two
    review rounds on the first version of this change were, between them, finding the same thing:
    it reimplemented that check here and the copy diverged. `oaf_kernel.providers.structured`
    validates the schema with Draft 2020-12 before a model answer is checked against it, so a
    schema that check refuses **cannot work at run time whatever this function does** -- and one it
    admits must not be refused here, or the API is stricter than the platform.

    **What agreement does NOT buy, said plainly because the first version of this docstring implied
    otherwise.** A provider's structured-output mode accepts a narrower subset again, so a schema
    that passes both this and the kernel's check can still be refused by the provider at a run:
    ``{"type": "string"}`` is the example. Refusing that subset here would reject schemas that
    publish and work today, and oaf-api#708 carries it as its own question. So this agrees with the
    *platform's* check, not with every provider's.

    That resolves both rounds' P1s rather than patching them. The first round called hard-coded
    2020-12 a regression for a Draft 7 schema; honouring ``$schema`` instead made the API *more
    permissive than the runtime*, which was worse. The second called the refusal of an ECMAScript
    named capture group a regression; the runtime cannot compile that pattern either, so refusing
    it early is the service matching itself.

    **Mostly a field-name change, with two deliberate exceptions** (the JSON probe
    below, and the fallbacks that answer ``(root)``): the kernel says
    ``field: schema`` because its caller is a provider request. Here the author is
    editing ``output_schema`` and needs to be told which field of their draft to fix.
    ``at`` and ``keyword`` pass through as the kernel built them, and nothing else
    does -- see ``_KEPT_DETAILS``.

    Two holes in the kernel's check are covered here and filed against it, because neither should
    answer 500:

    * it admits ``{"const": nan}``, which ``json.dumps`` writes as a bare ``NaN`` token that is not
      JSON and no provider will read;
    * a ``pattern`` of ``a{4294967296}`` raises ``OverflowError``, and deep nesting
      ``RecursionError``, neither of which is a ``SchemaError``.
    """
    if schema is None:
        # No schema is always admitted. Both call sites guard this already; it is restated here
        # because the first draft of this rewrite dropped it and a function whose contract admits
        # ``None`` must not refuse it if a third caller ever appears.
        return
    try:
        json.dumps(schema, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    except Exception:  # noqa: BLE001 - the probe itself must never be the thing that 500s
        # ``NaN`` and a lone surrogate are ``ValueError`` subclasses, but a schema nested about ten
        # thousand deep raises ``RecursionError`` from ``json.dumps`` -- measured, and it is
        # neither ``TypeError`` nor ``ValueError``, so the narrower handler this replaces let it
        # escape as a 500. A non-string key does NOT raise: ``json.dumps`` writes an int key as
        # ``"1"``, so that case is admitted here and judged by the schema check below.
        raise ApiError(
            "request.validation",
            status=400,
            details={"field": "output_schema", "at": "(root)"},
        ) from None
    try:
        _runtime_check_schema(schema)
    except ApiError as refused:
        raise ApiError(
            "request.validation",
            status=400,
            # An allowlist, not "everything except field": a validator message embeds the
            # offending value, so the day the kernel adds a `message` or `value` detail, copying
            # every key would echo an author's schema content into this refusal. Nothing leaks
            # today; this makes that a property of this function rather than of the kernel.
            details={
                "field": "output_schema",
                **{k: v for k, v in (refused.details or {}).items() if k in _KEPT_DETAILS},
            },
        ) from refused
    except Exception as broke:  # noqa: BLE001 - see the docstring: never a 500 from a schema
        raise ApiError(
            "request.validation",
            status=400,
            details={"field": "output_schema", "at": "(root)"},
        ) from broke


def _check_input_schema(schema: Any) -> None:
    """``request.validation`` (400) naming why, when the kernel would not store ``schema`` as an
    agent's ``input_schema`` (OpenAgenticFramework#593 point 1); nothing is written."""
    problem = input_schema_problem(schema)
    if problem is not None:
        raise ApiError(
            "request.validation",
            status=400,
            details={"field": "input_schema", "reason": problem},
        )


def _frozen_output_schema(stored: Any) -> dict[str, Any] | None:
    """The draft's ``output_schema`` as publish and a test snapshot freeze it, **checked again**.

    A draft saved before this check existed can hold a schema the write would refuse now, and
    freezing it would put it beyond repair: a published version cannot be edited, so an agent whose
    only fault is its schema would never run and could not be fixed. Same reason
    ``_frozen_input_schema`` re-checks."""
    if stored is None:
        return None
    schema: dict[str, Any] = json.loads(_json(stored))
    _check_output_schema(schema)
    return schema


def _frozen_input_schema(stored: Any, *, enabled: bool) -> dict[str, Any] | None:
    """The draft's ``input_schema`` as publish and a test snapshot freeze it: refused while the
    installation has the setting off (a draft saved before it was turned off, a rollback), so no
    version carries the field before every reader can read it; checked again, so a stored value
    the check would refuse now is never frozen; and copied, so the version does not alias the
    row."""
    if stored is None:
        return None
    if not enabled:
        raise _setting_off("input_schema", INPUT_SCHEMA_FLAG)
    schema = json.loads(_json(stored))
    _check_input_schema(schema)
    return cast(dict[str, Any], schema)


def _git_setting(settings: AgentEngineSettings) -> GitSetting | None:
    """The ``git`` engine setting, or ``None`` when the draft has none; a value that is not
    ``{connection_id, base_ref}`` is ``agent.setting_unsupported`` and never frozen."""
    extras = settings.__pydantic_extra__ or {}
    if GIT_SETTING not in extras:
        return None
    try:
        return GitSetting.model_validate(extras[GIT_SETTING])
    except ValidationError:
        raise _unsupported(f"engine_settings.{GIT_SETTING}") from None


def _refuse_deferred_settings(row: Any) -> None:
    """Refuse a draft naming anything this release cannot freeze faithfully.

    A child agents or connections list that is not the shape ``updateAgentDraft`` writes is
    refused (``_stored_children``, ``_stored_connections``) rather than read as empty.
    ``agent.setting_unsupported`` names the field, so the answer says which one. The values come
    from the row the publish already read, so nothing is re-read between the check and the freeze.
    """
    _stored_children(row)
    _stored_connections(row)


def _version_cursor(params: PageParams, ctx: TenantContext) -> int | None:
    """The last version a ``listAgentVersions`` page showed, checked: a cursor is the client's."""
    if params.cursor is None:
        return None
    value = decode_cursor(params.cursor, ctx).get("v")
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ApiError("request.bad_cursor", status=400)
    return value


def _keyset(params: PageParams, ctx: TenantContext) -> tuple[str, str] | None:
    """The ``(created_at, id)`` an agent cursor carries: a keyset, so an insert during paging
    cannot make a page repeat or skip a row.

    **Every field is checked, because a cursor's contents are the client's.** ``decode_cursor``
    authenticates nothing -- the kernel says so in as many words ("a client can write a cursor by
    hand", rules Gap 7) -- so a well-formed cursor carrying ``{"at": "garbage"}`` reaches here. Fed
    straight to ``fromisoformat`` that is a ``ValueError`` and a 500 for a request a client
    malformed; checked, it is ``request.bad_cursor``. Row-level security re-applies the caller's
    scope to whatever position the cursor names, so this is about the answer's shape and not about
    the wall. The same shape M4's ``_keyset`` already keeps.
    """
    if params.cursor is None:
        return None
    position = decode_cursor(params.cursor, ctx)
    at, identifier = position.get("at"), position.get("id")
    if not isinstance(at, str) or not isinstance(identifier, str):
        raise ApiError("request.bad_cursor", status=400)
    try:
        datetime.fromisoformat(at)
        uuid.UUID(identifier)
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None
    return at, identifier


def _robot_only(changes: Mapping[str, Any]) -> bool:
    """A draft write whose only field is the robot (``avatar_seed``): metadata, so it moves no
    ``draft_revision`` (``_write_draft``). An empty write is not one: it still bumps."""
    return set(changes) == {"avatar_seed"}


def _assignments(
    changes: dict[str, Any], *, robot: int | None = None
) -> tuple[str, dict[str, Any]]:
    """The ``SET`` clause for the draft fields a request carried, and its bound values.

    Every column name comes from ``_SETTABLE`` and every value is bound, so a request body decides
    *which* of this module's columns are written and never *what* the statement says. A request
    that carried nothing still bumps the revision and ``updated_at``, which the caller's statement
    adds, so the clause is never empty (a robot-only write moves ``updated_at`` and not the
    revision, ``_robot_only``).
    """
    parts: list[str] = []
    values: dict[str, Any] = {}
    for field, value in changes.items():
        columns = _SETTABLE[field]
        if field == "model":
            parts += ["model_provider_id = :model_provider_id", "model_name = :model_name"]
            values["model_provider_id"] = (
                None if value is None else to_uuid(value.provider_id, "prv")
            )
            values["model_name"] = None if value is None else value.model_name
        elif field == "engine":
            parts += ["engine_id = :engine_id", "engine_version = :engine_version"]
            values["engine_id"] = None if value is None else value.engine_id
            values["engine_version"] = None if value is None else value.version
        elif field == "tools":
            parts.append("tools = :tools")
            values["tools"] = _json([t.model_dump(mode="json") for t in value])
        elif field == "child_agents":
            parts.append("child_agents = :child_agents")
            values["child_agents"] = _json(value or [])
        elif field in _JSON_LISTS:
            column = _JSON_LISTS[field]
            parts.append(f"{column} = :{column}")
            values[column] = _json(
                [v.model_dump(mode="json") if hasattr(v, "model_dump") else v for v in value or []]
            )
        elif field == "fallback":
            parts.append("fallback = :fallback")
            values["fallback"] = _json(
                value if value == "use_tenant" else [m.model_dump(mode="json") for m in value]
            )
        elif field in ("output_schema", "input_schema"):
            parts.append(f"{field} = :{field}")
            values[field] = None if value is None else _json(value)
        elif field in ("summary_only", "long_lived"):
            parts.append(f"{field} = :{field}")
            values[field] = bool(value)
        elif field == "idle_pause":
            parts.append("idle_pause_s = :idle_pause_s")
            values["idle_pause_s"] = value
        elif field == "avatar_file_id":
            # The column is a ``uuid``; the boundary id is ``fil_``. Already checked readable with
            # M18 by ``update_agent_draft``, which is also where a malformed id is refused, so by
            # here the conversion cannot fail for a value that reached the statement.
            parts.append("avatar_file_id = :avatar_file_id")
            values["avatar_file_id"] = None if value is None else to_uuid(value, "fil")
        elif field == "avatar_seed":
            # Chosen free by ``_write_draft`` (``robots.pick_seed``), with its key: the two are
            # always written together.
            parts += ["avatar_seed = :avatar_seed", "robot_key = :robot_key"]
            values["avatar_seed"] = value
            values["robot_key"] = robot
        elif field == "memory":
            parts += [
                "memory_conversation = :memory_conversation",
                "memory_notes = :memory_notes",
                "notes_scope = :notes_scope",
            ]
            values["memory_conversation"] = value is not None and value.conversation
            values["memory_notes"] = value is not None and value.notes
            values["notes_scope"] = "agent" if value is None else value.notes_scope
        elif field == "engine_settings":
            parts.append("engine_settings = :engine_settings")
            values["engine_settings"] = _json(
                {} if value is None else value.model_dump(mode="json")
            )
        else:
            column = columns[0]
            parts.append(f"{column} = :{column}")
            values[column] = value
    if not parts:
        # Nothing to set; the caller's statement still bumps the revision, and a no-op draft save
        # is a save -- the UI's autosave sends one whenever a person opens and closes a field.
        parts.append("name = name")
    return ", ".join(parts), values


def _child_choices(agent_id: str, choices: list[str] | None) -> list[str]:
    """The child agents a draft write names, each in its canonical ``agt_`` form. A malformed id,
    one named twice, or the agent itself is ``request.validation`` naming the entry: the first can
    never be pinned, the second would pin one agent twice, and the third can never be published
    while its own draft is the one being published."""
    seen: list[str] = []
    for n, choice in enumerate(choices or []):
        field = {"field": f"child_agents[{n}]"}
        try:
            canonical = from_uuid(to_uuid(choice, "agt"), "agt")
        except ApiError:
            raise ApiError("request.validation", status=400, details=field) from None
        if canonical in seen or canonical == agent_id:
            raise ApiError("request.validation", status=400, details=field)
        seen.append(canonical)
    return seen


def _stored_children(row: Any) -> tuple[str, ...]:
    """The child agents a stored draft names, refused as ``agent.setting_unsupported`` when the
    column is not the shape ``updateAgentDraft`` writes (a list of ``agt_`` ids): a row planted
    some other way is refused rather than read as empty."""
    stored = row.child_agents or []
    children: list[str] = []
    for value in stored:
        try:
            if not isinstance(value, str):
                raise ApiError("request.validation", status=400)
            children.append(from_uuid(to_uuid(value, "agt"), "agt"))
        except ApiError:
            raise _unsupported("child_agents") from None
    return tuple(children)


#: ADR 0005 rule 1: knowledge goes in the prompt up to min(20,000 tokens, 25 % of the smallest
#: context window of the pinned models). A model with no known window does not lower it.
KNOWLEDGE_PROMPT_CAP = 20_000
KNOWLEDGE_PROMPT_SHARE = 0.25


async def failing_tests(conn: AsyncConnection, agent_row_id: uuid.UUID, revision: int) -> list[str]:
    """The agent's tests with no passing outcome at ``revision`` (oaf-api#51): the latest
    completed outcome recorded against that draft revision failed, or none was recorded (never
    run there, or still pending). Empty when every test passed there, or the agent has none."""
    rows = (
        await conn.execute(
            text(
                f"SELECT t.id, (SELECT r.passed FROM {SCHEMA}.agent_test_results r "
                "WHERE r.test_id = t.id AND r.draft_revision = :rev AND r.passed IS NOT NULL "
                # An outcome on a migration's candidate is about that candidate, never the draft
                # (OpenAgenticFramework#35).
                f"AND NOT EXISTS (SELECT 1 FROM {SCHEMA}.agent_test_snapshots s "
                "WHERE s.migration_source_version IS NOT NULL "
                "AND r.snapshot_id = 'snap_' || replace(s.id::text, '-', '')) "
                "ORDER BY r.completed_at DESC NULLS LAST, r.id DESC LIMIT 1) AS passed "
                f"FROM {SCHEMA}.agent_tests t WHERE t.agent_id = :a ORDER BY t.created_at, t.id"
            ),
            {"a": agent_row_id, "rev": revision},
        )
    ).all()
    return [from_uuid(r.id, TEST_PREFIX) for r in rows if r.passed is not True]


def knowledge_prompt_limit(context_windows: Sequence[int | None]) -> int:
    known = [w for w in context_windows if w is not None]
    if not known:
        return KNOWLEDGE_PROMPT_CAP
    return min(KNOWLEDGE_PROMPT_CAP, math.floor(min(known) * KNOWLEDGE_PROMPT_SHARE))


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _as_person(ctx: TenantContext) -> TenantContext:
    """The context other modules' checks see (M4's models, M5's tools and connections): the
    caller's own, or for the meta assistant's ``run (on-behalf-of)`` its user's, as a session --
    the run's actor is already that user (M01 R12, R20) and the credential hash stays the run's.
    Those operations admit a person's credentials only (M05 section 2), and what they decide is
    what that person may use."""
    if ctx.credential != "run":
        return ctx
    return ctx.model_copy(update={"credential": "session"})


def _content_digest(row: Any) -> str:
    """R26: SHA-256 over the canonical JSON of the whole draft and its revision, the hash
    ``approval_view`` shows the approver and the approved action is used up against."""
    draft = _draft_view(_agent(row, None))
    return hashlib.sha256(
        _canonical({"revision": row.draft_revision, "draft": draft}).encode()
    ).hexdigest()


#: The draft fields ``approval_view`` compares and hashes: every field a draft write can set.
_DRAFT_FIELDS = (
    "name",
    "role",
    "purpose",
    "background_knowledge",
    "prompt",
    "guidelines",
    "examples",
    "model",
    "reasoning_strategy",
    "creativity",
    "max_tokens",
    "fallback",
    "engine",
    "engine_settings",
    "tools",
    "child_agents",
    "connections",
    "runner_labels",
    "allowed_hosts",
    "output_schema",
    "input_schema",
    "summary_only",
    "memory",
    "max_run_time",
    "max_steps",
    "max_spend",
    "long_lived",
    "idle_pause",
)


#: What an ``Agent`` carries that is not draft content: never an element a write changes.
_NOT_DRAFT = frozenset(
    {
        "id",
        # The robot is metadata (``robots.py``): never content a version freezes or hashes.
        "avatar_seed",
        "state",
        "current_version",
        "first_published_at",
        "last_live_version",
        "unpublished_changes",
        "revision",
        "lock",
        "created_by",
        "created_at",
        "updated_at",
    }
)


async def _with_unpublished(conn: AsyncConnection, row: Any, agent: Agent) -> Agent:
    """``agent`` with ``unpublished_changes`` (OpenAgenticFramework#597), read from its live
    version (``_unpublished``). ``False`` while no version is live."""
    if row.state != "published" or row.current_version is None:
        return agent
    live = (
        await conn.execute(
            text(
                f"SELECT content_hash FROM {SCHEMA}.agent_versions "
                "WHERE agent_id = :a AND version = :v"
            ),
            {"a": row.id, "v": row.current_version},
        )
    ).first()
    if live is None:
        return agent
    return agent.model_copy(update={"unpublished_changes": _unpublished(row, live.content_hash)})


def _shown_version(row: Any) -> int | None:
    """The version a caller who may not see the draft is shown: the live one, or for a stopped
    agent the one that was live when it stopped. ``None`` for an agent never published."""
    if row.state == "published" and row.current_version is not None:
        return int(row.current_version)
    return None if row.last_live_version is None else int(row.last_live_version)


async def _as_published(conn: AsyncConnection, row: Any) -> Agent:
    """``getAgent``'s answer for a caller who may not see the draft: the agent in the same shape,
    its definition fields filled from the version ``_shown_version`` names, no lock and no
    ``unpublished_changes``. ``agent.not_found`` for an agent never published, the answer of one
    that is not there, so the reply tells nothing about a draft."""
    version = _shown_version(row)
    shown = (
        None
        if version is None
        else (
            await conn.execute(
                text(
                    f"SELECT definition FROM {SCHEMA}.agent_versions "
                    "WHERE agent_id = :a AND version = :v"
                ),
                {"a": row.id, "v": version},
            )
        ).first()
    )
    if shown is None:
        raise ApiError("agent.not_found", status=404)
    draft = _agent(row, None)
    frozen = FrozenAgent.model_validate(shown.definition)
    values = draft.model_dump(mode="json")
    values.update(_published_view(frozen, {}))
    # The avatar is set on the draft and frozen at publish, but is not one of ``_DRAFT_FIELDS``.
    values.update(
        avatar_file_id=frozen.configuration.avatar_file_id, lock=None, unpublished_changes=False
    )
    return Agent.model_validate(values)


def _unpublished(row: Any, live_hash: str | None) -> bool:
    """Whether a published agent's draft differs from its live version, whose ``content_hash`` is
    ``live_hash``: the one rule every answer of ``unpublished_changes`` comes from. A version with
    no hash recorded answers ``True`` (M06-agents.md, item 5).

    A draft that cannot be hashed also answers ``True`` and logs a warning: the badge is a hint,
    never a reason to refuse the page that asked for it."""
    if live_hash is None:
        return True
    try:
        return _content_hash(row) != live_hash
    except Exception as exc:
        # The error's type only: a validation error's text repeats the agent's own content.
        logger.warning(
            "unpublished_changes not computed: the draft of agent %s cannot be hashed (%s)",
            from_uuid(row.id, "agt"),
            type(exc).__name__,
        )
        return True


def _content_hash(row: Any) -> str:
    """The ``content_hash`` of the draft in ``row``: what publish records on the version and
    ``unpublished_changes`` compares. Everything a draft write can set, the avatar and the
    knowledge set included, and not the draft revision: publish itself moves that, so it stays in
    ``_content_digest``, which binds an approval to one revision."""
    return _hash_content(_draft_content(row))


def _draft_content(row: Any) -> dict[str, Any]:
    knowledge = row.knowledge_set_id
    return {
        **_draft_json(_agent(row, None)),
        "knowledge_set_id": None if knowledge is None else from_uuid(knowledge, "kset"),
    }


def _hash_content(content: dict[str, Any]) -> str:
    """Stored on every version, so changing it turns ``unpublished_changes`` on for every
    published agent. A field left at null, false or an empty list is not hashed, so a field added
    later leaves the hash of an agent that does not use it alone. Connections and runner labels
    are sets: their order says nothing."""
    kept = {k: v for k, v in content.items() if v is not None and v is not False and v != []}
    for name in ("connections", "runner_labels"):
        if name in kept:
            kept[name] = sorted(set(kept[name]))
    return f"sha256:{hashlib.sha256(_canonical(kept).encode()).hexdigest()}"


def published_content_hash(row: Any, definition: Any, *, untouched: bool) -> str | None:
    """The ``content_hash`` of a live version published before it was recorded, from its frozen
    ``definition`` and the draft in ``row``; ``None`` when it cannot be determined.

    Publish resolves a few of the draft's choices, so a value that would freeze to what the
    version holds is taken as the draft's. A ``use_tenant`` fallback cannot be checked that way (the
    tenant's list may have moved), so it is taken only when the draft is ``untouched`` since."""
    try:
        frozen = FrozenAgent.model_validate(definition)
        content = _draft_content(row)
        published = _published_view(frozen, content)
        if content["fallback"] == "use_tenant" and not untouched:
            return None
        if untouched and content["engine"]["engine_id"] == frozen.engine_id:
            # Only ``migrateAgentGeneration`` freezes another version of the draft's engine.
            published["engine"] = content["engine"]
        git = (frozen.engine_settings.__pydantic_extra__ or {}).get(GIT_SETTING) or {}
        if {*content["connections"], *filter(None, [git.get("connection_id")])} == set(
            frozen.bound_connection_ids
        ):
            published["connections"] = content["connections"]
        if content["max_run_time"] == frozen.limits.max_run_time_s:
            published["max_run_time"] = content["max_run_time"]
        if content["idle_pause"] == frozen.limits.idle_pause_s:
            published["idle_pause"] = content["idle_pause"]
        return _hash_content(
            {
                **content,
                **published,
                "specialisation": frozen.configuration.specialisation,
                "avatar_file_id": frozen.configuration.avatar_file_id,
                "knowledge_set_id": frozen.knowledge_set_id,
            }
        )
    except Exception as exc:
        logger.warning(
            "content_hash not determined for the live version of agent %s (%s)",
            from_uuid(row.id, "agt"),
            type(exc).__name__,
        )
        return None


def _draft_json(agent: Agent) -> dict[str, Any]:
    """The draft as JSON, as ``getAgent`` serves it (and so as the assistant's tools read it):
    what M09's ``classify_call`` classifies a write against (OpenAgenticFramework#597)."""
    dumped = agent.model_dump(mode="json")
    return {k: v for k, v in dumped.items() if k not in _NOT_DRAFT}


def _draft_view(agent: Agent) -> dict[str, Any]:
    """The draft as ``approval_view`` reads it: its settable fields, as JSON values."""
    dumped = agent.model_dump(mode="json")
    return {name: dumped.get(name) for name in _DRAFT_FIELDS}


def _published_view(frozen: FrozenAgent, draft: dict[str, Any]) -> dict[str, Any]:
    """A published version in the same shape as ``_draft_view``, so a field that did not change
    compares equal: the definition's pins and resolved values become the draft's choices again.

    Three are resolved at publish and cannot be read back exactly, so each compares in the
    draft's terms: a ``use_tenant`` fallback is unchanged (the tenant's order is not the draft's
    to change), the ``git`` setting's connection is not one of the draft's own ``connections``,
    and a run time or idle pause equal to its default is the draft's ``null``."""
    config = frozen.configuration
    limits = frozen.limits
    git = (frozen.engine_settings.__pydantic_extra__ or {}).get(GIT_SETTING) or {}
    default_run_time = default_limits(long_lived=frozen.long_lived).max_run_time_s
    return {
        "name": config.name,
        "role": config.role,
        "purpose": config.purpose,
        "background_knowledge": config.background_knowledge,
        "prompt": config.prompt,
        "guidelines": config.guidelines,
        "examples": [e.model_dump(mode="json") for e in frozen.examples],
        "model": frozen.model.model.model_dump(mode="json"),
        "reasoning_strategy": frozen.model.reasoning_strategy,
        "creativity": frozen.model.creativity,
        "max_tokens": frozen.model.max_tokens,
        "fallback": (
            "use_tenant"
            if draft.get("fallback") == "use_tenant"
            else [m.model_dump(mode="json") for m in frozen.model.fallback]
        ),
        "connections": sorted(frozen.bound_connection_ids - {git.get("connection_id")}),
        "runner_labels": sorted(frozen.runner_labels),
        "allowed_hosts": list(frozen.allowed_hosts),
        "output_schema": frozen.output_schema,
        "input_schema": frozen.input_schema,
        "summary_only": frozen.summary_only,
        "max_steps": limits.max_steps,
        "max_spend": None if limits.max_spend is None else str(limits.max_spend),
        "long_lived": frozen.long_lived,
        "idle_pause": None if limits.idle_pause_s == IDLE_PAUSE_DEFAULT_S else limits.idle_pause_s,
        "engine": {"engine_id": frozen.engine_id, "version": frozen.engine_version},
        "engine_settings": frozen.engine_settings.model_dump(mode="json"),
        "tools": [
            {
                "tool_id": t.pin.tool_id,
                "schema_version": t.pin.schema_version,
                "approval_off": t.approval_off,
                "safe_after_untrusted": t.safe_after_untrusted,
            }
            for t in frozen.tools
        ],
        "child_agents": [c.id for c in frozen.child_agents],
        "memory": {
            "conversation": frozen.memory.conversation,
            "notes": frozen.memory.notes,
            "notes_scope": frozen.memory.notes_scope,
        },
        "max_run_time": (
            None if limits.max_run_time_s == default_run_time else limits.max_run_time_s
        ),
    }


class _HostsWidened(Exception):
    """An assistant's draft write that names hosts its agent's latest published version lacks
    (``_assistant_hosts``); turned into ``agent.confirmation_required`` once the
    transaction has rolled back, so the refusal's audit entry is kept."""

    def __init__(self, hosts: list[str], version: int) -> None:
        super().__init__("allowed hosts widened past the published version")
        self.hosts = hosts
        self.version = version


def _catalogue_hosts(described: Sequence[ToolDescriptor]) -> list[str]:
    """The server host of each public API catalogue tool the draft pins, sorted and once each
    (OpenAgenticFramework#598). The runner opens a ``free.<host>`` route only for a frozen
    ``allowed_hosts`` entry, and the box sends a public imported operation only on
    ``free.<server_host>``, so without this a catalogue tool with no connection could never be
    called. Only a **catalogue** entry's tool (``catalogue_entry`` set: a shipped, digest-pinned
    document whose host a person approved when importing it, ``Add <title> (<host>) as tools``),
    and only one with no connection kind: a connected one goes through its import route, never a
    credential-free one. A document import's host still has to be allowed by the builder."""
    return sorted(
        {
            d.http_call.server_host
            for d in described
            if d.source == "openapi"
            and d.catalogue_entry is not None
            and d.connection_kind is None
            and d.http_call is not None
        }
    )


def _host_choices(hosts: list[str] | None, platform_names: frozenset[str]) -> list[str]:
    """Each allowed host as the kernel normalises it (``check_allowed_host``), each once; a host
    that may not be one is ``agent.allowed_host_invalid``, which does not echo the value."""
    seen: list[str] = []
    for host in hosts or []:
        normalised = check_allowed_host(host, platform_names)
        if normalised not in seen:
            seen.append(normalised)
    return seen


def _id_choices(field: str, prefix: str, choices: list[str] | None) -> list[str]:
    """Boundary ids of one kind, canonical and each once; a malformed one is
    ``request.validation`` naming its entry."""
    seen: list[str] = []
    for n, choice in enumerate(choices or []):
        try:
            canonical = from_uuid(to_uuid(choice, prefix), prefix)
        except ApiError:
            raise ApiError(
                "request.validation", status=400, details={"field": f"{field}[{n}]"}
            ) from None
        if canonical not in seen:
            seen.append(canonical)
    return seen


_LABEL = re.compile(r"[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?")


def _label_choices(labels: list[str] | None) -> list[str]:
    """Runner labels (6.10), each once: lower-case letters, digits, ``.``, ``_`` and ``-``,
    starting and ending with a letter or digit, so a label is the same string on the runner."""
    seen: list[str] = []
    for n, label in enumerate(labels or []):
        if not _LABEL.fullmatch(label):
            raise ApiError(
                "request.validation", status=400, details={"field": f"runner_labels[{n}]"}
            )
        if label not in seen:
            seen.append(label)
    return seen


def _fallback_choices(value: Any) -> Any:
    """``null`` is ``"use_tenant"``; a list names each provider in its canonical ``prv_`` form."""
    if value is None or value == "use_tenant":
        return "use_tenant"
    checked: list[AgentModelChoice] = []
    for n, choice in enumerate(value):
        try:
            provider = from_uuid(to_uuid(choice.provider_id, "prv"), "prv")
        except ApiError:
            raise ApiError(
                "request.validation", status=400, details={"field": f"fallback[{n}]"}
            ) from None
        checked.append(AgentModelChoice(provider_id=provider, model_name=choice.model_name))
    return checked


def _stored_fallback(row: Any) -> list[AgentModelChoice] | Literal["use_tenant"]:
    stored = row.fallback
    if stored is None or stored == "use_tenant":
        return "use_tenant"
    return [AgentModelChoice(**m) for m in stored]


def _tool_flags_turned_on(before: Agent, after: Agent) -> list[tuple[str, str]]:
    """``(flag, tool_id)`` for each ``approval_off`` or ``safe_after_untrusted`` this write turned
    on: set now, and not set on that tool before."""
    old = {t.tool_id: t for t in before.tools}
    turned: list[tuple[str, str]] = []
    for tool in after.tools:
        prior = old.get(tool.tool_id)
        for flag in ("approval_off", "safe_after_untrusted"):
            if getattr(tool, flag) and not (prior is not None and getattr(prior, flag)):
                turned.append((flag, tool.tool_id))
    return turned


def _stored_connections(row: Any) -> tuple[str, ...]:
    """The connections a stored draft binds, refused as ``agent.setting_unsupported`` when the
    column is not a list of ``conn_`` ids (a row planted some other way)."""
    found: list[str] = []
    for value in row.bound_connection_ids or []:
        try:
            if not isinstance(value, str):
                raise ApiError("request.validation", status=400)
            found.append(from_uuid(to_uuid(value, "conn"), "conn"))
        except ApiError:
            raise _unsupported("connections") from None
    return tuple(found)
