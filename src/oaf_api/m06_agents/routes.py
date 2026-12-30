# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's public routes (contract M06 section 3). The paths, methods and operationIds are that
table's; nothing here invents one.

**No request names a tenant.** Every handler acts in the tenant the resolver derived from the
credential; ``{agent_id}`` names an object inside that tenant, so M6 adds no entry to the contracts
README's tenant-naming allowlist and ``check_openapi`` holds without one.

**The ETag is the draft revision and the robot** (``"<revision>-<robot>"``, the house shape of
M8's ``"<revision>-<lock>-<test>"``). ``<robot>`` is the first 16 hex digits of the SHA-256 of the
agent's ``avatar_seed``. The robot is metadata, not draft content (``robots.py``): changing it
alone does not move the draft revision, so a pending approval and the tests recorded at the
revision stay valid, and the tag's robot part is what lets a page polling ``getAgent`` see the
new robot. ``getAgent`` honours ``If-None-Match`` with a 304 only when it names the whole tag,
revision **and** robot. ``updateAgentDraft``, ``publishAgent`` and ``migrateAgentGeneration``
require ``If-Match`` and read only its revision (the tag sent back whole, or a bare
``"<revision>"`` from before the robot part), refusing a stale, missing or unparsable one with
``agent.stale_draft`` (412): a robot change never makes a write stale. Parsing is here rather
than in the service, because the quoted-string form is HTTP's and not the domain's -- the service
takes an ``int`` and knows nothing about quotes or ``W/``.

**Memory** -- threads, their messages and notes -- is ``routes_memory.py``'s (oaf-api#50), mounted
beside these by ``install_agents``.

**Section 3's agent, version and lock routes** (oaf-api#47): the four lock operations,
``deleteAgent``, ``copyAgent``, ``stopAgent``, ``listAgentVersions``, ``getAgentVersion`` and
``getAgentNewerVersions``. ``listAgentSpecialisations`` waits for the specialisation seed, so it is
not in the public document yet.

**``listEngines``** (oaf-api#487) is here rather than in a module of its own: M7 owns no table and
serves no endpoint (contract M07), the descriptors are read by this process at start for
``publishAgent``, and the screen that needs them is the agent profile.
"""

import hashlib
import re
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Path, Query, Request, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m06_agents.memory import PostgresMemory
from oaf_api.m06_agents.migrate import AgentMigrations
from oaf_api.m06_agents.routes_memory import memory_router
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import (
    Agent,
    AgentDraftChange,
    AgentPage,
    AgentRobots,
    AgentRobotSeeds,
    AgentVersion,
    AgentVersionPage,
    CopyAgentRequest,
    CreateAgentRequest,
    EnginePage,
    HostGrantList,
    Lock,
    LookupAgentRobotsRequest,
    MigrateAgentGenerationRequest,
    NewerVersions,
    PublishAgentRequest,
    RollbackAgentRequest,
    SpecialisationPage,
    StopAgentRequest,
    SuggestAgentRobotsRequest,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["agents_router", "install_agents"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
AgentIdPath = Annotated[str, Field(max_length=80)]
HostPath = Annotated[str, Field(max_length=253)]

# An entity tag as HTTP writes one: optionally weak, the value in double quotes; the revision,
# then the robot part, in either case (a write never compares it). A bare revision is accepted
# too, because every client that has ever been written sends one back eventually (and every tag
# answered before the robot part was one), and refusing it would turn a working update into a 412
# nobody can diagnose.
_TAG = re.compile(r'^(?:W/)?"?(\d{1,19})(?:-[0-9a-fA-F]{1,16})?"?$')


def _robot_part(agent: Agent) -> str:
    """What the ETag carries of the robot: the first 16 hex digits of SHA-256 of ``avatar_seed``,
    so a robot change alone, which moves no revision, makes a poll answer 200."""
    return hashlib.sha256(agent.avatar_seed.encode()).hexdigest()[:16]


def _etag(agent: Agent) -> str:
    return f'"{agent.revision}-{_robot_part(agent)}"'


def _unchanged(value: str | None, agent: Agent) -> bool:
    """``If-None-Match`` names exactly this revision **and** this robot."""
    if value is None:
        return False
    tag = value.strip()
    return (tag[2:] if tag.startswith("W/") else tag) == _etag(agent)


def _revision(value: str | None) -> int | None:
    """The revision inside an ``If-Match`` header, or ``None``; the robot part is not compared.

    ``None`` for an absent header **and** for one this cannot parse, which the service then
    refuses as a stale draft. A malformed ``If-Match`` is not a write against the current
    revision: treating it as one is how a precondition becomes optional in practice.

    ``*`` is deliberately not honoured as "any revision". It is valid HTTP and it means exactly
    the thing this header exists to prevent here -- overwrite whatever is there -- so it parses to
    ``None`` and is refused like any other value that names no revision.
    """
    if value is None:
        return None
    found = _TAG.match(value.strip())
    return int(found.group(1)) if found is not None else None


# What the document says about the tag, so a client can be written from the document alone
# (rules 12). The input side needs no help: FastAPI reads ``If-Match`` and ``If-None-Match`` off
# the handlers' ``Header()`` parameters. The **output** side has to be declared, because a header
# and a 304 are not inferable from a return annotation -- and a 304 is the answer the UI's poll
# gets most of the time (ADR 0008: no event is emitted for a draft save, so the agent page polls
# ``getAgent`` every 2-3 seconds).
_ETAG_HEADER: dict[str, object] = {
    "description": 'The draft revision and the robot, `"<revision>-<robot>"` (`<robot>`: the '
    "first 16 hex digits of the SHA-256 of `avatar_seed`). A robot change alone changes the tag "
    "and not the revision. Send it back as `If-Match` on a write (only its revision is compared "
    'there; a bare `"<revision>"` is accepted too).',
    "schema": {"type": "string"},
}
_TAGGED: dict[int | str, dict[str, object]] = {200: {"headers": {"ETag": _ETAG_HEADER}}}
_TAGGED_201: dict[int | str, dict[str, object]] = {201: {"headers": {"ETag": _ETAG_HEADER}}}
_TAGGED_OR_304: dict[int | str, dict[str, object]] = {
    200: {"headers": {"ETag": _ETAG_HEADER}},
    304: {
        "description": "The agent has not changed since the tag in `If-None-Match`: the same "
        "revision and the same robot.",
        "headers": {"ETag": _ETAG_HEADER},
    },
}


def _language(accept_language: str | None) -> str:
    """``es`` or ``en``, whichever of the platform's two languages the request weighs highest
    (``Accept-Language`` quality values; ``q=0`` excludes a language, an unparseable ``q`` counts
    as 0, and on a tie the one named first wins). ``en`` when it names neither."""
    best: tuple[float, int, str] | None = None
    for position, part in enumerate((accept_language or "").split(",")):
        tag, *params = (p.strip() for p in part.split(";"))
        primary = tag.lower().split("-")[0]
        if primary not in ("en", "es"):
            continue
        weight = 1.0
        for param in params:
            key, _, value = param.partition("=")
            if key.strip().lower() == "q":
                try:
                    weight = float(value)
                except ValueError:
                    weight = 0.0
        if weight <= 0:
            continue
        candidate = (weight, -position, primary)
        if best is None or candidate > best:
            best = candidate
    return "en" if best is None else best[2]


def agents_router(agents: PostgresAgents, migrations: AgentMigrations | None = None) -> APIRouter:
    """M6's agent, version and lock routes, mounted under ``/v1``."""
    router = APIRouter(tags=["agents"])

    @router.get("/agents", operation_id="listAgents", response_model=AgentPage)
    async def list_agents(
        ctx: Ctx,
        params: Params,
        state: Annotated[str | None, Query(pattern="^(draft|published)$")] = None,
        q: Annotated[str | None, Query(max_length=120)] = None,
        created_by: Annotated[
            str | None,
            Query(
                min_length=1,
                max_length=80,
                description=(
                    "Keep only the agents this actor made: `me` for the caller's own, or an "
                    "actor id as rows carry it in `created_by`. `me` is the calling actor: with "
                    "an API key it selects the agents made through that key, not those of the "
                    "user who owns the key. A malformed id is 400 `request.bad_id`."
                ),
            ),
        ] = None,
    ) -> AgentPage:
        agents.pending_moves.soon(ctx)
        return await agents.list_agents(ctx, state, q, params, created_by=created_by)

    @router.get(
        "/agent-specialisations",
        operation_id="listAgentSpecialisations",
        response_model=SpecialisationPage,
    )
    async def list_agent_specialisations(ctx: Ctx) -> SpecialisationPage:
        """The five agent types (6.6), each in every language the platform ships."""
        return await agents.list_specialisations(ctx)

    @router.get("/engines", operation_id="listEngines", response_model=EnginePage)
    async def list_engines(ctx: Ctx) -> EnginePage:
        """The engines this release ships (M07 section 1), each with the settings and the provider
        protocols it supports, so a screen can pick one and then offer only what it supports.

        M7 owns no table and serves no endpoint of its own, so the catalogue is served here, from
        the descriptors this process read at start -- the same list ``publishAgent`` checks a
        draft's engine and settings against.
        """
        return await agents.list_engines(ctx)

    @router.post(
        "/agents",
        operation_id="createAgent",
        status_code=201,
        response_model=Agent,
        responses=_TAGGED_201,
    )
    async def create_agent(
        ctx: Ctx,
        body: CreateAgentRequest,
        response: Response,
        accept_language: Annotated[str | None, Header(max_length=200)] = None,
    ) -> Agent:
        """201 with the new draft, whose edit lock the caller holds (slice amendment S0-5). A
        ``specialisation`` seeds it in the request's language (``Accept-Language``: Spanish when
        it prefers ``es``, English otherwise)."""
        agent = await agents.create_agent(
            ctx,
            body.name,
            body.specialisation,
            language=_language(accept_language),
            avatar_seed=body.avatar_seed,
        )
        response.headers["ETag"] = _etag(agent)
        return agent

    @router.post(
        "/agents/robot-seeds", operation_id="suggestAgentRobots", response_model=AgentRobotSeeds
    )
    async def suggest_agent_robots(ctx: Ctx, body: SuggestAgentRobotsRequest) -> AgentRobotSeeds:
        """Seeds for robots no live agent of the workspace uses now, each a different robot: what
        the New agent dialog and "Another robot" offer. With `differ_from`, each has another hue
        and another head than that seed's robot. Nothing is reserved: if another agent takes one
        before it is saved, `createAgent`, `copyAgent` and `updateAgentDraft` store a free one
        instead and answer it. Fewer than `count` only in a nearly full workspace (20,928 live
        agents draw every robot there is)."""
        return await agents.suggest_robots(ctx, body.count, body.differ_from)

    @router.post("/agents/robots", operation_id="lookupAgentRobots", response_model=AgentRobots)
    async def lookup_agent_robots(ctx: Ctx, body: LookupAgentRobotsRequest) -> AgentRobots:
        """The robot (`avatar_seed`) of each agent named, up to 100, so a screen draws every agent
        with its own robot: a run, an approval or a diagram may name an agent the caller cannot
        read, or one deleted since. Answers the id and the seed and nothing else, for every agent
        of the caller's workspace named, readable or not, deleted ones included; an id naming no
        agent of the workspace is left out. A read: nothing is written. Any member of the
        workspace may ask, as for `listAgents`."""
        return await agents.lookup_robots(ctx, body.ids)

    @router.get(
        "/agents/{agent_id}",
        operation_id="getAgent",
        response_model=Agent,
        responses=_TAGGED_OR_304,
    )
    async def get_agent(
        ctx: Ctx,
        agent_id: AgentIdPath,
        response: Response,
        if_none_match: Annotated[str | None, Header()] = None,
    ) -> Agent | Response:
        """The draft or the published agent, with the lock holder and the ETag.

        The draft is shown to a caller who may edit or test the agent. A caller who may only read
        or use it gets the same shape filled from its published version (the live one, or for a
        stopped agent the one that was live), with no lock and ``unpublished_changes`` false; an
        agent never published is ``agent.not_found`` to them.

        A suspended tenant, and an owner's restore session, admit reads only. Owners then
        get the published view as well, never the draft, and an agent never published is
        ``agent.not_found`` to them too.

        ``allowed_actions`` lists what the caller may do with this agent now: ``edit``, ``test``,
        ``draft`` (see the draft: edit or test rights), ``run``, ``publish``, ``stop``, ``copy``,
        ``delete``. Each is decided by the permission check the operation itself makes, so a
        screen can offer exactly those actions. It is a permission, not a promise: ``publish``
        still needs the edit lock and passing tests, ``run`` a live version. It is empty in a
        suspended tenant and in a restore session.

        A 304 carries the ``ETag`` and no body, which is what lets the UI poll this every 2-3
        seconds for another person's edits (ADR 0008: no event is emitted for a draft save). The
        ``ETag`` follows the draft revision and the robot only: a robot change, which moves no
        revision, changes it; a change of the caller's rights alone does not, so a client that
        keeps a cached body reads ``allowed_actions`` again by asking without ``If-None-Match``.
        """
        agents.pending_moves.soon(ctx)
        agent = await agents.get_agent(ctx, agent_id)
        tag = _etag(agent)
        if _unchanged(if_none_match, agent):
            return Response(status_code=304, headers={"ETag": tag})
        response.headers["ETag"] = tag
        # After the 304: a poll that changes nothing pays for no permission checks.
        allowed = await agents.allowed_actions(ctx, agent_id)
        return agent.model_copy(update={"allowed_actions": allowed})

    @router.patch(
        "/agents/{agent_id}",
        operation_id="updateAgentDraft",
        response_model=Agent,
        responses=_TAGGED,
    )
    async def update_agent_draft(
        ctx: Ctx,
        agent_id: AgentIdPath,
        body: AgentDraftChange,
        request: Request,
        response: Response,
        if_match: Annotated[str | None, Header()] = None,
        idempotency_key: Annotated[str | None, Header(max_length=200)] = None,
    ) -> Agent:
        """A draft write, a published agent's included (its next version). The assistant's write
        sends its ledger key as ``Idempotency-Key``: a risky change of an agent that has ever been
        published is admitted only with a person's approval of exactly it."""
        sent = await request.json()
        agent = await agents.update_agent_draft(
            ctx,
            agent_id,
            _revision(if_match),
            body,
            body=sent if isinstance(sent, dict) else None,
            ledger_key=idempotency_key,
        )
        response.headers["ETag"] = _etag(agent)
        return agent

    @router.post(
        "/agents/{agent_id}/publish",
        operation_id="publishAgent",
        response_model=AgentVersion,
        responses=_TAGGED,
    )
    async def publish_agent(
        ctx: Ctx,
        agent_id: AgentIdPath,
        response: Response,
        if_match: Annotated[str | None, Header()] = None,
        body: PublishAgentRequest | None = None,
    ) -> AgentVersion:
        """Freeze the draft as the next version and make it live. The agent's tests must all pass
        at this revision (``agent.tests_failed``), unless ``override_failing_tests`` gives a
        reason, which is audited (oaf-api#51). Answers with the agent's new ``ETag``."""
        override = None if body is None else body.override_failing_tests
        published, after = await agents.publish_with_revision(
            ctx,
            agent_id,
            _revision(if_match),
            override_reason=None if override is None else override.reason,
            approved_action_id=None if body is None else body.approved_action_id,
        )
        # The agent after the publish (its draft revision moves), as getAgent's ETag.
        response.headers["ETag"] = _etag(after)
        return published

    if migrations is not None:

        @router.post(
            "/agents/{agent_id}/versions/{version}/migrate",
            operation_id="migrateAgentGeneration",
            response_model=AgentVersion,
            status_code=201,
            responses=_TAGGED_201,
        )
        async def migrate_agent_generation(
            ctx: Ctx,
            agent_id: AgentIdPath,
            version: Annotated[int, Path(ge=1)],
            response: Response,
            if_match: Annotated[str | None, Header()] = None,
            body: MigrateAgentGenerationRequest | None = None,
        ) -> AgentVersion:
            """A new version made from published version ``version``, frozen against a newer
            release generation (the current one by default), all or nothing
            (OpenAgenticFramework#35). The old version keeps running. A refusal for missing
            pieces is ``agent.migration_refused`` naming each. Answers with the new ``ETag``."""
            override = None if body is None else body.override_failing_tests
            made, after = await migrations.migrate(
                ctx,
                agent_id,
                version,
                _revision(if_match),
                target_generation=None if body is None else body.target_generation,
                override_reason=None if override is None else override.reason,
            )
            response.headers["ETag"] = _etag(after)
            return made

    @router.post(
        "/agents/{agent_id}/stop", operation_id="stopAgent", response_model=Agent, responses=_TAGGED
    )
    async def stop_agent(
        ctx: Ctx, agent_id: AgentIdPath, body: StopAgentRequest, response: Response
    ) -> Agent:
        """The agent is a draft again; published versions keep working for what pins them."""
        agent = await agents.stop_agent(ctx, agent_id, cancel_running=body.cancel_running)
        response.headers["ETag"] = _etag(agent)
        return agent

    @router.post(
        "/agents/{agent_id}/rollback",
        operation_id="rollbackAgent",
        response_model=Agent,
        responses=_TAGGED,
    )
    async def rollback_agent(
        ctx: Ctx, agent_id: AgentIdPath, body: RollbackAgentRequest, response: Response
    ) -> Agent:
        """Make a retained version live again; the draft is untouched. Naming the live version
        changes nothing and reconnects its entry points."""
        agent = await agents.rollback_agent(ctx, agent_id, body.version)
        response.headers["ETag"] = _etag(agent)
        return agent

    @router.post(
        "/agents/{agent_id}/copy",
        operation_id="copyAgent",
        status_code=201,
        response_model=Agent,
        responses=_TAGGED_201,
    )
    async def copy_agent(
        ctx: Ctx, agent_id: AgentIdPath, body: CopyAgentRequest, response: Response
    ) -> Agent:
        """A new draft of the caller's, whose lock the caller holds; the original is untouched."""
        agent = await agents.copy_agent(ctx, agent_id, body.name, avatar_seed=body.avatar_seed)
        response.headers["ETag"] = _etag(agent)
        return agent

    @router.delete("/agents/{agent_id}", operation_id="deleteAgent", status_code=204)
    async def delete_agent(ctx: Ctx, agent_id: AgentIdPath) -> Response:
        """``agent.referenced`` (details: referrers) while anything pins one of its versions."""
        await agents.delete_agent(ctx, agent_id)
        return Response(status_code=204)

    @router.get(
        "/agents/{agent_id}/versions",
        operation_id="listAgentVersions",
        response_model=AgentVersionPage,
    )
    async def list_agent_versions(
        ctx: Ctx, agent_id: AgentIdPath, params: Params
    ) -> AgentVersionPage:
        return await agents.list_versions(ctx, agent_id, params)

    @router.get(
        "/agents/{agent_id}/versions/{version}",
        operation_id="getAgentVersion",
        response_model=AgentVersion,
    )
    async def get_agent_version(
        ctx: Ctx, agent_id: AgentIdPath, version: Annotated[int, Path(ge=1, le=2_147_483_647)]
    ) -> AgentVersion:
        return await agents.get_version(ctx, agent_id, version)

    @router.get(
        "/agents/{agent_id}/newer-versions",
        operation_id="getAgentNewerVersions",
        response_model=NewerVersions,
    )
    async def get_agent_newer_versions(ctx: Ctx, agent_id: AgentIdPath) -> NewerVersions:
        return await agents.newer_versions_of_draft(ctx, agent_id)

    @router.get(
        "/agents/{agent_id}/host-grants",
        operation_id="listAgentHostGrants",
        response_model=HostGrantList,
    )
    async def list_agent_host_grants(ctx: Ctx, agent_id: AgentIdPath) -> HostGrantList:
        """The sites this agent may open beyond its listed hosts, oldest first. Each was added
        when a person answered **Always for this agent** on a site card of one of its runs, and
        names who answered, when, and which run asked."""
        return HostGrantList(items=await agents.list_host_grants(ctx, agent_id))

    @router.delete(
        "/agents/{agent_id}/host-grants/{host}",
        operation_id="revokeAgentHostGrant",
        status_code=204,
    )
    async def revoke_agent_host_grant(ctx: Ctx, agent_id: AgentIdPath, host: HostPath) -> Response:
        """Remove one site from the agent's grants. Needs edit rights on the agent. The agent's
        next run does not reach it, and neither does a run that is picked up again after a pause.
        ``host`` is the plain lowercase name as listed; any other spelling is
        ``request.validation``."""
        await agents.revoke_host_grant(ctx, agent_id, host)
        return Response(status_code=204)

    @router.post("/agents/{agent_id}/lock", operation_id="acquireAgentLock", response_model=Lock)
    async def acquire_agent_lock(ctx: Ctx, agent_id: AgentIdPath) -> Lock:
        """A 120 s lease; ``agent.locked`` (details: holder) while someone else holds it."""
        return await agents.acquire_lock(ctx, agent_id)

    @router.put("/agents/{agent_id}/lock", operation_id="renewAgentLock", response_model=Lock)
    async def renew_agent_lock(ctx: Ctx, agent_id: AgentIdPath) -> Lock:
        """The holder renews every 30 s; a lease that ran out is ``agent.lock_not_held``."""
        return await agents.renew_lock(ctx, agent_id)

    @router.delete("/agents/{agent_id}/lock", operation_id="releaseAgentLock", status_code=204)
    async def release_agent_lock(ctx: Ctx, agent_id: AgentIdPath) -> Response:
        await agents.release_lock(ctx, agent_id)
        return Response(status_code=204)

    @router.post(
        "/agents/{agent_id}/lock/takeover", operation_id="takeOverAgentLock", response_model=Lock
    )
    async def take_over_agent_lock(ctx: Ctx, agent_id: AgentIdPath) -> Lock:
        """A tenant admin takes the lock whoever holds it; audited."""
        return await agents.take_over_lock(ctx, agent_id)

    return router


def install_agents(
    gateway: ApiGateway,
    agents: PostgresAgents,
    memory: PostgresMemory,
    migrations: AgentMigrations | None = None,
) -> None:
    """Serve M6's routes through ``gateway``, which supplies the version prefix and the gate.

    Mounted rather than included, so no route here is reachable without a credential and none can
    drift out of the rate limits by being added some other way.
    """
    gateway.mount("m06_agents", agents_router(agents, migrations))
    gateway.mount("m06_agents", memory_router(memory))
