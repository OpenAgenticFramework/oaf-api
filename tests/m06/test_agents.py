# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's slice: the draft, the lock, publish, and what a frozen version promises.

The tests the ticket names (oaf-api#291), plus the controls each one needs to mean anything.
"""

import uuid

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m06_agents import AgentEngineSettings, AgentVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams

from oaf_api.m06_agents.service import _hash_content
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import (
    MINIMAL,
    STUB_MODEL,
    STUB_PROVIDER,
    STUB_TOOLS_MODEL,
    RealAgentsHarness,
    StubEngines,
)


def _ready(**extra: object) -> AgentDraftChange:
    """A draft change that leaves the agent publishable: the model and the engine the slice's
    agents name, plus whatever the caller is varying."""
    return AgentDraftChange(
        prompt="Answer briefly.",
        model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
        engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        **extra,  # type: ignore[arg-type]
    )


async def _publishable(h: RealAgentsHarness, tenant: str = "t1") -> tuple[object, str]:
    """A fresh draft with everything publish needs, and the owner's context that holds its lock."""
    ctx = await h.context(tenant, "session", "owner")
    agent = await h.service.create_agent(ctx, "Helper", None)
    agent = await h.service.update_agent_draft(ctx, agent.id, agent.revision, _ready())
    return ctx, agent.id


# ---------------------------------------------------------------- the draft, the lock and publish


async def test_a_draft_is_created_with_its_creator_holding_the_lock(
    harness: RealAgentsHarness,
) -> None:
    """Slice amendment S0-5: ``createAgent``'s caller holds the lock, with no expiry."""
    ctx = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    assert (agent.name, agent.state, agent.current_version) == ("Helper", "draft", None)
    assert agent.revision == 1
    assert agent.lock is not None and agent.lock.holder == ctx.actor.id
    assert harness.audit_actions("t1") == ["agents.agent.created"]


async def test_a_draft_write_needs_the_current_revision(harness: RealAgentsHarness) -> None:
    """``If-Match`` is the whole of the concurrency story: the current revision is accepted and
    anything else -- including none at all -- is ``agent.stale_draft``.

    The no-header case is asserted because that is the write the precondition exists to stop:
    treating a missing ``If-Match`` as "whatever is current" would make the header optional in
    practice while the contract calls it required.
    """
    ctx = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)

    updated = await harness.service.update_agent_draft(
        ctx, agent.id, agent.revision, AgentDraftChange(name="Renamed")
    )
    assert (updated.name, updated.revision) == ("Renamed", agent.revision + 1)

    for stale in (agent.revision, None, 9999):
        with pytest.raises(ApiError) as caught:
            await harness.service.update_agent_draft(
                ctx, agent.id, stale, AgentDraftChange(name="Again")
            )
        assert (stale, caught.value.code, caught.value.status) == (
            stale,
            "agent.stale_draft",
            412,
        )
    # Nothing was written by any of the three.
    assert (await harness.service.get_agent(ctx, agent.id)).name == "Renamed"


async def test_absent_and_null_are_different_in_a_draft_write(
    harness: RealAgentsHarness,
) -> None:
    """A field left out is unchanged; a field sent as ``null`` is cleared. Without that
    distinction "leave the guidelines alone" and "clear the guidelines" are the same request."""
    ctx = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    agent = await harness.service.update_agent_draft(
        ctx, agent.id, agent.revision, AgentDraftChange(guidelines="Be kind.", prompt="Hello.")
    )
    assert agent.guidelines == "Be kind."

    # Left out: unchanged.
    agent = await harness.service.update_agent_draft(
        ctx, agent.id, agent.revision, AgentDraftChange(name="Helper 2")
    )
    assert (agent.guidelines, agent.prompt) == ("Be kind.", "Hello.")

    # Sent as null: cleared.
    agent = await harness.service.update_agent_draft(
        ctx, agent.id, agent.revision, AgentDraftChange(guidelines=None)
    )
    assert agent.guidelines is None
    assert agent.prompt == "Hello.", "clearing one field did not touch the other"


async def test_other_user_gets_agent_locked(harness: RealAgentsHarness) -> None:
    """Slice amendment S0-5: any other user's draft write gets ``agent.locked``, naming the
    holder, while the holder's own write still goes through.

    Both writes are asserted, in that order, because a lock that refused everybody would pass the
    first half on its own -- and that is the failure mode a lock has.

    **The other user is an admin, and that is the case the lock is for.** ``agent.edit`` is
    ``shareable``, so below admin a caller reaches only what it created or what is shared with it
    -- a builder who is neither is refused by ``authorize`` with ``auth.forbidden`` before any lock
    is consulted, which is asserted separately in
    ``test_a_user_with_no_standing_on_the_agent_is_refused_before_the_lock``. An admin has the
    standing and is stopped by the lock alone, which is the only way this test measures the lock
    rather than the permission check in front of it.
    """
    owner = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(owner, "Helper", None)
    other = await harness.context("t1", "session", "admin")
    assert other.actor.id != owner.actor.id

    for call in (
        harness.service.update_agent_draft(
            other, agent.id, agent.revision, AgentDraftChange(name="Mine now")
        ),
        harness.service.publish_agent(other, agent.id, agent.revision),
    ):
        with pytest.raises(ApiError) as caught:
            await call
        assert (caught.value.code, caught.value.status) == ("agent.locked", 409)
        assert caught.value.details == {"holder": owner.actor.id}

    # The control: the holder's own write is accepted, so the refusal above is about the lock.
    kept = await harness.service.update_agent_draft(
        owner, agent.id, agent.revision, AgentDraftChange(name="Still mine")
    )
    assert kept.name == "Still mine"


async def test_a_user_with_no_standing_on_the_agent_is_refused_before_the_lock(
    harness: RealAgentsHarness,
) -> None:
    """``agent.read`` and ``agent.edit`` are ``shareable``, so below admin a caller reaches what it
    created or what is shared with it and nothing else (``M01.register_resource``: agents are
    shareable things with a creator and team shares).

    The refusal is ``auth.forbidden`` and it comes **before** the lock, which matters for the
    answer a person gets: "someone else is editing this" would tell a builder to wait for a lock
    they could never use. The creator's own read is the control, and it is what proves the resource
    registration really happened -- without it ``_may_use`` finds no creator and this test would
    pass with both halves refused.
    """
    owner = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(owner, "Helper", None)
    builder = await harness.context("t1", "session", "builder")

    for call in (
        harness.service.get_agent(builder, agent.id),
        harness.service.update_agent_draft(
            builder, agent.id, agent.revision, AgentDraftChange(name="Mine")
        ),
    ):
        with pytest.raises(ApiError) as caught:
            await call
        assert (caught.value.code, caught.value.status) == ("auth.forbidden", 403)

    # The controls: the creator reaches its own agent, and a builder reaches one it created.
    assert (await harness.service.get_agent(owner, agent.id)).id == agent.id
    mine = await harness.service.create_agent(builder, "Builder's own", None)
    assert (await harness.service.get_agent(builder, mine.id)).id == mine.id


async def test_the_list_shows_only_the_agents_a_caller_may_read(
    harness: RealAgentsHarness,
) -> None:
    """``listAgents`` applies the same per-agent decision ``getAgent`` does, so the list is not an
    index of other people's work.

    The admin control is in the same test: an admin is above sharing and sees both, which is what
    makes the builder's narrower list a statement about sharing rather than about an empty table.
    """
    owner = await harness.context("t1", "session", "owner")
    theirs = await harness.service.create_agent(owner, "Owner's", None)
    builder = await harness.context("t1", "session", "builder")
    mine = await harness.service.create_agent(builder, "Builder's", None)

    listed = await harness.service.list_agents(builder, None, None, PageParams(limit=50))
    assert [a.id for a in listed.items] == [mine.id]

    everything = await harness.service.list_agents(owner, None, None, PageParams(limit=50))
    assert {a.id for a in everything.items} == {theirs.id, mine.id}


async def test_a_listed_row_carries_its_author_and_unpublished_changes(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#125: a ``listAgents`` row answers ``created_by`` and ``unpublished_changes`` as
    ``getAgent`` does for the same agent, so a list need not open each one.

    Three states, each compared with ``getAgent``: a draft (no live version, so no changes), a
    freshly published agent (the draft is what runs) and one edited after publishing.
    """
    ctx, published_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, published_id)
    await harness.service.publish_agent(ctx, published_id, agent.revision)
    draft = await harness.service.create_agent(ctx, "Draft only", None)

    async def rows() -> dict[str, tuple[str, bool]]:
        page = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
        return {a.id: (a.created_by, a.unpublished_changes) for a in page.items}

    async def opened(agent_id: str) -> tuple[str, bool]:
        found = await harness.service.get_agent(ctx, agent_id)
        return found.created_by, found.unpublished_changes

    listed = await rows()
    assert listed == {published_id: (ctx.actor.id, False), draft.id: (ctx.actor.id, False)}
    assert listed == {i: await opened(i) for i in (published_id, draft.id)}

    live = await harness.service.get_agent(ctx, published_id)
    await harness.service.update_agent_draft(
        ctx, published_id, live.revision, AgentDraftChange(prompt="Changed")
    )
    listed = await rows()
    assert listed[published_id] == (ctx.actor.id, True) == await opened(published_id)
    assert listed[draft.id] == (ctx.actor.id, False)


async def test_the_created_by_filter_keeps_one_actors_agents_and_pages(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#125: ``created_by`` is applied in the statement, so a page of one is a page of the
    caller's agents even when other people's lie between them, and the cursor ends with them.

    ``me`` is the caller; an actor id is that actor. The agents are interleaved by creation so a
    filter applied after ``LIMIT`` would answer an empty first page.
    """
    owner = await harness.context("t1", "session", "owner")
    builder = await harness.context("t1", "session", "builder")
    made = [
        await harness.service.create_agent(who, name, None)
        for who, name in ((builder, "B1"), (owner, "O1"), (builder, "B2"), (owner, "O2"))
    ]
    owners = [a.id for a in made if a.name.startswith("O")]
    builders = [a.id for a in made if a.name.startswith("B")]

    seen: list[str] = []
    cursor = None
    for _ in range(len(made) + 1):
        page = await harness.service.list_agents(
            owner, None, None, PageParams(limit=1, cursor=cursor), created_by="me"
        )
        assert len(page.items) == 1
        seen += [a.id for a in page.items]
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == owners

    # An actor id, read by an owner who may read every agent of the tenant.
    theirs = await harness.service.list_agents(
        owner, None, None, PageParams(limit=50), created_by=builder.actor.id
    )
    assert [a.id for a in theirs.items] == builders
    assert {a.created_by for a in theirs.items} == {builder.actor.id}

    # With the other filters, and the control: no filter lists all four.
    drafts = await harness.service.list_agents(
        builder, "draft", "2", PageParams(limit=50), created_by="me"
    )
    assert [a.id for a in drafts.items] == builders[1:]
    everything = await harness.service.list_agents(owner, None, None, PageParams(limit=50))
    assert [a.id for a in everything.items] == [a.id for a in made]


async def test_the_created_by_filter_shows_no_agent_the_list_would_not(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#125: the filter narrows, it never widens. A viewer naming the owner sees only the
    agent shared with it, a builder naming the owner sees none, and ``me`` for someone who made
    nothing is empty -- each the unfiltered list's answer cut down, never more."""
    owner = await harness.context("t1", "session", "owner")
    shared = await harness.service.create_agent(owner, "Shared", None)
    # Published: a viewer, who may not see a draft, is listed only agents that have a version.
    shared = await harness.service.update_agent_draft(owner, shared.id, shared.revision, _ready())
    await harness.service.publish_agent(owner, shared.id, shared.revision)
    await harness.service.create_agent(owner, "Private", None)
    viewer = await harness.context("t1", "session", "viewer")
    harness.share_agent(viewer, shared.id)
    builder = await harness.context("t1", "session", "builder")

    async def listed(ctx: TenantContext, created_by: str | None) -> list[str]:
        page = await harness.service.list_agents(
            ctx, None, None, PageParams(limit=50), created_by=created_by
        )
        return [a.id for a in page.items]

    assert await listed(viewer, None) == [shared.id]
    assert await listed(viewer, owner.actor.id) == [shared.id]
    assert await listed(viewer, "me") == []
    assert await listed(builder, None) == []
    assert await listed(builder, owner.actor.id) == []

    # What the viewer's row shows is what the viewer may already open.
    page = await harness.service.list_agents(viewer, None, None, PageParams(limit=50))
    opened = await harness.service.get_agent(viewer, shared.id)
    assert [(a.created_by, a.unpublished_changes) for a in page.items] == [
        (opened.created_by, opened.unpublished_changes)
    ]


async def test_a_version_with_no_content_hash_shows_unpublished_changes(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#132: a live version whose ``content_hash`` was never recorded answers
    ``unpublished_changes`` true from every operation ("once too often, never once too few",
    M06-agents.md item 5), and publishing again clears it. The control: a healthy published agent
    on the same page answers false."""
    ctx, bare = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, bare)
    await harness.service.publish_agent(ctx, bare, agent.revision)
    second, healthy = await _publishable(harness)
    other = await harness.service.get_agent(second, healthy)
    await harness.service.publish_agent(second, healthy, other.revision)
    # Versions are immutable behind a trigger; planted past it.
    harness.su.execute("SET session_replication_role = replica")
    harness.su.execute(
        "UPDATE m06_agents.agent_versions SET content_hash = NULL WHERE agent_id = %s",
        (to_uuid(bare, "agt"),),
    )
    harness.su.execute("SET session_replication_role = DEFAULT")

    async def listed() -> dict[str, bool]:
        page = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
        return {a.id: a.unpublished_changes for a in page.items}

    assert await listed() == {bare: True, healthy: False}
    opened = await harness.service.get_agent(ctx, bare)
    assert opened.unpublished_changes is True
    written = await harness.service.update_agent_draft(
        ctx, bare, opened.revision, AgentDraftChange(prompt="Answer briefly.")
    )
    assert written.unpublished_changes is True
    rolled = await harness.service.rollback_agent(ctx, bare, 1)
    assert rolled.unpublished_changes is True

    again = await harness.service.get_agent(ctx, bare)
    await harness.service.publish_agent(ctx, bare, again.revision)
    assert (await harness.service.get_agent(ctx, bare)).unpublished_changes is False
    assert await listed() == {bare: False, healthy: False}


async def test_every_draft_field_shows_unpublished_changes_and_undoing_it_clears_them(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#132: the hash covers the avatar and the choices publish resolves (a run time equal
    to its default, a ``use_tenant`` fallback), not only what the frozen definition can tell apart,
    and not the draft revision: putting the old value back reads as unchanged. ``getAgent``,
    ``updateAgentDraft`` and ``listAgents`` agree at each step."""
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    await harness.service.publish_agent(ctx, agent_id, agent.revision)
    avatar = harness.files.allow(ctx, new_id("fil"))

    async def edit(**change: object) -> bool:
        now = await harness.service.get_agent(ctx, agent_id)
        written = await harness.service.update_agent_draft(
            ctx,
            agent_id,
            now.revision,
            AgentDraftChange(**change),  # type: ignore[arg-type]
        )
        opened = await harness.service.get_agent(ctx, agent_id)
        page = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
        answers = {written.unpublished_changes, opened.unpublished_changes}
        answers |= {a.unpublished_changes for a in page.items}
        assert len(answers) == 1, (change, answers)
        return answers.pop()

    assert await edit(avatar_file_id=avatar) is True
    assert await edit(avatar_file_id=None) is False
    assert await edit(max_run_time=900) is True  # the default, which publish would resolve to
    assert await edit(max_run_time=None) is False
    assert await edit(fallback=[]) is True  # what the default, ``use_tenant``, resolved to here
    assert await edit(fallback="use_tenant") is False
    assert await edit(prompt="Changed") is True

    now = await harness.service.get_agent(ctx, agent_id)
    await harness.service.publish_agent(ctx, agent_id, now.revision)
    assert (await harness.service.get_agent(ctx, agent_id)).unpublished_changes is False


def test_the_content_hash_is_stored_so_its_formula_does_not_move() -> None:
    """oaf-api#132: a change here marks every published agent as changed. A field at null, false or
    an empty list is not hashed, so a field added later does not either."""
    content = {"name": "A", "creativity": 0.5, "connections": ["c2", "c1"], "summary_only": True}
    pinned = "sha256:60ebb7cdf6208873584738c57ae6128e1ba0c5bbdc4d1026c36465d270199ab2"
    assert _hash_content(content) == pinned
    unset = {"new_text": None, "new_flag": False, "new_list": [], "connections": ["c1", "c2"]}
    assert _hash_content({**content, **unset}) == pinned
    assert _hash_content({**content, "summary_only": False}) != pinned


@pytest.mark.parametrize(
    "value", ["ME", "usr_garbage", "garbage", "usr_" + "A" * 32, "_" + "0" * 32]
)
async def test_a_malformed_created_by_is_a_bad_id(harness: RealAgentsHarness, value: str) -> None:
    """oaf-api#125: ``created_by`` is an id from outside, so it is checked as one (rules section 7,
    ``parse_id``): a typo is 400 ``request.bad_id``, not an empty page. The control: a
    well-formed id of any actor prefix is accepted and lists what that actor made."""
    owner = await harness.context("t1", "session", "owner")
    made = await harness.service.create_agent(owner, "Mine", None)

    with pytest.raises(ApiError) as refused:
        await harness.service.list_agents(owner, None, None, PageParams(limit=50), created_by=value)
    assert (refused.value.code, refused.value.status) == ("request.bad_id", 400)

    for named in (owner.actor.id, "key_" + uuid.uuid4().hex):
        page = await harness.service.list_agents(
            owner, None, None, PageParams(limit=50), created_by=named
        )
        assert [a.id for a in page.items] == ([made.id] if named == owner.actor.id else [])


async def test_published_agent_is_changed_in_its_next_version(harness: RealAgentsHarness) -> None:
    """A published agent's draft is the draft of its next version (OpenAgenticFramework#597): a
    draft write leaves the live version as it was, and publishing again makes version 2. Its
    frozen versions cannot be rewritten at the database layer either.

    Two halves, and they are different claims. The service's answer is the API's; the grant is
    what holds when something other than this service reaches the table. The application login
    holds ``SELECT`` and ``INSERT`` on ``agent_versions`` and no ``UPDATE`` or ``DELETE``, so "a
    published version never changes" is the database's rule and not a promise in a handler.
    """
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    published = await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert published.version == 1

    after = await harness.service.get_agent(ctx, agent_id)
    assert (after.state, after.current_version, after.unpublished_changes) == (
        "published",
        1,
        False,
    )
    assert after.first_published_at is not None and after.last_live_version == 1

    edited = await harness.service.update_agent_draft(
        ctx, agent_id, after.revision, AgentDraftChange(prompt="Changed")
    )
    assert (edited.state, edited.current_version, edited.unpublished_changes) == (
        "published",
        1,
        True,
    )
    frozen = await harness.service.get_frozen(ctx, AgentVersionRef(id=agent_id, version=1))
    assert frozen.configuration.prompt != "Changed"

    second = await harness.service.publish_agent(ctx, agent_id, edited.revision)
    assert second.version == 2
    assert harness.version_count(harness.row_id(agent_id)) == 2

    # The grant, read from the live catalogue rather than assumed from the migration's text.
    row = harness.su.execute(
        "SELECT has_table_privilege('oaf_app', 'm06_agents.agent_versions', 'UPDATE'), "
        "has_table_privilege('oaf_app', 'm06_agents.agent_versions', 'DELETE'), "
        "has_table_privilege('oaf_app', 'm06_agents.agent_versions', 'INSERT')"
    ).fetchone()
    assert row == (False, False, True), "a frozen version must be append-only to the API login"


async def test_get_frozen_never_changes_for_a_version(harness: RealAgentsHarness) -> None:
    """A published version answers the same definition however the draft moves afterwards, and
    whatever a previous reader did with the value it was handed.

    Three things are measured, because the contract makes three separate promises:

    1. the definition is the draft as it was at publish;
    2. editing the value a reader holds does not reach the stored row (the mappings
       ``FrozenAgent`` cannot freeze -- ``output_schema`` and the engine settings' extras);
    3. a later publish of the same agent leaves version 1 exactly as it was.
    """
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    await harness.service.publish_agent(ctx, agent_id, agent.revision)
    ref = AgentVersionRef(agent_id=agent_id, version=1)

    first = await harness.service.get_frozen(ctx, ref)
    assert first.configuration.prompt == "Answer briefly."
    assert first.model.model.model_name == STUB_MODEL
    assert first.engine_id == MINIMAL.engine_id

    # (2) Edit what this reader holds, in both of the places the type cannot freeze.
    if first.output_schema is None:
        object.__setattr__(first, "output_schema", {})
    first.output_schema["type"] = "planted"  # type: ignore[index]
    (first.engine_settings.__pydantic_extra__ or {})["planted"] = True

    again = await harness.service.get_frozen(ctx, ref)
    assert again.output_schema is None or "planted" not in again.output_schema
    assert "planted" not in again.engine_settings.names()
    assert again == await harness.service.get_frozen(ctx, ref)

    # (3) The agent moves on; version 1 does not. Publishing again needs the draft reopened,
    # which stop does and the slice defers -- so the stored row is read directly instead, which
    # is the stronger statement anyway: nothing at all rewrote it.
    stored = harness.stored_definition(harness.row_id(agent_id), 1)
    assert stored["configuration"]["prompt"] == "Answer briefly."  # type: ignore[index]
    assert "planted" not in str(stored)


async def test_a_version_that_does_not_exist_is_not_found(harness: RealAgentsHarness) -> None:
    """The control for the test above: ``get_frozen`` is capable of answering 404, so its
    agreement with itself is not the only thing it can do."""
    ctx, agent_id = await _publishable(harness)
    # An agent that exists without that version is ``agent.version_not_found`` (M06AgentsSuite's
    # ``test_get_frozen_never_changes_for_a_version``); an agent that does not exist is not found.
    with pytest.raises(ApiError) as missing:
        await harness.service.get_frozen(ctx, AgentVersionRef(agent_id=agent_id, version=7))
    assert (missing.value.code, missing.value.status) == ("agent.version_not_found", 404)
    for ref in (
        AgentVersionRef(agent_id="agt_" + "9" * 32, version=1),
        AgentVersionRef(agent_id="not-an-agent-id", version=1),
    ):
        with pytest.raises(ApiError) as caught:
            await harness.service.get_frozen(ctx, ref)
        assert (caught.value.code, caught.value.status) == ("agent.not_found", 404)


# ------------------------------------------------------------------------ what publish refuses


@pytest.mark.parametrize(
    ("column", "value", "setting"),
    [
        ("tools", '[{"package": "x", "version": "1"}]', "tools"),
        ("child_agents", '[{"agent_id": "agt_x", "version": 1}]', "child_agents"),
        ("bound_connection_ids", '["con_x"]', "connections"),
    ],
)
async def test_publish_refuses_tools_in_slice(
    harness: RealAgentsHarness, column: str, value: str, setting: str
) -> None:
    """A draft carrying a tool list or a child agents list this module cannot read, or a bound
    connection of its own, cannot be frozen: slice 2's one bound connection is the ``git``
    setting's (S10-6), and a stored list that is not ``updateAgentDraft``'s shape (child agents
    are ``agt_`` ids, never version refs) is refused rather than read as empty.

    The column is planted behind the wall rather than set through the API, because
    ``updateAgentDraft`` cannot write any of these -- which is the point: the refusal must hold
    for a row that got there some other way, such as a template installed by a later task.
    Slice 2's tools through the API are ``tests/m06/test_publish_tools.py``.
    """
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    harness.su.execute(
        f"UPDATE m06_agents.agents SET {column} = %s::jsonb WHERE id = %s",  # noqa: S608
        (value, harness.row_id(agent_id)),
    )

    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert (caught.value.code, caught.value.status) == ("agent.setting_unsupported", 400)
    assert caught.value.details == {"setting": setting}
    assert harness.version_count(harness.row_id(agent_id)) == 0, "nothing was frozen"


async def test_publish_refuses_a_knowledge_set_that_does_not_exist(
    harness: RealAgentsHarness,
) -> None:
    """A draft naming a knowledge set that is not there (oaf-api#47 slice 2 pins knowledge) is
    refused as knowledge that is not ready, and nothing is frozen. The ready and building cases
    are ``tests/m06/test_pins.py``."""
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    harness.su.execute(
        "UPDATE m06_agents.agents SET knowledge_set_id = gen_random_uuid(), "
        "knowledge_mode = 'prompt' WHERE id = %s",
        (harness.row_id(agent_id),),
    )
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert (caught.value.code, caught.value.status) == ("agent.knowledge_not_ready", 409)
    assert harness.version_count(harness.row_id(agent_id)) == 0


async def test_publish_refuses_provider_protocol_engine_lacks(
    harness: RealAgentsHarness,
) -> None:
    """M7's ``validate_settings``: a provider speaking a protocol the engine does not support is
    ``engine.provider_unsupported`` (slice amendment S0-3).

    ``bedrock_converse`` is the real case -- the minimal engine's descriptor leaves it out until
    SigV4 lands (S0-6) -- so this drives the rule as the release actually has it. The positive
    control is in the same test: the same draft publishes once the provider speaks a protocol the
    descriptor does list.
    """
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)

    harness.models.protocol = "bedrock_converse"
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert caught.value.code == "engine.provider_unsupported"
    assert caught.value.details["protocol"] == "bedrock_converse"
    assert harness.version_count(harness.row_id(agent_id)) == 0

    harness.models.protocol = "anthropic_messages"
    published = await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert published.version == 1


async def test_publish_refuses_an_engine_setting_the_engine_lacks(
    harness: RealAgentsHarness,
) -> None:
    """The other half of ``validate_settings``: a setting outside the descriptor's own list.

    ``max_turns`` is in that list and publishes; ``invented`` is not and is refused. Both are
    asserted, so the check is measured against a descriptor that says yes to something.
    """
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent_id,
        agent.revision,
        AgentDraftChange(engine_settings=AgentEngineSettings(invented=True)),
    )
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, agent.revision)
    # M7's refusal, answered as the agent's (section 5: ``agent.setting_unsupported``), with
    # the engine's details, so the settings it names are the ones the person must change.
    assert caught.value.code == "agent.setting_unsupported"
    assert caught.value.details["settings"] == ["invented"]

    agent = await harness.service.update_agent_draft(
        ctx,
        agent_id,
        agent.revision,
        AgentDraftChange(engine_settings=AgentEngineSettings(max_turns=3)),
    )
    frozen = await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert frozen.definition.engine_settings.names() == {"max_turns"}


async def test_publish_refuses_an_engine_the_release_does_not_describe(
    harness: RealAgentsHarness,
) -> None:
    """An engine absent from the release's descriptors is ``engine.not_found``, which is also what
    a process started with no descriptor file at all answers -- the honest answer for a release
    that describes no engine, and the reason that is not a 500."""
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    harness.engines.descriptors_ = ()
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert caught.value.code == "engine.not_found"

    harness.engines.descriptors_ = StubEngines().descriptors_
    assert (await harness.service.publish_agent(ctx, agent_id, agent.revision)).version == 1


async def test_publish_refuses_a_model_this_tenant_does_not_have(
    harness: RealAgentsHarness,
) -> None:
    """The model is resolved through M4, so a draft naming one this tenant's catalogue does not
    list is M4's own ``model.not_found`` rather than something M6 invented. Since
    OpenAgenticFramework#573 a draft write refuses an unknown model, so the model here leaves the
    catalogue after it was chosen -- the case publish still has to catch."""
    ctx, agent_id = await _publishable(harness)
    current = await harness.service.get_agent(ctx, agent_id)
    harness.models.add(STUB_PROVIDER, "no-such-model")
    agent = await harness.service.update_agent_draft(
        ctx,
        agent_id,
        current.revision,
        AgentDraftChange(
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name="no-such-model")
        ),
    )
    del harness.models.models[(STUB_PROVIDER, "no-such-model")]
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert caught.value.code == "model.not_found"


async def test_publish_refuses_a_draft_with_no_model_or_engine(
    harness: RealAgentsHarness,
) -> None:
    """A draft that names neither cannot be frozen: the field is named, so the answer says which
    one is missing rather than leaving a person to guess. Two engines in the release, so the draft
    starts with none (a single engine, or ``minimal`` among them, would be its default)."""
    harness.engines.descriptors_ = (
        MINIMAL.model_copy(update={"engine_id": "engine_a.agent"}),
        MINIMAL.model_copy(update={"engine_id": "other"}),
    )
    ctx = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    assert agent.engine is None
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent.id, agent.revision)
    assert (caught.value.code, caught.value.details) == ("request.validation", {"field": "model"})

    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL)),
    )
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent.id, agent.revision)
    assert caught.value.details == {"field": "engine"}


async def test_a_release_with_one_engine_makes_it_the_drafts_default(
    harness: RealAgentsHarness,
) -> None:
    """With exactly one engine in the release there is nothing to choose: the draft starts on it,
    so a draft that only sets its model and prompt publishes (what the UI's "Try an agent" does)."""
    ctx = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    assert agent.engine == EngineChoice(engine_id="minimal", version="1.0.0")
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
        ),
    )
    published = await harness.service.publish_agent(ctx, agent.id, agent.revision)
    assert published.version == 1

    harness.engines.descriptors_ = ()  # a release that describes no engine leaves it unset
    assert (await harness.service.create_agent(ctx, "Bare", None)).engine is None


async def test_one_engine_at_several_versions_defaults_to_the_newest(
    harness: RealAgentsHarness,
) -> None:
    """An image that keeps its older engine version beside the new one still ships one engine:
    the draft starts on the newest version, so "Try an agent" publishes with no engine write.
    Versions that do not order leave the choice to the creator instead of guessing."""
    older = MINIMAL.model_copy(update={"version": "1.9.0"})  # "1.9.0" > "1.10.0" as text
    newer = MINIMAL.model_copy(update={"version": "1.10.0"})
    harness.engines.descriptors_ = (newer, older)
    ctx = await harness.context("t1", "session", "owner")
    assert (await harness.service.create_agent(ctx, "A", None)).engine == EngineChoice(
        engine_id="minimal", version="1.10.0"
    )
    harness.engines.descriptors_ = (older, newer)  # order in the descriptor does not matter
    agent = await harness.service.create_agent(ctx, "B", None)
    assert agent.engine == EngineChoice(engine_id="minimal", version="1.10.0")
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
        ),
    )
    assert (await harness.service.publish_agent(ctx, agent.id, agent.revision)).version == 1

    harness.engines.descriptors_ = (older, MINIMAL.model_copy(update={"version": "1.0.0-rc1"}))
    assert (await harness.service.create_agent(ctx, "C0", None)).engine is None
    harness.engines.descriptors_ = (older, MINIMAL.model_copy(update={"version": "1.\u00b2.0"}))
    assert (await harness.service.create_agent(ctx, "C", None)).engine is None


async def test_several_engines_default_to_minimal_at_its_newest_version(
    harness: RealAgentsHarness,
) -> None:
    """A release that ships Engine A beside the minimal engine (glue#378) still leaves "Try an
    agent" nothing to choose: the draft starts on ``minimal``, at its newest version, whatever the
    descriptor's order, and publishes with no engine write. Without ``minimal`` among several ids
    the draft starts with none and publish names the field."""
    engine_a = MINIMAL.model_copy(update={"engine_id": "engine_a.agent", "version": "9.0.0"})
    older = MINIMAL.model_copy(update={"version": "1.9.0"})
    newer = MINIMAL.model_copy(update={"version": "1.10.0"})
    ctx = await harness.context("t1", "session", "owner")
    for order in ((engine_a, older, newer), (newer, engine_a, older)):
        harness.engines.descriptors_ = order
        agent = await harness.service.create_agent(ctx, "Helper", None)
        assert agent.engine == EngineChoice(engine_id="minimal", version="1.10.0")
    harness.engines.descriptors_ = (engine_a, newer)
    agent = await harness.service.create_agent(ctx, "Tried", None)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
        ),
    )
    assert (await harness.service.publish_agent(ctx, agent.id, agent.revision)).version == 1

    other = MINIMAL.model_copy(update={"engine_id": "other"})
    harness.engines.descriptors_ = (engine_a, other)
    agent = await harness.service.create_agent(ctx, "NoMinimal", None)
    assert agent.engine is None
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
        ),
    )
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent.id, agent.revision)
    assert (caught.value.code, caught.value.details) == ("request.validation", {"field": "engine"})


async def test_an_explicit_engine_replaces_the_minimal_default(
    harness: RealAgentsHarness,
) -> None:
    """The default is where a draft starts, never a choice made for the creator: an engine the
    draft write names wins, and publishing freezes that engine, not ``minimal``."""
    engine_a = MINIMAL.model_copy(update={"engine_id": "engine_a.agent", "version": "2.0.0"})
    harness.engines.descriptors_ = (MINIMAL, engine_a)
    ctx = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    assert agent.engine == EngineChoice(engine_id="minimal", version="1.0.0")
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id="engine_a.agent", version="2.0.0"),
        ),
    )
    assert agent.engine == EngineChoice(engine_id="engine_a.agent", version="2.0.0")
    frozen = (await harness.service.publish_agent(ctx, agent.id, agent.revision)).definition
    assert (frozen.engine_id, frozen.engine_version) == ("engine_a.agent", "2.0.0")


async def test_zero_tests_is_a_pass(harness: RealAgentsHarness) -> None:
    """The slice has no agent tests, so publish runs none and refuses nothing for them: a draft
    with everything else in place publishes, and no override was needed or audited."""
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    published = await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert published.version == 1
    assert harness.audit_actions("t1") == [
        "agents.agent.created",
        "agents.agent.updated",
        "agents.version.published",
    ]


# ------------------------------------------------------------------ what a frozen version carries


async def test_the_frozen_definition_names_its_one_provider_as_the_runs_scope(
    harness: RealAgentsHarness,
) -> None:
    """``ModelSettings.provider_ids`` is the run's whole provider scope: M3 refuses a broker
    request for any provider outside it (ruling R22). With no fallback in the slice it is exactly
    the one provider the model names, and the resolved fallback list is empty rather than
    deferring to a tenant setting that could change under a published version (6.4)."""
    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)
    frozen = (await harness.service.publish_agent(ctx, agent_id, agent.revision)).definition
    assert frozen.model.provider_ids == frozenset({STUB_PROVIDER})
    assert frozen.model.fallback == ()
    assert frozen.tools == () and frozen.child_agents == ()
    assert frozen.knowledge_set_id is None and frozen.bound_connection_ids == frozenset()
    # Gaps 4 (oaf-api#47 slice 3): a run time the draft left unset is the one-shot default.
    assert frozen.limits.max_run_time_s == 15 * 60


async def test_max_run_time_reaches_the_frozen_definition(
    harness: RealAgentsHarness,
) -> None:
    """``max_run_time`` is one of the five fields the slice's draft write sets, and it is the one
    that has to arrive in the frozen limits for M9 to enforce it."""
    ctx = await harness.context("t1", "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    agent = await harness.service.update_agent_draft(
        ctx, agent.id, agent.revision, _ready(max_run_time=120)
    )
    assert agent.max_run_time == 120
    frozen = (await harness.service.publish_agent(ctx, agent.id, agent.revision)).definition
    assert frozen.limits.max_run_time_s == 120


async def test_current_published_answers_only_for_a_published_agent(
    harness: RealAgentsHarness,
) -> None:
    """``current_published`` is the entry point's lookup: a draft is ``agent.not_published`` and a
    published agent answers the live ref."""
    ctx, agent_id = await _publishable(harness)
    with pytest.raises(ApiError) as caught:
        await harness.service.current_published(ctx, agent_id)
    assert (caught.value.code, caught.value.status) == ("agent.not_published", 409)

    agent = await harness.service.get_agent(ctx, agent_id)
    await harness.service.publish_agent(ctx, agent_id, agent.revision)
    ref = await harness.service.current_published(ctx, agent_id)
    assert (ref.agent_id, ref.version) == (agent_id, 1)


async def test_list_agents_pages_and_filters_on_state(harness: RealAgentsHarness) -> None:
    """``listAgents`` answers this tenant's agents, filtered by state, one page at a time."""
    ctx, published_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, published_id)
    await harness.service.publish_agent(ctx, published_id, agent.revision)
    draft = await harness.service.create_agent(ctx, "Second", None)

    everything = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
    assert {a.id for a in everything.items} == {published_id, draft.id}

    only_published = await harness.service.list_agents(ctx, "published", None, PageParams(limit=50))
    assert [a.id for a in only_published.items] == [published_id]

    found = await harness.service.list_agents(ctx, None, "Seco", PageParams(limit=50))
    assert [a.id for a in found.items] == [draft.id]

    first = await harness.service.list_agents(ctx, None, None, PageParams(limit=1))
    assert len(first.items) == 1 and first.next_cursor is not None
    second = await harness.service.list_agents(
        ctx, None, None, PageParams(limit=1, cursor=first.next_cursor)
    )
    assert len(second.items) == 1
    assert {first.items[0].id, second.items[0].id} == {published_id, draft.id}


async def test_another_tenants_agent_is_not_found(harness: RealAgentsHarness) -> None:
    """The wall, through the service: an agent of another tenant is answered exactly as one that
    does not exist, and the list never carries it."""
    mine, my_agent = await _publishable(harness, "t1")
    theirs, their_agent = await _publishable(harness, "t2")
    assert my_agent != their_agent

    for call, code in (
        (harness.service.get_agent(mine, their_agent), "agent.not_found"),
        (harness.service.current_published(mine, their_agent), "agent.not_found"),
        (
            harness.service.get_frozen(mine, AgentVersionRef(agent_id=their_agent, version=1)),
            "agent.not_found",
        ),
    ):
        with pytest.raises(ApiError) as caught:
            await call
        assert caught.value.code == code

    listed = await harness.service.list_agents(mine, None, None, PageParams(limit=50))
    assert [a.id for a in listed.items] == [my_agent]


async def test_a_credential_kind_the_operation_does_not_admit_is_refused(
    harness: RealAgentsHarness,
) -> None:
    """Section 3's Kinds column: a delegation reads and never writes, and the refusal is about the
    kind rather than about the role.

    This is the service's half of the pair the migration's two policies make: the wall refuses a
    delegation every write at the database layer, and this refuses it before a statement is sent.
    """
    delegation = await harness.context("t1", "delegation")
    for call in (
        harness.service.create_agent(delegation, "Theirs", None),
        harness.service.update_agent_draft(
            delegation, "agt_" + "1" * 32, 1, AgentDraftChange(name="x")
        ),
        harness.service.publish_agent(delegation, "agt_" + "1" * 32, 1),
    ):
        with pytest.raises(ApiError) as caught:
            await call
        assert (caught.value.code, caught.value.status) == (
            "auth.credential_kind_not_accepted",
            403,
        )


async def test_two_publishes_of_one_draft_give_one_version_and_a_clean_refusal(
    harness: RealAgentsHarness,
) -> None:
    """A double-clicked Publish freezes one version, and the loser is told why.

    The two calls are issued together, so they really do overlap: the write path takes the agent's
    row with ``FOR UPDATE``, so the second waits, re-reads the revision the first bumped and is
    refused ``agent.stale_draft``. Without that lock both read ``MAX(version) + 1`` as 1 and the
    second insert fails on the primary key -- a 500 for a button pressed twice.

    The refusal's *code* is asserted, not merely that one call failed: an integrity error would
    also leave one version behind, so counting versions alone cannot tell the fix from the bug.
    """
    import asyncio

    ctx, agent_id = await _publishable(harness)
    agent = await harness.service.get_agent(ctx, agent_id)

    results = await asyncio.gather(
        harness.service.publish_agent(ctx, agent_id, agent.revision),
        harness.service.publish_agent(ctx, agent_id, agent.revision),
        return_exceptions=True,
    )
    published = [r for r in results if not isinstance(r, BaseException)]
    failed = [r for r in results if isinstance(r, BaseException)]
    assert len(published) == 1, results
    assert len(failed) == 1, results
    assert isinstance(failed[0], ApiError), failed[0]
    assert (failed[0].code, failed[0].status) in (
        ("agent.stale_draft", 412),
        ("agent.published_read_only", 409),
    ), failed[0].code
    assert harness.version_count(harness.row_id(agent_id)) == 1


async def test_a_handwritten_cursor_is_a_bad_request_not_a_crash(
    harness: RealAgentsHarness,
) -> None:
    """A cursor's contents are the client's: ``decode_cursor`` authenticates nothing, so every
    field it carries is checked before it reaches a query.

    Each of these is a **well-formed** cursor for this caller's tenant whose position is wrong in
    one way, so it gets past ``decode_cursor`` and lands on M6's own check. Unchecked, the first
    two are a ``ValueError`` and the third a ``KeyError`` -- a 500 for a request a client
    malformed. The valid cursor is the control, so this is not measuring a list that refuses
    everything.
    """
    import base64
    import json

    ctx = await harness.context("t1", "session", "owner")
    await harness.service.create_agent(ctx, "Helper", None)
    await harness.service.create_agent(ctx, "Second", None)

    def cursor(position: dict[str, object]) -> str:
        raw = json.dumps(
            {"t": ctx.tenant_id, "p": position}, separators=(",", ":"), sort_keys=True
        ).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    for position in (
        {"at": "not-a-timestamp", "id": str(uuid.uuid4())},
        {"at": "2026-11-09T00:00:00+00:00", "id": "not-a-uuid"},
        {"at": "2026-11-09T00:00:00+00:00"},
        {"at": 7, "id": str(uuid.uuid4())},
        {},
    ):
        with pytest.raises(ApiError) as caught:
            await harness.service.list_agents(
                ctx, None, None, PageParams(limit=10, cursor=cursor(position))
            )
        assert (caught.value.code, caught.value.status) == ("request.bad_cursor", 400), position

    # The control: a cursor this service wrote still pages.
    first = await harness.service.list_agents(ctx, None, None, PageParams(limit=1))
    assert first.next_cursor is not None
    second = await harness.service.list_agents(
        ctx, None, None, PageParams(limit=1, cursor=first.next_cursor)
    )
    assert len(second.items) == 1


# ---------------------------------------------------------------- the assistant's reads (#562)


async def _assistant(h: RealAgentsHarness, user: object, operations: frozenset[str]) -> object:
    """The meta assistant's run on behalf of ``user`` (R12), holding ``operations``, as M9
    records it at start; its credential resolves to actor ``user`` with source ``assistant``."""
    from oaf_kernel.contracts.m01_identity import RunScope
    from oaf_kernel.ids import new_id

    run_id = new_id("run")
    scope = RunScope(
        version_ref="assistant:assistant:1",
        started_by=user.actor.id,  # type: ignore[attr-defined]
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        child_refs=frozenset(),
        on_behalf_of_user_id=user.actor.id,  # type: ignore[attr-defined]
        allowed_operations=operations,
    )
    await h.m01.record_run_scope(user, run_id, scope)  # type: ignore[arg-type]
    return (await h.m01.claim_run("t1", run_id)).ctx


async def _serving(operation: str, call: object) -> object:
    """``call`` awaited with ``CURRENT_OPERATION`` bound, as M12's gateway binds it per route."""
    from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION

    token = CURRENT_OPERATION.set(operation)
    try:
        return await call  # type: ignore[misc]
    finally:
        CURRENT_OPERATION.reset(token)


async def _refusal(operation: str, call: object) -> str:
    with pytest.raises(ApiError) as caught:
        await _serving(operation, call)
    return caught.value.code


async def test_the_assistants_run_reads_its_users_agents_through_its_tools_only(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#562: ``agents.list``, ``agents.get`` and ``agents.get.version`` wrap
    ``listAgents``, ``getAgent`` and ``getAgentVersion``, whose Kinds column lists ``run
    (on-behalf-of)``. The assistant's run reads what its user may read, and nothing else:

    - its user's agent is listed and opened, and its frozen version read;
    - another user's agent, never shared, is neither listed nor opened (the user's ceiling);
    - an operation outside its tool map (``listAgentVersions``) is refused, as is a mapped one
      the run's own list does not hold, and a plain run (no on-behalf-of user) is refused all
      three reads.
    """
    from oaf_kernel.contracts.m15_assistant import ASSISTANT_ALLOWED_OPERATIONS

    from oaf_api.m06_agents.service import OPERATION_ACTIONS, USER_READS

    h = harness
    h.m01.registry.declare_operations(OPERATION_ACTIONS)
    h.m01.registry.declare_user_reads(USER_READS)
    # Only a declared read may be one: a write, or a read the operation table does not give it.
    for wrong in ({"createAgent": "agent.edit"}, {"listAgents": "workflow.read"}):
        with pytest.raises(ValueError):
            h.m01.registry.declare_user_reads(wrong)
    ana = await h.context("t1", "session", "builder")
    bob = await h.context("t1", "session", "builder")
    mine = await h.service.create_agent(ana, "Mine", None)
    mine = await h.service.update_agent_draft(ana, mine.id, mine.revision, _ready())
    published = await h.service.publish_agent(ana, mine.id, mine.revision)
    theirs = await h.service.create_agent(bob, "Theirs", None)

    run = await _assistant(h, ana, ASSISTANT_ALLOWED_OPERATIONS)
    page = await _serving("listAgents", h.service.list_agents(run, None, None, PageParams()))
    assert [a.id for a in page.items] == [mine.id]  # type: ignore[attr-defined]
    got = await _serving("getAgent", h.service.get_agent(run, mine.id))
    assert got.id == mine.id  # type: ignore[attr-defined]
    version = await _serving(
        "getAgentVersion", h.service.get_version(run, mine.id, published.version)
    )
    assert version.version == published.version  # type: ignore[attr-defined]

    # Another user's agent: the user's ceiling, not the run's kind, refuses it.
    assert await _refusal("getAgent", h.service.get_agent(run, theirs.id)) == "auth.forbidden"

    # An operation outside the tool map.
    assert (
        await _refusal("listAgentVersions", h.service.list_versions(run, mine.id, PageParams()))
        == "auth.credential_kind_not_accepted"
    )
    # A mapped operation served while the run's own list lacks it.
    narrow = await _assistant(h, ana, frozenset({"getAgent"}))
    assert (
        await _refusal("listAgents", h.service.list_agents(narrow, None, None, PageParams()))
        == "auth.forbidden"
    )

    # A plain run, acting for nobody: the kind check passes and M1 refuses it.
    plain = await h.context("t1", "run")
    assert (
        await _refusal("listAgents", h.service.list_agents(plain, None, None, PageParams()))
        == "auth.forbidden"
    )
    assert await _refusal("getAgent", h.service.get_agent(plain, mine.id)) == "auth.forbidden"


# ------------------------------------------------- a new agent's model (OpenAgenticFramework#573)


async def test_a_new_agent_takes_the_assistant_model_when_no_new_agent_default_is_set(
    harness: RealAgentsHarness,
) -> None:
    """The owner's live build: no ``new_agent_model``, so the agent started with no model and the
    assistant had to type a provider id. The assistant's own model fills the gap."""
    ctx = await harness.context("t1", "session", "builder")
    # The control: with neither default the agent has no model, as before.
    assert (await harness.service.create_agent(ctx, "None set", None)).model is None
    harness.models.defaults = ModelDefaults(
        assistant_model=ModelRef(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)
    )
    agent = await harness.service.create_agent(ctx, "Built", None)
    assert agent.model == AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)
    # Stored, not only answered: a re-read shows the same model.
    assert (await harness.service.get_agent(ctx, agent.id)).model == agent.model


async def test_the_new_agent_default_wins_over_the_assistant_model(
    harness: RealAgentsHarness,
) -> None:
    other = "prv_" + "2" * 32
    harness.models.add(other, "assistant-1")
    harness.models.defaults = ModelDefaults(
        assistant_model=ModelRef(provider_id=other, model_name="assistant-1"),
        new_agent_model=ModelRef(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
    )
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "Chosen", None)
    assert agent.model == AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL)
