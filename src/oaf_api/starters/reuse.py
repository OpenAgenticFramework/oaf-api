# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The caller's own agent that is already what a starter would make (oaf-api#120).

Only the caller's own: somebody else's agent can change or go away under their workflow. Only the
same one: an agent may open only the sites it names, so one made for other sites is another agent,
and widening it would change what the workflows that use it already do.
"""

from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams

from oaf_api.m06_agents.types import Agent, AgentDraftChange, AgentPage

__all__ = ["Catalogue", "find_same", "is_same"]

#: What changes how an agent answers or what it may reach. A starter that leaves one out means the
#: value a new agent has. The rest, such as the engine and the limits, is the person's to tune.
_COMPARED = (
    "background_knowledge",
    "prompt",
    "guidelines",
    "examples",
    "model",
    "tools",
    "connections",
    "runner_labels",
    "allowed_hosts",
    "child_agents",
    "output_schema",
    "input_schema",
    "summary_only",
    "long_lived",
    "memory",
)


class Catalogue(Protocol):
    async def list_agents(
        self, ctx: TenantContext, state: str | None, q: str | None, params: PageParams
    ) -> AgentPage: ...

    async def get_agent(self, ctx: TenantContext, agent_id: str) -> Agent: ...


def _tools(chosen: Any) -> list[tuple[str, bool, bool]]:
    """Without the version: a starter names none, and a draft stores the newest."""
    return sorted((t.tool_id, t.approval_off, t.safe_after_untrusted) for t in chosen)


def is_same(agent: Agent, change: AgentDraftChange) -> bool:
    """Whether ``agent`` is what a new agent with ``change`` written to it would be."""
    wanted = change.changes()
    for name in _COMPARED:
        have = getattr(agent, name)
        want = wanted.get(name)
        if want is None:
            want = Agent.model_fields[name].get_default(call_default_factory=True)
        if name == "tools":
            have, want = _tools(have), _tools(want)
        elif name == "allowed_hosts":
            have, want = set(have), set(want)
        if (have or None) != (want or None):
            return False
    return True


async def find_same(
    agents: Catalogue, ctx: TenantContext, called: str, change: AgentDraftChange
) -> Agent | None:
    """The caller's agent that is the same, a published one first, else ``None``.

    ``called`` is the part of the name every agent of this starter has, which keeps this to a few
    reads: one the person renamed is not found, and they get a new one. A published agent whose
    draft has changed since is passed over, as what runs is not what is compared here.
    """
    page = await agents.list_agents(ctx, None, called, PageParams(limit=100))
    found: Agent | None = None
    for row in page.items:
        try:
            agent = await agents.get_agent(ctx, row.id)
        except ApiError:  # deleted meanwhile, or not theirs to read
            continue
        if agent.created_by != ctx.actor.id or agent.unpublished_changes:
            continue
        if not is_same(agent, change):
            continue
        if agent.state == "published":
            return agent
        found = agent
    return found
