# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who may see an agent's draft.

Reading an agent (``agent.read``) is the standing of anyone who may see it, a person who may only
use it included. Its draft, and what is made from the draft (its saved tests and their results,
its knowledge, a test snapshot, a copy), is for a person who may edit it or test it. A caller
without either sees the agent's published content only (``getAgent``) or is refused as every
other permission refusal is.

A suspended tenant, and an owner's restore session, admit reads only (M01's step 3), so no one
there may edit or test: owners too see the published content only, and an agent never published
is hidden from them. This is intended.

One function, shared by the agent service and the knowledge service, so the rule is written
once.
"""

from collections.abc import Sequence
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef

__all__ = ["DRAFT_ACTIONS", "draft_readers", "permitted"]

#: The actions that admit a person to an agent's draft: editing it or testing it.
DRAFT_ACTIONS = ("agent.edit", "agent.test")


class FiltersAuthorized(Protocol):
    """The part of M1's permission check this needs."""

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]: ...


def _target(agent_id: str) -> Target:
    return Target(ref=TargetRef(kind="agent", id=agent_id))


async def permitted(
    authorizer: FiltersAuthorized, ctx: TenantContext, action: str, agent_ids: Sequence[str]
) -> set[str]:
    """The agents among ``agent_ids`` on which the caller may take ``action``, by M1's check.

    The meta assistant's run, which M1 resolves to act as its user (R12), is answered by what that
    user may do (M1's ``user_may``, the user's own permission now); ``authorize`` would decide the
    run's served operation instead. Any other run may do nothing here."""
    targets = [_target(agent_id) for agent_id in dict.fromkeys(agent_ids)]
    if not targets:
        return set()
    if ctx.credential == "run":
        user_may: Any = getattr(authorizer, "user_may", None)
        if ctx.actor.kind != "user" or user_may is None:
            return set()
        return {
            target.ref.id for target in targets if await user_may(ctx, ctx.actor.id, action, target)
        }
    return {t.ref.id for t in await authorizer.filter_authorized(ctx, action, targets)}


async def draft_readers(
    authorizer: FiltersAuthorized, ctx: TenantContext, agent_ids: Sequence[str]
) -> set[str]:
    """The agents among ``agent_ids`` whose draft the caller may see: those it may edit or test
    (``permitted``, so the assistant's run sees a draft when its user may)."""
    left = list(dict.fromkeys(agent_ids))
    readers: set[str] = set()
    for action in DRAFT_ACTIONS:
        if not left:
            break
        readers |= await permitted(authorizer, ctx, action, left)
        left = [agent_id for agent_id in left if agent_id not in readers]
    return readers
