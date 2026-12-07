# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``getUsage`` (contract M13 section 3), over ``M04.query_usage``.

M13 does not count tokens and does not store usage: M4 does both, and M4 is the only module that
knows which ``version_ref`` a call really belonged to. This is the route's half — what the reader
asked to group by, turned into the key M4 can prove, and M4's groups turned into the page the route
returns.

**Two names, one key.** A reader asks for ``agent`` or ``workflow``; both are M4's ``version``,
whose value is the trusted ``version_ref``. The box's own ``label_agent_version`` is never a
grouping key — it is a label a box sends, and a box can send anything.

**Each by-version page holds its own kind's versions** (oaf-api#54). M9 records a run's
``version_ref`` as ``<kind>:<id>:<version or test snapshot>`` (``agent:agt_…:3``), and M4 stores
it as the broker took it from M1's grant. ``agent`` keeps the refs whose kind is ``agent`` and
nothing else, so a workflow's or a diagnostic run's usage is never listed as an agent's; the key
stays the whole ``version_ref``, one row per published version (or test snapshot) of each agent,
which the screen names through M6. ``workflow`` keeps every ref that is not an agent's, so what it
listed in phase 2 it still lists. The kind is read from the trusted ref only; the box's label plays
no part.

**A group with no version is left out of a by-version page.** A platform key test is real usage and
belongs to no agent and no workflow, so M4 groups it under ``None``. Listing it in a table titled
"by workflow" would be a row the reader cannot act on and cannot attribute. It is left out *only*
from the by-version groupings; ``provider`` and ``day`` account for every call, which is where a
reader goes to see the total.

**Nothing here is renamed on its way out except two fields, and those two are the contract's.** M4
calls them ``estimated_cost`` and ``unpriced_calls``; the public shape calls them
``estimated_spend`` and ``unknown_usage_calls``. Both counts are carried rather than dropped: a
total with unknown calls silently excluded is a number a reader would act on and should not.
"""

from datetime import datetime
from decimal import Decimal
from typing import Any, Literal, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import UsageGroupKey, UsageQuery
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import Page, PageParams
from pydantic import BaseModel

# The action the route checks before it reads anything (contract M13 section 5, admin).
USAGE_READ = "usage.read"

# What a reader may ask for, and the key M4 groups by for it.
GROUPS: dict[str, UsageGroupKey] = {
    "provider": "provider",
    "agent": "version",
    "workflow": "version",
    "day": "day",
}
# The groupings whose key is a version: a group with no version is not one of them.
BY_VERSION = frozenset({"agent", "workflow"})
# The kind segment M9 writes at the head of an agent run's ``version_ref``.
AGENT_REF_PREFIX = "agent:"
GroupBy = Literal["provider", "agent", "workflow", "day"]
# The page size the "every page" reader walks with. Not the route's limit, which the caller sets.
_PAGE = 200


class UsageRow(BaseModel):
    """One group, as ``getUsage`` returns it.

    ``cached_tokens`` and the two unknown-value fields are part of the shape because leaving them
    out turns "we do not know" into "nothing": ``unknown_usage_calls`` counts the calls whose cost
    could not be priced, and they add nothing to ``estimated_spend``.
    """

    key: str | None
    calls: int
    input_tokens: int
    output_tokens: int
    cached_tokens: int
    unknown_usage_calls: int
    estimated_spend: Decimal


class UsageReads(Protocol):
    """What M13 uses of M4: ``query_usage``. The API process passes M4's ``PostgresProviders``
    (oaf-api#196); the contract suite passes the kernel's fake."""

    async def query_usage(
        self, ctx: TenantContext, query: UsageQuery, params: PageParams
    ) -> Any: ...


def _query(group_by: str, since: datetime | None, until: datetime | None) -> UsageQuery:
    key = GROUPS.get(group_by)
    if key is None:
        raise ApiError("request.validation", status=400, details={"field": "group_by"})
    if since is not None and until is not None and until < since:
        raise ApiError("usage.bad_range", status=400)
    return UsageQuery(group_by=[key], since=since, until=until)


async def usage_page(
    providers: UsageReads,
    ctx: TenantContext,
    group_by: GroupBy,
    params: PageParams,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Page[UsageRow]:
    """One page of groups, M4's cursor passed straight through.

    A by-version page can return fewer rows than it was asked for while still carrying a cursor:
    the unattributed group, and the other kind's versions, are dropped after M4 has counted them,
    and the reader follows the cursor rather than the row count.
    """
    query = _query(group_by, since, until)
    key = query.group_by[0]
    page = await providers.query_usage(ctx, query, params)
    rows = [
        UsageRow(
            key=row.key[key],
            calls=row.calls,
            input_tokens=row.input_tokens,
            output_tokens=row.output_tokens,
            cached_tokens=row.cached_tokens,
            unknown_usage_calls=row.unpriced_calls,
            estimated_spend=row.estimated_cost,
        )
        for row in page.items
        if _belongs(group_by, row.key[key])
    ]
    return Page(items=rows, next_cursor=page.next_cursor)


def _belongs(group_by: str, key: str | None) -> bool:
    """Whether a group of M4's is a row of ``group_by``'s page: every group of ``provider`` and
    ``day``; of a by-version page only an attributed one, and only of that page's kind."""
    if group_by not in BY_VERSION:
        return True
    if key is None:
        return False
    is_agent = key.startswith(AGENT_REF_PREFIX)
    return is_agent if group_by == "agent" else not is_agent


async def usage_rows(
    providers: UsageReads,
    ctx: TenantContext,
    group_by: GroupBy,
) -> list[dict[str, Any]]:
    """Every group for ``group_by``, read from M4 page by page."""
    out: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        page = await usage_page(providers, ctx, group_by, PageParams(limit=_PAGE, cursor=cursor))
        out += [row.model_dump() for row in page.items]
        cursor = page.next_cursor
        if cursor is None:
            return out
