# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The starters' public routes (oaf-api#92)."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Header, Path
from oaf_kernel.context import TenantContext, current_context

from oaf_api.m06_agents.routes import _language
from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.starters.service import Starters
from oaf_api.starters.types import (
    Language,
    Starter,
    StarterPage,
    UsedStarter,
    UseStarterRequest,
)

__all__ = ["install_starters", "starters_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Slug = Annotated[str, Path(max_length=64)]


def starters_router(starters: Starters) -> APIRouter:
    router = APIRouter(tags=["starters"])

    @router.get("/starters", operation_id="listStarters", response_model=StarterPage)
    async def list_starters(ctx: Ctx) -> StarterPage:
        """The ready-made agents and workflows, each with the form it needs."""
        return await starters.list_starters(ctx)

    @router.get("/starters/{slug}", operation_id="getStarter", response_model=Starter)
    async def get_starter(ctx: Ctx, slug: Slug) -> Starter:
        return await starters.get_starter(ctx, slug)

    @router.post(
        "/starters/{slug}/use",
        operation_id="useStarter",
        status_code=201,
        response_model=UsedStarter,
    )
    async def use_starter(
        ctx: Ctx,
        slug: Slug,
        body: UseStarterRequest,
        accept_language: Annotated[str | None, Header(max_length=200)] = None,
    ) -> UsedStarter:
        """Create the caller's own drafts from a starter, or nothing when any part fails. The
        drafts are written in the request's language. A refused value is ``request.validation``
        whose ``details`` name the ``field`` and the ``reason``."""
        language = cast(Language, _language(accept_language))
        return await starters.use_starter(
            ctx, slug, body.values, language, avatar_seed=body.avatar_seed
        )

    return router


def install_starters(gateway: ApiGateway, starters: Starters) -> None:
    gateway.mount("starters", starters_router(starters))
