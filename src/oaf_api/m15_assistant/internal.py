# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's internal listener: the definition M9 reads at every claim of an assistant run.

``/internal/m15/v1/...`` (ADR 0020; contract M15 section 2, amended 2026-11-20, glue#377).
``oaf-orchestrator`` calls ``get_assistant_definition`` with the claimed run's own credential before
it starts the run's box, as it calls ``M06.get_frozen`` for an agent run. Implemented against the
kernel's **declared** ``AssistantInternalV1``, so ``InternalListener.mount`` takes the caller set
(``orchestrator`` alone), the credential kind (``run``), the request and response models and the
declared errors from the declaration, not from anything here.

The answer holds no secret: ``provider_ref`` names a provider and a model, and the key reaches the
box only through the broker (M3 ``credential_for_broker_provider``).
"""

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m15_assistant import (
    AssistantInternalV1,
    GetAssistantDefinitionRequest,
    GetAssistantDefinitionResponse,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.internal_app import InternalListener
from oaf_api.m15_assistant.service import Authorizes, MemberRoles, Targets, read_definition

__all__ = ["AssistantInternal", "mount"]


class AssistantInternal:
    """``AssistantInternalV1`` over M15's tables and M1's answer about the credential: the same
    ``read_definition`` the in-process ``PostgresAssistant`` serves, so the two cannot drift."""

    def __init__(
        self,
        engine: AsyncEngine,
        authorizer: Authorizes,
        roles: MemberRoles | None = None,
        targets: Targets | None = None,
    ) -> None:
        self._engine = engine
        self._authorizer = authorizer
        self._roles = roles
        #: The owning modules, for whether a build's target was ever published
        #: (OpenAgenticFramework#591). ``None`` serves no ``build_waiver``: every card is raised.
        self._targets = targets

    async def get_assistant_definition(
        self, request: GetAssistantDefinitionRequest
    ) -> GetAssistantDefinitionResponse:
        definition = await read_definition(
            self._engine,
            self._authorizer,
            _calling_context(),
            request.run_id,
            roles=self._roles,
            targets=self._targets,
        )
        return GetAssistantDefinitionResponse(definition=definition)


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call; unset only outside the listener, where
    there is no credential, so it fails closed."""
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(
    listener: InternalListener,
    *,
    engine: AsyncEngine,
    authorizer: Authorizes,
    roles: MemberRoles | None = None,
    targets: Targets | None = None,
) -> None:
    """Serve ``AssistantInternalV1`` on an internal app's listener."""
    identity = contract_id(AssistantInternalV1)
    listener.mount(
        identity.module,
        identity.major,
        AssistantInternal(engine, authorizer, roles, targets),
        AssistantInternalV1,
    )
