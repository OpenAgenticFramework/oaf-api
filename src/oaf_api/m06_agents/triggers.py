# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11's ``set_triggers_enabled_for`` as M6 reaches it (oaf-triggers#30).

``oaf-triggers`` serves ``TriggersInternalV1`` on its internal listener; this is the client M6's
``FollowsTriggers`` port is built over. The call carries the publisher's own credential, bound
around it, and a fresh idempotency key: the operation is not deduplicated (it is idempotent by its
own effect), and the adapter still requires a key on a mutating call.
"""

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m11_triggers import (
    SampleWatcherRequest,
    SetTriggersEnabledForRequest,
    TriggerSample,
    TriggersInternalV1,
    TriggerTarget,
    WatcherSpec,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.ids import new_id
from oaf_kernel.internal.idempotency import idempotency_key

__all__ = ["TriggersClient"]


class TriggersClient:
    """``FollowsTriggers`` over ``TriggersInternalV1``."""

    def __init__(self, client: TriggersInternalV1) -> None:
        self._client = client

    async def set_triggers_enabled_for(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        enabled: bool,
        *,
        operation_id: str | None = None,
    ) -> int:
        with bind_credential(ctx), idempotency_key(f"m06-follow:{new_id('idk')}"):
            answer = await self._client.set_triggers_enabled_for(
                SetTriggersEnabledForRequest(
                    target=target, enabled=enabled, operation_id=operation_id
                )
            )
        return answer.on

    async def sample_watcher(self, ctx: TenantContext, spec: WatcherSpec) -> TriggerSample:
        """M11's ``sample_watcher`` for M08's test run (OpenAgenticFramework#612), under the
        caller's credential: the newest item of a feed, nothing fired or marked seen."""
        with bind_credential(ctx):
            return await self._client.sample_watcher(SampleWatcherRequest(spec=spec))

    async def aclose(self) -> None:
        await self._client.aclose()  # type: ignore[attr-defined]
