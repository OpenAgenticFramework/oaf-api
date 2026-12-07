# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The trigger and webhook operations ``oaf-triggers`` serves (M11 section 3), as the gateway
forwards them.

P2-G5: M12's gateway routes ``/v1/triggers…`` and ``/v1/hooks/…`` to ``oaf-triggers``, as ruling
R11 routes M9's paths to ``oaf-orchestrator``. They belong in the one ``openapi/v1.json`` (Ruling
I3), so this router declares the method, path, operation id and body of each; its handlers are
never served, because the requests go to ``oaf-triggers``. When that repository publishes its own
document this declaration gives way to it, exactly as ``forwarded_orchestrator`` will.

**What is declared.** The ten ``/v1/triggers`` rows, ``receiveWebhook``, and the two operator
inbound-email rows (``INBOUND_EMAIL_OPERATIONS``, phase 4's, served by ``oaf-triggers`` from
oaf-triggers#38).

**Where each goes.** ``TRIGGER_FORWARDS``: the collection and everything under it, for any signed-in
caller, with ``oaf-api``'s service token and the caller's credential hash (``oaf-triggers``'
``gateway_context`` admits the gateway's service identity alone). ``HOOKS_PREFIX``: everything under
it, **with no credential at all** -- the call is authenticated by the trigger's signature or header
key in ``oaf-triggers`` -- limited per client address at 1,200 a minute (P2-G6) instead of the
unauthenticated 60, and passed through with its body and its ``OAF-Webhook-*`` headers unchanged
(``ApiGateway.forward_webhooks``). ``INBOUND_EMAIL_PATH``: that exact path, ``GET`` and ``PUT``,
only for the installation operator with a recent second factor (section 3: session (operator)),
checked here before the call as the egress allowlist's forward checks it (Ruling N2), then called
with the service token and the operator's credential hash.

**Why the bodies are declared again here.** ``createTrigger``'s 201 and ``rotateTriggerSecret``'s
200 carry a secret as a plain string in the body, which the kernel's ``TriggerSecretIssued``
deliberately does not serialise; the public shape is section 3's column, so it is declared as that.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Query, Response
from oaf_kernel.contracts.m11_triggers import (
    Firing,
    InboundEmailSettings,
    TargetKind,
    Trigger,
    TriggerCreate,
    TriggerKind,
    TriggerUpdate,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import Page
from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "HOOKS_PREFIX",
    "INBOUND_EMAIL_METHODS",
    "INBOUND_EMAIL_OPERATIONS",
    "INBOUND_EMAIL_PATH",
    "TRIGGER_FORWARDS",
    "TRIGGER_OPERATIONS",
    "triggers_operations_router",
]

# (method, path under /v1, operationId), M11 section 3's own table, every row served today.
TRIGGER_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("POST", "/triggers", "createTrigger"),
    ("GET", "/triggers", "listTriggers"),
    ("GET", "/triggers/{trigger_id}", "getTrigger"),
    ("PATCH", "/triggers/{trigger_id}", "updateTrigger"),
    ("DELETE", "/triggers/{trigger_id}", "deleteTrigger"),
    ("POST", "/triggers/{trigger_id}/enable", "enableTrigger"),
    ("POST", "/triggers/{trigger_id}/disable", "disableTrigger"),
    ("POST", "/triggers/{trigger_id}/rotate-secret", "rotateTriggerSecret"),
    ("POST", "/triggers/{trigger_id}/test", "testTrigger"),
    ("GET", "/triggers/{trigger_id}/firings", "listTriggerFirings"),
    ("POST", "/hooks/{hook_token}", "receiveWebhook"),
)

# The installation's mail domain (section 3, phase 4): installation scope, operator only, no tenant.
INBOUND_EMAIL_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("GET", "/operator/inbound-email", "getInboundEmailSettings"),
    ("PUT", "/operator/inbound-email", "updateInboundEmailSettings"),
)

# The operator forward: one exact path, never a prefix, and only the methods declared above.
INBOUND_EMAIL_PATH = "/v1/operator/inbound-email"
INBOUND_EMAIL_METHODS: tuple[str, ...] = ("GET", "PUT")

# The signed-in forwards. A trailing slash is "and below" to ``ApiGateway.forward``, so the
# collection is listed twice: ``POST /v1/triggers`` is not below ``/v1/triggers/``.
TRIGGER_FORWARDS: tuple[str, ...] = ("/v1/triggers", "/v1/triggers/")

# The webhook ingress, forwarded with no credential (``ApiGateway.forward_webhooks``).
HOOKS_PREFIX = "/v1/hooks/"


class TriggerPage(Page[Trigger]):
    """``listTriggers``'s response, ``Page[Trigger]``.

    A named subclass with an explicit title, for the reason ``forwarded_orchestrator.RunPage``
    records: a generic alias becomes ``Page_Trigger_``, which the kernel's schema-name rule refuses.
    """

    model_config = ConfigDict(title="TriggerPage")


class FiringPage(Page[Firing]):
    """``listTriggerFirings``'s response, ``Page[Firing]``."""

    model_config = ConfigDict(title="FiringPage")


class TriggerCreated(BaseModel):
    """``createTrigger``'s 201: ``{trigger, secret?}``. ``secret`` is present once, for a webhook,
    and never again."""

    model_config = ConfigDict(title="TriggerCreated")

    trigger: Trigger
    secret: str | None = Field(
        default=None, description="The webhook's secret, shown once at creation."
    )


class RotatedTriggerSecret(BaseModel):
    """``rotateTriggerSecret``'s 200: ``{secret}``, shown once."""

    model_config = ConfigDict(title="RotatedTriggerSecret")

    secret: str = Field(description="The new secret, shown once.")


class TriggerTestBody(BaseModel):
    """``testTrigger``'s body: ``{input}``, the input the test firing's run receives. Omitted
    ("Run now", OpenAgenticFramework#614), the trigger's own sample: a feed's newest item or a
    schedule's current slot; a webhook, an email or a connector watcher answers
    ``trigger.input_required``."""

    model_config = ConfigDict(extra="forbid", title="TriggerTestBody")

    input: dict[str, Any] | None = None


class TriggerTestRun(BaseModel):
    """``testTrigger``'s 202: ``{run_id}``."""

    model_config = ConfigDict(title="TriggerTestRun")

    run_id: str


class WebhookAccepted(BaseModel):
    """``receiveWebhook``'s 202: ``{run_id, status_url}``, only once the run is queued (R31).
    ``status_url`` is ``/v1/runs/<run_id>``, readable only with a credential of that tenant."""

    model_config = ConfigDict(title="WebhookAccepted")

    run_id: str
    status_url: str


async def _create_trigger(payload: TriggerCreate) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_triggers(
    kind: Annotated[TriggerKind | None, Query()] = None,
    target_kind: Annotated[TargetKind | None, Query()] = None,
    target_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query()] = None,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _get_trigger(trigger_id: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _update_trigger(trigger_id: str, payload: TriggerUpdate) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _delete_trigger(trigger_id: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _enable_trigger(trigger_id: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _disable_trigger(trigger_id: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _rotate_trigger_secret(trigger_id: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _test_trigger(trigger_id: str, payload: TriggerTestBody) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_trigger_firings(
    trigger_id: str,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query()] = None,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _receive_webhook(hook_token: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _get_inbound_email_settings() -> None:
    raise ApiError("platform.unavailable", status=503)


async def _update_inbound_email_settings(payload: InboundEmailSettings) -> None:
    raise ApiError("platform.unavailable", status=503)


# ``receiveWebhook`` takes any body (section 3: "any body; signature or key header"), declared by
# media type because the handler reads none.
_ANY_BODY = {
    "requestBody": {
        "required": False,
        "description": (
            "Any body, up to 1 MiB, passed to oaf-triggers unchanged. The call is authenticated by"
            " the trigger's signature or header key, never by a platform credential."
        ),
        "content": {"*/*": {"schema": {}}},
    }
}

# operationId -> (handler, response model, status, tag).
_DECLARATIONS: dict[str, tuple[Any, type[BaseModel] | None, int, str]] = {
    "createTrigger": (_create_trigger, TriggerCreated, 201, "triggers"),
    "listTriggers": (_list_triggers, TriggerPage, 200, "triggers"),
    "getTrigger": (_get_trigger, Trigger, 200, "triggers"),
    "updateTrigger": (_update_trigger, Trigger, 200, "triggers"),
    "deleteTrigger": (_delete_trigger, None, 204, "triggers"),
    "enableTrigger": (_enable_trigger, Trigger, 200, "triggers"),
    "disableTrigger": (_disable_trigger, Trigger, 200, "triggers"),
    "rotateTriggerSecret": (_rotate_trigger_secret, RotatedTriggerSecret, 200, "triggers"),
    "testTrigger": (_test_trigger, TriggerTestRun, 202, "triggers"),
    "listTriggerFirings": (_list_trigger_firings, FiringPage, 200, "triggers"),
    "receiveWebhook": (_receive_webhook, WebhookAccepted, 202, "webhooks"),
    "getInboundEmailSettings": (
        _get_inbound_email_settings,
        InboundEmailSettings,
        200,
        "triggers",
    ),
    "updateInboundEmailSettings": (
        _update_inbound_email_settings,
        InboundEmailSettings,
        200,
        "triggers",
    ),
}


def triggers_operations_router() -> APIRouter:
    """One route per forwarded ``oaf-triggers`` operation, paths relative to ``/v1``."""
    router = APIRouter()
    for method, path, operation_id in (*TRIGGER_OPERATIONS, *INBOUND_EMAIL_OPERATIONS):
        handler, response_model, status, tag = _DECLARATIONS[operation_id]
        options: dict[str, Any] = {}
        if response_model is None:
            options["response_class"] = Response
        else:
            options["response_model"] = response_model
        if operation_id == "receiveWebhook":
            options["openapi_extra"] = _ANY_BODY
        router.add_api_route(
            path,
            handler,
            methods=[method],
            operation_id=operation_id,
            summary=operation_id,
            status_code=status,
            tags=[tag],
            **options,
        )
    return router
