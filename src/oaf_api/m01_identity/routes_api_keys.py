# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's API-key routes (M01 section 3), served by ``oaf-api`` through the public gateway.

``listApiKeys``, ``createApiKey``, ``updateApiKey``, ``revokeApiKey`` and ``rotateCurrentApiKey``.
The handlers hold no logic: each is one call into ``Identity``, which is where the credential-kind
check, the role rule and the definer calls live, so these routes and M1's member routes cannot come
to disagree about what an admin may do.

**No route takes a tenant** (rules 1, README C24). The tenant is the caller's, derived from the
presented credential by the resolver and set on the transaction by ``scoped_transaction``; every
statement behind these routes is confined by ``tenant_wall``.

**The value is returned once, through ``ApiKeyCreatedOnce``** -- a response model whose ``value``
is a plain ``str``, because a ``SecretStr`` serialises to ``**********`` and would hand the caller a
key it cannot use. ``createApiKey`` and ``rotateCurrentApiKey`` answer with it;
``listApiKeys`` and ``updateApiKey`` answer with ``ApiKeyView``, which has no value and no hash. A
credential hash is a bearer value at the database layer and never leaves it (rules 6, ADR 0020
point 4).

**Which credential may do what**, and the asymmetry is deliberate:

* ``createApiKey`` -- a **session** only, admin or above (ADR 0014: only a session mints). A key
  cannot mint another key, so a leaked key cannot grow itself a family of successors.
* ``listApiKeys``, ``updateApiKey``, ``revokeApiKey`` -- a session **or** an API key, admin or
  above. A key that may revoke its siblings has to be able to list them.
* ``rotateCurrentApiKey`` -- an **API key** only, and only one that is ``self_rotating``. It takes
  no id: A94 reads the presenting key from the live credential, so no caller can rotate a key it
  does not hold.

**`createApiKey` refuses a missing expiry rather than defaulting one** (``auth.expiry_required``).
A key with no stated end is the thing the one-year ceiling exists to prevent, and a default here
would be a second place for that ceiling to live.
"""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Request
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import Role
from pydantic import BaseModel, ConfigDict, Field

from oaf_api.m01_identity.common import err
from oaf_api.m01_identity.service import ApiKeyCreated, ApiKeyView, Identity
from oaf_api.m12_outside_doors.gateway import ApiGateway

NAME_MAX = 200

# ---------------------------------------------------------------------------------- bodies


class ApiKeyCreate(BaseModel):
    """``createApiKey``'s body. ``expires_at`` is required: see the module docstring."""

    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=NAME_MAX)]
    role: Role
    # Optional in the type and required in the service, which answers ``auth.expiry_required``
    # rather than ``request.validation``: the contract names that code for this case, and a
    # pydantic rejection could not produce it.
    expires_at: datetime | None = None


class ApiKeyRoleChange(BaseModel):
    """``updateApiKey``'s body. The role is the only mutable field of a key."""

    model_config = ConfigDict(extra="forbid")

    role: Role


class ApiKeyCreatedOnce(BaseModel):
    """``createApiKey``'s and ``rotateCurrentApiKey``'s response: **the value in clear**.

    These are the two responses in this module that carry a credential, and they need their own
    model to do it. ``ApiKeyCreated`` holds the value as a ``SecretStr``, which serialises to
    ``**********`` -- correct for every other use of that type and fatal here, because the value is
    shown once and there is no operation that will show it again. Measured by review round 1 on
    oaf-api#16: both handlers returned the ``SecretStr`` model directly, so a successful create
    stored the hash of one value and handed the caller ``"value": "**********"``, and the generated
    document marked the field ``writeOnly: true`` -- the API's own description of the field saying
    it is never returned.

    **This repository had already paid for this exact defect once**, in M2's routes, whose
    ``BuyerApiKeyOnce`` docstring records the same masked response and the same fix. (M2's schema
    name is not spelled out here: the data-access lint reads a module schema named in prose as a
    cross-schema reference and refuses it, which is correct of it.)

    The pattern is followed rather than reinvented, down to building the response field by
    field: a field added to ``ApiKeyCreated`` then has to be added here too, instead of quietly
    disappearing from a response that cannot be repeated.

    Rule 6 of this repository is that no secret value is returned. A key's value at creation is one
    of the stated exceptions, so this is the one place in M1 that unwraps one -- named for what it
    does, and nowhere else. It is not logged, not audited and not put in an event: the event these
    operations write carries the key's **id** and its expiry, never its value.
    """

    model_config = ConfigDict(title="ApiKeyCreatedOnce")

    api_key_id: str
    name: str
    role: Role
    expires_at: datetime
    value: str


def _once(created: ApiKeyCreated) -> ApiKeyCreatedOnce:
    """The service's ``ApiKeyCreated`` as the routes return it, with the value unwrapped."""
    return ApiKeyCreatedOnce(
        api_key_id=created.api_key_id,
        name=created.name,
        role=created.role,
        expires_at=created.expires_at,
        value=created.value.get_secret_value(),
    )


class ApiKeyList(BaseModel):
    """``listApiKeys``'s response. Not a ``Page``: a tenant's keys are few and the contract gives
    this operation no cursor, so paging it would invent one."""

    items: list[ApiKeyView]


# ---------------------------------------------------------------------------------- routes

# No prefix: the gateway mounts this router under the API version and attaches its own gate.
router = APIRouter(tags=["identity"])

Ctx = Annotated[TenantContext, Depends(current_context)]


def _identity(request: Request) -> Identity:
    identity: Identity = request.app.state.identity
    return identity


Service = Annotated[Identity, Depends(_identity)]


@router.get("/api-keys", operation_id="listApiKeys", response_model=ApiKeyList)
async def list_api_keys(ctx: Ctx, identity: Service) -> ApiKeyList:
    return ApiKeyList(items=await identity.list_api_keys(ctx))


@router.post("/api-keys", operation_id="createApiKey", status_code=201)
async def create_api_key(
    ctx: Ctx, identity: Service, body: ApiKeyCreate | None = None
) -> ApiKeyCreatedOnce:
    # The body is optional **in the signature only**, so that the credential-kind refusal happens
    # before anything parses it: a required body is validated by the framework before this handler
    # runs, and a job bearer with no body would then be answered request.validation instead of
    # auth.credential_kind_not_accepted. It is still required of a caller that may mint -- the
    # second line answers request.validation, which is what a session omitting it deserves.
    identity.refuse_unless_minting_kind(ctx)
    if body is None:
        raise err("request.validation")
    return _once(await identity.create_api_key(ctx, body.name, body.role, body.expires_at))


@router.patch("/api-keys/{api_key_id}", operation_id="updateApiKey")
async def update_api_key(
    ctx: Ctx,
    identity: Service,
    api_key_id: Annotated[str, Field(max_length=80)],
    body: ApiKeyRoleChange,
) -> ApiKeyView:
    return await identity.update_api_key(ctx, api_key_id, body.role)


@router.post("/api-keys/{api_key_id}/revocation", operation_id="revokeApiKey", status_code=204)
async def revoke_api_key(
    ctx: Ctx, identity: Service, api_key_id: Annotated[str, Field(max_length=80)]
) -> None:
    await identity.revoke_api_key(ctx, api_key_id)


@router.post("/api-keys/current/rotation", operation_id="rotateCurrentApiKey")
async def rotate_current_api_key(ctx: Ctx, identity: Service) -> ApiKeyCreatedOnce:
    return _once(await identity.rotate_current_api_key(ctx))


def install_api_key_routes(app: FastAPI, gateway: ApiGateway, *, identity: Identity) -> None:
    """Serve the API-key routes on ``app``, through ``gateway``, as ``install_identity`` and
    ``install_me`` serve theirs: mounted rather than included, so none is reachable without the
    gateway's gate.

    ``app.state.identity`` is the same ``Identity`` M1's member routes are served from, set by
    whichever installer runs first and identical either way -- one service object per process, so a
    role rule cannot hold on one path and not the other.
    """
    app.state.identity = identity
    gateway.mount("m01_identity", router)
