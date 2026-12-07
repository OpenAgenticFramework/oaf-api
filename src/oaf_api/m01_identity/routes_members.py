# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's public routes for members, invitations, roles, teams, sharing and the tenant auth policy
(M01 section 3). No request names a tenant: every handler acts in the tenant the resolver derived.

``install_identity`` mounts them through the public gateway (oaf-api#181), which supplies the
version prefix, the caller's context from M1's resolver, the auth-origin check and the rate limits.
Each handler checks the credential kind it accepts before it opens any transaction, and the role it
needs inside ``Identity``; neither check depends on how the router was mounted.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import Role
from oaf_kernel.pagination import Page, PageParams, page_params
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from oaf_api.m01_identity.authorize import PostgresAuthorizer
from oaf_api.m01_identity.service import (
    AuthPolicy,
    Identity,
    InvitationView,
    Member,
    ResetLinkView,
    ResourceAccess,
    RoleView,
    ShareView,
    Team,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

# No prefix: the gateway mounts this router under the API version and attaches its own gate
# (authentication, the auth-origin check and the rate limits) to every route on it.
router = APIRouter(tags=["identity"])

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]


def _identity(request: Request) -> Identity:
    identity: Identity = request.app.state.identity
    return identity


Service = Annotated[Identity, Depends(_identity)]


class MemberPage(Page[Member]):
    """``listMembers``'s response. A named subclass with an explicit title, as M2's pages are:
    FastAPI names a generic alias ``Page_Member_``, which the kernel's schema-name rule refuses."""

    model_config = ConfigDict(title="MemberPage")


class InvitationPage(Page[InvitationView]):
    """``listInvitations``'s response. Named for the same reason as ``MemberPage``."""

    model_config = ConfigDict(title="InvitationPage")


class TeamPage(Page[Team]):
    """``listTeams``'s response. Named for the same reason as ``MemberPage``."""

    model_config = ConfigDict(title="TeamPage")


class RoleChange(BaseModel):
    role: Role


class NewInvitation(BaseModel):
    email: str = Field(max_length=320)
    role: Role
    team_ids: list[str] = Field(default_factory=list, max_length=50)


class Acceptance(BaseModel):
    token: SecretStr


class MembershipRef(BaseModel):
    membership_id: str


class TeamName(BaseModel):
    name: str = Field(max_length=200)


class AccessChange(BaseModel):
    shares: list[ShareView] = Field(default_factory=list, max_length=200)


class PolicyChange(BaseModel):
    require_two_factor: bool


# --- members ----------------------------------------------------------------------------------


@router.get("/members", operation_id="listMembers", response_model=MemberPage)
async def list_members(
    ctx: Ctx,
    identity: Service,
    params: Params,
    role: Annotated[Role | None, Query()] = None,
    team_id: Annotated[str | None, Query(max_length=40)] = None,
) -> Page[Member]:
    return await identity.list_members(ctx, params, role, team_id)


@router.patch("/members/{membership_id}", operation_id="updateMemberRole")
async def update_member_role(
    ctx: Ctx, identity: Service, membership_id: Annotated[str, Path()], body: RoleChange
) -> Member:
    return await identity.update_member_role(ctx, membership_id, body.role)


@router.delete("/members/{membership_id}", operation_id="removeMember", status_code=204)
async def remove_member(
    ctx: Ctx, identity: Service, membership_id: Annotated[str, Path()]
) -> Response:
    await identity.remove_member(ctx, membership_id)
    return Response(status_code=204)


# A sub-resource created by POST, as ``acceptInvitation`` and M2's grant decisions are: the request
# carries no body at all, because the only thing it could name is the member, which is in the path.
@router.post(
    "/members/{membership_id}/password-reset-link",
    operation_id="createPasswordResetLink",
    status_code=201,
)
async def create_password_reset_link(
    ctx: Ctx, identity: Service, membership_id: Annotated[str, Path()]
) -> ResetLinkView:
    return await identity.create_password_reset_link(ctx, membership_id)


# --- invitations ------------------------------------------------------------------------------


@router.post("/invitations", operation_id="createInvitation", status_code=201)
async def create_invitation(ctx: Ctx, identity: Service, body: NewInvitation) -> InvitationView:
    return await identity.create_invitation(ctx, body.email, body.role, body.team_ids)


@router.get("/invitations", operation_id="listInvitations", response_model=InvitationPage)
async def list_invitations(
    ctx: Ctx,
    identity: Service,
    params: Params,
    state: Annotated[str | None, Query(pattern="^(pending|accepted|revoked|expired)$")] = None,
) -> Page[InvitationView]:
    return await identity.list_invitations(ctx, params, state)


@router.delete("/invitations/{invitation_id}", operation_id="revokeInvitation", status_code=204)
async def revoke_invitation(
    ctx: Ctx, identity: Service, invitation_id: Annotated[str, Path()]
) -> Response:
    await identity.revoke_invitation(ctx, invitation_id)
    return Response(status_code=204)


@router.post("/invitations/acceptance", operation_id="acceptInvitation")
async def accept_invitation(ctx: Ctx, identity: Service, body: Acceptance) -> MembershipRef:
    return MembershipRef(membership_id=await identity.accept_invitation(ctx, body.token))


# --- roles ------------------------------------------------------------------------------------


@router.get("/roles", operation_id="listRoles")
async def list_roles(ctx: Ctx, identity: Service) -> list[RoleView]:
    return identity.list_roles(ctx)


# --- teams ------------------------------------------------------------------------------------


@router.get("/teams", operation_id="listTeams", response_model=TeamPage)
async def list_teams(ctx: Ctx, identity: Service, params: Params) -> Page[Team]:
    return await identity.list_teams(ctx, params)


@router.post("/teams", operation_id="createTeam", status_code=201)
async def create_team(ctx: Ctx, identity: Service, body: TeamName) -> Team:
    return await identity.create_team(ctx, body.name)


@router.get("/teams/{team_id}", operation_id="getTeam")
async def get_team(ctx: Ctx, identity: Service, team_id: Annotated[str, Path()]) -> Team:
    return await identity.get_team(ctx, team_id)


@router.patch("/teams/{team_id}", operation_id="updateTeam")
async def update_team(
    ctx: Ctx, identity: Service, team_id: Annotated[str, Path()], body: TeamName
) -> Team:
    return await identity.update_team(ctx, team_id, body.name)


@router.delete("/teams/{team_id}", operation_id="deleteTeam", status_code=204)
async def delete_team(ctx: Ctx, identity: Service, team_id: Annotated[str, Path()]) -> Response:
    await identity.delete_team(ctx, team_id)
    return Response(status_code=204)


@router.put(
    "/teams/{team_id}/members/{membership_id}", operation_id="addTeamMember", status_code=204
)
async def add_team_member(
    ctx: Ctx,
    identity: Service,
    team_id: Annotated[str, Path()],
    membership_id: Annotated[str, Path()],
) -> Response:
    await identity.add_team_member(ctx, team_id, membership_id)
    return Response(status_code=204)


@router.delete(
    "/teams/{team_id}/members/{membership_id}", operation_id="removeTeamMember", status_code=204
)
async def remove_team_member(
    ctx: Ctx,
    identity: Service,
    team_id: Annotated[str, Path()],
    membership_id: Annotated[str, Path()],
) -> Response:
    await identity.remove_team_member(ctx, team_id, membership_id)
    return Response(status_code=204)


# --- sharing ----------------------------------------------------------------------------------


@router.get("/access/{target_kind}/{target_id}", operation_id="getResourceAccess")
async def get_resource_access(
    ctx: Ctx,
    identity: Service,
    target_kind: Annotated[str, Path(max_length=40)],
    target_id: Annotated[str, Path(max_length=80)],
) -> ResourceAccess:
    return await identity.get_resource_access(ctx, target_kind, target_id)


@router.put("/access/{target_kind}/{target_id}", operation_id="setResourceAccess")
async def set_resource_access(
    ctx: Ctx,
    identity: Service,
    target_kind: Annotated[str, Path(max_length=40)],
    target_id: Annotated[str, Path(max_length=80)],
    body: AccessChange,
) -> ResourceAccess:
    return await identity.set_resource_access(ctx, target_kind, target_id, body.shares)


# --- the tenant's auth policy -----------------------------------------------------------------


@router.get("/tenant/auth-policy", operation_id="getTenantAuthPolicy")
async def get_tenant_auth_policy(ctx: Ctx, identity: Service) -> AuthPolicy:
    return await identity.get_auth_policy(ctx)


@router.put("/tenant/auth-policy", operation_id="updateTenantAuthPolicy")
async def update_tenant_auth_policy(ctx: Ctx, identity: Service, body: PolicyChange) -> AuthPolicy:
    return await identity.update_auth_policy(ctx, body.require_two_factor)


def install_identity(
    app: FastAPI,
    gateway: ApiGateway,
    *,
    identity: Identity,
    authorizer: PostgresAuthorizer,
) -> None:
    """Serve M1's member routes on ``app``, through ``gateway``.

    Mounted rather than included, as M2's and M13's routes are: no route here is reachable without
    passing the gateway's gate, and none can drift out of the rate limits by being added some other
    way. The context comes from the gateway's resolver, kept on the request, so this installs no
    process-wide ``ContextResolver``.

    ``authorizer`` is left on ``app.state`` for the modules that read M1's permission check from
    there (M13's routes); in a process that serves both, the two are the same object.
    """
    app.state.identity = identity
    app.state.authorizer = authorizer
    gateway.mount("m01_identity", router)
