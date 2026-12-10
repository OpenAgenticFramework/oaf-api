# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's installation-operator routes (M01 section 3), served through the public gateway.

``getSignInSettings``, ``getSignUpPolicy``, ``updateSignUpPolicy``, ``getWorkspaceCreation`` and
``updateWorkspaceCreation``. Every one of them goes
through ``require_operator`` with ``recent_second_factor=True`` and declares **no action**: an
operator operation is authorised by being the operator, not by a role in a tenant (M01 section 3's
Actions table, as M2's four operator routes do it).

**What is not here, and why it is not an oversight.**

* ``configureSignInProvider`` **is here** (oaf-api#226), with A134 and A142: the client secret
  goes to M3 and the handle A142 vouches for is what A134 records.
* ``testSignInProvider`` is **not** here. Contract M01 section 3 says so in as many words: "not
  built with oaf-api#16; it is built with oaf-api#130". Its answer is a redirect login's
  authorization URL, which is the OIDC flow oaf-api#130 owns and oaf-api#226 puts out of scope.
* ``getAuthSettings`` and ``updateAuthSettings`` are trimmed from this ticket (ruling on oaf-api#16,
  2026-11-02): three passes raised thirteen open questions over three tunables the factory-first
  MVP never reads, and they ship on their created defaults.

**So the buyer first-key lifetime has no write path yet, deliberately.** This task's Interfaces
line owns "the buyer first-key lifetime setting", and that setting is written by
``updateAuthSettings`` -- the trimmed operation. A133's grants, as definer list A fixes them, cover
``signup_mode``, ``signup_email_domains`` and ``sign_in_providers`` and **not**
``buyer_first_key_lifetime``, and ``oaf_app`` holds only ``SELECT`` on that table, so no path to
that column exists at any layer. Inventing one here would be a local workaround for a contract
decision (rules 13). The **key-level** one-year ceiling is unaffected and is enforced twice over:
``oaf.mint_api_key`` refuses an expiry outside ``(now, now + 1 year]``, and ``api_keys`` carries
``CHECK (expires_at <= created_at + interval '1 year')``. The *setting*-level refusal is a distinct
code path from the issuance cap, as OpenAgenticFramework#151 states, and it belongs with the
endpoint.

**No secret is read or returned here, and one is written.** ``getSignInSettings`` answers with each
provider's kind and whether it is configured, never the client secret, which is an M3 installation
secret reached by handle (rules 6, ADR 0014). ``configureSignInProvider`` takes a client secret and
hands it straight to ``M3.store_installation_secret`` under purpose ``sign_in_provider``; what comes
back is a handle, and the handle is all this module ever holds. The value is never written to a
``m01_identity`` column, never put in a response and never logged -- the vault's masking filter
holds it for the request, and ``tests/m01/test_sign_in_provider_routes.py`` asserts it appears in no
captured log record.
"""

import re
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Protocol

from fastapi import APIRouter, Depends, FastAPI, Path, Request
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m01_identity.common import err
from oaf_api.m01_identity.oidc import MICROSOFT_ISSUER_PATTERN
from oaf_api.m12_outside_doors.gateway import ApiGateway

# An operator operation is a person's decision, so only a session may make one (ADR 0020 point 4),
# as M2's four operator routes have it.
OWNER_KINDS = frozenset({"session"})
DOMAIN_MAX = 253
DOMAINS_MAX = 50

_SETTINGS = text(
    "SELECT signup_mode, signup_email_domains, sign_in_providers "
    "FROM m01_identity.installation_auth_settings"
)
_WORKSPACE_CREATION = text("SELECT workspace_creation FROM m01_identity.installation_auth_settings")
_WRITE_WORKSPACE_CREATION = text("SELECT oaf.write_workspace_creation(:mode)")
_WRITE_SIGNUP_POLICY = text("SELECT oaf.write_signup_policy(:mode, CAST(:domains AS text[]))")
_WRITE_SIGN_IN_PROVIDER = text(
    "SELECT oaf.write_sign_in_provider(:provider, :client_id, :issuer, CAST(:handle AS uuid))"
)

# A133 and A134 raise 42501 when the caller is not the operator and 22023 for a NULL, unknown or
# blank input -- and A134 also 22023 for a handle A142 does not vouch for (contract M01, A134).
# Nothing else becomes an ApiError: another database error stays a 500 rather than turning into a
# plausible refusal.
_DEFINER_CODES: dict[str, str] = {"42501": "auth.operator_required", "22023": "request.validation"}
# The installation audit entry ``configureSignInProvider`` writes, in A134's transaction.
SIGN_IN_PROVIDER_AUDIT_ACTION = "identity.sign_in_provider.configured"
# The providers the platform serves (contract M01, ``startRedirectLogin``); A134 holds the same
# list in its own body, and ``tests/m01/test_sign_in_provider_routes.py`` asserts the two agree.
SignInProviderKind = Literal["google", "microsoft", "oidc"]
# The purpose M3 stores a sign-in provider's client secret under, and the only one
# ``read_installation_secret`` serves ``oaf-auth`` (R4, R23). Not imported from M3's module: a
# module does not reach into another module's code, so this is M1's copy and a test holds the two
# together.
SIGN_IN_PURPOSE = "sign_in_provider"
CLIENT_ID_MAX = 200
ISSUER_MAX = 500
# An OIDC issuer: an absolute ``https://`` URL that names a host, with an optional port and an
# optional path or query of printable ASCII, and no userinfo, no fragment and no whitespace. Nothing
# fetches it yet; ``oaf-auth`` will fetch discovery from it (oaf-api#130), so a ``file://``, an
# ``http://``, a ``user:pass@`` or a bare host is refused before it is stored. A134 holds the same
# pattern in its own body, and ``tests/m01/test_sign_in_provider_routes.py`` asserts the two are
# one string. Written without backslashes so the one spelling means the same to Python's ``re``
# and to PostgreSQL's regular expressions.
ISSUER_PATTERN = '^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?([/?][!-"$-~]*)?$'
CLIENT_SECRET_MAX = 500


class RequiresOperator(Protocol):
    """M1's own ``require_operator``, injected rather than imported so these routes and M2's are
    authorised by the same object (``PostgresOperatorCheck``)."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class StoresInstallationSecret(Protocol):
    """The one M3 call ``configureSignInProvider`` makes, injected rather than imported.

    Narrowed to this single operation on purpose: these routes may write an installation secret and
    must not be able to read one back, list one, or reach a tenant's secrets. M3's own definer
    refuses a non-operator from inside its body as well (``oaf.write_installation_secret``), so the
    confinement does not rest on this type.
    """

    async def store_installation_secret(
        self, ctx: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str: ...


# ---------------------------------------------------------------------------------- views


class SignUpPolicy(BaseModel):
    """``getSignUpPolicy``'s and ``updateSignUpPolicy``'s response."""

    signup_mode: Literal["invite_only", "open"]
    signup_email_domains: list[str]


class SignUpPolicyChange(BaseModel):
    """``updateSignUpPolicy``'s body.

    Both members are required: this operation replaces the policy rather than merging into it, so
    an omitted domain list would be the difference between "no restriction" and "unchanged" with
    nothing in the request saying which. ``updateAuthSettings`` is the operation the contract gives
    merge semantics to, and it is not this one.
    """

    model_config = ConfigDict(extra="forbid")

    signup_mode: Literal["invite_only", "open"]
    signup_email_domains: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=DOMAIN_MAX)]],
        Field(max_length=DOMAINS_MAX),
    ]


WorkspaceCreationMode = Literal["anyone", "operator"]


class WorkspaceCreation(BaseModel):
    """``getWorkspaceCreation``'s and ``updateWorkspaceCreation``'s body and response: who may
    create a workspace once signed in. ``anyone`` (the default) lets every signed-in person create
    one; ``operator`` keeps it to the installation operator. Sign-up is not affected: the sign-up
    policy still decides who may make an account, and an account made by sign-up still gets its
    own workspace unless it came through an invitation."""

    model_config = ConfigDict(extra="forbid", title="WorkspaceCreation")

    mode: WorkspaceCreationMode


class SignInProvider(BaseModel):
    """One sign-in provider as the operator sees it: never the secret, only that one is set."""

    kind: str
    configured: bool


class SignInSettings(BaseModel):
    """``getSignInSettings``'s response."""

    providers: list[SignInProvider]


class SignInProviderChange(BaseModel):
    """``configureSignInProvider``'s body: ``{client_id, issuer?, client_secret}`` (contract M01
    section 3). The secret is write-only -- it goes to M3 and is never read back by this module.

    **Replace, not merge**, as ``updateSignUpPolicy`` is: every call carries the client secret.
    Making it optional would mean "keep the stored one", which needs this module to name the
    existing handle in order to re-vouch for it -- and a configuration write that quietly reuses a
    handle is the one thing A142 exists to stop being possible.

    ``issuer`` is required for ``oidc`` and ``microsoft`` and refused for ``google``. It is what a
    generic OIDC provider is discovered from, and Google's is fixed: accepting one for Google would
    store a value nothing reads. When given it must be an absolute ``https://`` URL naming a host,
    with no userinfo and no fragment. For ``microsoft`` it names the Entra tenant sign-in is limited
    to, ``https://login.microsoftonline.com/<tenant id>/v2.0``; writing ``organizations``,
    ``consumers`` or ``common`` in place of the tenant id is the explicit choice to admit any work
    or school tenant, personal accounts, or both.
    """

    model_config = ConfigDict(extra="forbid")

    client_id: Annotated[str, Field(min_length=1, max_length=CLIENT_ID_MAX)]
    issuer: Annotated[str | None, Field(max_length=ISSUER_MAX)] = None
    client_secret: Annotated[SecretStr, Field(min_length=1, max_length=CLIENT_SECRET_MAX)]


def _definer_error(exc: DBAPIError) -> ApiError | None:
    """The contract code a definer refused with, or ``None`` for any other database error."""
    code = _DEFINER_CODES.get(getattr(exc.orig, "sqlstate", None) or "")
    return None if code is None else err(code)


class RecordsInstallationAudit(Protocol):
    """M13's ``record_installation_audit``, the one audit call these routes make."""

    async def record_installation_audit(
        self, ctx: TenantContext | None, entry: AuditEntry
    ) -> None: ...


class Operator:
    """The installation settings an operator may read and write in phase 1."""

    def __init__(
        self,
        engine: AsyncEngine,
        operator: RequiresOperator,
        secrets: StoresInstallationSecret | None = None,
        audit: RecordsInstallationAudit | None = None,
    ) -> None:
        self._engine = engine
        self._operator = operator
        # M13's audit log. ``configureSignInProvider`` writes its installation audit entry on A134's
        # own connection, so the entry commits with the change or not at all (contract M01
        # section 3: "audited with ``M13.record_installation_audit``, no secret").
        self._audit = audit
        # ``None`` when this process has no master-key volume or no vault service login --
        # ``build_vault``'s own condition. ``configureSignInProvider`` then answers 503
        # ``vault.unavailable``, which is true, rather than 404, which would make the one public
        # document disagree with itself: the operation is in it whether or not the installation
        # running it has a vault, as M4's provider-key door has it.
        self._secrets = secrets

    async def _admit(self, ctx: TenantContext) -> None:
        """``require_operator`` and the credential kind, in that order of responsibility.

        The kind is the route's to check, as it is in M2's ``admit_operator``: an operator
        operation is a person's decision (ADR 0020 point 4), and ``require_operator`` deliberately
        does not do it -- putting it there changed ``getVaultStatus``'s answer to an API key, in
        another module, which the isolation suite caught.
        """
        if ctx.credential not in OWNER_KINDS:
            raise err("auth.credential_kind_not_accepted")
        await self._operator.require_operator(ctx)

    async def _settings(self, ctx: TenantContext) -> Any:
        async with scoped_transaction(self._engine, ctx) as conn:
            return (await conn.execute(_SETTINGS)).one()

    async def get_sign_up_policy(self, ctx: TenantContext) -> SignUpPolicy:
        await self._admit(ctx)
        row = await self._settings(ctx)
        return SignUpPolicy(
            signup_mode=row.signup_mode, signup_email_domains=list(row.signup_email_domains)
        )

    async def update_sign_up_policy(
        self, ctx: TenantContext, change: SignUpPolicyChange
    ) -> SignUpPolicy:
        """Through A133, which refuses a non-operator **from inside its own body** as well.

        The gate is checked twice on purpose, and the second check is the one that matters: the
        definer is the thing that writes, so it refuses whatever reached it. The first check turns
        the same refusal into the contract's error code instead of a SQLSTATE.
        """
        await self._admit(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                await conn.execute(
                    _WRITE_SIGNUP_POLICY,
                    {"mode": change.signup_mode, "domains": change.signup_email_domains},
                )
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
            row = (await conn.execute(_SETTINGS)).one()
        return SignUpPolicy(
            signup_mode=row.signup_mode, signup_email_domains=list(row.signup_email_domains)
        )

    async def get_workspace_creation(self, ctx: TenantContext) -> WorkspaceCreation:
        await self._admit(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            mode = (await conn.execute(_WORKSPACE_CREATION)).scalar_one()
        return WorkspaceCreation(mode=mode)

    async def update_workspace_creation(
        self, ctx: TenantContext, change: WorkspaceCreation
    ) -> WorkspaceCreation:
        """Through ``oaf.write_workspace_creation``, which refuses a non-operator from inside its
        own body as A133 does; checked here first for the contract's error code."""
        await self._admit(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                await conn.execute(_WRITE_WORKSPACE_CREATION, {"mode": change.mode})
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
            mode = (await conn.execute(_WORKSPACE_CREATION)).scalar_one()
        return WorkspaceCreation(mode=mode)

    async def get_sign_in_settings(self, ctx: TenantContext) -> SignInSettings:
        """Each configured provider's kind, and nothing of its secret.

        ``sign_in_providers`` is a JSON object keyed by kind. A provider counts as configured when
        its entry names a secret handle; the handle itself is an M3 reference and is not returned
        either, because a handle plus an operator session is most of the way to the value.
        """
        await self._admit(ctx)
        row = await self._settings(ctx)
        configured = row.sign_in_providers or {}
        return SignInSettings(
            providers=[
                SignInProvider(kind=kind, configured=bool((entry or {}).get("secret_handle")))
                for kind, entry in sorted(configured.items())
            ]
        )

    async def configure_sign_in_provider(
        self, ctx: TenantContext, kind: SignInProviderKind, change: SignInProviderChange
    ) -> SignInProvider:
        """The client secret to M3, then A134 with the handle M3 answered, and the audit entry in
        A134's transaction.

        **Every check A134 makes that does not need the handle runs before the secret is stored**:
        the operator gate with a recent second factor, the credential kind, the provider, a blank
        client id, and the issuer rule. So the one A134 refusal left after the secret exists is the
        handle check, which a secret M3 has just stored under purpose ``sign_in_provider`` and the
        name ``sign_in_provider_<kind>`` passes -- A142 matches both, so a handle stored for one
        provider is refused for another. That is what the contract's "a refusal never orphans a
        stored secret" asks of this order. M3's store commits in its own transaction
        (``PostgresVault.store_installation_secret`` opens one), so the residue of a refusal that
        still lands after it -- the operator losing the role between the two statements -- is a row
        nothing points at and every read of which is by handle.

        **Two operator checks and neither is redundant.** This route's, which turns a refusal into
        the contract's code; and A134's own from inside its body, which is the one that governs,
        because the definer is the thing that writes. M3's ``oaf.write_installation_secret`` makes a
        third, on the secret, and A142 a fourth.
        """
        await self._admit(ctx)
        # A missing issuer for ``oidc`` or ``microsoft`` and an issuer for Google are the same
        # mistake about the same field, so they are the same answer.
        needs_issuer = kind != "google"
        if needs_issuer != (change.issuer is not None):
            raise ApiError("request.validation", status=422, details={"field": "issuer"})
        # The same rules A134 holds: an absolute ``https://`` URL with a host, no userinfo, no
        # fragment (a blank issuer fails it too); and for Microsoft, its tenant issuer.
        if change.issuer is not None and re.fullmatch(ISSUER_PATTERN, change.issuer) is None:
            raise ApiError("request.validation", status=422, details={"field": "issuer"})
        if (
            kind == "microsoft"
            and re.fullmatch(MICROSOFT_ISSUER_PATTERN, change.issuer or "") is None
        ):
            raise ApiError("request.validation", status=422, details={"field": "issuer"})
        if not change.client_id.strip():
            raise ApiError("request.validation", status=422, details={"field": "client_id"})
        if self._secrets is None:
            raise err("vault.unavailable")
        if self._audit is None:
            # Only a hand-built ``Operator`` reaches this; ``create_app`` always passes M13's log.
            # A configuration write with no audit entry is not a thing this route does.
            raise RuntimeError("configureSignInProvider needs M13's installation audit")
        handle = await self._secrets.store_installation_secret(
            ctx,
            f"{SIGN_IN_PURPOSE}_{kind}",
            SIGN_IN_PURPOSE,
            # ``api_key`` with one ``api_key`` field is the shape ``oaf-auth`` reads this secret
            # back in (``tests/m03/test_internal.py``); the field name is M3's vocabulary for "one
            # opaque value", not a claim that a client secret is an API key.
            SecretValue(kind="api_key", fields={"api_key": change.client_secret}),
        )
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                await conn.execute(
                    _WRITE_SIGN_IN_PROVIDER,
                    {
                        "provider": kind,
                        "client_id": change.client_id,
                        "issuer": change.issuer,
                        "handle": handle,
                    },
                )
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
            # On this connection, so the entry commits with A134's write or not at all. M13 joins
            # a published connection only when it is bound to this same context, which
            # ``scoped_transaction`` has just done. The entry carries the provider, the client id
            # and the issuer -- configuration, none of it secret -- and neither the client secret
            # nor its handle.
            published = current_connection.set(conn)
            try:
                await self._audit.record_installation_audit(
                    ctx,
                    AuditEntry(
                        scope="installation",
                        tenant_id=None,
                        actor=ctx.actor,
                        source=ctx.source,
                        action=SIGN_IN_PROVIDER_AUDIT_ACTION,
                        target_kind="sign_in_provider",
                        target_id=kind,
                        before=None,
                        after={
                            "provider": kind,
                            "client_id": change.client_id,
                            "issuer": change.issuer,
                        },
                        at=datetime.now(UTC),
                        request_id=ctx.request_id,
                    ),
                )
            finally:
                current_connection.reset(published)
        # ``configured`` is true because A134 committed, and that is the whole of what this answer
        # claims. The handle is not returned: ``getSignInSettings`` does not return it either, for
        # the reason written there.
        return SignInProvider(kind=kind, configured=True)


# ---------------------------------------------------------------------------------- routes

router = APIRouter(tags=["identity"])

Ctx = Annotated[TenantContext, Depends(current_context)]


def _operator(request: Request) -> Operator:
    service: Operator = request.app.state.m01_operator
    return service


Service = Annotated[Operator, Depends(_operator)]


@router.get("/operator/sign-up-policy", operation_id="getSignUpPolicy")
async def get_sign_up_policy(ctx: Ctx, service: Service) -> SignUpPolicy:
    return await service.get_sign_up_policy(ctx)


@router.put("/operator/sign-up-policy", operation_id="updateSignUpPolicy")
async def update_sign_up_policy(
    ctx: Ctx, service: Service, body: SignUpPolicyChange
) -> SignUpPolicy:
    return await service.update_sign_up_policy(ctx, body)


@router.get("/operator/workspace-creation", operation_id="getWorkspaceCreation")
async def get_workspace_creation(ctx: Ctx, service: Service) -> WorkspaceCreation:
    return await service.get_workspace_creation(ctx)


@router.put("/operator/workspace-creation", operation_id="updateWorkspaceCreation")
async def update_workspace_creation(
    ctx: Ctx, service: Service, body: WorkspaceCreation
) -> WorkspaceCreation:
    return await service.update_workspace_creation(ctx, body)


@router.get("/operator/sign-in-settings", operation_id="getSignInSettings")
async def get_sign_in_settings(ctx: Ctx, service: Service) -> SignInSettings:
    return await service.get_sign_in_settings(ctx)


@router.put("/operator/sign-in/{provider}", operation_id="configureSignInProvider")
async def configure_sign_in_provider(
    ctx: Ctx,
    service: Service,
    body: SignInProviderChange,
    provider: Annotated[SignInProviderKind, Path(description="google, microsoft or oidc.")],
) -> SignInProvider:
    return await service.configure_sign_in_provider(ctx, provider, body)


def install_operator_routes(app: FastAPI, gateway: ApiGateway, *, operator: Operator) -> None:
    """Serve M1's operator routes on ``app``, through ``gateway``, as M1's other routers are:
    mounted rather than included, so none is reachable without the gateway's gate."""
    app.state.m01_operator = operator
    gateway.mount("m01_identity", router)
