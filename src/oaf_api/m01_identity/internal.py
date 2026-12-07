# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's internal listener: the operations a run reaches M1 through from another process.

``/internal/m01/v1/...`` (ADR 0020; the thin slice, OpenAgenticFramework#246). ``oaf-orchestrator``
checks and records a run at its start (``authorize``, ``record_run_scope``) and ends it
(``revoke_broker_tokens``, ``revoke_run_credential``); ``oaf-runner`` issues, binds and revokes the
box's broker token, and its broker resolves that token and asks whether the run's credential is
still live (``resolve_broker_token``, ``is_credential_live``). ``list_members_with_role`` is the
event worker's member lookup, and is here because the declaration holds it: the kernel refuses to
mount an implementation missing any declared operation.

Implemented against the kernel's **declared** ``IdentityInternalV1``, so ``InternalListener.mount``
resolves each operation's request and response models, caller set, ``mutating`` flag, credential
kinds and ``returns_secret`` from the declaration. Nothing here restates any of them. In particular
the adapter refuses a caller outside an operation's set with ``auth.forbidden`` and a forwarded
credential of a kind the operation does not name with ``auth.credential_kind_not_accepted``, before
a handler runs; ``resolve_broker_token`` declares no kinds, so it runs with no credential at all,
which is what the broker holds before this lookup.

A thin adapter by intent, as M6's and M13's are: every operation is one call into the services this
process already holds -- ``PostgresCredentials`` (``m01_identity/0022`` and ``0023``),
``PostgresDirectory`` and ``PostgresAuthorizer`` -- so the in-process callers and this listener run
the same code and cannot drift apart.

**Two of these return a secret,** and the declaration says so: ``issue_broker_token`` answers the
token's value, and ``resolve_broker_token`` answers the run credential's hash that the broker
forwards in ``OAF-On-Behalf-Of`` (ruling R2). Neither is deduplicated nor logged by the adapter
(ADR 0020 amendment 7), and both stay ``SecretStr`` here until the adapter reveals them on the wire.
"""

from collections.abc import Awaitable, Callable, Mapping

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import (
    Authorized,
    AuthorizeRequest,
    BindBrokerToken,
    BrokerGrant,
    BrokerToken,
    BrokerTokenBound,
    BrokerTokensRevoked,
    CredentialLive,
    CredentialLiveQuery,
    IdentityInternalV1,
    IssueBrokerToken,
    Members,
    MembersWithRole,
    ReadBinding,
    RecordRunScope,
    ResolveBrokerToken,
    RevokeBrokerTokens,
    RevokeRunCredential,
    RunCredentialRevoked,
    RunScopeRecorded,
    serving_bound_targets,
    serving_operation,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id

from oaf_api.internal_app import InternalListener
from oaf_api.m01_identity.authorize import PostgresAuthorizer
from oaf_api.m01_identity.credentials import PostgresCredentials
from oaf_api.m01_identity.directory import PostgresDirectory

__all__ = ["BoundTargetsOf", "IdentityInternal", "mount"]

#: The owning module's answer to "which targets does this binding reach for the credential in
#: scope" (``OperationReads.bound_to``), keyed by binding: M15's ``run_workflows`` for the
#: assistant's run.
BoundTargetsOf = Callable[[TenantContext], Awaitable[frozenset[str]]]


class IdentityInternal:
    """``IdentityInternalV1`` over M1's credentials, directory and permission check."""

    def __init__(
        self,
        *,
        credentials: PostgresCredentials,
        directory: PostgresDirectory,
        authorizer: PostgresAuthorizer,
        bound_targets: Mapping[str, BoundTargetsOf] | None = None,
    ) -> None:
        self._credentials = credentials
        self._directory = directory
        self._authorizer = authorizer
        self._bound_targets = dict(bound_targets or {})

    async def list_members_with_role(self, request: MembersWithRole) -> Members:
        return Members(
            members=await self._directory.list_members_with_role(_calling_context(), request.roles)
        )

    async def authorize(self, request: AuthorizeRequest) -> Authorized:
        """The one permission check, for the forwarded credential: ``auth.forbidden`` or nothing.

        The authorizer's registry must hold the action asked about, so the process builds it with
        every action a module it serves declares (``app.create_internal_app``).

        ``operation_id`` names the operation the caller is serving (oaf-kernel#212); the check
        runs under it, so an approval link, admitted only for ``pending_action.answer`` while
        its operation is served, is not refused for want of one.

        **A secondary read re-asked by another process** (oaf-kernel#241): M9 asks for the bound
        ``workflow.read`` itself before it hands the assistant's run a run's step items, serving
        ``previewExpression``. The targets that read is bound to are the owning module's to
        resolve, and nothing resolved them in this call, so they are resolved here, for the
        calling run, from the same rows the API process reads (``_bound``). The caller sends no
        set and could not widen one.
        """
        ctx = _calling_context()
        if request.operation_id is None:
            await self._authorizer.authorize(ctx, request.action, request.target)
            return Authorized()
        with serving_operation(request.operation_id):
            bound = await self._bound(ctx, request.operation_id)
            if bound is None:
                await self._authorizer.authorize(ctx, request.action, request.target)
            else:
                with serving_bound_targets(*bound):
                    await self._authorizer.authorize(ctx, request.action, request.target)
        return Authorized()

    async def _bound(
        self, ctx: TenantContext, operation_id: str
    ) -> tuple[ReadBinding, frozenset[str]] | None:
        """The binding and target set of ``operation_id``'s secondary reads for a ``run``
        credential, when this listener was given that binding's resolver; ``None`` otherwise,
        which leaves no set in scope, so M1 admits no bound read at all."""
        if ctx.credential != "run":
            return None
        entry = self._authorizer.registry.operation_reads(operation_id)
        if entry is None:
            return None
        resolve = self._bound_targets.get(entry.bound_to)
        if resolve is None:
            return None
        return entry.bound_to, await resolve(ctx)

    async def record_run_scope(self, request: RecordRunScope) -> RunScopeRecorded:
        """``trigger_id`` is passed through unchanged: M1 requires it under a webhook firing's
        bound ``job`` (equal to the binding's trigger) and refuses it under any other credential
        (oaf-api#420). Dropping it here would refuse every triggered start."""
        await self._credentials.record_run_scope(
            _calling_context(), request.run_id, request.scope, trigger_id=request.trigger_id
        )
        return RunScopeRecorded()

    async def revoke_run_credential(self, request: RevokeRunCredential) -> RunCredentialRevoked:
        """The forwarded credential, which is the run's own: the definer takes no argument."""
        await self._credentials.revoke_run_credential(_calling_context())
        return RunCredentialRevoked()

    async def issue_broker_token(self, request: IssueBrokerToken) -> BrokerToken:
        return BrokerToken(
            token=await self._credentials.issue_broker_token(_calling_context(), request.run_id)
        )

    async def bind_broker_token(self, request: BindBrokerToken) -> BrokerTokenBound:
        await self._credentials.bind_broker_token(
            _calling_context(), request.run_id, request.binding
        )
        return BrokerTokenBound()

    async def revoke_broker_tokens(self, request: RevokeBrokerTokens) -> BrokerTokensRevoked:
        await self._credentials.revoke_broker_tokens(_calling_context(), request.run_id)
        return BrokerTokensRevoked()

    async def resolve_broker_token(self, request: ResolveBrokerToken) -> BrokerGrant:
        """No credential is forwarded (``kinds=None``): the token's hash is the whole key."""
        return await self._credentials.resolve_broker_token(
            request.token_hash.get_secret_value(), request.source
        )

    async def is_credential_live(self, request: CredentialLiveQuery) -> CredentialLive:
        """Whether the forwarded credential is live.

        A revoked or expired credential is refused by the adapter's admission before this runs
        (``auth.unauthenticated``, 401), so over this listener ``live`` is ``True`` whenever an
        answer comes back at all. A caller asking about a credential that may have ended reads a
        refusal as "not live", which is what the broker does.
        """
        return CredentialLive(live=await self._credentials.is_credential_live(_calling_context()))


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call.

    Every operation but ``resolve_broker_token`` declares credential kinds, so the adapter binds a
    context before the handler runs and this is always set in service. Unset means the module was
    reached outside the listener, where there is no credential to derive a tenant from -- so it
    fails closed rather than acting with no tenant scope at all.
    """
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(
    listener: InternalListener,
    *,
    credentials: PostgresCredentials,
    directory: PostgresDirectory,
    authorizer: PostgresAuthorizer,
    bound_targets: Mapping[str, BoundTargetsOf] | None = None,
) -> None:
    """Serve ``IdentityInternalV1`` on an internal app's listener.

    The module and major come from ``contract_id`` rather than naming ``"m01"`` and ``1`` again, so
    the served path space follows the declaration. ``InternalListener.mount`` binds the idempotency
    schema, so the mutating operations here are deduplicated without this call site asking.
    """
    identity = contract_id(IdentityInternalV1)
    listener.mount(
        identity.module,
        identity.major,
        IdentityInternal(
            credentials=credentials,
            directory=directory,
            authorizer=authorizer,
            bound_targets=bound_targets,
        ),
        IdentityInternalV1,
    )
