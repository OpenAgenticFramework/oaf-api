# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M03 section 3: the six public secret routes (Task 17) with ``rotateTenantKey`` (oaf-api#119),
four operator vault routes (oaf-api#118) and the three operator rotation routes (oaf-api#119), at
the end of this file.

Every route does three things, in this order, before it touches a row:

1. takes the caller's context from ``current_context`` — the tenant is the credential's, never a
   value from the path, the query or the body (request bodies refuse unknown fields, so a
   ``tenant_id`` in one is a ``request.validation`` error, not an ignored hint);
2. refuses a credential kind the operation does not admit (``auth.credential_kind_not_accepted``;
   ADR 0020 point 2);
3. asks M01's ``authorize`` for the action section 3 maps the operation to. The actions are the
   kernel contract's ``ACTIONS``; the app registers them with M01 (``ACTIONS`` below is that tuple).

No route returns a value: every response is ``SecretMeta`` or 204. Values arrive as ``SecretStr``
and go only to the vault, which remembers them in the log masking filter.
"""

from datetime import datetime
from typing import Annotated, Literal, Protocol

from fastapi import APIRouter, Depends, Form, Query, Response, UploadFile
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import Authorizer
from oaf_kernel.contracts.m03_vault import (
    ACTIONS,
    MasterKeyInfo,
    MintedCredential,
    RotationProgress,
    SecretKind,
    SecretMeta,
    SecretValue,
    VaultHealth,
)
from oaf_kernel.pagination import Page, PageParams, page_params
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from oaf_api.m03_vault.errors import vault_error
from oaf_api.m03_vault.lifecycle import MAX_SEALED_BYTES
from oaf_api.m03_vault.vault import BROKER_KINDS, SECRETS_KINDS

__all__ = [
    "ACTIONS",
    "OperatorGate",
    "OperatorRotations",
    "OperatorVault",
    "SecretRoutesVault",
    "VaultStatus",
    "operator_vault_router",
    "run_credentials_router",
    "secrets_router",
]

Action = Literal["secret.read", "secret.create", "secret.update", "secret.delete"]

# Section 3's operation → action table. Checked against the contract's ACTIONS at import, so a
# renamed or dropped action fails loudly here rather than at the first request.
OPERATION_ACTIONS: dict[str, Action] = {
    "listSecrets": "secret.read",
    "getSecret": "secret.read",
    "createSecret": "secret.create",
    "updateSecret": "secret.update",
    "replaceSecretValue": "secret.update",
    "deleteSecret": "secret.delete",
}
_DECLARED = {spec.name for spec in ACTIONS}
#: ``rotateTenantKey``: its own action, and a **session** only (section 3's credential column), not
#: the API key the secret routes also admit -- rotating every key of a workspace is a person's act.
ROTATE_ACTION = "vault.rotate"
ROTATE_KINDS = frozenset({"session"})
_ROUTE_ACTIONS = set(OPERATION_ACTIONS.values()) | {ROTATE_ACTION}
if not _ROUTE_ACTIONS <= _DECLARED:  # pragma: no cover - import-time guard
    raise RuntimeError("an M03 route names an action the kernel contract does not declare")


class SecretRoutesVault(Protocol):
    """What the routes need from the vault: ``Secrets``, with section 3's ``kind`` filter."""

    async def create_secret(
        self, ctx: TenantContext, name: str, value: SecretValue, description: str | None = None
    ) -> SecretMeta: ...

    async def replace_secret_value(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta: ...

    async def update_secret_meta(
        self,
        ctx: TenantContext,
        secret_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> SecretMeta: ...

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None: ...

    async def get_secret_meta(self, ctx: TenantContext, secret_id: str) -> SecretMeta: ...

    async def list_secrets(
        self, ctx: TenantContext, params: PageParams, *, kind: SecretKind | None = None
    ) -> Page[SecretMeta]: ...

    async def rotate_tenant_key(self, ctx: TenantContext) -> RotationProgress: ...


class SecretCreate(BaseModel):
    """``createSecret``'s body. ``fields`` is write-only: it is never echoed or logged."""

    model_config = ConfigDict(extra="forbid")

    name: str
    kind: SecretKind
    fields: dict[str, SecretStr]
    description: str | None = None


class SecretUpdate(BaseModel):
    """``updateSecret``'s body: metadata only."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    description: str | None = None


class SecretValueReplace(BaseModel):
    """``replaceSecretValue``'s body. The kind stays the secret's own."""

    model_config = ConfigDict(extra="forbid")

    fields: dict[str, SecretStr]


Ctx = Annotated[TenantContext, Depends(current_context)]


def secrets_router(vault: SecretRoutesVault, authorizer: Authorizer) -> APIRouter:
    """The section 3 secret routes, for the gateway to mount under ``/v1``."""
    router = APIRouter(tags=["secrets"])

    async def admit(ctx: TenantContext, operation: str) -> None:
        if ctx.credential not in SECRETS_KINDS:
            raise vault_error("auth.credential_kind_not_accepted")
        await authorizer.authorize(ctx, OPERATION_ACTIONS[operation])

    @router.get("/secrets", operation_id="listSecrets", response_model=Page[SecretMeta])
    async def list_secrets(
        ctx: Ctx,
        params: Annotated[PageParams, Depends(page_params)],
        kind: Annotated[SecretKind | None, Query()] = None,
    ) -> Page[SecretMeta]:
        await admit(ctx, "listSecrets")
        return await vault.list_secrets(ctx, params, kind=kind)

    # Section 3 names the response `SecretMeta` with no status, where other contracts write
    # `201 …` explicitly; so 200.
    @router.post("/secrets", operation_id="createSecret", response_model=SecretMeta)
    async def create_secret(ctx: Ctx, body: SecretCreate) -> SecretMeta:
        await admit(ctx, "createSecret")
        value = SecretValue(kind=body.kind, fields=body.fields)
        return await vault.create_secret(ctx, body.name, value, body.description)

    @router.get("/secrets/{secret_id}", operation_id="getSecret", response_model=SecretMeta)
    async def get_secret(ctx: Ctx, secret_id: str) -> SecretMeta:
        await admit(ctx, "getSecret")
        return await vault.get_secret_meta(ctx, secret_id)

    @router.patch("/secrets/{secret_id}", operation_id="updateSecret", response_model=SecretMeta)
    async def update_secret(ctx: Ctx, secret_id: str, body: SecretUpdate) -> SecretMeta:
        await admit(ctx, "updateSecret")
        return await vault.update_secret_meta(
            ctx, secret_id, name=body.name, description=body.description
        )

    @router.put(
        "/secrets/{secret_id}/value",
        operation_id="replaceSecretValue",
        response_model=SecretMeta,
    )
    async def replace_secret_value(
        ctx: Ctx, secret_id: str, body: SecretValueReplace
    ) -> SecretMeta:
        await admit(ctx, "replaceSecretValue")
        # The value keeps the secret's kind; a missing or other tenant's secret is not_found here.
        current = await vault.get_secret_meta(ctx, secret_id)
        value = SecretValue(kind=current.kind, fields=body.fields)
        return await vault.replace_secret_value(ctx, secret_id, value)

    @router.delete(
        "/secrets/{secret_id}",
        operation_id="deleteSecret",
        status_code=204,
        response_class=Response,
    )
    async def delete_secret(ctx: Ctx, secret_id: str) -> Response:
        await admit(ctx, "deleteSecret")
        await vault.delete_secret(ctx, secret_id)
        return Response(status_code=204)

    # No body: the tenant is the credential's and the new key is made by the vault. The answer
    # comes once every secret is re-encrypted and the old version deleted (or a row is reported
    # damaged), which is what ``rotate_tenant_key`` returns.
    @router.post(
        "/vault/key-rotations", operation_id="rotateTenantKey", response_model=RotationProgress
    )
    async def rotate_tenant_key(ctx: Ctx) -> RotationProgress:
        if ctx.credential not in ROTATE_KINDS:
            raise vault_error("auth.credential_kind_not_accepted")
        await authorizer.authorize(ctx, ROTATE_ACTION)
        return await vault.rotate_tenant_key(ctx)

    return router


# --- mintRunCredential (M03 section 3; oaf-api#40) ------------------------------------------------


class RunCredentialsVault(Protocol):
    """What ``mintRunCredential`` needs from the vault: way 2's mint, nothing else."""

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential: ...


class RunCredentialRequest(BaseModel):
    """``mintRunCredential``'s body: the connection, and nothing that could name a run or a
    tenant -- both are the credential's."""

    model_config = ConfigDict(extra="forbid")

    connection_id: str = Field(min_length=1, max_length=200)


class RunCredential(BaseModel):
    """``{value, expires_at}``: the short-lived token, returned to the run once (section 3: "a
    short-lived token to a run, not a stored secret"). ``expires_at`` is at most an hour out."""

    value: str
    expires_at: datetime


def run_credentials_router(vault: RunCredentialsVault) -> APIRouter:
    """``POST /v1/run-credentials``. Admitted by the ``run`` credential's own scope and no action
    (section 3: "admitted by its run credential's scope, not by an action"): any other kind is
    ``auth.credential_kind_not_accepted`` before the vault is asked, and the vault checks the
    connection is bound to that run."""
    router = APIRouter(tags=["secrets"])

    @router.post(
        "/run-credentials",
        operation_id="mintRunCredential",
        response_model=RunCredential,
    )
    async def mint_run_credential(ctx: Ctx, body: RunCredentialRequest) -> RunCredential:
        if ctx.credential not in BROKER_KINDS:
            raise vault_error("auth.credential_kind_not_accepted")
        minted = await vault.mint_for_run(ctx, body.connection_id)
        return RunCredential(value=minted.value.get_secret_value(), expires_at=minted.expires_at)

    return router


# --- the operator's vault routes (M03 section 3; oaf-api#118) ------------------------------------


class OperatorGate(Protocol):
    """``M01.require_operator``: an operator's session with a recent second factor, or 403
    ``auth.operator_required``."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class OperatorVault(Protocol):
    """What the operator routes need from ``MasterKeys``."""

    async def vault_health(self) -> VaultHealth: ...

    async def master_key_infos(self, ctx: TenantContext) -> list[MasterKeyInfo]: ...

    async def export_sealed_backup(
        self, ctx: TenantContext, key_id: str, passphrase: SecretStr
    ) -> bytes: ...

    async def confirm_backup(
        self, ctx: TenantContext, sealed: bytes, passphrase: SecretStr
    ) -> MasterKeyInfo: ...

    async def destroy_retired_master_key(
        self, ctx: TenantContext, key_id: str
    ) -> MasterKeyInfo: ...


class OperatorRotations(Protocol):
    """What the rotation routes need from ``rotation.Rotations``."""

    async def begin_master_rotation(self, ctx: TenantContext) -> RotationProgress: ...

    async def rotate_installation_key(self, ctx: TenantContext | None) -> RotationProgress: ...

    async def rotation_progress(
        self,
        ctx: TenantContext | None = None,
        *,
        kind: Literal["master", "installation"] | None = None,
    ) -> RotationProgress | None: ...


class VaultStatus(BaseModel):
    """``getVaultStatus``: section 3's ``VaultHealth`` + ``MasterKeyInfo[]``, as two fields."""

    health: VaultHealth
    master_keys: list[MasterKeyInfo]


class SealedBackupRequest(BaseModel):
    """``downloadSealedMasterKeyBackup``'s body. The passphrase is never echoed or logged."""

    model_config = ConfigDict(extra="forbid")

    passphrase: SecretStr


class BackupConfirmation(BaseModel):
    """``confirmMasterKeyBackup``'s multipart body: the sealed file and its passphrase."""

    model_config = ConfigDict(extra="forbid")

    sealed: UploadFile
    passphrase: SecretStr


def operator_vault_router(
    vault: OperatorVault, operators: OperatorGate, rotations: OperatorRotations
) -> APIRouter:
    """The operator's vault routes: status, the sealed backup, its confirmation, a retired key's
    destruction, and the master- and installation-key rotations. Each handler asks
    ``require_operator`` (with a recent second factor) before it calls the vault, and the vault's
    definers check the operator again inside the database. The request body is parsed by the
    framework before the handler runs; its size is the gateway's to bound, and the handler reads
    at most ``MAX_SEALED_BYTES + 1`` of the upload."""
    router = APIRouter(tags=["vault"])

    @router.get("/operator/vault", operation_id="getVaultStatus", response_model=VaultStatus)
    async def get_vault_status(ctx: Ctx) -> VaultStatus:
        await operators.require_operator(ctx, recent_second_factor=True)
        return VaultStatus(
            health=await vault.vault_health(), master_keys=await vault.master_key_infos(ctx)
        )

    @router.post(
        "/operator/vault/master-keys/{key_id}/sealed-backup",
        operation_id="downloadSealedMasterKeyBackup",
        response_class=Response,
        responses={200: {"content": {"application/octet-stream": {}}}},
    )
    async def download_sealed_backup(ctx: Ctx, key_id: str, body: SealedBackupRequest) -> Response:
        await operators.require_operator(ctx, recent_second_factor=True)
        sealed = await vault.export_sealed_backup(ctx, key_id, body.passphrase)
        return Response(
            sealed,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{key_id}.sealed"'},
        )

    @router.post(
        "/operator/vault/backup-confirmation",
        operation_id="confirmMasterKeyBackup",
        response_model=MasterKeyInfo,
    )
    async def confirm_master_key_backup(
        ctx: Ctx, form: Annotated[BackupConfirmation, Form()]
    ) -> MasterKeyInfo:
        await operators.require_operator(ctx, recent_second_factor=True)
        upload = await form.sealed.read(MAX_SEALED_BYTES + 1)
        return await vault.confirm_backup(ctx, upload, form.passphrase)

    # No body: which key is in the path, and the only condition is ADR 0016 point 3a, which the
    # operator cannot waive. A refusal carries the failing parts in the error's details.
    @router.post(
        "/operator/vault/master-keys/{key_id}/destruction",
        operation_id="destroyRetiredMasterKey",
        response_model=MasterKeyInfo,
    )
    async def destroy_retired_master_key(ctx: Ctx, key_id: str) -> MasterKeyInfo:
        await operators.require_operator(ctx, recent_second_factor=True)
        return await vault.destroy_retired_master_key(ctx, key_id)

    # The rotations (oaf-api#119). No body on either POST: what is rotated is in the path, and the
    # new key is made by the vault, never supplied. The master rotation answers once the new key
    # is active; its re-wrap pass runs on in the background, and ``getMasterKeyRotation`` reports
    # it. The installation rotation re-encrypts before it answers: installation secrets are few.
    @router.post(
        "/operator/vault/master-key-rotations",
        operation_id="startMasterKeyRotation",
        response_model=RotationProgress,
    )
    async def start_master_key_rotation(ctx: Ctx) -> RotationProgress:
        await operators.require_operator(ctx, recent_second_factor=True)
        return await rotations.begin_master_rotation(ctx)

    @router.post(
        "/operator/vault/installation-key-rotations",
        operation_id="rotateInstallationKey",
        response_model=RotationProgress,
    )
    async def rotate_installation_key(ctx: Ctx) -> RotationProgress:
        await operators.require_operator(ctx, recent_second_factor=True)
        return await rotations.rotate_installation_key(ctx)

    @router.get(
        "/operator/vault/master-key-rotations/current",
        operation_id="getMasterKeyRotation",
        response_model=RotationProgress | None,
    )
    async def get_master_key_rotation(ctx: Ctx) -> RotationProgress | None:
        await operators.require_operator(ctx, recent_second_factor=True)
        return await rotations.rotation_progress(ctx, kind="master")

    return router
