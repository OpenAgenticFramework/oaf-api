# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's internal listener: the six operations ``oaf-auth`` reaches the vault through, the
broker's three, the orchestrator's run-end revocation, and ``oaf-triggers``' four: its webhook
signing secrets and their signature check (oaf-api#429, ruling R24).

``/internal/m03/v1/...`` (ADR 0020 point 1; rulings R4, R23, T11-T13). ``oaf-auth`` holds no
database grant on any M3 function (T11) and M3's code runs only in this process (R23), so these six
operations are the whole of its access to the vault: a signed-up tenant's first key, the sign-in
provider secret, the sealed TOTP seed, and M1's report of the seeds it still holds per
installation-key version (M03 OQ 7: ``installation_scan_version`` and ``report_sealed_values``,
oaf-kernel#142, oaf-api#360).

The broker's two, ``credential_for_broker_provider`` (ruling R22; the thin slice,
OpenAgenticFramework#246) and ``credential_for_broker`` (S10-3; slice 2, oaf-api#308), are
``oaf-runner``'s broker's, under the run's own credential. They are the two operations here that
take a credential and so a tenant, derived from that credential; the vault binds M1's run-scope
read, M4's secret-handle read and M5's connection read for them (``use_run_credentials``), which
``app.create_internal_app`` does once it has built M4's and M5's services. The broker phase 2
(oaf-runner#4, oaf-kernel#150) adds ``injection_for_run`` (way 3, caller ``runner``) and
``revoke_minted_for_run`` (caller ``orchestrator``, at run end), both under the run's own
credential, both one call into the vault methods oaf-api#382 built. The runner's box start
(oaf-kernel#185) adds ``mint_for_run`` (way 2) and ``revoke_minted``, the same shape over the
vault methods oaf-api#40 built.

Implemented against the kernel's **declared** ``VaultInternalV1`` — the Protocol object itself, so
``InternalListener.mount`` resolves each operation's request model, response model, caller set,
``mutating`` flag and ``returns_secret`` from the declaration. Nothing here restates any of
them, and ``mount`` below takes the module and major from ``contract_id`` rather than naming
``"m03"`` and
``1`` a second time, so the **served path space** follows the declaration. That is the only drift it
closes: an operation added to the contract would still be missing from the class below, which is why
``tests/m03/test_internal.py`` walks ``declared_operations`` rather than listing paths. There is
deliberately no probe or local Protocol in this repository: a test-local copy of a contract's shape
is what hid the missing M03 declaration for two tickets (oaf-api#103).

**Three refusals belong to the declaration, so they are not written here.**

* The caller set is ``frozenset({"auth"})`` (``{"runner"}`` for the broker's three,
  ``{"orchestrator"}`` for ``revoke_minted_for_run``) — the bare service identity of ADR 0020
  point 3, which is what ``oaf.service_identities.service`` stores. The adapter checks it before
  a handler runs and refuses a foreign identity with ``auth.forbidden``.
* ``oaf-auth``'s six operations declare ``kinds=None``, so they are installation-scope: a call
  that forwards a credential is refused with ``auth.credential_kind_not_accepted`` and a handler
  runs on a ``no_tenant_transaction``. None of the six takes or derives a tenant.
* ``purpose`` is ``Literal["totp_seed"]`` on both sealing operations, so a call naming any other
  purpose is a 422 from the adapter's own validation. ``email_link`` is M13's and stays in process.

**One restriction the declaration cannot carry, and so the only authority check in this file.**
``read_installation_secret`` answers only for a secret whose **stored** purpose is
``sign_in_provider``. That is a property of the stored row rather than an argument, so no type can
state it; it is enforced by giving the vault's own reader an ``only_purpose``, which raises
``vault.service_not_allowed`` when the row's purpose differs. The value is never widened to any
other purpose and the caller cannot name one.

**The TOTP seed and the sealed blob travel base64; a secret value does not.** The distinction is
the point, so it is stated precisely. The adapter reveals a secret to its raw value before
serialising, so a field holding **bytes** would be encoded as UTF-8, and a seed or a sealed blob is
arbitrary bytes: one that happens to decode crosses unharmed and one that does not raises inside
serialisation (``oaf-kernel#63``). So those two carry base64 — a ``SecretStr`` of base64 text and a
``Base64Bytes`` blob — and the conversions live here and nowhere else. ``read_installation_secret``
returns the declared ``SecretValue`` unchanged: its ``fields`` are ``dict[str, SecretStr]``, already
text, so there is nothing to encode — and encoding them would still satisfy the field's type while
changing the value ``oaf-auth`` consumes, which is the worse failure of the two.

**Mounted by the internal listener process** (oaf-api#281), ``app.create_internal_app``, over the
vault that process builds from the same settings as the API process: the master-key volume, M3's
service login and ``oaf_notify``'s. That process is a second one over the same key volume, and the
first master key is made in the API process (``createFirstAdmin``), so each of the three
installation-value operations (seal, open, read an installation secret) first asks the vault to
re-run its boot check while it has never seen an active key
(``PostgresVault.recheck_while_keyless``); a key found **missing** is never reopened this way. The
broker's two reads do the same, for the same first-boot reason.
``create_tenant_key_for_signup`` does not: it goes to ``SignupKeys``, which does not depend on the
vault's boot state.

**Without a vault the contract is still mounted,** by ``VaultInternalUnavailable``, which answers
every operation ``vault.unavailable`` -- a code every operation but ``revoke_minted_for_run``
declares (that one says so where it raises it). It accepts nothing: an
unconfigured process tells its caller the truth in the contract's own terms, where an unmounted
path would answer a 404 that reads like a wrong address. The process logs which setting is missing.
"""

import base64
import binascii
from typing import Literal

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import (
    BrokerCredential,
    BrokerProviderCredential,
    CreateWebhookSecret,
    DeleteWebhookSecret,
    InjectionForRun,
    InstallationScanVersion,
    InstallationScanVersionQuery,
    MintedRevoked,
    MintForRun,
    OpenedInstallationValue,
    OpenInstallationValue,
    ReadInstallationSecret,
    ReplaceWebhookSecret,
    ReportSealedValues,
    RevokeMinted,
    RevokeMintedForRun,
    RunMintedCredential,
    SealedInstallationValue,
    SealedValuesReported,
    SealInstallationValue,
    SecretMeta,
    SecretValue,
    SignupTenantKey,
    SignupTenantKeyOutcome,
    UseSecret,
    VaultInternalV1,
    VerifyWebhookSignature,
    WebhookSecretDeleted,
    WebhookSignatureVerdict,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.internal import current_service
from oaf_kernel.internal.contract import contract_id
from pydantic import SecretBytes, SecretStr

from oaf_api.internal_app import InternalListener
from oaf_api.m03_vault.errors import vault_error
from oaf_api.m03_vault.key_worker import SignupKeys
from oaf_api.m03_vault.vault import PostgresVault

__all__ = ["M1_OWNER", "SIGN_IN_PURPOSE", "VaultInternal", "VaultInternalUnavailable", "mount"]

# The stored purpose this listener will read, and the only one. Not a parameter: widening it is a
# contract change, not a configuration choice.
SIGN_IN_PURPOSE = "sign_in_provider"
# The one owner this listener reports for (M03 OQ 7, section 2 operations table: ``oaf-auth``,
# owner ``m01`` only). M13 reports in process.
M1_OWNER: Literal["m01"] = "m01"


def _calling_service() -> str:
    """The identity the adapter verified for this call, for the audit record.

    Taken from the call rather than assumed, so the audited service is the one the database
    vouched for. The adapter sets it before any handler runs; unset means this module was reached
    outside the listener, which would record a wrong actor against a secret read, so it fails
    closed instead.
    """
    service = current_service.get()
    if service is None:  # pragma: no cover - the adapter always sets this before a handler runs
        raise vault_error("platform.internal")
    return service


def _calling_context() -> TenantContext:
    """The run credential's context the adapter resolved for ``credential_for_broker_provider``.

    That operation declares ``kinds={"run"}``, so the adapter binds a context before the handler
    runs. Unset means this module was reached outside the listener, with no credential to scope a
    secret read to, so it fails closed.
    """
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise vault_error("platform.internal")
    return ctx


def _raw(value: SecretStr) -> bytes:
    """The raw bytes behind a base64 ``SecretStr`` on the wire.

    A malformed body is ``vault.sealed_value_invalid`` — a declared error of both sealing
    operations — rather than an unhandled ``binascii`` error turning into a 500.
    """
    try:
        return base64.b64decode(value.get_secret_value(), validate=True)
    except (binascii.Error, ValueError):
        raise vault_error("vault.sealed_value_invalid") from None


def _base64(raw: bytes) -> SecretStr:
    return SecretStr(base64.b64encode(raw).decode("ascii"))


class VaultInternal:
    """``VaultInternalV1`` over the vault and the sign-up key worker this process already holds.

    A thin wrapper by intent: every operation is one call into ``PostgresVault`` or ``SignupKeys``,
    with the base64 conversions and the stored-purpose restriction above. Nothing here opens a
    transaction: the adapter opens one around each handler for deduplication, and the vault's own
    methods open their own ``maintenance_transaction`` for the rows they read and write. So a
    handler holds two, which is the existing in-process shape and not something this module adds.
    """

    def __init__(self, *, vault: PostgresVault, signup: SignupKeys) -> None:
        self._vault = vault
        self._signup = signup

    async def create_tenant_key_for_signup(
        self, request: SignupTenantKey
    ) -> SignupTenantKeyOutcome:
        """T11-T13: the signed-up tenant's first key, keyed on its ``create`` lifecycle row.

        The row is the authority, not the caller and not an argument naming a tenant. Single use
        per row, so the durable key worker getting there first answers ``already_created`` rather
        than an error (T16) — this is the fast path beside that worker, never instead of it.
        """
        outcome = await self._signup.create_tenant_key_for_signup(request.lifecycle_id)
        return SignupTenantKeyOutcome(outcome=outcome)

    async def read_installation_secret(self, request: ReadInstallationSecret) -> SecretValue:
        """R4, R23: the sign-in provider secret, and nothing else stored beside it.

        ``only_purpose`` is what makes a secret of any other purpose a ``vault.service_not_allowed``
        rather than a value this listener hands out; the purpose is read from the stored row.
        """
        await self._vault.recheck_while_keyless()
        return await self._vault._read_installation(
            _calling_service(), request.secret_id, SIGN_IN_PURPOSE
        )

    async def seal_installation_value(
        self, request: SealInstallationValue
    ) -> SealedInstallationValue:
        """Seal a TOTP seed under the current installation key; the blob names its key version."""
        await self._vault.recheck_while_keyless()
        sealed = await self._vault.seal_installation_value(
            request.purpose, request.context, SecretBytes(_raw(request.value))
        )
        # ``Base64Bytes`` validates its input BY DECODING it, so handing it the raw blob is wrong
        # in two different ways depending on the bytes: usually a validation error, but a blob that
        # happens to be valid base64 (``b"YWJj"`` -> ``b"abc"``) decodes to something else and is
        # carried silently. It is handed the encoded form, stores the raw bytes, and its serialiser
        # encodes once for the wire.
        return SealedInstallationValue(sealed=base64.b64encode(sealed))

    async def open_installation_value(
        self, request: OpenInstallationValue
    ) -> OpenedInstallationValue:
        """Open a sealed seed. A blob moved to another context does not open: the context is part of
        the AAD, so this is the vault's own refusal and not a comparison made here."""
        await self._vault.recheck_while_keyless()
        opened = await self._vault.open_installation_value(
            request.purpose, request.context, bytes(request.sealed)
        )
        return OpenedInstallationValue(value=_base64(opened.get_secret_value()))

    async def installation_scan_version(
        self, request: InstallationScanVersionQuery
    ) -> InstallationScanVersion:
        """M03 OQ 7 (oaf-api#360): the active installation-key version, which M1's report job reads
        **before** it counts and its enrolment barrier compares a fresh seal against. A number from
        ``vault_state``, never a key, so there is no boot re-check: nothing here needs the key."""
        return InstallationScanVersion(version=await self._vault.installation_scan_version())

    async def report_sealed_values(self, request: ReportSealedValues) -> SealedValuesReported:
        """M03 OQ 7 (oaf-api#360): M1's report of the TOTP seeds it still holds per version.

        The owner is ``"m01"`` **here**, never read from the request: the declaration admits only
        ``auth`` and its request model has no owner field, and this literal is the third half of
        that, so no call over this listener can write or clear M13's report. Every argument check
        and A123's own are the vault's (``PostgresVault.report_sealed_values``).
        """
        await self._vault.report_sealed_values(
            M1_OWNER, request.as_counts(), scanned_version=request.scanned_version
        )
        return SealedValuesReported()

    async def credential_for_broker_provider(
        self, request: BrokerProviderCredential
    ) -> SecretValue:
        """Ruling R22: a provider's key for the broker, under the run's own forwarded credential.

        Every refusal is the vault's own (``PostgresVault.credential_for_broker_provider``): a run
        credential only, its own run only, a provider in that run's recorded scope only. The vault
        re-runs its boot check first while it has never seen a key, as the three installation-value
        operations do: on a first boot this process starts before ``createFirstAdmin`` makes the
        master key, and without it every broker request would answer ``vault.unavailable`` until a
        restart.
        """
        await self._vault.recheck_while_keyless()
        return await self._vault.credential_for_broker_provider(
            _calling_context(), request.run_id, request.provider_id
        )

    async def credential_for_broker(self, request: BrokerCredential) -> SecretValue:
        """Way 1 (6.3; S10-3): a connection's secret for the broker, under the run's own forwarded
        credential.

        Every refusal is the vault's own (``PostgresVault.credential_for_broker``): a run
        credential only, a live one only (a run that has ended has had its credential revoked),
        a connection in that run's recorded ``bound_connection_ids`` only, and one M5 finds behind
        the tenant wall. The caller set ``{"runner"}`` is the declaration's and the adapter refuses
        any other service with ``auth.forbidden`` before this runs. The boot re-check is the same
        first-boot reason as ``credential_for_broker_provider``'s.
        """
        await self._vault.recheck_while_keyless()
        if request.mcp_server_id is not None:
            # oaf-kernel#192, route kind ``mcp``: the pinned server's connection, which M3 finds.
            return await self._vault.credential_for_broker_mcp(
                _calling_context(), request.mcp_server_id
            )
        assert request.connection_id is not None  # the request names exactly one
        return await self._vault.credential_for_broker(_calling_context(), request.connection_id)

    async def injection_for_run(self, request: InjectionForRun) -> SecretValue:
        """Way 3 (6.3; ADR 0017; oaf-runner#4): a connection's secret for M10 to write to the
        box's tmpfs, under the run's own forwarded credential.

        Every refusal is the vault's own (``PostgresVault.injection_for_run``): a run credential
        only; ``vault.no_injection_on_remote_runner`` before anything is read; a connection in the
        run's recorded ``bound_connection_ids`` only (``vault.not_bound_to_run``); and one a tenant
        admin marked "enters the box" only (``vault.not_injectable``). The run is the forwarded
        credential's subject, never a field of the request. ``on_remote_runner`` is declared
        strict, so a missing or non-boolean flag is a 422 from the adapter and never reaches here.
        """
        await self._vault.recheck_while_keyless()
        return await self._vault.injection_for_run(
            _calling_context(), request.connection_id, on_remote_runner=request.on_remote_runner
        )

    async def revoke_minted_for_run(self, request: RevokeMintedForRun) -> MintedRevoked:
        """At run end (M9, after ``M10.stop_box``): revoke what was minted for the run.

        ``auth.forbidden`` for a ``run_id`` other than the forwarded run credential's own, which
        is the vault's check (``PostgresVault.revoke_minted_for_run``). Phase 2 mints nothing, so
        the call is recorded and revokes nothing; a retry with the same idempotency key is the
        adapter's stored answer and records nothing more. No key is needed for that, so there is
        no boot re-check.
        """
        await self._vault.revoke_minted_for_run(_calling_context(), request.run_id)
        return MintedRevoked()

    # --- the runner's box start: mint and revoke (oaf-kernel#185) ----------------------------
    #
    # Caller ``{"runner"}`` and kind ``{"run"}`` are the declaration's: the adapter refuses another
    # service with ``auth.forbidden`` and any other credential kind with
    # ``auth.credential_kind_not_accepted`` before these run. The run is the forwarded
    # credential's subject, never a request field, and every refusal is the vault's own.

    async def mint_for_run(self, request: MintForRun) -> RunMintedCredential:
        """Way 2 (6.3): a token for a connection bound to the caller's own run, with its ``mnt_``
        record id so a failed start can revoke exactly it.

        ``returns_secret`` in the declaration: the adapter neither masks the answer nor keeps an
        idempotency row of it, and the vault remembers the token in the process's log masking as
        it mints it. OAuth connections are ``vault.mint_not_supported`` in phase 3 (oaf-api#40),
        decided by the vault before any secret is read. A mint the vault answered without a
        record id could never be revoked by the start that minted it, so it is refused here rather
        than handed out (glue#344 follow-up 2); the vault always records one, so this is a
        defect's answer, not a path.
        """
        await self._vault.recheck_while_keyless()
        minted = await self._vault.mint_for_run(_calling_context(), request.connection_id)
        if minted.id is None:  # pragma: no cover - ``_store_minted`` always names its record
            raise vault_error("platform.internal")
        return RunMintedCredential(value=minted.value, expires_at=minted.expires_at, id=minted.id)

    async def revoke_minted(self, request: RevokeMinted) -> MintedRevoked:
        """oaf-kernel#168 over the listener: exactly these records of the caller's own run, all or
        nothing. Another run's or tenant's record, or one that does not exist, is
        ``auth.forbidden`` and nothing is revoked (``PostgresVault.revoke_minted``); the one answer
        for all three, so a refusal says nothing about whether a record exists. Mutating, so the
        adapter deduplicates it under the caller's idempotency key. No key is read, so there is no
        boot re-check."""
        await self._vault.revoke_minted(_calling_context(), request.minted_ids)
        return MintedRevoked()

    # --- oaf-triggers' four (oaf-api#429, ruling R24) ----------------------------------------
    #
    # The caller set ``{"triggers"}`` and the kinds are the declaration's: the adapter refuses
    # another service with ``auth.forbidden`` and any credential but ``session``/``api_key`` with
    # ``auth.credential_kind_not_accepted`` (the vault refuses those kinds again). The purpose is
    # the vault method's own. Create and replace carry the value in, and nothing carries it out.

    async def create_webhook_secret(self, request: CreateWebhookSecret) -> SecretMeta:
        """M11's signing secret, bound to its endpoint row, in the forwarded credential's
        tenant; metadata back, never the value."""
        await self._vault.recheck_while_keyless()
        return await self._vault.create_webhook_secret(
            _calling_context(),
            request.endpoint_id,
            request.name,
            request.value,
            request.description,
        )

    async def replace_webhook_secret(self, request: ReplaceWebhookSecret) -> SecretMeta:
        await self._vault.recheck_while_keyless()
        return await self._vault.replace_webhook_secret(
            _calling_context(), request.endpoint_id, request.secret_id, request.value
        )

    async def delete_webhook_secret(self, request: DeleteWebhookSecret) -> WebhookSecretDeleted:
        await self._vault.recheck_while_keyless()
        await self._vault.delete_webhook_secret(
            _calling_context(), request.endpoint_id, request.secret_id
        )
        return WebhookSecretDeleted()

    async def use_secret(self, request: UseSecret) -> SecretValue:
        """oaf-kernel#224's watcher-poll read (caller ``triggers``, a poll's bound ``job``). Not
        built in oaf-api yet: the binding read it needs (``oaf.current_job_binding()`` for a
        watcher poll, and M5's handle for that connection) belongs to the watcher-poll ticket.
        Until then every call is ``auth.forbidden``, a code the declaration lists, so a poll
        reads no secret rather than the wrong one. Declared by the kernel this repository pins
        (oaf-kernel#233), so it must be mounted for the listener to start."""
        del request
        raise vault_error("auth.forbidden")

    async def verify_webhook_signature(
        self, request: VerifyWebhookSignature
    ) -> WebhookSignatureVerdict:
        """No credential (``kinds=None``): the secret's purpose and ``bound_ref`` are the
        authority (A91). A yes or no only, and the same no for every non-match."""
        await self._vault.recheck_while_keyless()
        valid = await self._vault.verify_webhook_signature(
            request.secret_id,
            request.endpoint_id,
            request.algorithm,
            bytes(request.message),
            bytes(request.signature),
            tenant_id=request.tenant_id,
        )
        return WebhookSignatureVerdict(valid=valid)


class VaultInternalUnavailable:
    """``VaultInternalV1`` in a process with no vault: every operation is ``vault.unavailable``.

    The truth for a process built without the master-key volume or M3's service login (ADR 0016
    point 10: the vault fails closed and never creates a key on its own). Nothing is accepted and
    nothing is written, so a retried call is as harmless as the first.
    """

    async def create_tenant_key_for_signup(
        self, request: SignupTenantKey
    ) -> SignupTenantKeyOutcome:
        raise vault_error("vault.unavailable")

    async def read_installation_secret(self, request: ReadInstallationSecret) -> SecretValue:
        raise vault_error("vault.unavailable")

    async def use_secret(self, request: UseSecret) -> SecretValue:
        raise vault_error("vault.unavailable")

    async def seal_installation_value(
        self, request: SealInstallationValue
    ) -> SealedInstallationValue:
        raise vault_error("vault.unavailable")

    async def open_installation_value(
        self, request: OpenInstallationValue
    ) -> OpenedInstallationValue:
        raise vault_error("vault.unavailable")

    async def installation_scan_version(
        self, request: InstallationScanVersionQuery
    ) -> InstallationScanVersion:
        raise vault_error("vault.unavailable")

    async def report_sealed_values(self, request: ReportSealedValues) -> SealedValuesReported:
        raise vault_error("vault.unavailable")

    async def credential_for_broker_provider(
        self, request: BrokerProviderCredential
    ) -> SecretValue:
        raise vault_error("vault.unavailable")

    async def credential_for_broker(self, request: BrokerCredential) -> SecretValue:
        raise vault_error("vault.unavailable")

    async def injection_for_run(self, request: InjectionForRun) -> SecretValue:
        raise vault_error("vault.unavailable")

    async def revoke_minted_for_run(self, request: RevokeMintedForRun) -> MintedRevoked:
        # Not among this operation's declared errors (only ``auth.forbidden`` is), and still the
        # truth: a process with no vault cannot record the run end. Answering success instead
        # would tell M9 something was revoked by a process that could not have looked.
        raise vault_error("vault.unavailable")

    async def mint_for_run(self, request: MintForRun) -> RunMintedCredential:
        raise vault_error("vault.unavailable")

    async def revoke_minted(self, request: RevokeMinted) -> MintedRevoked:
        # Not among this operation's declared errors (only ``auth.forbidden`` is), and still the
        # truth, for ``revoke_minted_for_run``'s reason: success would claim a revocation nobody
        # could have made.
        raise vault_error("vault.unavailable")

    async def create_webhook_secret(self, request: CreateWebhookSecret) -> SecretMeta:
        raise vault_error("vault.unavailable")

    async def replace_webhook_secret(self, request: ReplaceWebhookSecret) -> SecretMeta:
        raise vault_error("vault.unavailable")

    async def delete_webhook_secret(self, request: DeleteWebhookSecret) -> WebhookSecretDeleted:
        raise vault_error("vault.unavailable")

    async def verify_webhook_signature(
        self, request: VerifyWebhookSignature
    ) -> WebhookSignatureVerdict:
        # Never a ``valid=False``: a check that could not be made is not a failed signature.
        raise vault_error("vault.unavailable")


def mount(
    listener: InternalListener, *, vault: PostgresVault | None, signup: SignupKeys | None
) -> None:
    """Serve ``VaultInternalV1`` on an internal app's listener.

    Over ``vault`` and ``signup`` when the process built them, and ``VaultInternalUnavailable`` when
    it built neither (module docstring). The module and major come from the contract's own
    ``contract_id``, so the mounted path space follows the declaration. ``InternalListener.mount``
    binds the idempotency schema, so the one mutating operation here is deduplicated without this
    call site remembering to ask.
    """
    identity = contract_id(VaultInternalV1)
    impl: object = (
        VaultInternal(vault=vault, signup=signup)
        if vault is not None and signup is not None
        else VaultInternalUnavailable()
    )
    listener.mount(identity.module, identity.major, impl, VaultInternalV1)
