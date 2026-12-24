# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresProviders``: M4's service over its own schema (contract M04 sections 2b and 3).

Every transaction opens through the kernel's ``scoped_transaction(engine, ctx)``, so the tenant
wall is the database's and not a filter in a handler.

**What this module never holds.** A provider key lives in M3 under purpose ``provider_key``, and
this service knows only the id M3 gave it. The plaintext exists in this process for the duration of
one key test, inside the ``OutboundRequest`` that carries it, and is never written to a row, a log,
an audit entry, an event or an error (rules 6). ``provider.key_rejected`` and
``provider.unreachable`` are the only two things a key test ever says about a key.

**The order of a key test, and why it is that order.** ``M10.proxy_fetch`` answers one
``egress.unreachable`` for a refused address and an unreachable target alike (R18), so this process
cannot know whether an address may be reached without asking. A key is therefore never read or
stored before the proxy has vetted the address — see ``egress.py`` for the two requests that makes.
Once vetted, the key goes to M3 **first** and the test reads it back through
``use_secret(..., "key_test")``, which is what puts the read in M3's access log and makes the test
exercise the same path every later test will.

**The one kind no key test is made for.** A Bedrock credential is an access key pair signed per
request (SigV4) and the signer is the broker's (``oaf-runner#6``, phase 3), so there is no
platform-side request this process could make for it: an unsigned one would come back 401 or 403
from a key that is perfectly good, and that reads as ``provider.key_rejected``. So a Bedrock
provider is created, keyed, updated and routed like any other and is simply **never tested**: its
row stays ``untested`` with no ``last_tested_at`` and no ``last_test_error``, it records no usage
and emits no ``provider.key.tested``, and ``testProvider`` and ``refreshProviderModels`` answer
``provider.kind_unsupported`` rather than inventing an outcome. ``createProvider`` and
``replaceProviderKey`` have to return a ``KeyTestResult`` either way, and the one they return
carries that same code: the contract has no shape for "not attempted", and ``ok = true`` with no
models would be a claim about a key nothing has checked.

**What a failed key test does, and does not do** (glue M04 ruling 2, ruled 2026-11-03): a key the
provider *rejected* (401 or 403) stores the provider as ``failing`` and answers 201; a target that
could not be reached at all creates or changes **nothing** and answers 502. On ``updateProvider``
and ``replaceProviderKey`` the new value is tested first, and a rejection leaves the row and the
stored key exactly as they were.
"""

import json
import logging
import re
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import ModuleVault, SecretValue
from oaf_kernel.contracts.m04_providers import (
    MODEL_QUERY_MAX,
    AwsAccessKey,
    KeyTestResult,
    ListedModel,
    ModelDefaults,
    ModelDefaultsUpdate,
    ModelList,
    ModelListEmptyReason,
    ModelListOrder,
    ModelPrice,
    ModelRef,
    Provider,
    ProviderCreate,
    ProviderRoute,
    ProviderStatus,
    ProviderUpdate,
    ProviderWithTest,
    RunSpend,
    SpendLimit,
    SpendLimits,
    UsageAggregate,
    UsageQuery,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.contracts.m05_tools import query_words, search_score
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.providers.types import (
    PROTOCOL_BY_KIND,
    Capability,
    ModelCapabilities,
    ModelInfo,
    ProviderKind,
    ProviderProtocol,
)
from pydantic import BaseModel, SecretStr
from sqlalchemy import TextClause, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m04_providers.catalogue import (
    ASSISTANT_CAPABILITY,
    MODEL_TABLE,
    Listed,
    ModelTable,
    chat_base_url,
    enrich,
    injection,
    is_same_model,
    key_test_supported,
    needs_base_url,
    parse_listing,
    runs_assistant,
)
from oaf_api.m04_providers.egress import KeyTests, KeyTestTarget, key_test_request

__all__ = ["Authorizes", "PostgresProviders", "ProviderAudit", "ProviderUsage"]

logger = logging.getLogger(__name__)

SCHEMA = "m04_providers"
KEY_TEST_REASON = "key_test"
# The statuses a provider's key test can leave it in, and the codes a key test can report.
_REJECTED = "provider.key_rejected"
# An AWS region name and nothing else: ``us-east-1``, ``eu-west-2``, ``us-gov-west-1``,
# ``us-iso-east-1``. The region is interpolated into the broker's host
# (``bedrock-runtime.<region>.amazonaws.com``, ``route_base_url``), so anything looser lets a
# tenant choose the host a signed request goes to: ``x@attacker.example/`` makes the authority
# ``attacker.example`` and ``us-east-1.evil.com`` a subdomain somebody else owns. ``fullmatch``
# and an explicit class (no ``\d``, which matches non-ASCII digits) keep a trailing newline or
# a lookalike character out.
_AWS_REGION = re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]{1,2}")
_UNREACHABLE = "provider.unreachable"
# What a kind M4 cannot test a key for answers, on a test and in a create or replace's ``test``.
KIND_UNSUPPORTED = "provider.kind_unsupported"
# The actions of M04 section 3 (declared in the contract, checked with M01.authorize).
READ = "provider.read"
MANAGE = "provider.manage"

# Credential kinds each operation accepts (M04 section 2b's table; section 3 for the public API).
# One table rather than a check per method: the narrow ones are narrow on purpose and collapsing
# them would quietly widen them.
_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_READ_IN_SERVICE: frozenset[CredentialKind] = frozenset({"session", "api_key", "run", "delegation"})
_WITH_DELEGATION: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})
_RUN_ONLY: frozenset[CredentialKind] = frozenset({"run"})
KINDS: dict[str, frozenset[CredentialKind]] = {
    "get_model": _READ_IN_SERVICE,
    "list_models": _READ_IN_SERVICE,
    "get_defaults": _READ_IN_SERVICE,
    "get_provider": _WITH_DELEGATION,
    # In-process for M6 only (OpenAgenticFramework#573): the ids and names a refused draft model
    # lists, after M6 has authorized the write as ``agent.edit``.
    "provider_names": frozenset({"session", "api_key", "run"}),
    # In-process for the definition export (oaf-api#98), after M6 or M8 has authorized the read
    # of the definition that names the provider: the kind alone, which is what the export writes
    # in place of the id. The tenant wall bounds what it reads.
    "provider_kinds": frozenset({"session", "api_key"}),
    "get_provider_route": _RUN_ONLY,
    "get_prices": _RUN_ONLY,
    "get_provider_secret_handle": _RUN_ONLY,
    "get_run_spend": frozenset({"run", "session", "api_key", "delegation"}),
    "record_usage": _RUN_ONLY,
    "query_usage": _WITH_DELEGATION,
    # And the assistant's on-behalf-of run (OpenAgenticFramework#653); M1 refuses a plain one,
    # since ``provider.read`` has run_scope ``none``.
    "list_providers": frozenset({"session", "api_key", "run"}),
    "create_provider": _PUBLIC,
    "update_provider": _PUBLIC,
    "replace_provider_key": _PUBLIC,
    "test_provider": _PUBLIC,
    "delete_provider": _PUBLIC,
    "list_provider_models": _WITH_DELEGATION,
    "refresh_provider_models": _PUBLIC,
    "get_model_defaults": _WITH_DELEGATION,
    "set_model_defaults": _PUBLIC,
    "get_spend_limits": _PUBLIC,
    "set_spend_limits": _PUBLIC,
}

_PROVIDER_COLUMNS = (
    "id, tenant_id, kind, protocol, name, base_url, region, secret_id, status, "
    "last_tested_at, last_test_error, created_by, created_at, updated_at"
)
_MODEL_COLUMNS = (
    "provider_id, model_name, ordinal, capabilities, context_window, embedding_dimensions, "
    "price_per_input_token, price_per_output_token, price_per_cached_token"
)
#: Postgres' own bound on an offset: a cursor past it was not one this module made.
_MAX_OFFSET = 2**63 - 1
#: The operations whose Kinds column lists ``run (on-behalf-of)`` and the action each checks
#: (OpenAgenticFramework#653): the assistant's run reaches them through its
#: ``allowed_operations``. Declared with the registry in ``app.py``.
OPERATION_ACTIONS: dict[str, str] = {"listModels": READ, "listProviders": READ}


def _lists(alias: str, key: str) -> str:
    """Whether a capability is there: neither absent, ``false``, ``null`` nor an empty list."""
    return (
        f"coalesce({alias}.capabilities -> {key}, 'false'::jsonb) "
        "NOT IN ('false'::jsonb, 'null'::jsonb, '[]'::jsonb)"
    )


_LISTED_COLUMNS = (
    ", ".join(f"m.{c.strip()}" for c in _MODEL_COLUMNS.split(","))
    + ", p.name AS provider_name, p.status AS provider_status, p.kind AS provider_kind"
)
_LISTED_FROM = (
    f"FROM {SCHEMA}.models m "
    f"JOIN {SCHEMA}.providers p ON (p.tenant_id, p.id) = (m.tenant_id, m.provider_id)"
)
#: Section 2b's two orders. ``COLLATE "C"`` makes the last key a total order of the bytes: two
#: names one locale calls equal would otherwise have no order between them, and page badly.
_ORDER_SQL: dict[ModelListOrder, str] = {
    "listed": "provider_id, ordinal",
    "price": "price_per_input_token NULLS LAST, price_per_output_token NULLS LAST, provider_id, "
    'model_name COLLATE "C"',
}


def _list_models_sql(order: ModelListOrder) -> TextClause:
    """``list_models`` in one statement: the reference's own row (``is_reference``, first) and the
    rows that pass every filter, in ``order``."""
    by = _ORDER_SQL[order]
    return text(
        f"WITH reference AS (SELECT {_LISTED_COLUMNS} {_LISTED_FROM} "
        "  WHERE CAST(:compare AS boolean) AND m.provider_id = CAST(:ref_p AS uuid) "
        "  AND m.model_name = CAST(:ref_m AS text)), "
        f"listed AS (SELECT {_LISTED_COLUMNS} {_LISTED_FROM} "
        "  WHERE (CAST(:p AS uuid) IS NULL OR m.provider_id = CAST(:p AS uuid)) "
        "  AND (CAST(:name AS text) IS NULL OR m.model_name = CAST(:name AS text)) "
        f"  AND (CAST(:cap AS text) IS NULL OR {_lists('m', 'CAST(:cap AS text)')}) "
        # ``cheaper_than``: a comparison with a rate that is NULL on either side is not true, so an
        # unpriced row, and every row against an unpriced or unlisted reference, is left out.
        "  AND (NOT CAST(:compare AS boolean) OR ("
        f"    p.status <> 'failing' AND NOT {_lists('m', chr(39) + 'embeddings' + chr(39))} "
        "    AND EXISTS (SELECT 1 FROM reference r "
        "      WHERE m.price_per_input_token <= r.price_per_input_token "
        "      AND m.price_per_output_token <= r.price_per_output_token "
        "      AND (m.price_per_input_token < r.price_per_input_token "
        "        OR m.price_per_output_token < r.price_per_output_token)))) "
        f"  ORDER BY {by} LIMIT CAST(:limit AS bigint) OFFSET CAST(:offset AS bigint)) "
        "SELECT * FROM (SELECT true AS is_reference, * FROM reference "
        "  UNION ALL SELECT false AS is_reference, * FROM listed) found "
        f"ORDER BY is_reference DESC, {by}"
    )


_LIST_MODELS: dict[ModelListOrder, TextClause] = {
    "listed": _list_models_sql("listed"),
    "price": _list_models_sql("price"),
}
_HAS_MODELS = text(
    f"SELECT EXISTS (SELECT 1 FROM {SCHEMA}.providers) AS provider, "
    f"EXISTS (SELECT 1 FROM {SCHEMA}.models m "
    "WHERE CAST(:p AS uuid) IS NULL OR m.provider_id = CAST(:p AS uuid)) AS model"
)
#: The run a ``run`` credential is, as the database derives it (never the caller's actor).
_OWN_SUBJECT = text("SELECT oaf.current_subject()")
_USAGE_COLUMNS = (
    "id, source, call_id, run_id, version_ref, provider_id, requested_model, answered_model, "
    "input_tokens, output_tokens, cached_tokens, estimated_cost, latency_ms, status, "
    "label_step_id, label_agent_version, engine_mismatch, at"
)
# What ``query_usage`` may group on, and the SQL for each. A whitelist, because the grouping goes
# into a statement: ``UsageGroupKey`` is a ``Literal`` in the contract and this is the same set
# written again on the side that builds SQL, so a new key cannot arrive here unreviewed.
_GROUP_SQL: dict[str, str] = {
    "provider": "u.provider_id",
    "model": "coalesce(u.answered_model, u.requested_model)",
    "run": "u.run_id",
    "version": "u.version_ref",
    "day": "to_char(u.at AT TIME ZONE 'UTC', 'YYYY-MM-DD')",
}


class Authorizes(Protocol):
    """The permission check, M1's. Named by module number rather than by its package: the
    database-access lint reads every name in this file and would take the package path for a
    reference to another module's schema (oaf-kernel#56)."""

    async def authorize(self, ctx: TenantContext, action: str) -> None: ...


class ProviderAudit(Protocol):
    """M13's tenant audit stream, the one call this module makes into it."""

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


class ProviderUsage(Protocol):
    """M6's ``count_versions_using_provider``, the one call this module makes into it (phase 3):
    how many published agent versions of ctx's tenant pin one of the provider's models or list
    one in a fallback list. Until M6 builds it (phase 3 Task 3) this is the kernel's shape over a
    stand-in, and a service built without one counts no version."""

    async def count_versions_using_provider(self, ctx: TenantContext, provider_id: str) -> int: ...


@dataclass(frozen=True)
class _Row:
    """One provider row: what the contract returns, plus the M3 secret id it never returns."""

    provider: Provider
    row_id: uuid.UUID
    secret_id: uuid.UUID | None

    @property
    def handle(self) -> str | None:
        return None if self.secret_id is None else from_uuid(self.secret_id, "sec")


@dataclass(frozen=True)
class _Outcome:
    """What one key test learned: the error code it met, or the models it was given."""

    error: str | None
    models: tuple[Listed, ...] = ()


def _changed(sent: ModelRef | None, stored: ModelRef | None) -> ModelRef | None:
    """``sent``, unless it is the value already stored, which is then not judged again."""
    return None if sent == stored else sent


def _embeds(capabilities: ModelCapabilities) -> bool:
    """Whether a catalogue entry can be the embedding default."""
    return capabilities.embeddings


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _names_nothing(value: str, prefix: str, code: str, status: int) -> uuid.UUID:
    """The UUID inside a prefixed id, or ``code`` -- the same answer a missing one gets.

    A malformed id names nothing this tenant has, which is the same fact as an id that names
    nothing, so it is the same answer: ``request.bad_id`` here would tell a caller which of its
    two mistakes it made about a row it may not see either way. The same reading M3 gives a
    malformed secret id.
    """
    try:
        return to_uuid(value, prefix)
    except ApiError:
        raise ApiError(code, status=status) from None


def _provider(row: Any) -> Provider:
    return Provider(
        id=from_uuid(row.id, "prv"),
        kind=row.kind,
        protocol=row.protocol,
        name=row.name,
        base_url=row.base_url,
        region=row.region,
        has_key=row.secret_id is not None,
        status=row.status,
        last_tested_at=row.last_tested_at,
        last_test_error=row.last_test_error,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _row(record: Any) -> _Row:
    return _Row(provider=_provider(record), row_id=record.id, secret_id=record.secret_id)


def _model_info(row: Any) -> ModelInfo:
    return ModelInfo(
        provider_id=from_uuid(row.provider_id, "prv"),
        model_name=row.model_name,
        capabilities=ModelCapabilities(**row.capabilities),
        context_window=row.context_window,
        embedding_dimensions=row.embedding_dimensions,
        price_per_input_token=row.price_per_input_token,
        price_per_output_token=row.price_per_output_token,
        price_per_cached_token=row.price_per_cached_token,
    )


def _listed_model(row: Any) -> ListedModel:
    return ListedModel(
        **dict(_model_info(row)),
        provider_name=row.provider_name,
        provider_status=row.provider_status,
    )


def _empty_because(
    *, has_provider: bool, has_model: bool, reference: ListedModel | None, first_page: bool
) -> ModelListEmptyReason | None:
    """Why a ``cheaper_than`` page has no rows: the first of M04's four reasons that holds. Only
    the first two after a cursor, where an empty page is otherwise the end of the list."""
    if not has_provider:
        return "no_provider"
    if (
        reference is None
        or reference.price_per_input_token is None
        or reference.price_per_output_token is None
    ):
        return "reference_price_unknown"
    if not first_page:
        return None
    return "no_match" if has_model else "no_models"


def _provider_uuid(provider_id: str) -> uuid.UUID:
    return _names_nothing(provider_id, "prv", "provider.not_found", 404)


def _usage(row: Any) -> UsageRecord:
    return UsageRecord(
        id=from_uuid(row.id, "use"),
        source=row.source,
        call_id=row.call_id,
        run_id=None if row.run_id is None else from_uuid(row.run_id, "run"),
        version_ref=row.version_ref,
        provider_id=from_uuid(row.provider_id, "prv"),
        requested_model=row.requested_model,
        answered_model=row.answered_model,
        input_tokens=row.input_tokens,
        output_tokens=row.output_tokens,
        cached_tokens=row.cached_tokens,
        estimated_cost=row.estimated_cost,
        latency_ms=row.latency_ms,
        status=row.status,
        label_step_id=row.label_step_id,
        label_agent_version=row.label_agent_version,
        engine_mismatch=row.engine_mismatch,
        at=row.at,
    )


def period_key(period: str, at: datetime) -> str:
    """The UTC calendar day (``2026-10-31``) or month (``2026-10``) that ``at`` falls in."""
    day = at.astimezone(UTC).date().isoformat()
    return day if period == "day" else day[:7]


def estimated_cost(
    record: UsageRecordIn, price: ModelPrice | None, protocol: ProviderProtocol
) -> Decimal | None:
    """The cost from the price table, or ``None`` when a count or a price it needs is unknown:
    nothing is estimated (ADR 0001 rule 7).

    Cached tokens are charged at the cached price only. ``openai_chat`` reports them as part of
    the input count, so there they come out of it first (M04 section 1's formula); Anthropic's
    input count never had them. No cached token needs no cached price: OpenRouter reports
    ``cached_tokens: 0`` for models that have none.
    """
    if price is None or record.input_tokens is None:
        return None
    fresh, cached = record.input_tokens, record.cached_tokens or 0
    if protocol == "openai_chat":
        fresh -= cached
        if fresh < 0:
            return None  # more cached than input: counts that cannot both be right
    terms: list[tuple[int | None, Decimal | None]] = [
        (fresh, price.price_per_input_token),
        (record.output_tokens, price.price_per_output_token),
    ]
    if cached:
        terms.append((cached, price.price_per_cached_token))
    total = Decimal(0)
    for count, unit in terms:
        if count is None or unit is None:
            return None
        total += count * unit
    return total


def _snapshot(model: BaseModel | None) -> dict[str, Any] | None:
    """What goes in an audit entry's ``before`` or ``after``: the public view, as JSON.

    A ``Provider`` carries ``has_key`` and never a key or a handle, so there is nothing here to
    redact; ``AuditEntry`` redacts anyway on the way in.
    """
    return None if model is None else model.model_dump(mode="json")


def _secret_value(kind: ProviderKind, key: SecretStr | AwsAccessKey) -> SecretValue:
    """The M3 value for this kind's credential; a key of the wrong shape is a validation error."""
    if kind == "bedrock":
        if not isinstance(key, AwsAccessKey):
            raise ApiError("request.validation", status=400, details={"field": "key"})
        return SecretValue(
            # M3's secret kind for a Bedrock credential (contract M03 section 1).
            kind="aws_access_key",
            fields={
                "access_key_id": key.access_key_id,
                "secret_access_key": key.secret_access_key,
            },
        )
    if isinstance(key, AwsAccessKey):
        raise ApiError("request.validation", status=400, details={"field": "key"})
    return SecretValue(kind="api_key", fields={"api_key": key})


def _bearer(value: SecretValue) -> SecretStr | None:
    """The one field a header-injected key is sent as. ``None`` leaves the request unauthenticated,
    which is what a key of an unexpected shape must do rather than guessing a field."""
    return value.fields.get("api_key")


class PostgresProviders:
    """M4's ``Providers`` and its section 3 operations, over ``m04_providers``."""

    def __init__(
        self,
        engine: AsyncEngine,
        vault: ModuleVault,
        audit: ProviderAudit,
        authorizer: Authorizes,
        key_tests: KeyTests,
        *,
        clock: Callable[[], datetime] | None = None,
        table: ModelTable = MODEL_TABLE,
        agents: ProviderUsage | None = None,
    ) -> None:
        """``vault`` is M3's door for this module (``vault.for_module("M4")``), which is the only
        way a provider key is stored, replaced, deleted or read. ``agents`` is M6, for
        ``provider.in_use`` on published agent versions."""
        self._engine = engine
        self._vault = vault
        self._audit = audit
        self._authorizer = authorizer
        self._key_tests = key_tests
        self._clock = clock or (lambda: datetime.now(UTC))
        self._table = table
        self._agents = agents

    def use_agents(self, agents: ProviderUsage) -> None:
        """Bind M6 after construction: M6 is built over this service (its ``ModelLookup``), so the
        process wires the two in that order and then hands M6 back here. Until it is bound,
        ``deleteProvider`` refuses rather than skipping the published-version check."""
        self._agents = agents

    # --- plumbing --------------------------------------------------------------------------------

    def now(self) -> datetime:
        return self._clock()

    @staticmethod
    def _admit(operation: str, ctx: TenantContext) -> None:
        if ctx.credential not in KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def _authorize(self, ctx: TenantContext, action: str) -> None:
        await self._authorizer.authorize(ctx, action)

    @staticmethod
    async def _load(conn: AsyncConnection, provider_id: str) -> _Row:
        """One provider of ctx's tenant. Another tenant's is not found, because the wall hides it
        and this read adds no predicate of its own."""
        found = (
            await conn.execute(
                text(f"SELECT {_PROVIDER_COLUMNS} FROM {SCHEMA}.providers WHERE id = :id"),
                {"id": _names_nothing(provider_id, "prv", "provider.not_found", 404)},
            )
        ).first()
        if found is None:
            raise ApiError("provider.not_found", status=404)
        return _row(found)

    async def _record(
        self,
        ctx: TenantContext,
        action: str,
        target_kind: str,
        target_id: str,
        before: BaseModel | None,
        after: BaseModel | None,
    ) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=_snapshot(before),
                after=_snapshot(after),
                at=self.now(),
                request_id=ctx.request_id,
            ),
        )

    @staticmethod
    async def _emit(
        conn: AsyncConnection, ctx: TenantContext, type_: str, payload: dict[str, Any]
    ) -> None:
        """One event in this module's own outbox, in the transaction of the change (rule 10)."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:t, :type, :kind, :actor, :payload)"
            ),
            {
                "t": _ten(ctx),
                "type": type_,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": _json(payload),
            },
        )

    # --- the key test ----------------------------------------------------------------------------

    async def _key_test(
        self,
        ctx: TenantContext,
        target: KeyTestTarget,
        base_url: str | None,
        region: str | None,
        *,
        handle: str | None = None,
        key: SecretStr | None = None,
    ) -> _Outcome:
        """One listing request through the egress proxy, and what it said.

        ``handle`` reads the stored key through M3 for this one call; ``key`` tests a value the
        caller supplied and nothing has stored yet (``replaceProviderKey``). Exactly one of them
        is given for a provider that has a key, and neither for a keyless one.
        """
        sent = key
        if handle is not None:
            # The plaintext lives only in this call (contract M03, ``SecretUse``). Nothing here
            # logs it, stores it, or puts it in an error; it leaves in ``injected_headers``.
            sent = _bearer(await self._vault.use_secret(ctx, handle, KEY_TEST_REASON))
        request = key_test_request(target.kind, base_url, region, sent)
        response = await self._key_tests.send(ctx, target, request)
        if response.status in (401, 403):
            # The one outcome that is an answer rather than a failure: the provider was reached
            # and would not take this key.
            return _Outcome(error=_REJECTED)
        if not 200 <= response.status < 300:
            raise ApiError(_UNREACHABLE, status=502)
        models = parse_listing(target.kind, response.body)
        if models is None:
            # Reached, and did not say what it offers. Storing an empty catalogue over a working
            # one would be worse than answering that we could not get one.
            raise ApiError(_UNREACHABLE, status=502)
        if target.kind == "ollama":
            # The listing names a model; whether it takes tools, and at which levels it thinks,
            # is Ollama's to say (catalogue.py).
            models = await self._key_tests.ollama_capabilities(ctx, target, base_url, models)
        return _Outcome(error=None, models=tuple(models))

    def _models_of(
        self, outcome: _Outcome, kind: ProviderKind, provider_id: str
    ) -> list[ModelInfo]:
        return enrich(kind, provider_id, outcome.models, self._table)

    async def _store_outcome(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        row: _Row,
        outcome: _Outcome,
        tested_at: datetime,
    ) -> tuple[Provider, list[ModelInfo]]:
        """Write what the test said: the provider's status, the catalogue on success, the usage
        record for the call and the ``provider.key.tested`` event."""
        status: ProviderStatus = "failing" if outcome.error else "ok"
        updated = (
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.providers SET status = :s, last_tested_at = :at, "
                    f"last_test_error = :err, updated_at = :at WHERE id = :id "
                    f"RETURNING {_PROVIDER_COLUMNS}"
                ),
                {"s": status, "at": tested_at, "err": outcome.error, "id": row.row_id},
            )
        ).one()
        models: list[ModelInfo] = []
        if outcome.error is None:
            models = self._models_of(outcome, row.provider.kind, row.provider.id)
            await self._replace_catalogue(conn, ctx, row, models)
        await self._insert_usage(
            conn,
            ctx,
            provider=row.row_id,
            source="platform",
            at=tested_at,
            status="error" if outcome.error else "ok",
        )
        await self._emit(
            conn,
            ctx,
            "provider.key.tested",
            {
                "provider_id": row.provider.id,
                "ok": outcome.error is None,
                "error_code": outcome.error,
                "models_found": len(models),
            },
        )
        return _provider(updated), models

    @staticmethod
    async def _replace_catalogue(
        conn: AsyncConnection, ctx: TenantContext, row: _Row, models: Sequence[ModelInfo]
    ) -> None:
        """The catalogue is what the last successful listing said, so it is replaced and not
        merged: a model a provider has withdrawn must leave the tenant's catalogue."""
        await conn.execute(
            text(f"DELETE FROM {SCHEMA}.models WHERE provider_id = :p"),
            {"p": row.row_id},
        )
        if not models:
            return
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.models (tenant_id, provider_id, model_name, "
                "ordinal, capabilities, context_window, embedding_dimensions, "
                "price_per_input_token, price_per_output_token, price_per_cached_token) "
                "VALUES (:t, :p, :name, :ordinal, :caps, :window, :dims, :pin, :pout, :pcached)"
            ),
            [
                {
                    "t": _ten(ctx),
                    "p": row.row_id,
                    "name": m.model_name,
                    "ordinal": n,
                    "caps": _json(m.capabilities.model_dump()),
                    "window": m.context_window,
                    "dims": m.embedding_dimensions,
                    "pin": m.price_per_input_token,
                    "pout": m.price_per_output_token,
                    "pcached": m.price_per_cached_token,
                }
                for n, m in enumerate(models)
            ],
        )

    @staticmethod
    async def _insert_usage(
        conn: AsyncConnection,
        ctx: TenantContext,
        *,
        provider: uuid.UUID,
        source: Literal["broker", "platform"],
        at: datetime,
        status: Literal["ok", "error"],
    ) -> None:
        """The platform-side half of ``record_usage``: a key test is a call to the provider, so it
        is on the record with ``source = 'platform'`` and no call, run, version or model."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.usage_records (tenant_id, source, provider_id, "
                "latency_ms, status, at) VALUES (:t, :src, :p, 0, :st, :at)"
            ),
            {"t": _ten(ctx), "src": source, "p": provider, "st": status, "at": at},
        )

    # --- Providers (section 2b) ------------------------------------------------------------------

    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> ModelInfo:
        self._admit("get_model", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._load(conn, provider_id)
            found = (
                await conn.execute(
                    text(
                        f"SELECT {_MODEL_COLUMNS} FROM {SCHEMA}.models "
                        "WHERE provider_id = :p AND model_name = :m"
                    ),
                    {"p": to_uuid(provider_id, "prv"), "m": model_name},
                )
            ).first()
        if found is None:
            raise ApiError("model.not_found", status=404)
        return _model_info(found)

    async def list_models(
        self,
        ctx: TenantContext,
        capability: Capability | None,
        params: PageParams,
        *,
        provider_id: str | None = None,
        model_name: str | None = None,
        q: str | None = None,
        cheaper_than: ModelRef | None = None,
        order: ModelListOrder = "listed",
    ) -> ModelList:
        """The tenant's catalogue in one query, each row with its provider's name and status
        (contract M04, amended 2026-11-28, OpenAgenticFramework#653).

        The ``cheaper_than`` model's own row comes back from that same query, so the rows and the
        row they were compared with are one reading of the catalogue, whatever a refresh is doing.

        ``q`` is M05's word rule, the kernel's one copy of it, and that is Python: with words the
        query is not limited, and the page is cut from the rows that match. A catalogue is
        hundreds of rows, and the word rule written again in SQL would be a second rule."""
        self._admit("list_models", ctx)
        if q is not None and len(q) > MODEL_QUERY_MAX:
            raise ApiError("request.validation", status=400, details={"field": "q"})
        # One offset per order, so a cursor of one order is refused by the other.
        key = "o" if order == "listed" else "by_price"
        offset = _offset(params, ctx, key)
        words = query_words(q)
        ref_provider: uuid.UUID | None = None
        if cheaper_than is not None:
            try:
                ref_provider = to_uuid(cheaper_than.provider_id, "prv")
            except ApiError:
                ref_provider = None  # it names no provider, so it is not listed
        binds: dict[str, Any] = {
            "p": None if provider_id is None else _provider_uuid(provider_id),
            "cap": capability,
            "name": model_name,
            "compare": cheaper_than is not None,
            "ref_p": ref_provider,
            "ref_m": None if cheaper_than is None else cheaper_than.model_name,
            "limit": None if words else params.limit + 1,
            "offset": 0 if words else offset,
        }
        async with scoped_transaction(self._engine, ctx) as conn:
            if provider_id is not None:
                await self._load(conn, provider_id)
            found = (await conn.execute(_LIST_MODELS[order], binds)).all()
            rows = [r for r in found if not r.is_reference]
            if words:
                rows = [
                    r
                    for r in rows
                    if search_score(words, (r.model_name, r.provider_kind, r.provider_name)) > 0
                ][offset : offset + params.limit + 1]
            reference = next((_listed_model(r) for r in found if r.is_reference), None)
            empty: ModelListEmptyReason | None = None
            if cheaper_than is not None and not rows:
                has = (await conn.execute(_HAS_MODELS, {"p": binds["p"]})).one()
                empty = _empty_because(
                    has_provider=has.provider,
                    has_model=has.model,
                    reference=reference,
                    first_page=params.cursor is None,
                )
        cursor = encode_cursor({key: offset + params.limit}, ctx)
        return ModelList(
            items=[_listed_model(r) for r in rows[: params.limit]],
            next_cursor=cursor if len(rows) > params.limit else None,
            reference=reference,
            empty_because=empty,
        )

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        self._admit("get_defaults", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            return await self._defaults(conn)

    async def provider_names(self, ctx: TenantContext, limit: int) -> list[tuple[str, str]]:
        """The tenant's providers, oldest first, as ``(id, name)``: at most ``limit``, whether or
        not they have models. No M1 check: M6 calls it in-process for a write it has already
        authorized (OpenAgenticFramework#573), and the tenant wall bounds what it reads."""
        self._admit("provider_names", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT id, name FROM {SCHEMA}.providers "
                        "ORDER BY created_at, id LIMIT :limit"
                    ),
                    {"limit": limit},
                )
            ).all()
        return [(from_uuid(r.id, "prv"), r.name) for r in rows]

    async def provider_kinds(
        self, ctx: TenantContext, provider_ids: Sequence[str]
    ) -> dict[str, str]:
        """Each provider's kind, and nothing else of it, for the definition export (oaf-api#98).

        The export writes a model as its name and its provider's **kind**, never the provider's
        id, so this answers the one field it needs. In process only, as ``provider_names`` is: M6
        and M8 have already authorized the read of the definition that names the provider, and
        the tenant wall is what keeps this to the caller's own workspace.

        A provider that is **not there** is left out of the answer rather than refused: a draft
        may still name one that has since been deleted, and an export is not the place to
        discover that. The caller then writes a blank with no kind.
        """
        self._admit("provider_kinds", ctx)
        kinds: dict[str, str] = {}
        async with scoped_transaction(self._engine, ctx) as conn:
            for provider_id in dict.fromkeys(provider_ids):
                try:
                    kinds[provider_id] = (await self._load(conn, provider_id)).provider.kind
                except ApiError as exc:
                    if exc.code != "provider.not_found":
                        raise
        return kinds

    async def get_provider(self, ctx: TenantContext, provider_id: str) -> Provider:
        self._admit("get_provider", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            return (await self._load(conn, provider_id)).provider

    async def get_provider_route(self, ctx: TenantContext, provider_id: str) -> ProviderRoute:
        self._admit("get_provider_route", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            provider = (await self._load(conn, provider_id)).provider
        return ProviderRoute(
            provider_id=provider.id,
            base_url=chat_base_url(provider.kind, provider.base_url, provider.region),
            protocol=provider.protocol,
            injection=injection(provider.kind, provider.region),
            kind=provider.kind,
        )

    async def get_provider_secret_handle(self, ctx: TenantContext, provider_id: str) -> str | None:
        self._admit("get_provider_secret_handle", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            return (await self._load(conn, provider_id)).handle

    async def get_prices(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelPrice | None:
        self._admit("get_prices", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._load(conn, provider_id)
            return await self._price(conn, to_uuid(provider_id, "prv"), model_name)

    @staticmethod
    async def _price(
        conn: AsyncConnection, provider: uuid.UUID, model_name: str | None
    ) -> ModelPrice | None:
        if model_name is None:
            return None
        found = (
            await conn.execute(
                text(
                    "SELECT price_per_input_token, price_per_output_token, "
                    f"price_per_cached_token FROM {SCHEMA}.models "
                    "WHERE provider_id = :p AND model_name = :m"
                ),
                {"p": provider, "m": model_name},
            )
        ).first()
        if found is None:
            return None
        price = ModelPrice(
            price_per_input_token=found.price_per_input_token,
            price_per_output_token=found.price_per_output_token,
            price_per_cached_token=found.price_per_cached_token,
        )
        # A model nobody has a price for answers None, so a caller cannot read "free" out of it.
        if all(
            p is None
            for p in (
                price.price_per_input_token,
                price.price_per_output_token,
                price.price_per_cached_token,
            )
        ):
            return None
        return price

    async def record_usage(
        self, ctx: TenantContext, record: UsageRecordIn, *, own_run_only: bool = False
    ) -> UsageRecord:
        """One row per LLM call. ``own_run_only`` is the internal listener's (section 2's
        declaration; oaf-api#395, oaf-api#562): inside the write's transaction, the record's
        ``run_id`` must be the run the database derives from the credential
        (``oaf.current_subject()``), and so must the run of a record already stored under the same
        ``call_id``. Either mismatch, or no run at all, is ``auth.forbidden``: nothing is written
        and the stored row is not returned. The run is never read from ``ctx.actor``, which for
        the meta assistant's run is its user (R12). In process, callers record for the runs they
        hold, as the kernel's M4 suite does, and pass nothing."""
        self._admit("record_usage", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            own = None
            if own_run_only:
                own = (await conn.execute(_OWN_SUBJECT)).scalar()
                if own is None or from_uuid(own, "run") != record.run_id:
                    raise ApiError("auth.forbidden", status=403)
            row = await self._load(conn, record.provider_id)
            answered = record.answered_model or record.requested_model
            if row.provider.kind == "openrouter" and is_same_model(
                answered, record.requested_model
            ):
                # The requested name's price or none: the answering name may be listed too, at
                # the paid rate of a ``:free``.
                answered = record.requested_model
            price = await self._price(conn, row.row_id, answered)
            at = self.now()
            inserted = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.usage_records (tenant_id, source, call_id, run_id, "
                        "version_ref, provider_id, requested_model, answered_model, input_tokens, "
                        "output_tokens, cached_tokens, estimated_cost, latency_ms, status, "
                        "label_step_id, label_agent_version, engine_mismatch, at) "
                        "VALUES (:t, 'broker', :call, :run, :version, :p, :req, :ans, :in, :out, "
                        ":cached, :cost, :latency, :status, :step, :agent, :mismatch, :at) "
                        f"ON CONFLICT (tenant_id, call_id) DO NOTHING RETURNING {_USAGE_COLUMNS}"
                    ),
                    {
                        "t": _ten(ctx),
                        "call": record.call_id,
                        "run": to_uuid(record.run_id, "run"),
                        "version": record.version_ref,
                        "p": row.row_id,
                        "req": record.requested_model,
                        "ans": record.answered_model,
                        "in": record.input_tokens,
                        "out": record.output_tokens,
                        "cached": record.cached_tokens,
                        "cost": estimated_cost(record, price, row.provider.protocol),
                        "latency": record.latency_ms,
                        "status": record.status,
                        "step": record.label_step_id,
                        "agent": record.label_agent_version,
                        "mismatch": record.engine_mismatch,
                        "at": at,
                    },
                )
            ).first()
            if inserted is None:
                # The broker's call id is the idempotency key (ADR 0001 rule 7): the stored record
                # is returned unchanged, and the spend limits are not looked at again -- a retry
                # added nothing to spend.
                stored = (
                    await conn.execute(
                        text(
                            f"SELECT {_USAGE_COLUMNS} FROM {SCHEMA}.usage_records "
                            "WHERE call_id = :call"
                        ),
                        {"call": record.call_id},
                    )
                ).one()
                if own_run_only and stored.run_id != own:
                    raise ApiError("auth.forbidden", status=403)
                return _usage(stored)
            landed = _usage(inserted)
            await self._check_spend_limits(conn, ctx, landed)
        return landed

    async def _check_spend_limits(
        self, conn: AsyncConnection, ctx: TenantContext, landed: UsageRecord
    ) -> None:
        """Emit ``provider.spend_limit.passed`` once per limit per UTC period (M04 6.4, open
        question 4's default: a soft limit warns and refuses nothing).

        The event names the provider of the call that took the total past the limit
        (``provider_id``): M13 raises ``soft_spend_limit_passed`` on it, and this module's reader
        hands it to the event worker as the event's subject (oaf-api#472).

        "Once" is the ``spend_limit_notices`` primary key and not a read-then-write: two calls
        landing in the same instant would both see no notice, and the conflict is what makes one
        of them the only one to emit.
        """
        limits = (
            await conn.execute(
                text(f"SELECT period, amount, currency FROM {SCHEMA}.spend_limits ORDER BY period")
            )
        ).all()
        for limit in limits:
            key = period_key(limit.period, landed.at)
            total = (
                await conn.execute(
                    text(
                        "SELECT coalesce(sum(u.estimated_cost), 0) "
                        f"FROM {SCHEMA}.usage_records u "
                        "WHERE u.estimated_cost IS NOT NULL AND "
                        + (
                            "to_char(u.at AT TIME ZONE 'UTC', 'YYYY-MM-DD') = :key"
                            if limit.period == "day"
                            else "to_char(u.at AT TIME ZONE 'UTC', 'YYYY-MM') = :key"
                        )
                    ),
                    {"key": key},
                )
            ).scalar_one()
            if total < limit.amount:
                continue
            claimed = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.spend_limit_notices (tenant_id, period, period_key) "
                        "VALUES (:t, :period, :key) ON CONFLICT DO NOTHING RETURNING period_key"
                    ),
                    {"t": _ten(ctx), "period": limit.period, "key": key},
                )
            ).first()
            if claimed is None:
                continue
            await self._emit(
                conn,
                ctx,
                "provider.spend_limit.passed",
                {
                    "provider_id": landed.provider_id,
                    "limit": str(limit.amount),
                    "period": limit.period,
                    "total": str(total),
                    "currency": limit.currency,
                },
            )

    async def get_run_spend(self, ctx: TenantContext, run_id: str) -> RunSpend:
        self._admit("get_run_spend", ctx)
        run = _names_nothing(run_id, "run", "usage.run_not_found", 404)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        "SELECT count(*) AS calls, "
                        "coalesce(sum(estimated_cost), 0) AS total, "
                        "count(*) FILTER (WHERE estimated_cost IS NULL) AS unpriced "
                        f"FROM {SCHEMA}.usage_records WHERE run_id = :run"
                    ),
                    {"run": run},
                )
            ).one()
        if not found.calls:
            raise ApiError("usage.run_not_found", status=404)
        return RunSpend(
            run_id=run_id,
            calls=found.calls,
            total_cost=Decimal(found.total),
            unpriced_calls=found.unpriced,
        )

    async def query_usage(
        self, ctx: TenantContext, query: UsageQuery, params: PageParams
    ) -> Page[UsageAggregate]:
        self._admit("query_usage", ctx)
        keys = list(query.group_by)
        # ``UsageGroupKey`` is a Literal, so pydantic has already refused anything else; the
        # lookup is what makes that true of the SQL as well rather than only of the type. A key
        # the contract grows and this table does not know yet is a 400 naming the field, not a
        # ``KeyError`` arriving at the caller as a 500.
        unknown = sorted(set(keys) - set(_GROUP_SQL))
        if unknown:
            raise ApiError("request.validation", status=400, details={"field": "group_by"})
        expressions = [_GROUP_SQL[key] for key in keys]
        grouping = ", ".join(f"{sql} AS g{n}" for n, sql in enumerate(expressions))
        order = ", ".join(f"g{n}" for n in range(len(keys)))
        offset = _offset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {grouping}, count(*) AS calls, "
                        "coalesce(sum(u.input_tokens), 0) AS input_tokens, "
                        "coalesce(sum(u.output_tokens), 0) AS output_tokens, "
                        "coalesce(sum(u.cached_tokens), 0) AS cached_tokens, "
                        "coalesce(sum(u.estimated_cost), 0) AS estimated_cost, "
                        "count(*) FILTER (WHERE u.estimated_cost IS NULL) AS unpriced "
                        f"FROM {SCHEMA}.usage_records u "
                        "WHERE (CAST(:since AS timestamptz) IS NULL OR u.at >= :since) "
                        "AND (CAST(:until AS timestamptz) IS NULL OR u.at < :until) "
                        f"GROUP BY {order} ORDER BY {order} "
                        "LIMIT :limit OFFSET :offset"
                    ),
                    {
                        "since": query.since,
                        "until": query.until,
                        "limit": params.limit + 1,
                        "offset": offset,
                    },
                )
            ).all()
        page = rows[: params.limit]
        items = [
            UsageAggregate(
                key={key: _group_value(key, getattr(r, f"g{n}")) for n, key in enumerate(keys)},
                calls=r.calls,
                input_tokens=int(r.input_tokens),
                output_tokens=int(r.output_tokens),
                cached_tokens=int(r.cached_tokens),
                estimated_cost=Decimal(r.estimated_cost),
                unpriced_calls=r.unpriced,
            )
            for r in page
        ]
        cursor = (
            encode_cursor({"o": offset + params.limit}, ctx) if len(rows) > params.limit else None
        )
        return Page[UsageAggregate](items=items, next_cursor=cursor)

    async def provider_error_rates(self) -> dict[str, float]:
        """Platform health (README A31): one error rate per provider kind over the last hour.

        Read through the ``oaf_fleet``-owned aggregate, which is the only thing in this module
        that sees more than one tenant -- and which is why it answers counts and no identifiers.
        It takes no credential, so it runs on a no-tenant transaction.
        """
        async with no_tenant_transaction(self._engine) as conn:
            rows = (
                await conn.execute(
                    text("SELECT provider_kind, error_rate FROM oaf.provider_error_rates()")
                )
            ).all()
        return {r.provider_kind: float(r.error_rate) for r in rows}

    # --- public API (section 3) -------------------------------------------------------------------

    async def list_providers(self, ctx: TenantContext, params: PageParams) -> Page[Provider]:
        self._admit("list_providers", ctx)
        await self._authorize(ctx, READ)
        after = _keyset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_PROVIDER_COLUMNS} FROM {SCHEMA}.providers "
                        "WHERE CAST(:at AS timestamptz) IS NULL "
                        "OR (created_at, id) > (CAST(:at AS timestamptz), CAST(:id AS uuid)) "
                        "ORDER BY created_at, id LIMIT :limit"
                    ),
                    {"at": after[0], "id": after[1], "limit": params.limit + 1},
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"at": page[-1].created_at.isoformat(), "id": str(page[-1].id)}, ctx)
            if len(rows) > params.limit
            else None
        )
        return Page[Provider](items=[_provider(r) for r in page], next_cursor=cursor)

    async def create_provider(self, ctx: TenantContext, body: ProviderCreate) -> ProviderWithTest:
        self._admit("create_provider", ctx)
        await self._authorize(ctx, MANAGE)
        if body.kind not in PROTOCOL_BY_KIND:
            raise ApiError("provider.kind_unsupported", status=400)
        kind: ProviderKind = body.kind
        if needs_base_url(kind) and not body.base_url:
            raise ApiError("provider.base_url_required", status=400)
        if kind == "bedrock" and not body.region:
            # Bedrock is addressed by region, not by URL, so the missing address is the region.
            raise ApiError("provider.base_url_required", status=400)
        if kind == "bedrock":
            _check_region(body.region)
        if body.key is None and kind != "ollama":
            raise ApiError("provider.key_required", status=400)
        value = None if body.key is None else _secret_value(kind, body.key)
        provider_id = new_id("prv")
        target = KeyTestTarget(kind=kind, name=body.name)
        # A kind whose key cannot be tested here is stored and never claimed to have been tested;
        # see the module docstring for why an unsigned request would be worse than none.
        testable = key_test_supported(kind)
        if value is not None and testable:
            # The address before the key: nothing is read or stored for a target the proxy
            # refuses, and a refusal and a failure are one answer (Ruling 4).
            await self._key_tests.vet(ctx, target, body.base_url)
        handle = (
            None
            if value is None
            else (await self._vault.create_provider_key_secret(ctx, provider_id, value)).id
        )
        target = replace(target, provider_id=provider_id)
        now = self.now()
        outcome: _Outcome | None = None
        if testable:
            try:
                outcome = await self._key_test(ctx, target, body.base_url, None, handle=handle)
            except ApiError:
                # Only reachable when the address stopped being reachable between the vet and the
                # test. The provider row does not exist yet; the key must not outlive the attempt.
                # A failure to remove it is logged and swallowed: re-raising it here would replace
                # the answer the caller is owed with one about the clean-up.
                if handle is not None:
                    try:
                        await self._vault.delete_provider_key_secret(ctx, handle)
                    except Exception:
                        logger.exception(
                            "could not remove the key of a provider that was not created"
                        )
                raise
        status: ProviderStatus = (
            "untested" if outcome is None else ("failing" if outcome.error else "ok")
        )
        models: list[ModelInfo] = []
        async with scoped_transaction(self._engine, ctx) as conn:
            inserted = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.providers (id, tenant_id, kind, protocol, name, "
                        "base_url, region, secret_id, status, last_tested_at, last_test_error, "
                        "created_by, created_at, updated_at) "
                        "VALUES (:id, :t, :kind, :protocol, :name, :base, :region, :secret, "
                        ":status, :tested_at, :err, :by, :now, :now) "
                        f"RETURNING {_PROVIDER_COLUMNS}"
                    ),
                    {
                        "id": to_uuid(provider_id, "prv"),
                        "t": _ten(ctx),
                        "kind": kind,
                        "protocol": _protocol(kind),
                        "name": body.name,
                        # The two address columns are exclusive, and each kind uses exactly one of
                        # them: a region for bedrock, a base URL for everybody else. The unused one
                        # is dropped rather than stored, which is the reading ``updateProvider``
                        # gives both -- a stored field no code path reads is a field somebody will
                        # later believe.
                        "base": None if kind == "bedrock" else body.base_url,
                        "region": body.region if kind == "bedrock" else None,
                        "secret": None if handle is None else to_uuid(handle, "sec"),
                        "status": status,
                        # NULL when no test was made: the row's three outcome columns may never
                        # disagree about what the last test said, and there was no last test.
                        "tested_at": None if outcome is None else now,
                        "err": None if outcome is None else outcome.error,
                        "by": ctx.actor.id,
                        "now": now,
                    },
                )
            ).one()
            row = _row(inserted)
            if outcome is not None and outcome.error is None:
                models = self._models_of(outcome, kind, provider_id)
                await self._replace_catalogue(conn, ctx, row, models)
            if outcome is not None:
                # No request was made, so there is no call to put on the record and no outcome to
                # announce. A usage row of a test that never happened would be spend that was
                # never spent, and a ``provider.key.tested`` with ``ok: false`` would tell every
                # consumer a key had failed.
                await self._insert_usage(
                    conn,
                    ctx,
                    provider=row.row_id,
                    source="platform",
                    at=now,
                    status="error" if outcome.error else "ok",
                )
                await self._emit(
                    conn,
                    ctx,
                    "provider.key.tested",
                    {
                        "provider_id": provider_id,
                        "ok": outcome.error is None,
                        "error_code": outcome.error,
                        "models_found": len(models),
                    },
                )
            await self._emit(
                conn,
                ctx,
                "provider.provider.created",
                {
                    "provider_id": provider_id,
                    "kind": kind,
                    "name": body.name,
                    "status": row.provider.status,
                },
            )
        await self._record(ctx, "provider.create", "provider", provider_id, None, row.provider)
        test = _not_tested(now) if outcome is None else _result(outcome, len(models), now)
        return ProviderWithTest(**row.provider.model_dump(), test=test, models=models)

    async def update_provider(
        self, ctx: TenantContext, provider_id: str, body: ProviderUpdate
    ) -> Provider:
        self._admit("update_provider", ctx)
        await self._authorize(ctx, MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, provider_id)
        before = row.provider
        changes = body.model_dump(exclude_unset=True)
        if "name" in changes and not changes["name"]:
            # A provider has a name. ``null`` is a request to remove one, which is refused rather
            # than quietly kept: an update that answers 200 and changed nothing is worse than a
            # 400, and ``changed`` in the event would have named a field that did not move.
            raise ApiError("request.validation", status=400, details={"field": "name"})
        if before.kind != "bedrock":
            changes.pop("region", None)  # a region means nothing to any other kind
        else:
            # And an address means nothing to bedrock: its host is built from the region
            # (``route_base_url``), so a stored ``base_url`` is a field nothing would ever read --
            # and taking one would send a key test to it, which this kind has none to make.
            changes.pop("base_url", None)
        if needs_base_url(before.kind) and "base_url" in changes and not changes["base_url"]:
            raise ApiError("provider.base_url_required", status=400)
        if before.kind == "bedrock" and "region" in changes and not changes["region"]:
            raise ApiError("provider.base_url_required", status=400)
        if before.kind == "bedrock" and "region" in changes:
            _check_region(changes["region"])
        if changes.get("base_url"):
            # A new address is tested before it is taken: a refusal, an unreachable target or a
            # rejected key changes nothing at all.
            #
            # A test that *passes* here records neither usage nor ``provider.key.tested``, which
            # is what the contract's own fake does: this call is a precondition of the change and
            # not a key test of record. It is the one platform-side call to a provider that leaves
            # no usage row, and it is raised on oaf-api#17 rather than decided here.
            target = KeyTestTarget(kind=before.kind, name=before.name, provider_id=before.id)
            if row.handle is not None:
                await self._key_tests.vet(ctx, target, changes["base_url"])
            outcome = await self._key_test(
                ctx, target, changes["base_url"], before.region, handle=row.handle
            )
            if outcome.error is not None:
                raise ApiError(outcome.error, status=400 if outcome.error == _REJECTED else 502)
        changed = sorted(k for k, v in changes.items() if getattr(before, k) != v)
        async with scoped_transaction(self._engine, ctx) as conn:
            updated = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.providers SET name = coalesce(:name, name), "
                        "base_url = CASE WHEN :set_base THEN :base ELSE base_url END, "
                        "region = CASE WHEN :set_region THEN :region ELSE region END, "
                        f"updated_at = :now WHERE id = :id RETURNING {_PROVIDER_COLUMNS}"
                    ),
                    {
                        "name": changes.get("name"),
                        "set_base": "base_url" in changes,
                        "base": changes.get("base_url"),
                        "set_region": "region" in changes,
                        "region": changes.get("region"),
                        "now": self.now(),
                        "id": row.row_id,
                    },
                )
            ).one()
            after = _provider(updated)
            await self._emit(
                conn,
                ctx,
                "provider.provider.updated",
                {"provider_id": before.id, "changed": changed},
            )
        await self._record(ctx, "provider.update", "provider", before.id, before, after)
        return after

    async def replace_provider_key(
        self, ctx: TenantContext, provider_id: str, key: SecretStr | AwsAccessKey
    ) -> ProviderWithTest:
        self._admit("replace_provider_key", ctx)
        await self._authorize(ctx, MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, provider_id)
        before = row.provider
        value = _secret_value(before.kind, key)
        target = KeyTestTarget(kind=before.kind, name=before.name, provider_id=before.id)
        if not key_test_supported(before.kind):
            # Nothing to test the new key with, so it is stored and the row's outcome columns are
            # left exactly as they were: there is no new fact about this key to record.
            return await self._store_untested_key(ctx, row, value)
        # Vetted unconditionally, unlike ``_retest``: the caller has handed over a key, so there
        # is something to protect even on a provider that had none, and the address may have
        # stopped being allowed since the last test.
        await self._key_tests.vet(ctx, target, before.base_url, before.region)
        # The **new** value is tested before anything is stored (glue M04, review round 1), so a
        # rejected key leaves the old one stored and working. It is the caller's value, in memory
        # for this call: M3 has nothing to hand back yet.
        tested_at = self.now()
        outcome = await self._key_test(
            ctx, target, before.base_url, before.region, key=_bearer(value)
        )
        if outcome.error is not None:
            raise ApiError(outcome.error, status=400 if outcome.error == _REJECTED else 502)
        if row.handle is None:
            handle = (await self._vault.create_provider_key_secret(ctx, before.id, value)).id
        else:
            handle = (await self._vault.replace_provider_key_secret(ctx, row.handle, value)).id
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(f"UPDATE {SCHEMA}.providers SET secret_id = :s WHERE id = :id"),
                {"s": to_uuid(handle, "sec"), "id": row.row_id},
            )
            fresh = await self._load(conn, provider_id)
            after, models = await self._store_outcome(conn, ctx, fresh, outcome, tested_at)
            await self._emit(conn, ctx, "provider.key.replaced", {"provider_id": before.id})
        await self._record(ctx, "provider.replace_key", "provider", before.id, before, after)
        return ProviderWithTest(
            **after.model_dump(), test=_result(outcome, len(models), tested_at), models=models
        )

    async def _store_untested_key(
        self, ctx: TenantContext, row: _Row, value: SecretValue
    ) -> ProviderWithTest:
        """``replaceProviderKey`` for a kind no key test can be made for.

        The key goes to M3 the same way and through the same door; what is skipped is the test and
        everything that records one. ``status``, ``last_tested_at`` and ``last_test_error`` are not
        touched, so a provider that was ``untested`` stays ``untested`` rather than being reported
        ``ok`` on the strength of a key nothing has used.
        """
        before = row.provider
        if row.handle is None:
            handle = (await self._vault.create_provider_key_secret(ctx, before.id, value)).id
        else:
            handle = (await self._vault.replace_provider_key_secret(ctx, row.handle, value)).id
        at = self.now()
        async with scoped_transaction(self._engine, ctx) as conn:
            updated = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.providers SET secret_id = :s, updated_at = :at "
                        f"WHERE id = :id RETURNING {_PROVIDER_COLUMNS}"
                    ),
                    {"s": to_uuid(handle, "sec"), "at": at, "id": row.row_id},
                )
            ).one()
            after = _provider(updated)
            await self._emit(conn, ctx, "provider.key.replaced", {"provider_id": before.id})
        await self._record(ctx, "provider.replace_key", "provider", before.id, before, after)
        return ProviderWithTest(**after.model_dump(), test=_not_tested(at), models=[])

    async def test_provider(self, ctx: TenantContext, provider_id: str) -> KeyTestResult:
        self._admit("test_provider", ctx)
        await self._authorize(ctx, MANAGE)
        _, before, outcome, tested_at = await self._retest(ctx, provider_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            fresh = await self._load(conn, provider_id)
            after, models = await self._store_outcome(conn, ctx, fresh, outcome, tested_at)
        await self._record(ctx, "provider.test", "provider", before.id, before, after)
        return _result(outcome, len(models), tested_at)

    async def refresh_provider_models(
        self, ctx: TenantContext, provider_id: str
    ) -> Page[ModelInfo]:
        self._admit("refresh_provider_models", ctx)
        await self._authorize(ctx, MANAGE)
        _, before, outcome, tested_at = await self._retest(ctx, provider_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            fresh = await self._load(conn, provider_id)
            after, _ = await self._store_outcome(conn, ctx, fresh, outcome, tested_at)
        await self._record(ctx, "provider.refresh_models", "provider", before.id, before, after)
        if outcome.error is not None:
            # The outcome is stored either way -- a refresh that met a rejected key has learned
            # something about the provider -- and then reported.
            raise ApiError(outcome.error, status=400)
        return await self._models_page(ctx, provider_id, PageParams())

    async def _retest(
        self, ctx: TenantContext, provider_id: str
    ) -> tuple[_Row, Provider, _Outcome, datetime]:
        """Load the provider, vet its address, and test the key it already has."""
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, provider_id)
        before = row.provider
        if not key_test_supported(before.kind):
            # ``testProvider`` and ``refreshProviderModels`` both land here, and both answer the
            # same code rather than an outcome: a 400 says plainly that this kind cannot be tested
            # yet, where a ``failing`` row or an empty catalogue would be a claim about the key.
            # The provider is left exactly as it was -- no status, no usage, no event, no audit.
            raise ApiError(KIND_UNSUPPORTED, status=400)
        target = KeyTestTarget(kind=before.kind, name=before.name, provider_id=before.id)
        if row.handle is not None:
            await self._key_tests.vet(ctx, target, before.base_url, before.region)
        tested_at = self.now()
        outcome = await self._key_test(
            ctx, target, before.base_url, before.region, handle=row.handle
        )
        return row, before, outcome, tested_at

    async def delete_provider(self, ctx: TenantContext, provider_id: str) -> None:
        self._admit("delete_provider", ctx)
        await self._authorize(ctx, MANAGE)
        # One transaction, holding the tenant's defaults row for its whole length. A concurrent
        # ``setModelDefaults`` that names this provider takes the same lock first, so either it
        # committed before this read (and the delete is refused here) or it waits until the
        # provider is gone (and answers ``model.not_found``). Read outside the lock, both could
        # succeed and leave a default naming a provider that no longer exists.
        async with scoped_transaction(self._engine, ctx) as conn:
            defaults = await self._lock_defaults(conn, ctx)
            row = await self._load(conn, provider_id)
            named: Iterable[ModelRef | None] = (
                defaults.assistant_model,
                defaults.new_agent_model,
                defaults.embedding_model,
                *defaults.fallback_order,
            )
            if any(ref is not None and ref.provider_id == row.provider.id for ref in named):
                raise ApiError("provider.in_use", status=409)
            await self._refuse_if_versions_use(ctx, row.provider.id)
            if row.handle is not None:
                # The key goes first. If the row delete then failed, the provider would point at
                # a secret that is gone, which answers ``vault.secret_not_found`` on its next key
                # test -- loud, and recoverable by deleting it again. The other order leaves a
                # tenant's key in the vault with nothing left that names it, which is the failure
                # rules 6 is about and which nothing would ever report.
                await self._vault.delete_provider_key_secret(ctx, row.handle)
            # Its catalogue goes with it, by the foreign key's cascade.
            await conn.execute(
                text(f"DELETE FROM {SCHEMA}.providers WHERE id = :id"), {"id": row.row_id}
            )
            await self._emit(
                conn, ctx, "provider.provider.deleted", {"provider_id": row.provider.id}
            )
        await self._record(ctx, "provider.delete", "provider", row.provider.id, row.provider, None)

    async def _refuse_if_versions_use(self, ctx: TenantContext, provider_id: str) -> None:
        """``provider.in_use`` while a published agent version pins one of the provider's models
        or lists one in a fallback list (phase 3): such a version would otherwise run against a
        provider that is gone. Asked before the key is deleted, so a refusal changes nothing.

        **Fails closed.** A service with no M6 bound cannot answer the question, and "I could not
        look" is not "nothing uses it": it answers ``platform.unavailable`` and deletes nothing.
        """
        if self._agents is None:
            logger.error("deleteProvider refused: no M6 bound to count published agent versions")
            raise ApiError("platform.unavailable", status=503)
        if await self._agents.count_versions_using_provider(ctx, provider_id) > 0:
            raise ApiError("provider.in_use", status=409)

    async def list_provider_models(
        self, ctx: TenantContext, provider_id: str, params: PageParams
    ) -> Page[ModelInfo]:
        self._admit("list_provider_models", ctx)
        await self._authorize(ctx, READ)
        return await self._models_page(ctx, provider_id, params)

    async def _models_page(
        self, ctx: TenantContext, provider_id: str, params: PageParams
    ) -> Page[ModelInfo]:
        """One provider's catalogue, in the order it listed it."""
        offset = _offset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._load(conn, provider_id)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_MODEL_COLUMNS} FROM {SCHEMA}.models m "
                        "WHERE m.provider_id = :p ORDER BY m.ordinal LIMIT :limit OFFSET :offset"
                    ),
                    {
                        "p": to_uuid(provider_id, "prv"),
                        "limit": params.limit + 1,
                        "offset": offset,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"o": offset + params.limit}, ctx) if len(rows) > params.limit else None
        )
        return Page[ModelInfo](items=[_model_info(r) for r in page], next_cursor=cursor)

    async def get_model_defaults(self, ctx: TenantContext) -> ModelDefaults:
        self._admit("get_model_defaults", ctx)
        await self._authorize(ctx, READ)
        async with scoped_transaction(self._engine, ctx) as conn:
            return await self._defaults(conn)

    @staticmethod
    async def _lock_defaults(conn: AsyncConnection, ctx: TenantContext) -> ModelDefaults:
        """The tenant's defaults, read under a row lock held to the end of ``conn``'s transaction.

        The row is created empty first if the tenant has none, so there is always a row to lock:
        without one, two writers would each see "no defaults" and neither would wait. An empty row
        reads exactly as no row does (``ModelDefaults()``)."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.model_defaults (tenant_id) VALUES (:t) "
                "ON CONFLICT (tenant_id) DO NOTHING"
            ),
            {"t": _ten(ctx)},
        )
        return await PostgresProviders._defaults(conn, for_update=True)

    async def hold_providers_for_pin(
        self, conn: AsyncConnection, ctx: TenantContext, provider_ids: Iterable[str]
    ) -> None:
        """Serialise a publish that pins ``provider_ids`` against ``deleteProvider`` (oaf-api#47,
        carried from oaf-api#456).

        Runs **inside the caller's transaction** (M6's publish, the one that writes the version):
        it takes the tenant's defaults row lock that ``deleteProvider`` and ``setModelDefaults``
        take, then checks every pinned provider still exists under it. So either a concurrent
        delete committed first and the publish is refused here (``provider.not_found``), or the
        publish commits first and the delete, waiting on the same lock, then counts the new version
        and answers ``provider.in_use``. The lock ends with the caller's transaction.
        """
        await self._lock_defaults(conn, ctx)
        wanted = sorted(set(provider_ids))
        if not wanted:
            return
        rows = (
            await conn.execute(
                text(f"SELECT id FROM {SCHEMA}.providers WHERE id = ANY(:ids)"),
                {"ids": [to_uuid(p, "prv") for p in wanted]},
            )
        ).all()
        if len(rows) != len(wanted):
            raise ApiError("provider.not_found", status=404)

    @staticmethod
    async def _defaults(conn: AsyncConnection, *, for_update: bool = False) -> ModelDefaults:
        found = (
            await conn.execute(
                text(
                    "SELECT assistant_provider_id, assistant_model, new_agent_provider_id, "
                    "new_agent_model, embedding_provider_id, embedding_model, fallback_order "
                    f"FROM {SCHEMA}.model_defaults" + (" FOR UPDATE" if for_update else "")
                )
            )
        ).first()
        if found is None:
            return ModelDefaults()
        return ModelDefaults(
            assistant_model=_ref(found.assistant_provider_id, found.assistant_model),
            new_agent_model=_ref(found.new_agent_provider_id, found.new_agent_model),
            embedding_model=_ref(found.embedding_provider_id, found.embedding_model),
            fallback_order=[
                ModelRef(provider_id=entry["provider_id"], model_name=entry["model_name"])
                for entry in found.fallback_order
            ],
        )

    async def set_model_defaults(
        self, ctx: TenantContext, body: ModelDefaultsUpdate
    ) -> ModelDefaults:
        self._admit("set_model_defaults", ctx)
        await self._authorize(ctx, MANAGE)
        refs = [
            body.assistant_model,
            body.new_agent_model,
            body.embedding_model,
            *body.fallback_order,
        ]
        # The embedding default is replaced only when the body names it: a caller that never
        # sends it (every phase 2 caller) keeps the tenant's, and only an explicit null clears it
        # (contract M04, ``ModelDefaultsUpdate``). So its columns are written only then, and the
        # rest of the row is read and written under one row lock: a value read before the lock
        # and written back after it could undo a concurrent change.
        sends_embedding = "embedding_model" in body.model_fields_set
        async with scoped_transaction(self._engine, ctx) as conn:
            before = await self._lock_defaults(conn, ctx)
            for ref in refs:
                if ref is None:
                    continue
                # Another tenant's model is not found rather than forbidden: the wall hides the
                # provider, so there is nothing here to tell apart from a name nobody has, and a
                # malformed id names nothing either.
                provider = _names_nothing(ref.provider_id, "prv", "model.not_found", 404)
                known = (
                    await conn.execute(
                        text(
                            f"SELECT 1 FROM {SCHEMA}.models "
                            "WHERE provider_id = :p AND model_name = :m"
                        ),
                        {"p": provider, "m": ref.model_name},
                    )
                ).first()
                if known is None:
                    raise ApiError("model.not_found", status=404)
            # After every reference is known to exist, as the contract's fake orders it, so a body
            # naming both an unknown model and a chat-only embedding default answers 404. The
            # assistant and new-agent defaults must pass ``runs_assistant``, the same rule the
            # picker lists by and M15 reports ready by (oaf-api#27): accepted here and failing at
            # the provider on the first message was the bug. Only a change is judged: a default
            # stored before this rule, or whose row lost ``tools`` on a refresh, is sent back as
            # it was by every later write (the picker sends all three), and refusing it would
            # block changing anything else until a new model is picked. M15's status already
            # reports such a default as one the assistant cannot use.
            checks = (
                (
                    "assistant_model",
                    _changed(body.assistant_model, before.assistant_model),
                    ASSISTANT_CAPABILITY,
                    runs_assistant,
                ),
                (
                    "new_agent_model",
                    _changed(body.new_agent_model, before.new_agent_model),
                    ASSISTANT_CAPABILITY,
                    runs_assistant,
                ),
                ("embedding_model", body.embedding_model, "embeddings", _embeds),
            )
            for field_name, ref, capability, passes in checks:
                if ref is not None and not passes(await self._capabilities(conn, ref)):
                    raise ApiError(
                        "model.capability_missing",
                        status=400,
                        details={"field": field_name, "capability": capability},
                    )
            columns: dict[str, Any] = {
                "assistant_provider_id": _ref_uuid(body.assistant_model),
                "assistant_model": _name(body.assistant_model),
                "new_agent_provider_id": _ref_uuid(body.new_agent_model),
                "new_agent_model": _name(body.new_agent_model),
                "fallback_order": _json(
                    [
                        {"provider_id": r.provider_id, "model_name": r.model_name}
                        for r in body.fallback_order
                    ]
                ),
                "updated_at": self.now(),
            }
            if sends_embedding:
                columns["embedding_provider_id"] = _ref_uuid(body.embedding_model)
                columns["embedding_model"] = _name(body.embedding_model)
            # The column names are this literal's own keys, never caller input.
            assignments = ", ".join(f"{column} = :{column}" for column in columns)
            await conn.execute(
                text(f"UPDATE {SCHEMA}.model_defaults SET {assignments} WHERE tenant_id = :t"),
                {**columns, "t": _ten(ctx)},
            )
            after = await self._defaults(conn)
            await self._emit(conn, ctx, "provider.defaults.changed", after.model_dump(mode="json"))
        await self._record(
            ctx, "provider.set_defaults", "model_defaults", "model_defaults", before, after
        )
        return after

    @staticmethod
    async def _capabilities(conn: AsyncConnection, ref: ModelRef) -> ModelCapabilities:
        """What the catalogue says ``ref`` can do; the caller has seen it exists, and a row gone
        since reads as able to do nothing."""
        row = (
            await conn.execute(
                text(
                    f"SELECT capabilities FROM {SCHEMA}.models "
                    "WHERE provider_id = :p AND model_name = :m"
                ),
                {"p": to_uuid(ref.provider_id, "prv"), "m": ref.model_name},
            )
        ).first()
        return ModelCapabilities() if row is None else ModelCapabilities(**row.capabilities)

    async def get_spend_limits(self, ctx: TenantContext) -> SpendLimits:
        self._admit("get_spend_limits", ctx)
        await self._authorize(ctx, READ)
        async with scoped_transaction(self._engine, ctx) as conn:
            return await self._limits(conn)

    @staticmethod
    async def _limits(conn: AsyncConnection) -> SpendLimits:
        rows = (
            await conn.execute(
                text(f"SELECT period, amount, currency FROM {SCHEMA}.spend_limits ORDER BY period")
            )
        ).all()
        return SpendLimits(
            limits=[SpendLimit(period=r.period, amount=r.amount, currency=r.currency) for r in rows]
        )

    async def set_spend_limits(self, ctx: TenantContext, body: SpendLimits) -> SpendLimits:
        self._admit("set_spend_limits", ctx)
        await self._authorize(ctx, MANAGE)
        periods = [limit.period for limit in body.limits]
        if len(set(periods)) != len(periods):
            raise ApiError("request.validation", status=400, details={"field": "limits"})
        async with scoped_transaction(self._engine, ctx) as conn:
            before = await self._limits(conn)
            # ``[]`` removes every limit (contract M04 section 2b). The notices stay: a period a
            # tenant was already warned about is not warned about twice because a limit was
            # removed and put back.
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.spend_limits "
                    "WHERE NOT (period = ANY(CAST(:keep AS text[])))"
                ),
                {"keep": periods},
            )
            for limit in body.limits:
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.spend_limits (tenant_id, period, amount, currency, "
                        "updated_at) VALUES (:t, :period, :amount, :currency, :now) "
                        "ON CONFLICT (tenant_id, period) DO UPDATE SET "
                        "amount = EXCLUDED.amount, currency = EXCLUDED.currency, "
                        "updated_at = EXCLUDED.updated_at"
                    ),
                    {
                        "t": _ten(ctx),
                        "period": limit.period,
                        "amount": limit.amount,
                        "currency": limit.currency,
                        "now": self.now(),
                    },
                )
            after = await self._limits(conn)
        await self._record(
            ctx, "provider.set_spend_limits", "spend_limits", "spend_limits", before, after
        )
        return after


def _protocol(kind: ProviderKind) -> ProviderProtocol:
    return PROTOCOL_BY_KIND[kind]


def _check_region(region: str | None) -> None:
    """Refuse a Bedrock region that is not an AWS region name (see ``_AWS_REGION``)."""
    if region is None or not _AWS_REGION.fullmatch(region):
        raise ApiError("request.validation", status=400, details={"field": "region"})


def _not_tested(at: datetime) -> KeyTestResult:
    """The ``test`` block of a provider whose kind M4 cannot test (``key_test_supported``).

    ``provider.kind_unsupported`` is reused rather than a new code invented: M04 section 5's list
    is the contract's and ``ERROR_CODES`` is asserted against it, so a code this repository added
    alone would have no ``en``/``es`` message and no place in that list. It reads correctly here --
    testing a key is what is unsupported for this kind -- and it is the same code ``testProvider``
    raises, so a caller meets one answer and not two.
    """
    return KeyTestResult(ok=False, error_code=KIND_UNSUPPORTED, models_found=0, tested_at=at)


def _result(outcome: _Outcome, models_found: int, tested_at: datetime) -> KeyTestResult:
    return KeyTestResult(
        ok=outcome.error is None,
        error_code=outcome.error,
        models_found=models_found,
        tested_at=tested_at,
    )


def _ref(provider: uuid.UUID | None, model_name: str | None) -> ModelRef | None:
    if provider is None or model_name is None:
        return None
    return ModelRef(provider_id=from_uuid(provider, "prv"), model_name=model_name)


def _name(ref: ModelRef | None) -> str | None:
    return None if ref is None else ref.model_name


def _ref_uuid(ref: ModelRef | None) -> uuid.UUID | None:
    return None if ref is None else to_uuid(ref.provider_id, "prv")


def _group_value(key: str, value: Any) -> str | None:
    """One group key's value at the boundary: a prefixed id for the two that are ids."""
    if value is None:
        return None
    if key == "provider":
        return from_uuid(value, "prv")
    if key == "run":
        return from_uuid(value, "run")
    return str(value)


def _offset(params: PageParams, ctx: TenantContext, key: str = "o") -> int:
    """The offset a cursor carries. Used where there is no stable natural key to page on --
    aggregates, and a catalogue whose order is the provider's listing order."""
    if params.cursor is None:
        return 0
    found = decode_cursor(params.cursor, ctx).get(key)
    if not isinstance(found, int) or isinstance(found, bool) or not 0 <= found <= _MAX_OFFSET:
        raise ApiError("request.bad_cursor", status=400)
    return found


def _keyset(params: PageParams, ctx: TenantContext) -> tuple[str | None, str | None]:
    """The ``(created_at, id)`` a provider cursor carries: a keyset, so an insert during paging
    cannot make a page repeat or skip a row."""
    if params.cursor is None:
        return None, None
    position = decode_cursor(params.cursor, ctx)
    at, identifier = position.get("at"), position.get("id")
    if not isinstance(at, str) or not isinstance(identifier, str):
        raise ApiError("request.bad_cursor", status=400)
    try:
        datetime.fromisoformat(at)
        uuid.UUID(identifier)
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None
    return at, identifier


def _json(value: Any) -> str:
    """A value bound to a ``jsonb`` parameter. ``json.dumps`` rather than the driver's own
    adaptation, so a ``Decimal`` in a payload is refused loudly instead of becoming a float."""
    return json.dumps(value, allow_nan=False)
