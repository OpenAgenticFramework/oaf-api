# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's trust policy (contract M05 section 2 ``TrustPolicy`` and section 3 *Trust policy*; ruling
R15; ADR 0018; oaf-api#41, phase 3 Task 1).

**What the policy is.** ``get_trust_policy`` answers the kernel's ``TrustRoot`` -- pinned root
fingerprints, approved publishers (each bound to one root), and the current root-signed revocation
list per pinned root -- for the one verifier (extension install here; box start and M14's bundles
later). It takes **no credential**: installation data, no tenant. Its default, until the operator
changes it, is phase 3's (R15, plan Gaps 5):

* the installation's **own root** -- ``root_fingerprint(M03.installation_root_public_key())`` --
  always pinned; and
* the **platform root**, whose fingerprint ships with the release (``release.yaml``'s
  ``platform_root_fingerprint``, Task 12; until then the setting ``OAF_PLATFORM_ROOT_FINGERPRINT``),
  pinned with the platform publisher ``oaf`` approved for it (``oaf/builtin`` is signed per release
  by that root, oaf-box#26). With no platform root configured, ``oaf`` is approved for none.

Both defaults are part of the policy whatever the tables hold, and phase 3 has no operation that
removes them (ruling 3 in the pull request): ``unpinTrustRoot`` of either, and
``revokePublisherApproval`` of ``oaf``, answer ``request.validation``.

**Every change is the operator's, twice over.** The route asks ``require_operator`` with a recent
second factor; then every write goes through one of ``m05_tools/0009_trust_and_install``'s
definers, each of which refuses a non-operator credential itself (``auth.forbidden``). Every change
is audited in the **installation** stream (ruling R5), on the change's own connection, so the two
commit together.

**Revocation** (``revokePublisherKey``). The own root's list is re-issued with the key added, its
``PAE`` signed by M3 (``sign``, scope ``installation_root``, the operator only, #168) and stored by
compare-and-swap on the text it replaces: two concurrent revocations cannot lose one another's key,
the loser re-reads and signs again. A stored list that does not verify against the own root is
never extended -- what it revoked cannot be known, so re-issuing from it could un-revoke a key --
and the call fails (``platform.internal``) rather than guess. The verifier treats such a list the
same way: no key of that root is trusted (fail closed).
"""

import base64
import json
import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import (
    FINGERPRINT_PATTERN,
    PLATFORM_PUBLISHER,
    ApprovedPublisher,
    TrustRoot,
)
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection
from oaf_kernel.packages.verify import (
    ENVELOPE_MAX_BYTES,
    REVOCATION_PAYLOAD_TYPE,
    envelope_bytes,
    pae,
    revocation_payload,
    revoked_key_ids,
    root_fingerprint,
)
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.errors import RETRY, definer_error

__all__ = [
    "ApprovedPublisherPage",
    "PostgresTrustPolicy",
    "RevocationList",
    "RootSigning",
    "TrustRootPage",
    "TrustRootView",
    "TRUST_LOCK",
    "lock_policy",
]

logger = logging.getLogger(__name__)

ROOT_SCOPE: Literal["installation_root"] = "installation_root"
OWN_ROOT_NAME = "This installation"
PLATFORM_ROOT_NAME = "Platform publisher"
#: Concurrent revocations: how many times a lost compare-and-swap is re-read and re-signed.
_CAS_ATTEMPTS = 5
_PUBLISHER = r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$"


#: The trust policy's lock (oaf-api#466 review): a transaction-scoped advisory lock, M5's module
#: number then key 1. Every change that can **withdraw** trust -- ``store_revocation_list``,
#: ``revoke_publisher_approval``, ``unpin_trust_root`` -- takes it inside its definer, and the
#: install takes it before it re-reads the policy and registers, so no withdrawal commits between
#: the install's last verification and its registration. Additions need no lock: trust granted
#: late can only refuse an install that would have passed.
TRUST_LOCK = (5, 1)


async def lock_policy(conn: AsyncConnection) -> None:
    """Hold the trust policy's lock until ``conn``'s transaction ends."""
    await conn.execute(
        text("SELECT pg_advisory_xact_lock(:n, :k)"), {"n": TRUST_LOCK[0], "k": TRUST_LOCK[1]}
    )


class RootSigning(Protocol):
    """What the policy needs of M3 (contract M03 section 2 ``Signing``, P3S-1)."""

    async def installation_root_public_key(self) -> tuple[str, bytes]: ...

    async def sign(
        self,
        ctx: TenantContext,
        scope: Literal["publisher", "installation_root"],
        key_id: str,
        digest: bytes,
    ) -> bytes: ...


class InstallationAudit(Protocol):
    async def record_installation_audit(
        self, ctx: TenantContext | None, entry: AuditEntry
    ) -> None: ...


class TrustRootView(BaseModel):
    """One pinned root as ``listTrustRoots`` and ``pinTrustRoot`` answer it."""

    model_config = ConfigDict(title="TrustRootView")

    fingerprint: str
    name: str
    own: bool
    platform: bool
    pinned_by: str | None
    pinned_at: AwareDatetime | None


class TrustRootPage(Page[TrustRootView]):
    model_config = ConfigDict(title="TrustRootPage")


class ApprovedPublisherPage(Page[ApprovedPublisher]):
    model_config = ConfigDict(title="ApprovedPublisherPage")


class RevocationList(BaseModel):
    """``getRevocationList`` and ``revokePublisherKey``: the own root's current list, the DSSE
    envelope's text exactly as the root signed it. ``envelope`` is ``None`` while no key has ever
    been revoked: there is nothing to sign, and no list revokes nothing (ruling 4)."""

    model_config = ConfigDict(title="RevocationList")

    root_fingerprint: str = Field(pattern=FINGERPRINT_PATTERN)
    envelope: str | None


def _cursor_offset(params: PageParams, ctx: TenantContext) -> int:
    if params.cursor is None:
        return 0
    found = decode_cursor(params.cursor, ctx).get("o")
    if not isinstance(found, int) or isinstance(found, bool) or found < 0:
        raise ApiError("request.bad_cursor", status=400)
    return found


def _page[T](rows: list[T], params: PageParams, ctx: TenantContext) -> tuple[list[T], str | None]:
    start = _cursor_offset(params, ctx)
    page = rows[start : start + params.limit]
    end = start + len(page)
    return page, (encode_cursor({"o": end}, ctx) if end < len(rows) else None)


def _validation(field: str) -> ApiError:
    return ApiError("request.validation", status=400, details={"field": field})


def _actor(ctx: TenantContext) -> str:
    return ctx.actor.id[:80]


class PostgresTrustPolicy:
    """``TrustPolicy`` over ``m05_tools``' installation tables, and the operator's changes to it."""

    def __init__(
        self,
        engine: AsyncEngine,
        root: RootSigning,
        audit: InstallationAudit,
        *,
        platform_root: str | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if platform_root is not None and not _fingerprint_ok(platform_root):
            raise ValueError("the platform root fingerprint is sha256: and 64 lowercase hex")
        self._engine = engine
        self._root = root
        self._audit = audit
        self._platform = platform_root
        self._clock = clock

    # --- the defaults ---------------------------------------------------------------------------

    async def own_root(self) -> tuple[str, str, bytes]:
        """``(key_id, fingerprint, public key)`` of the installation's own root."""
        key_id, public = await self._root.installation_root_public_key()
        return key_id, root_fingerprint(public), public

    async def own_root_fingerprint(self) -> str:
        return (await self.own_root())[1]

    @property
    def platform_root(self) -> str | None:
        return self._platform

    # --- TrustPolicy ----------------------------------------------------------------------------

    async def get_trust_policy(self) -> TrustRoot:
        """No credential: the defaults, the operator's pins and approvals, and each pinned root's
        current list."""
        own = await self.own_root_fingerprint()
        async with no_tenant_transaction(self._engine) as conn:
            return await self.read_policy(conn, own)

    async def read_policy(self, conn: AsyncConnection, own: str) -> TrustRoot:
        """The policy as ``conn``'s transaction sees it. Under ``lock_policy`` it is the policy no
        revocation, approval removal or unpin can change until that transaction ends."""
        roots = (await conn.execute(text("SELECT fingerprint FROM m05_tools.trust_roots"))).all()
        approvals = (
            await conn.execute(
                text("SELECT publisher, root_fingerprint FROM m05_tools.approved_publishers")
            )
        ).all()
        lists = (
            await conn.execute(
                text("SELECT root_fingerprint, envelope FROM m05_tools.revocation_lists")
            )
        ).all()
        pinned = {own, *(r.fingerprint for r in roots)}
        approved = {
            ApprovedPublisher(publisher=a.publisher, root_fingerprint=a.root_fingerprint)
            for a in approvals
            if a.root_fingerprint in pinned
        }
        if self._platform is not None:
            pinned.add(self._platform)
            approved.add(
                ApprovedPublisher(publisher=PLATFORM_PUBLISHER, root_fingerprint=self._platform)
            )
        return TrustRoot(
            pinned_roots=frozenset(pinned),
            approved_publishers=frozenset(approved),
            revocation_lists={
                r.root_fingerprint: r.envelope for r in lists if r.root_fingerprint in pinned
            },
        )

    # --- reads (operator) -------------------------------------------------------------------------

    async def list_trust_roots(self, ctx: TenantContext, params: PageParams) -> TrustRootPage:
        own = await self.own_root_fingerprint()
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "SELECT fingerprint, name, own, pinned_by, pinned_at "
                        "FROM m05_tools.trust_roots ORDER BY fingerprint"
                    )
                )
            ).all()
        views = {
            r.fingerprint: TrustRootView(
                fingerprint=r.fingerprint,
                name=r.name,
                own=r.fingerprint == own,
                platform=r.fingerprint == self._platform,
                pinned_by=r.pinned_by,
                pinned_at=r.pinned_at,
            )
            for r in rows
        }
        for fingerprint, name in ((own, OWN_ROOT_NAME), (self._platform, PLATFORM_ROOT_NAME)):
            if fingerprint is not None and fingerprint not in views:
                views[fingerprint] = TrustRootView(
                    fingerprint=fingerprint,
                    name=name,
                    own=fingerprint == own,
                    platform=fingerprint == self._platform,
                    pinned_by=None,
                    pinned_at=None,
                )
        items, cursor = _page(sorted(views.values(), key=lambda v: v.fingerprint), params, ctx)
        return TrustRootPage(items=items, next_cursor=cursor)

    async def list_approved_publishers(
        self, ctx: TenantContext, params: PageParams
    ) -> ApprovedPublisherPage:
        policy = await self.get_trust_policy()
        await self._operator_read(ctx)
        rows = sorted(policy.approved_publishers, key=lambda a: (a.publisher, a.root_fingerprint))
        items, cursor = _page(rows, params, ctx)
        return ApprovedPublisherPage(items=items, next_cursor=cursor)

    async def get_revocation_list(self) -> RevocationList:
        """No credential: the own root's current list as signed, fetched by connected
        installations; it verifies against ``installation_root_public_key()``."""
        own = await self.own_root_fingerprint()
        async with no_tenant_transaction(self._engine) as conn:
            envelope = (
                await conn.execute(
                    text(
                        "SELECT envelope FROM m05_tools.revocation_lists "
                        "WHERE root_fingerprint = :f"
                    ),
                    {"f": own},
                )
            ).scalar_one_or_none()
        return RevocationList(root_fingerprint=own, envelope=envelope)

    async def _operator_read(self, ctx: TenantContext) -> None:
        """A read of the operator's own lists: A46 under the caller's credential."""
        async with scoped_transaction(self._engine, ctx) as conn:
            answer = (
                await conn.execute(text("SELECT oaf.current_credential_is_operator()"))
            ).scalar_one_or_none()
        if answer is not True:
            raise ApiError("auth.forbidden", status=403)

    # --- changes (operator) -----------------------------------------------------------------------

    async def _write(
        self,
        ctx: TenantContext,
        statements: list[tuple[str, dict[str, Any]]],
        audit: tuple[str, str, str, dict[str, Any] | None],
    ) -> None:
        """The default roots as rows, then ``statements``, then the audit entry, in one
        transaction under the caller's credential. Every statement is a definer call that refuses
        a non-operator itself."""
        _, own, _ = await self.own_root()
        defaults: list[tuple[str, dict[str, Any]]] = [
            (
                "SELECT m05_tools.ensure_trust_root(:f, :n, true, :b)",
                {"f": own, "n": OWN_ROOT_NAME, "b": _actor(ctx)},
            )
        ]
        if self._platform is not None:
            defaults.append(
                (
                    "SELECT m05_tools.ensure_trust_root(:f, :n, false, :b)",
                    {"f": self._platform, "n": PLATFORM_ROOT_NAME, "b": _actor(ctx)},
                )
            )
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                for statement, params in (*defaults, *statements):
                    await conn.execute(text(statement), params)
                await self._record(conn, ctx, *audit)
        except DBAPIError as exc:
            mapped = definer_error(exc)
            if mapped is None:
                raise
            raise mapped from None

    async def _record(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        target_kind: str,
        target_id: str,
        after: dict[str, Any] | None,
    ) -> None:
        published = current_connection.set(conn)
        try:
            await self._audit.record_installation_audit(
                ctx,
                AuditEntry(
                    scope="installation",
                    tenant_id=None,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=action,
                    target_kind=target_kind,
                    target_id=target_id,
                    before=None,
                    after=after,
                    at=self._clock(),
                    request_id=ctx.request_id,
                ),
            )
        finally:
            current_connection.reset(published)

    async def pin_trust_root(
        self, ctx: TenantContext, fingerprint: str, name: str
    ) -> TrustRootView:
        if not _fingerprint_ok(fingerprint):
            raise _validation("fingerprint")
        if fingerprint in (await self.own_root_fingerprint(), self._platform):
            raise ApiError("trust.root_already_pinned", status=409)
        await self._write(
            ctx,
            [
                (
                    "SELECT m05_tools.pin_trust_root(:f, :n, :b)",
                    {"f": fingerprint, "n": name, "b": _actor(ctx)},
                )
            ],
            ("tools.trust.root_pinned", "trust_root", fingerprint, {"name": name}),
        )
        return TrustRootView(
            fingerprint=fingerprint,
            name=name,
            own=False,
            platform=False,
            pinned_by=_actor(ctx),
            pinned_at=self._clock(),
        )

    async def unpin_trust_root(self, ctx: TenantContext, fingerprint: str) -> None:
        if fingerprint in (await self.own_root_fingerprint(), self._platform):
            raise _validation("fingerprint")  # the defaults stay (module docstring)
        await self._write(
            ctx,
            [("SELECT m05_tools.unpin_trust_root(:f)", {"f": fingerprint})],
            ("tools.trust.root_unpinned", "trust_root", fingerprint, None),
        )

    async def approve_publisher(
        self, ctx: TenantContext, publisher: str, root_fingerprint: str
    ) -> ApprovedPublisher:
        approval = _approval(publisher, root_fingerprint)
        await self._write(
            ctx,
            [
                (
                    "SELECT m05_tools.approve_publisher(:p, :f, :b)",
                    {"p": publisher, "f": root_fingerprint, "b": _actor(ctx)},
                )
            ],
            (
                "tools.trust.publisher_approved",
                "publisher",
                publisher,
                {"root_fingerprint": root_fingerprint},
            ),
        )
        return approval

    async def revoke_publisher_approval(self, ctx: TenantContext, publisher: str) -> None:
        if publisher == PLATFORM_PUBLISHER:
            raise _validation("publisher")  # the default stays (module docstring)
        await self._write(
            ctx,
            [("SELECT m05_tools.revoke_publisher_approval(:p)", {"p": publisher})],
            ("tools.trust.publisher_approval_revoked", "publisher", publisher, None),
        )

    async def revoke_key(self, ctx: TenantContext, key_id: str, reason: str = "") -> RevocationList:
        """``revokePublisherKey``: the own root's list re-issued with ``key_id`` on it."""
        if not key_id or len(key_id) > 200:
            raise _validation("key_id")
        root_key_id, own, public = await self.own_root()
        for _ in range(_CAS_ATTEMPTS):
            current = (await self.get_revocation_list()).envelope
            revoked = self._revoked_by_own(own, current)
            payload = revocation_payload(
                root_public_key=public,
                issued_at=self._clock(),
                revoked_key_ids=revoked | {key_id},
            )
            message = pae(REVOCATION_PAYLOAD_TYPE, payload)
            signature = await self._root.sign(ctx, ROOT_SCOPE, root_key_id, message)
            envelope = envelope_bytes(REVOCATION_PAYLOAD_TYPE, payload, [(own, signature)]).decode()
            try:
                await self._write(
                    ctx,
                    [
                        (
                            "SELECT m05_tools.store_revocation_list(:f, :x, :e)",
                            {"f": own, "x": current, "e": envelope},
                        )
                    ],
                    (
                        "tools.trust.key_revoked",
                        "publisher_key",
                        key_id,
                        {"root_fingerprint": own, "reason": reason[:500]},
                    ),
                )
            except DBAPIError as exc:
                if getattr(exc.orig, "sqlstate", None) == RETRY:
                    continue
                raise
            return RevocationList(root_fingerprint=own, envelope=envelope)
        raise ApiError("platform.unavailable", status=503)

    async def file_revocation_list(
        self, ctx: TenantContext, root: str, envelope: str
    ) -> RevocationList:
        """``revokePublisherKey`` with a list a **partner** root signed (oaf-api#466 round 2): a
        pinned root other than this installation's has no other way to revoke one of its keys
        here. The list must verify against that root's pinned key -- a list that does not would
        distrust the whole root (the kernel's rule), so it is refused instead of filed -- and be
        issued later than the list it replaces, so an old list cannot be replayed to un-revoke a
        key. Stored by the same operator-only definer, under the trust policy's lock, so installs
        serialise against it."""
        if not _fingerprint_ok(root):
            raise _validation("root_fingerprint")
        if root == await self.own_root_fingerprint():
            raise _validation("root_fingerprint")  # the own root's list is re-issued, not filed
        if len(envelope) > ENVELOPE_MAX_BYTES:
            raise _validation("revocation_list")
        policy = await self.get_trust_policy()
        if root not in policy.pinned_roots:
            raise ApiError("trust.root_not_found", status=404)
        issued = _issued_at(root, envelope)
        current = policy.revocation_lists.get(root)
        if current is not None and issued <= _issued_at(root, current, strict=False):
            raise _validation("revocation_list")
        revoked = revoked_key_ids(
            TrustRoot(pinned_roots=frozenset({root}), revocation_lists={root: envelope})
        )[0].get(root, frozenset())
        await self._write(
            ctx,
            [
                (
                    "SELECT m05_tools.store_revocation_list(:f, :x, :e)",
                    {"f": root, "x": current, "e": envelope},
                )
            ],
            (
                "tools.trust.revocation_list_filed",
                "trust_root",
                root,
                {"revoked_key_ids": sorted(revoked)},
            ),
        )
        return RevocationList(root_fingerprint=root, envelope=envelope)

    @staticmethod
    def _revoked_by_own(own: str, current: str | None) -> frozenset[str]:
        if current is None:
            return frozenset()
        revoked, broken = revoked_key_ids(
            TrustRoot(pinned_roots=frozenset({own}), revocation_lists={own: current})
        )
        if broken:
            logger.error("the installation's own revocation list does not verify; not extended")
            raise ApiError("platform.internal", status=500)
        return revoked.get(own, frozenset())


def _fingerprint_ok(value: str) -> bool:
    return re.fullmatch(FINGERPRINT_PATTERN, value) is not None


def _approval(publisher: str, root: str) -> ApprovedPublisher:
    if re.fullmatch(_PUBLISHER, publisher) is None:
        raise _validation("publisher")
    if not _fingerprint_ok(root):
        raise _validation("root_fingerprint")
    return ApprovedPublisher(publisher=publisher, root_fingerprint=root)


def _issued_at(root: str, envelope: str, *, strict: bool = True) -> datetime:
    """When ``root`` issued ``envelope``. ``request.validation`` unless it verifies against
    ``root``'s pinned key; with ``strict=False`` a stored list that no longer verifies dates from
    the beginning of time, so any verified list may replace it."""
    revoked, broken = revoked_key_ids(
        TrustRoot(pinned_roots=frozenset({root}), revocation_lists={root: envelope})
    )
    if broken:
        if not strict:
            return datetime.min.replace(tzinfo=UTC)
        raise _validation("revocation_list")
    payload = json.loads(base64.b64decode(json.loads(envelope)["payload"]))
    return datetime.fromisoformat(str(payload["issued_at"]).replace("Z", "+00:00"))
