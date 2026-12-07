# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``report_sealed_values`` and ``destroy_retired_installation_key`` against the real vault
(M03 OQ 7, oaf-api#137; definers A123 and A124).

The kernel suite's ``test_installation_key_version_in_use_cannot_be_destroyed`` drives the
operator's path end to end. What is here is the rest of this repository's surface: the maintenance
job's path under M3's service login, the credential refusals before any definer runs, the audit
entry a destroy leaves, and the arguments the Python layer refuses on its own.
"""

from typing import Any

from oaf_kernel.ids import new_id
from oaf_kernel.testing.m03_vault import code_of, refusal
from pydantic import SecretBytes
from sqlalchemy import text

from tests.m03.harness import RealVaultHarness


async def _versions(harness: RealVaultHarness) -> list[tuple[int, str]]:
    async with harness.rooted() as conn:
        rows = await conn.execute(
            text("SELECT key_version, state FROM m03_vault.installation_keys ORDER BY 1")
        )
        return [(r[0], r[1]) for r in rows]


async def _wraps(harness: RealVaultHarness) -> list[bytes]:
    async with harness.rooted() as conn:
        rows = await conn.execute(text("SELECT wrapped_dek FROM m03_vault.installation_keys"))
        return [bytes(r[0]) for r in rows]


async def test_the_maintenance_job_destroys_a_retired_version_and_it_is_audited(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    v = harness.vault
    await v.rotate_installation_key(op)
    wraps = await _wraps(harness)
    refused = await refusal(v.destroy_retired_installation_key(None, 1))
    assert refused.code == "vault.destroy_condition_not_met"
    assert refused.details == {"pending": {"m01": None, "m13": None}}
    for owner in ("m01", "m13"):
        await v.report_sealed_values(owner, {})
    before = len(harness.audit_log)

    await v.destroy_retired_installation_key(None, 1)

    assert await _versions(harness) == [(2, "active")]
    [entry] = harness.audit_log[before:]
    assert (entry.scope, entry.action, entry.target_kind, entry.target_id) == (
        "installation",
        "vault.installation_key.destroyed",
        "installation_key",
        "1",
    )
    assert (entry.actor.kind, entry.actor.id, entry.before, entry.after) == (
        "system",
        "oaf-maintenance",
        None,
        None,
    )
    # No key material in the entry or in what the refusal carried.
    dumped = entry.model_dump_json() + repr(refused.details)
    for wrap in wraps:
        assert wrap.hex() not in dumped


async def test_only_an_operator_session_may_destroy(harness: RealVaultHarness) -> None:
    op = await harness.operator()
    v = harness.vault
    await v.rotate_installation_key(op)
    for owner in ("m01", "m13"):
        await v.report_sealed_values(owner, {})
    tenant = new_id("ten")
    for ctx in (
        await harness.context(tenant, "session", "owner"),  # a session, not an operator's
        await harness.context(tenant, "api_key", "owner"),
    ):
        assert await code_of(v.destroy_retired_installation_key(ctx, 1)) == (
            "auth.operator_required"
        )
    assert await _versions(harness) == [(1, "retired"), (2, "active")]
    await v.destroy_retired_installation_key(op, 1)
    assert await _versions(harness) == [(2, "active")]


async def test_a_sealed_value_on_a_destroyed_version_no_longer_opens(
    harness: RealVaultHarness,
) -> None:
    op = await harness.operator()
    v = harness.vault
    sealed = await v.seal_installation_value("email_link", "eml_1", SecretBytes(b"link-PLANT"))
    await v.rotate_installation_key(op)
    # M13 says it holds one on version 1: refused, and the value still opens.
    await v.report_sealed_values("m13", {1: 1})
    await v.report_sealed_values("m01", {})
    refused = await refusal(v.destroy_retired_installation_key(op, 1))
    assert refused.details == {"pending": {"m13": 1}}
    opened = await v.open_installation_value("email_link", "eml_1", sealed)
    assert opened.get_secret_value() == b"link-PLANT"
    await v.report_sealed_values("m13", {})
    await v.destroy_retired_installation_key(op, 1)
    assert await code_of(v.open_installation_value("email_link", "eml_1", sealed)) == (
        "vault.sealed_value_invalid"
    )


async def test_report_arguments_refused_before_the_database(harness: RealVaultHarness) -> None:
    v = harness.vault
    bad: list[tuple[Any, Any]] = [
        ("m02", {}),
        (None, {}),
        ("m01", None),
        ("m01", [(1, 0)]),
        ("m01", {1: True}),
        ("m01", {True: 0}),
        ("m01", {"1": 0}),
        ("m01", {1: 1.0}),
        ("m01", {0: 0}),
        ("m01", {1: -1}),
        ("m01", {1: 10**15}),
        # Well-formed, but no such version: A123's own refusal, mapped to the same code.
        ("m01", {7: 0}),
    ]
    for owner, counts in bad:
        refused = await refusal(v.report_sealed_values(owner, counts))
        assert (refused.code, refused.details) == ("request.validation", {"field": "counts"}), (
            owner,
            counts,
        )
    assert await v.report_sealed_values("m01", {1: 0}) is None


async def test_a_report_from_a_scan_begun_before_the_rotation_never_counts(
    harness: RealVaultHarness,
) -> None:
    """The owner's own path: read the scan version, count, report. A count taken while version 1
    was active and delivered after the rotation covers nothing, so the destroy stays refused."""
    op = await harness.operator()
    v = harness.real
    scanned = await v.installation_scan_version()
    assert scanned == 1
    await harness.vault.rotate_installation_key(op)
    assert await v.installation_scan_version() == 2
    for owner in ("m01", "m13"):
        await v.report_sealed_values(owner, {}, scanned_version=scanned)
    refused = await refusal(harness.vault.destroy_retired_installation_key(op, 1))
    assert refused.details == {"pending": {"m01": None, "m13": None}}
    # A scan version above the active one is refused; one at the active version covers version 1.
    assert await code_of(v.report_sealed_values("m01", {}, scanned_version=3)) == (
        "request.validation"
    )
    for owner in ("m01", "m13"):
        await v.report_sealed_values(owner, {}, scanned_version=2)
    await harness.vault.destroy_retired_installation_key(op, 1)
    assert await _versions(harness) == [(2, "active")]


# --- the barrier before a sealed value is persisted, and M13's report (review round 2) ---------


async def _configure_mail(harness: RealVaultHarness) -> None:
    async with harness.rooted() as conn:
        await conn.execute(
            text(
                "UPDATE m13_observability.email_delivery SET configured = true, "
                "secret_id = gen_random_uuid(), from_address = 'ops@example.test', "
                "host = 'smtp.example.test', port = 587, tls = 'starttls' WHERE only_row"
            )
        )


async def _queued_versions(harness: RealVaultHarness) -> list[int]:
    async with harness.rooted() as conn:
        rows = await conn.execute(
            text(
                "SELECT sealed_link FROM m13_observability.outgoing_email "
                "WHERE sealed_link IS NOT NULL ORDER BY created_at"
            )
        )
        return [harness.real.installation_value_version(bytes(r[0])) for r in rows]


class _RotatesAfterFirstSeal:
    """The vault, with a rotation committed between the first seal and its write: the in-flight
    seal of the race, made deterministic."""

    def __init__(self, harness: RealVaultHarness, op: Any) -> None:
        self._h = harness
        self._op = op
        self.seals: list[int] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._h.real, name)

    async def seal_installation_value(self, purpose: Any, context: str, value: Any) -> bytes:
        sealed = await self._h.real.seal_installation_value(purpose, context, value)
        self.seals.append(self._h.real.installation_value_version(sealed))
        if len(self.seals) == 1:
            await self._h.vault.rotate_installation_key(self._op)
            for owner in ("m01", "m13"):
                await self._h.vault.report_sealed_values(owner, {})
        return sealed


async def test_a_seal_that_read_a_version_since_retired_is_never_persisted(
    harness: RealVaultHarness,
) -> None:
    """The in-flight seal: it reads version 1, the rotation and both owners' zero reports land,
    then it is written. The barrier at the write refuses the stale blob and the link is sealed
    again under version 2, so the destroy of version 1 deletes nothing anyone holds."""
    from oaf_api.m13_observability.email import QueuedEmail

    op = await harness.operator()
    await _configure_mail(harness)
    racing = _RotatesAfterFirstSeal(harness, op)
    email = QueuedEmail(harness.app, racing, None, None)  # type: ignore[arg-type]
    result = await email.send_untenanted_email(
        "verify_email", "new@example.test", "en", {"link": "https://ui.test/verify?t=PLANT"}
    )
    assert result.status == "queued"
    assert racing.seals == [1, 2]
    assert await _queued_versions(harness) == [2]
    await harness.vault.destroy_retired_installation_key(op, 1)
    # The stored link still opens under the version it names.
    async with harness.rooted() as conn:
        row = (
            await conn.execute(text("SELECT id, sealed_link FROM m13_observability.outgoing_email"))
        ).one()
    opened = await harness.real.open_installation_value("email_link", str(row[0]), bytes(row[1]))
    assert opened.get_secret_value() == b"https://ui.test/verify?t=PLANT"


async def test_the_barrier_answers_from_the_active_version(harness: RealVaultHarness) -> None:
    from oaf_kernel.db.scope import maintenance_transaction

    op = await harness.operator()
    v = harness.real
    old = await v.seal_installation_value("email_link", "eml_1", SecretBytes(b"x"))
    async with maintenance_transaction(harness.app) as conn:
        assert await v.hold_installation_version(conn, old) is True
    await harness.vault.rotate_installation_key(op)
    new = await v.seal_installation_value("email_link", "eml_1", SecretBytes(b"x"))
    async with maintenance_transaction(harness.app) as conn:
        assert await v.hold_installation_version(conn, old) is False
        assert await v.hold_installation_version(conn, new) is True


async def test_m13_reports_the_links_its_queue_still_holds_per_version(
    harness: RealVaultHarness,
) -> None:
    """M13's production report: the scan version first, then the queue counted by the version
    each link names. A retired version is cleared once its links have been delivered."""
    from oaf_api.m13_observability.email import QueuedEmail

    op = await harness.operator()
    await _configure_mail(harness)
    email = QueuedEmail(harness.app, harness.real, None, None)  # type: ignore[arg-type]
    for i in range(2):
        await email.send_untenanted_email(
            "verify_email", f"u{i}@example.test", "en", {"link": f"https://ui.test/v?t={i}"}
        )
    await harness.vault.rotate_installation_key(op)
    await harness.real.report_sealed_values("m01", {}, scanned_version=2)
    assert await email.report_sealed_links() == 2
    refused = await refusal(harness.vault.destroy_retired_installation_key(op, 1))
    assert refused.details == {"pending": {"m13": 2}}
    # Delivered (a sent message keeps no link): the next report clears version 1.
    async with harness.rooted() as conn:
        await conn.execute(
            text(
                "UPDATE m13_observability.outgoing_email SET state = 'sent', sent_at = now(), "
                "sealed_link = NULL"
            )
        )
    assert await email.report_sealed_links() == 0
    await harness.vault.destroy_retired_installation_key(op, 1)
    assert await _versions(harness) == [(2, "active")]
