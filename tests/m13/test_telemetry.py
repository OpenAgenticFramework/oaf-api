# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenTelemetry export settings (oaf-api#36; contract M13 sections 1-3).

The contract suite's ``test_telemetry_settings_hold_no_secret`` and
``test_telemetry_attributes_within_allow_list`` run in ``tests/contract/test_m13_real.py``. What is
here is what that suite does not reach:

* export is **off** on a fresh installation, and stays off until an operator turns it on;
* the endpoint cannot carry a credential (a user or password, a query, a fragment) -- refused by
  the module **and** by the table, so a write that bypassed the module could not store one either;
* the route reads its own body, so a ``headers`` field over HTTP is the contract's
  ``telemetry.settings_invalid``, not the gateway's generic validation error, and nothing changes;
* the change is recorded on the installation stream, naming no endpoint;
* only ``oaf_app`` and ``oaf_auth`` reach the row, and ``oaf_worker`` (a ``job`` credential's
  login) does not.
"""

import importlib
import logging
import re
from typing import Any, cast

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError

from oaf_api.m13_observability import telemetry as telemetry_module
from oaf_api.m13_observability.telemetry import (
    ENDPOINT,
    TelemetrySettings,
    export_settings,
    start_telemetry,
)
from tests.m13.harness import RealObservabilityHarness
from tests.m13.test_routes import _code, _Served

migration = importlib.import_module(
    "oaf_api.m13_observability.migrations.versions.0007_telemetry_settings"
)

GOOD: dict[str, Any] = {
    "enabled": True,
    "endpoint": "https://otel.example.test:4318",
    "protocol": "http/protobuf",
}

# Each would let a credential ride in the setting, or turn export on with nowhere to send.
REFUSED: tuple[tuple[str, dict[str, Any]], ...] = (
    ("header field", {**GOOD, "headers": {"Authorization": "Bearer otel-PLANT"}}),
    ("user and password", {**GOOD, "endpoint": "https://user:otel-PLANT@otel.example.test"}),
    ("user alone", {**GOOD, "endpoint": "https://otel-PLANT@otel.example.test"}),
    ("query", {**GOOD, "endpoint": "https://otel.example.test/v1?token=otel-PLANT"}),
    ("fragment", {**GOOD, "endpoint": "https://otel.example.test/#otel-PLANT"}),
    ("whitespace", {**GOOD, "endpoint": "https://otel.example.test/ otel-PLANT"}),
    ("not http", {**GOOD, "endpoint": "ftp://otel.example.test"}),
    ("port out of range", {**GOOD, "endpoint": "https://otel.example.test:99999"}),
    ("port not a number", {**GOOD, "endpoint": "https://otel.example.test:otel-PLANT"}),
    ("port zero", {**GOOD, "endpoint": "https://otel.example.test:0"}),
    ("unknown protocol", {**GOOD, "protocol": "otel-PLANT"}),
    ("on with no endpoint", {"enabled": True, "endpoint": None, "protocol": "grpc"}),
    ("on with no protocol", {"enabled": True, "endpoint": "https://otel.example.test"}),
    ("switch missing", {"endpoint": "https://otel.example.test", "protocol": "grpc"}),
    ("not an object", ["otel-PLANT"]),  # type: ignore[dict-item]
)


class _AdmitsOperator:
    """M1's operator check, admitting: the route's handling of its body is what is under test.
    Who is admitted is measured with the real check in ``test_routes.py`` and
    ``tests/m01/test_operator.py``."""

    def __init__(self) -> None:
        self.asked = 0

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        self.asked += 1


async def test_export_is_off_until_an_operator_turns_it_on(
    harness: RealObservabilityHarness,
) -> None:
    stored = await harness.telemetry.stored()
    assert stored == TelemetrySettings(enabled=False, endpoint=None, protocol=None)
    assert export_settings(stored) is None
    # Nothing is installed for a disabled row, whoever asks.
    assert await start_telemetry("oaf-test", harness.engine) is False

    # Turned on and then off again: the endpoint may stay, and export is still off.
    op = await harness.operator_context()
    await harness.update_telemetry(op, GOOD)
    assert export_settings(await harness.telemetry.stored()) is not None
    await harness.update_telemetry(op, {**GOOD, "enabled": False})
    assert export_settings(await harness.telemetry.stored()) is None


@pytest.mark.parametrize(("case", "body"), REFUSED, ids=[c for c, _ in REFUSED])
async def test_a_setting_that_could_carry_a_credential_is_refused_and_changes_nothing(
    harness: RealObservabilityHarness, case: str, body: dict[str, Any]
) -> None:
    op = await harness.operator_context()
    await harness.update_telemetry(op, GOOD)
    with pytest.raises(ApiError) as refused:
        await harness.update_telemetry(op, body)
    assert refused.value.code == "telemetry.settings_invalid"
    assert refused.value.status == 400
    assert "otel-PLANT" not in repr(refused.value)
    assert (await harness.telemetry.stored()).model_dump() == GOOD


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://user:pass@otel.example.test",
        "https://otel.example.test/?token=x",
        "https://otel.example.test/#x",
        "https://otel.example.test/ x",
    ],
)
def test_the_table_refuses_a_credential_in_the_endpoint_whoever_writes(
    harness: RealObservabilityHarness, endpoint: str
) -> None:
    """The ``CHECK`` holds against a write that never went through the module: the superuser's."""
    with pytest.raises(psycopg.errors.CheckViolation):
        harness.su.execute(
            "UPDATE m13_observability.telemetry_settings SET endpoint = %s", (endpoint,)
        )


def test_the_table_refuses_an_enabled_row_with_nowhere_to_send(
    harness: RealObservabilityHarness,
) -> None:
    with pytest.raises(psycopg.errors.CheckViolation):
        harness.su.execute("UPDATE m13_observability.telemetry_settings SET enabled = true")


def test_the_table_has_no_column_a_header_could_be_put_in(
    harness: RealObservabilityHarness,
) -> None:
    rows = harness.su.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = 'm13_observability' AND table_name = 'telemetry_settings' "
        "ORDER BY ordinal_position"
    ).fetchall()
    assert [r[0] for r in rows] == ["only_row", "enabled", "endpoint", "protocol", "updated_at"]


def test_the_module_and_the_table_hold_one_endpoint_rule() -> None:
    """``ENDPOINT`` and the migration's ``CHECK`` pattern are the same expression, anchored."""
    assert f"^{ENDPOINT.pattern}$" == migration.ENDPOINT_PATTERN
    assert re.fullmatch(ENDPOINT, "http://collector:4317")
    assert re.fullmatch(ENDPOINT, "https://collector.internal/otlp")


@pytest.mark.parametrize(
    ("role", "reads"), [("oaf_app", True), ("oaf_auth", True), ("oaf_worker", False)]
)
def test_only_the_api_and_auth_logins_read_the_row(
    harness: RealObservabilityHarness, role: str, reads: bool
) -> None:
    held = harness.su.execute(
        "SELECT has_table_privilege(%s, 'm13_observability.telemetry_settings', 'SELECT')",
        (role,),
    ).fetchone()
    assert held is not None and held[0] is reads
    if reads:
        usage = harness.su.execute(
            "SELECT has_schema_privilege(%s, 'm13_observability', 'USAGE')", (role,)
        ).fetchone()
        assert usage is not None and usage[0] is True


async def test_the_route_refuses_a_header_field_with_the_contracts_code(
    harness: RealObservabilityHarness,
) -> None:
    async with await _Served(harness).__aenter__() as served:
        operator = _AdmitsOperator()
        served.app.state.operator_check = operator
        session = await served.bearer_for("a", "owner")

        served_good = await served.call("PUT", "/v1/operator/telemetry", ctx=session, body=GOOD)
        assert served_good.status_code == 200, served_good.text
        assert served_good.json() == GOOD

        with_header = {**GOOD, "headers": {"Authorization": "Bearer otel-PLANT"}}
        reply = await served.call("PUT", "/v1/operator/telemetry", ctx=session, body=with_header)
        assert (reply.status_code, _code(reply)) == (400, "telemetry.settings_invalid")
        assert "otel-PLANT" not in reply.text

        bearer = served._bearers[session.tenant_id]
        not_json = await served._client.put(
            "/v1/operator/telemetry",
            content=b"{not json",
            headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
        )
        assert (not_json.status_code, _code(not_json)) == (400, "telemetry.settings_invalid")

        read = await served.call("GET", "/v1/operator/telemetry", ctx=session)
        assert read.status_code == 200 and read.json() == GOOD
        assert operator.asked == 4


async def test_a_change_is_recorded_on_the_installation_stream_without_the_endpoint(
    harness: RealObservabilityHarness,
) -> None:
    op = await harness.operator_context()
    await harness.update_telemetry(op, GOOD)
    [entry] = [
        e for e in harness.installation_entries() if e.action == telemetry_module.AUDIT_ACTION
    ]
    assert (entry.scope, entry.tenant_id, entry.target_kind) == (
        "installation",
        None,
        "telemetry_settings",
    )
    assert entry.after == {"enabled": True, "protocol": "http/protobuf"}
    assert "otel.example.test" not in entry.model_dump_json()
    assert entry.actor.id == op.actor.id


class _FailingAudit:
    """An audit log whose write fails after the setting's ``UPDATE`` has run on the connection."""

    async def record_installation_audit(self, ctx: Any, entry: Any) -> None:
        raise RuntimeError("audit store unavailable")


async def test_a_failed_audit_write_stores_no_change(harness: RealObservabilityHarness) -> None:
    """The row and its installation entry are one transaction: no change without its entry."""
    op = await harness.operator_context()
    failing = telemetry_module.PostgresTelemetry(harness.engine, cast(Any, _FailingAudit()))
    with pytest.raises(RuntimeError):
        await failing.update_telemetry_settings(op, GOOD)
    assert await harness.telemetry.stored() == TelemetrySettings(enabled=False)
    assert not [
        e for e in harness.installation_entries() if e.action == telemetry_module.AUDIT_ACTION
    ]


async def test_a_process_with_no_audit_log_changes_nothing(
    harness: RealObservabilityHarness,
) -> None:
    op = await harness.operator_context()
    with pytest.raises(ApiError) as refused:
        await telemetry_module.PostgresTelemetry(harness.engine).update_telemetry_settings(op, GOOD)
    assert (refused.value.status, refused.value.code) == (503, "platform.unavailable")
    assert await harness.telemetry.stored() == TelemetrySettings(enabled=False)


_BROKEN = "https://otel-broken.example.test:4318"


def _plant_enabled(harness: RealObservabilityHarness) -> None:
    """A stored, enabled row, written past the module as an older release might have left it."""
    harness.su.execute(
        "UPDATE m13_observability.telemetry_settings "
        "SET enabled = true, endpoint = %s, protocol = 'grpc'",
        (_BROKEN,),
    )


def _exporters_refuse(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """``setup_telemetry`` raising, with the endpoint in its message, as an exporter refusing a
    stored value would; and a fresh once-per-process latch so the start really tries."""
    tried: list[str] = []

    def refuse(service: str, settings: Any, **_: Any) -> None:
        tried.append(service)
        raise ValueError(f"cannot export to {settings.endpoint}")

    monkeypatch.setattr(telemetry_module, "setup_telemetry", refuse)
    monkeypatch.setattr(telemetry_module, "_started", {"done": False})
    return tried


async def test_a_stored_endpoint_the_exporters_refuse_leaves_export_off(
    harness: RealObservabilityHarness,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _plant_enabled(harness)
    tried = _exporters_refuse(monkeypatch)
    with caplog.at_level(logging.WARNING):
        assert await start_telemetry("oaf-test", harness.engine) is False
    assert tried == ["oaf-test"]
    assert "export is off" in caplog.text
    assert "otel-broken" not in caplog.text


async def test_the_api_still_starts_with_a_stored_endpoint_the_exporters_refuse(
    harness: RealObservabilityHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``create_app``'s own start-up, run to the point where it serves, with the broken row."""
    _plant_enabled(harness)
    tried = _exporters_refuse(monkeypatch)
    served = _Served(harness)
    async with served.app.router.lifespan_context(served.app):
        assert tried == ["oaf-api"]
