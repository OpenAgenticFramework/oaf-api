# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's routes are served by the API process, and its health parts come from the modules that own
them (oaf-api#196). No database: building the app opens no connection, and the gate refuses a
request with no credential before anything is read."""

import asyncio
import json
import re
from typing import Any

import httpx as kernel_httpx  # the kernel's internal client raises httpx's errors, not httpx2's
import httpx2 as httpx
import pytest
from oaf_kernel.contracts.m03_vault import MasterKeyInfo, VaultHealth
from oaf_kernel.contracts.m09_orchestrator import QueueHealth
from oaf_kernel.contracts.m10_runner import RunnerCapacity
from oaf_kernel.contracts.m18_files import PurgeHealth
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api import app as app_module
from oaf_api.app import ProcessHealthSources, VaultNotConfigured, create_app
from oaf_api.settings import Settings

# A login that reaches nothing, as in tests/test_route_installers.py.
_URL = "postgresql://oaf_app@127.0.0.1:1/none"

M13_ROUTES = (
    ("GET", "/v1/audit"),
    ("GET", "/v1/audit/export"),
    ("GET", "/v1/usage"),
    ("GET", "/v1/operator/email-delivery"),
    ("PUT", "/v1/operator/email-delivery"),
    ("POST", "/v1/operator/email-delivery/test"),
    ("GET", "/v1/operator/health"),
    ("GET", "/v1/operator/audit"),
    ("GET", "/v1/operator/telemetry"),
    ("PUT", "/v1/operator/telemetry"),
    ("GET", "/v1/alert-rules"),
    ("POST", "/v1/alert-rules"),
    ("PATCH", "/v1/alert-rules/{alert_rule_id}"),
    ("DELETE", "/v1/alert-rules/{alert_rule_id}"),
    ("GET", "/v1/alerts"),
)


def _app() -> Any:
    return create_app(Settings(env="dev", database_url=SecretStr(_URL)), forwards=False)


def test_create_app_mounts_every_m13_route() -> None:
    # The app's own schema, not ``app.routes``: an included router is one opaque entry there.
    served = {
        (method.upper(), path)
        for path, operations in _app().openapi()["paths"].items()
        for method in operations
    }
    missing = [r for r in M13_ROUTES if r not in served]
    assert not missing, f"create_app does not serve {missing}"


@pytest.mark.parametrize(("method", "path"), M13_ROUTES, ids=[f"{m}:{p}" for m, p in M13_ROUTES])
async def test_an_m13_route_answers_the_gate_not_404(method: str, path: str) -> None:
    """401 from the gateway, which is what a mounted route answers a caller with no credential. An
    unmounted one answers 404, which is what the API process answered before oaf-api#196."""
    transport = httpx.ASGITransport(app=_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        reply = await client.request(method, path)
    assert reply.status_code == 401, reply.text
    assert reply.json()["error"]["code"] == "auth.unauthenticated"


class _Vault:
    def __init__(self, health: VaultHealth) -> None:
        self.health = health
        self.reads = 0

    async def vault_health(self) -> VaultHealth:
        self.reads += 1
        return self.health

    async def master_key_infos(self, ctx: Any) -> list[MasterKeyInfo]:
        raise AssertionError("health reads vault_health only")

    async def export_sealed_backup(self, ctx: Any, key_id: str, passphrase: SecretStr) -> bytes:
        raise AssertionError("health reads vault_health only")

    async def confirm_backup(self, ctx: Any, sealed: bytes, passphrase: SecretStr) -> MasterKeyInfo:
        raise AssertionError("health reads vault_health only")


class _Rates:
    async def provider_error_rates(self) -> dict[str, float]:
        return {"openai": 0.25}


def _health(*, backup_confirmed: bool, pending: int) -> VaultHealth:
    return VaultHealth(
        key_file_ok=True,
        missing_key_id=None,
        backup_confirmed=backup_confirmed,
        rotation=None,
        retired_backups_to_destroy=[],
        deletion_bound_days=400,
        pending_signup_keys_over_5_min=pending,
    )


async def test_the_vault_part_and_the_pending_count_are_m3s_own_answer() -> None:
    vault = _Vault(_health(backup_confirmed=False, pending=3))
    sources = ProcessHealthSources(vault, _Rates())
    part = await sources.vault_health()
    assert part["backup_confirmed"] is False  # so ModuleHealth raises the backup warning
    assert part["pending_signup_keys_over_5_min"] == 3
    assert await sources.signup_keys_pending() == 3
    assert await sources.provider_error_rates() == {"openai": 0.25}


async def test_auth_health_reports_nothing_rather_than_a_healthy_looking_answer() -> None:
    """M1 has no ``auth_health`` in this process yet. An empty part says nobody reported; a part
    with ``plain_http: false`` would claim a check that never ran."""
    sources = ProcessHealthSources(_Vault(_health(backup_confirmed=True, pending=0)), _Rates())
    assert await sources.auth_health() == {}


async def test_no_vault_configured_is_503_not_zero_pending() -> None:
    """Without a vault the pending count cannot be read. Zero would be a number an operator acts
    on, so the page answers as the operator vault routes in the same process do."""
    sources = ProcessHealthSources(VaultNotConfigured(), _Rates())
    for read in (sources.vault_health, sources.signup_keys_pending):
        with pytest.raises(ApiError) as caught:
            await read()
        assert (caught.value.status, caught.value.code) == (503, "vault.unavailable")


def test_the_public_audit_record_has_no_tenant_id_in_the_document() -> None:
    """Section 3: the public ``AuditRecord`` is every entry field except ``tenant_id``. Checked on
    both pages that answer it, through every schema they reach, not only on the entry's own."""
    document = _app().openapi()
    schemas = document["components"]["schemas"]

    def reached(name: str, seen: set[str]) -> set[str]:
        if name in seen:
            return seen
        seen.add(name)
        text = json.dumps(schemas[name])
        for ref in re.findall(r'"#/components/schemas/([^"]+)"', text):
            reached(ref, seen)
        return seen

    for path in ("/v1/audit", "/v1/operator/audit"):
        ok = document["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]
        root = ok["schema"]["$ref"].rsplit("/", 1)[1]
        names = reached(root, set())
        assert {"AuditRecordPage", "AuditRecord", "AuditEntry"} <= names, (path, names)
        assert all("tenant_id" not in json.dumps(schemas[n]) for n in names), path


# --- phase 2 parts (oaf-api#36) ------------------------------------------------------------------


class _Runner:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.asked = 0

    async def capacity(self, request: Any) -> Any:
        self.asked += 1
        if isinstance(self.answer, BaseException):
            raise self.answer
        if self.answer == "slow":
            await asyncio.sleep(5)
        return self.answer


class _Orchestrator:
    def __init__(self, answer: Any) -> None:
        self.answer = answer

    async def queue_health(self, request: Any) -> Any:
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


class _Purges:
    def __init__(self, answer: Any) -> None:
        self.answer = answer

    async def purge_health(self) -> Any:
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


_CAPACITY = RunnerCapacity(
    boxes_running=1, capacity=4, failing_boxes=0, installation_wide_egress_entries=0
)


def _sources(**parts: Any) -> ProcessHealthSources:
    return ProcessHealthSources(
        _Vault(_health(backup_confirmed=True, pending=0)), _Rates(), **parts
    )


async def test_a_process_with_no_way_to_ask_reports_no_phase_2_part() -> None:
    """No service token means no internal client: nothing reported, never zero."""
    sources = _sources()
    assert await sources.runner_capacity() is None
    assert await sources.queue_health() is None
    assert await sources.purge_health() is None


async def test_each_phase_2_part_is_the_modules_own_answer() -> None:
    sources = _sources(
        runner=_Runner(_CAPACITY),
        orchestrator=_Orchestrator(QueueHealth(depth=3, oldest_wait_s=None)),
        purges=_Purges(PurgeHealth(stalled=1, failed_attempts=2)),
    )
    assert await sources.runner_capacity() == _CAPACITY
    assert await sources.queue_health() == QueueHealth(depth=3, oldest_wait_s=None)
    assert await sources.purge_health() == PurgeHealth(stalled=1, failed_attempts=2)


@pytest.mark.parametrize(
    "failure",
    [
        kernel_httpx.ConnectError("runner down"),
        ApiError("auth.forbidden", status=403),
        ApiError("platform.unavailable", status=503),
    ],
    ids=["unreachable", "refused", "unavailable"],
)
async def test_a_part_that_could_not_be_asked_is_none_not_zero(failure: Exception) -> None:
    sources = _sources(
        runner=_Runner(failure), orchestrator=_Orchestrator(failure), purges=_Purges(failure)
    )
    assert await sources.runner_capacity() is None
    assert await sources.queue_health() is None
    assert await sources.purge_health() is None


async def test_a_runner_that_does_not_answer_in_time_is_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module, "HEALTH_PART_DEADLINE_S", 0.05)
    runner = _Runner("slow")
    assert await _sources(runner=runner).runner_capacity() is None
    assert runner.asked == 1
