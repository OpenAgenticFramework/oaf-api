# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The runner's box-start reads over the real listeners (oaf-kernel#185): one harness for
``M05RunnerPackagesSuite``, ``M18PackageObjectsSuite`` and ``RunnerBoxStartSuite``.

Below the listener is ``RealToolsHarness``: the real catalogue, the real trust policy over M3's real
installation root, and the real extension install storing through M18's operator path into a real
installation store on disk. On top of it, ``tests/runner_listener.py``'s listener, with M5's and
M18's contracts mounted by their production ``mount`` over the same ``RunPackageMounts`` the
process builds, called as service ``runner`` under real ``run`` credentials that M1's real resolver
admits.

**M9's pins are the one stand-in.** ``get_run_pins`` is oaf-orchestrator's, another repository;
``PlantedRunPins`` answers it for the runs this harness made, as ``OrchestratorRunPins`` reads
oaf-orchestrator's answer: the run's own pins, and none for a run it does not know or one of
another tenant. ``tests/m05/test_run_packages.py`` holds ``OrchestratorRunPins`` to that reading.

``put_package`` (M18's suite) stores the objects exactly as install does -- the archive under the
package's identity digest, each envelope under ``sha256:`` of its bytes, through M18's operator path
-- and records them as that package's in M5's table, as the cluster administrator, because the
suite's packages are not signed and install would refuse them. The object rows and bytes are the
real ones.
"""

import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import ToolsInternalV1, TrustRoot
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m18_files import FilesInternalV1, InstallationObjectKind
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.internal import idempotency_key
from oaf_kernel.testing.m18_files import StoredPackage

from oaf_api.m05_tools import internal as m05_internal
from oaf_api.m05_tools.api_catalogue import PostgresApiCatalogue
from oaf_api.m05_tools.catalogue import PostgresToolCatalogue
from oaf_api.m05_tools.mcp_routes import McpServerRoutes
from oaf_api.m05_tools.refresh_worker import OAuthRefreshWorker
from oaf_api.m05_tools.release_generations import PostgresReleaseGenerations
from oaf_api.m05_tools.run_packages import RunPackageMounts
from oaf_api.m18_files import internal as m18_internal
from oaf_api.m18_files.paths import installation_path
from tests.dbsupport import Install
from tests.m05.catalogue_harness import PlantedDocuments
from tests.m05.harness import RealConnectionsHarness, RealToolsHarness, token_answer
from tests.runner_listener import RunnerListener

__all__ = [
    "PackageObjectsHarness",
    "PlantedRunPins",
    "PlantedRunTools",
    "RealRunnerAttentionHarness",
    "RealRunnerBoxStartHarness",
    "RealRunnerMcpHarness",
]

_PUBLISHER = "planted"


class PlantedRunPins:
    """``M09.get_run_pins`` for the harness's runs: run id -> (tenant id, its package pins)."""

    def __init__(self) -> None:
        self.runs: dict[str, tuple[str, list[PackagePin]]] = {}
        self.asked: list[str] = []

    async def packages(self, ctx: TenantContext) -> list[PackagePin]:
        self.asked.append(ctx.actor.id)
        found = self.runs.get(ctx.actor.id)
        if found is None or found[0] != ctx.tenant_id:
            return []
        return list(found[1])


class PlantedRunTools:
    """The tool ids each of the harness's runs' versions pins (oaf-kernel#192): (tenant id, run
    id) -> tool ids, so a run of another tenant with the same id has none; ``M09.get_run_pins``
    then M6's frozen agent in production (``OrchestratorRunTools``)."""

    def __init__(self) -> None:
        self.runs: dict[tuple[str, str], frozenset[str]] = {}

    async def tool_ids(self, ctx: TenantContext) -> frozenset[str]:
        return self.runs.get((ctx.tenant_id, ctx.actor.id), frozenset())


class _NoRunFiles:
    """M18's file operations, which no box-start suite calls."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"a box-start suite reached PostgresFiles.{name}")


class RealRunnerBoxStartHarness(RealToolsHarness):
    def __init__(self, install: Install, database: str, key_dir: Path, files_dir: Path) -> None:
        super().__init__(install, database, key_dir, files_dir)
        self.pins = PlantedRunPins()
        self.catalogue_documents = PlantedDocuments()
        self.run_tools = PlantedRunTools()
        self._runs: dict[tuple[str, str], TenantContext] = {}
        self._names: dict[str, PackagePin] = {}  # identity digest -> its pin (put_package)

    async def start(self) -> None:
        await super().start()
        # The box-start suite names ``tools()`` a step; the parent keeps the catalogue under the
        # same name. Moved aside so the method is the one found (the parent's ``audit`` reading).
        self.catalogue: PostgresToolCatalogue = self.__dict__.pop("tools")
        self.listener = RunnerListener(self.engine, self.database)
        run_packages = RunPackageMounts(self.pins, self.catalogue)
        self.mcp_routes = McpServerRoutes(self.engine, self.run_tools, assignments=self.connections)
        # M9's read of an assistant's catalogue import card (oaf-kernel#296).
        self.api_catalogue = PostgresApiCatalogue(
            self.engine,
            self.audit_log,
            self.m01.authorizer,
            self.openapi,
            documents=self.catalogue_documents,
        )
        m05_internal.mount(
            self.listener.app.state.internal,
            connections=self.connections,
            packages=run_packages,
            trust=self.trust,
            mcp=self.mcp_routes,
            tools=self.catalogue,
            generations=PostgresReleaseGenerations(self.engine),
            catalogue=self.api_catalogue,
        )
        m18_internal.mount(
            self.listener.app.state.internal,
            files=_NoRunFiles(),  # type: ignore[arg-type]
            packages=run_packages,
            objects=self.objects,
        )

    async def close(self) -> None:
        await self.listener.close()
        await super().close()

    # --- the callers --------------------------------------------------------------------------

    def internal(self) -> Any:
        """``ToolsInternalV1`` for M5's suite; ``PackageObjectsHarness`` answers ``files`` under
        this name for M18's."""
        return self.tools()

    def tools(self) -> ToolsInternalV1:  # type: ignore[override]
        client: ToolsInternalV1 = self.listener.client(ToolsInternalV1)
        return client

    def files(self) -> FilesInternalV1:
        client: FilesInternalV1 = self.listener.client(FilesInternalV1)
        return client

    async def trust_policy(self) -> TrustRoot:
        return await self.trust.get_trust_policy()

    # --- runs and their pins -------------------------------------------------------------------

    async def run_context(  # type: ignore[override]
        self, tenant: str, packages: list[PackagePin]
    ) -> TenantContext:
        """A fresh run of ``tenant`` whose version pins exactly ``packages``, and its credential."""
        return await self.new_run(tenant, packages)

    async def new_run(self, tenant: str, packages: list[PackagePin]) -> TenantContext:
        ctx = await self.context(tenant, "run")
        self.pins.runs[ctx.actor.id] = (ctx.tenant_id, list(packages))
        self._runs[(tenant, ctx.actor.id)] = ctx
        return ctx

    async def run(self, tenant: str, pins: list[str]) -> str:
        """M18's suite: a run pinning the packages ``put_package`` stored under these digests."""
        ctx = await self.new_run(tenant, [self._names[d] for d in pins])
        return ctx.actor.id

    # --- M18's package objects ------------------------------------------------------------------

    async def put_package(
        self, identity: str, archive: bytes, signatures: list[bytes], certificates: list[bytes]
    ) -> StoredPackage:
        op = await self.operator_context()
        await self.objects.put_installation_object_as_operator(
            op, "extension_archive", identity, _one(archive)
        )
        envelopes = []
        for raw in [*signatures, *certificates]:
            handle = "sha256:" + hashlib.sha256(raw).hexdigest()
            await self.objects.put_installation_object_as_operator(
                op, "extension_signature", handle, _one(raw)
            )
            envelopes.append(handle)
        sigs, certs = envelopes[: len(signatures)], envelopes[len(signatures) :]
        name = "pkg-" + identity.removeprefix("sha256:")[:12]
        self.su.execute(
            "INSERT INTO m05_tools.installation_packages (publisher, name, version, "
            "identity_digest, manifest, archive_object, signature_objects, certificate_objects, "
            "signer, installed_by) VALUES (%s, %s, '1.0.0', %s, %s, %s, %s, %s, %s, 'operator')",
            (
                _PUBLISHER,
                name,
                identity,
                json.dumps({"name": f"{_PUBLISHER}/{name}"}),
                identity,
                sigs,
                certs,
                json.dumps({"key_id": "planted"}),
            ),
        )
        self._names[identity] = PackagePin(
            package=f"{_PUBLISHER}/{name}", version="1.0.0", identity_digest=identity
        )
        return StoredPackage(identity=identity, signatures=tuple(sigs), certificates=tuple(certs))

    async def corrupt(self, kind: InstallationObjectKind, identity_digest: str) -> None:
        """One byte of the stored object changed in place, the recorded digest untouched."""
        row = self.su.execute(
            "SELECT id FROM m18_files.installation_objects "
            "WHERE kind = %s AND identity_digest = %s",
            (kind, identity_digest),
        ).fetchone()
        if row is None:
            raise ApiError("installation_object.not_found", status=404)
        path = self.files_dir / installation_path(kind, row[0])
        data = bytearray(path.read_bytes())
        data[-1] ^= 0x01
        path.write_bytes(bytes(data))


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


class PackageObjectsHarness(RealRunnerBoxStartHarness):
    """``M18PackageObjectsHarness``: the same harness, with M18's names for its steps."""

    def internal(self) -> FilesInternalV1:
        return self.files()

    async def run_context(  # type: ignore[override]
        self, tenant: str, run_id: str
    ) -> TenantContext:
        return self._runs[(tenant, run_id)]


class RealRunnerMcpHarness(RealRunnerBoxStartHarness):
    """``M05RunnerMcpHarness`` (oaf-kernel#192): the same listener, with a run whose version pins
    the given tool ids, and the real registration path for servers."""

    async def run_context(  # type: ignore[override]
        self, tenant: str, tool_ids: list[str]
    ) -> TenantContext:
        ctx = await self.context(tenant, "run")
        self.run_tools.runs[(ctx.tenant_id, ctx.actor.id)] = frozenset(tool_ids)
        return ctx

    def internal(self) -> ToolsInternalV1:  # type: ignore[override]
        return self.tools()


class _CountingTokens:
    """The harness's ``FakeTokenEndpoint`` as the refresh reaches it, counting each refresh
    against the connection whose job asked (the job credential's subject is the job row, which
    names it) and answering each with a new access token, or the refusal a test scripted."""

    def __init__(self, harness: "RealRunnerAttentionHarness") -> None:
        self._harness = harness
        self._inner = harness.tokens
        self.refreshes: dict[str, int] = {}
        self.scripted: dict[str, str] = {}

    async def exchange(self, flow_id: str, token_url: str, form: Any) -> Any:
        return await self._inner.exchange(flow_id, token_url, form)

    async def refresh(self, ctx: TenantContext, token_url: str, form: Any) -> Any:
        row = self._harness.su.execute(
            "SELECT connection_id FROM oaf.jobs WHERE id = %s", (to_uuid(ctx.actor.id, "job"),)
        ).fetchone()
        assert row is not None, "a refresh outside a refresh job"
        connection_id = from_uuid(row[0], "conn")
        n = self.refreshes.get(connection_id, 0) + 1
        self.refreshes[connection_id] = n
        if self.scripted.pop(connection_id, "refreshed") == "failed":
            self._inner.answer = token_answer(400, b'{"error": "invalid_grant"}')
        else:
            body = {"access_token": f"ya29.refreshed-{connection_id}-{n}", "expires_in": 3600}
            self._inner.answer = token_answer(200, json.dumps(body).encode())
        return await self._inner.refresh(ctx, token_url, form)


class _KeyedTools:
    """A listener client that binds a fresh idempotency key to each call, as a broker does for
    each request it makes: both operations are mutating, and the client refuses one unkeyed."""

    def __init__(self, client: ToolsInternalV1) -> None:
        self._client = client

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._client, name)

        async def keyed(*args: Any, **kwargs: Any) -> Any:
            with idempotency_key(f"broker:{name}:{uuid.uuid4().hex}"):
                return await method(*args, **kwargs)

        return keyed


class RealRunnerAttentionHarness(RealRunnerBoxStartHarness):
    """``M05RunnerAttentionHarness`` (oaf-api#554, M05 amendment of 2026-11-20): the same runner
    listener with ``ToolsInternalV1`` mounted by its production ``mount``, called as service
    ``runner`` under real ``run`` credentials whose recorded scope binds the given connections.

    The on-use refresh is the production one end to end: ``request_token_refresh`` records the
    run, A19 queues the job as the API login, and ``OAuthRefreshWorker`` takes it with a real
    bound ``job`` credential and refreshes through ``RunnerTokenEndpoint`` over the kernel's
    in-memory ``oaf-runner``. The provider at the end of it is ``_CountingTokens``."""

    async def start(self) -> None:
        await super().start()
        self.counting = _CountingTokens(self)
        self.oauth._tokens = self.counting  # the provider this harness counts
        self.connections.use_refresh_queue(OAuthRefreshWorker(self.engine, self.connections))

    def internal(self) -> ToolsInternalV1:  # type: ignore[override]
        keyed: ToolsInternalV1 = _KeyedTools(self.tools())  # type: ignore[assignment]
        return keyed

    async def run_context(  # type: ignore[override]
        self, tenant: str, connection_ids: list[str]
    ) -> TenantContext:
        return await RealConnectionsHarness.run_context(self, tenant, connection_ids)

    async def create_consented_oauth_connection(self, ctx: TenantContext) -> str:
        setup = await self.create_oauth_connection(ctx)
        done = await self.oauth_callback(await self.oauth_start(ctx, setup.connection_id))
        assert done.error_code is None
        return setup.connection_id

    async def script_refresh_outcome(self, connection_id: str, outcome: str) -> None:
        self.counting.scripted[connection_id] = outcome

    async def provider_refreshes(self, connection_id: str) -> int:
        return self.counting.refreshes.get(connection_id, 0)

    async def access_token(self, connection_id: str) -> str | None:
        """What M3 holds for the connection now, read back through M5's own door as an admin."""
        row = self.su.execute(
            "SELECT secret_id FROM m05_tools.connections WHERE id = %s",
            (to_uuid(connection_id, "conn"),),
        ).fetchone()
        if row is None or row[0] is None:
            return None
        tenant = self.su.execute(
            "SELECT tenant_id FROM m05_tools.connections WHERE id = %s",
            (to_uuid(connection_id, "conn"),),
        ).fetchone()
        assert tenant is not None
        admin = await self.admin_of(from_uuid(tenant[0], "ten"))
        value = await self.vault.for_module("M5").use_secret(
            admin, from_uuid(row[0], "sec"), "connection_test"
        )
        token = value.fields.get("access_token")
        return None if token is None else token.get_secret_value()

    async def status(self, connection_id: str) -> str:
        row = self.su.execute(
            "SELECT status FROM m05_tools.connections WHERE id = %s",
            (to_uuid(connection_id, "conn"),),
        ).fetchone()
        assert row is not None
        return str(row[0])
