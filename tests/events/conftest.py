# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``world`` fixture of the module event worker's tests (oaf-api#14).

A migrated database with a publisher, one buyer, the publisher's owners and admins (one reading
Spanish) and a builder who must not be mailed; email delivery configured on M13's queue; the real
internal listener (``create_internal_app``, the process the worker calls); and ``world.worker``, a
``Worker`` built by the production ``build_worker`` over the ``oaf_worker`` login, its internal
calls carried to that listener in place of the network.
"""

import asyncio
import contextvars
import hashlib
import uuid
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext
from oaf_kernel.db import create_engine
from oaf_kernel.ids import to_uuid
from pydantic import SecretStr

from oaf_api.app import create_internal_app
from oaf_api.events.reader import EventSource
from oaf_api.events.worker import Worker, build_worker
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m02.harness import RealM02Harness

WORKER_TOKEN = "event-worker-service-token-0123456789abcdef"


class _Process:
    """An app as another process: each request runs in an empty ``contextvars.Context``."""

    def __init__(self, app: FastAPI) -> None:
        self._app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await asyncio.create_task(self._app(scope, receive, send), context=contextvars.Context())


@dataclass(frozen=True)
class Mailed:
    to: str
    language: str


class World:
    def __init__(self, h: RealM02Harness) -> None:
        self.h = h
        self.su = h.su
        self._stack = AsyncExitStack()
        self.worker: Worker
        self.publisher: str
        self.buyer: str
        self._publisher_owner: TenantContext
        self._buyer_owner: str
        self._recipients: set[str] = set()
        self.admins: set[str] = set()
        self.others: set[str] = set()
        self._internal_token = SecretStr(WORKER_TOKEN)
        self._setup_jobs: set[Any] = set()

    async def start(self) -> None:
        h = self.h
        self.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES ('worker', %s)",
            (hashlib.sha256(WORKER_TOKEN.encode()).hexdigest(),),
        )
        self.su.execute(
            "UPDATE m13_observability.email_delivery SET configured = true, secret_id = %s, "
            "from_address = 'oaf@example.test', host = 'smtp.example.test', port = 587, "
            "tls = 'starttls' WHERE only_row",
            (uuid.uuid4(),),
        )
        self.su.commit()
        secrets = h.install.secrets_dir
        settings = Settings(
            env="dev",
            database_url=SecretStr(h.install.url("oaf_app", h.database)),
            master_key_dir=h.m03.key_dir,
            vault_service_password_file=secrets / "oaf_vault_service.password",
            notify_password_file=secrets / "oaf_notify.password",
        )
        internal = create_internal_app(settings)
        await self._stack.enter_async_context(internal.router.lifespan_context(internal))
        self.engine = create_engine(h.install.url("oaf_worker", h.database))
        self._stack.push_async_callback(self.engine.dispose)
        self.transport = httpx.ASGITransport(app=_Process(internal))
        self.worker, clients = build_worker(
            self.engine,
            SecretStr(WORKER_TOKEN),
            "http://api-internal.test:9000",
            internal_transport=self.transport,
        )
        for client in clients:
            self._stack.push_async_callback(client.aclose)

        self.publisher = await h.seed_tenant("Pub", is_publisher=True)
        self._publisher_owner = await h.member(self.publisher, "owner")
        second_owner = await h.member(self.publisher, "owner")
        admin_es = await h.member(self.publisher, "admin")
        admin_en = await h.member(self.publisher, "admin")
        builder = await h.member(self.publisher, "builder")
        es = await h.email_of(admin_es.actor.id)
        self.su.execute("UPDATE m01_identity.users SET language = 'es' WHERE email = %s", (es,))
        self.su.commit()
        self.spanish = es
        for ctx in (self._publisher_owner, second_owner, admin_es, admin_en):
            self._recipients.add(await h.email_of(ctx.actor.id))
        for ctx in (admin_es, admin_en):
            self.admins.add(await h.email_of(ctx.actor.id))
        self.others.add(await h.email_of(builder.actor.id))
        self.buyer = (
            await h.tenancy.create_buyer_tenant(self._publisher_owner, "Acme", "en")
        ).tenant.id
        self._buyer_owner = await h.user()
        await h.member(self.buyer, "owner", user=self._buyer_owner)
        self.others.add(await h.email_of(self._buyer_owner))
        # Seeding wrote ``tenancy.tenant.created`` for both workspaces, whose jobs give each its
        # default alert rules (oaf-api#54). They are setup, not the change under test: run them
        # here, and leave them out of ``event_jobs`` so each test sees only the jobs it caused.
        await self.worker.drain()
        self._setup_jobs = {
            r[0] for r in self.su.execute("SELECT id FROM oaf.jobs WHERE kind = 'event'").fetchall()
        }

    async def close(self) -> None:
        await self._stack.aclose()

    def worker_with(self, *sources: EventSource) -> Worker:
        """Another worker over the same login and listener, with ``sources`` wired in as emitters
        (oaf-api#37: M9's and M11's readers are their repositories' and not in this database)."""
        worker, clients = build_worker(
            self.engine,
            self._internal_token,
            "http://api-internal.test:9000",
            internal_transport=self.transport,
            extra_sources=sources,
        )
        for client in clients:
            self._stack.push_async_callback(client.aclose)
        return worker

    @property
    def publisher_owner(self) -> TenantContext:
        """A session of the publisher's first owner."""
        return self._publisher_owner

    async def publisher_deletes_buyer(self) -> None:
        await self.h.tenancy.delete_buyer_tenant(self._publisher_owner, self.buyer)

    async def buyer_owner_restores(self) -> None:
        session = await self.h.restore_session(self._buyer_owner, self.buyer)
        await self.h.tenancy.restore_current_tenant(session)

    async def buyer_owner_session(self) -> TenantContext:
        """A session of the buyer's one owner, in the buyer."""
        return await self.h.session(self._buyer_owner, self.buyer)

    async def buyer_owner_email(self) -> str:
        return await self.h.email_of(self._buyer_owner)

    def publisher_owner_and_admin_emails(self) -> set[str]:
        return set(self._recipients)

    def email_outbox(self, *, template: str) -> list[Mailed]:
        rows = self.su.execute(
            "SELECT to_address, language FROM m13_observability.outgoing_email "
            "WHERE template = %s ORDER BY created_at, id",
            (template,),
        ).fetchall()
        return [Mailed(r[0], r[1]) for r in rows]

    def email_bodies(self, *, template: str) -> dict[str, tuple[str, str]]:
        """``to -> (language, body)`` of every queued message of ``template``."""
        rows = self.su.execute(
            "SELECT to_address, language, body FROM m13_observability.outgoing_email "
            "WHERE template = %s",
            (template,),
        ).fetchall()
        return {r[0]: (r[1], r[2]) for r in rows}

    def rename_buyer(self, name: str) -> None:
        self.su.execute(
            "UPDATE m02_tenancy.tenants SET name = %s WHERE id = %s",
            (name, to_uuid(self.buyer, "ten")),
        )
        self.su.commit()

    def event_jobs(self) -> list[tuple[str, int, Any]]:
        """``(state, attempts, not_before)`` of every event job, oldest first."""
        rows = self.su.execute(
            "SELECT id, state, attempts, not_before FROM oaf.jobs WHERE kind = 'event' "
            "ORDER BY created_at, id"
        ).fetchall()
        return [(r[1], r[2], r[3]) for r in rows if r[0] not in self._setup_jobs]


@pytest.fixture
async def world(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[World]:
    h = RealM02Harness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    w = World(h)
    try:
        await w.start()
        yield w
    finally:
        await w.close()
        await h.close()
