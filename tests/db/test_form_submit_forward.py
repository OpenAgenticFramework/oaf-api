# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``submitPendingActionForm`` through the gateway, on Postgres 16 (M09 section 3).

``oaf-orchestrator`` serves the operation, and its own suite holds what a submit does to the run
(``tests/db/test_human_nodes.py`` there). What is this repository's is the way there: the answer
arrives whole, and the identity sent with it is one the database resolves to the person who
answered. So the stub does what ``oaf-orchestrator`` does with the headers -- it scopes a
transaction to the forwarded credential -- and records who the database says that is. The gateway
reads the action before it forwards an answer (OpenAgenticFramework#667), as the same person, so the
stub answers that read with a workflow's form, which names no connection.
"""

import hashlib
import json
from typing import Any

import httpx
import psycopg
import pytest
from oaf_kernel.db.engine import create_engine
from oaf_kernel.db.scope import scope_transaction
from oaf_kernel.ids import new_id
from oaf_kernel.internal.identity import parse_on_behalf_of
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m12_outside_doors.rate_limit import AddressRateLimiter, PostgresRateLimiter
from oaf_api.settings import Settings
from tests.contract.test_m12_real import _superuser
from tests.db.conftest import Install, url_for
from tests.m12.harness import RealM12Harness
from tests.m12.test_forward import _streamed

SERVICE_TOKEN = "planted-service-token-0123456789"
RUN = new_id("run")
SCHEMA = {"type": "object", "properties": {"name": {"type": "string"}}}
ANSWER = {"values": {"name": "Ada", "copies": 3}, "comment": "filled"}


@pytest.mark.parametrize("kind", ["session", "api_key"])
async def test_a_form_answer_reaches_the_orchestrator_as_the_person_who_gave_it(
    install: Install, fresh_db: str, kind: Any
) -> None:
    app_url = install.url("oaf_app", fresh_db)
    admin_url = url_for(*_superuser(), fresh_db)
    people = RealM12Harness(app_url, admin_url)
    engine = create_engine(app_url)
    seen: list[dict[str, Any]] = []

    async def orchestrator(request: httpx.Request) -> httpx.Response:
        digest, tenant = parse_on_behalf_of(request.headers["oaf-on-behalf-of"])
        async with scope_transaction(engine, SecretStr(digest), tenant) as (conn, resolved):
            row = (
                await conn.execute(text("SELECT oaf.current_tenant(), oaf.current_subject()"))
            ).one()
        seen.append(
            {
                "call": (request.method, request.url.host, request.url.path),
                "authorization": request.headers.get_list("authorization"),
                "body": json.loads(request.content) if request.content else None,
                "kind": resolved,
                "tenant": row[0],
                "subject": row[1],
            }
        )
        status, answer = 422, {"error": {"code": "pending_action.form_invalid"}}
        if request.method == "GET":
            status, answer = 200, {"kind": "form", "form_schema": SCHEMA, "created_by_run": RUN}
        # Streamed, as a real upstream's body is: the gateway passes it on as it arrives.
        return httpx.Response(
            status,
            headers={"content-type": "application/json"},
            content=_streamed(json.dumps(answer)),
        )

    gateway = ApiGateway(
        identity=people.identity,
        setup=people.origins,
        rate_limiter=PostgresRateLimiter(engine),
        address_limiter=AddressRateLimiter(people.clock.now),
        clock=people.clock.now,
        release="test",
        http=httpx.AsyncClient(transport=httpx.MockTransport(orchestrator)),
        service_token=SecretStr(SERVICE_TOKEN),
    )
    settings = Settings(
        env="dev", database_url=app_url, orchestrator_url="http://orchestrator.internal"
    )
    app = create_app(settings, gateway=gateway)
    action = new_id("pact")
    path = f"/v1/pending-actions/{action}/submit"
    try:
        person = await people.credential("A", kind)
        colleague = await people.credential("A", kind)  # another person of the same workspace
        outsider = await people.credential("B", kind)
        everyone = (person, colleague, outsider)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
        ) as client:
            nobody = await client.post(path, json=ANSWER)
            assert nobody.status_code == 401, nobody.text
            assert seen == []  # refused in front, with a call below that does go through
            replies = [
                await client.post(
                    path,
                    json=ANSWER,
                    headers={"Authorization": f"Bearer {who.value.get_secret_value()}"},
                )
                for who in everyone
            ]
    finally:
        await engine.dispose()
        await people.aclose()

    # The orchestrator's own refusal comes back unchanged.
    assert [(r.status_code, r.json()["error"]["code"]) for r in replies] == [
        (422, "pending_action.form_invalid")
    ] * 3
    # Who each bearer belongs to, read as the superuser from the credential rows themselves.
    with psycopg.connect(admin_url) as c:
        owners = [
            c.execute(
                "SELECT tenant_id, subject_id FROM oaf.credentials WHERE hash = %s",
                (hashlib.sha256(who.value.get_secret_value().encode()).hexdigest(),),
            ).fetchone()
            for who in everyone
        ]
    # The read and then the answer, each as the person who answers.
    assert [(call["tenant"], call["subject"]) for call in seen] == [
        owner for owner in owners for _ in range(2)
    ]
    assert len({owner[1] for owner in owners if owner is not None}) == 3
    action_path = path.removesuffix("/submit")
    for read, answered in zip(seen[::2], seen[1::2], strict=True):
        assert read["call"] == ("GET", "orchestrator.internal", action_path)
        assert answered["call"] == ("POST", "orchestrator.internal", path)
        assert (read["body"], answered["body"]) == (None, ANSWER)
    for call in seen:
        assert call["authorization"] == [f"Service {SERVICE_TOKEN}"]
        assert call["kind"] == kind
