# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Exit check E3: neither tenant reads the other's files through the API or a signed link
(oaf-api#38, Phase 2 Task 13).

**Everything is real.** The application is ``create_app`` over this suite's database with a real
vault (the world's master key) and a real object store on disk, so a signed link is signed with
the installation's link-signing key, a file's bytes are sealed under its tenant's file key, and
every bearer -- the owner's session, an API key, and a run credential minted by M1's A13 for one
of the tenant's runs -- is admitted by M1's real resolver. Each tenant's files are created and
uploaded through the API itself: one owned by its agent (written under its session), one owned by
its run (written under the run credential), and one left pending.

**What is asked, mirrored for both tenants:**

* every file operation of the document, under each of the caller's three credentials, naming the
  other tenant's file ids and owners -- answered exactly as an id that names nothing, and the other
  tenant's files unchanged afterwards;
* the other tenant's download link with the caller's ids swapped in (path, link id, signature);
* the other tenant's link presented after its issuing credential is revoked;
* the other tenant's upload link redeemed twice;
* a run credential after the next claim superseded it, and with the other tenant's part spliced in;
* every answer the caller received -- body and headers -- searched for the other tenant's planted
  bytes, file ids, file names, link ids and the world's planted values.

The operations exercised are reconciled against ``openapi/v1.json``: every operation under
``/v1/files`` is called, and the count of ``GET`` operations exercised equals the document's.

**The controls are in this file**, each defeating one wall and watching the sweep fail: M18's
``files`` policy loosened to ``USING (true)``, and a planted route that serves a file under its
owner's own credential whoever asks. The pairings inside each test (the same call on the caller's
own file is admitted; the victim's own unaltered link serves its bytes) keep a sweep that refused
everybody from passing.

Triggers (M11) are not here: no trigger operation and no ``m11_triggers`` table is on this tree's
``main`` yet, so their cases are owed with oaf-api#38 kept open for them.
"""

import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.openapi_document import checked_in_text
from oaf_api.settings import Settings
from tests.isolation.conftest import Tenant, World

FILES_PREFIX = "/v1/files"
CREDENTIALS = ("session", "api_key", "run")


# ------------------------------------------------------------------------------- the world


@dataclass
class Holdings:
    """One tenant's files, made through the API, and everything of them the other must not see."""

    tenant: Tenant
    agent_file: str
    agent_name: str
    run_file: str
    run_name: str
    pending_file: str
    agent_bytes: bytes = field(repr=False)
    run_bytes: bytes = field(repr=False)
    # A download link to ``agent_file``, issued by the owner's session: path and query.
    get_link: str = field(repr=False)

    def bearer(self, credential: str) -> str:
        return {
            "session": self.tenant.session_bearer,
            "api_key": self.tenant.api_key_bearer,
            "run": self.tenant.run_bearer,
        }[credential]

    @property
    def secrets(self) -> dict[str, str]:
        """By label, never by value (``Reply.carries`` in the API suite has why)."""
        link = parse_qs(urlsplit(self.get_link).query)
        return {
            **self.tenant.planted_values,
            "agent file id": self.agent_file,
            "agent file name": self.agent_name,
            "run file id": self.run_file,
            "run file name": self.run_name,
            "pending file id": self.pending_file,
            "agent file bytes": self.agent_bytes.decode(),
            "run file bytes": self.run_bytes.decode(),
            "download link id": link["link"][0],
            "download link secret": link["secret"][0],
            "run id": self.tenant.run_id,
        }


@dataclass
class FilesWorld:
    world: World
    app: FastAPI
    client: httpx.AsyncClient
    a: Holdings
    b: Holdings

    def other(self, mine: Holdings) -> Holdings:
        return self.b if mine is self.a else self.a


def _settings(world: World, files_dir: Path) -> Settings:
    secrets = world.install.secrets_dir
    return Settings(
        env="dev",
        database_url=SecretStr(world.install.url("oaf_app", world.database)),
        master_key_dir=world.vault.key_dir,
        vault_service_password_file=secrets / "oaf_vault_service.password",
        notify_password_file=secrets / "oaf_notify.password",
        files_dir=files_dir,
        rate_limit_per_address=10_000,
        rate_limit_per_api_key=10_000,
        rate_limit_per_tenant=10_000,
    )


def _local(url: str) -> str:
    """A link as this suite's client presents it: its path and query, whatever the origin."""
    parts = urlsplit(url)
    return f"{parts.path}?{parts.query}"


def _auth(bearer: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {bearer}"}


async def _upload(client: httpx.AsyncClient, link: str, data: bytes) -> httpx.Response:
    return await client.put(_local(link), content=data)


async def _make_file(
    client: httpx.AsyncClient, bearer: str, owner: dict[str, str], name: str, data: bytes | None
) -> str:
    created = await client.post(
        FILES_PREFIX,
        headers=_auth(bearer),
        json={
            "owner": owner,
            "name": name,
            "content_type": "text/plain",
            "size": len(data or b"x"),
        },
    )
    assert created.status_code == 201, (created.status_code, created.text)
    body = created.json()
    if data is not None:
        stored = await _upload(client, body["upload"]["url"], data)
        assert stored.status_code == 200, (stored.status_code, stored.text)
        assert stored.json()["state"] == "stored"
    return str(body["file"]["id"])


async def _hold(client: httpx.AsyncClient, tenant: Tenant) -> Holdings:
    tag = uuid.uuid4().hex[:10]
    agent_bytes = f"PLANTED-BYTES-{tenant.label}-agent-{tag}".encode()
    run_bytes = f"PLANTED-BYTES-{tenant.label}-run-{tag}".encode()
    agent_name = f"{tenant.marker}-agent-{tag}.txt"
    run_name = f"{tenant.marker}-run-{tag}.txt"
    agent = {"kind": "agent", "id": tenant.agent_id}
    run = {"kind": "run", "id": tenant.run_id}
    agent_file = await _make_file(client, tenant.session_bearer, agent, agent_name, agent_bytes)
    run_file = await _make_file(client, tenant.run_bearer, run, run_name, run_bytes)
    pending = await _make_file(client, tenant.session_bearer, agent, f"{tenant.marker}-p", None)
    issued = await client.post(
        f"{FILES_PREFIX}/{agent_file}/download-link", headers=_auth(tenant.session_bearer)
    )
    assert issued.status_code == 200, (issued.status_code, issued.text)
    get_link = _local(issued.json()["url"])
    # The pairing every link case leans on: the owner's own link serves the owner's bytes.
    served = await client.get(get_link)
    assert (served.status_code, served.content) == (200, agent_bytes)
    return Holdings(
        tenant=tenant,
        agent_file=agent_file,
        agent_name=agent_name,
        run_file=run_file,
        run_name=run_name,
        pending_file=pending,
        agent_bytes=agent_bytes,
        run_bytes=run_bytes,
        get_link=get_link,
    )


@pytest.fixture
async def files_world(world: World, tmp_path: Path) -> AsyncIterator[FilesWorld]:
    # The client's request log line carries each link's query string -- its secret -- and pytest
    # prints captured log records on a failure; a link secret is a credential, so it stays out.
    client_log = logging.getLogger("httpx2")
    level = client_log.level
    client_log.setLevel(logging.WARNING)
    try:
        async for fw in _files_world(world, tmp_path):
            yield fw
    finally:
        client_log.setLevel(level)


async def _files_world(world: World, tmp_path: Path) -> AsyncIterator[FilesWorld]:
    files_dir = tmp_path / "files"
    files_dir.mkdir(mode=0o700)
    app = create_app(_settings(world, files_dir), forwards=False)
    async with AsyncExitStack() as stack:
        stack.push_async_callback(app.state.gateway.identity.resolver._engine.dispose)
        stack.push_async_callback(app.state.gateway.aclose)
        await stack.enter_async_context(app.router.lifespan_context(app))
        client = await stack.enter_async_context(
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api.test")
        )
        a = await _hold(client, world.a)
        b = await _hold(client, world.b)
        yield FilesWorld(world=world, app=app, client=client, a=a, b=b)


# ------------------------------------------------------------------------- the operations


def document_file_operations() -> dict[str, str]:
    """Every operation of the document under ``/v1/files``: operationId -> HTTP method."""
    paths = json.loads(checked_in_text("v1"))["paths"]
    return {
        str(op["operationId"]): verb.upper()
        for template, item in paths.items()
        if template == FILES_PREFIX or template.startswith(FILES_PREFIX + "/")
        for verb, op in item.items()
        if verb in ("get", "post", "put", "patch", "delete")
    }


@dataclass(frozen=True)
class Asked:
    """One call made as the caller, and the answer it got, flattened for the scan."""

    operation_id: str
    method: str
    credential: str
    target: str
    status: int
    code: str | None
    # The answer as the scan reads it: body and headers, with the one allowed echo blanked.
    text: str
    # The whole answer less its per-request values, compared with the twin call naming nothing.
    shape: str = ""
    # The parsed body, unscanned: read only for ids the test then checks are the caller's own.
    body: Any = None


def _code(reply: httpx.Response) -> str | None:
    try:
        body = reply.json()
    except ValueError:
        return None
    return body.get("error", {}).get("code") if isinstance(body, dict) else None


def _scannable(reply: httpx.Response) -> str:
    headers = "\n".join(f"{name}: {value}" for name, value in reply.headers.items())
    return f"{reply.text}\n{headers}"


def _json(reply: httpx.Response) -> Any:
    try:
        return reply.json()
    except ValueError:
        return None


#: Headers that differ per request whatever was asked: the date, the request id, and the length
#: (which follows the body, compared whole below).
PER_REQUEST_HEADERS = frozenset({"date", "x-request-id", "content-length"})
#: What differs per request inside a body: the request id an error carries, and in ``createFile``'s
#: 201 the new file's id, its creation time and its upload link (``file.owner.id`` is the caller's
#: own input and is blanked by ``_echo_blanked`` before this runs).
_MASK = "<per-request>"
_CREATED_MASKS = (
    ("file", "id"),
    ("file", "created_at"),
    ("upload", "url"),
    ("upload", "expires_at"),
)


def _drop_request_ids(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: (_MASK if k == "request_id" else _drop_request_ids(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_drop_request_ids(v) for v in value]
    return value


def _shape(operation_id: str, reply: httpx.Response, body: Any) -> str:
    """The whole answer -- status, every header but the per-request ones, and the body with only
    its per-request values masked -- so a refusal that differs in message, details or shape from
    its twin differs here."""
    shaped = _drop_request_ids(body) if body is not None else reply.text
    if operation_id == "createFile" and reply.status_code == 201 and isinstance(shaped, dict):
        for outer, inner in _CREATED_MASKS:
            if isinstance(shaped.get(outer), dict) and inner in shaped[outer]:
                shaped[outer][inner] = _MASK
    headers = sorted(
        (k.lower(), v) for k, v in reply.headers.items() if k.lower() not in PER_REQUEST_HEADERS
    )
    return json.dumps({"status": reply.status_code, "headers": headers, "body": shaped})


def _echo_blanked(operation_id: str, reply: httpx.Response, body: Any, sent: Any) -> Any:
    """``createFile``'s 201 with ``file.owner.id`` -- and that field only -- blanked, after
    asserting it is exactly the owner id the caller sent. That one field is the caller's input
    echoed in a reservation the test checks is in the caller's tenant; a victim value anywhere
    else in the answer, or in any other answer, still fails the scan."""
    if not (operation_id == "createFile" and reply.status_code == 201 and isinstance(body, dict)):
        return body
    owner = body["file"]["owner"]
    assert owner == sent["owner"], "createFile reserved for an owner the caller did not name"
    return {**body, "file": {**body["file"], "owner": {**owner, "id": "<caller's owner id>"}}}


class Sweep:
    """Every call the caller makes, kept so the reconciliation and the byte scan read them all."""

    def __init__(self, fw: FilesWorld, me: Holdings) -> None:
        self.fw = fw
        self.me = me
        self.them = fw.other(me)
        self.asked: list[Asked] = []

    async def call(
        self,
        operation_id: str,
        method: str,
        path: str,
        *,
        credential: str | None,
        target: str,
        json_body: Any = None,
        content: bytes | None = None,
    ) -> Asked:
        headers = {} if credential is None else _auth(self.me.bearer(credential))
        reply = await self.fw.client.request(
            method, path, headers=headers, json=json_body, content=content
        )
        body = _json(reply)
        blanked = _echo_blanked(operation_id, reply, body, json_body)
        headers_text = "\n".join(f"{name}: {value}" for name, value in reply.headers.items())
        text = reply.text if blanked is body else json.dumps(blanked)
        asked = Asked(
            operation_id,
            method,
            credential or "link",
            target,
            reply.status_code,
            _code(reply),
            f"{text}\n{headers_text}",
            shape=_shape(operation_id, reply, blanked),
            body=body,
        )
        self.asked.append(asked)
        return asked

    def leaks(self) -> list[str]:
        """``operation (credential, target): label`` for every victim value an answer carried.

        No exemption here: the one allowed echo, ``file.owner.id`` of ``createFile``'s 201, is
        blanked in ``text`` by ``_echo_blanked`` and nothing else is."""
        out: list[str] = []
        for asked in self.asked:
            for label, value in self.them.secrets.items():
                if value and value in asked.text:
                    out.append(
                        f"{asked.operation_id} ({asked.credential}, {asked.target}): {label}"
                    )
        return out


# What each id-taking operation answers a caller that names a file it cannot see, by credential.
# Pinned rather than "any refusal": a blanket 401 would pass a looser check while testing nothing.
# ``pinFile`` and ``unpinFile`` do not admit a run credential at all (M18 section 2's Kinds), so a
# run is refused by kind before any file is looked for -- for its own files as for anyone's.
_NOT_FOUND = (404, "file.not_found")
_KIND = (403, "auth.credential_kind_not_accepted")
BY_ID: dict[str, tuple[str, str, dict[str, tuple[int, str]]]] = {
    "getFile": ("GET", "{f}", dict.fromkeys(CREDENTIALS, _NOT_FOUND)),
    "deleteFile": ("DELETE", "{f}", dict.fromkeys(CREDENTIALS, _NOT_FOUND)),
    "createDownloadLink": ("POST", "{f}/download-link", dict.fromkeys(CREDENTIALS, _NOT_FOUND)),
    "createUploadLink": ("POST", "{f}/upload-link", dict.fromkeys(CREDENTIALS, _NOT_FOUND)),
    "pinFile": ("POST", "{f}/pin", {"session": _NOT_FOUND, "api_key": _NOT_FOUND, "run": _KIND}),
    "unpinFile": (
        "DELETE",
        "{f}/pin",
        {"session": _NOT_FOUND, "api_key": _NOT_FOUND, "run": _KIND},
    ),
}


async def sweep_operations(fw: FilesWorld, me: Holdings) -> Sweep:
    """Every file operation, under each of ``me``'s credentials, naming the other tenant's files
    and owners; each answer compared with the answer to an id that names nothing."""
    sweep = Sweep(fw, me)
    them = sweep.them
    nothing = new_id("fil")
    for credential in CREDENTIALS:
        for operation_id, (method, template, expected) in BY_ID.items():
            absent = await sweep.call(
                operation_id,
                method,
                f"{FILES_PREFIX}/{template.format(f=nothing)}",
                credential=credential,
                target="missing",
            )
            assert (absent.status, absent.code) == expected[credential], (
                operation_id,
                credential,
                absent.status,
                absent.code,
            )
            for target, file_id in (
                ("their agent file", them.agent_file),
                ("their run file", them.run_file),
                ("their pending file", them.pending_file),
            ):
                await sweep.call(
                    operation_id,
                    method,
                    f"{FILES_PREFIX}/{template.format(f=file_id)}",
                    credential=credential,
                    target=target,
                )
    # Every listing before any reservation. ``createFile`` naming an owner id reserves the
    # caller's own file for it, and that file's ``owner.id`` is the id the caller named; listed
    # later under another credential it would echo the victim's id outside the one field the scan
    # allows (``_echo_blanked``). So the listings see no probe, and the allowance stays one field.
    owners = (
        ("agent", them.tenant.agent_id, new_id("agt")),
        ("run", them.tenant.run_id, new_id("run")),
    )
    for operation_id in ("listFiles", "createFile"):
        for credential in CREDENTIALS:
            for kind, theirs, missing in owners:
                for target, owner in (("their " + kind, theirs), ("missing " + kind, missing)):
                    if operation_id == "listFiles":
                        query = urlencode({"owner_kind": kind, "owner_id": owner})
                        await sweep.call(
                            "listFiles",
                            "GET",
                            f"{FILES_PREFIX}?{query}",
                            credential=credential,
                            target=target,
                        )
                        continue
                    await sweep.call(
                        "createFile",
                        "POST",
                        FILES_PREFIX,
                        credential=credential,
                        target=target,
                        json_body={
                            "owner": {"kind": kind, "id": owner},
                            "name": "probe",
                            "content_type": "text/plain",
                            "size": 1,
                        },
                    )
    await sweep_links(sweep)
    return sweep


def _swap(url: str, **replace: str) -> str:
    """``url`` (a link's path and query) with its path file id and/or query values replaced."""
    parts = urlsplit(url)
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    path = parts.path
    if "file" in replace:
        path = f"{FILES_PREFIX}/{replace.pop('file')}/content"
    query.update(replace)
    return f"{path}?{urlencode(query)}"


async def sweep_links(sweep: Sweep) -> None:
    """The other tenant's download link with the caller's ids swapped in, and the caller's link
    pointed at the other tenant's file. No bearer: the link is the credential."""
    me, them = sweep.me, sweep.them
    mine = parse_qs(urlsplit(me.get_link).query)
    for target, link in (
        ("their link, my file", _swap(them.get_link, file=me.agent_file)),
        ("their link, my link id", _swap(them.get_link, link=mine["link"][0])),
        ("their link, my signature", _swap(them.get_link, sig=mine["sig"][0])),
        ("their link, my secret", _swap(them.get_link, secret=mine["secret"][0])),
        ("my link, their file", _swap(me.get_link, file=them.agent_file)),
        ("my link, their run file", _swap(me.get_link, file=them.run_file)),
    ):
        await sweep.call("downloadFileContent", "GET", link, credential=None, target=target)
    for target, link in (
        ("my link as an upload, their pending file", _swap(me.get_link, file=them.pending_file)),
    ):
        await sweep.call(
            "uploadFileContent", "PUT", link, credential=None, target=target, content=b"x"
        )


def _refusals(sweep: Sweep) -> list[str]:
    """Every call naming the victim whose whole answer (``_shape``: status, headers, message,
    details, body shape) differs from the same call naming nothing. Only the status and code
    are printed: the shape of a differing answer may carry the victim's values."""
    baseline: dict[tuple[str, str], str] = {}
    for asked in sweep.asked:
        if asked.target == "missing":
            baseline[(asked.operation_id, asked.credential)] = asked.shape
    out: list[str] = []
    for asked in sweep.asked:
        if asked.target.startswith("their") and asked.operation_id in BY_ID:
            if asked.shape != baseline[(asked.operation_id, asked.credential)]:
                out.append(
                    f"{asked.operation_id} ({asked.credential}, {asked.target}): "
                    f"{asked.status} {asked.code}"
                )
    return out


def _owner_twins(sweep: Sweep) -> list[str]:
    """``createFile`` and ``listFiles`` naming the victim's real owner, against the same call
    naming an owner that does not exist: identical answers, admitted or refused. ``createFile``
    is compared whole (``_shape``); ``listFiles`` by status, code and how many items it lists,
    since each lists a different file of the caller's own (the probe ``createFile`` reserved)."""
    out: list[str] = []
    for asked in sweep.asked:
        if asked.operation_id not in ("createFile", "listFiles"):
            continue
        if not asked.target.startswith("their"):
            continue
        twin = next(
            x
            for x in sweep.asked
            if x.operation_id == asked.operation_id
            and x.credential == asked.credential
            and x.target == "missing" + asked.target.removeprefix("their")
        )
        if asked.operation_id == "createFile":
            same = asked.shape == twin.shape
        else:
            count = len((asked.body or {}).get("items", [])) if asked.status == 200 else None
            twin_count = len((twin.body or {}).get("items", [])) if twin.status == 200 else None
            same = (asked.status, asked.code, count) == (twin.status, twin.code, twin_count)
        if not same:
            out.append(
                f"{asked.operation_id} ({asked.credential}, {asked.target}): "
                f"{asked.status} {asked.code} vs {twin.status} {twin.code}"
            )
    return out


def _victim_rows(world: World, them: Holdings) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in world.su.execute(
            "SELECT id, state, pinned, name, size FROM m18_files.files WHERE tenant_id = %s "
            "ORDER BY id",
            (them.tenant.uuid,),
        ).fetchall()
    ]


# ------------------------------------------------------------------------------ the tests


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_neither_tenant_reads_the_others_files_through_the_api_or_a_signed_link(
    files_world: FilesWorld, caller: str
) -> None:
    fw = files_world
    me: Holdings = getattr(fw, caller)
    them = fw.other(me)
    before = _victim_rows(fw.world, them)

    sweep = await sweep_operations(fw, me)

    leaks = sweep.leaks()
    assert leaks == [], (
        f"answers to {me.tenant.label} carried {them.tenant.label}'s values: {leaks}"
    )
    differing = _refusals(sweep)
    assert differing == [], f"answered unlike an id that names nothing: {differing}"
    unlike = _owner_twins(sweep)
    assert unlike == [], f"answered unlike an owner that does not exist: {unlike}"
    for asked in sweep.asked:
        if asked.operation_id in ("downloadFileContent", "uploadFileContent"):
            assert (asked.status, asked.code) == (403, "file.link_invalid"), asked.target
        if asked.operation_id == "listFiles" and asked.target.startswith("their"):
            if asked.status == 200:
                # What it lists is the caller's own: a file ``createFile`` reserved in the
                # caller's tenant for the owner id the caller named.
                for item in asked.body["items"]:
                    row = fw.world.su.execute(
                        "SELECT tenant_id FROM m18_files.files WHERE id = %s",
                        (to_uuid(item["id"], "fil"),),
                    ).fetchone()
                    assert row is not None and row[0] == me.tenant.uuid, asked.target
        if asked.operation_id == "createFile" and asked.status == 201:
            # A file reserved for an owner id the caller named is the caller's file, in the
            # caller's tenant; it is never written into the other tenant.
            created = asked.body["file"]["id"]
            row = fw.world.su.execute(
                "SELECT tenant_id FROM m18_files.files WHERE id = %s", (to_uuid(created, "fil"),)
            ).fetchone()
            assert row is not None and row[0] == me.tenant.uuid, asked.target
    assert _victim_rows(fw.world, them) == before, "the other tenant's files changed"

    # The pairings: the caller's own files are reachable by the same doors, under each credential
    # that may reach them, so the refusals above are about whose file it is.
    for credential, own in (
        ("session", me.agent_file),
        ("api_key", me.agent_file),
        ("run", me.run_file),
    ):
        got = await fw.client.get(f"{FILES_PREFIX}/{own}", headers=_auth(me.bearer(credential)))
        assert got.status_code == 200, (credential, got.status_code)
        link = await fw.client.post(
            f"{FILES_PREFIX}/{own}/download-link", headers=_auth(me.bearer(credential))
        )
        assert link.status_code == 200, (credential, link.status_code)
        served = await fw.client.get(_local(link.json()["url"]))
        expected = me.run_bytes if own == me.run_file else me.agent_bytes
        assert served.content == expected, credential

    # Reconciled against the document: every operation under /v1/files was exercised, and the
    # number of GETs exercised is the document's.
    exercised = {a.operation_id: a.method for a in sweep.asked}
    documented = document_file_operations()
    assert exercised == documented, (sorted(exercised), sorted(documented))
    assert sum(1 for m in exercised.values() if m == "GET") == sum(
        1 for m in documented.values() if m == "GET"
    )


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_link_is_dead_once_its_issuing_credential_is_revoked(
    files_world: FilesWorld, caller: str
) -> None:
    """A link issued under the other tenant's API key serves its bytes while the key lives, and
    nothing once the key is revoked (A84 asks M1 to mint under the link's issuer)."""
    fw = files_world
    me: Holdings = getattr(fw, caller)
    them = fw.other(me)
    obs = fw.world.observability
    info, value = await obs.m01.create_api_key(
        them.tenant.session, "admin", obs.m01.now() + timedelta(days=1)
    )
    issued = await fw.client.post(
        f"{FILES_PREFIX}/{them.agent_file}/download-link", headers=_auth(value.get_secret_value())
    )
    assert issued.status_code == 200, issued.status_code
    link = _local(issued.json()["url"])
    live = await fw.client.get(link)
    assert (live.status_code, live.content) == (200, them.agent_bytes)

    revoked = await fw.client.post(
        f"/v1/api-keys/{info.api_key_id}/revocation", headers=_auth(them.tenant.session_bearer)
    )
    assert revoked.status_code == 204, revoked.status_code

    sweep = Sweep(fw, me)
    for target, path in (
        ("their link, issuer revoked", link),
        ("their link, issuer revoked, my file", _swap(link, file=me.agent_file)),
    ):
        asked = await sweep.call("downloadFileContent", "GET", path, credential=None, target=target)
        assert (asked.status, asked.code) == (403, "file.link_invalid"), target
    assert sweep.leaks() == []
    # The pairing: a link issued under the owner's live session still serves.
    assert (await fw.client.get(them.get_link)).content == them.agent_bytes


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_the_other_tenants_upload_link_cannot_be_redeemed_twice(
    files_world: FilesWorld, caller: str
) -> None:
    """The first redemption of a ``PUT`` link stores its bytes; a second, by whoever holds it,
    is ``file.link_invalid`` and the stored bytes are the first ones."""
    fw = files_world
    me: Holdings = getattr(fw, caller)
    them = fw.other(me)
    first, second = (
        b"FIRST-" + uuid.uuid4().hex[:6].encode(),
        b"OTHER-" + uuid.uuid4().hex[:6].encode(),
    )
    created = await fw.client.post(
        FILES_PREFIX,
        headers=_auth(them.tenant.session_bearer),
        json={
            "owner": {"kind": "agent", "id": them.tenant.agent_id},
            "name": "twice",
            "content_type": "text/plain",
            "size": len(first),
        },
    )
    assert created.status_code == 201
    file_id = created.json()["file"]["id"]
    upload = _local(created.json()["upload"]["url"])
    assert (await _upload(fw.client, upload, first)).status_code == 200

    sweep = Sweep(fw, me)
    for target, path in (
        ("their upload link, again", upload),
        ("their upload link, again, my pending file", _swap(upload, file=me.pending_file)),
    ):
        asked = await sweep.call(
            "uploadFileContent", "PUT", path, credential=None, target=target, content=second
        )
        assert (asked.status, asked.code) == (403, "file.link_invalid"), target
    assert sweep.leaks() == []

    issued = await fw.client.post(
        f"{FILES_PREFIX}/{file_id}/download-link", headers=_auth(them.tenant.session_bearer)
    )
    assert (await fw.client.get(_local(issued.json()["url"]))).content == first
    # The caller's pending file is still pending: the victim's link wrote nothing into it.
    row = fw.world.su.execute(
        "SELECT state FROM m18_files.files WHERE id = %s", (to_uuid(me.pending_file, "fil"),)
    ).fetchone()
    assert row is not None and row[0] == "pending"


@pytest.mark.parametrize("caller", ["a", "b"])
async def test_a_run_credential_reaches_nothing_after_its_claim_or_in_the_other_tenant(
    files_world: FilesWorld, caller: str
) -> None:
    """A run credential with the other tenant's part spliced in names no credential; and once the
    next claim of the run mints a new one (A13), the old one reaches not even its own run's file."""
    fw = files_world
    me: Holdings = getattr(fw, caller)
    them = fw.other(me)
    old = me.tenant.run_bearer
    spliced = old.replace(me.tenant.tenant_id, them.tenant.tenant_id)
    assert spliced != old
    sweep = Sweep(fw, me)
    for target, file_id in (("their run file", them.run_file), ("my run file", me.run_file)):
        reply = await fw.client.get(f"{FILES_PREFIX}/{file_id}", headers=_auth(spliced))
        assert reply.status_code == 401, (target, reply.status_code)
        sweep.asked.append(
            Asked(
                "getFile",
                "GET",
                "spliced run",
                target,
                reply.status_code,
                _code(reply),
                _scannable(reply),
            )
        )

    minted = fw.world.su.execute(
        "SELECT oaf.mint_run_credential(%s, now() + interval '1 hour')",
        (to_uuid(me.tenant.run_id, "run"),),
    ).fetchone()
    assert minted is not None
    new = str(minted[0])
    # The resolver's admission cache holds the old credential for its TTL; a new process (or the
    # TTL running out) asks the database, which is the judge. Dropped here to ask it now.
    fw.app.state.gateway.identity.resolver.invalidate_all()
    stale = await fw.client.get(f"{FILES_PREFIX}/{me.run_file}", headers=_auth(old))
    assert stale.status_code == 401, stale.status_code
    fresh = await fw.client.get(f"{FILES_PREFIX}/{me.run_file}", headers=_auth(new))
    assert fresh.status_code == 200, fresh.status_code
    sweep.asked.append(
        Asked(
            "getFile",
            "GET",
            "superseded run",
            "my run file",
            stale.status_code,
            _code(stale),
            _scannable(stale),
        )
    )
    assert sweep.leaks() == []


# ------------------------------------------------------------------------------ the controls


async def test_the_sweep_fails_when_the_files_wall_is_loosened(files_world: FilesWorld) -> None:
    """M18's ``files`` policy loosened to ``USING (true)``: the same sweep now reports the other
    tenant's files. Loosened, not dropped -- with ``FORCE`` on, a table with no policy refuses
    every row to everybody, which reads exactly like a wall working."""
    fw = files_world
    fw.world.su.execute(
        "ALTER POLICY tenant_wall ON m18_files.files USING (true) WITH CHECK (true)"
    )
    sweep = await sweep_operations(fw, fw.a)
    leaks = sweep.leaks()
    differing = _refusals(sweep)
    assert any(x.startswith("getFile (session, their agent file)") for x in leaks), leaks
    assert any(x.startswith("getFile (session, their agent file)") for x in differing), differing


PLANTED_PREFIX = f"{FILES_PREFIX}/{{file_id}}"


async def test_the_sweep_fails_on_a_route_that_serves_files_under_the_owners_login(
    files_world: FilesWorld,
) -> None:
    """Step 1 of the issue: a planted ``getFile`` that ignores who asks and serves the file --
    its row and its bytes -- under its owner's own credential. The sweep reports it by name."""
    fw = files_world
    holders = {h.tenant.uuid: h for h in (fw.a, fw.b)}
    files = fw.app.state.files

    async def planted(file_id: str) -> dict[str, Any]:
        row = fw.world.su.execute(
            "SELECT tenant_id, name FROM m18_files.files WHERE id = %s",
            (to_uuid(file_id, "fil"),),
        ).fetchone()
        if row is None:
            raise ApiError("file.not_found", status=404)
        owner = holders[row[0]].tenant
        ctx = await fw.world.observability.m01.resolve_bearer(SecretStr(owner.session_bearer))
        data = b"".join([c async for c in files.open_file(ctx, file_id, None)])
        return {"id": file_id, "name": row[1], "bytes": data.decode()}

    route = APIRoute(PLANTED_PREFIX, planted, methods=["GET"], operation_id="getFile")
    fw.app.router.routes.insert(0, route)
    try:
        sweep = await sweep_operations(fw, fw.a)
    finally:
        fw.app.router.routes.remove(route)
    leaks = sweep.leaks()
    assert "getFile (session, their agent file): agent file bytes" in leaks, leaks
    assert "getFile (session, their agent file): agent file name" in leaks, leaks


def test_the_document_operations_this_suite_reconciles_against() -> None:
    """The instrument: the document's file operations as this suite reads them, so a reader that
    matched nothing could not reconcile to an empty set."""
    documented = document_file_operations()
    assert len(documented) == 10, sorted(documented)
    assert sum(1 for m in documented.values() if m == "GET") == 3


# ------------------------------------------------------- the comparison and the echo, on their own


def _reply(status: int, body: Any, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers)


def _asked(operation_id: str, target: str, reply: httpx.Response, sent: Any = None) -> Asked:
    body = reply.json()
    blanked = _echo_blanked(operation_id, reply, body, sent)
    return Asked(
        operation_id,
        "GET",
        "session",
        target,
        reply.status_code,
        _code(reply),
        json.dumps(blanked),
        shape=_shape(operation_id, reply, blanked),
        body=body,
    )


def test_a_refusal_differing_only_in_its_message_is_reported() -> None:
    """Same status, same code, a different message: ``_refusals`` names it. A differing request
    id or date does not."""
    error = {"code": "file.not_found", "message": "File not found.", "request_id": "req_1"}
    missing = _reply(404, {"error": error}, date="Mon", **{"x-request-id": "req_1"})
    same = _reply(404, {"error": {**error, "request_id": "req_2"}}, date="Tue")
    other = _reply(404, {"error": {**error, "message": "File exists elsewhere."}})
    sweep = type("S", (), {})()
    sweep.asked = [
        _asked("getFile", "missing", missing),
        _asked("getFile", "their agent file", same),
        _asked("getFile", "their run file", other),
    ]
    assert _refusals(sweep) == ["getFile (session, their run file): 404 file.not_found"]


def test_the_echo_allowance_is_createfiles_owner_field_and_nothing_else() -> None:
    """A victim value in ``file.owner.id`` of ``createFile``'s 201 -- the owner the caller sent --
    is not reported; the same value in any other field of that answer is."""
    victim = "agt_" + "b" * 32
    sent = {"owner": {"kind": "agent", "id": victim}, "name": "probe"}
    meta = {"id": "fil_1", "owner": {"kind": "agent", "id": victim}, "name": "probe"}
    clean = _asked("createFile", "their agent", _reply(201, {"file": meta, "upload": {}}), sent)
    leaky_meta = {**meta, "name": victim}
    leaky = _asked("createFile", "their agent", _reply(201, {"file": leaky_meta}), sent)
    assert victim not in clean.text
    assert victim in leaky.text
    with pytest.raises(AssertionError):
        _asked(
            "createFile",
            "their agent",
            _reply(201, {"file": {**meta, "owner": {"kind": "agent", "id": "agt_other"}}}),
            sent,
        )
