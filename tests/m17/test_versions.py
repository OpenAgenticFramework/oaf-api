# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""How a piece's report is compared with its pin (contract M17, 2026-12-10), and how what the
runner sees running is compared with each pin's digest (oaf-api#83)."""

import json
import logging

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import (
    HostImage,
    RunningImages,
    RunningImagesQuery,
    RunningService,
)
from oaf_kernel.internal import internal_client
from pydantic import SecretStr

from oaf_api.m17_setup.runner_check import RunnerHealthInternalV1
from oaf_api.m17_setup.versions import (
    ask_running,
    images_to_ask,
    release_versions,
    status_of,
)


@pytest.mark.parametrize(
    ("pinned", "version", "commit", "status"),
    [
        ("0.8.7+8a39a00", "0.8.7", "8a39a00d" + "0" * 32, "matches"),
        ("0.8.7+8A39A00", "0.8.7", "8a39a00d" + "0" * 32, "matches"),
        ("0.8.7+8a39a00", "0.8.7", "7649a36d" + "0" * 32, "differs"),
        ("0.8.7+8a39a00", "0.8.7", None, "differs"),
        ("0.8.7", "0.8.7", None, "matches"),
        ("0.8.7", "0.8.5", "abc", "differs"),
        ("0.8.7+8a39a00", None, None, "not_reported"),
        ("0.8.7+8a", "0.8.7", "8a39a00d" + "0" * 32, "differs"),
    ],
)
def test_a_report_matches_only_the_pin_it_was_built_from(
    pinned: str, version: str | None, commit: str | None, status: str
) -> None:
    assert status_of(pinned, version, commit) == status


def _d(c: str) -> str:
    return "sha256:" + c * 64


API, UI, RUNNER, POSTGRES, BOX, ENGINE, OTHER = (_d(c) for c in "a1b2c3e")
RAW = json.dumps(
    {
        "release": "2026.12.13",
        "pieces": [
            {"name": "postgres", "version": "0.8.0-pg16", "image": f"pgvector/pgvector@{POSTGRES}"},
            {"name": "api", "version": "0.8.7+8a39a00", "image": f"ghcr.io/x/oaf-api@{API}"},
            {"name": "ui", "version": "0.2.14+056bc08", "image": f"ghcr.io/x/oaf-ui@{UI}"},
            {
                "name": "runner",
                "version": "0.0.1+885a261",
                "image": f"ghcr.io/x/oaf-runner@{RUNNER}",
            },
            {"name": "box-workflow", "version": "0.7.4+f14ccc1", "image": f"ghcr.io/x/wf@{BOX}"},
            {
                "name": "engines-minimal",
                "version": "0.5.0+ae519e3",
                "image": f"ghcr.io/x/e@{ENGINE}",
            },
            {"name": "caddy", "version": "2.10-alpine", "image": "caddy:2.10-alpine"},
        ],
    }
)


def _rows(running: RunningImages | None) -> dict[str, tuple[str, str | None]]:
    versions = release_versions(
        RAW, own_version="0.8.7", own_commit="8a39a00" + "0" * 33, running=running
    )
    return {p.name: (p.status, p.reported_digest) for p in versions.pieces}


def test_the_pins_digests_are_asked_about_for_every_piece_but_the_api() -> None:
    assert images_to_ask(RAW) == [POSTGRES, UI, RUNNER, BOX, ENGINE]
    assert images_to_ask(None) == []
    assert images_to_ask("not json") == []


def test_a_running_service_matches_by_digest_and_a_box_says_whether_it_is_on_the_host() -> None:
    running = RunningImages(
        services=[
            RunningService(service="api", digests=[OTHER]),
            RunningService(service="postgres", digests=sorted([POSTGRES, _d("9")])),
            RunningService(service="runner", digests=[RUNNER]),
            RunningService(service="ui", digests=[OTHER]),
        ],
        images=[
            HostImage(digest=BOX, present=True),
            HostImage(digest=ENGINE, present=False),
        ],
    )

    assert _rows(running) == {
        # The api's own row is its own report, as before, whatever the runner sees.
        "api": ("matches", None),
        "postgres": ("matches", POSTGRES),
        "ui": ("differs", OTHER),
        "runner": ("matches", RUNNER),
        "box-workflow": ("on_host", BOX),
        "engines-minimal": ("missing", None),
        # A pin with no digest cannot be compared with anything.
        "caddy": ("not_reported", None),
    }


def test_a_service_with_one_container_on_another_image_differs() -> None:
    running = RunningImages(
        services=[
            RunningService(service="runner", digests=[RUNNER]),
            RunningService(service="runner", digests=[OTHER]),
        ],
        images=[],
    )
    assert _rows(running)["runner"] == ("differs", OTHER)


def test_a_differing_service_never_shows_the_pin_as_what_it_runs() -> None:
    """One container on the pin, one on an image known by the pin's digest's neighbours: the digest
    shown is one the differing container runs and not the pin's."""
    running = RunningImages(
        services=[
            RunningService(service="runner", digests=sorted([RUNNER, _d("0")])),
            RunningService(service="runner", digests=sorted([_d("0"), OTHER])),
        ],
        images=[],
    )
    status, shown = _rows(running)["runner"]
    assert status == "differs"
    assert shown in (_d("0"), OTHER) and shown != RUNNER


def test_a_container_with_no_digest_differs_with_none_shown() -> None:
    running = RunningImages(
        services=[
            RunningService(service="runner", digests=[RUNNER]),
            RunningService(service="runner", digests=[]),
        ],
        images=[],
    )
    assert _rows(running)["runner"] == ("differs", None)
    alone = RunningImages(services=[RunningService(service="ui", digests=[])], images=[])
    assert _rows(alone)["ui"] == ("differs", None)


def test_a_box_the_runner_was_not_asked_about_is_not_reported() -> None:
    assert _rows(RunningImages(services=[], images=[]))["box-workflow"] == ("not_reported", None)


def test_without_the_runners_answer_every_piece_but_the_api_is_not_reported() -> None:
    rows = _rows(None)
    assert rows.pop("api") == ("matches", None)
    assert set(rows.values()) == {("not_reported", None)}


TOKEN = SecretStr("planted-service-token-1")


def _client(handler: httpx.MockTransport) -> object:
    return internal_client(RunnerHealthInternalV1, "http://runner:9000", TOKEN, transport=handler)


async def test_the_runner_is_asked_with_the_digests_and_no_credential() -> None:
    seen: list[httpx.Request] = []
    answer = RunningImages(services=[], images=[HostImage(digest=BOX, present=True)])

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=answer.model_dump(mode="json"))

    got = await ask_running(_client(httpx.MockTransport(handler)), [BOX])

    assert got == answer
    [request] = seen
    assert (request.method, request.url.path) == ("POST", "/internal/m10/v1/running_images")
    assert json.loads(request.content) == RunningImagesQuery(images=[BOX]).model_dump(mode="json")
    assert "oaf-on-behalf-of" not in request.headers


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(503, json={"error": {"code": "platform.unavailable", "message": "x"}}),
        httpx.Response(200, json={"services": "not a list"}),
        httpx.ConnectError("runner down"),
    ],
)
async def test_a_runner_that_cannot_answer_is_none_never_an_error(
    reply: httpx.Response | Exception, caplog: pytest.LogCaptureFixture
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if isinstance(reply, Exception):
            raise reply
        return reply

    with caplog.at_level(logging.WARNING):
        assert await ask_running(_client(httpx.MockTransport(handler)), [BOX]) is None
    assert "running images" in caplog.text


async def test_an_unexpected_failure_of_the_runner_client_is_none_never_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Broken:
        async def running_images(self, request: RunningImagesQuery) -> RunningImages:
            raise RuntimeError("planted-unexpected-detail")

    with caplog.at_level(logging.WARNING):
        assert await ask_running(Broken(), [BOX]) is None
    [line] = [r.getMessage() for r in caplog.records if "running images" in r.getMessage()]
    assert "RuntimeError" in line
    assert "planted-unexpected-detail" not in caplog.text


async def test_no_runner_client_is_none() -> None:
    assert await ask_running(None, [BOX]) is None
