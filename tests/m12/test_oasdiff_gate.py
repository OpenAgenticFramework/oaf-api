# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0011 point 5's gates, and its phase 1 condition: ``oasdiff`` on FastAPI's real OpenAPI 3.1
output catches each common breaking change (a removed response field, a new required request
field, a narrowed type). ``oasdiff`` must be installed at the pinned version
(``scripts/install_oasdiff.sh``): ``test_oasdiff_is_installed_at_the_pinned_version`` fails
without it, and each breaking-change test requires oasdiff's own finding, not just a failed gate.
The tests that run the tool skip only where the installer has no build for the platform
(``tests/m12/oasdiff_tool.py``)."""

import importlib.util
import json
import re
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from fastapi import FastAPI
from oaf_kernel.contracts.m12_gateway import ApiVersionInfo
from oaf_kernel.testing.m12_gateway import _breaking_variants, _released_document
from pydantic import BaseModel

from oaf_api.m12_outside_doors.openapi_document import export_openapi
from oaf_api.m12_outside_doors.openapi_gate import oasdiff_gate, version_drop_gate
from oaf_api.m12_outside_doors.versions import versions_json
from tests.m12.oasdiff_tool import skip_unless_oasdiff_available

PLANTS = ("removed_response_field", "new_required_request_field", "narrowed_type")


def _fastapi_document(plant: str | None) -> dict[str, Any]:
    """FastAPI's own 3.1 output for a small API, with one breaking change planted."""

    class Item(BaseModel):
        id: str
        name: str
        size: float
        note: str | None = None  # 3.1: anyOf [string, null]

    class ItemIn(BaseModel):
        name: str
        size: float | None = None

    if plant == "removed_response_field":

        class Item(BaseModel):  # type: ignore[no-redef]
            id: str
            name: str
            note: str | None = None

    elif plant == "new_required_request_field":

        class ItemIn(BaseModel):  # type: ignore[no-redef]
            name: str
            size: float

    elif plant == "narrowed_type":

        class ItemIn(BaseModel):  # type: ignore[no-redef]
            name: str
            size: int | None = None

    app = FastAPI()

    @app.get("/v1/items/{item_id}", operation_id="plantedGetItem")
    async def get_item(item_id: str) -> Item:
        raise NotImplementedError

    @app.post("/v1/items", operation_id="plantedCreateItem", status_code=201)
    async def create_item(body: ItemIn) -> Item:
        raise NotImplementedError

    document = export_openapi(app)
    assert document["openapi"].startswith("3.1")
    return document


@pytest.fixture
def oasdiff_tool() -> None:
    skip_unless_oasdiff_available()


@pytest.fixture(scope="module")
def released_doc() -> dict[str, Any]:
    return _fastapi_document(None)


@pytest.mark.parametrize("plant", PLANTS)
@pytest.mark.usefixtures("oasdiff_tool")
def test_oasdiff_fails_on_breaking_change_in_released_version(
    plant: str, released_doc: dict[str, Any]
) -> None:
    result = oasdiff_gate(["v1"], released_doc, _fastapi_document(plant))
    assert not result.passed, f"oasdiff missed {plant} on OpenAPI 3.1: {result.reason}"
    assert "breaking change" in result.reason


@pytest.mark.usefixtures("oasdiff_tool")
def test_oasdiff_passes_the_unchanged_and_an_additive_document(
    released_doc: dict[str, Any],
) -> None:
    assert oasdiff_gate(["v1"], released_doc, _fastapi_document(None)).passed
    additive = json.loads(json.dumps(released_doc))
    additive["components"]["schemas"]["Item"]["properties"]["extra"] = {"type": "string"}
    assert oasdiff_gate(["v1"], released_doc, additive).passed


@pytest.mark.parametrize("plant", ["removed_field", "new_required_field", "narrowed_type"])
@pytest.mark.usefixtures("oasdiff_tool")
def test_oasdiff_catches_the_contract_suites_planted_changes(plant: str) -> None:
    result = oasdiff_gate(["v1"], _released_document(), _breaking_variants()[plant])
    assert not result.passed and "breaking change" in result.reason, result.reason


@pytest.mark.usefixtures("oasdiff_tool")
def test_oasdiff_is_installed_at_the_pinned_version() -> None:
    script = Path(__file__).resolve().parents[2] / "scripts" / "install_oasdiff.sh"
    pinned = re.search(r"^VERSION=(\S+)$", script.read_text(), re.M)
    assert pinned is not None
    binary = shutil.which("oasdiff")
    assert binary is not None, "oasdiff is not installed: run scripts/install_oasdiff.sh"
    out = subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout
    assert out.strip() == f"oasdiff version {pinned.group(1)}"


def test_oasdiff_fails_closed_when_base_cannot_be_fetched(released_doc: dict[str, Any]) -> None:
    for base in (None, {}, {"openapi": "3.1.0"}):
        result = oasdiff_gate(["v1"], base, released_doc)  # type: ignore[arg-type]
        assert not result.passed and "could not be read" in result.reason


def test_oasdiff_fails_closed_when_oasdiff_is_missing(released_doc: dict[str, Any]) -> None:
    result = oasdiff_gate(["v1"], released_doc, released_doc, oasdiff="oasdiff-not-installed")
    assert not result.passed and "not installed" in result.reason


def test_first_release_bootstrap_skips_only_on_empty_release_list(
    released_doc: dict[str, Any],
) -> None:
    skipped = oasdiff_gate([], None, released_doc)
    assert skipped.passed and "skipped" in skipped.reason
    assert not oasdiff_gate(["v1"], None, released_doc).passed


def test_dropping_a_version_fails_before_successor_is_12_months_old() -> None:
    versions = [
        ApiVersionInfo(
            version="v1", released_on=date(2027, 1, 1), successor_released_on=date(2028, 3, 1)
        ),
        ApiVersionInfo(version="v2", released_on=date(2028, 3, 1), successor_released_on=None),
    ]
    assert not version_drop_gate(versions, "v1", date(2029, 2, 28)).passed
    assert version_drop_gate(versions, "v1", date(2029, 3, 1)).passed
    assert not version_drop_gate(versions, "v2", date(2040, 1, 1)).passed
    leap = [
        ApiVersionInfo(
            version="v1", released_on=date(2027, 1, 1), successor_released_on=date(2028, 2, 29)
        )
    ]
    assert not version_drop_gate(leap, "v1", date(2029, 2, 27)).passed
    assert version_drop_gate(leap, "v1", date(2029, 2, 28)).passed


# --- the CI step, against a planted forge ---------------------------------------------------------


def _gate_script() -> ModuleType:
    path = Path(__file__).resolve().parents[2] / "scripts" / "openapi_gate.py"
    spec = importlib.util.spec_from_file_location("openapi_gate_script", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _forge(script: ModuleType, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]) -> None:
    def gh(*args: str) -> str:
        key = args[-1]
        if key not in answers:
            raise script.CouldNotLook(f"no answer for {key}")
        answer = answers[key]
        if isinstance(answer, Exception):
            raise answer
        if key == RELEASES:
            assert args[:4] == ("api", "--paginate", "--jq", ".[]"), args
            return _jq_each(answer)
        return answer if isinstance(answer, str) else json.dumps(answer)

    monkeypatch.setattr(script, "_gh", gh)
    monkeypatch.setenv("GITHUB_REPOSITORY", "planted/oaf-api")


RELEASES = "repos/planted/oaf-api/releases?per_page=100"


def _pages(*releases: Any) -> list[list[Any]]:
    """The forge's answer as pages of releases (``_forge`` renders it as gh's ``--jq '.[]'``)."""
    return [list(releases)] if releases else [[]]


def _jq_each(answer: Any) -> str:
    """``gh api --paginate --jq '.[]'``: each page's elements, one JSON value per line."""
    is_pages = isinstance(answer, list) and all(isinstance(p, list) for p in answer)
    lines = []
    for page in answer if is_pages else [answer]:
        values = page if isinstance(page, list) else list(page.values())
        lines.extend(json.dumps(v) for v in values)
    return "\n".join(lines) + ("\n" if lines else "")


def test_ci_gate_skips_only_when_the_forge_lists_no_release(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _gate_script()
    _forge(script, monkeypatch, {RELEASES: _pages()})
    assert script.main() == 0
    assert "no released API versions; breaking-change check skipped" in capsys.readouterr().out
    _forge(script, monkeypatch, {RELEASES: script.CouldNotLook("HTTP 401")})
    assert script.main() == 1
    _forge(script, monkeypatch, {RELEASES: {"message": "Not Found"}})
    assert script.main() == 1
    _forge(script, monkeypatch, {RELEASES: [["not a release"]]})
    assert script.main() == 1
    # A list holding only drafts is not an empty list: it fails rather than skips.
    _forge(script, monkeypatch, {RELEASES: _pages({"draft": True, "assets": []})})
    assert script.main() == 1
    # A list holding only a prerelease fails too, even when the prerelease's assets are readable.
    from oaf_api.m12_outside_doors.openapi_document import generated

    readable = {
        "prerelease": True,
        "tag_name": "v0.1.0-rc.1",
        "published_at": "2027-01-01T00:00:00Z",
        "assets": [
            {"name": "versions.json", "url": "asset/pre-versions"},
            {"name": "v1.json", "url": "asset/pre-v1"},
        ],
    }
    pre_versions = versions_json(
        [ApiVersionInfo(version="v1", released_on=date(2027, 1, 1), successor_released_on=None)]
    )
    _forge(
        script,
        monkeypatch,
        {
            RELEASES: _pages(readable),
            "asset/pre-versions": pre_versions,
            "asset/pre-v1": generated("v1"),
        },
    )
    assert script.main() == 1


def _release(script: ModuleType, released: str) -> dict[str, Any]:
    return {
        "tag_name": "v0.1.0",
        "published_at": "2027-01-01T00:00:00Z",
        "assets": [
            {"name": "versions.json", "url": "asset/versions"},
            {"name": "v1.json", "url": "asset/v1"},
        ],
    }


@pytest.mark.usefixtures("oasdiff_tool")
def test_ci_gate_compares_the_released_document_and_fails_closed_without_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = _gate_script()
    from oaf_api.m12_outside_doors.openapi_document import generated

    versions = versions_json(
        [ApiVersionInfo(version="v1", released_on=date(2027, 1, 1), successor_released_on=None)]
    )
    release = _release(script, "v1")
    _forge(
        script,
        monkeypatch,
        {RELEASES: _pages(release), "asset/versions": versions, "asset/v1": generated("v1")},
    )
    assert script.main() == 0  # the head is the released document: nothing breaks
    broken = generated("v1")
    del broken["paths"]["/v1/health"]  # a released operation removed
    _forge(
        script,
        monkeypatch,
        {RELEASES: _pages(release), "asset/versions": versions, "asset/v1": broken},
    )
    assert script.main() == 0  # removing it from the base is additive for the head: control
    released_more = generated("v1")
    released_more["paths"]["/v1/planted"] = {
        "get": {"operationId": "plantedGone", "responses": {"200": {"description": "ok"}}}
    }
    _forge(
        script,
        monkeypatch,
        {RELEASES: _pages(release), "asset/versions": versions, "asset/v1": released_more},
    )
    assert script.main() == 1  # a released operation the head no longer serves
    _forge(
        script,
        monkeypatch,
        {RELEASES: _pages(release), "asset/versions": versions, "asset/v1": "not json"},
    )
    assert script.main() == 1
    _forge(script, monkeypatch, {RELEASES: _pages(release), "asset/versions": versions})
    assert script.main() == 1  # the document asset cannot be fetched
    _forge(script, monkeypatch, {RELEASES: _pages(release)})
    assert script.main() == 1  # the versions asset cannot be fetched
    _forge(script, monkeypatch, {RELEASES: _pages(release), "asset/versions": "[]"})
    assert script.main() == 1  # a release whose versions file lists nothing
    older = {**release, "tag_name": "v0.0.9", "published_at": "2026-12-01T00:00:00Z", "assets": []}
    _forge(
        script,
        monkeypatch,
        {RELEASES: [[older], [release]], "asset/versions": versions, "asset/v1": generated("v1")},
    )
    assert script.main() == 0  # the latest release is found on a later page
    newer_pre = {**release, "tag_name": "v0.2.0-rc.1", "published_at": "2027-06-01T00:00:00Z"}
    newer_pre["prerelease"] = True
    newer_pre["assets"] = [
        {"name": "versions.json", "url": "asset/pre-versions"},
        {"name": "v1.json", "url": "asset/pre-v1"},
    ]
    _forge(
        script,
        monkeypatch,
        {
            RELEASES: _pages(newer_pre, release),
            "asset/versions": versions,
            "asset/v1": released_more,
            # The prerelease's own document matches the head: compared against it, all would pass.
            "asset/pre-versions": versions,
            "asset/pre-v1": generated("v1"),
        },
    )
    assert script.main() == 1  # the stable release is the base, not the newer prerelease
