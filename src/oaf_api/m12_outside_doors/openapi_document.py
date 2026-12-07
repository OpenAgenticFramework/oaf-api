# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The one public API document per version (ADR 0011 point 1; Ruling I3).

``export_openapi(*apps)`` merges the documents FastAPI generates for every public surface: the API
process (``create_app``), ``oaf-auth``'s operations (until ``create_auth_app`` exists, Task 20, the
declared ``/v1/auth/*`` operations of M01 section 3) and the ``oaf-runner`` operator routes the
gateway forwards (declared until Task 16 publishes ``oaf-runner``'s document), and the
``oaf-orchestrator`` and ``oaf-triggers`` operations it forwards (declared until those images
publish their own). Only paths under the
version are kept; ``/v1/docs`` is never in it. Two operations with one ``operationId``, one path and
method served twice (in one app or across apps), or two different components under one name are
refused, never merged.

The checked-in document is ``openapi/<version>.json`` at the repository root, shipped inside the
package as ``oaf_api/openapi/<version>.json``; ``GET /v1/openapi.json`` serves it as it is.
"""

import json
from collections.abc import Iterable
from importlib import resources
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from pydantic import SecretStr

from oaf_api.m12_outside_doors.error_shape import (
    ERROR_RESPONSE,
    FASTAPI_VALIDATION,
    error_components,
)
from oaf_api.m12_outside_doors.forwarded_auth import (
    auth_operations_router,
    two_factor_operations_router,
)
from oaf_api.m12_outside_doors.forwarded_orchestrator import orchestrator_operations_router
from oaf_api.m12_outside_doors.forwarded_runner import runner_operations_router
from oaf_api.m12_outside_doors.forwarded_triggers import triggers_operations_router

TITLE = "OpenAgenticFramework API"
_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
EXCLUDED_PATHS = frozenset({"/v1/docs"})
# The repository root of a source checkout (src/oaf_api/m12_outside_doors/ -> three levels up).
_SOURCE_ROOT = Path(__file__).resolve().parents[3]


class DocumentConflict(ValueError):
    """The surfaces cannot be merged into one document; the message says where."""


def _declared_app(router_factory: Any, title: str) -> FastAPI:
    app = FastAPI(title=title)
    app.include_router(router_factory(), prefix="/v1")
    return app


def public_surfaces() -> list[FastAPI]:
    """Every app whose operations the public document lists, the API process first."""
    from oaf_api.app import create_app
    from oaf_api.settings import Settings

    # Generating the document opens no connection: a login that reaches nothing is enough, and the
    # app is built for its routes alone, with no admission cache login (oaf-api#460).
    settings = Settings(env="dev", database_url=SecretStr("postgresql://oaf_app@127.0.0.1:1/none"))
    return [
        create_app(settings, document_only=True),
        _declared_app(auth_operations_router, "oaf-auth"),
        _declared_app(two_factor_operations_router, "oaf-auth two-factor"),
        _declared_app(runner_operations_router, "oaf-runner"),
        _declared_app(orchestrator_operations_router, "oaf-orchestrator"),
        _declared_app(triggers_operations_router, "oaf-triggers"),
    ]


def export_openapi(*apps: FastAPI, version: str = "v1") -> dict[str, Any]:
    """The merged document for ``version`` (keys sorted when written; see ``dumps``)."""
    if not apps:
        raise DocumentConflict("no app to document")
    prefix = f"/{version}/"
    merged: dict[str, Any] = {
        "openapi": None,
        "info": {"title": TITLE, "version": version},
        "paths": {},
        "components": {"schemas": {}},
    }
    owner: dict[str, str] = {}  # operationId -> "METHOD path"
    for app in apps:
        _refuse_routes_served_twice(app, prefix)
        app.openapi_schema = None  # FastAPI caches the document: regenerate it
        doc = app.openapi()
        if merged["openapi"] is None:
            merged["openapi"] = doc["openapi"]
        elif doc["openapi"] != merged["openapi"]:
            raise DocumentConflict(f"{app.title}: OpenAPI {doc['openapi']} != {merged['openapi']}")
        for path, item in doc.get("paths", {}).items():
            if not path.startswith(prefix) or path in EXCLUDED_PATHS:
                continue
            target = merged["paths"].setdefault(path, {})
            for method, operation in item.items():
                where = f"{method.upper()} {path}"
                if method not in _METHODS:
                    target[method] = operation
                    continue
                if method in target:
                    raise DocumentConflict(f"{where}: served by two surfaces")
                op_id = operation.get("operationId")
                if not op_id:
                    raise DocumentConflict(f"{where}: no operationId")
                if op_id in owner:
                    raise DocumentConflict(f"operationId {op_id}: both {owner[op_id]} and {where}")
                owner[op_id] = where
                target[method] = operation
        for section, entries in doc.get("components", {}).items():
            target_section = merged["components"].setdefault(section, {})
            for name, value in entries.items():
                have = target_section.get(name)
                if have is not None and have != value:
                    raise DocumentConflict(
                        f"components.{section}.{name}: two different definitions"
                    )
                target_section[name] = value
        if "security" in doc:
            raise DocumentConflict(f"{app.title}: a document-wide security requirement")
    _declare_error_shape(merged)
    merged["components"] = {k: v for k, v in merged["components"].items() if v}
    if not merged["components"]:
        del merged["components"]
    return merged


def _declare_error_shape(document: dict[str, Any]) -> None:
    """Declare the kernel error shape as the error response of every operation.

    ``default`` covers every status an operation can answer with an error; a 422 FastAPI added for
    validation is pointed at the same component, and its own validation schemas are dropped.
    """
    schemas = document["components"]["schemas"]
    for name in FASTAPI_VALIDATION:
        schemas.pop(name, None)
    schemas.update(error_components())
    for item in document["paths"].values():
        for method, operation in item.items():
            if method not in _METHODS:
                continue
            responses = operation.setdefault("responses", {})
            if "422" in responses:
                responses["422"] = ERROR_RESPONSE
            responses["default"] = ERROR_RESPONSE


def _refuse_routes_served_twice(app: FastAPI, prefix: str) -> None:
    """FastAPI's document keeps the last of two routes with one path and method, while requests go
    to the first, so the document would describe a route nobody reaches: refuse it here."""
    from fastapi.routing import iter_route_contexts

    seen: dict[tuple[str, str], str] = {}
    for route in iter_route_contexts(app.routes):
        # The document's path: converters such as {id:int} dropped, as FastAPI writes it.
        path = getattr(route, "path_format", None) or route.path or ""
        if not getattr(route, "include_in_schema", False) or not path.startswith(prefix):
            continue
        for method in sorted(route.methods or ()):
            key = (method, path)
            name = str(getattr(route, "operation_id", None) or route.name)
            if key in seen:
                raise DocumentConflict(
                    f"{method} {path}: two routes in {app.title} ({seen[key]}, {name})"
                )
            seen[key] = name


def dumps(document: dict[str, Any]) -> str:
    """The checked-in form: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def generated(version: str = "v1") -> dict[str, Any]:
    """The document the code generates now, normalised as the checked-in file is."""
    document: dict[str, Any] = json.loads(
        dumps(export_openapi(*public_surfaces(), version=version))
    )
    return document


def checked_in_path(version: str = "v1") -> Path:
    """The source checkout's ``openapi/<version>.json``."""
    return _SOURCE_ROOT / "openapi" / f"{version}.json"


def checked_in_text(version: str = "v1") -> str:
    """The checked-in document: from the installed package, else from the source checkout."""
    packaged = resources.files("oaf_api").joinpath("openapi", f"{version}.json")
    if packaged.is_file():
        return packaged.read_text("utf-8")
    return checked_in_path(version).read_text("utf-8")


def versions_text() -> str:
    """The versions file shipped with this build (``openapi/versions.json``)."""
    packaged = resources.files("oaf_api").joinpath("openapi", "versions.json")
    if packaged.is_file():
        return packaged.read_text("utf-8")
    return (_SOURCE_ROOT / "openapi" / "versions.json").read_text("utf-8")


def operation_ids(document: dict[str, Any]) -> set[str]:
    return {
        op["operationId"]
        for item in document.get("paths", {}).values()
        for method, op in item.items()
        if method in _METHODS
    }


def problems(document: dict[str, Any], allow: Iterable[str]) -> list[str]:
    """The kernel's checks on a document: no tenant naming outside ``allow``, schema names."""
    from oaf_kernel.openapi_rules import check_openapi, check_schema_names

    return [*check_openapi(document, list(allow)), *check_schema_names(document)]
