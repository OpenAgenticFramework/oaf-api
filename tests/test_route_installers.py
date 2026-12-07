# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every route installer in ``oaf_api`` is reached by a process factory (oaf-api#181).

A route installer that nothing calls reads as a route that works: the handlers exist, their tests
pass against a hand-built app, and the production process answers 404. M1's ``install_identity``
sat like that until oaf-api#181. This test walks the package for installers rather than listing the
known ones, because a remembered list is how the next one arrives uncalled.

**What counts as a route installer:** a public function named ``install_*`` that takes the app or
the gateway, by annotation (``FastAPI``, ``ApiGateway``) or by parameter name (``app``,
``gateway``). ``install_masking`` (M3's log filter) takes a logging handler and
``install_masking_on_process`` takes filters; neither is a route installer, so they are out by that
rule and not by a list.

**What counts as reached:** the installer's own code runs while one of the three process factories
builds its app -- ``create_app``, ``create_internal_app``, ``create_auth_app``. Observed with a
profile hook rather than by searching the factories' source, so an import that is never called, or
a call on a branch the factory never takes, does not count.
"""

import importlib
import inspect
import pkgutil
import sys
import typing
from collections.abc import Callable, Iterator
from types import CodeType, FrameType, FunctionType
from typing import Any

from fastapi import FastAPI
from pydantic import SecretStr

import oaf_api
from oaf_api.app import create_app, create_internal_app
from oaf_api.auth_app import create_auth_app
from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.settings import Settings

# Installers that are deliberately not wired yet, each with the ticket that wires it. An entry here
# must still exist and still be unreached: both are asserted, so this list cannot outlive the gap.
NOT_WIRED_YET: dict[str, str] = {}

# A login that reaches nothing: building an app opens no connection.
_URL = "postgresql://{user}@127.0.0.1:1/none"


def _modules() -> Iterator[str]:
    for info in pkgutil.walk_packages(oaf_api.__path__, f"{oaf_api.__name__}."):
        # Migration revisions are data for oaf-migrate, not modules a process imports.
        if ".migrations" in info.name or info.name.endswith(".__main__"):
            continue
        yield info.name


def _takes_an_app(fn: FunctionType) -> bool:
    try:
        hints = typing.get_type_hints(fn)
    except Exception:
        hints = {}
    for name, param in inspect.signature(fn).parameters.items():
        if name in ("app", "gateway"):
            return True
        if hints.get(name, param.annotation) in (FastAPI, ApiGateway):
            return True
    return False


def route_installers() -> dict[str, FunctionType]:
    """Every public ``install_*`` route installer defined anywhere in ``oaf_api``."""
    found: dict[str, FunctionType] = {}
    for name in _modules():
        module = importlib.import_module(name)
        for attr, obj in vars(module).items():
            if not attr.startswith("install_") or not isinstance(obj, FunctionType):
                continue
            if obj.__module__ != module.__name__:
                continue  # imported here, defined elsewhere: counted where it is defined
            if _takes_an_app(obj):
                found[f"{module.__name__}.{attr}"] = obj
    return found


def _factories() -> dict[str, Callable[[], FastAPI]]:
    def settings(user: str) -> Settings:
        return Settings(env="dev", database_url=SecretStr(_URL.format(user=user)))

    return {
        "create_app": lambda: create_app(settings("oaf_app")),
        "create_internal_app": lambda: create_internal_app(settings("oaf_app")),
        "create_auth_app": lambda: create_auth_app(settings("oaf_auth")),
    }


def reached_codes() -> set[CodeType]:
    """The code objects that ran while each process factory built its app."""
    codes: set[CodeType] = set()

    def profile(frame: FrameType, event: str, arg: Any) -> None:
        if event == "call":
            codes.add(frame.f_code)

    for build in _factories().values():
        previous = sys.getprofile()
        sys.setprofile(profile)
        try:
            build()
        finally:
            sys.setprofile(previous)
    return codes


def test_the_walk_finds_the_installers_it_exists_to_find() -> None:
    """A negative control on the walker: a walk that found nothing would pass the test below."""
    found = route_installers()
    for known in (
        "oaf_api.m01_identity.routes_auth.install_auth_routes",
        "oaf_api.m01_identity.routes_members.install_identity",
        "oaf_api.m02_tenancy.routes.install_tenancy",
    ):
        assert known in found, f"the walk missed {known}"
    assert "oaf_api.m03_vault.masking.install_masking" not in found  # a log filter, not routes


def test_every_route_installer_is_reached_by_a_process() -> None:
    found = route_installers()
    reached = reached_codes()
    unreached = sorted(name for name, fn in found.items() if fn.__code__ not in reached)
    unexplained = [name for name in unreached if name not in NOT_WIRED_YET]
    assert not unexplained, (
        "route installers no process calls (wire them in create_app, create_internal_app or "
        f"create_auth_app, or list them in NOT_WIRED_YET with the ticket that will): {unexplained}"
    )


def test_the_not_wired_list_names_only_live_gaps() -> None:
    found = route_installers()
    reached = reached_codes()
    for name, ticket in NOT_WIRED_YET.items():
        assert name in found, f"{name} is no longer a route installer; drop it from NOT_WIRED_YET"
        assert found[name].__code__ not in reached, (
            f"{name} is wired now; drop it from NOT_WIRED_YET ({ticket})"
        )
