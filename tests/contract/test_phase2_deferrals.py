# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PHASE_2_DEFERRED`` (``tests/contract/conftest.py``) against the suites it deselects from.

A deferral that names no real test deselects nothing and reads as coverage; one that is also in a
runner's ``BUILT`` would switch off a test somebody turned on. Both are refused here, and every
name carries the ticket that turns it on.
"""

import importlib
import re

import pytest
from oaf_kernel.testing.harness import ContractSuite

from tests.contract.conftest import PHASE_2_DEFERRED, PHASE_3_DEFERRED, PHASE_4_DEFERRED

_OWNER = re.compile(r"(oaf-api|oaf-triggers|oaf-kernel)#\d+")


@pytest.mark.parametrize("runner", sorted(PHASE_2_DEFERRED))
def test_phase2_deferrals_name_real_tests(runner: str) -> None:
    module = importlib.import_module(f"tests.contract.{runner.removesuffix('.py')}")
    suites = [
        v
        for v in vars(module).values()
        if isinstance(v, type) and issubclass(v, ContractSuite) and v is not ContractSuite
    ]
    assert suites, f"{runner} defines no contract suite"
    names = {n for suite in suites for n in dir(suite) if n.startswith("test_")}
    deferred = PHASE_2_DEFERRED[runner]
    assert set(deferred) <= names, sorted(set(deferred) - names)
    assert not set(deferred) & set(getattr(module, "BUILT", ())), "deferred and BUILT"
    assert all(_OWNER.fullmatch(owner) for owner in deferred.values()), deferred


def test_phase2_deferrals_are_the_kernels_new_names() -> None:
    """61 names, as oaf-kernel#146 wrote them, less the one this repository runs (the M01 guard
    test), plus the one existing M17 name that commit extended to a phase 2 operation -- counted
    so a name dropped from the map cannot leave quietly. oaf-api#26 moved its twelve M01 names to
    ``BUILT``, oaf-api#27 its sixteen, and oaf-api#369 built the M04 bedrock test
    (``test_m04_real.py`` left the map entirely): 62 then, 33 after. oaf-api#28 turned on
    thirteen M03 names, and oaf-api#33 its three M17 names (``test_m17_real.py`` left the map
    too): 17 then. oaf-api#29 turned on three of M13's four ``record_link_audit`` names (the
    fourth waits on oaf-kernel#148): 14 then. oaf-api#36 turned on M13's two telemetry-settings
    names: 12 then. oaf-api#37 turned on the stalled-purge warning (its three alert names wait on
    oaf-kernel#154 and oaf-kernel#157): 11 then. oaf-api#429 turned on M03's three webhook names
    (A91, ``verify_webhook_signature``): 8 then. Kernel f36d990 (oaf-kernel#67) fixed the four M13
    names that waited on the suite itself: 4 now."""
    assert sum(len(v) for v in PHASE_2_DEFERRED.values()) == 4


def test_phase3_deferrals_name_real_tests() -> None:
    """``PHASE_3_DEFERRED`` held to the same rules: real names, none also BUILT, each owned.

    One test over every runner rather than one per runner: the map is empty since oaf-api#54, and
    a parametrisation over nothing is a skip, which a contract run must not show."""
    for runner, deferred in PHASE_3_DEFERRED.items():
        module = importlib.import_module(f"tests.contract.{runner.removesuffix('.py')}")
        names = {
            n
            for v in vars(module).values()
            if isinstance(v, type) and issubclass(v, ContractSuite) and v is not ContractSuite
            for n in dir(v)
            if n.startswith("test_")
        }
        assert set(deferred) <= names, sorted(set(deferred) - names)
        assert not set(deferred) & set(getattr(module, "BUILT", ())), "deferred and BUILT"
        assert not set(deferred) & set(PHASE_2_DEFERRED.get(runner, {})), "deferred twice"
        assert all(_OWNER.fullmatch(owner) for owner in deferred.values()), deferred


def test_phase3_deferrals_are_counted() -> None:
    """Ten names when oaf-api#46 moved the pin to kernel 5057a17: oaf-api#40's six, oaf-api#48's
    two and oaf-api#54's two. Each ticket that turns names on lowers this count. oaf-api#48 turned
    on its two M04 names: 8 then. oaf-api#40 turned on its six M03 names (minted tokens and the
    installation root; ``test_m03_real.py`` left the map): 2 then. oaf-api#54 turned on its two
    M13 names (the run credential's own entries, usage by agent): 0 now."""
    assert sum(len(v) for v in PHASE_3_DEFERRED.values()) == 0


def test_phase4_deferrals_name_real_tests() -> None:
    """``PHASE_4_DEFERRED`` held to the same rules: real names, none also BUILT, none deferred
    twice, each owned."""
    for runner, deferred in PHASE_4_DEFERRED.items():
        module = importlib.import_module(f"tests.contract.{runner.removesuffix('.py')}")
        names = {
            n
            for v in vars(module).values()
            if isinstance(v, type) and issubclass(v, ContractSuite) and v is not ContractSuite
            for n in dir(v)
            if n.startswith("test_")
        }
        assert set(deferred) <= names, sorted(set(deferred) - names)
        assert not set(deferred) & set(getattr(module, "BUILT", ())), "deferred and BUILT"
        assert not set(deferred) & set(PHASE_2_DEFERRED.get(runner, {})), "deferred twice"
        assert not set(deferred) & set(PHASE_3_DEFERRED.get(runner, {})), "deferred twice"
        assert all(_OWNER.fullmatch(owner) for owner in deferred.values()), deferred


def test_phase4_deferrals_are_counted() -> None:
    """Fourteen M13 names when the serve side of oaf-kernel#192 moved the pin to kernel f92b3c4
    (oaf-kernel#199); oaf-api#63's first slice turned on five and its second seven. Each ticket
    that turns names on lowers this count. Two are the Telegram adapter's; oaf-api#556's kernel
    pin (ea402d2, carrying oaf-kernel#247) added the workflow-channel delivery name, the third.
    oaf-api#695 added the fourth, an M05 assignments name whose API-key share M1 cannot hold
    (oaf-kernel#334); kernel f36d990 dropped that share and the name runs: 3 now."""
    assert sum(len(v) for v in PHASE_4_DEFERRED.values()) == 3
