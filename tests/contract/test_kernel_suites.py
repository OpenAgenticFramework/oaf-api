# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The kernel contract suites this repository implements, checked against the installed kernel.

Each module's real runner (``tests/contract/test_<module>_real.py``) subclasses its kernel suite and
arrives with that module's task. Until then these checks are what ``kernel-contract.yml`` runs for a
module: the installed kernel still provides the contract types and the suite this repository will
run, and the suite registry is consistent. A kernel commit that removes or renames a contract type a
suite imports fails here; a change in a contract's behaviour is caught only by the real runner.
"""

import importlib

import pytest
from oaf_kernel.testing.harness import (
    DEFERRED,
    REAL_ONLY,
    SUITES,
    ContractSuite,
    deferred_names_present,
    unknown_real_only,
)

# Module -> its suite class, for every module whose real implementation lives in oaf-api
# (docs/SPEC.md). M4's LLM-provider suite is not here: it runs against each provider adapter.
OWNED_SUITES = {
    "m01_identity": "M01IdentitySuite",
    "m02_tenancy": "M02TenancySuite",
    "m03_vault": "M03VaultSuite",
    "m04_providers": "M04ProvidersSuite",
    # Slice 2's subset (S12). The module's other suite, ``ToolRunnerSuite``, is the in-box tool
    # library's and runs in oaf-box.
    "m05_tools": "M05ToolsSuite",
    # Slices 3 and 4's threads subset (S32): the M6 suite the kernel ships for the real service.
    "m06_agents": "M06ThreadsSuite",
    "m12_gateway": "M12GatewaySuite",
    "m13_observability": "M13ObservabilitySuite",
    # oaf-api#52: the platform side of the meta assistant (``test_m15_real.py``).
    "m15_assistant": "M15AssistantSuite",
    "m17_setup": "M17SetupSuite",
}


@pytest.mark.parametrize("module", sorted(OWNED_SUITES))
def test_kernel_provides_the_contract_and_its_suite(module: str) -> None:
    importlib.import_module(f"oaf_kernel.contracts.{module}")
    testing = importlib.import_module(f"oaf_kernel.testing.{module}")
    name = OWNED_SUITES[module]
    suite = getattr(testing, name, None)
    assert isinstance(suite, type) and issubclass(suite, ContractSuite), (
        f"oaf_kernel.testing.{module} has no contract suite {name}"
    )
    assert SUITES.get(name) is suite, f"{name} is not registered"
    assert any(n.startswith("test_") for n in dir(suite)), f"{name} has no tests"


def test_real_only_names_only_tests_that_exist() -> None:
    for module in OWNED_SUITES:
        importlib.import_module(f"oaf_kernel.testing.{module}")
    assert unknown_real_only(SUITES, REAL_ONLY) == {}


def test_no_deferred_test_is_written() -> None:
    for module in OWNED_SUITES:
        importlib.import_module(f"oaf_kernel.testing.{module}")
    assert deferred_names_present(SUITES, DEFERRED) == []
