# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The guard that keeps the M13 harness honest about which M1 paths are real.

Every M01 path this suite drives is the real module. Sign-up and the self-service password reset
have been since oaf-api#128, and the admin-triggered reset link (``createPasswordResetLink``) since
oaf-api#232 named and built its definer -- it was the last step on the kernel's M01 fake.

So the tripwire that refused to keep using that fake once the real service grew the method has
fired its last and is gone with the fake. What is tested here is the guard that remains:
``_accounts_are_real``, which refuses if the module those two steps drive ever disappears. It is
tested in both directions, because an untested guard is the same reminder with more ceremony.

``test_the_reset_link_step_drives_the_real_service`` is the half that replaces the retired
tripwire: it is what would go red if somebody reintroduced a fake behind that step.
"""

import importlib.util
import inspect

import pytest

from tests.m01.harness import RealM01Harness
from tests.m13 import harness as m13_harness
from tests.m13.harness import (
    M01_ACCOUNTS_MODULE,
    RealObservabilityHarness,
    _accounts_are_real,
)


def test_the_accounts_module_the_harness_drives_is_the_real_one() -> None:
    """``find_spec`` of the module, not ``hasattr`` on ``Identity``: sign-up and reset live on
    ``AccountService``, so the old attribute check would have stayed silent for ever."""
    assert M01_ACCOUNTS_MODULE == "oaf_api.m01_identity.accounts"
    assert importlib.util.find_spec(M01_ACCOUNTS_MODULE) is not None
    _accounts_are_real()


def test_the_accounts_guard_fires_when_the_module_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m13_harness, "M01_ACCOUNTS_MODULE", "oaf_api.m01_identity.no_such_module")
    with pytest.raises(AssertionError) as tripped:
        _accounts_are_real()
    assert "oaf-api#128" in str(tripped.value)


def test_the_m01_fake_is_gone_from_this_harness() -> None:
    """Nothing in the M13 harness reaches for the kernel's M01 fake any more (oaf-api#232).

    Read out of the module's own source rather than asserted as an absent attribute: the fake was
    reached through a helper and a lazily-created attribute, so "no attribute named X" would have
    passed against the version that had both.
    """
    source = inspect.getsource(m13_harness)
    assert "FakeIdentity" not in source
    assert "M01_NOT_BUILT_YET" not in source
    assert not hasattr(m13_harness, "_still_absent_from_the_real_m01")


def test_the_reset_link_step_drives_the_real_service(
    harness: RealObservabilityHarness,
) -> None:
    """The reset-link step calls the real ``Identity``, which really has the operation.

    The replacement for the retired tripwire, and the direction that matters: the step's own
    assertion in the suite would pass against a fake, so what is checked here is that the method it
    calls is the one on the real service.
    """
    assert isinstance(harness.m01, RealM01Harness)
    assert hasattr(harness.m01.identity, "create_password_reset_link")
    source = inspect.getsource(type(harness).reset_link)
    assert "self.m01.identity.create_password_reset_link" in source
