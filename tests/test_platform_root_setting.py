# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The API refuses to start serving without the platform root's fingerprint (oaf-api#466 review).

The platform root ships in the signed release (``release.yaml``'s ``platform_root_fingerprint``,
phase 3 Task 12) and is pinned by default with the platform publisher approved for it (M05 R15).
A process without it would serve a trust policy that silently differs from the release's -- the
built-in package trusted by no root -- so ``create_app`` fails closed, naming the setting. The
control is the same call with the setting, and the public document's export, which never serves,
is exempt as it is for the admission login (oaf-api#460).
"""

import pytest
from oaf_kernel.testing.m05_packages import TestKey

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.openapi_document import public_surfaces
from oaf_api.settings import PlatformRootSettingError, Settings


def test_the_api_without_a_platform_root_refuses_to_start(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OAF_PLATFORM_ROOT_FINGERPRINT", raising=False)
    settings = Settings()
    assert settings.platform_root_fingerprint is None
    with pytest.raises(PlatformRootSettingError) as refused:
        create_app(settings)
    assert "OAF_PLATFORM_ROOT_FINGERPRINT" in str(refused.value)


def test_the_same_api_with_a_platform_root_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control: only the missing setting was refused. Nothing connects to build the app."""
    monkeypatch.setenv("OAF_PLATFORM_ROOT_FINGERPRINT", TestKey("platform-root").fingerprint)
    assert create_app(Settings()) is not None


def test_a_malformed_platform_root_is_refused_by_the_setting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OAF_PLATFORM_ROOT_FINGERPRINT", "sha256:not-hex")
    with pytest.raises(ValueError):
        Settings()


def test_the_document_only_build_needs_no_platform_root(monkeypatch: pytest.MonkeyPatch) -> None:
    """The public document is generated from an app that never serves (its lifespan refuses)."""
    monkeypatch.delenv("OAF_PLATFORM_ROOT_FINGERPRINT", raising=False)
    assert create_app(Settings(), document_only=True) is not None
    assert public_surfaces()
