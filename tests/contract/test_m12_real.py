# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M12GatewaySuite`` against the real gateway (``ApiGateway`` in ``create_app``), Postgres 16."""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.testing.m12_gateway import M12GatewaySuite

from tests.db.conftest import Install, url_for
from tests.m12.harness import RealM12Harness


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealM12Harness]:
    admin_url = url_for(*_superuser(), fresh_db)
    driver = RealM12Harness(install.url("oaf_app", fresh_db), admin_url)
    yield driver
    await driver.aclose()


def _superuser() -> tuple[str, str]:
    from sqlalchemy.engine import make_url

    from tests.db.conftest import ADMIN_URL

    url = make_url(ADMIN_URL)
    return url.username or "postgres", url.password or ""


class TestM12Real(M12GatewaySuite):
    pass
