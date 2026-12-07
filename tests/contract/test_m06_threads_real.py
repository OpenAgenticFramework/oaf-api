# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M06ThreadsSuite`` against the real M6 threads (``tests/m06/harness.py``), S32.

Every name of the suite runs and none is skipped. The threads are ``PostgresThreads`` over
``m06_agents.threads`` and ``m06_agents.thread_messages`` reached as ``oaf_app`` through the
kernel's ``scoped_transaction``, with M1's real answer about who each credential is: a session's
user, an API key's creator, a run's own thread. Each agent is a new one, created and published
through the real service on ``minimal@0.3.0`` with conversation memory on.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.testing.m06_agents import M06ThreadsSuite

from tests.dbsupport import Install
from tests.m06.harness import RealThreadsHarness


class TestM06ThreadsReal(M06ThreadsSuite):
    @pytest.fixture
    async def harness(self, install: Install, fresh_db: str) -> AsyncIterator[RealThreadsHarness]:
        h = RealThreadsHarness(install, fresh_db)
        await h.start()
        try:
            yield h
        finally:
            await h.close()
