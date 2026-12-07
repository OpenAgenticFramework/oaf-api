# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The operator routes the gateway forwards to ``oaf-runner`` (M10 section 3), as declared here.

They are served by ``oaf-runner`` behind the gateway's operator check (Ruling N2), so they belong in
the one ``openapi/v1.json`` (Ruling I3). Until the pinned ``oaf-runner`` image publishes its own
document (Task 16), this router declares their method, path and operation id; its handlers are never
served.
"""

from fastapi import APIRouter
from oaf_kernel.errors import ApiError

# (method, path under /v1, operationId), M10 section 3. updateEgressAllowlist is allow-listed to
# name tenants (R9, R30).
RUNNER_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("GET", "/operator/egress-allowlist", "getEgressAllowlist"),
    ("PUT", "/operator/egress-allowlist", "updateEgressAllowlist"),
)


async def _served_by_oaf_runner() -> None:
    raise ApiError("platform.unavailable", status=503)


def runner_operations_router() -> APIRouter:
    """One route per forwarded ``oaf-runner`` operation, paths relative to ``/v1``."""
    router = APIRouter()
    for method, path, operation_id in RUNNER_OPERATIONS:
        router.add_api_route(
            path,
            _served_by_oaf_runner,
            methods=[method],
            operation_id=operation_id,
            summary=operation_id,
        )
    return router
