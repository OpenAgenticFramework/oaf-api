# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import logging

import psycopg
from fastapi import APIRouter, Request
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.settings import Settings

logger = logging.getLogger(__name__)
router = APIRouter()


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


@router.get("/healthz")
def healthz(request: Request) -> dict[str, str]:
    settings = _settings(request)
    return {"status": "ok", "version": settings.version, "commit": settings.build_commit}


@router.get("/readyz")
def readyz(request: Request) -> dict[str, str]:
    try:
        conninfo: SecretStr = request.app.state.database_conninfo
        with psycopg.connect(conninfo.get_secret_value(), connect_timeout=2) as conn:
            row = conn.execute("SELECT current_user").fetchone()
    except (psycopg.Error, OSError) as exc:
        raise ApiError("platform.database_unreachable", status=503) from exc
    # Checked on every probe, not only at startup: a database that was unreachable when the
    # process started is checked here once it answers (oaf-api#102). Never ready as another role.
    role: str = request.app.state.database_role
    if row is None or row[0] != role:
        logger.error(
            "database session acts as %r, not the configured role %r", row and row[0], role
        )
        raise ApiError("platform.database_unreachable", status=503)
    return {"status": "ready"}
