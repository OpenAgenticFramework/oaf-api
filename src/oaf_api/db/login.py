# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An engine for one process login, built the one way that works with a libpq conninfo."""

from typing import Any

from oaf_kernel.db.engine import create_engine
from psycopg.conninfo import conninfo_to_dict
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = ["login_engine"]


def login_engine(conninfo: str, **kw: Any) -> AsyncEngine:
    """The kernel's engine for ``conninfo``: libpq's ``key=value`` form or a ``postgresql://`` URI.

    The settings hand every login over as a conninfo (``Settings.database_conninfo``, a password
    file joined to host, port, name and user), and that is not a SQLAlchemy URL: passed to
    ``create_engine`` as one, ``make_url`` refuses it. So the login's parts go in as keyword
    arguments instead -- and as parts, not as a ``conninfo`` keyword, because the dialect passes
    its own (empty) conninfo positionally and a second one fails every connection.
    """
    return create_engine("postgresql+psycopg://", connect_args=conninfo_to_dict(conninfo), **kw)
