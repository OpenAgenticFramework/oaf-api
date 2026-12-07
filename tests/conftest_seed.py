# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Test-only credential seeding (Ruling I7).

``seed_credential(kind, tenant, subject, expires_in) -> SecretStr`` inserts one ``oaf.credentials``
row **as the migration owner, in the test database only**, and returns its bearer value, in
the bearer value format of M01 section 2 (``<kind prefix>_ten_<row tenant hex>_<secret>``). It lives
under ``tests/`` and nothing in ``src/`` can import it; the production paths stay what they are
(``oaf.mint_session`` is executable by ``oaf_auth`` alone).
"""

import hashlib
import uuid
from collections.abc import Callable, Iterator
from datetime import timedelta

import psycopg
import pytest
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr

from oaf_api.m01_identity.bearer import new_value

SeedCredential = Callable[..., SecretStr]


def bearer_hash(value: SecretStr | str) -> str:
    raw = value.get_secret_value() if isinstance(value, SecretStr) else value
    return hashlib.sha256(raw.encode()).hexdigest()


@pytest.fixture
def seed_credential(install: object, fresh_db: str) -> Iterator[SeedCredential]:
    """Seed credentials in ``fresh_db`` (the ``install`` and ``fresh_db`` fixtures of tests/db)."""
    url = install.url("oaf_owner", fresh_db)  # type: ignore[attr-defined]
    conn = psycopg.connect(url, autocommit=True)

    def seed(
        kind: str,
        tenant: str | uuid.UUID,
        subject: str | uuid.UUID | None = None,
        expires_in: timedelta | None = timedelta(hours=1),
        *,
        auth_method: str | None = None,
        acting_tenant: str | uuid.UUID | None = None,
    ) -> SecretStr:
        tenant_uuid = tenant if isinstance(tenant, uuid.UUID) else uuid.UUID(str(tenant))
        value = new_value(kind, from_uuid(tenant_uuid, "ten"))  # type: ignore[arg-type]
        conn.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, acting_tenant_id, "
            "auth_time, auth_method, expires_at) VALUES (%s, %s, %s, %s, %s, "
            "CASE WHEN %s = 'session' THEN now() END, %s, now() + %s)",
            (
                bearer_hash(value),
                str(tenant),
                kind,
                None if subject is None else str(subject),
                None if acting_tenant is None else str(acting_tenant),
                kind,
                auth_method,
                expires_in,
            ),
        )
        return value

    yield seed
    conn.close()
