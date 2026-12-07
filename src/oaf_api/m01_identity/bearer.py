# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The bearer value format of every ``oaf.credentials`` row (M01 section 2, *Bearer value format*;
ADR 0009 amendment 5, ADR 0014 amendment of 2026-11-01, contracts README C73).

A value is ``<kind prefix>_ten_<tenant hex>_<secret>``: ``oafs`` session, ``oafk`` api_key,
``oafr`` run, ``oafd`` delegation, ``oafj`` job, ``oafa`` approval_link, ``oafl`` file_link; the
tenant part is the row's tenant boundary id (``ten_`` and 32 lowercase hex); the secret is 64
lowercase hex.

The tenant part is not secret and not trusted. It is the API's half of ADR 0014's two independent
resolutions: the resolver reads ``app.tenant_id`` from it, and ``app.credential_hash`` is the sha256
of the **whole** value, so ``oaf.current_tenant()`` names a tenant only when the live row with that
hash has that tenant. An edited tenant part changes the hash and names no row.
"""

import hashlib
import re
import secrets

from pydantic import SecretStr

from oaf_api.m01_identity.common import CredentialKindName

PREFIXES: dict[CredentialKindName, str] = {
    "session": "oafs",
    "api_key": "oafk",
    "run": "oafr",
    "delegation": "oafd",
    "job": "oafj",
    "approval_link": "oafa",
    "file_link": "oafl",
}
KINDS: dict[str, CredentialKindName] = {prefix: kind for kind, prefix in PREFIXES.items()}

VALUE_LENGTH = 106
# Matched with ``fullmatch`` against the whole string: nothing trimmed, no trailing newline.
_VALUE = re.compile(r"(oaf[skrdjal])_(ten_[0-9a-f]{32})_[0-9a-f]{64}")
_TENANT = re.compile(r"ten_[0-9a-f]{32}")


def bearer_hash(value: str) -> str:
    """sha256 of the UTF-8 bytes of the whole value, lowercase hex: the only form of a credential
    that leaves this module (ADR 0014). Also the invitation token's stored form."""
    return hashlib.sha256(value.encode()).hexdigest()


def parse_value(value: str) -> tuple[CredentialKindName, str] | None:
    """The kind its prefix names and its tenant part (``ten_…``), or ``None`` when ``value`` is not
    exactly in the format. Reads no database and trusts nothing it returns."""
    if len(value) != VALUE_LENGTH:
        return None
    found = _VALUE.fullmatch(value)
    if found is None:
        return None
    return KINDS[found.group(1)], found.group(2)


def new_value(kind: CredentialKindName, tenant_id: str) -> SecretStr:
    """A fresh value of ``kind`` for the row the caller is about to have a definer insert in
    ``tenant_id``, with 256 random bits of secret. A tenant part that disagrees with that row makes
    a credential that never resolves: the defect fails closed."""
    if _TENANT.fullmatch(tenant_id) is None:
        raise ValueError("a tenant part is ten_ and 32 lowercase hex")
    return SecretStr(f"{PREFIXES[kind]}_{tenant_id}_{secrets.token_hex(32)}")
