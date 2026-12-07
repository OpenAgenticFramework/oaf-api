# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Where M18's objects live, built from rows and never from a caller (ADR 0006 rule 2).

* A tenant file's write: ``tenants/<tenant>/<write salt>/<file>`` (``object_path``), one path per
  write, so a superseded write never overwrites the bytes the row references (oaf-api#388).
* An installation object: ``installation/<kind>/<row id>`` (``installation_path``), from the row's
  own random id, never from the identity digest a caller names.

The parsers answer the other direction for the sweeps: which row an object found by listing would
have to be referenced by. A key that does not have exactly this shape is answered ``None``, and a
sweep leaves it alone -- no row can reference it, and nothing here guesses what it is.
"""

import re
import uuid
from dataclasses import dataclass

from oaf_kernel.contracts.m18_files import (
    InstallationObjectKind,
    installation_object_key,
    tenant_object_key,
)

__all__ = [
    "ObjectRef",
    "installation_path",
    "object_path",
    "parse_installation_path",
    "parse_object_path",
]

_TENANT_ID = r"ten_[0-9a-f]{32}"
_OBJECT = re.compile(rf"tenants/({_TENANT_ID})/([0-9a-f]{{32}})/(fil_[0-9a-f]{{32}})")
_INSTALLATION = re.compile(
    r"installation/(extension_archive|extension_signature|builtin_package)/"
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
TENANT_ID = re.compile(_TENANT_ID)


@dataclass(frozen=True)
class ObjectRef:
    """What an object's key says about the write it holds: the row id and the write's salt."""

    tenant_id: str
    file_id: str
    salt: bytes


def object_path(tenant_id: str, file_id: str, salt: bytes) -> str:
    """Where one write of a file lives: ``tenants/<tenant>/<write salt>/<file>``.

    Built from the row (its tenant, its id and the salt of the write it points at), never from a
    caller. Unique per write, so a write whose claim was superseded -- an upload that kept going
    after its link expired -- lands at a path no row references and cannot overwrite the bytes
    the row does reference. It is still under the tenant's own prefix, so the adapter's wall and a
    tenant purge (``tenants/<tenant>/``) treat it like every other object of the tenant."""
    return tenant_object_key(tenant_id, f"{salt.hex()}/{file_id}")


def parse_object_path(key: str) -> ObjectRef | None:
    found = _OBJECT.fullmatch(key)
    if found is None:
        return None
    return ObjectRef(found.group(1), found.group(3), bytes.fromhex(found.group(2)))


def installation_path(kind: InstallationObjectKind, object_id: uuid.UUID) -> str:
    return installation_object_key(kind, str(object_id))


def parse_installation_path(key: str) -> tuple[str, uuid.UUID] | None:
    found = _INSTALLATION.fullmatch(key)
    if found is None:
        return None
    return found.group(1), uuid.UUID(found.group(2))
