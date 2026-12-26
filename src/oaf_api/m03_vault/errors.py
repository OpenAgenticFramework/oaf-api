# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M03 section 5: every code the vault raises, with its status.

A code raised by a definer arrives as SQLSTATE ``P0001`` with the code as the message; only a
message in this table is turned into an ``ApiError``, so no other database text reaches a caller.
"""

from oaf_kernel.errors import ApiError
from sqlalchemy.exc import DBAPIError

STATUS: dict[str, int] = {
    "vault.secret_not_found": 404,
    "vault.secret_name_taken": 409,
    "vault.invalid_secret_value": 400,
    "vault.tenant_key_pending": 409,
    "vault.unavailable": 503,
    "vault.service_not_allowed": 403,
    # Ruling R22 (oaf-api#290): the run asked for a provider its recorded scope does not
    # name. 403 and not 404, from the kernel's own map: the provider is the tenant's and the
    # run is in that tenant, so "you may not use that one" is the true answer and hiding it
    # behind secret_not_found would say the key is missing when the scope is what refused.
    "vault.provider_not_bound_to_run": 403,
    # S10-3 (oaf-api#308): the run asked for a connection its recorded scope does not bind. 403
    # for the reason the provider code above is: the scope refused, not a missing secret.
    "vault.not_bound_to_run": 403,
    # Phase 2 (oaf-api#28): the injected way's two refusals, and the file keys'.
    "vault.not_injectable": 403,
    "vault.no_injection_on_remote_runner": 403,
    "vault.file_key_not_found": 404,
    "vault.file_key_exists": 409,
    "vault.rotation_in_progress": 409,
    # Phase 3 (oaf-api#40): minting and the installation root.
    "vault.mint_not_supported": 400,
    "vault.connection_needs_attention": 409,
    "vault.signing_key_not_found": 404,
    "vault.master_key_exists": 409,
    "vault.key_not_found": 404,
    "vault.backup_invalid": 400,
    "vault.destroy_condition_not_met": 409,
    "vault.tenant_deleted": 409,
    "vault.lifecycle_row_invalid": 409,
    "vault.sealed_value_invalid": 400,
    "auth.forbidden": 403,
    "auth.operator_required": 403,
    "auth.credential_kind_not_accepted": 403,
    "request.validation": 400,
    "platform.internal": 500,
}


def vault_error(code: str, **details: object) -> ApiError:
    return ApiError(code, status=STATUS[code], details=dict(details))


def key_file_detail(exc: BaseException) -> dict[str, str]:
    """``{"key_file": <name>}`` when an unusable master-key file is why the vault refused, and
    ``{}`` for anything else.

    ``crypto.Unopenable`` carries the file name, and every catch site suppresses its cause with
    ``raise ... from None`` -- deliberately, so a vault internal never reaches a caller -- so the
    name on the exception alone would have no reader at all. This copies the one detail an
    operator can act on
    onto the error that **is** emitted (oaf-api#237). Most of what raises ``Unopenable`` is a row
    that will not open, which names no file, so a refusal says *which file* only where a file is
    the reason. It never carries a key byte: ``key_file`` is a file name.
    """
    name = getattr(exc, "key_file", None)
    return {"key_file": name} if isinstance(name, str) and name else {}


def database_error(exc: DBAPIError) -> ApiError:
    """The caller's error for a database failure: the M03 code a definer raised (SQLSTATE ``P0001``
    with a section 5 code as its message), and ``platform.internal`` for anything else, its detail
    dropped. ``lifecycle`` maps a definer's caller refusal (``42501``) itself, first.

    The driver error's class and SQLSTATE go on the internal error as a note (oaf-api#144).
    ``oaf-admin`` prints it; no HTTP answer carries a note. Never the driver's message, which can
    quote the connection string or a value."""
    code = raised_code(exc)
    if code is not None:
        return vault_error(code)
    internal = vault_error("platform.internal")
    sqlstate = getattr(exc.orig, "sqlstate", None) or "none"
    internal.add_note(f"database error {type(exc.orig).__name__}, SQLSTATE {sqlstate}")
    return internal


def raised_code(exc: DBAPIError) -> str | None:
    """The M03 code a definer raised, or ``None`` for any other database error."""
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    diag = getattr(orig, "diag", None)
    message = getattr(diag, "message_primary", None)
    return message if message in STATUS else None
