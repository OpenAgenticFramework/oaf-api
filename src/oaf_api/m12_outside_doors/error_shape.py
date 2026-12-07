# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The kernel's one error shape as a document component (M12 section 2a point 1).

Every error the gateway renders is ``{"error": {code, message, message_key, details, request_id}}``
(``oaf_kernel.errors.error_body``), validation failures included: a 422 is
``request.validation`` in this shape, never FastAPI's ``HTTPValidationError``. The models describe
that body for the document; nothing serves or validates with them.
"""

from typing import Any

from pydantic import BaseModel
from pydantic.json_schema import models_json_schema


class ErrorBody(BaseModel):
    code: str
    message: str
    message_key: str
    details: dict[str, Any]
    request_id: str


class ErrorResponse(BaseModel):
    error: ErrorBody


def error_components() -> dict[str, Any]:
    """``ErrorResponse`` and ``ErrorBody`` as ``components.schemas`` entries."""
    _, schemas = models_json_schema(
        [(ErrorResponse, "validation")], ref_template="#/components/schemas/{model}"
    )
    return {name: schemas["$defs"][name] for name in ("ErrorBody", "ErrorResponse")}


ERROR_REF = {"$ref": "#/components/schemas/ErrorResponse"}
ERROR_RESPONSE: dict[str, Any] = {
    "description": "The kernel error shape: a stable `code`, a localised `message`, and the "
    "`request_id` to quote when reporting it.",
    "content": {"application/json": {"schema": ERROR_REF}},
}
# FastAPI's own validation components, replaced by the shape above wherever they appear.
FASTAPI_VALIDATION = ("HTTPValidationError", "ValidationError")
