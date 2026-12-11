# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Checks a starter's filled form (oaf-api#92). Every refusal is ``request.validation`` and names
the field, so the page can show it where the person typed."""

import re
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import available_timezones

from oaf_kernel.contracts.m06_agents import check_allowed_host
from oaf_kernel.errors import ApiError

from oaf_api.starters.types import Starter, StarterField

__all__ = ["check_values", "refused"]

MAX_TEXT = 120
MAX_URL = 2048
_EMAIL = re.compile(r"^[^@\s,;:<>{}()\"\\]+@[^@\s,;:<>{}()\"\\]+\.[^@\s,;:<>{}()\"\\]+$")
_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def refused(field: str, reason: str) -> ApiError:
    return ApiError("request.validation", status=422, details={"field": field, "reason": reason})


def _text(field: StarterField, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise refused(field.name, "required")
    text = value.strip()
    # Braces open an expression in a workflow's settings, and a line break ends an email header.
    if len(text) > MAX_TEXT:
        raise refused(field.name, "too_long")
    if "{{" in text or "}}" in text or not text.isprintable():
        raise refused(field.name, "characters")
    return text


def _url(field: StarterField, value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    try:
        parts = urlsplit(text)
        usable = parts.scheme in ("http", "https") and bool(parts.hostname)
        usable = usable and parts.username is None and parts.port in (None, 80, 443)
        check_allowed_host(parts.hostname or "")
    except (ValueError, ApiError):
        usable = False
    if not usable or len(text) > MAX_URL or not text.isprintable() or " " in text:
        raise refused(field.name, "url")
    return text


def _email(field: StarterField, value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if len(text) > 320 or not text.isprintable() or not _EMAIL.fullmatch(text):
        raise refused(field.name, "email")
    return text


_ENTRY = {"text_list": _text, "url_list": _url, "email_list": _email}


def _list(field: StarterField, value: Any) -> list[str]:
    if not isinstance(value, list) or not value:
        raise refused(field.name, "required")
    if field.max_items is not None and len(value) > field.max_items:
        raise refused(field.name, "too_many")
    check = _ENTRY[field.kind]
    return list(dict.fromkeys(check(field, entry) for entry in value))


def _one(field: StarterField, value: Any) -> Any:
    if field.kind in _ENTRY:
        return _list(field, value)
    if field.kind == "switch":
        if not isinstance(value, bool):
            raise refused(field.name, "switch")
        return value
    if field.kind == "time":
        if not isinstance(value, str) or not _TIME.fullmatch(value):
            raise refused(field.name, "time")
        return value
    if field.kind == "time_zone":
        if not isinstance(value, str) or value not in available_timezones():
            raise refused(field.name, "time_zone")
        return value
    return _text(field, value)


def check_values(starter: Starter, values: dict[str, Any]) -> dict[str, Any]:
    """The values, checked and tidied. A switch left out is off."""
    known = {field.name for field in starter.fields}
    for name in values:
        if name not in known:
            raise refused(name, "unknown")
    checked: dict[str, Any] = {}
    for field in starter.fields:
        given = values.get(field.name)
        if given is None:
            if field.required:
                raise refused(field.name, "required")
            checked[field.name] = False if field.kind == "switch" else None
            continue
        checked[field.name] = _one(field, given)
    return checked
