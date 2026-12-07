# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The process's log masking, applied to every record as it is made (ADR 0016 point 9, oaf-api#205).

ADR 0016 point 9 asks for the masking filter on every log handler. This applies it one step
earlier, to the record itself, through the standard library's record factory, because a list of
handlers is never complete:

* **uvicorn's handlers are not on the root logger.** ``uvicorn`` and ``uvicorn.access`` carry their
  own handlers and do not propagate, so a filter on the root logger's handlers never sees them.
* **The app's loggers have no handler at all** under uvicorn's configuration, so their warnings
  reach ``logging.lastResort``, which is on no logger.
* **Handlers come later.** uvicorn configures its handlers before it calls the app factory, a
  ``--log-config`` or a library can add more after start, and a filter attached at install time
  is missing from all of them.

Every record a ``Logger`` makes passes through ``logging.getLogRecordFactory()`` before any
handler or filter sees it, whichever logger it came from and whatever handlers exist then or
later. Wrapping that factory therefore covers every handler, present or future, by construction.

**What is rewritten, and why not always the message.** The kernel's ``MaskingFilter.filter``
replaces ``msg`` with the formatted message and sets ``args`` to ``None``. Done to every record,
that breaks uvicorn's access formatter, which unpacks ``args``. So a record is rewritten only as
far as it must be:

* no remembered value in the message or in any argument's text: the record is left as it was;
* a value only inside string arguments: those arguments are masked in place, which keeps their
  number and types for a formatter that reads ``args``;
* anywhere else (the format string, a mapping key the format never reads, a non-string argument,
  arguments that do not fit the format): ``msg`` becomes the masked formatted message and ``args``
  ``None``, as the kernel's filter does.

A traceback is always formatted, masked and kept in ``exc_text`` with ``exc_info`` dropped, and
``stack_info`` is masked, so no later formatter can print the original. Anything that fails while
masking fails closed: the record's text becomes the marker.

**What this does not cover.** A record not made by a ``Logger`` (``logging.makeLogRecord``, a
record built directly), a ``Logger`` subclass whose ``makeRecord`` bypasses the factory, a later
``setLogRecordFactory`` that does not chain to this one, ``extra`` fields (set on the record after
the factory returns, and not masked by the kernel's filter either), and anything written outside
``logging``. No code in this repository or its dependencies does any of these today.
"""

import logging
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from oaf_kernel.logmask import MaskingFilter
from oaf_kernel.redaction import REDACTED

RecordFactory = Callable[..., logging.LogRecord]


class MaskingRecordFactory:
    """The record factory of a masked process: the previous factory, then the masking."""

    def __init__(self, inner: RecordFactory, filters: tuple[MaskingFilter, ...]) -> None:
        self.inner = inner
        self.filters = filters

    def __call__(self, *args: Any, **kwargs: Any) -> logging.LogRecord:
        record = self.inner(*args, **kwargs)
        mask_record(record, self.filters)
        return record


def install_masking_on_process(*filters: MaskingFilter) -> None:
    """Mask every record this process makes with each of ``filters`` (idempotent).

    Call it in each process factory. A filter already installed is not applied twice; a new one is
    added to those already there.
    """
    current = logging.getLogRecordFactory()
    if isinstance(current, MaskingRecordFactory):
        added = tuple(f for f in dict.fromkeys(filters) if f not in current.filters)
        if not added:
            return
        logging.setLogRecordFactory(MaskingRecordFactory(current.inner, current.filters + added))
        return
    logging.setLogRecordFactory(MaskingRecordFactory(current, tuple(dict.fromkeys(filters))))


def mask_record(record: logging.LogRecord, filters: Iterable[MaskingFilter]) -> None:
    """Rewrite ``record`` so that no value remembered by ``filters`` can be formatted from it."""
    masks = tuple(filters)
    try:
        _mask_message(record, masks)
        _mask_traces(record, masks)
    except Exception:
        record.msg, record.args = REDACTED, None
        record.exc_info, record.exc_text, record.stack_info = None, None, None


def _mask(text: str, masks: tuple[MaskingFilter, ...]) -> str:
    for m in masks:
        text = m.mask(text)
    return text


def _clean(value: object, masks: tuple[MaskingFilter, ...]) -> bool:
    text = str(value)
    return _mask(text, masks) == text


def _masked_arg(value: object, masks: tuple[MaskingFilter, ...]) -> object:
    return _mask(value, masks) if isinstance(value, str) else value


def _mask_message(record: logging.LogRecord, masks: tuple[MaskingFilter, ...]) -> None:
    args = record.args
    if not args:
        message = str(record.msg)
        masked = _mask(message, masks)
        if masked != message:
            record.msg = masked
        return
    kept: tuple[object, ...] | dict[Any, object] | None = None
    values: Iterable[object] = ()
    if isinstance(args, Mapping):
        kept = {k: _masked_arg(v, masks) for k, v in args.items()}
        values = [*kept.keys(), *kept.values()]
    elif isinstance(args, tuple):
        kept = tuple(_masked_arg(a, masks) for a in args)
        values = kept
    if kept is not None and isinstance(record.msg, str) and _clean(record.msg, masks):
        try:
            formatted: str | None = record.msg % kept
        except (TypeError, ValueError, KeyError):
            formatted = None  # arguments that do not fit: collapse below, with the fallback text
        if formatted is not None and _clean(formatted, masks):
            if all(_clean(v, masks) for v in values):
                record.args = kept
                return
    try:
        message = record.getMessage()
    except (TypeError, ValueError, KeyError):
        message = f"{record.msg} {record.args}"  # the kernel filter's fallback for a bad format
    record.msg, record.args = _mask(message, masks), None


def _mask_traces(record: logging.LogRecord, masks: tuple[MaskingFilter, ...]) -> None:
    if record.exc_info and record.exc_info[0] is not None:
        record.exc_text = logging.Formatter().formatException(record.exc_info)
    record.exc_info = None
    if record.exc_text:
        record.exc_text = _mask(record.exc_text, masks)
    if record.stack_info:
        record.stack_info = _mask(record.stack_info, masks)
