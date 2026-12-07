# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The process's log masking (ADR 0016 point 9): every value the vault handles is remembered.

One ``MaskingFilter`` per process. It keeps keyed hashes only, never a value. The API process and
the internal listener apply it to every record they make, with ``oaf_api.process_logging``
(oaf-api#205); ``install_masking`` attaches it to one handler, which tests use for a capture.
"""

import logging

from oaf_kernel.logmask import MIN_LENGTH, MaskingFilter

MASK = MaskingFilter()


def remember(value: str) -> None:
    """Mask ``value`` (and its base64 and hex forms) in every log line for a while."""
    if len(value) >= MIN_LENGTH:
        MASK.remember(value)


def install_masking(handler: logging.Handler) -> None:
    """Attach the process's filter to ``handler`` (idempotent)."""
    if MASK not in handler.filters:
        handler.addFilter(MASK)
