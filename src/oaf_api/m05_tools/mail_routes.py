# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An ``imap_smtp`` connection's two broker routes (M05 and M10 *Amendments (2026-11-20,
OpenAgenticFramework#382)*, ruling P4S-42; as amended 2026-12-02, OpenAgenticFramework#668).

``route_specs`` answers ``<connection_id>.mail_read`` (IMAP) and ``<connection_id>.mail_send``
(SMTP), each ``brokered``, ``auth`` ``api_key``, carrying the host, port and TLS mode, the M3 handle
and the field ``password`` -- never a value. The broker speaks IMAP and SMTP upstream; the box sends
four HTTP requests and never sees the password.

As the kind ships, the user name is in the secret (``username_password``), so ``username`` and
``sender`` are ``None`` and the broker reads the user name from the same M03 value. Until the kind
stores ``imap_port``, ``smtp_port``, ``sender`` and ``mailboxes``, the routes use the kernel's
defaults: 993 and 465 with implicit TLS, mailboxes ``INBOX`` and ``Sent``. A host the connection's
``secret_hosts`` no longer lists leaves its route out (R29), so the broker refuses it as unbound.
"""

from collections.abc import Mapping
from typing import Any

from oaf_kernel.contracts.m05_tools import ConnectionInfo, RouteSpec, mail_route_specs

__all__ = ["mail_specs"]


def mail_specs(connection: ConnectionInfo, settings: Mapping[str, Any]) -> list[RouteSpec]:
    """The connection's mail routes; none when either host setting is missing (fail closed)."""
    imap_host, smtp_host = settings.get("imap_host"), settings.get("smtp_host")
    if not isinstance(imap_host, str) or not isinstance(smtp_host, str):
        return []
    try:
        return list(mail_route_specs(connection, imap_host=imap_host, smtp_host=smtp_host))
    except ValueError:
        # A stored host the broker's ``MailRoute`` would refuse (a bare ``localhost``, say, from
        # before the kernel checked it at the spec): no route, so the broker refuses it as
        # unbound, never a 500 from ``route_specs``.
        return []
