# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An ``imap_smtp`` connection's two broker routes (M05 and M10 *Amendments (2026-11-20,
OpenAgenticFramework#382)*, ruling P4S-42; as amended 2026-12-02, OpenAgenticFramework#668).

``route_specs`` answers ``<connection_id>.mail_read`` (IMAP) and ``<connection_id>.mail_send``
(SMTP), each ``brokered``, ``auth`` ``api_key``, carrying the host, port and TLS mode, the M3 handle
and the field ``password`` -- never a value. The broker speaks IMAP and SMTP upstream; the box sends
four HTTP requests and never sees the password.

The user name is in the secret (``username_password``), so ``username`` is ``None`` and the broker
reads it from the same M03 value. ``sender`` is the connection's own when it names one; with
``None`` the broker sends from the user name. A connection with no ``imap_host`` only sends: it has
``mail_send`` and no ``mail_read``. Until the kind stores ``imap_port``, ``smtp_port`` and
``mailboxes``, the routes use the kernel's defaults: 993 and 465 with implicit TLS, mailboxes
``INBOX`` and ``Sent``. A host the connection's
``secret_hosts`` no longer lists leaves its route out (R29), so the broker refuses it as unbound.
"""

from collections.abc import Mapping
from typing import Any

from oaf_kernel.contracts.m05_tools import ConnectionInfo, RouteSpec, mail_route_specs

__all__ = ["mail_specs"]


def mail_specs(connection: ConnectionInfo, settings: Mapping[str, Any]) -> list[RouteSpec]:
    """The connection's mail routes; none when it names no SMTP server (fail closed)."""
    imap_host, smtp_host = settings.get("imap_host"), settings.get("smtp_host")
    if not isinstance(smtp_host, str):
        return []
    sender = settings.get("sender")
    try:
        return list(
            mail_route_specs(
                connection,
                # ``secret_hosts`` never holds an empty name, so this leaves ``mail_read`` out.
                imap_host=imap_host if isinstance(imap_host, str) else "",
                smtp_host=smtp_host,
                sender=sender if isinstance(sender, str) else None,
            )
        )
    except ValueError:
        # A stored host the broker's ``MailRoute`` would refuse (a bare ``localhost``, say, from
        # before the kernel checked it at the spec): no route, so the broker refuses it as
        # unbound, never a 500 from ``route_specs``.
        return []
