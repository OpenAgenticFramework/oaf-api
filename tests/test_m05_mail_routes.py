# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``imap_smtp``'s two mail routes from a stored connection (OpenAgenticFramework#668)."""

from oaf_kernel.contracts.m05_tools import ConnectionInfo

from oaf_api.m05_tools.mail_routes import mail_specs


def _info(*hosts: str) -> ConnectionInfo:
    return ConnectionInfo(
        connection_id="con_mail",
        name="Mailbox",
        kind="imap_smtp",
        status="ok",
        secret_hosts=hosts,
        secret_id="sec_mail",
    )


def test_both_routes_from_the_two_hosts() -> None:
    specs = mail_specs(
        _info("imap.example.test", "smtp.example.test"),
        {"imap_host": "imap.example.test", "smtp_host": "smtp.example.test"},
    )
    assert [s.route for s in specs] == ["con_mail.mail_read", "con_mail.mail_send"]


def test_a_host_the_broker_would_refuse_gives_no_route_never_an_error() -> None:
    """A single-label host passes the settings check but not the broker's ``MailRoute``: the
    connection gets no route (fail closed) rather than a ``route_specs`` that raises."""
    assert (
        mail_specs(_info("localhost"), {"imap_host": "localhost", "smtp_host": "localhost"}) == []
    )


def test_missing_host_settings_give_no_route() -> None:
    assert mail_specs(_info("imap.example.test"), {"imap_host": "imap.example.test"}) == []
