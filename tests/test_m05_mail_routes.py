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


def test_with_no_imap_server_the_connection_only_sends_from_its_sender() -> None:
    [send] = mail_specs(
        _info("smtp.example.test"),
        {"smtp_host": "smtp.example.test", "sender": "news@example.test"},
    )
    assert send.route == "con_mail.mail_send"
    assert send.mail is not None
    assert (send.mail.host, send.mail.sender) == ("smtp.example.test", "news@example.test")


def test_a_sender_is_never_on_the_route_that_reads() -> None:
    read, send = mail_specs(
        _info("imap.example.test", "smtp.example.test"),
        {
            "imap_host": "imap.example.test",
            "smtp_host": "smtp.example.test",
            "sender": "news@example.test",
        },
    )
    assert read.mail is not None and send.mail is not None
    assert (read.mail.sender, send.mail.sender) == (None, "news@example.test")


def test_no_smtp_server_gives_no_route() -> None:
    assert mail_specs(_info("imap.example.test"), {"imap_host": "imap.example.test"}) == []
