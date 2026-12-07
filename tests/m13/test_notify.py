# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``notify_pending_action`` against the real database (oaf-api#63 second slice, oaf-kernel#231).

The suite's names (links bound to their recipient, single use, expiry, lost role, nothing stored,
the owning run, the unverified channel) run in ``tests/contract/test_m13_real.py``, in process and
over the listener. These are the ones it does not say:

* **The owner check sends nothing to anyone.** A run that does not hold the action, a run of
  another tenant and a person's credential are refused with no email, no chat message, no
  delivery row and no link minted -- for a recipient list where M1 would admit every recipient.
* **An unverified channel receives nothing**, and a verified one receives the approval under route
  kind ``chat_delivery`` (POST only), with the token read through M3's door under the run, at the
  Mattermost account the code went to -- not at whoever holds the username now.
* **A link's scope**: ``/approve/<action>#<credential>``, the credential only in the fragment, only
  in its own recipient's messages, and answering only its own action as its own recipient.
"""

import re
from urllib.parse import urlsplit

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from tests.m13.harness import UI_ORIGIN, RealObservabilityHarness

TOKEN = "PLANTED-MM-TOKEN-1"
_LINK = re.compile(r"\S*/approve/\S+")


def _links(harness: RealObservabilityHarness) -> int:
    row = harness.su.execute(
        "SELECT count(*) FROM oaf.credentials WHERE kind = 'approval_link'"
    ).fetchone()
    assert row is not None
    return int(row[0])


def _code(harness: RealObservabilityHarness, address: str) -> str:
    message = harness.chat_messages(address)[-1]
    return next(word for word in message.split() if word.isdigit() and len(word) == 6)


async def _verified(harness: RealObservabilityHarness, address: str = "ana"):  # type: ignore[no-untyped-def]
    """An admin who configured Mattermost, and a builder whose channel ``address`` is verified."""
    admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
    await harness.configure_mattermost(admin, "https://chat-a.example", TOKEN)
    member = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    channel = await harness.add_channel(member, "mattermost", address)
    await harness.verify_channel(member, channel.id, _code(harness, address))
    return admin, member


# --- the owner check ------------------------------------------------------------------------


async def test_a_run_that_does_not_own_the_action_sends_nothing_to_anyone(
    harness: RealObservabilityHarness,
) -> None:
    """Two recipients M1 would both admit, a verified chat channel, configured email: the
    refusal is the whole call's. The control is the owning run, on the same action."""
    _, ana = await _verified(harness)
    bo = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    owner, action = await harness.owned_pending_action("a")
    other_run, _ = await harness.owned_pending_action("a")
    stranger = await harness.context("a", "run")
    theirs, _ = await harness.owned_pending_action("b")
    admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
    chat_before, links_before = len(harness.chat_messages("ana")), _links(harness)
    for caller in (other_run, stranger, theirs, admin):
        with pytest.raises(ApiError) as refused:
            await harness.notify(caller, action, [ana.actor.id, bo.actor.id])
        assert refused.value.code == "auth.forbidden", caller.credential
    assert harness.emails_to(ana.actor.id) == [] and harness.emails_to(bo.actor.id) == []
    assert len(harness.chat_messages("ana")) == chat_before
    assert "delivery=" not in harness.stored_rows()
    assert _links(harness) == links_before
    assert harness.m13_door.reads == 0  # no chat token was read for a refused call
    # The control.
    await harness.notify(owner, action, [ana.actor.id, bo.actor.id])
    assert len(harness.emails_to(ana.actor.id)) == len(harness.emails_to(bo.actor.id)) == 1
    assert len(harness.chat_messages("ana")) == chat_before + 1
    assert _links(harness) == links_before + 2


async def test_a_recipient_who_may_not_answer_gets_nothing_and_the_rest_are_sent(
    harness: RealObservabilityHarness,
) -> None:
    """A viewer may not answer: M1 mints them no link, so they get no message, while the builder
    beside them does. Nobody left at all is the call's refusal."""
    viewer = await harness.member("a", "viewer", f"{new_id('usr')}@example.test")
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    run, action = await harness.owned_pending_action("a")
    await harness.notify(run, action, [viewer.actor.id, ana.actor.id])
    assert harness.emails_to(viewer.actor.id) == []
    assert len(harness.emails_to(ana.actor.id)) == 1
    run2, action2 = await harness.owned_pending_action("a")
    with pytest.raises(ApiError) as refused:
        await harness.notify(run2, action2, [viewer.actor.id])
    assert refused.value.code == "auth.forbidden"


# --- channels -------------------------------------------------------------------------------


async def test_unverified_channel_receives_nothing(harness: RealObservabilityHarness) -> None:
    """Until the code comes back, the channel gets its code and nothing else; the approval goes
    by email. Verified, the approval is posted under ``chat_delivery`` with POSTs only, the token
    read through M3's door under the run."""
    admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
    await harness.configure_mattermost(admin, "https://chat-a.example", TOKEN)
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    channel = await harness.add_channel(ana, "mattermost", "ana")
    code = _code(harness, "ana")
    run, action = await harness.owned_pending_action("a")
    kinds_before = len(harness.chat.route_kinds)
    await harness.notify(run, action, [ana.actor.id])
    assert len(harness.chat_messages("ana")) == 1  # the code, and only that
    assert len(harness.chat.route_kinds) == kinds_before  # nothing went to the chat server
    assert len(harness.emails_to(ana.actor.id)) == 1
    assert harness.m13_door.reads == 0
    await harness.verify_channel(ana, channel.id, code)
    run, verified = await harness.owned_pending_action("a")
    await harness.notify(run, verified, [ana.actor.id])
    assert len(harness.chat_messages("ana")) == 2
    assert harness.chat.route_kinds[kinds_before:] == ["chat_delivery", "chat_delivery"]
    assert harness.m13_door.reads == 1
    link = harness.link_for(verified, ana.actor.id).get_secret_value()
    assert link in harness.chat_messages("ana")[-1]
    rows = harness.stored_rows()
    assert f"delivery={verified} {ana.actor.id} mattermost" in rows
    assert f"delivery={verified} {ana.actor.id} email" in rows
    assert f"delivery={action} {ana.actor.id} mattermost" not in rows


async def test_the_approval_goes_to_the_account_that_was_verified_not_the_username(
    harness: RealObservabilityHarness,
) -> None:
    """The username is reassigned on the chat server after Ana verified it: the approval follows
    Ana's account (the id her code went to), and the newcomer holding ``ana`` gets nothing."""
    _, ana = await _verified(harness)
    harness.chat.rename("ana", "ana-renamed")
    run, action = await harness.owned_pending_action("a")
    await harness.notify(run, action, [ana.actor.id])
    assert len(harness.chat_messages("ana")) == 1  # only the code, from before the rename
    link = harness.link_for(action, ana.actor.id).get_secret_value()
    assert any(link in m for m in harness.chat_messages("ana-renamed"))


async def test_a_new_server_url_unverifies_every_mattermost_channel(
    harness: RealObservabilityHarness,
) -> None:
    """A channel verified on the old server names an account there: a new URL sends nothing to
    it until the member verifies again. The email still goes."""
    admin, ana = await _verified(harness)
    await harness.configure_mattermost(admin, "https://chat-b.example", "PLANTED-MM-TOKEN-2")
    run, action = await harness.owned_pending_action("a")
    await harness.notify(run, action, [ana.actor.id])
    assert len(harness.chat_messages("ana")) == 1  # the code only
    assert len(harness.emails_to(ana.actor.id)) == 1


async def test_a_failed_chat_post_still_sends_the_email(harness: RealObservabilityHarness) -> None:
    _, ana = await _verified(harness)
    await harness.reject_chat_token(TOKEN)
    run, action = await harness.owned_pending_action("a")
    await harness.notify(run, action, [ana.actor.id])
    assert len(harness.emails_to(ana.actor.id)) == 1
    assert f"delivery={action} {ana.actor.id} mattermost" not in harness.stored_rows()
    assert TOKEN not in harness.m13_log()


# --- the link's scope -----------------------------------------------------------------------


async def test_each_link_is_in_its_own_recipients_messages_only_and_in_the_fragment(
    harness: RealObservabilityHarness,
) -> None:
    _, ana = await _verified(harness)
    bo = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    run, action = await harness.owned_pending_action("a")
    await harness.notify(run, action, [ana.actor.id, bo.actor.id])
    ana_link = harness.link_for(action, ana.actor.id).get_secret_value()
    bo_link = harness.link_for(action, bo.actor.id).get_secret_value()
    assert ana_link != bo_link
    for message in (*harness.emails_to(ana.actor.id), harness.chat_messages("ana")[-1]):
        [url] = _LINK.findall(message)
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}" == UI_ORIGIN
        assert parts.path == f"/approve/{action}"
        assert parts.query == "" and parts.fragment == ana_link
        assert bo_link not in message
    for message in harness.emails_to(bo.actor.id):
        assert ana_link not in message
    # Nothing M13 logged carries either credential.
    assert ana_link not in harness.m13_log() and bo_link not in harness.m13_log()


async def test_a_link_answers_only_its_own_action_as_its_own_recipient(
    harness: RealObservabilityHarness,
) -> None:
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    run, action = await harness.owned_pending_action("a")
    other_run, other = await harness.owned_pending_action("a")
    await harness.notify(run, action, [ana.actor.id])
    await harness.notify(other_run, other, [ana.actor.id])
    link = harness.link_for(action, ana.actor.id)
    resolved = await harness.link_context(link)
    assert (resolved.credential, resolved.actor.id) == ("approval_link", ana.actor.id)
    assert not await harness.answer_with_link(link, other)
    assert await harness.answer_with_link(link, action)
    assert not await harness.answer_with_link(link, action)  # once
    # The other action's own link still answers it.
    assert await harness.answer_with_link(harness.link_for(other, ana.actor.id), other)
