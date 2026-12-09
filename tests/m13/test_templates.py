# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The email templates: both languages, the same placeholders, and a loud gap (oaf-api#9).

Rule 11 of this repository: every user-facing string has ``en`` and ``es``. A template is the one
user-facing string no error-message catalogue covers, and a drift between the pair is invisible —
the message still renders, in the wrong language's shape, with a placeholder left standing where a
name or a link should be. So the pair is compared placeholder by placeholder.

``alert`` is phase 2's (oaf-api#37) and ``pending_action`` phase 4's (oaf-api#63). A template
file that does not exist fails the send rather than delivering an empty body.
"""

import re

import pytest
from oaf_kernel.errors import ApiError

from oaf_api.m02_tenancy.access import SUPPORT_GRANT_REQUESTED_PARAMS
from oaf_api.m13_observability.alerts import ALERT_PARAMS
from oaf_api.m13_observability.consumers import BUYER_RESTORED_PARAMS
from oaf_api.m13_observability.email import (
    LANGUAGES,
    LINK_PLACEHOLDER,
    TEMPLATES,
    TEST_BODY,
    render,
    template_text,
)
from oaf_api.m13_observability.smtp import DEFAULT_SUBJECT

# The templates phase 1 ships.
PHASE_1 = (
    "verify_email",
    "invitation",
    "password_reset",
    "support_grant_requested",
    "buyer_restored",
)
# The ones that carry a link the reader has to follow. ``buyer_restored`` does not: it tells the
# publisher which buyer came back, and the console has no page for one buyer to link to. Nor does
# ``support_grant_requested``: its consumer passes no link (there is no page for a request), and a
# template that asked for one mailed the text ``{link}`` to the buyer's owners.
LINKED = tuple(t for t in PHASE_1 if t not in ("buyer_restored", "support_grant_requested"))
# Phase 2's (oaf-api#37): carries no link, it names the subject by id.
PHASE_2 = ("alert",)
# Phase 4's (oaf-api#63): a pending action's summary and the recipient's own approval link.
PHASE_4 = ("pending_action",)
LINKED = LINKED + PHASE_4
SHIPPED = PHASE_1 + PHASE_2 + PHASE_4
#: What ``notify_pending_action`` passes besides the link.
PENDING_ACTION_PARAMS = {"summary"}

_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def _placeholders(template: str, language: str) -> set[str]:
    body = template_text(template, language)
    assert body is not None, (template, language)
    return set(_PLACEHOLDER.findall(body))


def test_the_shipped_templates_are_exactly_the_files_on_disk() -> None:
    """Named from the contract, not from a directory listing: a listing would agree with itself."""
    for language in LANGUAGES:
        found = {p.stem for p in (TEMPLATES / language).glob("*.txt")}
        assert found == set(SHIPPED), (language, sorted(found))


@pytest.mark.parametrize("template", SHIPPED)
def test_both_languages_use_the_same_placeholders(template: str) -> None:
    english, spanish = (_placeholders(template, lang) for lang in ("en", "es"))
    assert english == spanish, (template, sorted(english ^ spanish))


@pytest.mark.parametrize("template", SHIPPED)
def test_every_template_carries_its_link_and_is_really_translated(template: str) -> None:
    bodies = {lang: template_text(template, lang) for lang in ("en", "es")}
    for lang, body in bodies.items():
        assert body is not None and body.strip(), (template, lang)
        assert (LINK_PLACEHOLDER in body) == (template in LINKED), (template, lang)
    # A copied file would pass every assertion above, and is not a translation.
    assert bodies["en"] != bodies["es"], template


def test_the_linked_and_unlinked_templates_are_both_non_empty() -> None:
    """The parametrisation above splits on ``LINKED``; an empty half is an empty answer sheet."""
    assert LINKED
    assert set(SHIPPED) - set(LINKED) == {"buyer_restored", "alert", "support_grant_requested"}


def test_buyer_restored_takes_exactly_the_parameters_its_consumer_passes() -> None:
    """The consumer passes ``BUYER_RESTORED_PARAMS`` and nothing else, so a placeholder the
    template gains, or one the consumer stops passing, would be left standing in the mail."""
    for language in LANGUAGES:
        assert _placeholders("buyer_restored", language) == BUYER_RESTORED_PARAMS, language


def test_alert_takes_exactly_the_parameters_its_consumer_passes() -> None:
    for language in LANGUAGES:
        assert _placeholders("alert", language) == ALERT_PARAMS, language


def test_support_grant_requested_renders_whole_with_what_its_consumer_passes() -> None:
    """Rendered exactly as the consumer sends it, the text has no placeholder left -- in
    particular no ``{link}``, which nothing fills when no link is passed and so reached the mail
    as written."""
    for language in LANGUAGES:
        assert _placeholders("support_grant_requested", language) == set(
            SUPPORT_GRANT_REQUESTED_PARAMS
        ), language
        body = render("support_grant_requested", language, dict(SUPPORT_GRANT_REQUESTED_PARAMS))
        assert "{" not in body and "}" not in body, (language, body)
        assert body.startswith("Subject: "), language


def test_buyer_restored_keeps_the_buyer_name_out_of_the_subject() -> None:
    """The name is the buyer's own free text; the subject line is a mail header."""
    for language in LANGUAGES:
        body = template_text("buyer_restored", language)
        assert body is not None
        subject = body.splitlines()[0]
        assert subject.startswith("Subject:"), language
        assert not _PLACEHOLDER.findall(subject), language


def test_pending_action_takes_its_summary_and_its_link() -> None:
    for language in LANGUAGES:
        assert _placeholders("pending_action", language) == PENDING_ACTION_PARAMS | {"link"}


def test_a_template_with_no_file_fails_the_send_rather_than_delivering_nothing() -> None:
    for language in LANGUAGES:
        assert template_text("no_such_template", language) is None
        with pytest.raises(ApiError) as caught:
            render("no_such_template", language, {"name": "a"})  # type: ignore[arg-type]
        assert caught.value.code == "platform.internal"


def test_an_unknown_language_is_refused_rather_than_falling_back_to_english() -> None:
    assert template_text("invitation", "fr") is None
    with pytest.raises(ApiError) as caught:
        render("invitation", "fr", {})
    assert caught.value.code == "platform.internal"


@pytest.mark.parametrize("template", PHASE_1 + PHASE_4)
def test_rendering_keeps_the_link_placeholder_and_fills_the_rest(template: str) -> None:
    """The stored body keeps ``{link}``: the real link is sealed by M3 and put in at delivery."""
    for language in LANGUAGES:
        given = dict.fromkeys(_placeholders(template, language) - {"link"}, "filled")
        body = render(template, language, given)
        expected = {"link"} if template in LINKED else set()
        assert set(_PLACEHOLDER.findall(body)) == expected, (template, language, body)


# Spanish is informal and neutral Latin American (docs/i18n-es.md). These are the forms that
# break that rule and have shipped before: ``usted``/``su`` addressed to the reader, the
# Peninsular ``caducar``/``añadir``/present perfect, and words missing their accent.
_SPANISH_OFF_STYLE = re.compile(
    r"\b(usted|su instalaci[oó]n|caduc\w*|añad\w*|has sido|ha caducado|instalacion|envio)\b",
    re.IGNORECASE,
)


def _spanish_texts() -> dict[str, str]:
    texts = {f"template {t}": template_text(t, "es") or "" for t in PHASE_1 + PHASE_4}
    texts["TEST_BODY"] = TEST_BODY["es"]
    texts["DEFAULT_SUBJECT"] = DEFAULT_SUBJECT["es"]
    return texts


def test_spanish_mail_text_uses_tu_and_neutral_latin_american_forms() -> None:
    texts = _spanish_texts()
    assert len(texts) == len(PHASE_1) + len(PHASE_4) + 2 and all(texts.values())
    for name, body in texts.items():
        assert not _SPANISH_OFF_STYLE.findall(body), (name, _SPANISH_OFF_STYLE.findall(body))
