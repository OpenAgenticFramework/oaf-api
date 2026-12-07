# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""No planted value in any log line or response, ``log.exception`` included (ADR 0016 point 9)."""

import base64
import io
import logging

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretBytes, SecretStr

from tests.m03.harness import RealVaultHarness

PLANT = "sk-PLANT-9f2c"
# A TOTP seed's worth of bytes (20, as m01_identity.totp mints them), printable so the scan can
# look for it as text in a log line.
SEED_PLANT = b"PLANT-TOTP-SEED-9f2c"


def api_key(value: str) -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


async def test_log_scan_finds_no_planted_value_including_log_exception(
    harness: RealVaultHarness, masked_caplog: pytest.LogCaptureFixture
) -> None:
    caplog = masked_caplog  # every handler carries the filter
    raw = io.StringIO()  # the control: a handler without it, ahead of the masked ones
    unmasked = logging.StreamHandler(raw)
    logging.getLogger("oaf").addHandler(unmasked)
    try:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        v = harness.vault
        meta = await v.create_secret(ctx, "planted", api_key(PLANT))
        responses: list[object] = [
            meta,
            await v.get_secret_meta(ctx, meta.id),
            await v.list_secrets(ctx, PageParams()),
            await v.update_secret_meta(ctx, meta.id, description="d"),
            await v.replace_secret_value(ctx, meta.id, api_key(PLANT)),
        ]
        used = await harness.for_module("M4").use_secret(ctx, meta.id, "key_test")
        with caplog.at_level(logging.INFO):
            try:
                raise RuntimeError(PLANT)
            except RuntimeError:
                logging.getLogger("oaf").exception("boom")
            logging.getLogger("oaf.m04").info("testing the key %s", PLANT)
    finally:
        logging.getLogger("oaf").removeHandler(unmasked)
    assert "boom" in caplog.text and "testing the key" in caplog.text
    assert PLANT not in caplog.text
    assert all(PLANT not in repr(r) and PLANT not in str(r) for r in responses)
    # Controls: the value was really there to find, in the unmasked log and in use_secret.
    assert PLANT in raw.getvalue()
    assert used.fields["api_key"].get_secret_value() == PLANT


async def test_seal_and_open_a_totp_seed_write_no_log_line_carrying_it(
    harness: RealVaultHarness, masked_caplog: pytest.LogCaptureFixture
) -> None:
    """The seed behind M1's second factor, through the vault's own scan (oaf-api#129).

    ``seal_installation_value`` is the one vault operation that takes a secret M3 never stores: M1
    keeps the blob in ``m01_identity.two_factor`` and hands it back to be opened, so the seed
    crosses this module twice per code check. It is also the value that lets somebody mint codes
    for that user forever, which is why it is scanned for here rather than trusted to travel in a
    ``SecretBytes``.

    **What this asserts is that nothing on the path logs the seed**, at ``DEBUG`` and over every
    logger, not that a log line carrying it would be redacted. Those are different claims and only
    the first one holds: ``masking.remember`` is called from ``_fields`` and the two
    ``read_installation_secret`` sites and **nowhere else**, so a sealed value — a TOTP seed or
    M13's queued email link — is the one plaintext the vault handles that its filter was never
    told about, although ``m03_vault/masking.py`` opens by saying every value the vault handles is
    remembered. Reported as oaf-api#229; this test is the thing that fails if a future code path
    starts logging the seed, which is the defect that matters today.
    """
    caplog = masked_caplog
    raw = io.StringIO()  # the control: a handler without the filter, ahead of the masked ones
    unmasked = logging.StreamHandler(raw)
    logging.getLogger("oaf").addHandler(unmasked)
    try:
        await harness.tenant_with_key()  # the installation key the seal is made under
        context = "usr_0191f3c2d4e5f6a7b8c9dafbec0d1e2f"
        with caplog.at_level(logging.DEBUG):
            sealed = await harness.vault.seal_installation_value(
                "totp_seed", context, SecretBytes(SEED_PLANT)
            )
            opened = await harness.vault.open_installation_value("totp_seed", context, sealed)
            # A blob that does not open is the noisier path: it raises, and an error path is where
            # a value most often reaches a log line by accident.
            with pytest.raises(ApiError) as refused:
                await harness.vault.open_installation_value("totp_seed", "usr_someone_else", sealed)
            assert refused.value.code == "vault.sealed_value_invalid"
            # The same seed as a SecretBytes, which is how it travels between M1 and here.
            logging.getLogger("oaf.m01").debug("opened a seed %s", opened)
    finally:
        logging.getLogger("oaf").removeHandler(unmasked)
    # Every form the seed could be written in, not only the printable one: a line carrying
    # ``seed.hex()`` or its base64 is as much a disclosure as the raw bytes, and searching for the
    # plaintext alone would pass against an implementation that logged either.
    forms = (
        SEED_PLANT.decode(),
        SEED_PLANT.hex(),
        SEED_PLANT.hex().upper(),
        base64.b64encode(SEED_PLANT).decode(),
        base64.b32encode(SEED_PLANT).decode(),
        repr(SEED_PLANT),
    )
    # Neither the masked capture nor the unfiltered one carries the seed: no line has it to mask.
    assert "opened a seed" in caplog.text
    for form in forms:
        assert form not in caplog.text, form
        assert form not in raw.getvalue(), form
    # Nor does any of it travel in a value's own rendering, or in the ciphertext.
    for form in forms:
        assert form not in repr(opened) and form not in str(opened), form
    assert SEED_PLANT not in sealed
    # The control: the round trip really carried the seed, so the absence above is the logging and
    # not a seal that quietly dropped it.
    assert opened.get_secret_value() == SEED_PLANT


async def test_planted_provider_key_absent_from_every_log_line(
    harness: RealVaultHarness, masked_caplog: pytest.LogCaptureFixture
) -> None:
    """A full broker lookup (oaf-api#28): M4 stores a provider key, a run pinned to that provider
    reads it through ``credential_for_broker_provider``, and a run outside its scope is refused --
    at ``DEBUG``, over every logger. Nothing on the path writes the key (the unfiltered capture
    has none of it), and a line that did would be masked: the read remembered the value."""
    caplog = masked_caplog
    raw = io.StringIO()  # the control: a handler without the filter
    unmasked = logging.StreamHandler(raw)
    root = logging.getLogger()
    # First, ahead of every masked handler: the filter rewrites the record it sees.
    root.handlers.insert(0, unmasked)
    key = "sk-PLANT-broker-0b5e7a"
    try:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        meta = await harness.for_module("M4").create_provider_key_secret(
            admin, "prv_planted_scan", api_key(key)
        )
        run, other = await harness.context(tenant, "run"), await harness.context(tenant, "run")
        await harness.pin_provider(run, "prv_planted_scan", meta.id)
        with caplog.at_level(logging.DEBUG):
            value = await harness.vault.credential_for_broker_provider(
                run, run.actor.id, "prv_planted_scan"
            )
            with pytest.raises(ApiError) as refused:
                await harness.vault.credential_for_broker_provider(
                    other, other.actor.id, "prv_planted_scan"
                )
            # The masking half: a line carrying the key after the read is masked.
            logging.getLogger("oaf.m10").debug("brokered %s", key)
    finally:
        root.removeHandler(unmasked)
    assert refused.value.code == "vault.provider_not_bound_to_run"
    forms = (key, key.encode().hex(), base64.b64encode(key.encode()).decode())
    for form in forms:
        assert form not in caplog.text, form
    # Only the planted line itself carries it unmasked: nothing the vault wrote did.
    assert raw.getvalue().count(key) == 1
    assert "brokered" in caplog.text
    # Nor do the read log, the audit or the events.
    traces = [
        *map(repr, harness.reads()),
        *map(repr, harness.audit()),
        *map(repr, harness.events()),
    ]
    assert all(key not in t for t in traces)
    assert value.fields["api_key"].get_secret_value() == key  # the control: it was really read


async def test_file_data_keys_are_remembered_and_never_logged(
    harness: RealVaultHarness, masked_caplog: pytest.LogCaptureFixture
) -> None:
    """A file's data key is the one plaintext M3 hands out that is bytes, not a secret's fields
    (oaf-api#229's finding, for this new path): create and unwrap both remember its base64 and hex
    forms, so a line carrying either is masked, and no line of the vault's own carries it."""
    caplog = masked_caplog
    raw = io.StringIO()
    unmasked = logging.StreamHandler(raw)
    root = logging.getLogger()
    # First, ahead of every masked handler: the filter rewrites the record it sees.
    root.handlers.insert(0, unmasked)
    try:
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        with caplog.at_level(logging.DEBUG):
            made = await harness.vault.create_file_key(ctx, "fil_0191f3c2d4e5f6a7b8c9dafbec0d1e2f")
            opened = await harness.vault.unwrap_file_key(ctx, made.file_id)
            data_key = opened.key.get_secret_value()
            logging.getLogger("oaf.m18").debug("hex %s", data_key.hex())
            logging.getLogger("oaf.m18").debug("b64 %s", base64.b64encode(data_key).decode())
            # The raw bytes: %r and %s both write the bytes' repr.
            logging.getLogger("oaf.m18").debug("raw %r", data_key)
            logging.getLogger("oaf.m18").debug("str %s", data_key)
    finally:
        root.removeHandler(unmasked)
    assert data_key == made.key.get_secret_value()
    forms = (data_key.hex(), base64.b64encode(data_key).decode())
    assert all(f"{tag} " in caplog.text for tag in ("hex", "b64", "raw", "str"))
    for form in forms:
        assert form not in caplog.text, form
        assert raw.getvalue().count(form) == 1, form  # the planted line only
    # The repr is masked in both raw lines, and the unfiltered control really carried it twice.
    assert repr(data_key) not in caplog.text
    assert raw.getvalue().count(repr(data_key)) == 2
    assert all(form not in repr(made) and form not in repr(opened) for form in forms)
