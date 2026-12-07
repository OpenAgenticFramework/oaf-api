# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's internal listener beyond the kernel's suite (oaf-kernel#181): what only this repository's
wiring decides. Each refusal is paired with the same call admitted.

* the caller set: a service other than ``runner`` is refused before the handler runs;
* a refused ``issue_download_link`` mints no link row: the own-run check comes before the issue;
* ``create_run_file`` takes the bound ``createFile`` applies, and reserves nothing past it;
* no log record carries a link's secret, on the listener or on the service below it.
"""

import logging
from collections.abc import AsyncIterator
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import CreateRunFile, GetFile, IssueDownloadLink, OwnerRef
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B

from oaf_api.m18_files.routes import MAX_FILE_BYTES
from tests.dbsupport import Install, admin
from tests.m18.internal_harness import RealFilesInternalHarness

SNAPSHOT = b"planted workspace archive for the m18 listener"


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealFilesInternalHarness]:
    h = RealFilesInternalHarness(install, fresh_db, tmp_path, "local")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


def _create(size: int) -> CreateRunFile:
    return CreateRunFile(name="workspace-snapshot.tar", content_type="application/x-tar", size=size)


def _rows(harness: RealFilesInternalHarness, table: str) -> int:
    with admin(harness.database) as c:
        row = c.execute(f"SELECT count(*) FROM m18_files.{table}").fetchone()
    assert row is not None
    return int(row[0])


async def _stored(harness: RealFilesInternalHarness) -> tuple[TenantContext, str]:
    run = await harness.run(TENANT_A)
    ctx = await harness.run_context(TENANT_A, run)
    with bind_credential(ctx):
        created = await harness.internal().create_run_file(_create(len(SNAPSHOT)))
    await harness.upload(created.upload, SNAPSHOT)
    return ctx, created.file.id


async def test_a_service_outside_the_run_file_callers_is_refused(
    harness: RealFilesInternalHarness,
) -> None:
    """The three run-file operations admit the runner and, since oaf-kernel#221, the
    orchestrator (run-owned item lists); ``triggers`` holds neither and is refused."""
    ctx, file_id = await _stored(harness)
    with bind_credential(ctx):
        assert (await harness.internal().get_file(GetFile(file_id=file_id))).id == file_id
        for call in (
            harness.internal("triggers").get_file(GetFile(file_id=file_id)),
            harness.internal("triggers").issue_download_link(IssueDownloadLink(file_id=file_id)),
            harness.internal("triggers").create_run_file(_create(1)),
        ):
            with pytest.raises(ApiError) as refused:
                await call
            assert refused.value.code == "auth.forbidden"


async def test_a_refused_download_link_mints_no_link_row(
    harness: RealFilesInternalHarness,
) -> None:
    other = await harness.run(TENANT_A)
    sibling = await harness.store(
        TENANT_A, OwnerRef(kind="run", id=other), SNAPSHOT, kind="run", run_id=other
    )
    ctx, mine = await _stored(harness)
    api = harness.internal()
    before = _rows(harness, "file_links")
    with bind_credential(ctx):
        with pytest.raises(ApiError) as refused:
            await api.issue_download_link(IssueDownloadLink(file_id=sibling.id))
        assert refused.value.code == "file.not_found"
        assert _rows(harness, "file_links") == before
        # The control: the caller's own file gets its link, and that is one row.
        await api.issue_download_link(IssueDownloadLink(file_id=mine))
    assert _rows(harness, "file_links") == before + 1


async def test_create_run_file_past_the_file_bound_reserves_nothing(
    harness: RealFilesInternalHarness,
) -> None:
    run = await harness.run(TENANT_A)
    ctx = await harness.run_context(TENANT_A, run)
    api = harness.internal()
    files, links = _rows(harness, "files"), _rows(harness, "file_links")
    with bind_credential(ctx):
        with pytest.raises(ApiError) as refused:
            await api.create_run_file(_create(MAX_FILE_BYTES + 1))
        assert (refused.value.code, refused.value.status) == ("file.too_large", 413)
        assert (_rows(harness, "files"), _rows(harness, "file_links")) == (files, links)
        exact = await api.create_run_file(_create(MAX_FILE_BYTES))
    assert exact.file.state == "pending"
    assert (_rows(harness, "files"), _rows(harness, "file_links")) == (files + 1, links + 1)


async def test_no_log_record_carries_a_link_secret(
    harness: RealFilesInternalHarness, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    run = await harness.run(TENANT_A)
    ctx = await harness.run_context(TENANT_A, run)
    api = harness.internal()
    with bind_credential(ctx):
        created = await api.create_run_file(_create(len(SNAPSHOT)))
    # The upload is the runner's plain PUT of the link, with no credential bound.
    await harness.upload(created.upload, SNAPSHOT)
    with bind_credential(ctx):
        download = await api.issue_download_link(IssueDownloadLink(file_id=created.file.id))
    secrets = [
        parse_qs(urlsplit(link.url).query)["secret"][0] for link in (created.upload, download)
    ]
    # The controls: the secrets are real values the caller received intact, and a record logged
    # under this repository's loggers at this level is captured.
    assert all(len(secret) >= 32 for secret in secrets)
    logging.getLogger("oaf_api.m18_files").debug("capture control")
    assert any(r.getMessage() == "capture control" for r in caplog.records)
    # The test's own HTTP client stands in for the runner and logs every URL it sends at INFO,
    # link and all ("httpx"). That record is the caller's, and keeping it quiet is oaf-runner's
    # obligation; every other record -- the listener, the adapter, M18, M1 -- is this process's.
    # Only the logger names are reported, so a failure never prints a secret.
    leaking = sorted(
        {
            record.name
            for record in caplog.records
            if record.name not in ("httpx", "httpcore")
            and any(
                secret in record.getMessage() + repr(record.args) + repr(record.__dict__)
                for secret in secrets
            )
        }
    )
    assert leaking == []


# --- an assistant run's credential (oaf-orchestrator#152) ---------------------------------------


async def _assistant_run(
    harness: RealFilesInternalHarness, tenant: str = TENANT_A
) -> tuple[TenantContext, str]:
    """A run credential whose M1 run scope acts for a user, as an assistant run's does: the
    listener resolves its actor to that user, not to the run."""
    run = await harness.run(tenant)
    ctx = await harness.run_context(tenant, run)
    with admin(harness.database) as c:
        c.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "child_refs, on_behalf_of_user_id) VALUES (%s, %s, 'assistant:assistant:2', "
            "'usr_planted', '{}', 'usr_planted')",
            (to_uuid(await harness.tenant(tenant), "ten"), to_uuid(run, "run")),
        )
    return ctx, run


async def test_an_assistant_runs_credential_stores_and_reads_its_own_runs_file(
    harness: RealFilesInternalHarness,
) -> None:
    """The workspace snapshot of an assistant run (oaf-orchestrator#152): its credential acts for
    its user, and M18 refused the store with ``auth.credential_kind_not_accepted`` because it took
    the run from the actor. Every snapshot failed and the idle run was never paused. The run is
    now the one M1 records for the credential, and the file is that run's."""
    ctx, run = await _assistant_run(harness)
    with bind_credential(ctx):
        created = await harness.internal().create_run_file(_create(len(SNAPSHOT)))
    assert created.file.owner == OwnerRef(kind="run", id=run)
    await harness.upload(created.upload, SNAPSHOT)
    with bind_credential(ctx):
        assert (await harness.internal().get_file(GetFile(file_id=created.file.id))).id == (
            created.file.id
        )
        link = await harness.internal().issue_download_link(
            IssueDownloadLink(file_id=created.file.id)
        )
    assert link.url


async def test_an_assistant_runs_credential_reaches_no_other_runs_file(
    harness: RealFilesInternalHarness,
) -> None:
    """Strict both ways: a credential acting for a user, of run A, is refused run B's file in the
    same tenant and run C's in another tenant, with the one answer ``file.not_found``, and mints
    no link for either. The request names no owner, so it cannot pick another run."""
    other_ctx, other_file = await _stored(harness)  # run B, tenant A, its own plain credential
    with bind_credential(other_ctx):
        other = await harness.internal().get_file(GetFile(file_id=other_file))
    ctx, run = await _assistant_run(harness)
    assert other.owner != OwnerRef(kind="run", id=run)
    links_before = _rows(harness, "file_links")
    with bind_credential(ctx):
        for call in (
            harness.internal().get_file(GetFile(file_id=other_file)),
            harness.internal().issue_download_link(IssueDownloadLink(file_id=other_file)),
        ):
            with pytest.raises(ApiError) as refused:
                await call
            assert refused.value.code == "file.not_found"
    far_ctx, _ = await _assistant_run(harness, TENANT_B)
    with bind_credential(far_ctx):
        with pytest.raises(ApiError) as refused:
            await harness.internal().get_file(GetFile(file_id=other_file))
        assert refused.value.code == "file.not_found"
    assert _rows(harness, "file_links") == links_before


async def test_a_session_with_no_run_is_still_refused_a_run_file(
    harness: RealFilesInternalHarness,
) -> None:
    """A user's own session names no run: ``create_run_file`` refuses it, as before."""
    session = await harness.context(TENANT_A, "session", "owner")
    files_before = _rows(harness, "files")
    with bind_credential(session):
        with pytest.raises(ApiError) as refused:
            await harness.internal().create_run_file(_create(1))
    assert refused.value.code == "auth.credential_kind_not_accepted"
    assert _rows(harness, "files") == files_before
