# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The extension install, installation scope (oaf-api#41; ADR 0002 rule 4; M05 section 3).

Beyond the kernel suite's install names (``tests/contract/test_m05_real.py``): where the archive
goes (M18 installation objects, by identity, installation scope), that the tool versions come from
the manifest and nothing in the package runs, that tenant scope is closed in phase 3, that the
platform root is trusted by default, and that the database refuses a non-operator by itself.
"""

import hashlib
import importlib
import json
import sys
from pathlib import Path

import pytest
from oaf_kernel.contracts.m05_tools import PLATFORM_PUBLISHER, ApprovedPublisher, ToolRef
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.packages.manifest import parse_manifest, tool_descriptors
from oaf_kernel.testing.m05_packages import TestKey, sample_manifest, signed_package
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m05_tools.packages import InstallExtensionPackageRequest, stored_descriptor
from tests.m05.harness import InstallWatch, RealToolsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _objects(tools: RealToolsHarness) -> list[tuple[str, str, int]]:
    return [
        (r[0], r[1], r[2])
        for r in tools.su.execute(
            "SELECT kind, identity_digest, size FROM m18_files.installation_objects ORDER BY kind"
        ).fetchall()
    ]


async def test_install_stores_archive_by_identity_in_installation_scope(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    op = await tools.operator_context()
    signed = signed_package(tmp_path / "p", sample_manifest())
    installed = await tools.packages.install_archive(
        op, signed.archive, [signed.signature], [signed.certificate]
    )
    assert installed.identity_digest == signed.identity and installed.scope == "installation"
    stored = {(kind, digest) for kind, digest, _ in _objects(tools)}
    sig_digest = "sha256:" + hashlib.sha256(signed.signature).hexdigest()
    cert_digest = "sha256:" + hashlib.sha256(signed.certificate).hexdigest()
    assert stored == {
        ("extension_archive", signed.identity),
        ("extension_signature", sig_digest),
        ("extension_signature", cert_digest),
    }
    row = tools.su.execute(
        "SELECT archive_object, signature_objects, certificate_objects "
        "FROM m05_tools.installation_packages"
    ).fetchone()
    assert row == (signed.identity, [sig_digest], [cert_digest])
    # The bytes are the archive's, at installation/extension_archive/<row id>, and nowhere under
    # any tenant's directory.
    object_id = tools.su.execute(
        "SELECT id FROM m18_files.installation_objects WHERE kind = 'extension_archive'"
    ).fetchone()[0]
    path = tools.files_dir / "installation" / "extension_archive" / str(object_id)
    assert path.read_bytes() == signed.archive.read_bytes()
    assert not (tools.files_dir / "tenants").exists() or not any(
        (tools.files_dir / "tenants").rglob("*.oafx")
    )
    # The audit entry is the installation stream's, naming the package.
    entries = [e for e in await tools.audit(None) if e.action == "tools.package.installed"]
    assert [(e.scope, e.tenant_id, e.target_id) for e in entries] == [
        ("installation", None, installed.id)
    ]


async def test_install_records_tool_versions_from_manifest_only(
    tools: RealToolsHarness, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    op = await tools.operator_context()
    canary = tmp_path / "canary"
    code = f"print('PACKAGE CODE RAN')\nopen({str(canary)!r}, 'w').write('ran')\n".encode()
    manifest = sample_manifest()
    signed = signed_package(
        tmp_path / "p",
        manifest,
        extra={"acme_echo/__init__.py": code, "setup.py": code, "conftest.py": code},
    )
    InstallWatch.events.clear()
    await tools.install_package(op, signed.archive, [signed.signature], [signed.certificate])
    assert "PACKAGE CODE RAN" not in capfd.readouterr().out
    assert not canary.exists()
    assert InstallWatch.events == []
    expected = tool_descriptors(parse_manifest(json.dumps(manifest).encode()), signed.identity)
    rows = tools.su.execute(
        "SELECT tool_id, schema_version, descriptor FROM m05_tools.installation_tool_versions"
    ).fetchall()
    assert [(r[0], r[1], r[2]) for r in rows] == [
        (d.tool_id, d.schema_version, stored_descriptor(d)) for d in expected
    ]


async def test_install_watch_sees_package_code_that_runs(tmp_path: Path) -> None:
    """The negative control for the watch above: code imported from an extraction directory
    while an install is being watched is recorded, so an empty record means something."""
    InstallWatch.install()
    where = tmp_path / f"{InstallWatch.MARK}control"
    where.mkdir()
    (where / "planted_module_41.py").write_text("VALUE = 1\n")
    InstallWatch.events.clear()
    sys.path.insert(0, str(where))
    InstallWatch.watching = True
    try:
        importlib.import_module("planted_module_41")
    finally:
        InstallWatch.watching = False
        sys.path.remove(str(where))
        sys.modules.pop("planted_module_41", None)
    # Path-based imports carry no filename on the ``import`` event; the compile and exec of the
    # module's source name it, and either is what the watch records.
    assert {event for event, _ in InstallWatch.events} & {"import", "compile", "exec"}
    InstallWatch.events.clear()


async def test_tenant_scope_install_refused_in_phase_3(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    op = await tools.operator_context()
    signed = signed_package(tmp_path / "p", sample_manifest())
    refused = tools.packages.install_archive(
        op, signed.archive, [signed.signature], [signed.certificate], scope="tenant"
    )
    assert await _code(refused) == "auth.forbidden"
    body = InstallExtensionPackageRequest(
        archive_file_id="fil_x",
        signature_file_ids=["fil_y"],
        certificate_file_ids=["fil_z"],
        scope="tenant",
    )
    assert await _code(tools.packages.install(op, body)) == "auth.forbidden"
    assert _objects(tools) == []
    assert tools.su.execute("SELECT count(*) FROM m05_tools.installation_packages").fetchone() == (
        0,
    )


async def test_install_refuses_anyone_but_the_operator(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    await tools.operator_context()  # the kit's root is trusted: only the caller is wrong
    owner = await tools.context("t1", "session", "owner")
    signed = signed_package(tmp_path / "p", sample_manifest())
    refused = tools.packages.install_archive(
        owner, signed.archive, [signed.signature], [signed.certificate]
    )
    assert await _code(refused) == "auth.forbidden"
    assert _objects(tools) == []


async def test_install_definers_refuse_a_non_operator_at_the_database(
    tools: RealToolsHarness,
) -> None:
    """The second wall: called directly, under a tenant owner's credential, neither M5's install
    definer nor M18's object definer writes anything."""
    owner = await tools.context("t1", "session", "owner")
    calls = (
        "SELECT * FROM m05_tools.install_package('acme', 'echo', '1.0.0', 'sha256:' || "
        "repeat('a', 64), '{}'::jsonb, 'sha256:' || repeat('a', 64), ARRAY['x'], ARRAY['y'], "
        '\'{}\'::jsonb, \'[{"tool_id": "acme.echo", "schema_version": 1, '
        "\"descriptor\": {}}]'::jsonb, 'usr_x')",
        "SELECT * FROM m18_files.record_installation_object(gen_random_uuid(), "
        "'extension_archive', 'sha256:' || repeat('a', 64), 1, repeat('a', 64))",
    )
    for call in calls:
        with pytest.raises(DBAPIError) as raised:
            async with scoped_transaction(tools.engine, owner) as conn:
                await conn.execute(text(call))
        assert getattr(raised.value.orig, "sqlstate", None) == "P0001"
        assert "auth.forbidden" in str(raised.value.orig)
    assert _objects(tools) == []
    assert tools.su.execute("SELECT count(*) FROM m05_tools.installation_packages").fetchone() == (
        0,
    )


async def test_platform_root_trusted_by_default(tools: RealToolsHarness, tmp_path: Path) -> None:
    policy = await tools.trust.get_trust_policy()
    assert tools.platform_root in policy.pinned_roots
    assert (
        ApprovedPublisher(publisher=PLATFORM_PUBLISHER, root_fingerprint=tools.platform_root)
        in policy.approved_publishers
    )
    # A package of the platform publisher, certified by the platform root, installs with no
    # change to the policy at all (the operator context below pins the kit's root only).
    op = await tools.operator_context()
    tool = dict(sample_manifest()["tools"][0], name="platform.ping")
    manifest = sample_manifest(name="oaf/extra", tools=[tool])
    signed = signed_package(
        tmp_path / "p",
        manifest,
        root=TestKey("platform-root"),
        publisher=PLATFORM_PUBLISHER,
        key_id="oaf-release-1",
    )
    installed = await tools.packages.install_archive(
        op, signed.archive, [signed.signature], [signed.certificate]
    )
    assert installed.publisher == PLATFORM_PUBLISHER
    assert installed.signer.root_fingerprint == tools.platform_root


async def test_a_registered_schema_version_with_other_contents_is_refused(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    """oaf-kernel#167 ruling 8: a newer package version may keep a tool's schema version only
    unchanged; the same version with another descriptor is ``package.manifest_invalid``, and the
    registered descriptor stays as it was."""
    op = await tools.operator_context()
    first = signed_package(tmp_path / "a", sample_manifest())
    await tools.install_package(op, first.archive, [first.signature], [first.certificate])
    changed = dict(sample_manifest()["tools"][0], description="Something else entirely.")
    second = signed_package(tmp_path / "b", sample_manifest(version="1.0.1", tools=[changed]))
    refused = tools.install_package(op, second.archive, [second.signature], [second.certificate])
    assert await _code(refused) == "package.manifest_invalid"
    # Unchanged, the same schema version is kept from its first registration.
    same = signed_package(tmp_path / "c", sample_manifest(version="1.0.2"))
    await tools.install_package(op, same.archive, [same.signature], [same.certificate])
    rows = tools.su.execute(
        "SELECT v.descriptor ->> 'description', p.version "
        "FROM m05_tools.installation_tool_versions v "
        "JOIN m05_tools.installation_packages p ON p.id = v.package_id"
    ).fetchall()
    assert rows == [("Echoes its input.", "1.0.0")]


async def test_platform_package_cannot_shadow_a_builtin(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    """``oaf`` is exempt from the tool namespace, so the manifest parser admits ``files.read`` from
    it; install still refuses a tool id a built-in holds, and the built-in stays as shipped."""
    op = await tools.operator_context()
    before = await tools.tools.describe_tool(
        await tools.context("t1", "session", "builder"),
        ToolRef(tool_id="files.read", schema_version=1),
    )
    tool = dict(sample_manifest()["tools"][0], name="files.read")
    signed = signed_package(
        tmp_path / "p",
        sample_manifest(name="oaf/shadow", tools=[tool]),
        root=TestKey("platform-root"),
        publisher=PLATFORM_PUBLISHER,
        key_id="oaf-release-1",
    )
    refused = tools.install_package(op, signed.archive, [signed.signature], [signed.certificate])
    assert await _code(refused) == "package.manifest_invalid"
    after = await tools.tools.describe_tool(
        await tools.context("t1", "session", "builder"),
        ToolRef(tool_id="files.read", schema_version=1),
    )
    assert after == before and after.source == "builtin"


async def test_package_mounts_carry_the_stored_certificates(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    """oaf-api#466 review: a box verifies the publisher at start, so its mount carries the
    certificates install stored beside the signatures (M05 *Amendments (2026-11-18)* item 4)."""
    op = await tools.operator_context()
    signed = signed_package(tmp_path / "p", sample_manifest())
    await tools.install_package(op, signed.archive, [signed.signature], [signed.certificate])
    builder = await tools.context("t1", "session", "builder")
    pins = await tools.tools.pin_tools(builder, [ToolRef(tool_id="acme.echo", schema_version=1)])
    run = await tools.run_context("t1", [])
    [mount] = await tools.tools.package_mounts(run, pins)
    cert_digest = "sha256:" + hashlib.sha256(signed.certificate).hexdigest()
    sig_digest = "sha256:" + hashlib.sha256(signed.signature).hexdigest()
    assert (mount.identity_digest, mount.archive_object) == (signed.identity, signed.identity)
    assert mount.signature_objects == (sig_digest,)
    assert mount.model_dump().get("certificate_objects") == (cert_digest,)


async def test_a_revocation_committed_between_verify_and_register_refuses_the_install(
    tools: RealToolsHarness, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-api#466 review: the registration rests on a verification made under the trust
    policy's lock, in its own transaction. Here the publisher's key is revoked after the first
    verification has passed and the objects are stored, and before the registration: the install
    is refused and nothing is registered."""
    op = await tools.operator_context()
    own = await tools.own_root_fingerprint()
    await tools.trust.approve_publisher(op, "globex", own)
    key = TestKey("publisher:globex:globex-1")
    cert = tools.own_root_certificate("globex", key, "globex-1")
    tool = dict(sample_manifest()["tools"][0], name="globex.echo")
    signed = signed_package(
        tmp_path / "p",
        sample_manifest(name="globex/echo", tools=[tool]),
        key=key,
        key_id="globex-1",
        publisher="globex",
    )
    store = tools.packages._store

    async def store_then_revoke(*args: object, **kwargs: object) -> object:
        stored = await store(*args, **kwargs)  # type: ignore[arg-type]
        await tools.trust.revoke_key(op, "globex-1", "compromised mid-install")
        return stored

    monkeypatch.setattr(tools.packages, "_store", store_then_revoke)
    refused = tools.install_package(op, signed.archive, [signed.signature], [cert])
    assert await _code(refused) == "package.untrusted_publisher"
    assert tools.su.execute("SELECT count(*) FROM m05_tools.installation_packages").fetchone() == (
        0,
    )
    assert tools.su.execute(
        "SELECT count(*) FROM m05_tools.installation_tool_versions"
    ).fetchone() == (0,)
