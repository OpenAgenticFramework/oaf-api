# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``scripts/install_oasdiff.sh`` picks one pinned asset and digest per platform, refuses an
archive whose digest does not match on every platform, and fails with a sentence naming an
unsupported platform before it downloads anything. Offline: ``uname`` and ``curl`` are planted on
``PATH``. The pinned digests were taken from oasdiff's release ``checksums.txt`` and each archive
was downloaded and checked against them (the pull request quotes both directions)."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.m12 import oasdiff_tool

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "install_oasdiff.sh"

SUPPORTED = {
    ("Linux", "x86_64"): "linux_amd64",
    ("Linux", "aarch64"): "linux_arm64",
    ("Linux", "arm64"): "linux_arm64",
    ("Darwin", "x86_64"): "darwin_all",
    ("Darwin", "arm64"): "darwin_all",
}
UNSUPPORTED = [
    ("Linux", "riscv64"),
    ("Linux", "armv7l"),
    ("FreeBSD", "amd64"),
    ("MINGW64_NT", "x86_64"),
]


def _plant(bin_dir: Path, os_name: str, arch: str) -> Path:
    """A ``uname`` answering for ``os_name``/``arch``, and a ``curl`` that writes a junk archive
    and records the URL it was asked for. Returns the URL log."""
    bin_dir.mkdir(exist_ok=True)
    log = bin_dir / "curl.log"
    uname = bin_dir / "uname"
    uname.write_text(
        f'#!/bin/sh\ncase "$1" in -s) echo {os_name};; -m) echo {arch};; *) exit 1;; esac\n'
    )
    curl = bin_dir / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        'out=""; url=""\n'
        "while [ $# -gt 0 ]; do\n"
        '  case "$1" in -o) out=$2; shift;; http*) url=$1;; esac; shift\n'
        "done\n"
        f'echo "$url" >> "{log}"\n'
        'printf "not the oasdiff archive" > "$out"\n'
    )
    uname.chmod(0o755)
    curl.chmod(0o755)
    return log


def _run(bin_dir: Path, *args: str, cache: Path | None = None) -> subprocess.CompletedProcess[str]:
    """The script with only ``PATH`` set, and ``OASDIFF_CACHE_DIR`` when a test names one.

    ``HOME`` is deliberately absent from this environment, which is also the control for the
    cache being optional: with no ``HOME``, no ``XDG_CACHE_HOME`` and no ``OASDIFF_CACHE_DIR``
    there is nowhere to cache, and every test below that passes no ``cache`` is exercising that
    path -- the script has to behave exactly as it did before the cache existed.
    """
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "OASDIFF_RETRY_PAUSE": "0"}
    if cache is not None:
        env["OASDIFF_CACHE_DIR"] = str(cache)
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _macos_tools(bin_dir: Path) -> Path:
    """Only the tools the script needs, with ``shasum`` and no ``sha256sum``, as on macOS. The
    planted ``shasum`` records its arguments and checks with the host's ``sha256sum``."""
    tools = bin_dir.parent / "tools"
    tools.mkdir()
    for name in ("bash", "sh", "mkdir", "mktemp", "rm", "tar", "gzip", "grep"):
        found = shutil.which(name)
        assert found is not None, name
        (tools / name).symlink_to(found)
    real = shutil.which("sha256sum")
    assert real is not None
    shasum = bin_dir / "shasum"
    shasum.write_text(
        f'#!/bin/sh\necho "$@" >> "{bin_dir / "shasum.log"}"\n'
        f'[ "$1 $2" = "-a 256" ] || exit 99\nshift 2\nexec "{real}" "$@"\n'
    )
    shasum.chmod(0o755)
    return tools


def _pins() -> dict[str, str]:
    """asset -> pinned digest, read from the script's case table."""
    text = SCRIPT.read_text()
    pairs = re.findall(r"asset=(\w+)\n\s+SHA256=([0-9a-f]{64})\n", text)
    return dict(pairs)


def test_each_asset_has_its_own_pinned_digest() -> None:
    pins = _pins()
    assert set(pins) == set(SUPPORTED.values())
    assert len(set(pins.values())) == len(pins)
    # The linux_amd64 pin is the one CI has installed against since the script was written.
    assert pins["linux_amd64"] == "7c88e09fd500b231af2819eb21f6fdfc7bcdfe2741d2c1937c59e7b72c8a575a"


def test_the_fetch_is_retried_and_the_retrying_is_bounded() -> None:
    """The one network fetch three required checks share is retried, and the retrying ends.

    Read from the script's text, as the digests above are: the planted ``curl`` in this file
    ignores every flag but ``-o`` and the URL, so no test that *runs* the script can see these.

    Both halves matter and for opposite reasons. Without a retry count above the default, a few
    seconds of trouble at the release CDN reddens ``test``, ``db-tests`` and ``openapi`` at once
    (measured 2026-11-09: four 504s in seven seconds). Without ``--retry-max-time`` the backoff
    doubles with nothing to stop it, which is the shape this repository refuses -- a wait with no
    bound.
    ``--connect-timeout`` is here so a connection that never answers fails into a retry rather than
    holding the job for curl's 300-second default.
    """
    text = SCRIPT.read_text()
    # Leading whitespace allowed: the fetch moved inside an `if` when the cache landed, and an
    # anchored `^curl` stopped matching -- which this test caught, and which is the whole reason
    # it reads the invocation rather than trusting the file to keep its shape.
    fetch = re.search(r"^[ \t]*curl [^\n]*(?:\\\n[^\n]*)*", text, re.MULTILINE)
    assert fetch is not None, "no curl invocation found in the installer"
    invocation = fetch.group(0)
    retries = re.search(r"--retry (\d+)", invocation)
    assert retries is not None and int(retries.group(1)) >= 5, invocation
    bound = re.search(r"--retry-max-time (\d+)", invocation)
    assert bound is not None and int(bound.group(1)) <= 300, invocation
    assert re.search(r"--connect-timeout (\d+)", invocation) is not None, invocation
    # `-f` is what makes an HTTP error an exit code at all; without it a 504 body would be written
    # to the archive and the digest check would be what failed, naming the wrong thing.
    assert re.search(r"curl -[a-zA-Z]*f", invocation) is not None, invocation


def _version() -> str:
    """The pinned version, read from the script rather than restated: a copy here would let a
    version bump leave these tests naming an archive the script no longer looks for."""
    found = re.search(r"^VERSION=(\S+)$", SCRIPT.read_text(), re.MULTILINE)
    assert found is not None, "no VERSION= line in the installer"
    return found.group(1)


ARCHIVE = f"oasdiff_{_version()}_linux_amd64.tar.gz"


def test_an_unverified_archive_is_never_cached(tmp_path: Path) -> None:
    """The cache holds only bytes that passed the pin.

    This is the assertion the cache has to earn. The planted ``curl`` writes junk, so the install
    fails on the pinned digest -- and the cache directory must be **empty** afterwards. Populating
    it before the check would persist an unverified archive on a self-hosted runner, where it would
    then be served to every later job as though it had been verified.
    """
    bin_dir = tmp_path / "bin"
    _plant(bin_dir, "Linux", "x86_64")
    cache = tmp_path / "cache"
    run = _run(bin_dir, str(tmp_path / "out"), cache=cache)
    assert run.returncode != 0, run.stdout
    assert list(cache.glob("*.tar.gz")) == [], "an archive that failed the pin was cached"


def test_a_corrupt_cache_entry_is_discarded_and_refetched_not_fatal(tmp_path: Path) -> None:
    """A cache entry that does not match the pin is junk on a disk we own, not a finding.

    It is discarded, said out loud, and the fetch happens anyway -- otherwise one corrupt file in
    a directory that survives between jobs would brick CI for ever, which is strictly worse than
    the flaky download the cache exists to avoid. The refusal that still stands is the download's:
    this run ends non-zero because the planted ``curl`` writes junk too.
    """
    bin_dir = tmp_path / "bin"
    log = _plant(bin_dir, "Linux", "x86_64")
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / ARCHIVE).write_text("not the oasdiff archive either")
    run = _run(bin_dir, str(tmp_path / "out"), cache=cache)
    assert "does not match the pinned" in run.stderr, run.stderr
    assert not (cache / ARCHIVE).exists(), "the corrupt entry was left in place"
    # It really went to the network after discarding it, rather than just failing.
    assert log.read_text().count("https://") == 1, log.read_text()
    assert run.returncode != 0, run.stdout


def test_the_cache_entry_is_named_for_the_pinned_version_and_asset() -> None:
    """The cache key is the version and the platform, read from the script's text.

    Both halves are what make the cache safe to keep: a version bump changes the filename, so a
    new pin can never be served the old archive, and the asset is in the name, so a Linux archive
    is not handed to a macOS job. The digest check would catch both -- this is what stops it
    having to, on every run of every job.
    """
    text = SCRIPT.read_text()
    assert 'cached="${cache_dir}/oasdiff_${VERSION}_${asset}.tar.gz"' in text, text[-2000:]


@pytest.mark.parametrize(("os_name", "arch"), list(SUPPORTED))
def test_platform_picks_its_asset(tmp_path: Path, os_name: str, arch: str) -> None:
    _plant(tmp_path / "bin", os_name, arch)
    run = _run(tmp_path / "bin", "--platform")
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == SUPPORTED[(os_name, arch)]


@pytest.mark.parametrize("checker", ["sha256sum", "shasum"])
@pytest.mark.parametrize(("os_name", "arch"), list(SUPPORTED))
def test_wrong_digest_refuses_on_every_platform(
    tmp_path: Path, os_name: str, arch: str, checker: str
) -> None:
    bin_dir = tmp_path / "bin"
    log = _plant(bin_dir, os_name, arch)
    target = tmp_path / "out"
    if checker == "shasum":
        tools = _macos_tools(bin_dir)
        run = subprocess.run(
            ["bash", str(SCRIPT), str(target)],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": f"{bin_dir}:{tools}"},
        )
        assert (bin_dir / "shasum.log").read_text().split() == ["-a", "256", "-c", "--quiet", "-"]
    else:
        run = _run(bin_dir, str(target))
    assert run.returncode == 1
    asset = SUPPORTED[(os_name, arch)]
    # It fetched this platform's asset, then the digest check refused it: nothing was unpacked
    # and nothing reached stdout (which CI appends to PATH).
    assert log.read_text().split() == [
        f"https://github.com/oasdiff/oasdiff/releases/download/v1.34.0/oasdiff_1.34.0_{asset}.tar.gz"
    ]
    assert "computed checksum did NOT match" in run.stderr
    assert not (target / "oasdiff").exists()
    assert run.stdout == ""


@pytest.mark.parametrize(("os_name", "arch"), UNSUPPORTED)
def test_unsupported_platform_fails_with_a_sentence_before_downloading(
    tmp_path: Path, os_name: str, arch: str
) -> None:
    log = _plant(tmp_path / "bin", os_name, arch)
    for args in (("--platform",), (str(tmp_path / "out"),)):
        run = _run(tmp_path / "bin", *args)
        assert run.returncode == 3
        assert f"no pinned build for this platform ({os_name}/{arch})" in run.stderr
        assert run.stdout == ""
    assert not log.exists()
    assert not (tmp_path / "out").exists()


# --- when the oasdiff tests may skip -------------------------------------------------------------


def _absent(monkeypatch: pytest.MonkeyPatch) -> None:
    real_which = shutil.which
    monkeypatch.setattr(
        oasdiff_tool.shutil, "which", lambda name: None if name == "oasdiff" else real_which(name)
    )


def test_absent_tool_on_an_unsupported_platform_skips_naming_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _plant(tmp_path / "bin", "Linux", "riscv64")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    _absent(monkeypatch)
    with pytest.raises(pytest.skip.Exception, match=r"\(Linux/riscv64\)"):
        oasdiff_tool.skip_unless_oasdiff_available()


@pytest.mark.parametrize(("os_name", "arch"), list(SUPPORTED))
def test_absent_tool_on_a_supported_platform_does_not_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, os_name: str, arch: str
) -> None:
    """Not installed is not unavailable: the tests run and fail, so the gate cannot skip in CI."""
    _plant(tmp_path / "bin", os_name, arch)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    monkeypatch.setenv("CI", "")  # the decision never reads CI
    _absent(monkeypatch)
    oasdiff_tool.skip_unless_oasdiff_available()


def test_present_tool_never_skips(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _plant(tmp_path / "bin", "Linux", "riscv64")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    monkeypatch.setattr(oasdiff_tool.shutil, "which", lambda name: f"/opt/{name}")
    oasdiff_tool.skip_unless_oasdiff_available()


def test_a_refused_download_is_tried_three_times_and_then_fails(tmp_path: Path) -> None:
    """curl retries 408, 429 and 5xx; the release host also answers 618, which it does not."""
    log = _plant(tmp_path / "bin", "Linux", "x86_64")
    curl = tmp_path / "bin" / "curl"
    curl.write_text(curl.read_text() + "exit 28\n")
    done = _run(tmp_path / "bin", str(tmp_path / "out"))
    assert done.returncode == 28, done.stderr  # curl's own answer, not a fixed one
    assert len(log.read_text().splitlines()) == 3


def test_a_download_that_comes_back_is_not_fetched_again(tmp_path: Path) -> None:
    log = _plant(tmp_path / "bin", "Linux", "x86_64")
    curl = tmp_path / "bin" / "curl"
    curl.write_text(curl.read_text() + f'[ "$(wc -l < "{log}")" -ge 2 ] || exit 22\n')
    done = _run(tmp_path / "bin", str(tmp_path / "out"))
    assert len(log.read_text().splitlines()) == 2
    assert done.returncode not in (0, 22), "the digest gate still refuses the planted junk"
