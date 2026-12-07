#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

# Install the pinned oasdiff (Apache-2.0) into a directory and print that directory.
# The release asset is picked from `uname -s` / `uname -m`, and each asset has its own pinned
# SHA-256: the archive is checked against it before it is unpacked.
#   usage: scripts/install_oasdiff.sh <dir>
#          scripts/install_oasdiff.sh --platform   print the asset for this platform, or fail
#                                                  (exit 3) with a sentence naming the platform
set -euo pipefail
VERSION=1.34.0

os=$(uname -s)
arch=$(uname -m)
# One row per platform: the asset, and the SHA-256 of that asset's archive (the release's
# checksums.txt). oasdiff ships one universal macOS build, so both macOS architectures share it.
case "${os}/${arch}" in
  Linux/x86_64 | Linux/amd64)
    asset=linux_amd64
    SHA256=7c88e09fd500b231af2819eb21f6fdfc7bcdfe2741d2c1937c59e7b72c8a575a
    ;;
  Linux/aarch64 | Linux/arm64)
    asset=linux_arm64
    SHA256=76118aef6887042f5147db537ee6670d3003f185e6aa128f7a04171cecc8baef
    ;;
  Darwin/x86_64 | Darwin/arm64)
    asset=darwin_all
    SHA256=34f5713d9d4761d96f9ece0abccc27ba1514ea3640f024f95cf3db63da2d7952
    ;;
  *)
    echo "oasdiff ${VERSION} has no pinned build for this platform (${os}/${arch});" \
      "install_oasdiff.sh supports Linux x86_64, Linux aarch64 and macOS (x86_64, arm64)" >&2
    exit 3
    ;;
esac

if [ "${1:-}" = "--platform" ]; then
  echo "$asset"
  exit 0
fi

dir=${1:?usage: install_oasdiff.sh <dir>}
if command -v sha256sum >/dev/null 2>&1; then
  sha256=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  sha256=(shasum -a 256)
else
  echo "install_oasdiff.sh: neither sha256sum nor shasum is installed, so the archive" \
    "cannot be verified; nothing was installed" >&2
  exit 1
fi
mkdir -p "$dir"
archive=$(mktemp)
# `staging` is the cache's half-written entry, declared here so the cleanup can always name it: a
# kill between writing it and renaming it would otherwise leave a multi-megabyte dropping in a
# directory that, on a self-hosted runner, is never cleared. `return 0` so the cleanup cannot
# change the exit status the script is failing with.
staging=""
cleanup() {
  rm -f "$archive"
  [ -n "$staging" ] && rm -f "$staging"
  return 0
}
trap cleanup EXIT

# --- the cache, which is what keeps the release CDN off the critical path --------------------
#
# **Why a cache and not a wider retry.** Three *required* checks install this tool, by design:
# `tests/m12/oasdiff_tool.py` makes an absent oasdiff on a platform with a pinned build fail rather
# than skip, so a job that lost its install step cannot turn the gate into a skip -- and that is
# exactly why one bad minute at the CDN reaches `test`, `db-tests` and `openapi` at once. Measured
# twice on 2026-11-09: at 05:38 UTC four 504s in seven seconds reddened all three, and at 06:00 UTC
# -- with the retry budget already widened to six attempts over thirty-one seconds -- six 504s still
# reddened `openapi` while the other two jobs got the asset in the same window. So the asset was
# retrievable and the fetch was simply unlucky, which is the shape no retry budget fixes: the answer
# is to stop asking. The runner is self-hosted, so this cache survives between jobs and runs, and
# every run after the first touches no network at all.
#
# **The pin is checked on every path, cache or no cache.** What is cached is the *archive*, not the
# unpacked binary, so the pinned SHA-256 still gates the bytes that reach `tar` -- a tampered or
# truncated cache entry is caught exactly as a bad download is. The two are not treated alike after
# that, and the asymmetry is deliberate: a bad **download** is a hard failure, because that is the
# security gate doing its job; a bad **cache entry** is junk on a disk we own, so it is discarded
# and refetched, because otherwise one corrupt file in a persistent directory bricks CI for ever.
#
# Nothing unverified is ever written here -- the cache is populated *after* the pin check, which
# `test_an_unverified_archive_is_never_cached` holds.
cache_dir=""
if [ -n "${OASDIFF_CACHE_DIR:-}" ]; then
  cache_dir=$OASDIFF_CACHE_DIR
elif [ -n "${XDG_CACHE_HOME:-}" ]; then
  cache_dir=$XDG_CACHE_HOME/oasdiff
elif [ -n "${HOME:-}" ]; then
  cache_dir=$HOME/.cache/oasdiff
fi
# A cache is an optimisation, so every step of it is allowed to fail quietly: an unwritable or
# unset location leaves `cached` empty and the script behaves exactly as it did before.
cached=""
if [ -n "$cache_dir" ] && mkdir -p "$cache_dir" 2>/dev/null; then
  cached="${cache_dir}/oasdiff_${VERSION}_${asset}.tar.gz"
fi

# The pinned digest against a file, quietly: used to decide whether a cache entry is usable.
verify_quietly() {
  echo "${SHA256}  $1" | "${sha256[@]}" -c --quiet - >/dev/null 2>&1
}

took_from_cache=no
if [ -n "$cached" ] && [ -f "$cached" ]; then
  if verify_quietly "$cached" && cp "$cached" "$archive" 2>/dev/null; then
    took_from_cache=yes
  else
    echo "install_oasdiff.sh: the cached archive at ${cached} does not match the pinned" \
      "digest for oasdiff ${VERSION} ${asset}; discarding it and fetching again" >&2
    rm -f "$cached"
  fi
fi

if [ "$took_from_cache" = no ]; then
  # The retry budget is still here for the first fetch on a cold runner. `--retry 5` is six attempts
  # on curl's doubling backoff, `--retry-max-time` bounds the sequence however the delays fall
  # (every wait gets a bound), and `--connect-timeout` makes a black-holed connection
  # fail *into* a retry instead of sitting on curl's 300-second default.
  #
  # **Not `--retry-all-errors`**, deliberately: curl already treats 408, 429 and 5xx as retryable,
  # so it buys nothing for the failures above, and it needs curl >= 7.71 -- a flag the runner's curl
  # rejected would turn a transient failure into a permanent one, the wrong way to be wrong.
  #
  # The loop is for what curl does not retry: on 2026-12-01 the release host answered HTTP 618 to
  # three jobs in one night, outside 408, 429 and 5xx, and each failed before a test ran. Three
  # tries, then the last failure stands.
  for try in 1 2 3; do
    curl -fsSL --retry 5 --retry-max-time 120 --connect-timeout 15 -o "$archive" \
      "https://github.com/oasdiff/oasdiff/releases/download/v${VERSION}/oasdiff_${VERSION}_${asset}.tar.gz" \
      && break || failed=$?
    [ "$try" -lt 3 ] || exit "$failed"
    sleep $((try * ${OASDIFF_RETRY_PAUSE:-10}))
  done
  # The gate, on bytes that just came off the network. This one fails hard.
  echo "${SHA256}  ${archive}" | "${sha256[@]}" -c --quiet - >&2
  if [ -n "$cached" ]; then
    # Written to a sibling temporary and moved into place, so a job reading the cache sees either
    # the old entry or the whole new one and never a half-written file. A rename within one
    # directory is atomic; a `cp` straight onto the target is not.
    if staging=$(mktemp "${cached}.XXXXXX" 2>/dev/null); then  # cleaned by `cleanup`
      if cp "$archive" "$staging" 2>/dev/null && mv "$staging" "$cached" 2>/dev/null; then
        :
      else
        rm -f "$staging"
      fi
    fi
  fi
fi
tar -xzf "$archive" -C "$dir" oasdiff
"$dir/oasdiff" --version | grep -qx "oasdiff version ${VERSION}"
echo "$dir"
