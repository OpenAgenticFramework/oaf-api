# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.19 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
# git + ssh are needed only here, to fetch the private oaf-kernel dependency.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p -m 0700 /root/.ssh \
    && printf 'Host github.com\n  StrictHostKeyChecking yes\n' >> /root/.ssh/config
# github.com's pinned host keys (OpenAgenticFramework#712), never a key learnt from the network.
COPY .github/github_known_hosts /root/.ssh/known_hosts
WORKDIR /app
COPY pyproject.toml uv.lock ./
# The deploy key is forwarded by BuildKit (docker build --ssh default) and never stored in a layer.
RUN --mount=type=cache,target=/root/.cache/uv --mount=type=ssh \
    uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY openapi ./openapi
RUN --mount=type=cache,target=/root/.cache/uv --mount=type=ssh \
    uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim AS runtime
ARG BUILD_COMMIT=dev
ENV OAF_BUILD_COMMIT=${BUILD_COMMIT} \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home oaf
WORKDIR /app
COPY --from=build --chown=oaf:oaf /app/.venv /app/.venv
# The migrate step runs this same image with oaf-migrate as its entry point (ADR 0010 point 4):
#   docker run --entrypoint oaf-migrate <image> upgrade --module oaf --migrations oaf_api.db.migrations.oaf
# oaf-migrate refuses to run without the guard hook, so an image missing either hook fails here.
RUN ["python", "-c", "from importlib.metadata import entry_points as e; import sys; found = {x.name for x in e(group='oaf_kernel.migrate_hooks')}; sys.exit(0 if {'bootstrap', 'guard'} <= found else 'oaf-migrate hooks missing: ' + str(found))"]
RUN ["oaf-migrate", "bootstrap", "--help"]
# The authentication service is a second entry point over this same image (ADR 0009; M01 section 3).
# It has its own database login, oaf_auth — the only role that may call oaf.mint_session — so it is
# started with that role's own password file and never with the API's:
#   docker run <image> uvicorn oaf_api.auth_app:create_auth_app --factory --host 0.0.0.0 --port 8001
#   # with OAF_DATABASE_USER=oaf_auth and OAF_DATABASE_PASSWORD_FILE=<dir>/oaf_auth.password
# It refuses to start as any other role, so a deployment that reuses the API's login fails here
# rather than running M1's minting under oaf_app.
#
# Importing the factory is checked at build time for the same reason the migrate hooks are: an
# image whose second entry point cannot be imported fails now, not on the deployment that needs it.
RUN ["python", "-c", "from oaf_api.auth_app import create_auth_app; assert callable(create_auth_app)"]
# And the primary entry point, for the same reason: a typo in `[project.scripts]` or a bad import
# here produces an image in which every container fails the moment it starts.
RUN ["python", "-c", "from oaf_api.entrypoint import main; assert callable(main)"]
# M17's operator commands (oaf-api#133). Checked by running the script, not by importing it: the
# install's one-shot is `command: ["oaf-admin", "first-boot"]`, so what has to exist is the
# console script on the PATH, and `[project.scripts]` is where that can be wrong. An image without
# it makes `docker compose up` fail at the service `api` waits on, which is the whole install.
RUN ["oaf-admin", "--help"]
# The scheduled-job runner (oaf-api#24): a fourth entry point, logging in as oaf_sweeper with that
# role's own password file and refusing any other role. Checked the same way as oaf-admin, because
# what the sweeper service runs is the console script on the PATH:
#   docker run <image> oaf-sweeper
#   # with OAF_DATABASE_USER=oaf_sweeper and OAF_DATABASE_PASSWORD_FILE=<dir>/oaf_sweeper.password
RUN ["python", "-c", "import shutil, sys; from oaf_api.scheduler.main import main; sys.exit(0 if shutil.which('oaf-sweeper') and callable(main) else 'oaf-sweeper missing')"]
# The module event worker (oaf-api#14), another long-running entry point: compose's `worker`
# service runs `command: ["oaf-worker"]` with OAF_DATABASE_USER=oaf_worker, that role's own
# password file and OAF_SERVICE_TOKEN_FILE. It refuses to start as any other role. Checked by
# running the console script, for the reason oaf-admin is.
RUN ["oaf-worker", "--help"]
# The signed platform package mounts (oaf-api#556): oaf-box's release writes oaf/builtin and
# oaf/assistant as `<identity hex>/package.oafx` with `*.sig` and `*.cert`; the release build puts
# them under `platform-packages/` in this build context, and the image carries them read-only at
# OAF_PLATFORM_PACKAGES_DIR's default. Nothing here verifies or installs them: the migrate step's
# `oaf-platform-install` does, against the pinned platform root, as the migrate login. A build
# with an empty directory carries none, and the assistant then stays platform.unavailable.
COPY --chown=root:root platform-packages/ /usr/share/oaf/platform-packages/
RUN ["oaf-platform-install", "--help"]
# The entry point makes the master-key volume usable by `oaf` and then drops to it. The image
# stays `USER oaf`, so it is unprivileged by default: compose grants `user: "0:0"` to the single
# service that holds that volume (OpenAgenticFramework#211), which keeps the grant scoped to one
# service and visible in `compose.yaml`. The alternative -- ending this file as `USER root` and
# relying on every other service to override it -- would make root the default for everything
# built from this image, including `bootstrap` and `migrate-api`, which set no `user:` at all
# (OpenAgenticFramework#189, oaf-api#227).
USER oaf
EXPOSE 8000
# The two entry points documented above still work over this: `--entrypoint oaf-migrate` replaces
# it, and a command given in its place arrives as arguments, which the entry point `execvp`s.
# `oaf-entrypoint` is this package's own console script (`oaf_api.entrypoint`), so it is installed
# in the venv already and nothing is copied in beside it.
ENTRYPOINT ["oaf-entrypoint"]
CMD ["uvicorn", "oaf_api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
