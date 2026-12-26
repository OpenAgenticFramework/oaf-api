# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from importlib.metadata import version as package_version
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from urllib.parse import urlsplit

from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PASSWORD_FILE_ENV = "OAF_DATABASE_PASSWORD_FILE"
URL_ENV = "OAF_DATABASE_URL"
VAULT_SERVICE_ENV = "OAF_VAULT_SERVICE_PASSWORD_FILE"
NOTIFY_ENV = "OAF_NOTIFY_PASSWORD_FILE"
ADMISSION_ENV = "OAF_ADMISSION_PASSWORD_FILE"
MASTER_KEY_DIR_ENV = "OAF_MASTER_KEY_DIR"


class DatabaseSettingError(Exception):
    """The database login is not configured; the message names the setting and holds no secret."""


#: The platform root's fingerprint, from the signed release (oaf-api#466): the API refuses to
#: start serving without it.
PLATFORM_ROOT_ENV = "OAF_PLATFORM_ROOT_FINGERPRINT"


class PlatformRootSettingError(Exception):
    """No platform root fingerprint is configured; the message names the setting."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OAF_")

    # "dev" allows a password typed into OAF_DATABASE_URL; anything else refuses one.
    env: str = "production"
    # The database login (oaf-api#102). There is no built-in password: the process logs in as
    # its own role with the password file bootstrap wrote for it, or from a full URL.
    database_url: SecretStr | None = None
    database_host: str = "postgres"
    database_port: int = 5432
    database_name: str = "oaf"
    database_user: str = "oaf_app"
    database_password_file: Path | None = None
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:8080", "http://localhost:5173"]
    )
    # The two halves of M17's recorded origins that ADR 0009's cookie rules read. M17 landed with
    # oaf-api#18 and ``M17.get_public_origins`` answers both **once something has been recorded**;
    # these are the answer before then, which an install needs: CORS has to admit the UI origin
    # before the first admin can be created, and the cookie's ``Secure`` has to be decided on the
    # first request (contract M17 open question 6). Settings rather than defaults derived at
    # runtime, because point 11 is explicit that the decision reads **only** what the operator
    # recorded: the request's scheme and ``X-Forwarded-Proto`` are never consulted, so a forged
    # header cannot downgrade an HTTPS install.
    #
    # ``api_public_origin`` decides ``Secure`` and the cookie's name. It defaults to the documented
    # local layout rather than to an empty string: empty would read as "not plain HTTP", which
    # would set a ``__Secure-`` cookie on a plain-HTTP install, where the browser then drops it —
    # a sign-in that silently never persists.
    api_public_origin: str = "http://localhost:8000"
    # Whether the recorded UI origins are a different site from the API (ADR 0009 point 3). M17
    # owns this classification (C13) and ADR 0009 leaves the public-suffix source unsettled, so it
    # is recorded here rather than re-derived from the two origins.
    cross_site_ui: bool = False
    # Where the version notice looks for a newer release (contract M17, chosen 2026-10-29: the
    # glue repository's GitHub releases). **Unset by default, which is the decision and not an
    # oversight**: an install that calls out to check for versions does so because the operator
    # turned it on. Unset, ``getInstallationVersion`` answers the running version and
    # ``latest: null`` without making a request at all.
    release_feed_url: str | None = None
    build_commit: str = "dev"
    # The release's pieces as ``{"release", "pieces": [{"name", "version", "image"}]}``, written by
    # the compose generator from ``release.yaml`` (contract M17, 2026-12-10). Unset, the version
    # operation lists no pieces.
    release_pieces: str | None = None
    # The gateway's forwards on the internal network (Ruling I3): /v1/auth/ to oaf-auth and the
    # operator egress-allowlist routes to oaf-runner.
    auth_url: str = "http://auth:8001"
    runner_url: str = "http://runner:8002"
    # Where the gateway forwards the public run paths (M09 section 3, ruling R11): /v1/runs and
    # everything under it. ``oaf-orchestrator`` serves them and this process never does.
    orchestrator_url: str = "http://orchestrator:8003"
    # Where the gateway forwards /v1/triggers… and /v1/hooks/… (M11 section 3, P2-G5).
    # ``oaf-triggers`` serves them and this process never does.
    triggers_url: str = "http://triggers:8004"
    # ``oaf-triggers``' internal listener (ADR 0020), for ``M11.set_triggers_enabled_for`` after
    # an agent's publish, stop or delete (oaf-triggers#30). Never published.
    triggers_internal_url: str = "http://triggers:9000"
    # ``oaf-orchestrator``'s internal listener (ADR 0020), for ``M09.get_run`` when M18 decides who
    # may see a run's files (contract M18 *Depends on*, fix I17). Never published.
    orchestrator_internal_url: str = "http://orchestrator:9000"
    # The one workflow box image (ADR 0004) a published workflow version records, as the release
    # ships it (contract M08 ``FrozenWorkflow.workflow_image_version``; M17's upgrade check reads
    # it back).
    workflow_image_version: str = "oaf-box:1"
    # The meta assistant's workflow modes (``build_workflow``, ``change_workflow``; oaf-api#67).
    # On by default since oaf-api#533: M1 admits the assistant's run the reads its operations name
    # (oaf-kernel#227, oaf-api#525), bound to the targets the owning module resolves, including
    # the expression reads (OpenAgenticFramework#370); its ``createWorkflow`` change is recorded
    # (oaf-api#53); and the approval view carries its operation and confirmed target over the
    # internal listener (oaf-kernel#228). ``OAF_ASSISTANT_WORKFLOW_MODES=false`` turns them off,
    # and both modes then answer ``assistant.mode_unavailable``.
    assistant_workflow_modes: bool = True
    # Whether an agent's draft may declare an ``input_schema`` (OpenAgenticFramework#593). Off
    # until every reader of a frozen agent version (oaf-orchestrator, oaf-engines, oaf-box) is on
    # the kernel that has ``FrozenAgent.input_schema``: an older reader refuses a version carrying
    # it. Off, a non-null value is ``agent.setting_unsupported``; an agent with none still runs
    # with no input. ``OAF_AGENT_INPUT_SCHEMA=true`` turns it on.
    agent_input_schema: bool = False
    # M18's local-disk object store (ADR 0006 rule 11): a directory on a named volume, private to
    # this process. Absent, every file operation that touches bytes answers 503
    # ``file.storage_unavailable`` and the metadata operations are unaffected.
    files_dir: Path = Path("/var/lib/oaf/files")
    # The signed platform package mounts the image carries (oaf-api#556): ``oaf/builtin`` and
    # ``oaf/assistant`` as oaf-box's release writes them (``<identity hex>/package.oafx``,
    # ``*.sig``, ``*.cert``). Read only by ``oaf-platform-install`` in the migrate step; absent,
    # it installs nothing.
    platform_packages_dir: Path = Path("/usr/share/oaf/platform-packages")
    # Where this process reaches ``oaf-runner``'s internal listener for ``M10.proxy_fetch``
    # (ADR 0020 point 1; M4's key tests are its only phase 1 caller). A different port from
    # ``runner_url``, which is the public forward target: the internal listener is never
    # published off the internal network.
    runner_internal_url: str = "http://runner:9000"
    # Where oaf-auth reaches oaf-api's internal listener for its M3 and M13 calls (ADR 0020; M01
    # section 2, *The oaf-auth process: wiring*), presenting this process's own service token.
    api_internal_url: str = "http://api:9000"
    # This process's own service token (ADR 0020 point 3), read from its secret file; without one
    # the operator routes forwarded to oaf-runner answer platform.unavailable.
    service_token_file: Path | None = None
    # The release's engine descriptors (M07 section 1; slice amendment S0-7), which M6 reads at
    # start to check an agent's engine and settings at publish. Unset, this process holds none and
    # publishing answers engine.not_found; a path that cannot be read fails the start, because an
    # operator who named a file meant that file.
    engines_descriptor: Path | None = None
    # The installation's own service names beyond the ones its service URLs already name
    # (comma-separated, e.g. a proxy or a sidecar on the internal network). An agent's allowed
    # host may never be one of them or a sub-name of one (contract M06 section 3, 6.10);
    # ``platform_service_names`` adds every host the URLs here name and the database's host.
    platform_service_names_extra: str = ""
    # The port the internal listener (ADR 0020 point 1) is served on, never published outside
    # the internal network. This does not bind anything: an ASGI factory returns an app and the
    # server picks the socket, so the deployment must serve it on this port (`--port`). It is
    # what the startup log states and what a caller builds this callee's base URL from.
    internal_port: int = Field(default=9000, ge=1, le=65535)
    # Installation rate limits (M12 section 1, ruling 9): per minute.
    rate_limit_per_api_key: int = Field(default=300, ge=1)
    rate_limit_per_tenant: int = Field(default=1200, ge=1)
    rate_limit_per_address: int = Field(default=60, ge=1)
    # /v1/hooks/* per client address (P2-G6), in place of the unauthenticated limit above.
    rate_limit_per_hook_address: int = Field(default=1200, ge=1)
    # The networks a reverse proxy in front of this API sits on (comma-separated CIDRs, e.g.
    # ``10.0.0.0/8,fd00::/8``), for the two address-keyed limits above. **Empty by default**, and
    # while it is empty ``X-Forwarded-For`` is never read, so the default install behaves exactly
    # as it did with no setting at all. Set it only once a proxy the operator controls is the only
    # way a request reaches this process: a request that can arrive directly from an address in
    # these networks can then choose the address it is counted under. A comma-separated string
    # rather than ``list[str]`` because pydantic-settings reads a list from the environment as
    # JSON, so ``OAF_TRUSTED_PROXIES=10.0.0.0/8`` would refuse to start; this mirrors
    # ``platform_service_names_extra`` above. ``trusted_proxy_networks`` parses it, and an entry
    # that is not a network refuses the start rather than being dropped -- a typo'd CIDR that
    # parses to nothing would leave the operator believing the feature is on.
    # ``oaf-auth`` reads it too, for the client address it logs on a refresh grace hit: there it
    # must name the network the gateway calls from, and while it is empty the log says ``unknown``.
    trusted_proxies: str = ""
    version: str = Field(default_factory=lambda: package_version("oaf-api"))
    # The platform publisher's root (M05 R15, Gaps 5; oaf-api#41): pinned by default with ``oaf``
    # approved for it, so the built-in package ``oaf/builtin`` installs. Its fingerprint comes
    # from the signed release (``release.yaml``'s ``platform_root_fingerprint``, phase 3 Task 12,
    # set by compose as OAF_PLATFORM_ROOT_FINGERPRINT). **Required to serve:** ``create_app``
    # refuses to start without it (oaf-api#466 review), since a missing default root is a trust
    # policy that silently differs from the release's; a document-only build is the exception.
    platform_root_fingerprint: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    # M3's master key (contract M03 section 1; ADR 0016 points 6 and 10; oaf-api#118). The
    # master-key volume, outside the database volume and the backup set, holding the key files and
    # the sealed backups; without it this process builds no vault and the operator vault routes
    # answer vault.unavailable. M3's own service login, oaf_vault_service, logs in with the
    # password file bootstrap wrote for it. P (the rotation period) and R (the retention) are the
    # installation's settings, phase 1 values P = 365 days and R = 35 days. A hosted KMS key is not
    # configurable yet: no KMS client is built (only KmsMasterKey's interface).
    master_key_dir: Path | None = None
    vault_service_password_file: Path | None = None
    # ``oaf_notify``'s password file (oaf-api#281). The vault reads installation keys and
    # installation secrets only through ``oaf.read_installation_key`` and
    # ``oaf.read_installation_secret``, which only that login may execute (m03 ``0001_vault``), so
    # without it the vault cannot seal or open a TOTP seed or read a sign-in provider secret, and
    # those answer vault.unavailable. Bootstrap writes the file with the rest of the roster.
    notify_password_file: Path | None = None
    # ``oaf_admission``'s password file (oaf-api#460). The admission cache polls M1's and M2's
    # outboxes through their A76, which only that login and the event worker may execute. Required
    # by the API and internal processes: without it they refuse to start, since a cache nothing
    # invalidates would keep admitting a revoked credential past the freshness bound. Bootstrap
    # writes the file with the rest of the roster.
    admission_password_file: Path | None = None
    master_key_rotation_days: int = Field(default=365, ge=1)
    master_key_retention_days: int = Field(default=35, ge=2)
    # G (ADR 0016 point 3b): the wait after a key is retired before it may be destroyed, which must
    # cover the longest transaction, the replica lag and the data-key cache TTL. Hours, not days:
    # the deletion bound the tenant-deletion screen states is P + R, "plus G, which is hours"
    # (point 6), so a G in days would make that bound wrong.
    master_key_grace_hours: int = Field(default=6, ge=1, le=23)

    @field_validator("trusted_proxies")
    @classmethod
    def _parsable_trusted_proxies(cls, value: str) -> str:
        # Refused here as well as in ``trusted_proxy_networks`` so a typo is a start failure
        # naming the entry, wherever the networks are first asked for.
        _parse_trusted_proxies(value)
        return value

    @field_validator("allowed_origins")
    @classmethod
    def _no_wildcard_origin(cls, origins: list[str]) -> list[str]:
        # Credentials are allowed cross-origin, so a wildcard must never be configurable.
        if any(o.strip() == "*" for o in origins):
            raise ValueError("allowed_origins must list exact origins, not '*'")
        return origins

    def vault_service_conninfo(self) -> str | None:
        """``oaf_vault_service``'s connection string, on this process's database host, or ``None``
        when its password file is not configured."""
        return self._login_conninfo(
            "oaf_vault_service", self.vault_service_password_file, VAULT_SERVICE_ENV
        )

    def notify_conninfo(self) -> str | None:
        """``oaf_notify``'s connection string, on this process's database host, or ``None`` when
        its password file is not configured (oaf-api#281)."""
        return self._login_conninfo("oaf_notify", self.notify_password_file, NOTIFY_ENV)

    def admission_conninfo(self) -> str | None:
        """``oaf_admission``'s connection string, on this process's database host, or ``None``
        when its password file is not configured (oaf-api#460)."""
        return self._login_conninfo("oaf_admission", self.admission_password_file, ADMISSION_ENV)

    def _login_conninfo(self, user: str, password_file: Path | None, env: str) -> str | None:
        """A second login of this process, on its own database host: every connection parameter of
        this process's own login (TLS settings included), with only the user and the password
        replaced. ``None`` when the login's password file is not configured."""
        if password_file is None:
            return None
        base = (
            self.database_url.get_secret_value()
            if self.database_url is not None
            else make_conninfo(
                host=self.database_host,
                port=str(self.database_port),
                dbname=self.database_name,
            )
        )
        # make_conninfo overrides the base's own user and password with these two.
        return make_conninfo(base, user=user, password=_read_password(password_file, env))

    def database_role(self) -> str:
        """The role this process is configured to log in as: the URL's user, or the setting."""
        if self.database_url is not None:
            return str(conninfo_to_dict(self.database_url.get_secret_value()).get("user") or "")
        return self.database_user

    def database_conninfo(self) -> str:
        """The libpq connection string for this process's login, or ``DatabaseSettingError``.

        Either ``OAF_DATABASE_PASSWORD_FILE`` (with host, port, name and user, or completing an
        ``OAF_DATABASE_URL`` that carries no password), or ``OAF_DATABASE_URL`` alone. A password
        inside the URL is accepted only with ``OAF_ENV=dev``.
        """
        if self.database_url is None and self.database_password_file is None:
            raise DatabaseSettingError(
                f"no database login configured: set {PASSWORD_FILE_ENV} (the password file "
                f"bootstrap wrote for this process's role, with OAF_DATABASE_HOST, "
                f"OAF_DATABASE_PORT, OAF_DATABASE_NAME, OAF_DATABASE_USER) or {URL_ENV}"
            )
        if self.database_url is not None:
            try:
                parts = conninfo_to_dict(self.database_url.get_secret_value())
            except Exception:
                # The driver's message may quote the URL, password included.
                raise DatabaseSettingError(f"{URL_ENV} is not a valid connection URL") from None
            if not parts.get("user"):
                # Without one, libpq falls back to the operating-system user: the process
                # would log in as a role nobody chose.
                raise DatabaseSettingError(
                    f"{URL_ENV} names no user; give this process's own role (e.g. oaf_app)"
                )
            if parts.get("password") and self.env != "dev":
                raise DatabaseSettingError(
                    f"{URL_ENV} carries a password, which is accepted only with OAF_ENV=dev; "
                    f"give the password in a file with {PASSWORD_FILE_ENV}"
                )
            if self.database_password_file is None and self.env != "dev":
                raise DatabaseSettingError(
                    f"{URL_ENV} without {PASSWORD_FILE_ENV} is accepted only with OAF_ENV=dev; "
                    f"give this process's password in a file with {PASSWORD_FILE_ENV}"
                )
            base = self.database_url.get_secret_value()
        else:
            base = make_conninfo(
                host=self.database_host,
                port=str(self.database_port),
                dbname=self.database_name,
                user=self.database_user,
            )
        if self.database_password_file is None:
            return base
        return make_conninfo(base, password=_read_password(self.database_password_file))


def _read_password(path: Path, env: str = PASSWORD_FILE_ENV) -> str:
    try:
        value = path.read_text()
    except OSError as exc:
        raise DatabaseSettingError(
            f"{env}: cannot read {path} ({exc.strerror or type(exc).__name__})"
        ) from None
    except UnicodeDecodeError:
        raise DatabaseSettingError(f"{env}: {path} is not UTF-8 text") from None
    value = value.rstrip("\r\n")
    if not value:
        raise DatabaseSettingError(f"{env}: {path} is empty")
    return value


def _parse_trusted_proxies(value: str) -> tuple[IPv4Network | IPv6Network, ...]:
    """``trusted_proxies`` as networks. Raises ``ValueError`` naming the entry that is not one."""
    networks = []
    for entry in value.split(","):
        text = entry.strip()
        if not text:
            continue
        try:
            networks.append(ip_network(text, strict=False))
        except ValueError:
            raise ValueError(f"trusted_proxies: {text!r} is not an IP network") from None
    return tuple(networks)


def trusted_proxy_networks(settings: Settings) -> tuple[IPv4Network | IPv6Network, ...]:
    """The networks a request may be allowed to name its own address through (M12 section 2a point
    5). Empty unless the operator configured ``trusted_proxies``, and while it is empty the
    gateway never reads ``X-Forwarded-For``.

    A host address with no prefix (``10.0.0.7``) is a one-address network, so an operator can name
    a single proxy without writing ``/32``; ``strict=False`` also accepts ``10.0.0.7/8``, whose
    host bits are set, rather than refusing a form every other tool reads."""
    return _parse_trusted_proxies(settings.trusted_proxies)


def platform_service_names(settings: Settings) -> frozenset[str]:
    """Every name of this installation's own services: the hosts of the service URLs this process
    is configured with (the internal network the egress allowlist keeps boxes off), the database's
    host, and ``platform_service_names_extra``. Never empty, since the URLs have defaults: an
    agent's allowed hosts are checked against this set (M06, 6.10)."""
    urls = (
        settings.auth_url,
        settings.runner_url,
        settings.orchestrator_url,
        settings.triggers_url,
        settings.orchestrator_internal_url,
        settings.runner_internal_url,
        settings.api_internal_url,
    )
    names = {urlsplit(url).hostname for url in urls}
    if settings.database_url is not None:
        try:
            host = conninfo_to_dict(settings.database_url.get_secret_value()).get("host")
            names.add(None if host is None else str(host))
        except Exception:  # noqa: BLE001 -- a URL psycopg cannot read names no extra host
            pass
    names |= {n.strip() for n in settings.platform_service_names_extra.split(",")}
    return frozenset(n.lower() for n in names if n)
