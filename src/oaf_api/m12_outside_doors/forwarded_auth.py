# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``/v1/auth/*`` operations ``oaf-auth`` serves (M01 section 3), as the gateway forwards them.

Ruling I3: the gateway forwards ``/v1/auth/`` to ``oaf-auth`` and applies CORS, the ``Origin`` /
``X-OAF-Auth`` check and the rate limits first. The check applies to the operations M01 marks †,
named by M01's ``COOKIE_GUARDED_OPERATIONS``; this router only says which method and path each
operation id has, so the gateway can name the operation a forwarded request reaches. Its handlers
are never served: the requests go to ``oaf-auth``. Until ``create_auth_app`` exists (Task 20) this
is the declaration of those operations; then it is that app's own routes.

``oaf-auth`` also serves the signed-in user's two-factor enrolment, ``/v1/me/two-factor``, its
``/confirmation`` and its ``/enrollment`` (oaf-api#228, coordinator ruling: M1's two-factor table
is granted to ``oaf_auth`` alone). ``two_factor_operations_router`` declares those five, and
``changePassword`` (``/v1/me/password``), which writes ``users.password_hash`` as only ``oaf_auth``
may; none is †.
"""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Response
from oaf_kernel.errors import ApiError
from pydantic import BaseModel, Field

# The sign-in providers that start a redirect login (M01 section 3, ``startRedirectLogin``).
RedirectProvider = Literal["google", "microsoft", "oidc"]

_SET_COOKIE = {
    "description": (
        "The rotated refresh cookie (`__Secure-oaf_refresh`, `HttpOnly; Secure; Path=/v1/auth`; "
        "`oaf_refresh` without `Secure` on a plain-HTTP installation). Not sent inside the "
        "10-second refresh grace."
    ),
    "schema": {"type": "string"},
}


class AccessToken(BaseModel):
    """A minted session: the opaque bearer value and when it expires. The refresh token is the
    cookie, never this body."""

    access_token: str
    expires_at: Annotated[str, Field(json_schema_extra={"format": "date-time"})]


class SecondFactorRequired(BaseModel):
    """A password or handoff login that stops for a second factor (`completeSecondFactor`)."""

    second_factor_required: Literal[True]
    attempt_id: str


class SignInOptions(BaseModel):
    methods: list[str]
    sign_up: Literal["invite_only", "open"]


class SignUpRequest(BaseModel):
    email: str
    password: str
    name: str
    language: str
    invitation_token: str | None = None


class SignUpResponse(BaseModel):
    verification: Literal["sent", "not_configured"]


class TokenRequest(BaseModel):
    """A one-time token from an email link (`confirmEmailVerification`)."""

    token: str


class Workspace(BaseModel):
    membership_id: str
    state: Literal["setting_up", "active"]


class EmailVerificationResponse(BaseModel):
    """`workspace` is null when the person was invited: no personal tenant is created. When the
    invitation was refused at confirmation the email is still verified, and `invitation_error`
    carries the refusal's code (M01 section 3)."""

    workspace: Workspace | None
    invitation_error: str | None = None


class InvitationCodeRequest(BaseModel):
    """The one-time code `createInvitation` returned beside the invitation link, typed at the
    invited person's first sign-in with the email and password they signed up with. It
    verifies the email and accepts the invitation as the verification link would. Accepted
    case-insensitively, with or without the dash."""

    email: str
    password: str
    code: str


class PasswordLoginRequest(BaseModel):
    email: str
    password: str


class SecondFactorRequest(BaseModel):
    attempt_id: str
    code: str


class StartRedirectLoginRequest(BaseModel):
    provider: RedirectProvider
    verifier_hash: str


class StartRedirectLoginResponse(BaseModel):
    redirect_url: str


class CompleteLoginRequest(BaseModel):
    code: str
    verifier: str


class MembershipRef(BaseModel):
    membership_id: str


class StepUpRequest(BaseModel):
    code: str


class PasswordResetRequest(BaseModel):
    email: str


class TwoFactorStatus(BaseModel):
    """Whether two-factor is on, and whether a started setup waits for its first code. Never the
    seed: ``startTwoFactorEnrollment`` answers it once, and a pending setup is not re-sent."""

    enrolled: bool
    pending: bool


class TwoFactorEnrollment(BaseModel):
    """Shown once: the URI carries the seed, for a QR code. ``enrollment_id`` goes back with the
    first code to ``confirmTwoFactorEnrollment``."""

    otpauth_uri: str
    enrollment_id: str


class TwoFactorConfirmation(BaseModel):
    enrollment_id: str
    code: str


class TwoFactorCode(BaseModel):
    code: str


class PasswordChange(BaseModel):
    """The current password, the new one, and a current code when the user has two-factor."""

    current_password: str
    new_password: str
    code: str | None = None


class PasswordResetConfirmation(BaseModel):
    token: str
    password: str


_LOGIN_RESULT = AccessToken | SecondFactorRequired

# operationId -> (request body model, response model, status code, extra OpenAPI response parts).
# A response model of None with a status code is a body-less answer. M01 section 3.
_Declaration = tuple[type[BaseModel] | None, Any, int, dict[int | str, dict[str, Any]]]
_COOKIE_SET: dict[int | str, dict[str, Any]] = {200: {"headers": {"Set-Cookie": _SET_COOKIE}}}
_DECLARATIONS: dict[str, _Declaration] = {
    "getSignInOptions": (None, SignInOptions, 200, {}),
    "signUp": (SignUpRequest, SignUpResponse, 202, {}),
    "confirmEmailVerification": (TokenRequest, EmailVerificationResponse, 200, {}),
    "confirmInvitationCode": (InvitationCodeRequest, EmailVerificationResponse, 200, {}),
    "loginWithPassword": (PasswordLoginRequest, _LOGIN_RESULT, 200, _COOKIE_SET),
    "completeSecondFactor": (SecondFactorRequest, AccessToken, 200, _COOKIE_SET),
    "startRedirectLogin": (StartRedirectLoginRequest, StartRedirectLoginResponse, 200, {}),
    "handleProviderCallback": (
        None,
        None,
        302,
        {
            302: {
                "description": (
                    "Redirect to the recorded UI origin with a one-time handoff code in the "
                    "fragment. Sets no cookie."
                ),
                "headers": {"Location": {"schema": {"type": "string"}}},
            }
        },
    ),
    "completeLogin": (CompleteLoginRequest, _LOGIN_RESULT, 200, _COOKIE_SET),
    "refreshSession": (None, AccessToken, 200, _COOKIE_SET),
    "switchTenant": (MembershipRef, AccessToken, 200, {}),
    "stepUp": (StepUpRequest, None, 204, {}),
    "logout": (None, None, 204, {}),
    "logoutEverywhere": (None, None, 204, {}),
    "createRestoreSession": (MembershipRef, AccessToken, 200, {}),
    "requestPasswordReset": (PasswordResetRequest, None, 202, {}),
    "confirmPasswordReset": (PasswordResetConfirmation, None, 204, {}),
}


# (method, path under /v1, operationId), M01 section 3, the /v1/auth/* rows.
AUTH_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("GET", "/auth/sign-in-options", "getSignInOptions"),
    ("POST", "/auth/sign-up", "signUp"),
    ("POST", "/auth/email-verification", "confirmEmailVerification"),
    ("POST", "/auth/invitation-code", "confirmInvitationCode"),
    ("POST", "/auth/login/password", "loginWithPassword"),
    ("POST", "/auth/login/second-factor", "completeSecondFactor"),
    ("POST", "/auth/login/start", "startRedirectLogin"),
    ("GET", "/auth/callback/{provider}", "handleProviderCallback"),
    ("POST", "/auth/login/complete", "completeLogin"),
    ("POST", "/auth/refresh", "refreshSession"),
    ("POST", "/auth/switch", "switchTenant"),
    ("POST", "/auth/step-up", "stepUp"),
    ("POST", "/auth/logout", "logout"),
    ("POST", "/auth/logout-all", "logoutEverywhere"),
    ("POST", "/auth/restore-session", "createRestoreSession"),
    ("POST", "/auth/password-reset", "requestPasswordReset"),
    ("POST", "/auth/password-reset/confirm", "confirmPasswordReset"),
)


# (method, path under /v1, operationId), M01 section 3, the /v1/me/two-factor rows (oaf-api#228).
TWO_FACTOR_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("GET", "/me/two-factor", "getTwoFactorStatus"),
    ("POST", "/me/two-factor", "startTwoFactorEnrollment"),
    ("DELETE", "/me/two-factor/enrollment", "cancelTwoFactorEnrollment"),
    ("POST", "/me/two-factor/confirmation", "confirmTwoFactorEnrollment"),
    ("DELETE", "/me/two-factor", "removeTwoFactor"),
    ("POST", "/me/password", "changePassword"),
)
_TWO_FACTOR_DECLARATIONS: dict[str, _Declaration] = {
    "getTwoFactorStatus": (None, TwoFactorStatus, 200, {}),
    "startTwoFactorEnrollment": (None, TwoFactorEnrollment, 200, {}),
    "cancelTwoFactorEnrollment": (None, None, 204, {}),
    "confirmTwoFactorEnrollment": (TwoFactorConfirmation, None, 204, {}),
    "removeTwoFactor": (TwoFactorCode, None, 204, {}),
    "changePassword": (PasswordChange, None, 204, {}),
}


def _handler(
    body: type[BaseModel] | None, has_provider: bool
) -> Callable[..., Coroutine[Any, Any, None]]:
    """A handler whose signature carries the declared request body, so FastAPI documents it.
    It is never served (the requests go to ``oaf-auth``)."""
    if body is None and not has_provider:

        async def bare() -> None:
            raise ApiError("platform.unavailable", status=503)

        return bare
    if body is None:

        async def with_provider(provider: RedirectProvider) -> None:
            raise ApiError("platform.unavailable", status=503)

        return with_provider

    async def with_body(payload: body) -> None:  # type: ignore[valid-type]
        raise ApiError("platform.unavailable", status=503)

    return with_body


def auth_operations_router() -> APIRouter:
    """One route per ``/v1/auth/*`` operation, paths relative to ``/v1``."""
    return _declared(AUTH_OPERATIONS, _DECLARATIONS)


def two_factor_operations_router() -> APIRouter:
    """One route per ``/v1/me/two-factor`` operation ``oaf-auth`` serves, relative to ``/v1``."""
    return _declared(TWO_FACTOR_OPERATIONS, _TWO_FACTOR_DECLARATIONS)


def _declared(
    operations: tuple[tuple[str, str, str], ...], declarations: dict[str, _Declaration]
) -> APIRouter:
    router = APIRouter()
    for method, path, operation_id in operations:
        request_model, response_model, status, extra = declarations[operation_id]
        options: dict[str, Any] = {}
        if response_model is None:
            options["response_class"] = Response  # no body: nothing for the document to type
        else:
            options["response_model"] = response_model
        router.add_api_route(
            path,
            _handler(request_model, "{provider}" in path),
            methods=[method],
            operation_id=operation_id,
            summary=operation_id,
            status_code=status,
            responses=extra or None,
            **options,
        )
    return router
