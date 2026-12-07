# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``/v1/me/two-factor``: enrolment and removal of the signed-in user's TOTP factor (M01 section 3,
*The signed-in user*; oaf-api#228).

**Served by ``oaf-auth``, not by the API** (coordinator ruling on oaf-api#228, 2026-11-04):
``m01_identity.two_factor`` is granted to ``oaf_auth`` alone, so this is where it can be written
without widening that grant. The gateway forwards these two paths here, as it forwards
``/v1/auth/``. The auth-origin check does not apply: none of the three is a † operation, each is
authenticated by the session's bearer alone, and the refresh cookie (``Path=/v1/auth``) is never
sent to them.

Its own router module, so the sign-in-providers sub-issue does not collide with it.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Request, Response
from oaf_kernel.errors import ApiError
from pydantic import BaseModel, Field, SecretStr, field_serializer

from oaf_api.m01_identity.routes_auth import bearer
from oaf_api.m01_identity.two_factor import CODE_MAX, VALUE_MAX, TwoFactorService

router = APIRouter(prefix="/v1/me/two-factor", tags=["me"])


class EnrollmentView(BaseModel):
    """Shown once. ``otpauth_uri`` carries the seed, so it is unmasked only by the serialiser."""

    otpauth_uri: SecretStr
    enrollment_id: str

    @field_serializer("otpauth_uri", when_used="always")
    def _unmask(self, value: SecretStr) -> str:
        return value.get_secret_value()


class EnrollmentConfirmation(BaseModel):
    enrollment_id: str = Field(max_length=VALUE_MAX)
    code: str = Field(max_length=CODE_MAX)


class CodeBody(BaseModel):
    code: str = Field(max_length=CODE_MAX)


def _service(request: Request) -> TwoFactorService:
    service: TwoFactorService | None = getattr(request.app.state, "two_factor", None)
    if service is None:
        raise ApiError("platform.unavailable", status=503)
    return service


Service = Annotated[TwoFactorService, Depends(_service)]


@router.post("", operation_id="startTwoFactorEnrollment", response_model=EnrollmentView)
async def start_two_factor_enrollment(request: Request, service: Service) -> EnrollmentView:
    enrollment = await service.start_enrollment(bearer(request))
    return EnrollmentView(
        otpauth_uri=enrollment.otpauth_uri, enrollment_id=enrollment.enrollment_id
    )


@router.post("/confirmation", operation_id="confirmTwoFactorEnrollment", status_code=204)
async def confirm_two_factor_enrollment(
    request: Request, service: Service, body: EnrollmentConfirmation
) -> Response:
    await service.confirm_enrollment(bearer(request), body.enrollment_id, body.code)
    return Response(status_code=204)


@router.delete("", operation_id="removeTwoFactor", status_code=204)
async def remove_two_factor(request: Request, service: Service, body: CodeBody) -> Response:
    await service.remove(bearer(request), body.code)
    return Response(status_code=204)


def install_two_factor_routes(app: FastAPI, *, two_factor: TwoFactorService | None) -> None:
    """Mount the three routes. ``app.state.two_factor`` is the one ``install_auth_routes`` set,
    when both are installed on one app."""
    app.state.two_factor = two_factor
    app.include_router(router)
