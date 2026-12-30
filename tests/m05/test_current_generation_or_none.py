"""``current_generation_or_none`` (oaf-ui#358): what a versions list names as current."""

from typing import Any

import pytest
from oaf_kernel.errors import ApiError

from oaf_api.m05_tools.release_generations import current_generation_or_none

#: No call here reads the context; the fake ignores it.
CTX: Any = None


class _Generations:
    def __init__(self, result: Any) -> None:
        self._result = result

    async def current_release_generation(self, ctx: Any) -> Any:
        if isinstance(self._result, ApiError):
            raise self._result
        return self._result


class _Generation:
    generation = "sha256:" + "a" * 64


async def test_it_is_the_current_generations_id() -> None:
    assert (
        await current_generation_or_none(_Generations(_Generation()), CTX) == _Generation.generation
    )


async def test_it_is_none_when_no_generations_are_bound() -> None:
    assert await current_generation_or_none(None, CTX) is None


async def test_it_is_none_when_none_is_current_yet() -> None:
    none_yet = ApiError("release.no_current_generation", status=404)
    assert await current_generation_or_none(_Generations(none_yet), CTX) is None


async def test_any_other_error_still_raises() -> None:
    down = ApiError("platform.unavailable", status=503)
    with pytest.raises(ApiError) as caught:
        await current_generation_or_none(_Generations(down), CTX)
    assert caught.value.code == "platform.unavailable"
