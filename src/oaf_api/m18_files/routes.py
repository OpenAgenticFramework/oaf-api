# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's public routes (contract M18 section 3). Paths, methods and operationIds are that table's.

**No request names a tenant.** Every authenticated handler acts in the tenant the resolver derived
from the credential, and ``{file_id}`` names an object inside it, so M18 adds nothing to the
tenant-naming allowlist.

**Two routes take no bearer credential**: ``uploadFileContent`` and ``downloadFileContent`` are
reached with a signed link (``link``, ``secret``, ``sig`` in the query) and redeemed for a
``file_link`` credential reaching that one file and method (R27). They depend on no context, so
the gateway counts them against the client address's rate limit. Every way a link can be wrong is
the one ``file.link_invalid``.

**Downloads** carry ``Content-Disposition: attachment`` and ``X-Content-Type-Options: nosniff``
(rule 6) and the generic ``application/octet-stream``, whatever content type the uploader claimed.
``Range: bytes=a-b`` is honoured for one range; anything else is ``file.range_invalid``.
"""

import re
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import StreamingResponse
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m18_files import FileMeta, Link, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams, page_params
from pydantic import BaseModel, ConfigDict, Field

from oaf_api.m18_files.service import MAX_FILE_BYTES, WRITE_KEY_MAX, PostgresFiles, headers_for

__all__ = ["files_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
FileIdPath = Annotated[str, Field(max_length=80)]
LinkQuery = Annotated[str, Query(max_length=80)]
SecretQuery = Annotated[str, Query(max_length=200)]
SigQuery = Annotated[str, Query(max_length=128)]

_RANGE = re.compile(r"^bytes=(\d{1,19})-(\d{1,19})$")


class OwnerBody(BaseModel):
    """An owner as the request names it. ``kind`` is free text here so an unknown kind is
    ``file.owner_kind_invalid`` (section 5) rather than a schema error."""

    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=40)
    id: str = Field(min_length=1, max_length=120)


class CreateFileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner: OwnerBody
    name: str = Field(min_length=1, max_length=255)
    content_type: str = Field(min_length=1, max_length=255)
    size: int = Field(ge=0)
    write_key: str | None = Field(default=None, min_length=1, max_length=WRITE_KEY_MAX)


class FilePage(BaseModel):
    """``listFiles``'s response, written out rather than ``Page[FileMeta]``: a generic alias is
    named ``Page_FileMeta_``, which the kernel's schema-name rule refuses (as ``AgentPage``)."""

    items: list[FileMeta]
    next_cursor: str | None = None


class LinkOut(BaseModel):
    url: str
    expires_at: datetime


class CreatedFile(BaseModel):
    file: FileMeta
    upload: LinkOut


def _link(link: Link) -> LinkOut:
    return LinkOut(url=link.url, expires_at=link.expires_at)


def _owner(kind: str, owner_id: str) -> OwnerRef:
    return OwnerRef.model_construct(kind=kind, id=owner_id)


def _byte_range(value: str | None) -> tuple[int, int] | None:
    if value is None:
        return None
    found = _RANGE.match(value.strip())
    if found is None:
        raise ApiError("file.range_invalid", status=416)
    return int(found.group(1)), int(found.group(2))


async def _first_then_rest(stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    """The stream with its first piece already read, so a key or the first segment that fails to
    open is an error response rather than a truncated 200."""
    first = await anext(stream, b"")

    async def rest() -> AsyncIterator[bytes]:
        yield first
        async for chunk in stream:
            yield chunk

    return rest()


def files_router(files: PostgresFiles) -> APIRouter:
    router = APIRouter(tags=["files"])

    @router.post("/files", operation_id="createFile", status_code=201, response_model=CreatedFile)
    async def create_file(ctx: Ctx, body: CreateFileRequest) -> CreatedFile:
        """Reserve a file for an owner the caller can see; 201 with its upload link."""
        if body.size > MAX_FILE_BYTES:
            raise ApiError("file.too_large", status=413)
        meta, link = await files.create_file(
            ctx,
            _owner(body.owner.kind, body.owner.id),
            body.name,
            body.content_type,
            body.size,
            body.write_key,
        )
        return CreatedFile(file=meta, upload=_link(link))

    @router.get("/files", operation_id="listFiles", response_model=FilePage)
    async def list_files(
        ctx: Ctx,
        params: Params,
        owner_kind: Annotated[str, Query(min_length=1, max_length=40)],
        owner_id: Annotated[str, Query(min_length=1, max_length=120)],
    ) -> FilePage:
        page = await files.list_files(ctx, _owner(owner_kind, owner_id), params)
        return FilePage(items=page.items, next_cursor=page.next_cursor)

    @router.get("/files/{file_id}", operation_id="getFile", response_model=FileMeta)
    async def get_file(ctx: Ctx, file_id: FileIdPath) -> FileMeta:
        return await files.get_file(ctx, file_id)

    @router.delete("/files/{file_id}", operation_id="deleteFile", status_code=204)
    async def delete_file(ctx: Ctx, file_id: FileIdPath) -> Response:
        await files.delete_file(ctx, file_id)
        return Response(status_code=204)

    @router.post(
        "/files/{file_id}/download-link", operation_id="createDownloadLink", response_model=LinkOut
    )
    async def create_download_link(ctx: Ctx, file_id: FileIdPath) -> LinkOut:
        return _link(await files.issue_download_link(ctx, file_id))

    @router.post(
        "/files/{file_id}/upload-link", operation_id="createUploadLink", response_model=LinkOut
    )
    async def create_upload_link(ctx: Ctx, file_id: FileIdPath) -> LinkOut:
        return _link(await files.issue_upload_link(ctx, file_id))

    @router.post("/files/{file_id}/pin", operation_id="pinFile", response_model=FileMeta)
    async def pin_file(ctx: Ctx, file_id: FileIdPath) -> FileMeta:
        return await files.pin_file(ctx, file_id)

    @router.delete("/files/{file_id}/pin", operation_id="unpinFile", response_model=FileMeta)
    async def unpin_file(ctx: Ctx, file_id: FileIdPath) -> FileMeta:
        return await files.unpin_file(ctx, file_id)

    @router.put(
        "/files/{file_id}/content", operation_id="uploadFileContent", response_model=FileMeta
    )
    async def upload_file_content(
        request: Request, file_id: FileIdPath, link: LinkQuery, secret: SecretQuery, sig: SigQuery
    ) -> FileMeta:
        """The bytes of a reserved file, through its signed upload link (no bearer credential)."""
        redeemed = await files.redeem(link, secret, sig, file_id, "PUT")
        return await files.upload(redeemed, file_id, request.stream())

    @router.get(
        "/files/{file_id}/content",
        operation_id="downloadFileContent",
        response_class=StreamingResponse,
        responses={200: {"content": {"application/octet-stream": {}}}},
    )
    async def download_file_content(
        file_id: FileIdPath,
        link: LinkQuery,
        secret: SecretQuery,
        sig: SigQuery,
        range_header: Annotated[str | None, Header(alias="Range")] = None,
    ) -> StreamingResponse:
        """A stored file's bytes, through its signed download link (no bearer credential)."""
        byte_range = _byte_range(range_header)
        redeemed = await files.redeem(link, secret, sig, file_id, "GET")
        meta, stream = await files.serve(redeemed, file_id, byte_range)
        body = await _first_then_rest(stream)
        headers = dict(headers_for(meta))
        if byte_range is not None:
            # RFC 9110 15.3.7: a 206 names the range it carries and the whole length.
            start, end = byte_range
            headers["Content-Range"] = f"bytes {start}-{min(end, meta.size - 1)}/{meta.size}"
        return StreamingResponse(
            body, status_code=200 if byte_range is None else 206, headers=headers
        )

    return router
