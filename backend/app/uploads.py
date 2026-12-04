"""Bound the multipart stream before it can spool a large upload to disk."""
import base64
from pathlib import Path

from fastapi import HTTPException, Request
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from . import gemini_client

MAX_BYTES = 4 * 1024 * 1024  # Leaves room for multipart framing on Vercel.
MAX_BODY = MAX_BYTES + 16384
TYPES = {".txt": "text/plain", ".pdf": "application/pdf", ".png": "image/png",
         ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
SIGNATURES = {"image/png": b"\x89PNG\r\n\x1a\n", "image/jpeg": b"\xff\xd8\xff", "application/pdf": b"%PDF-"}


class UploadTooLarge(MultiPartException):
    pass


async def inspect(request: Request):
    if request.headers.get("content-type", "").split(";")[0].lower() != "multipart/form-data":
        raise HTTPException(415, "Use a multipart file upload")
    async def limited_stream():
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_BODY:
                raise UploadTooLarge("Upload exceeds 4 MiB")
            yield chunk

    try:
        form = await MultiPartParser(request.headers, limited_stream(), max_files=1, max_fields=0).parse()
    except UploadTooLarge:
        raise HTTPException(413, "Upload exceeds 4 MiB") from None
    except (MultiPartException, ValueError):
        raise HTTPException(400, "Invalid multipart file upload") from None
    try:
        file = form.get("file")
        if not isinstance(file, UploadFile):
            raise HTTPException(422, "Expected one file in the file field")
        mime = TYPES.get(Path(file.filename or "").suffix.casefold())
        if mime is None or file.content_type != mime:
            raise HTTPException(415, "File extension and MIME type must match TXT, PDF, PNG or JPEG")
        data = await file.read(MAX_BYTES + 1)
    finally:
        await form.close()
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "Upload exceeds 4 MiB")
    if not data:
        raise HTTPException(422, "The selected file is empty")
    preview = ""
    if mime == "text/plain":
        try:
            preview = data.decode("utf-8-sig")
        except UnicodeError:
            raise HTTPException(415, "Text files must be UTF-8") from None
        if "\x00" in preview:
            raise HTTPException(415, "Invalid text document")
    elif not data.startswith(SIGNATURES[mime]):
        raise HTTPException(415, "File content does not match its declared type")
    block = {"type": "image" if mime.startswith("image/") else "document",
             "mime_type": mime, "data": base64.b64encode(data).decode("ascii")}
    decision = await gemini_client.score_tool_event("inspect_file", {}, preview, block)
    return {"gemini_mode": decision["gemini_mode"], "decision": decision,
            "mime_type": mime, "size_bytes": len(data)}
