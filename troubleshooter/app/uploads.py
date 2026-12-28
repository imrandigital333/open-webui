"""Upload validation for user-supplied documents.

Two checks run before any file reaches the text extractor:

1. Extension allowlist. Only document formats the parser understands are
   accepted. Executable and script types (.php, .py, .sh, .exe, ...) and
   markup that a browser could render (.html, .htm, .svg) are refused.
2. Content check. The bytes must match the declared format: binary Office and
   PDF files need their container signature, and text files must not contain
   NUL bytes or start with a script/interpreter marker.

Failures raise UploadRejected, which the route turns into an HTTP 415.
"""

from __future__ import annotations

import re


class UploadRejected(ValueError):
    pass


# formats the extractor can read (see changeplan.extract_text)
TEXT_EXTENSIONS = (".txt", ".md", ".markdown", ".text", ".log", ".csv", ".tsv", ".rtf",
                   ".json", ".yaml", ".yml", ".ini", ".conf", ".cfg", ".xml")
BINARY_SIGNATURES = {
    ".pdf": (b"%PDF-",),
    ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",),
    ".doc": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".xls": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
}
ALLOWED_EXTENSIONS = TEXT_EXTENSIONS + tuple(BINARY_SIGNATURES)

# a text upload that opens with any of these is treated as a script
_SCRIPT_HEAD = re.compile(
    rb"^\s*(#!|<\?php|<%|<script|<!doctype\s+html|<html|<\?xml[^>]*\?>\s*<\s*script)",
    re.IGNORECASE)


def _extension(filename: str) -> str:
    name = (filename or "").lower()
    dot = name.rfind(".")
    return name[dot:] if dot != -1 else ""


def check_upload(filename: str, raw: bytes) -> str:
    """Validate an uploaded document. Returns the normalised extension.

    Raises UploadRejected with a user-facing message when the file is not allowed.
    """
    ext = _extension(filename)
    if ext not in ALLOWED_EXTENSIONS:
        raise UploadRejected(
            f"File type '{ext or 'none'}' is not allowed. Upload text, PDF, Word, Excel "
            "or PowerPoint documents — or paste the content.")
    if not raw:
        raise UploadRejected("The uploaded file is empty.")

    if ext in BINARY_SIGNATURES:
        if not any(raw.startswith(sig) for sig in BINARY_SIGNATURES[ext]):
            raise UploadRejected(
                f"The contents of this file do not match its {ext} extension.")
        return ext

    # text formats: refuse NUL bytes (binary payloads) and script/interpreter heads
    if b"\x00" in raw[:4096]:
        raise UploadRejected("This file looks like binary data, not a text document.")
    head = raw[:512]
    if _SCRIPT_HEAD.match(head):
        raise UploadRejected("Scripts and markup files cannot be stored in the knowledge base.")
    return ext
