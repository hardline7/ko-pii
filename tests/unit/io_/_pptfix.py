"""명세대로 조립하는 ``.ppt`` 픽스처."""
from __future__ import annotations

import struct

from _cfb import write_cfb

TEXT_CHARS_ATOM = 0x0FA0
TEXT_BYTES_ATOM = 0x0FA8
CSTRING = 0x0FBA
CRYPT_SESSION_10 = 0x2F14
SLIDE_CONTAINER = 0x03EE
NOTES_CONTAINER = 0x03F0
DOCUMENT_CONTAINER = 0x03E8


def atom(rec_type: int, body: bytes, instance: int = 0) -> bytes:
    return struct.pack("<HHI", instance << 4, rec_type, len(body)) + body


def container(rec_type: int, children: list[bytes]) -> bytes:
    body = b"".join(children)
    return struct.pack("<HHI", 0x000F, rec_type, len(body)) + body


def text_chars(text: str) -> bytes:
    return atom(TEXT_CHARS_ATOM, text.encode("utf-16-le"))


def text_bytes(text: str) -> bytes:
    return atom(TEXT_BYTES_ATOM, text.encode("latin-1"))


def build_ppt(
    path: str,
    *,
    slides: list[str],
    notes: list[str] | None = None,
    ascii_slides: list[str] | None = None,
    encrypted: bool = False,
    nested_depth: int = 2,
) -> str:
    children: list[bytes] = []
    for text in slides:
        node = text_chars(text)
        for _ in range(nested_depth):
            node = container(SLIDE_CONTAINER, [node])
        children.append(node)
    for text in ascii_slides or []:
        children.append(container(SLIDE_CONTAINER, [text_bytes(text)]))
    for text in notes or []:
        children.append(container(NOTES_CONTAINER, [text_chars(text)]))
    if encrypted:
        children.append(atom(CRYPT_SESSION_10, b"\x00" * 16))
    stream = container(DOCUMENT_CONTAINER, children)
    return write_cfb(path, {"PowerPoint Document": stream})
