"""DB 덤프·구조화 텍스트 (.sql / .dump / .bak / .json / .xml) 추출.

개발자 PC 에서 **가장 위험한 파일**이다. 운영 DB 에서 뽑은 덤프 하나에 전
고객의 주민등록번호가 들어 있는 경우가 실제로 흔하다. 그런데 이런 파일은
수백 MB~수 GB 라 통째로 메모리에 올릴 수 없다.

그래서 청크 단위로 스트리밍하며 상한까지만 읽고, 잘렸다는 사실을 본문 끝에
남긴다 — "일부만 검사했다"를 담당자가 알아야 하기 때문이다.

``.bak`` 은 SQL Server 백업 같은 바이너리인 경우가 많아 먼저 판별한다.
바이너리를 텍스트로 읽으면 깨진 바이트가 우연히 패턴에 걸려 오탐이 쏟아진다.
"""
from __future__ import annotations

import os

#: 한 번에 읽을 크기.
_CHUNK = 1 << 20
#: 바이너리 판별에 쓸 선두 표본.
_PROBE_BYTES = 8192
#: 표본에서 이 비율 이상이 비텍스트 바이트면 바이너리로 본다.
_BINARY_RATIO = 0.10

_ENCODINGS = ("utf-8", "utf-8-sig", "cp949", "euc-kr", "utf-16")

#: 텍스트에 정상적으로 등장하는 제어문자.
_TEXT_CONTROLS = frozenset({0x09, 0x0A, 0x0D, 0x0C, 0x1B})

#: 알려진 바이너리 백업 시그니처.
_BINARY_SIGNATURES = (
    b"TAPE",           # SQL Server 백업 미디어 헤더
    b"\x1f\x8b",       # gzip
    b"PK\x03\x04",     # zip
    b"SQLite format 3",
    b"\xd0\xcf\x11\xe0",  # OLE
    b"%PDF",
)


def looks_binary(sample: bytes) -> bool:
    """표본이 바이너리인지. 널 바이트와 비텍스트 제어문자 비율로 판단."""
    if not sample:
        return False
    if any(sample.startswith(sig) for sig in _BINARY_SIGNATURES):
        return True
    if b"\x00\x00" in sample[:512]:
        # UTF-16 이 아닌데 널이 연속하면 바이너리로 본다.
        if not sample.startswith((b"\xff\xfe", b"\xfe\xff")):
            return True
    nontext = sum(
        1 for b in sample
        if b < 0x20 and b not in _TEXT_CONTROLS
    )
    return nontext / len(sample) > _BINARY_RATIO


def _decode(raw: bytes) -> str:
    for encoding in _ENCODINGS:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def read_text(path: str, max_chars: int = 2_000_000) -> str:
    """상한까지 스트리밍해 텍스트를 반환.

    Parameters
    ----------
    max_chars:
        읽어들일 문자 수 상한. 스캐너 정책(``ScanConfig.max_text_chars``)과
        같은 값을 넘겨 받는다.
    """
    with open(path, "rb") as f:
        probe = f.read(_PROBE_BYTES)
        if looks_binary(probe):
            # 바이너리를 텍스트로 읽으면 깨진 바이트가 패턴에 걸려
            # 오탐만 쏟아진다. 열람불가로 넘긴다.
            raise ValueError(
                "binary content — not a text dump (담당자 수동 확인 필요)"
            )
        f.seek(0)
        collected: list[str] = []
        size = 0
        truncated = False
        while size < max_chars:
            chunk = f.read(_CHUNK)
            if not chunk:
                break
            text = _decode(chunk)
            remaining = max_chars - size
            if len(text) > remaining:
                text = text[:remaining]
                truncated = True
            collected.append(text)
            size += len(text)
        else:
            # while-else 는 상한에 도달해 정상 종료했을 때도 실행된다.
            # 여기서 그냥 대입하면 위에서 세운 플래그를 덮어써 "잘렸다"는
            # 사실이 사라진다.
            truncated = truncated or f.read(1) != b""

    body = "".join(collected)
    if truncated:
        # 잘렸다는 사실을 본문에 남긴다 — 담당자가 "전부 검사됨"으로
        # 오해하면 안 된다.
        body += (
            f"\n[알림] 파일이 커서 앞 {max_chars:,}자만 검사했습니다. "
            f"({os.path.basename(path)})"
        )
    return body
