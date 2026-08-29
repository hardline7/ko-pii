"""텍스트 추출 래퍼 — 성공/실패를 한 가지 형태로 통일.

기존 :mod:`ko_pii.io_` 파서는 포맷마다 다른 예외를 던진다. 스캐너는 그걸
:class:`~ko_pii.scanner.types.UnreadableReason` 으로 정규화한다. **핵심은 실패를
삼키지 않는 것** — 암호가 걸렸거나 DRM 이 걸려 못 읽은 파일을 조용히 넘기면
"검사했는데 깨끗함"으로 집계돼 점검 커버리지가 부풀려진다.

예외 메시지에는 파일 내용이 섞여 나올 수 있으므로 ``detail`` 에는 예외
*타입명까지만* 남긴다.
"""
from __future__ import annotations

import os
import zipfile
from dataclasses import dataclass

from ko_pii.scanner.config import ScanConfig
from ko_pii.scanner.types import UnreadableReason

#: HWP 5.x FileHeader 의 암호화 플래그가 서는 파일, 한/글 배포용 문서 등
#: "구조는 멀쩡하나 본문을 못 여는" 상태를 나타내는 신호 문자열.
_ENCRYPTED_HINTS = ("encrypt", "password", "암호", "drm", "배포용")
_NO_TEXT_HINTS = ("no text", "텍스트 레이어", "text layer")
_BINARY_HINTS = ("binary content",)


#: 대용량이라 스트리밍으로 읽어야 하는 확장자. 통째로 메모리에 올리면
#: 수 GB 덤프 하나가 스캔을 멈춰 세운다.
_STREAMING_EXTENSIONS = frozenset({".sql", ".dump", ".bak", ".json", ".xml"})


@dataclass(frozen=True)
class ExtractResult:
    """추출 성공 결과."""

    text: str
    truncated: bool = False


@dataclass(frozen=True)
class ExtractFailure:
    """추출 실패 결과 — 사유 코드와 예외 타입명만."""

    reason: UnreadableReason
    detail: str = ""


def classify_exception(exc: BaseException) -> UnreadableReason:
    """파서 예외를 열람불가 사유로 정규화."""
    if isinstance(exc, PermissionError):
        return UnreadableReason.PERMISSION
    if isinstance(exc, ImportError):
        return UnreadableReason.PARSER_MISSING
    if isinstance(exc, TimeoutError):
        return UnreadableReason.TIMEOUT
    if isinstance(exc, (zipfile.BadZipFile, EOFError)):
        return UnreadableReason.CORRUPT
    if isinstance(exc, UnicodeDecodeError):
        return UnreadableReason.DECODE_ERROR

    message = str(exc).lower()
    if any(hint in message for hint in _ENCRYPTED_HINTS):
        # DRM 과 단순 암호를 구분해 담당자가 대응 방법을 고를 수 있게 한다.
        return UnreadableReason.DRM if "drm" in message or "배포용" in message \
            else UnreadableReason.ENCRYPTED
    if any(hint in message for hint in _NO_TEXT_HINTS):
        return UnreadableReason.NO_TEXT_LAYER
    if any(hint in message for hint in _BINARY_HINTS):
        return UnreadableReason.BINARY_CONTENT
    if isinstance(exc, (ValueError, OSError, RuntimeError)):
        return UnreadableReason.CORRUPT
    return UnreadableReason.UNKNOWN


def _read(path: str, config: ScanConfig) -> str:
    """포맷에 맞는 reader 호출.

    덤프 계열은 정책 상한을 직접 넘겨 *읽는 단계에서* 자른다. dispatcher 를
    거치면 파일 전체를 먼저 메모리에 올린 뒤 자르게 되어 상한의 의미가 없다.
    """
    from ko_pii.io_ import read_text

    ext = os.path.splitext(path)[1].lower()
    if ext in _STREAMING_EXTENSIONS:
        from ko_pii.io_ import dump
        from ko_pii.io_.text_normalizer import normalize_for_detection

        normalized, _ = normalize_for_detection(
            dump.read_text(path, max_chars=config.max_text_chars),
            join_korean_wrap=False,   # SQL·JSON 의 줄바꿈은 레코드 구분자다
        )
        return normalized
    return read_text(path)


def extract(path: str, config: ScanConfig) -> ExtractResult | ExtractFailure:
    """파일에서 텍스트를 뽑거나 실패 사유를 반환.

    타임아웃은 여기서 걸지 않는다 — 파서가 C 확장 안에서 멈추면 시그널로
    끊을 수 없기 때문에, 프로세스 경계를 가진 :mod:`ko_pii.scanner.engine` 이
    워커 단위로 시간을 잰다.
    """
    try:
        raw = _read(path, config)
    except Exception as exc:  # 파서 예외는 종류가 다양해 광범위하게 받는다
        return ExtractFailure(
            reason=classify_exception(exc), detail=type(exc).__name__
        )

    if not raw.strip():
        # 텍스트가 0인 PDF 는 십중팔구 스캔 이미지다. "깨끗함"이 아니라
        # "확인 못 함"으로 분류해야 한다.
        if os.path.splitext(path)[1].lower() == ".pdf":
            return ExtractFailure(reason=UnreadableReason.NO_TEXT_LAYER)
        return ExtractResult(text="")

    truncated = False
    if len(raw) > config.max_text_chars:
        raw = raw[: config.max_text_chars]
        truncated = True
    return ExtractResult(text=raw, truncated=truncated)


def read_records_safe(path: str) -> list[dict[str, str]]:
    """정형 레코드 추출 — 실패해도 예외를 올리지 않는다.

    행 수 산정은 등급 판정의 *보조* 신호이므로, 여기서 실패해도 텍스트 기반
    산정으로 넘어가면 된다.
    """
    from ko_pii.io_ import read_records

    try:
        return read_records(path)
    except Exception:
        return []
