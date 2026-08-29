"""OLE 복합문서(CFB) 공용 헬퍼.

``.hwp`` · ``.doc`` · ``.xls`` · ``.ppt`` · ``.msg`` 가 모두 이 컨테이너를 쓴다.
스트림 이름 후보 탐색과 예외 정규화만 담당하고, 포맷별 해석은 각 모듈이 한다.

예외 문구는 :func:`ko_pii.scanner.extract.classify_exception` 이 열람불가 사유로
분류하는 데 쓰이므로 ``encrypted`` 같은 신호어를 의도적으로 포함한다.
"""
from __future__ import annotations

from typing import Any, Iterable

try:  # pragma: no cover - 설치 여부에 따른 분기
    import olefile  # type: ignore
    _HAS_OLEFILE = True
except ImportError:  # pragma: no cover
    _HAS_OLEFILE = False


def ensure_olefile() -> None:
    """olefile 미설치 시 명시적 ImportError.

    스캐너는 이를 ``parser_missing`` 으로 집계한다 — "검사했는데 깨끗함"과
    구분되어야 한다.
    """
    if not _HAS_OLEFILE:
        raise ImportError(
            "OLE 기반 구형 오피스 문서(.doc/.xls/.ppt/.msg)는 'olefile' 패키지가 "
            "필요합니다.\n  pip install ko-pii[file]"
        )


def open_ole(path: str) -> Any:
    """OLE 컨테이너 열기. 실패는 손상으로 본다."""
    ensure_olefile()
    try:
        return olefile.OleFileIO(path)
    except Exception as exc:  # olefile 은 다양한 예외를 던진다
        raise ValueError(f"OLE 컨테이너를 열 수 없습니다: {type(exc).__name__}") from exc


def find_stream(ole: Any, candidates: Iterable[str]) -> str | None:
    """후보 이름 중 실제 존재하는 첫 스트림 경로.

    구형 오피스는 같은 역할의 스트림 이름이 버전마다 다르다
    (예: BIFF8 ``Workbook`` / BIFF5 ``Book``).
    """
    for name in candidates:
        if ole.exists(name):
            return name
    return None


def read_stream(ole: Any, name: str) -> bytes:
    stream = ole.openstream(name)
    try:
        data: bytes = stream.read()
    finally:
        stream.close()
    return data


def entries_with_prefix(ole: Any, prefix: str) -> list[str]:
    """루트 바로 아래에서 이름이 ``prefix`` 로 시작하는 스트림들.

    ``.msg`` 의 ``__substg1.0_XXXXXXXX`` 같은 규칙적 이름을 훑는 데 쓴다.
    """
    out = []
    for parts in ole.listdir(streams=True, storages=False):
        if len(parts) == 1 and parts[0].startswith(prefix):
            out.append(parts[0])
    return sorted(out)
