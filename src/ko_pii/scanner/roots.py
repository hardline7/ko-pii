"""OS별 기본 스캔 루트 결정.

Windows 는 *고정 드라이브만* 열거한다 — 네트워크 드라이브와 이동식 매체를
기본에 넣으면 스캔이 서버 파일까지 끌어당겨 소요시간이 폭증하고, 남의 PC
자료를 읽는 문제도 생긴다. macOS 는 사용자 홈을 기본으로 하고 ``/Volumes``
는 정책으로만 켠다.
"""
from __future__ import annotations

import os
import string
import sys

# GetDriveType 반환값 (winbase.h)
_DRIVE_FIXED = 3
_DRIVE_REMOTE = 4


def _windows_fixed_drives() -> list[str]:
    try:
        import ctypes
    except ImportError:  # pragma: no cover - ctypes 는 CPython 표준
        return ["C:\\"]
    kernel32 = getattr(ctypes, "windll", None)
    if kernel32 is None:  # pragma: no cover - 비 Windows
        return ["C:\\"]
    out: list[str] = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if not os.path.exists(root):
            continue
        try:
            kind = kernel32.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
        except Exception:  # pragma: no cover - 방어적
            continue
        if kind == _DRIVE_FIXED:
            out.append(root)
    return out or ["C:\\"]


def default_roots(*, follow_network_drives: bool = False) -> tuple[str, ...]:
    """현재 OS 의 기본 스캔 루트."""
    home = os.path.expanduser("~")
    if sys.platform == "win32":  # pragma: no cover - 플랫폼 분기
        roots = _windows_fixed_drives()
        if follow_network_drives:
            roots.extend(_windows_network_drives())
        return tuple(roots)
    if sys.platform == "darwin":  # pragma: no cover - 플랫폼 분기
        shared = "/Users/Shared"
        roots = [home]
        if os.path.isdir(shared):
            roots.append(shared)
        return tuple(roots)
    return (home,)


def _windows_network_drives() -> list[str]:  # pragma: no cover - 플랫폼 분기
    try:
        import ctypes
    except ImportError:
        return []
    kernel32 = getattr(ctypes, "windll", None)
    if kernel32 is None:
        return []
    out: list[str] = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if not os.path.exists(root):
            continue
        try:
            if kernel32.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) == _DRIVE_REMOTE:
                out.append(root)
        except Exception:
            continue
    return out
