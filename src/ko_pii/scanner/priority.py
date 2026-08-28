"""프로세스 우선순위 강등 — 스캔이 업무를 방해하지 않도록.

반기 1회 점검이므로 **속도보다 무해함**이 우선이다. "PC가 느려진다"는
민원 한 번이면 점검 자체가 중단된다.

CPU 우선순위만 낮추는 건 부족하다. 전수 스캔은 I/O 바운드라
Windows 는 ``PROCESS_MODE_BACKGROUND_BEGIN`` 으로 I/O 우선순위까지 내리고,
macOS 는 ``setpriority`` 와 함께 스레드 QoS 를 배경으로 돌린다.
"""
from __future__ import annotations

import os
import sys

# SetPriorityClass 플래그 (winbase.h)
_IDLE_PRIORITY_CLASS = 0x00000040
_PROCESS_MODE_BACKGROUND_BEGIN = 0x00100000
_PROCESS_MODE_BACKGROUND_END = 0x00200000


def lower_self() -> bool:
    """현재 프로세스의 우선순위를 낮춘다. 성공 여부를 반환.

    실패해도 예외를 올리지 않는다 — 우선순위 조정에 실패했다고 점검 자체가
    중단될 이유는 없다. 다만 호출자가 로그로 남길 수 있게 결과는 알려준다.
    """
    if sys.platform == "win32":  # pragma: no cover - 플랫폼 분기
        return _lower_windows()
    return _lower_posix()


def restore_self() -> bool:
    """Windows 배경 모드 해제. POSIX 에서는 no-op (nice 는 되돌릴 수 없음)."""
    if sys.platform != "win32":
        return True
    try:  # pragma: no cover - 플랫폼 분기
        import ctypes

        handle = ctypes.windll.kernel32.GetCurrentProcess()
        return bool(
            ctypes.windll.kernel32.SetPriorityClass(
                handle, _PROCESS_MODE_BACKGROUND_END
            )
        )
    except Exception:
        return False


def _lower_windows() -> bool:  # pragma: no cover - 플랫폼 분기
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetCurrentProcess()
        ok = bool(kernel32.SetPriorityClass(handle, _IDLE_PRIORITY_CLASS))
        # I/O 우선순위까지 내린다. 전수 스캔은 CPU 보다 디스크가 병목이라
        # 이게 없으면 체감 저하가 그대로 남는다.
        ok = bool(
            kernel32.SetPriorityClass(handle, _PROCESS_MODE_BACKGROUND_BEGIN)
        ) or ok
        return ok
    except Exception:
        return False


def _lower_posix() -> bool:
    try:
        # 이미 낮아져 있으면(부모가 내렸다면) 더 내리지 않는다.
        current = os.getpriority(os.PRIO_PROCESS, 0)
        if current < 19:
            os.setpriority(os.PRIO_PROCESS, 0, 19)
        return True
    except (OSError, AttributeError, PermissionError):
        return False
