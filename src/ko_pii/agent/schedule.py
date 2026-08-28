"""반기 점검 스케줄 등록 — Windows Task Scheduler / macOS launchd.

반기 1회이므로 매일 도는 상주 프로세스를 두지 않는다. 점검 창(window) 안에
한 번 실행되도록 등록하고, 놓치면 다음 로그온 때 따라잡게 한다.
"""
from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass

TASK_NAME = "ko-pii-scan"
LAUNCHD_LABEL = "com.ko-pii.scan"


@dataclass(frozen=True)
class ScheduleResult:
    ok: bool
    backend: str
    detail: str = ""


def _executable() -> str:
    if getattr(sys, "frozen", False):  # pragma: no cover - 번들 환경
        return sys.executable
    return f"{sys.executable} -m ko_pii.agent.cli"


def register(*, months: tuple[int, ...] = (3, 9), day: int = 1,
             hour: int = 12) -> ScheduleResult:
    """반기 점검 실행을 등록. 기본은 3월·9월 1일 정오."""
    if sys.platform == "win32":  # pragma: no cover - 플랫폼 분기
        return _register_windows(months, day, hour)
    if sys.platform == "darwin":  # pragma: no cover - 플랫폼 분기
        return _register_launchd(months, day, hour)
    return ScheduleResult(
        ok=False, backend="unsupported",
        detail=f"{sys.platform} 는 스케줄 등록을 지원하지 않습니다",
    )


def unregister() -> ScheduleResult:
    if sys.platform == "win32":  # pragma: no cover - 플랫폼 분기
        return _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], "schtasks")
    if sys.platform == "darwin":  # pragma: no cover - 플랫폼 분기
        plist = _launchd_plist_path()
        result = _run(["launchctl", "unload", plist], "launchd")
        if os.path.exists(plist):
            os.remove(plist)
        return result
    return ScheduleResult(ok=False, backend="unsupported")


def _run(cmd: list[str], backend: str) -> ScheduleResult:  # pragma: no cover - 플랫폼
    try:
        subprocess.run(cmd, check=True, capture_output=True, timeout=30)
        return ScheduleResult(ok=True, backend=backend)
    except subprocess.CalledProcessError as exc:
        return ScheduleResult(
            ok=False, backend=backend,
            detail=exc.stderr.decode("utf-8", "replace")[:200],
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return ScheduleResult(ok=False, backend=backend, detail=type(exc).__name__)


def _register_windows(
    months: tuple[int, ...], day: int, hour: int
) -> ScheduleResult:  # pragma: no cover - 플랫폼 분기
    month_names = {1: "JAN", 2: "FEB", 3: "MAR", 4: "APR", 5: "MAY", 6: "JUN",
                   7: "JUL", 8: "AUG", 9: "SEP", 10: "OCT", 11: "NOV", 12: "DEC"}
    months_arg = ",".join(month_names[m] for m in months)
    return _run(
        ["schtasks", "/Create", "/F", "/TN", TASK_NAME,
         "/SC", "MONTHLY", "/M", months_arg, "/D", str(day),
         "/ST", f"{hour:02d}:00", "/TR", _executable()],
        "schtasks",
    )


def _launchd_plist_path() -> str:  # pragma: no cover - 플랫폼 분기
    return os.path.expanduser(f"~/Library/LaunchAgents/{LAUNCHD_LABEL}.plist")


def _register_launchd(
    months: tuple[int, ...], day: int, hour: int
) -> ScheduleResult:  # pragma: no cover - 플랫폼 분기
    entries = "".join(
        "<dict>"
        f"<key>Month</key><integer>{m}</integer>"
        f"<key>Day</key><integer>{day}</integer>"
        f"<key>Hour</key><integer>{hour}</integer>"
        "<key>Minute</key><integer>0</integer>"
        "</dict>"
        for m in months
    )
    plist = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
        '<plist version="1.0"><dict>'
        f"<key>Label</key><string>{LAUNCHD_LABEL}</string>"
        "<key>ProgramArguments</key><array>"
        + "".join(f"<string>{part}</string>" for part in _executable().split())
        + "</array>"
        f"<key>StartCalendarInterval</key><array>{entries}</array>"
        # 점검 창을 놓쳤으면 다음 로그온 때 따라잡는다.
        "<key>RunAtLoad</key><false/>"
        "</dict></plist>"
    )
    path = _launchd_plist_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(plist)
    return _run(["launchctl", "load", path], "launchd")
