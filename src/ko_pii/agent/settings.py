"""에이전트 설정 — 서버 URL·부트스트랩 키·정책 오버라이드.

실행파일에 상수로 박지 않는다. 배포 채널마다 서버 주소가 다를 수 있고,
무엇보다 키를 바이너리에 넣으면 회수할 방법이 없다. 우선순위는

1. 명령행 인자
2. 환경변수 (``KPII_SERVER_URL``, ``KPII_BOOTSTRAP_KEY``)
3. 실행파일과 같은 디렉토리의 ``agent.json``
4. OS 표준 설정 경로

뒤로 갈수록 낮은 우선순위다.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, replace
from typing import Any

APP_NAME = "ko-pii"
CONFIG_FILENAME = "agent.json"


def system_config_dir() -> str:
    if sys.platform == "win32":  # pragma: no cover - 플랫폼 분기
        base = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        return os.path.join(base, APP_NAME)
    if sys.platform == "darwin":  # pragma: no cover - 플랫폼 분기
        return f"/Library/Application Support/{APP_NAME}"
    return os.path.join(
        os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), APP_NAME
    )


def user_state_dir() -> str:
    """스캔 상태·리포트·spool 을 두는 곳. 사용자 프로파일 하위."""
    if sys.platform == "win32":  # pragma: no cover - 플랫폼 분기
        base = os.environ.get("LOCALAPPDATA", os.path.expanduser(r"~\AppData\Local"))
        return os.path.join(base, APP_NAME)
    if sys.platform == "darwin":  # pragma: no cover - 플랫폼 분기
        return os.path.expanduser(f"~/Library/Application Support/{APP_NAME}")
    return os.path.join(
        os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")), APP_NAME
    )


@dataclass(frozen=True)
class AgentSettings:
    server_url: str | None = None
    bootstrap_key: str | None = None
    asset_id: str | None = None
    #: 서버에 결과를 올릴지. ``--self-check`` 는 이 값을 False 로 만든다.
    submit: bool = True
    state_dir: str = ""
    verify_tls: bool = True
    timeout_s: float = 30.0
    policy_overrides: dict[str, Any] | None = None

    def resolved_state_dir(self) -> str:
        return self.state_dir or user_state_dir()

    def merged(self, **overrides: Any) -> "AgentSettings":
        clean = {k: v for k, v in overrides.items() if v is not None}
        return replace(self, **clean)


def _load_file(path: str) -> dict[str, Any]:
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _executable_dir() -> str:
    # PyInstaller 로 묶이면 sys.executable 이 실행파일 자신을 가리킨다.
    if getattr(sys, "frozen", False):  # pragma: no cover - 번들 환경
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(sys.argv[0] or "."))


def load(**cli_overrides: Any) -> AgentSettings:
    """우선순위대로 병합한 설정."""
    data: dict[str, Any] = {}
    data.update(_load_file(os.path.join(system_config_dir(), CONFIG_FILENAME)))
    data.update(_load_file(os.path.join(_executable_dir(), CONFIG_FILENAME)))

    env_url = os.environ.get("KPII_SERVER_URL")
    env_key = os.environ.get("KPII_BOOTSTRAP_KEY")
    if env_url:
        data["server_url"] = env_url
    if env_key:
        data["bootstrap_key"] = env_key

    known = set(AgentSettings.__dataclass_fields__)
    filtered = {k: v for k, v in data.items() if k in known}
    settings = AgentSettings(**filtered)
    return settings.merged(**cli_overrides)
