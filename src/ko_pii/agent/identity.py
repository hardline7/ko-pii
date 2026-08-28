"""자산 식별 — 이 결과가 어느 PC 의 것인지.

수집 항목은 자산 식별에 필요한 최소한으로 제한한다. 사용자 계정명은 자산
매핑에 필요해 포함하지만, 그 자체가 개인정보이므로 서버에서 열람 권한을
제한한다 (:mod:`ko_pii.scanner.payload` 의 경로 정규화와 같은 맥락).
"""
from __future__ import annotations

import getpass
import platform
import socket
import uuid
from typing import Any


def _hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"


def _ip_addresses() -> list[str]:
    """이 호스트의 IPv4 주소들. 루프백은 제외한다."""
    out: list[str] = []
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            # sockaddr 는 (host, port) 튜플 — AF_INET 이므로 host 는 str.
            addr = info[4][0]
            if not isinstance(addr, str):
                continue
            if not addr.startswith("127.") and addr not in out:
                out.append(addr)
    except (OSError, IndexError):
        pass
    if not out:
        # getaddrinfo 가 루프백만 주는 환경(컨테이너 등) 대비 — 외부로 나가는
        # 소켓의 로컬 주소를 본다. 실제 연결은 만들지 않는다(UDP).
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.2)
                s.connect(("192.0.2.1", 9))  # TEST-NET-1, 실제 트래픽 없음
                local = s.getsockname()[0]
                if isinstance(local, str):
                    out.append(local)
        except OSError:
            pass
    return out


def _mac_address() -> str | None:
    node = uuid.getnode()
    # getnode() 는 MAC 을 못 구하면 임의값을 만들고 8번째 비트를 세운다.
    if (node >> 40) % 2:
        return None
    return ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in range(40, -8, -8))


def _account() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def collect(agent_version: str) -> dict[str, Any]:
    """페이로드의 ``asset`` 블록."""
    return {
        "hostname": _hostname(),
        "os": f"{platform.system()} {platform.release()}",
        "os_detail": platform.platform(),
        "ip": _ip_addresses(),
        "mac": _mac_address(),
        "account": _account(),
        "agent_version": agent_version,
    }
