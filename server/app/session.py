"""대시보드 세션 쿠키 — 서명된 값으로 역할을 나른다.

수집 API 는 헤더 토큰을 쓰지만 브라우저는 그 헤더를 보내지 않는다. 그렇다고
쿠키에 ``privacy_officer:hong`` 을 그냥 담으면 누구나 손으로 고쳐 전사 열람
권한을 갖는다. 그래서 마스터 키로 HMAC 서명하고, 서명이 맞을 때만 신뢰한다.

새 의존성 없이 표준 라이브러리만 쓴다(에이전트 전송 서명과 같은 방식).
운영 전환 시에는 이 모듈째로 사내 SSO 세션으로 교체한다.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

from app.settings import server_settings

COOKIE_NAME = "kpii_session"
#: 세션 수명. 심사 자료를 열어둔 채 자리를 비우는 상황을 감안해 짧게 둔다.
MAX_AGE_S = 8 * 3600


@dataclass(frozen=True)
class SessionData:
    account: str
    role: str
    issued_at: int


def _key() -> bytes:
    # 세션 서명 키는 등록키 봉인 키와 용도를 분리한다. 한쪽이 유출돼도
    # 다른 쪽이 그대로 쓰이지 않도록 도메인 구분자를 섞는다.
    return hashlib.sha256(
        b"kpii-session|" + server_settings().master_key.encode("utf-8")
    ).digest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def issue(account: str, role: str) -> str:
    payload = json.dumps(
        {"account": account, "role": role, "iat": int(time.time())},
        separators=(",", ":"),
    ).encode("utf-8")
    signature = hmac.new(_key(), payload, hashlib.sha256).digest()
    return f"{_b64(payload)}.{_b64(signature)}"


def verify(cookie: str, *, now: float | None = None) -> SessionData | None:
    """서명과 수명을 확인. 하나라도 어긋나면 None."""
    now = now if now is not None else time.time()
    if not cookie or "." not in cookie:
        return None
    encoded, _, signature = cookie.partition(".")
    try:
        payload = _unb64(encoded)
        given = _unb64(signature)
    except (ValueError, TypeError):
        return None

    expected = hmac.new(_key(), payload, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, given):
        return None

    try:
        data = json.loads(payload)
        issued_at = int(data["iat"])
        account = str(data["account"])
        role = str(data["role"])
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return None

    # 만료뿐 아니라 미래 발급도 거절한다 — 시계를 앞당겨 수명을 늘리는 걸 막는다.
    if now - issued_at > MAX_AGE_S or issued_at - now > 60:
        return None
    return SessionData(account=account, role=role, issued_at=issued_at)
