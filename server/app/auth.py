"""인증 — 등록키 + HMAC 서명 + 재전송 방지.

서명은 위조 제출을 *완전히* 막지 못한다. 등록키를 가진 PC 자체가 변조되면
"깨끗함"을 올릴 수 있기 때문이다. 서명이 막는 것은 **등록키를 못 얻은 쪽이
남의 자산 이름으로 결과를 올리는 것** 이다. 위조 대응은 대시보드에서
파일 수·소요시간 이상치를 감시하는 운영 절차로 보완한다.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field

#: 타임스탬프 허용 오차. 시계 오차를 감안하되 재전송 창은 좁게.
MAX_CLOCK_SKEW_S = 600
#: nonce 기억 기간. 허용 오차보다 넉넉해야 창 경계에서 재전송이 통과하지 않는다.
NONCE_TTL_S = MAX_CLOCK_SKEW_S * 2


class AuthError(Exception):
    """인증 실패. 사유는 로그로만 남기고 클라이언트에는 일반화해 응답한다."""


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def new_enroll_key() -> str:
    return secrets.token_urlsafe(32)


def expected_signature(body: bytes, key: str, timestamp: str, nonce: str) -> str:
    digest = hashlib.sha256(body).hexdigest()
    message = f"{timestamp}{nonce}{digest}".encode("utf-8")
    return hmac.new(key.encode("utf-8"), message, hashlib.sha256).hexdigest()


@dataclass
class NonceCache:
    """사용된 nonce 를 TTL 동안 기억. 단일 인스턴스 전제의 메모리 캐시.

    다중 인스턴스로 확장할 때는 Redis 등 공유 저장소로 바꾼다. 그전까지는
    인스턴스 1대 + 앞단 로드밸런서 없이 운영하는 것을 전제로 한다.
    """

    ttl_s: int = NONCE_TTL_S
    _seen: dict[str, float] = field(default_factory=dict)

    def check_and_add(self, nonce: str, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        self._prune(now)
        if nonce in self._seen:
            return False
        self._seen[nonce] = now
        return True

    def _prune(self, now: float) -> None:
        cutoff = now - self.ttl_s
        stale = [n for n, t in self._seen.items() if t < cutoff]
        for n in stale:
            del self._seen[n]


def parse_timestamp(value: str) -> float:
    """``2026-09-01T11:48:33Z`` → epoch 초."""
    from datetime import datetime, timezone

    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as exc:
        raise AuthError("malformed timestamp") from exc
    return dt.timestamp()


def verify(
    *,
    body: bytes,
    enroll_key: str,
    timestamp: str,
    nonce: str,
    signature: str,
    nonces: NonceCache,
    now: float | None = None,
) -> None:
    """검증 실패 시 :class:`AuthError`."""
    now = now if now is not None else time.time()
    if not timestamp or not nonce or not signature:
        raise AuthError("missing signature headers")

    sent_at = parse_timestamp(timestamp)
    if abs(now - sent_at) > MAX_CLOCK_SKEW_S:
        raise AuthError("timestamp outside allowed window")

    expected = expected_signature(body, enroll_key, timestamp, nonce)
    # 상수 시간 비교 — 서명 바이트를 하나씩 맞춰 보는 공격을 막는다.
    if not hmac.compare_digest(expected, signature):
        raise AuthError("signature mismatch")

    if not nonces.check_and_add(nonce, now):
        raise AuthError("nonce replayed")
