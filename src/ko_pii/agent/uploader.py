"""결과 전송 — HMAC 서명 + 재시도.

서버는 에이전트를 신뢰하지 않는다(변조된 PC 에서 실행되므로). 서명은 위조
제출을 *완전히* 막지는 못하지만, 등록키를 못 얻은 쪽이 남의 자산 이름으로
결과를 올리는 것은 막는다. 타임스탬프와 nonce 로 재전송 공격도 막는다.

전송에는 표준 라이브러리 ``urllib`` 만 쓴다 — 코어 의존성 0개 원칙을 지키고
에이전트 번들 크기를 줄이기 위해서.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

USER_AGENT = "ko-pii-scan"


@dataclass(frozen=True)
class UploadResult:
    ok: bool
    status: int = 0
    detail: str = ""


def sign(body: bytes, key: str, timestamp: str, nonce: str) -> str:
    """``HMAC-SHA256(key, timestamp || nonce || sha256(body))``.

    본문 해시를 서명해 큰 페이로드에서도 서명 비용이 일정하다.
    """
    digest = hashlib.sha256(body).hexdigest()
    message = f"{timestamp}{nonce}{digest}".encode("utf-8")
    return hmac.new(key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _headers(body: bytes, asset_id: str, key: str) -> dict[str, str]:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    return {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "X-KPII-Asset": asset_id,
        "X-KPII-Timestamp": timestamp,
        "X-KPII-Nonce": nonce,
        "X-KPII-Signature": sign(body, key, timestamp, nonce),
    }


def _context(verify_tls: bool) -> ssl.SSLContext:
    if not verify_tls:
        # 검증을 끄는 경로를 노출하지 않는 것이 원칙이지만, 사내 CA 배포 전
        # 파일럿을 위해 *명시적 설정* 으로만 열어 둔다. 기본값은 항상 검증.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def post_scan(
    payload: dict[str, Any],
    *,
    server_url: str,
    asset_id: str,
    enroll_key: str,
    verify_tls: bool = True,
    timeout_s: float = 30.0,
    retries: int = 3,
) -> UploadResult:
    """스캔 결과를 제출. 네트워크 오류는 지수 백오프로 재시도한다."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    url = server_url.rstrip("/") + "/api/v1/scans"
    last = UploadResult(ok=False, detail="not attempted")

    for attempt in range(retries):
        request = urllib.request.Request(
            url, data=body, headers=_headers(body, asset_id, enroll_key), method="POST"
        )
        try:
            with urllib.request.urlopen(
                request, timeout=timeout_s, context=_context(verify_tls)
            ) as response:
                return UploadResult(ok=True, status=response.status)
        except urllib.error.HTTPError as exc:
            # 4xx 는 재시도해도 같은 결과 — 즉시 포기하고 사유를 남긴다.
            last = UploadResult(ok=False, status=exc.code, detail=f"HTTP {exc.code}")
            if 400 <= exc.code < 500:
                return last
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last = UploadResult(ok=False, detail=type(exc).__name__)
        if attempt < retries - 1:
            time.sleep(2 ** attempt)
    return last


def enroll(
    *,
    server_url: str,
    bootstrap_key: str,
    asset: dict[str, Any],
    verify_tls: bool = True,
    timeout_s: float = 30.0,
) -> tuple[str, str] | None:
    """자산 등록 → ``(asset_id, enroll_key)``. 실패하면 None."""
    body = json.dumps({"asset": asset}, ensure_ascii=False).encode("utf-8")
    url = server_url.rstrip("/") + "/api/v1/assets/enroll"
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "X-KPII-Bootstrap": bootstrap_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(
            request, timeout=timeout_s, context=_context(verify_tls)
        ) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError, TimeoutError):
        return None
    asset_id = data.get("asset_id")
    enroll_key = data.get("enroll_key")
    if not asset_id or not enroll_key:
        return None
    return str(asset_id), str(enroll_key)
