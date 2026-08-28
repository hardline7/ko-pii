"""등록키 보관 — 봉인(sealed) 저장.

왜 해시로는 안 되는가
---------------------
제출 서명은 ``HMAC-SHA256(enroll_key, …)`` 이다. HMAC 검증에는 **원본 키가
필요**하므로, 서버가 해시만 갖고 있으면 검증 자체가 불가능하다. 그렇다고
평문으로 두면 DB 가 유출됐을 때 전 자산을 사칭할 수 있다.

그래서 마스터 키로 AES-GCM 봉인해 저장한다. DB 만 유출돼서는 키를 못 쓰고,
마스터 키는 환경변수/시크릿 저장소에 둔다. 마스터 키가 없으면 서버는
**기동을 거부한다** — 조용히 평문으로 떨어지는 것이 가장 나쁜 실패다.

해시는 그대로 유지한다. 키 회전 여부를 원본 없이 확인할 수 있어야 하고,
봉인 해제 없이 자산을 조회하는 경로가 필요하기 때문.
"""
from __future__ import annotations

import base64
import hashlib
import os
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.models import Asset
from app.settings import server_settings


def _aead(master_key: str) -> "AESGCM":
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    # 마스터 키 문자열을 32바이트로 유도. 운영에서는 KMS 가 준 키를 그대로
    # 쓰는 편이 낫지만, 문자열 시크릿만 주입 가능한 환경도 지원한다.
    key = hashlib.sha256(master_key.encode("utf-8")).digest()
    return AESGCM(key)


def seal(plaintext: str) -> str:
    """등록키를 봉인. ``base64(nonce || ciphertext)``."""
    aead = _aead(server_settings().master_key)
    nonce = os.urandom(12)
    blob = nonce + aead.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(blob).decode("ascii")


def unseal(sealed: str) -> str | None:
    """봉인 해제. 마스터 키가 바뀌었거나 손상되면 None."""
    try:
        blob = base64.b64decode(sealed)
        aead = _aead(server_settings().master_key)
        plain: bytes = aead.decrypt(blob[:12], blob[12:], None)
        return plain.decode("utf-8")
    except Exception:
        return None


def fetch_key(session: Session, asset_id: str) -> str | None:
    """자산의 등록키 원본. 서명 검증 시점에만 잠깐 꺼낸다."""
    asset = session.get(Asset, asset_id)
    if asset is None or not asset.enroll_key_sealed:
        return None
    return unseal(asset.enroll_key_sealed)
