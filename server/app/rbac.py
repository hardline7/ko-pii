"""역할 기반 접근 제어.

검출 결과는 "어느 직원 PC 에 무엇이 있다"는 정보다. 전사 범위로 아무나
열람하면 점검 시스템이 새로운 위험원이 된다. 그래서 역할마다 *보이는 자산
범위* 와 *경로 노출 수준* 을 다르게 둔다.

파일럿 단계에서는 헤더 기반 토큰으로 시작하고, 운영에서는 사내 SSO 로
교체한다. 인증 방식이 바뀌어도 :func:`current_principal` 만 갈아 끼우면
되도록 나머지 코드는 :class:`Principal` 에만 의존한다.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum

from fastapi import Cookie, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Asset, Department


class Role(str, Enum):
    #: 본인 자산만. 전체 경로를 본다 — 자기 PC 이므로.
    OWNER = "owner"
    #: 소속 부서 자산. 경로는 정규화본만.
    MANAGER = "manager"
    #: 전사. 전체 경로를 보되 조회가 감사로그에 남는다.
    PRIVACY_OFFICER = "privacy_officer"
    #: 전사 통계·증적만. 경로 비노출.
    AUDITOR = "auditor"


@dataclass(frozen=True)
class Principal:
    account: str
    role: Role
    department_id: int | None = None


def _parse_token(token: str) -> Principal | None:
    """파일럿용 토큰 형식 ``role:account``.

    운영 전환 시 이 함수만 SSO 검증으로 교체한다.
    """
    if ":" not in token:
        return None
    role_name, _, account = token.partition(":")
    try:
        role = Role(role_name)
    except ValueError:
        return None
    return Principal(account=account or "unknown", role=role)


def _from_cookie(cookie: str) -> Principal | None:
    from app.session import verify

    data = verify(cookie)
    if data is None:
        return None
    try:
        role = Role(data.role)
    except ValueError:
        return None
    return Principal(account=data.account, role=role)


def current_principal(
    x_kpii_token: str = Header(default=""),
    kpii_session: str = Cookie(default=""),
    session: Session = Depends(get_session),
) -> Principal:
    """헤더 토큰 또는 서명된 세션 쿠키에서 principal 을 얻는다.

    API 클라이언트는 헤더를, 브라우저 대시보드는 쿠키를 쓴다. 쿠키는 서명을
    검증하므로 값을 손으로 고쳐 권한을 올릴 수 없다.
    """
    principal = _parse_token(x_kpii_token) if x_kpii_token else None
    if principal is None and kpii_session:
        principal = _from_cookie(kpii_session)
    if principal is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "missing or invalid credentials"
        )
    if principal.role is Role.MANAGER:
        department = session.scalars(
            select(Department).where(
                Department.manager_account == principal.account
            )
        ).first()
        if department is not None:
            principal = Principal(
                account=principal.account, role=principal.role,
                department_id=department.id,
            )
    return principal


def visible_asset_ids(session: Session, principal: Principal) -> set[str] | None:
    """principal 이 볼 수 있는 자산 id 집합. ``None`` 이면 제한 없음."""
    if principal.role in (Role.PRIVACY_OFFICER, Role.AUDITOR):
        return None
    if principal.role is Role.MANAGER:
        if principal.department_id is None:
            return set()
        return set(
            session.scalars(
                select(Asset.id).where(
                    Asset.department_id == principal.department_id
                )
            )
        )
    # OWNER — 본인 계정이 소유자로 등록된 자산만
    return set(
        session.scalars(
            select(Asset.id).where(Asset.owner_account == principal.account)
        )
    )


def dev_token(role: Role, account: str) -> str:  # pragma: no cover - 개발 편의
    return f"{role.value}:{account}"


def is_dev_auth_enabled() -> bool:
    """운영에서 파일럿 토큰이 살아 있으면 안 된다."""
    return os.environ.get("KPII_DEV_AUTH", "1") == "1"
