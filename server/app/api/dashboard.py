"""대시보드 화면 — 서버 렌더 (Jinja2).

빌드 도구 없이 서버가 HTML 을 그린다. 사내 업무망에 두는 내부 도구라
프런트엔드 파이프라인을 얹을 이유가 없고, 심사 때 화면을 그대로 캡처해
증적으로 쓰기도 쉽다.

권한은 API 와 같은 :func:`app.rbac.current_principal` 을 쓴다. 화면이라고
느슨해지면 안 되기 때문이다 — 경로 노출 수준도 API 와 동일한 함수를 탄다.
"""
from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import ldap_auth
from app import ldap_settings as ldap_settings_mod
from app import rbac
from app import session as session_mod
from app.db import get_session
from app.models import Action, AuditLog, Finding, Scan, Unreadable
from app.rbac import Principal, Role, current_principal, visible_asset_ids
from app.reporting import (
    VERDICT_ORDER,
    action_ledger,
    available_cycles,
    build_cycle_summary,
    by_department,
    compare_cycles,
    current_cycle,
    previous_cycle,
)
from app.settings import server_settings

logger = logging.getLogger(__name__)

router = APIRouter(tags=["dashboard"])

_TEMPLATE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "web",
)
templates = Jinja2Templates(directory=_TEMPLATE_DIR)

_ROLE_LABEL = {
    Role.PRIVACY_OFFICER: "개인정보보호 담당자",
    Role.MANAGER: "부서장",
    Role.AUDITOR: "감사",
    Role.OWNER: "본인 자산",
}
#: 경로가 담긴 증적을 내려받을 수 있는 역할 (exports API 와 동일 기준).
_EXPORT_ROLES = (Role.PRIVACY_OFFICER, Role.MANAGER)

_VERDICT_MEANING = {
    "CRITICAL": ("고유식별정보 5건 이상 또는 결합 50행 이상",
                 "개인정보파일로 판단 — 즉시 조치"),
    "HIGH": ("고유식별정보 1~4건 또는 결합 10행 이상",
             "보유 필요성 확인 후 파기 또는 암호화"),
    "MEDIUM": ("연락처 20건 이상 또는 계좌·카드 1건 이상", "검토 권장"),
    "LOW": ("소량 연락처 — 명함·본인 정보 등", "통계에만 반영"),
}


# ─────────────────────────────────────────────────────────────────
# 로그인
# ─────────────────────────────────────────────────────────────────
#: 어느 쪽이 틀렸는지 알려주지 않는다 — 계정 존재 여부를 흘리지 않기 위해서.
_LOGIN_FAILED = "계정 또는 비밀번호를 확인해 주세요."


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request, "login.html",
        {"error": None, "ldap": ldap_settings_mod.is_configured()},
    )


def _login_error(request: Request, message: str, code: int) -> HTMLResponse:
    return templates.TemplateResponse(
        request, "login.html",
        {"error": message, "ldap": ldap_settings_mod.is_configured()},
        status_code=code,
    )


def _authenticate(account: str, password: str, role: str):
    """(역할, 역할 근거). 실패하면 ``None``.

    LDAP 이 설정돼 있으면 **그쪽만** 쓴다. 파일럿 로그인으로 조용히 되돌아가면
    공유 비밀번호 하나로 전사 열람이 다시 열린다.
    """
    if ldap_settings_mod.is_configured():
        identity = ldap_auth.authenticate(account, password)
        if identity is None:
            return None
        return identity.role, identity.granted_by

    import secrets

    expected = server_settings().operator_password
    if not expected or not secrets.compare_digest(password, expected):
        return None
    if not rbac.is_dev_auth_enabled():
        return None
    try:
        # 파일럿에서만 폼이 역할을 정한다. 운영에서는 LDAP 그룹이 정한다.
        return Role(role), "pilot-form"
    except ValueError:
        return None


@router.post("/login")
def login_submit(
    request: Request,
    account: str = Form(...),
    password: str = Form(...),
    role: str = Form(default=Role.AUDITOR.value),
    db: Session = Depends(get_session),
) -> Any:
    if not account.strip():
        return _login_error(request, _LOGIN_FAILED,
                            status.HTTP_401_UNAUTHORIZED)
    try:
        resolved = _authenticate(account.strip(), password, role)
    except ldap_auth.LdapUnavailable:
        # 디렉터리 장애를 비밀번호 오류로 안내하면 담당자가 엉뚱한 곳을 본다.
        logger.exception("LDAP 조회 실패")
        return _login_error(
            request, "인증 서버에 연결하지 못했습니다. 관리자에게 문의하십시오.",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    if resolved is None:
        return _login_error(request, _LOGIN_FAILED,
                            status.HTTP_401_UNAUTHORIZED)
    parsed_role, granted_by = resolved

    db.add(AuditLog(
        actor=account, verb="dashboard.login",
        target=f"{parsed_role.value} ({granted_by})",
        source_ip=request.client.host if request.client else "",
    ))
    db.commit()

    response = RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        session_mod.COOKIE_NAME,
        session_mod.issue(account.strip(), parsed_role.value),
        max_age=session_mod.MAX_AGE_S,
        httponly=True,          # JS 로 훔쳐갈 수 없게
        samesite="lax",         # 외부 사이트발 요청에 실려가지 않게
        secure=request.url.scheme == "https",
    )
    return response


@router.post("/logout")
def logout() -> Any:
    response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(session_mod.COOKIE_NAME)
    return response


# ─────────────────────────────────────────────────────────────────
# 공통
# ─────────────────────────────────────────────────────────────────
def _base_context(
    request: Request, principal: Principal, db: Session, cycle: str | None
) -> dict[str, Any]:
    cycles = available_cycles(db)
    target = cycle or (cycles[0] if cycles else current_cycle())
    if target not in cycles:
        cycles = [target, *cycles]
    return {
        "principal": principal,
        "role_label": _ROLE_LABEL.get(principal.role, principal.role.value),
        "cycle": target,
        "cycles": cycles,
        "can_export": principal.role in _EXPORT_ROLES,
    }


@router.get("/", response_class=HTMLResponse)
def root() -> Any:
    return RedirectResponse("/dashboard", status_code=status.HTTP_302_FOUND)


@router.get("/dashboard", response_class=HTMLResponse)
def overview(
    request: Request,
    cycle: str | None = None,
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> HTMLResponse:
    ctx = _base_context(request, principal, db, cycle)
    allowed = visible_asset_ids(db, principal)
    summary = build_cycle_summary(db, ctx["cycle"], allowed_asset_ids=allowed)
    verdict_rows = [
        {
            "name": name,
            "count": summary.by_verdict.get(name, 0),
            "basis": _VERDICT_MEANING[name][0],
            "action": _VERDICT_MEANING[name][1],
        }
        for name in VERDICT_ORDER
    ]
    top = [a for a in summary.assets if a.submitted and a.actionable][:15]
    return templates.TemplateResponse(
        request, "overview.html",
        {**ctx, "page": "overview", "summary": summary,
         "verdict_rows": verdict_rows, "top_assets": top},
    )


@router.get("/dashboard/departments", response_class=HTMLResponse)
def departments(
    request: Request,
    cycle: str | None = None,
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> HTMLResponse:
    ctx = _base_context(request, principal, db, cycle)
    allowed = visible_asset_ids(db, principal)
    summary = build_cycle_summary(db, ctx["cycle"], allowed_asset_ids=allowed)
    return templates.TemplateResponse(
        request, "departments.html",
        {**ctx, "page": "dept", "departments": by_department(summary)},
    )


@router.get("/dashboard/assets", response_class=HTMLResponse)
def assets(
    request: Request,
    cycle: str | None = None,
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> HTMLResponse:
    ctx = _base_context(request, principal, db, cycle)
    allowed = visible_asset_ids(db, principal)
    summary = build_cycle_summary(db, ctx["cycle"], allowed_asset_ids=allowed)
    return templates.TemplateResponse(
        request, "assets.html", {**ctx, "page": "assets", "summary": summary},
    )


@router.get("/dashboard/pending", response_class=HTMLResponse)
def pending(
    request: Request,
    cycle: str | None = None,
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> HTMLResponse:
    ctx = _base_context(request, principal, db, cycle)
    allowed = visible_asset_ids(db, principal)
    summary = build_cycle_summary(db, ctx["cycle"], allowed_asset_ids=allowed)
    return templates.TemplateResponse(
        request, "pending.html", {**ctx, "page": "pending", "summary": summary},
    )


@router.get("/dashboard/assets/{asset_id}", response_class=HTMLResponse)
def asset_detail(
    asset_id: str,
    request: Request,
    cycle: str | None = None,
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> HTMLResponse:
    from app.api.query import _path_for

    ctx = _base_context(request, principal, db, cycle)
    allowed = visible_asset_ids(db, principal)
    if allowed is not None and asset_id not in allowed:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "이 자산을 볼 권한이 없습니다")

    summary = build_cycle_summary(db, ctx["cycle"], allowed_asset_ids=allowed)
    row = next((a for a in summary.assets if a.asset_id == asset_id), None)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "자산을 찾을 수 없습니다")

    findings: list[dict[str, Any]] = []
    unreadable: list[Unreadable] = []
    if row.scan_id:
        actions_by_finding = {
            action.finding_id: action
            for action in db.scalars(
                select(Action).join(Finding, Action.finding_id == Finding.id)
                .where(Finding.scan_id == row.scan_id)
            )
        }
        order = {name: i for i, name in enumerate(VERDICT_ORDER)}
        rows = sorted(
            db.scalars(select(Finding).where(Finding.scan_id == row.scan_id)),
            key=lambda f: (order.get(f.verdict, 9), -f.identifier_rows),
        )
        for finding in rows:
            action = actions_by_finding.get(finding.id)
            findings.append({
                "id": finding.id,
                "verdict": finding.verdict,
                "path": _path_for(principal, finding),
                "identifier_rows": finding.identifier_rows,
                "labels": sorted(
                    ((label.label, label.count) for label in finding.labels),
                    key=lambda kv: (-kv[1], kv[0]),
                ),
                "samples": (
                    finding.samples if principal.role is not Role.AUDITOR else []
                ),
                "action": None if action is None else {
                    "kind": action.kind,
                    "verified": action.verified_scan_id is not None,
                },
            })
        unreadable = list(
            db.scalars(select(Unreadable).where(Unreadable.scan_id == row.scan_id))
        )

    if principal.role is Role.PRIVACY_OFFICER and findings:
        db.add(AuditLog(
            actor=principal.account, verb="dashboard.asset_detail",
            target=asset_id,
            source_ip=request.client.host if request.client else "",
        ))
        db.commit()

    return templates.TemplateResponse(
        request, "asset_detail.html",
        {**ctx, "page": "assets", "asset": row, "findings": findings,
         "unreadable": unreadable,
         "can_act": principal.role in (Role.PRIVACY_OFFICER, Role.MANAGER)},
    )


@router.post("/dashboard/findings/{finding_id}/action")
def record_action_form(
    finding_id: int,
    request: Request,
    kind: str = Form(...),
    cycle: str = Form(""),
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> Any:
    if principal.role not in (Role.PRIVACY_OFFICER, Role.MANAGER):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "조치를 기록할 권한이 없습니다")
    if kind not in ("DELETE", "ENCRYPT", "MIGRATE", "EXCEPTION"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "알 수 없는 조치 유형")

    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "검출 항목을 찾을 수 없습니다")

    allowed = visible_asset_ids(db, principal)
    scan = db.get(Scan, finding.scan_id)
    if allowed is not None and (scan is None or scan.asset_id not in allowed):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "이 자산을 볼 권한이 없습니다")

    db.add(Action(finding_id=finding_id, kind=kind, actor=principal.account))
    db.commit()

    asset_id = scan.asset_id if scan is not None else ""
    return RedirectResponse(
        f"/dashboard/assets/{asset_id}?cycle={cycle}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/dashboard/actions", response_class=HTMLResponse)
def actions_page(
    request: Request,
    cycle: str | None = None,
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> HTMLResponse:
    ctx = _base_context(request, principal, db, cycle)
    allowed = visible_asset_ids(db, principal)
    rows = action_ledger(db, allowed_asset_ids=allowed)
    verified = sum(1 for a in rows if a.verified)
    return templates.TemplateResponse(
        request, "actions.html",
        {**ctx, "page": "actions", "actions": rows,
         "verified_count": verified, "unverified_count": len(rows) - verified},
    )


@router.get("/dashboard/trend", response_class=HTMLResponse)
def trend(
    request: Request,
    cycle: str | None = None,
    db: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> HTMLResponse:
    ctx = _base_context(request, principal, db, cycle)
    allowed = visible_asset_ids(db, principal)
    comparison = compare_cycles(db, ctx["cycle"], allowed_asset_ids=allowed)

    rows: list[dict[str, str]] = []
    if comparison.previous is not None:
        for verdict in ("CRITICAL", "HIGH", "MEDIUM"):
            delta = comparison.delta(verdict) or 0
            rows.append({
                "label": verdict,
                "before": f"{comparison.previous.by_verdict.get(verdict, 0):,}",
                "after": f"{comparison.current.by_verdict.get(verdict, 0):,}",
                "delta": f"{delta:+,}",
                # 위험 건수는 늘면 나쁘고, 실행률은 늘면 좋다 — 색을 반대로.
                "css": "delta-up" if delta > 0 else "delta-down" if delta else "",
            })
        exec_delta = comparison.execution_delta or 0.0
        rows.append({
            "label": "실행률",
            "before": f"{comparison.previous.execution_rate * 100:.1f}%",
            "after": f"{comparison.current.execution_rate * 100:.1f}%",
            "delta": f"{exec_delta * 100:+.1f}%p",
            "css": "delta-down" if exec_delta > 0 else "delta-up" if exec_delta else "",
        })

    return templates.TemplateResponse(
        request, "trend.html",
        {**ctx, "page": "trend", "comparison": comparison, "rows": rows,
         "previous_cycle": previous_cycle(ctx["cycle"])},
    )
