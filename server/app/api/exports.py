"""증적 다운로드 API.

증적 문서에는 전사 자산 목록과 파일 경로가 들어간다. 그래서 다운로드 권한을
조회보다 좁게 둔다 — `auditor` 는 통계는 봐도 경로가 담긴 문서는 받지 못한다.
모든 다운로드는 감사로그에 남는다.
"""
from __future__ import annotations

import urllib.parse
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.db import get_session
from app.exports import (
    build_action_ledger_xlsx,
    build_pending_xlsx,
    build_result_report_xlsx,
    build_summary_pdf,
)
from app.models import AuditLog
from app.rbac import Principal, Role, current_principal, visible_asset_ids
from app.reporting import (
    action_ledger,
    build_cycle_summary,
    by_department,
    compare_cycles,
    current_cycle,
    unreadable_rows,
)

router = APIRouter(prefix="/api/v1/exports", tags=["exports"])

_XLSX_MEDIA = (
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
)

#: 경로가 담긴 증적을 받을 수 있는 역할.
_EXPORT_ROLES = (Role.PRIVACY_OFFICER, Role.MANAGER)


def _require_export_role(principal: Principal) -> None:
    if principal.role not in _EXPORT_ROLES:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "증적 문서에는 파일 경로가 포함되어 이 역할로는 내려받을 수 없습니다",
        )


def _audit(session: Session, request: Request, principal: Principal,
           target: str) -> None:
    session.add(AuditLog(
        actor=principal.account, verb="export.download", target=target,
        source_ip=request.client.host if request.client else "",
    ))
    session.commit()


def _attachment(content: bytes, filename: str, media_type: str) -> Response:
    """한글 파일명은 RFC 5987 로 인코딩해야 브라우저가 깨뜨리지 않는다."""
    quoted = urllib.parse.quote(filename)
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition":
                f"attachment; filename=\"{quoted}\"; filename*=UTF-8''{quoted}",
            "Cache-Control": "no-store",
        },
    )


def _stamp() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y%m%d")


@router.get("/report.xlsx")
def result_report(
    request: Request,
    cycle: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> Response:
    """점검 결과 보고서 — 전사/부서별/자산별/열람실패 4개 시트."""
    _require_export_role(principal)
    target = cycle or current_cycle()
    allowed = visible_asset_ids(session, principal)
    summary = build_cycle_summary(session, target, allowed_asset_ids=allowed)
    content = build_result_report_xlsx(
        summary,
        by_department(summary),
        unreadable_rows(session, target, allowed_asset_ids=allowed),
    )
    _audit(session, request, principal, f"report.xlsx:{target}")
    return _attachment(
        content, f"개인정보_점검결과보고서_{target}_{_stamp()}.xlsx", _XLSX_MEDIA
    )


@router.get("/actions.xlsx")
def action_ledger_xlsx(
    request: Request,
    cycle: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> Response:
    """조치 이행대장."""
    _require_export_role(principal)
    target = cycle or current_cycle()
    allowed = visible_asset_ids(session, principal)
    content = build_action_ledger_xlsx(
        target, action_ledger(session, allowed_asset_ids=allowed)
    )
    _audit(session, request, principal, f"actions.xlsx:{target}")
    return _attachment(
        content, f"개인정보_조치이행대장_{target}_{_stamp()}.xlsx", _XLSX_MEDIA
    )


@router.get("/pending.xlsx")
def pending_xlsx(
    request: Request,
    cycle: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> Response:
    """미실행 자산 목록 — 사유 기입란 포함."""
    _require_export_role(principal)
    target = cycle or current_cycle()
    allowed = visible_asset_ids(session, principal)
    summary = build_cycle_summary(session, target, allowed_asset_ids=allowed)
    content = build_pending_xlsx(summary)
    _audit(session, request, principal, f"pending.xlsx:{target}")
    return _attachment(
        content, f"개인정보_미실행자산_{target}_{_stamp()}.xlsx", _XLSX_MEDIA
    )


@router.get("/summary.pdf")
def summary_pdf(
    request: Request,
    cycle: str | None = None,
    organization: str = "",
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> Response:
    """결재·제출용 요약 PDF. 경로가 없어 auditor 도 받을 수 있다."""
    if principal.role is Role.OWNER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
    target = cycle or current_cycle()
    allowed = visible_asset_ids(session, principal)
    summary = build_cycle_summary(session, target, allowed_asset_ids=allowed)
    content = build_summary_pdf(
        summary,
        by_department(summary),
        compare_cycles(session, target, allowed_asset_ids=allowed),
        organization=organization,
    )
    _audit(session, request, principal, f"summary.pdf:{target}")
    return _attachment(
        content, f"개인정보_점검결과요약_{target}_{_stamp()}.pdf", "application/pdf"
    )
