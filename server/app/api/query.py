"""조회 API — 자산·검출·미실행·조치.

권한에 따라 **경로 노출 수준이 달라진다**. 경로에는 계정명이 들어 있어
그 자체가 개인정보이므로, 전사 범위로 전체 경로를 볼 수 있는 것은
개인정보보호 담당자뿐이고 그 조회는 감사로그에 남는다.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Action, Asset, AuditLog, Finding, Scan
from app.rbac import Principal, Role, current_principal, visible_asset_ids

router = APIRouter(prefix="/api/v1", tags=["query"])


def _cycle_now() -> str:
    now = datetime.now(timezone.utc)
    return f"{now.year}H{1 if now.month <= 6 else 2}"


def _path_for(principal: Principal, finding: Finding) -> str:
    """역할별 경로 노출 수준."""
    if principal.role is Role.AUDITOR:
        return ""
    if principal.role in (Role.OWNER, Role.PRIVACY_OFFICER):
        return finding.path
    return finding.path_norm or os.path.basename(finding.path)


@router.get("/assets")
def list_assets(
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> list[dict[str, Any]]:
    allowed = visible_asset_ids(session, principal)
    stmt = select(Asset)
    if allowed is not None:
        stmt = stmt.where(Asset.id.in_(allowed))
    out = []
    for asset in session.scalars(stmt):
        latest = session.scalars(
            select(Scan).where(Scan.asset_id == asset.id)
            .order_by(Scan.received_at.desc()).limit(1)
        ).first()
        out.append({
            "id": asset.id,
            "hostname": asset.hostname,
            "os": asset.os,
            "owner_account": asset.owner_account,
            "last_seen": asset.last_seen.isoformat(),
            "last_scan": None if latest is None else {
                "id": latest.id, "cycle": latest.cycle,
                "received_at": latest.received_at.isoformat(),
                "files_scanned": latest.files_scanned,
                "files_unreadable": latest.files_unreadable,
            },
        })
    return out


@router.get("/assets/pending")
def pending_assets(
    cycle: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> dict[str, Any]:
    """이번 회차 미실행 자산.

    인증심사에서 가장 먼저 묻는 항목이다. "점검했다"가 아니라 "전 자산 중
    몇 대가 실제로 실행했는가"를 답할 수 있어야 한다.
    """
    if principal.role not in (Role.PRIVACY_OFFICER, Role.MANAGER, Role.AUDITOR):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
    target = cycle or _cycle_now()
    allowed = visible_asset_ids(session, principal)

    submitted = set(
        session.scalars(select(Scan.asset_id).where(Scan.cycle == target))
    )
    stmt = select(Asset).where(Asset.active.is_(True))
    if allowed is not None:
        stmt = stmt.where(Asset.id.in_(allowed))
    assets = list(session.scalars(stmt))
    missing = [a for a in assets if a.id not in submitted]
    return {
        "cycle": target,
        "total_assets": len(assets),
        "submitted": len(assets) - len(missing),
        "execution_rate": round(
            (len(assets) - len(missing)) / len(assets), 4
        ) if assets else 0.0,
        "pending": [
            {"id": a.id, "hostname": a.hostname,
             "owner_account": a.owner_account,
             "last_seen": a.last_seen.isoformat()}
            for a in missing
        ],
    }


@router.get("/findings")
def list_findings(
    request: Request,
    cycle: str | None = None,
    verdict: str | None = None,
    asset_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> dict[str, Any]:
    allowed = visible_asset_ids(session, principal)
    stmt = select(Finding).join(Scan, Finding.scan_id == Scan.id)
    if allowed is not None:
        stmt = stmt.where(Scan.asset_id.in_(allowed))
    if cycle:
        stmt = stmt.where(Scan.cycle == cycle)
    if verdict:
        stmt = stmt.where(Finding.verdict == verdict)
    if asset_id:
        stmt = stmt.where(Scan.asset_id == asset_id)

    total = session.scalar(
        select(func.count()).select_from(stmt.subquery())
    ) or 0
    rows = list(session.scalars(stmt.order_by(Finding.id).offset(offset).limit(limit)))

    if principal.role is Role.PRIVACY_OFFICER and rows:
        # 전체 경로를 본 사실을 남긴다.
        session.add(AuditLog(
            actor=principal.account, verb="finding.list_full_paths",
            target=f"count={len(rows)}",
            source_ip=request.client.host if request.client else "",
        ))
        session.commit()

    return {
        "total": total,
        "items": [
            {
                "id": f.id,
                "scan_id": f.scan_id,
                "filename": f.filename,
                "path": _path_for(principal, f),
                "verdict": f.verdict,
                "combined_risk": f.combined_risk,
                "identifier_rows": f.identifier_rows,
                "labels": {label.label: label.count for label in f.labels},
                "samples": [
                    {"label": s.label, "masked": s.masked, "loc": s.loc}
                    for s in f.samples
                ] if principal.role is not Role.AUDITOR else [],
            }
            for f in rows
        ],
    }


@router.get("/stats/summary")
def summary(
    cycle: str | None = None,
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> dict[str, Any]:
    target = cycle or _cycle_now()
    allowed = visible_asset_ids(session, principal)
    stmt = (
        select(Finding.verdict, func.count(Finding.id))
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Scan.cycle == target)
        .group_by(Finding.verdict)
    )
    if allowed is not None:
        stmt = stmt.where(Scan.asset_id.in_(allowed))
    by_verdict = {verdict: count for verdict, count in session.execute(stmt)}

    unreadable_stmt = (
        select(func.coalesce(func.sum(Scan.files_unreadable), 0))
        .where(Scan.cycle == target)
    )
    if allowed is not None:
        unreadable_stmt = unreadable_stmt.where(Scan.asset_id.in_(allowed))

    return {
        "cycle": target,
        "by_verdict": by_verdict,
        "files_unreadable": session.scalar(unreadable_stmt) or 0,
    }


@router.post("/findings/{finding_id}/actions", status_code=status.HTTP_201_CREATED)
def record_action(
    finding_id: int,
    kind: str,
    note: str = "",
    session: Session = Depends(get_session),
    principal: Principal = Depends(current_principal),
) -> dict[str, Any]:
    """조치 이행 기록.

    ``verified_scan_id`` 는 여기서 채우지 않는다. 다음 회차 스캔에서 해당
    파일이 실제로 사라진 것을 확인해야 채워지는 값이고, 그래야 "조치 완료"가
    자기 신고가 아닌 증적이 된다 (:func:`verify_actions`).
    """
    if kind not in ("DELETE", "ENCRYPT", "MIGRATE", "EXCEPTION"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown action kind")
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    action = Action(
        finding_id=finding_id, kind=kind, actor=principal.account, note=note
    )
    session.add(action)
    session.commit()
    return {"id": action.id, "kind": action.kind, "verified": False}


def verify_actions(session: Session, scan: Scan) -> int:
    """새 스캔을 기준으로 조치 이행을 검증.

    이전 회차에 조치했다고 기록된 파일이 이번 스캔 결과에 없으면 실제로
    사라진 것으로 보고 ``verified_scan_id`` 를 채운다. 반환값은 확인된 건수.
    """
    still_present = set(
        session.scalars(
            select(Finding.path).where(Finding.scan_id == scan.id)
        )
    )
    pending = session.scalars(
        select(Action)
        .join(Finding, Action.finding_id == Finding.id)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Action.verified_scan_id.is_(None))
        .where(Scan.asset_id == scan.asset_id)
    )
    verified = 0
    for action in pending:
        if action.finding.path not in still_present:
            action.verified_scan_id = scan.id
            verified += 1
    if verified:
        session.commit()
    return verified
