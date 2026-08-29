"""회차 집계 — 대시보드와 증적 Export 가 함께 쓰는 조회 계층.

화면과 문서가 서로 다른 쿼리를 쓰면 "대시보드에는 42건인데 보고서에는 41건"
같은 일이 생긴다. 심사에서 그 차이를 설명할 수 없으므로 집계는 한 곳에만 둔다.

여기서 만들어지는 값은 모두 *마스킹된 것과 통계*뿐이다. 경로 노출은 호출부가
역할에 따라 결정한다 (:func:`app.api.query._path_for`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    Action,
    Asset,
    Department,
    Finding,
    Scan,
    Unreadable,
)

#: 조치가 필요한 등급. LOW 는 명함·본인 정보라 통계에만 반영한다.
ACTIONABLE = ("CRITICAL", "HIGH", "MEDIUM")
VERDICT_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def current_cycle(now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return f"{now.year}H{1 if now.month <= 6 else 2}"


def previous_cycle(cycle: str) -> str:
    """``2026H2`` → ``2026H1``. 회차 비교용."""
    year, _, half = cycle.partition("H")
    if half == "2":
        return f"{year}H1"
    return f"{int(year) - 1}H2"


def available_cycles(session: Session) -> list[str]:
    rows = session.scalars(
        select(Scan.cycle).where(Scan.cycle != "").distinct()
    )
    return sorted(set(rows), reverse=True)


@dataclass
class AssetRow:
    asset_id: str
    hostname: str
    owner_account: str
    department: str
    submitted: bool
    scan_id: str = ""
    received_at: str = ""
    files_scanned: int = 0
    files_unreadable: int = 0
    by_verdict: dict[str, int] = field(default_factory=dict)
    last_seen: str = ""

    @property
    def actionable(self) -> int:
        return sum(self.by_verdict.get(v, 0) for v in ACTIONABLE)


@dataclass
class CycleSummary:
    cycle: str
    total_assets: int = 0
    submitted_assets: int = 0
    by_verdict: dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    files_unreadable: int = 0
    assets: list[AssetRow] = field(default_factory=list)

    @property
    def execution_rate(self) -> float:
        if not self.total_assets:
            return 0.0
        return self.submitted_assets / self.total_assets

    @property
    def pending_assets(self) -> list[AssetRow]:
        return [a for a in self.assets if not a.submitted]

    @property
    def actionable(self) -> int:
        return sum(self.by_verdict.get(v, 0) for v in ACTIONABLE)


def _latest_scan_ids(session: Session, cycle: str) -> dict[str, str]:
    """자산별 그 회차의 *마지막* 스캔. 재실행분이 중복 집계되지 않게 한다."""
    latest: dict[str, tuple[datetime, str]] = {}
    rows = session.execute(
        select(Scan.asset_id, Scan.id, Scan.received_at).where(Scan.cycle == cycle)
    )
    for asset_id, scan_id, received_at in rows:
        current = latest.get(asset_id)
        if current is None or received_at > current[0]:
            latest[asset_id] = (received_at, scan_id)
    return {asset_id: scan_id for asset_id, (_, scan_id) in latest.items()}


def build_cycle_summary(
    session: Session,
    cycle: str,
    *,
    allowed_asset_ids: set[str] | None = None,
) -> CycleSummary:
    """회차 1개의 전체 집계. ``allowed_asset_ids`` 가 None 이면 제한 없음."""
    summary = CycleSummary(cycle=cycle)

    asset_stmt = select(Asset, Department.name).outerjoin(
        Department, Asset.department_id == Department.id
    ).where(Asset.active.is_(True))
    if allowed_asset_ids is not None:
        asset_stmt = asset_stmt.where(Asset.id.in_(allowed_asset_ids or {""}))
    assets = list(session.execute(asset_stmt))

    scan_ids = _latest_scan_ids(session, cycle)
    scans = {
        s.id: s for s in session.scalars(
            select(Scan).where(Scan.id.in_(scan_ids.values() or {""}))
        )
    } if scan_ids else {}

    verdict_by_scan: dict[str, dict[str, int]] = {}
    if scan_ids:
        rows = session.execute(
            select(Finding.scan_id, Finding.verdict, func.count(Finding.id))
            .where(Finding.scan_id.in_(scan_ids.values()))
            .group_by(Finding.scan_id, Finding.verdict)
        )
        for scan_id, verdict, count in rows:
            verdict_by_scan.setdefault(scan_id, {})[verdict] = count

    for asset, dept_name in assets:
        scan_id = scan_ids.get(asset.id, "")
        scan = scans.get(scan_id)
        row = AssetRow(
            asset_id=asset.id,
            hostname=asset.hostname,
            owner_account=asset.owner_account,
            department=dept_name or "",
            submitted=scan is not None,
            last_seen=asset.last_seen.isoformat(timespec="seconds"),
        )
        if scan is not None:
            row.scan_id = scan.id
            row.received_at = scan.received_at.isoformat(timespec="seconds")
            row.files_scanned = scan.files_scanned
            row.files_unreadable = scan.files_unreadable
            row.by_verdict = verdict_by_scan.get(scan.id, {})
            summary.submitted_assets += 1
            summary.files_scanned += scan.files_scanned
            summary.files_unreadable += scan.files_unreadable
            for verdict, count in row.by_verdict.items():
                summary.by_verdict[verdict] = summary.by_verdict.get(verdict, 0) + count
        summary.assets.append(row)

    summary.total_assets = len(assets)
    summary.assets.sort(key=lambda a: (-a.actionable, a.hostname))
    return summary


@dataclass
class DepartmentRow:
    name: str
    total_assets: int = 0
    submitted_assets: int = 0
    by_verdict: dict[str, int] = field(default_factory=dict)

    @property
    def execution_rate(self) -> float:
        return self.submitted_assets / self.total_assets if self.total_assets else 0.0

    @property
    def actionable(self) -> int:
        return sum(self.by_verdict.get(v, 0) for v in ACTIONABLE)


def by_department(summary: CycleSummary) -> list[DepartmentRow]:
    grouped: dict[str, DepartmentRow] = {}
    for asset in summary.assets:
        name = asset.department or "(부서 미지정)"
        row = grouped.setdefault(name, DepartmentRow(name=name))
        row.total_assets += 1
        if asset.submitted:
            row.submitted_assets += 1
        for verdict, count in asset.by_verdict.items():
            row.by_verdict[verdict] = row.by_verdict.get(verdict, 0) + count
    return sorted(grouped.values(), key=lambda r: (-r.actionable, r.name))


@dataclass
class ActionRow:
    action_id: int
    hostname: str
    filename: str
    path: str
    verdict: str
    kind: str
    actor: str
    acted_at: str
    verified: bool
    verified_scan_id: str = ""


def action_ledger(
    session: Session,
    *,
    allowed_asset_ids: set[str] | None = None,
) -> list[ActionRow]:
    """조치 이행대장. ``verified`` 는 자기 신고가 아니라 재점검으로 확인된 값."""
    stmt = (
        select(Action, Finding, Asset)
        .join(Finding, Action.finding_id == Finding.id)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Asset, Scan.asset_id == Asset.id)
        .order_by(Action.acted_at.desc())
    )
    if allowed_asset_ids is not None:
        stmt = stmt.where(Asset.id.in_(allowed_asset_ids or {""}))
    return [
        ActionRow(
            action_id=action.id,
            hostname=asset.hostname,
            filename=finding.filename or finding.path.rsplit("/", 1)[-1],
            path=finding.path_norm or finding.path,
            verdict=finding.verdict,
            kind=action.kind,
            actor=action.actor,
            acted_at=action.acted_at.isoformat(timespec="seconds"),
            verified=action.verified_scan_id is not None,
            verified_scan_id=action.verified_scan_id or "",
        )
        for action, finding, asset in session.execute(stmt)
    ]


@dataclass
class UnreadableRow:
    hostname: str
    path: str
    reason: str


def unreadable_rows(
    session: Session,
    cycle: str,
    *,
    allowed_asset_ids: set[str] | None = None,
) -> list[UnreadableRow]:
    """열람 실패 목록 — 담당자 수동 확인 트랙."""
    scan_ids = _latest_scan_ids(session, cycle)
    if not scan_ids:
        return []
    stmt = (
        select(Unreadable, Asset)
        .join(Scan, Unreadable.scan_id == Scan.id)
        .join(Asset, Scan.asset_id == Asset.id)
        .where(Unreadable.scan_id.in_(scan_ids.values()))
        .order_by(Asset.hostname, Unreadable.path)
    )
    if allowed_asset_ids is not None:
        stmt = stmt.where(Asset.id.in_(allowed_asset_ids or {""}))
    return [
        UnreadableRow(
            hostname=asset.hostname,
            path=item.path_norm or item.path,
            reason=item.reason,
        )
        for item, asset in session.execute(stmt)
    ]


@dataclass
class CycleComparison:
    current: CycleSummary
    previous: CycleSummary | None

    def delta(self, verdict: str) -> int | None:
        if self.previous is None:
            return None
        return self.current.by_verdict.get(verdict, 0) - self.previous.by_verdict.get(
            verdict, 0
        )

    @property
    def execution_delta(self) -> float | None:
        if self.previous is None:
            return None
        return self.current.execution_rate - self.previous.execution_rate


def compare_cycles(
    session: Session,
    cycle: str,
    *,
    allowed_asset_ids: set[str] | None = None,
) -> CycleComparison:
    current = build_cycle_summary(session, cycle, allowed_asset_ids=allowed_asset_ids)
    prev_name = previous_cycle(cycle)
    prev = build_cycle_summary(session, prev_name, allowed_asset_ids=allowed_asset_ids)
    # 전 회차에 제출이 하나도 없으면 비교 대상이 아니다 (첫 점검).
    return CycleComparison(current=current, previous=prev if prev.submitted_assets else None)
