"""데이터 모델.

원문은 어디에도 저장하지 않는다. ``finding_sample.masked`` 가 담는 것은
이미 마스킹된 값이며, 스키마(:mod:`app.schemas`)가 그것을 강제한다.

``action.verified_scan_id`` 가 이 스키마의 핵심이다 — 조치했다고 기록한
파일이 *다음 회차 스캔에서 실제로 사라졌는지* 를 연결한다. 이행대장만으로는
"조치 완료"를 증명하지 못하고, 이 연결이 있어야 증적이 된다.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Department(Base):
    __tablename__ = "department"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    manager_account: Mapped[str] = mapped_column(String(128), default="")


class Asset(Base):
    __tablename__ = "asset"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(253), index=True)
    os: Mapped[str] = mapped_column(String(200), default="")
    mac: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_ip: Mapped[str] = mapped_column(String(45), default="")
    owner_account: Mapped[str] = mapped_column(String(128), default="", index=True)
    department_id: Mapped[int | None] = mapped_column(
        ForeignKey("department.id"), nullable=True
    )
    #: 등록키 해시 — 키 회전 확인용. 원본 없이도 비교할 수 있다.
    enroll_key_hash: Mapped[str] = mapped_column(String(128))
    #: 등록키를 마스터 키로 AES-GCM 봉인한 값. HMAC 검증에 원본이 필요해
    #: 해시만으로는 부족하고, 평문으로 두면 DB 유출 시 전 자산이 사칭된다.
    #: (:mod:`app.keystore`)
    enroll_key_sealed: Mapped[str] = mapped_column(Text, default="")
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    active: Mapped[bool] = mapped_column(Boolean, default=True)

    scans: Mapped[list["Scan"]] = relationship(back_populates="asset")


class Scan(Base):
    __tablename__ = "scan"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("asset.id"), index=True)
    #: 반기 회차 (예: ``2026H2``). 미실행 자산 집계의 기준.
    cycle: Mapped[str] = mapped_column(String(16), default="", index=True)
    policy_version: Mapped[str] = mapped_column(String(64), default="")
    config_fingerprint: Mapped[str] = mapped_column(String(64), default="")
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    started_at: Mapped[str] = mapped_column(String(40), default="")
    finished_at: Mapped[str] = mapped_column(String(40), default="")
    files_seen: Mapped[int] = mapped_column(Integer, default=0)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0)
    files_skipped: Mapped[int] = mapped_column(Integer, default=0)
    files_unreadable: Mapped[int] = mapped_column(Integer, default=0)
    bytes_read: Mapped[int] = mapped_column(BigInteger, default=0)
    truncated_findings: Mapped[int] = mapped_column(Integer, default=0)
    source_ip: Mapped[str] = mapped_column(String(45), default="")
    received_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, index=True)

    asset: Mapped[Asset] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    unreadables: Mapped[list["Unreadable"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "finding"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"), index=True)
    path: Mapped[str] = mapped_column(Text)
    #: 사용자 홈을 ``~`` 로 치환한 경로. 목록 화면에는 이것만 노출한다.
    path_norm: Mapped[str] = mapped_column(Text, default="")
    filename: Mapped[str] = mapped_column(String(512), default="", index=True)
    size: Mapped[int] = mapped_column(BigInteger, default=0)
    mtime_ns: Mapped[int] = mapped_column(BigInteger, default=0)
    verdict: Mapped[str] = mapped_column(String(16), index=True)
    combined_risk: Mapped[str] = mapped_column(String(16), default="LOW")
    identifier_rows: Mapped[int] = mapped_column(Integer, default=0)

    scan: Mapped[Scan] = relationship(back_populates="findings")
    labels: Mapped[list["FindingLabel"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    samples: Mapped[list["FindingSample"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    actions: Mapped[list["Action"]] = relationship(back_populates="finding")


Index("ix_finding_scan_verdict", Finding.scan_id, Finding.verdict)


class FindingLabel(Base):
    __tablename__ = "finding_label"
    __table_args__ = (UniqueConstraint("finding_id", "label"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.id"), index=True)
    label: Mapped[str] = mapped_column(String(40))
    count: Mapped[int] = mapped_column(Integer, default=0)

    finding: Mapped[Finding] = relationship(back_populates="labels")


class FindingSample(Base):
    __tablename__ = "finding_sample"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.id"), index=True)
    label: Mapped[str] = mapped_column(String(40))
    #: **마스킹된 값만.** 스키마 검증이 이를 강제한다.
    masked: Mapped[str] = mapped_column(String(64))
    loc: Mapped[str] = mapped_column(String(64), default="")

    finding: Mapped[Finding] = relationship(back_populates="samples")


class Unreadable(Base):
    __tablename__ = "unreadable"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"), index=True)
    path: Mapped[str] = mapped_column(Text)
    path_norm: Mapped[str] = mapped_column(Text, default="")
    reason: Mapped[str] = mapped_column(String(40), index=True)
    detail: Mapped[str] = mapped_column(String(64), default="")

    scan: Mapped[Scan] = relationship(back_populates="unreadables")


class Action(Base):
    """조치 이행 기록."""

    __tablename__ = "action"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.id"), index=True)
    #: DELETE / ENCRYPT / MIGRATE / EXCEPTION
    kind: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(128))
    note: Mapped[str] = mapped_column(Text, default="")
    acted_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    #: 다음 회차 스캔에서 해당 파일이 사라진 것을 확인한 스캔.
    #: 이 값이 채워져야 "조치 이행 확인" 증적이 성립한다.
    verified_scan_id: Mapped[str | None] = mapped_column(
        ForeignKey("scan.id"), nullable=True
    )

    finding: Mapped[Finding] = relationship(back_populates="actions")


class AuditLog(Base):
    """접근 감사로그 — 전체 경로 조회는 반드시 남긴다."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    actor: Mapped[str] = mapped_column(String(128), index=True)
    verb: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(256), default="")
    at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, index=True)
    source_ip: Mapped[str] = mapped_column(String(45), default="")


class RetentionRun(Base):
    """보관기간 경과 자동 파기 이력 — 파기했다는 것도 증적이다."""

    __tablename__ = "retention_run"

    id: Mapped[int] = mapped_column(primary_key=True)
    cutoff: Mapped[datetime] = mapped_column(DateTime)
    executed_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    deleted_scans: Mapped[int] = mapped_column(Integer, default=0)
