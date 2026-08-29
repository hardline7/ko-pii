"""수집 API — 에이전트가 결과를 제출하는 유일한 경로."""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app import auth, keystore
from app.db import get_session
from app.models import (
    Asset,
    AuditLog,
    Finding,
    FindingLabel,
    FindingSample,
    Scan,
    Unreadable,
)
from app.schemas import (
    EnrollRequest,
    EnrollResponse,
    ScanAccepted,
    ScanSubmission,
)
from app.settings import server_settings
from app.verification import verify_actions

router = APIRouter(prefix="/api/v1", tags=["ingest"])

#: 프로세스 수명 동안 유지되는 nonce 캐시 (단일 인스턴스 전제).
#: 다중 인스턴스로 확장할 때는 Redis 등 공유 저장소로 교체한다.
_NONCES = auth.NonceCache()


def reset_nonces() -> None:
    """nonce 캐시 초기화. 테스트에서 요청 간 격리를 위해 쓴다."""
    global _NONCES
    _NONCES = auth.NonceCache()


def _validation_detail(exc: ValidationError) -> list[dict[str, object]]:
    """거절 사유에서 *입력값* 을 떨어낸다.

    pydantic 의 기본 오류에는 문제가 된 입력이 그대로 실린다. 원문 PII 가
    담긴 필드 때문에 거절된 경우 그 값이 응답과 로그에 되돌아 나오면
    거절한 의미가 없다. 위치와 사유만 남긴다.
    """
    return [
        {"loc": list(err.get("loc", ())), "type": err.get("type", "")}
        for err in exc.errors()
    ]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _cycle_for(now: datetime) -> str:
    """반기 회차 식별자. 미실행 자산 집계의 기준이 된다."""
    return f"{now.year}H{1 if now.month <= 6 else 2}"


@router.post("/assets/enroll", response_model=EnrollResponse)
def enroll(
    payload: EnrollRequest,
    request: Request,
    x_kpii_bootstrap: str = Header(default=""),
    session: Session = Depends(get_session),
) -> EnrollResponse:
    """자산 최초 등록. 부트스트랩 키를 아는 쪽만 등록키를 받는다."""
    settings = server_settings()
    if not settings.bootstrap_key or not secrets.compare_digest(
        x_kpii_bootstrap, settings.bootstrap_key
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid bootstrap key")

    asset_in = payload.asset
    # 같은 호스트가 다시 등록하면 키를 새로 발급하고 기존 레코드를 갱신한다.
    existing = (
        session.query(Asset)
        .filter(Asset.hostname == asset_in.hostname)
        .one_or_none()
    )
    key = auth.new_enroll_key()
    now = datetime.now(timezone.utc)
    if existing is None:
        asset = Asset(
            id=secrets.token_hex(16),
            hostname=asset_in.hostname,
            os=asset_in.os,
            mac=asset_in.mac,
            last_ip=asset_in.ip[0] if asset_in.ip else "",
            owner_account=asset_in.account,
            enroll_key_hash=auth.hash_key(key),
            enroll_key_sealed=keystore.seal(key),
            agent_version=asset_in.agent_version,
            first_seen=now,
            last_seen=now,
        )
        session.add(asset)
    else:
        asset = existing
        asset.enroll_key_hash = auth.hash_key(key)
        asset.enroll_key_sealed = keystore.seal(key)
        asset.last_seen = now
        asset.agent_version = asset_in.agent_version
    session.add(
        AuditLog(actor=asset_in.account or "agent", verb="asset.enroll",
                 target=asset.id, source_ip=_client_ip(request))
    )
    session.commit()
    return EnrollResponse(asset_id=asset.id, enroll_key=key)


@router.post("/scans", response_model=ScanAccepted)
async def submit_scan(
    request: Request,
    x_kpii_asset: str = Header(default=""),
    x_kpii_timestamp: str = Header(default=""),
    x_kpii_nonce: str = Header(default=""),
    x_kpii_signature: str = Header(default=""),
    session: Session = Depends(get_session),
) -> ScanAccepted:
    """스캔 결과 제출.

    본문을 파싱하기 *전에* 서명을 검증한다 — 인증되지 않은 요청에 파서를
    태우지 않기 위해서. 서명이 통과한 뒤에야 스키마 검증으로 넘어가고,
    스키마에 없는 필드가 있으면 요청 전체가 거절된다.
    """
    body = await request.body()
    settings = server_settings()
    if len(body) > settings.max_body_bytes:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "payload too large"
        )

    asset = session.get(Asset, x_kpii_asset) if x_kpii_asset else None
    if asset is None or not asset.active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown asset")

    try:
        auth.verify(
            body=body,
            enroll_key=_resolve_key(session, asset),
            timestamp=x_kpii_timestamp,
            nonce=x_kpii_nonce,
            signature=x_kpii_signature,
            nonces=_NONCES,
        )
    except auth.AuthError:  # noqa: TRY302
        # 사유는 밖으로 알리지 않는다 — 서명 오류인지 재전송인지 알려주면
        # 공격자가 탐색에 쓴다.
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "authentication failed"
        ) from None

    try:
        submission = ScanSubmission.model_validate(json.loads(body))
    except json.JSONDecodeError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "malformed json") from None
    except ValidationError as exc:
        # 본문을 FastAPI 바디 파라미터가 아니라 직접 검증하므로(서명을 먼저
        # 확인해야 해서) ValidationError 를 여기서 422 로 바꿔 준다.
        # 그냥 두면 500 이 나가고, 거절 사유가 서버 오류처럼 보인다.
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=_validation_detail(exc),
        ) from None

    return _store(session, asset, submission, _client_ip(request))


def _resolve_key(session: Session, asset: Asset) -> str:
    """서명 검증에 쓸 등록키 원본을 봉인 저장소에서 꺼낸다.

    HMAC 검증에는 원본 키가 필요하므로 해시만으로는 불가능하다. 자세한
    이유는 :mod:`app.keystore` 참고.
    """
    key = keystore.fetch_key(session, asset.id)
    if key is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "asset key unavailable")
    return key


def _store(
    session: Session,
    asset: Asset,
    submission: ScanSubmission,
    source_ip: str,
) -> ScanAccepted:
    meta = submission.scan
    if session.get(Scan, meta.id) is not None:
        # 재전송(오프라인 큐 중복 등)은 조용히 성공 처리한다.
        return ScanAccepted(scan_id=meta.id, findings_stored=0, unreadable_stored=0)

    now = datetime.now(timezone.utc)
    asset.last_seen = now
    asset.agent_version = submission.asset.agent_version or asset.agent_version
    if submission.asset.ip:
        asset.last_ip = submission.asset.ip[0]

    scan = Scan(
        id=meta.id,
        asset_id=asset.id,
        cycle=_cycle_for(now),
        policy_version=meta.policy_version,
        config_fingerprint=meta.config_fingerprint,
        agent_version=submission.asset.agent_version,
        started_at=meta.started_at,
        finished_at=meta.finished_at,
        files_seen=meta.files_seen,
        files_scanned=meta.files_scanned,
        files_skipped=meta.files_skipped,
        files_unreadable=meta.files_unreadable,
        bytes_read=meta.bytes_read,
        truncated_findings=meta.truncated_findings,
        source_ip=source_ip,
        received_at=now,
    )
    session.add(scan)

    for item in submission.findings:
        finding = Finding(
            scan_id=scan.id,
            path=item.path,
            path_norm=item.path_norm or item.path,
            filename=item.filename,
            size=item.size,
            mtime_ns=item.mtime_ns,
            verdict=item.verdict,
            combined_risk=item.combined_risk,
            identifier_rows=item.identifier_rows,
        )
        session.add(finding)
        session.flush()
        for label, count in item.labels.items():
            session.add(
                FindingLabel(finding_id=finding.id, label=label, count=count)
            )
        for sample in item.samples:
            session.add(
                FindingSample(
                    finding_id=finding.id, label=sample.label,
                    masked=sample.masked, loc=sample.loc or "",
                )
            )

    for skipped in submission.unreadable:
        session.add(
            Unreadable(
                scan_id=scan.id, path=skipped.path,
                path_norm=skipped.path_norm or skipped.path,
                reason=skipped.reason, detail=skipped.detail,
            )
        )

    session.add(
        AuditLog(actor=submission.asset.account or "agent", verb="scan.submit",
                 target=scan.id, source_ip=source_ip)
    )
    session.commit()

    # 새 스캔이 들어온 시점이 조치 이행을 확인할 수 있는 유일한 시점이다.
    # 이전 회차에 "삭제했다"고 기록된 파일이 이번 결과에 없으면 확인 처리한다.
    verified = verify_actions(session, scan)
    if verified:
        session.add(
            AuditLog(actor="system", verb="action.verified",
                     target=f"{scan.id}:{verified}", source_ip=source_ip)
        )
        session.commit()

    return ScanAccepted(
        scan_id=scan.id,
        findings_stored=len(submission.findings),
        unreadable_stored=len(submission.unreadable),
    )
