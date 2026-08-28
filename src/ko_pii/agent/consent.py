"""사전 고지 — 점검 자체가 근로자 개인정보 처리다.

고지 없이 직원 PC 를 스캔하면 개인정보를 보호하려던 점검이 도리어 지적사항이
된다. 여기서 만드는 고지 기록은 그 자체가 ISMS-P 증적이 된다.

*동의를 받는 화면이 아니라 고지 화면이다.* 사내 규정에 따른 점검은 보통
개별 동의가 아니라 사전 고지와 취업규칙으로 근거를 삼으므로, 여기서는
"고지했고 사용자가 확인했다"는 사실과 시각을 남긴다.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone

NOTICE_FILENAME = "notice_ack.json"

NOTICE_TEXT = """\
────────────────────────────────────────────────────────────
 개인정보 보유현황 점검 안내
────────────────────────────────────────────────────────────
 목적    이 PC 에 보관된 개인정보 파일 현황을 파악해
         불필요한 보관을 정리하기 위한 정기 점검입니다.

 대상    문서·표·PDF 등 업무 문서 파일
         (시스템 폴더, 프로그램 설치 경로, 클라우드 동기화
          폴더는 검사하지 않습니다)

 수집    파일 경로 · 검출 항목의 종류와 건수 ·
         마스킹 처리된 예시 (예: 900101-1******)

 미수집  파일 원문, 문서 내용, 화면·키보드 입력
         → 원문이 포함된 상세 리포트는 이 PC 에만 저장되며
           회사로 전송되지 않습니다.

 열람    본인 · 소속 부서장 · 개인정보보호 담당자
────────────────────────────────────────────────────────────
"""


@dataclass(frozen=True)
class NoticeRecord:
    acknowledged_at: str
    account: str
    mode: str  # "interactive" | "unattended"


def _path(state_dir: str) -> str:
    return os.path.join(state_dir, NOTICE_FILENAME)


def load_ack(state_dir: str) -> NoticeRecord | None:
    path = _path(state_dir)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return NoticeRecord(**data)
    except (OSError, json.JSONDecodeError, TypeError):
        return None


def record_ack(state_dir: str, account: str, mode: str) -> NoticeRecord:
    os.makedirs(state_dir, exist_ok=True)
    record = NoticeRecord(
        acknowledged_at=datetime.now(timezone.utc).isoformat(),
        account=account,
        mode=mode,
    )
    with open(_path(state_dir), "w", encoding="utf-8") as f:
        json.dump(record.__dict__, f, ensure_ascii=False, indent=2)
    return record


def show_notice(state_dir: str, account: str, *, interactive: bool) -> NoticeRecord:
    """고지문을 보여주고 확인 사실을 기록. 이미 기록이 있으면 그대로 반환.

    무인 실행(자산관리 에이전트 푸시)에서는 화면을 띄울 수 없으므로 고지
    사실을 ``unattended`` 로 기록한다. 이 경우 고지는 공지·메일 등 **다른
    경로로 이미 이루어졌다는 전제** 이며, 그 증적은 별도로 보관해야 한다.
    """
    existing = load_ack(state_dir)
    if existing is not None:
        return existing
    if interactive:
        sys.stderr.write(NOTICE_TEXT)
        sys.stderr.flush()
    return record_ack(state_dir, account, "interactive" if interactive else "unattended")
