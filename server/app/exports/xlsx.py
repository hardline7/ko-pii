"""XLSX 증적 서식.

심사에 그대로 제출하는 문서다. 세 가지 원칙을 지킨다.

1. **숫자의 출처가 보여야 한다.** 각 시트 머리에 회차·생성시각·집계 기준을
   적는다. "이 42건이 어느 시점 무엇을 센 것이냐"에 답할 수 있어야 한다.
2. **원문은 들어가지 않는다.** 경로와 건수, 마스킹 샘플까지가 전부다.
3. **못 읽은 파일을 숨기지 않는다.** 커버리지 시트에 열람 실패를 따로 적는다.
   이걸 빼면 점검 범위를 부풀려 보고하는 셈이 된다.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any, Sequence

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from app.reporting import (
    VERDICT_ORDER,
    ActionRow,
    CycleSummary,
    DepartmentRow,
    UnreadableRow,
)

_HEADER_FILL = PatternFill("solid", fgColor="EAEEEC")
_TITLE_FONT = Font(size=14, bold=True)
_META_FONT = Font(size=9, color="6B7B77")
_HEADER_FONT = Font(size=10, bold=True)
_THIN = Side(style="thin", color="D6DEDB")
_BORDER = Border(left=_THIN, right=_THIN, top=_THIN, bottom=_THIN)


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")


def _title_block(ws: Worksheet, title: str, cycle: str, note: str = "") -> int:
    """제목 + 집계 기준. 반환값은 표가 시작될 행 번호."""
    ws["A1"] = title
    ws["A1"].font = _TITLE_FONT
    ws["A2"] = f"점검 회차 {cycle} · 생성 {_now()}"
    ws["A2"].font = _META_FONT
    row = 3
    if note:
        ws[f"A{row}"] = note
        ws[f"A{row}"].font = _META_FONT
        row += 1
    return row + 1


def _write_table(
    ws: Worksheet,
    start_row: int,
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    widths: Sequence[int] | None = None,
) -> int:
    for col, name in enumerate(headers, start=1):
        cell = ws.cell(row=start_row, column=col, value=name)
        cell.font = _HEADER_FONT
        cell.fill = _HEADER_FILL
        cell.border = _BORDER
        cell.alignment = Alignment(vertical="center")
    for r, values in enumerate(rows, start=start_row + 1):
        for c, value in enumerate(values, start=1):
            cell = ws.cell(row=r, column=c, value=value)
            cell.border = _BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=isinstance(value, str))
    for col, width in enumerate(widths or [], start=1):
        ws.column_dimensions[get_column_letter(col)].width = width
    ws.freeze_panes = ws.cell(row=start_row + 1, column=1)
    return start_row + len(rows) + 1


def _save(wb: Workbook) -> bytes:
    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def build_result_report_xlsx(
    summary: CycleSummary,
    departments: Sequence[DepartmentRow],
    unreadable: Sequence[UnreadableRow],
) -> bytes:
    """점검 결과 보고서 — 전사 / 부서별 / 자산별 / 커버리지 4개 시트."""
    wb = Workbook()

    # ── 전사 요약 ────────────────────────────────────────────────
    ws = wb.active
    ws.title = "전사 요약"
    row = _title_block(ws, "개인정보 보유현황 점검 결과 보고서", summary.cycle)
    rate = f"{summary.execution_rate * 100:.1f}%"
    row = _write_table(
        ws, row,
        ["구분", "값", "비고"],
        [
            ["점검 대상 자산", summary.total_assets, "활성 자산 기준"],
            ["점검 실행 자산", summary.submitted_assets, ""],
            ["실행률", rate, "실행 자산 / 대상 자산"],
            ["미실행 자산", len(summary.pending_assets), "사유 확인 필요"],
            ["검사 파일 수", summary.files_scanned, ""],
            ["열람 실패 파일 수", summary.files_unreadable,
             "암호·DRM·스캔 이미지 등 — 개인정보 부재를 뜻하지 않음"],
            ["조치 검토 대상", summary.actionable, "CRITICAL + HIGH + MEDIUM"],
        ],
        widths=[24, 16, 52],
    )
    row += 1
    ws.cell(row=row, column=1, value="등급별 분포").font = _HEADER_FONT
    row += 1
    _write_table(
        ws, row,
        ["등급", "건수", "성격"],
        [
            ["CRITICAL", summary.by_verdict.get("CRITICAL", 0), "개인정보파일로 판단 — 즉시 조치"],
            ["HIGH", summary.by_verdict.get("HIGH", 0), "보유 필요성 확인 후 파기 또는 암호화"],
            ["MEDIUM", summary.by_verdict.get("MEDIUM", 0), "검토 권장"],
            ["LOW", summary.by_verdict.get("LOW", 0), "명함·본인 정보 등 — 통계에만 반영"],
        ],
        widths=[24, 16, 52],
    )

    # ── 부서별 ───────────────────────────────────────────────────
    ws = wb.create_sheet("부서별")
    row = _title_block(ws, "부서별 점검 현황", summary.cycle)
    _write_table(
        ws, row,
        ["부서", "대상 자산", "실행 자산", "실행률", *VERDICT_ORDER, "조치 대상"],
        [
            [
                d.name, d.total_assets, d.submitted_assets,
                f"{d.execution_rate * 100:.1f}%",
                *[d.by_verdict.get(v, 0) for v in VERDICT_ORDER],
                d.actionable,
            ]
            for d in departments
        ],
        widths=[28, 12, 12, 10, 11, 9, 11, 8, 12],
    )

    # ── 자산별 ───────────────────────────────────────────────────
    ws = wb.create_sheet("자산별")
    row = _title_block(
        ws, "자산별 점검 결과", summary.cycle,
        "미실행 자산은 '실행 여부' 열이 '미실행'으로 표시됩니다.",
    )
    _write_table(
        ws, row,
        ["호스트명", "사용자", "부서", "실행 여부", "제출 일시",
         "검사 파일", "열람 실패", *VERDICT_ORDER, "조치 대상"],
        [
            [
                a.hostname, a.owner_account, a.department,
                "실행" if a.submitted else "미실행",
                a.received_at or "-",
                a.files_scanned, a.files_unreadable,
                *[a.by_verdict.get(v, 0) for v in VERDICT_ORDER],
                a.actionable,
            ]
            for a in summary.assets
        ],
        widths=[20, 16, 20, 10, 20, 11, 11, 11, 9, 11, 8, 12],
    )

    # ── 커버리지 ─────────────────────────────────────────────────
    ws = wb.create_sheet("열람 실패 목록")
    row = _title_block(
        ws, "열람하지 못한 파일", summary.cycle,
        "개인정보가 없다는 뜻이 아니라 확인하지 못했다는 뜻입니다. "
        "담당자 수동 확인 대상입니다.",
    )
    _write_table(
        ws, row,
        ["호스트명", "파일 경로", "사유"],
        [[u.hostname, u.path, u.reason] for u in unreadable],
        widths=[20, 72, 18],
    )
    return _save(wb)


def build_action_ledger_xlsx(cycle: str, actions: Sequence[ActionRow]) -> bytes:
    """조치 이행대장.

    ``이행 확인`` 열이 이 문서의 핵심이다. 담당자가 "삭제했다"고 적은 것과,
    다음 회차 스캔에서 실제로 사라진 것이 확인된 것은 다르다. 확인되지 않은
    항목은 아직 증적이 아니다.
    """
    wb = Workbook()
    ws = wb.active
    ws.title = "조치 이행대장"
    row = _title_block(
        ws, "개인정보 파일 조치 이행대장", cycle,
        "'이행 확인'은 담당자 신고가 아니라 다음 회차 스캔에서 해당 파일이 "
        "사라진 것을 확인한 결과입니다.",
    )
    _write_table(
        ws, row,
        ["호스트명", "파일명", "경로", "등급", "조치 유형",
         "담당자", "조치 일시", "이행 확인", "확인 근거 스캔"],
        [
            [
                a.hostname, a.filename, a.path, a.verdict, a.kind,
                a.actor, a.acted_at,
                "확인됨" if a.verified else "미확인",
                a.verified_scan_id or "-",
            ]
            for a in actions
        ],
        widths=[18, 26, 56, 11, 12, 14, 20, 11, 34],
    )
    return _save(wb)


def build_pending_xlsx(summary: CycleSummary) -> bytes:
    """미실행 자산 목록 — 심사에서 가장 먼저 묻는 항목."""
    wb = Workbook()
    ws = wb.active
    ws.title = "미실행 자산"
    row = _title_block(
        ws, "점검 미실행 자산 목록", summary.cycle,
        f"대상 {summary.total_assets}대 중 {len(summary.pending_assets)}대 미실행 "
        f"(실행률 {summary.execution_rate * 100:.1f}%). 사유 열은 담당자가 기입합니다.",
    )
    _write_table(
        ws, row,
        ["호스트명", "사용자", "부서", "최종 확인 일시", "미실행 사유", "조치 계획"],
        [
            [a.hostname, a.owner_account, a.department, a.last_seen, "", ""]
            for a in summary.pending_assets
        ],
        widths=[20, 16, 22, 22, 36, 36],
    )
    return _save(wb)
