"""PDF 요약본 — 심사 제출용 표지 겸 요약.

상세 데이터는 XLSX 가 맡고, PDF 는 **결재·제출용 한 장**을 만든다. 심사장에서
넘겨보는 것은 보통 이 한 장이고, 숫자의 출처와 한계(열람 실패, 미실행)가 이
장에 함께 적혀 있어야 한다.

한글 폰트는 reportlab 내장 CID 폰트(``HYSMyeongJo-Medium``)를 쓴다. 외부 폰트
파일을 배포에 끼워 넣지 않아도 되고 라이선스 문제도 없다.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Sequence

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.reporting import VERDICT_ORDER, CycleComparison, CycleSummary, DepartmentRow

_SERIF = "HYSMyeongJo-Medium"
_SANS = "HYGothic-Medium"
_INK = colors.HexColor("#131C1A")
_SOFT = colors.HexColor("#4C5C58")
_RULE = colors.HexColor("#D6DEDB")
_FILL = colors.HexColor("#EAEEEC")
_CRIT = colors.HexColor("#A62A21")

_fonts_ready = False


def _ensure_fonts() -> None:
    global _fonts_ready
    if _fonts_ready:
        return
    for name in (_SERIF, _SANS):
        try:
            pdfmetrics.registerFont(UnicodeCIDFont(name))
        except Exception:  # pragma: no cover - 폰트 미지원 환경 방어
            pass
    _fonts_ready = True


def _styles() -> dict[str, ParagraphStyle]:
    return {
        "title": ParagraphStyle(
            "title", fontName=_SANS, fontSize=17, leading=24, textColor=_INK,
            spaceAfter=2,
        ),
        "meta": ParagraphStyle(
            "meta", fontName=_SERIF, fontSize=8.5, leading=13, textColor=_SOFT,
        ),
        "h2": ParagraphStyle(
            "h2", fontName=_SANS, fontSize=11, leading=16, textColor=_INK,
            spaceBefore=14, spaceAfter=5,
        ),
        "body": ParagraphStyle(
            "body", fontName=_SERIF, fontSize=9, leading=14.5, textColor=_INK,
        ),
        "note": ParagraphStyle(
            "note", fontName=_SERIF, fontSize=8.5, leading=13.5, textColor=_SOFT,
        ),
    }


def _table(data: list[list[str]], widths: list[float], *,
           align_right_from: int = 1) -> Table:
    style = [
        ("FONTNAME", (0, 0), (-1, -1), _SERIF),
        ("FONTNAME", (0, 0), (-1, 0), _SANS),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("TEXTCOLOR", (0, 0), (-1, -1), _INK),
        ("BACKGROUND", (0, 0), (-1, 0), _FILL),
        ("GRID", (0, 0), (-1, -1), 0.4, _RULE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ALIGN", (align_right_from, 1), (-1, -1), "RIGHT"),
    ]
    return Table(data, colWidths=widths, hAlign="LEFT", style=TableStyle(style))


def build_summary_pdf(
    summary: CycleSummary,
    departments: Sequence[DepartmentRow],
    comparison: CycleComparison | None = None,
    *,
    organization: str = "",
) -> bytes:
    """점검 결과 요약 PDF."""
    _ensure_fonts()
    st = _styles()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        leftMargin=22 * mm, rightMargin=22 * mm,
        topMargin=20 * mm, bottomMargin=20 * mm,
        title=f"개인정보 보유현황 점검 결과 {summary.cycle}",
        author="ko-pii scan",
    )
    generated = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    story: list[object] = []

    story.append(Paragraph("개인정보 보유현황 점검 결과 보고서", st["title"]))
    header = f"점검 회차 {summary.cycle} · 생성 {generated}"
    if organization:
        header = f"{organization} · {header}"
    story.append(Paragraph(header, st["meta"]))
    story.append(Spacer(1, 12))

    # ── 점검 개요 ────────────────────────────────────────────────
    story.append(Paragraph("1. 점검 개요", st["h2"]))
    rate = f"{summary.execution_rate * 100:.1f}%"
    story.append(_table(
        [
            ["구분", "값"],
            ["점검 대상 자산", f"{summary.total_assets:,} 대"],
            ["점검 실행 자산", f"{summary.submitted_assets:,} 대"],
            ["실행률", rate],
            ["미실행 자산", f"{len(summary.pending_assets):,} 대"],
            ["검사 파일", f"{summary.files_scanned:,} 건"],
            ["열람 실패 파일", f"{summary.files_unreadable:,} 건"],
        ],
        [70 * mm, 40 * mm],
    ))

    # ── 등급별 결과 ──────────────────────────────────────────────
    story.append(Paragraph("2. 등급별 결과", st["h2"]))
    verdict_rows = [["등급", "건수", "판단 기준"]]
    meanings = {
        "CRITICAL": "고유식별정보 5건 이상 또는 결합 50행 이상",
        "HIGH": "고유식별정보 1~4건 또는 결합 10행 이상",
        "MEDIUM": "연락처 20건 이상 또는 계좌·카드 1건 이상",
        "LOW": "소량 연락처 — 명함·본인 정보 등",
    }
    for verdict in VERDICT_ORDER:
        verdict_rows.append([
            verdict, f"{summary.by_verdict.get(verdict, 0):,}", meanings[verdict]
        ])
    table = _table(verdict_rows, [26 * mm, 22 * mm, 118 * mm], align_right_from=1)
    table.setStyle(TableStyle([
        ("TEXTCOLOR", (0, 1), (0, 1), _CRIT),
        ("ALIGN", (2, 1), (2, -1), "LEFT"),
    ]))
    story.append(table)

    # ── 부서별 ───────────────────────────────────────────────────
    if departments:
        story.append(Paragraph("3. 부서별 현황", st["h2"]))
        rows = [["부서", "대상", "실행", "실행률", "조치 대상"]]
        for dept in departments[:14]:
            rows.append([
                dept.name, f"{dept.total_assets:,}", f"{dept.submitted_assets:,}",
                f"{dept.execution_rate * 100:.0f}%", f"{dept.actionable:,}",
            ])
        story.append(_table(rows, [62 * mm, 20 * mm, 20 * mm, 22 * mm, 26 * mm]))
        if len(departments) > 14:
            story.append(Spacer(1, 4))
            story.append(Paragraph(
                f"상위 14개 부서만 표시. 전체는 결과보고서 XLSX 참고 "
                f"(총 {len(departments)}개 부서).", st["note"]))

    # ── 전기 대비 ────────────────────────────────────────────────
    if comparison is not None and comparison.previous is not None:
        story.append(Paragraph("4. 전기 대비 추이", st["h2"]))
        rows = [["구분", comparison.previous.cycle, summary.cycle, "증감"]]
        for verdict in ("CRITICAL", "HIGH"):
            delta = comparison.delta(verdict) or 0
            rows.append([
                verdict,
                f"{comparison.previous.by_verdict.get(verdict, 0):,}",
                f"{summary.by_verdict.get(verdict, 0):,}",
                f"{delta:+,}",
            ])
        exec_delta = comparison.execution_delta or 0.0
        rows.append([
            "실행률",
            f"{comparison.previous.execution_rate * 100:.1f}%",
            f"{summary.execution_rate * 100:.1f}%",
            f"{exec_delta * 100:+.1f}%p",
        ])
        story.append(_table(rows, [40 * mm, 32 * mm, 32 * mm, 30 * mm]))

    # ── 한계 명시 ────────────────────────────────────────────────
    story.append(Paragraph("점검 범위와 한계", st["h2"]))
    story.append(KeepTogether([
        Paragraph(
            f"· 열람 실패 {summary.files_unreadable:,}건은 암호 설정·DRM·스캔 "
            "이미지 등으로 내용을 확인하지 못한 파일입니다. 개인정보가 없다는 "
            "뜻이 아니며 담당자 수동 확인 대상입니다.", st["note"]),
        Spacer(1, 3),
        Paragraph(
            f"· 미실행 자산 {len(summary.pending_assets):,}대는 이번 회차 결과가 "
            "제출되지 않았습니다. 사유는 미실행 자산 목록에 별도 기록합니다.",
            st["note"]),
        Spacer(1, 3),
        Paragraph(
            "· 검출은 룰 기반이며 오탐·미탐이 존재합니다. 등급은 검출 건수와 행 "
            "단위 반복성으로 산정하며, 임계값은 정책 버전으로 관리합니다.",
            st["note"]),
        Spacer(1, 3),
        Paragraph(
            "· 본 점검에서 파일 원문은 개인 PC 를 벗어나지 않았습니다. 중앙에 "
            "수집된 것은 파일 경로·검출 건수·마스킹 처리된 예시뿐입니다.",
            st["note"]),
    ]))

    doc.build(story)
    return buffer.getvalue()
