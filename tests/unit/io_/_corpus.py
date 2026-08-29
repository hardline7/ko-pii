"""포맷 × 레이아웃 코퍼스 — 같은 개인정보를 여러 형태로 심는다.

패턴 단위 테스트로는 보이지 않는 축이 있다. 값 자체는 멀쩡한데 **셀 분리·
줄바꿈·양식 칸** 때문에 검출이 죽는다. 실제로 이 코퍼스가 다음을 잡아냈다.

* ``.ppt`` 가 0x0A 를 지워 "성명 김진호" 와 다음 항목이 한 줄로 붙음 → 이름 미탐
* PDF 줄바꿈 이어붙이기가 이름과 다음 항목 머리글을 붙임 → 이름 미탐
* 명부의 ``계좌번호`` 열 값이 머리글과 다른 셀이라 계좌번호 전량 미탐

정답 값은 체크섬이 맞는 것으로 고정한다 (RRN·카드 Luhn).
"""
from __future__ import annotations

import csv
import io
import json
import zipfile

from _docfix import build_doc
from _pptfix import build_ppt
from _xlsfix import build_xls

#: 3 명 × 7 항목. 값은 모두 체크섬 유효.
PEOPLE: list[dict[str, str]] = [
    {"PERSON": "김진호", "RRN": "880101-1234568", "PHONE": "010-3211-9502",
     "ADDRESS": "경기도 남양주시 화도읍 가곡리 11-21",
     "EMAIL": "jinho.kim@example.co.kr",
     "ACCOUNT": "110-123-456789", "CARD": "4111-1111-1111-1111"},
    {"PERSON": "이하나", "RRN": "950101-2345676", "PHONE": "010-3820-0090",
     "ADDRESS": "서울특별시 강남구 역삼2동 343-1",
     "EMAIL": "hana.lee@example.com",
     "ACCOUNT": "352-0123-4567-89", "CARD": "5555-5555-5555-4444"},
    {"PERSON": "박선우", "RRN": "770515-1234565", "PHONE": "02-555-1234",
     "ADDRESS": "부산광역시 해운대구 센텀중앙로 55",
     "EMAIL": "sunwoo@example.org",
     "ACCOUNT": "1002-345-678901", "CARD": "3400-0000-0000-009"},
]

FIELDS = ("PERSON", "RRN", "PHONE", "ADDRESS", "EMAIL", "ACCOUNT", "CARD")

HEADERS = {"PERSON": "성명", "RRN": "주민등록번호", "PHONE": "연락처",
           "ADDRESS": "주소", "EMAIL": "이메일", "ACCOUNT": "계좌번호",
           "CARD": "카드번호"}


# ── 레이아웃 ────────────────────────────────────────────────────────
def rows_table() -> list[list[str]]:
    """사람이 행, 항목이 열 — 가장 흔한 명부."""
    return [[HEADERS[f] for f in FIELDS]] + [
        [p[f] for f in FIELDS] for p in PEOPLE
    ]


def rows_transposed() -> list[list[str]]:
    """항목이 행, 사람이 열 — 카드형 양식."""
    return [[HEADERS[f]] + [p[f] for p in PEOPLE] for f in FIELDS]


def text_label_value() -> str:
    """``라벨: 값`` — 신청서·이력서."""
    out: list[str] = []
    for i, p in enumerate(PEOPLE, 1):
        out.append(f"[{i}번 신청인]")
        out += [f"{HEADERS[f]}: {p[f]}" for f in FIELDS]
        out.append("")
    return "\n".join(out)


def text_prose() -> str:
    """자유 서술 — 계약서·보고서. 값이 키워드보다 **앞** 에 온다."""
    return "\n\n".join(
        f"신청인 {p['PERSON']}(주민등록번호 {p['RRN']})은 "
        f"{p['ADDRESS']}에 거주하며, 연락처는 {p['PHONE']}, "
        f"전자우편은 {p['EMAIL']}이다. 환급금은 {p['ACCOUNT']} 계좌로 "
        f"입금하며 결제수단은 {p['CARD']}이다."
        for p in PEOPLE
    )


def text_form_spaced() -> str:
    """양식 칸 입력 — 라벨 글자 사이에 공백. 관공서 서식."""
    out: list[str] = []
    for p in PEOPLE:
        out.append(f"성 명  {p['PERSON']}")
        out.append("주민등록번호  " + " ".join(p["RRN"]))
        out.append(f"연 락 처  {p['PHONE']}")
        out.append(f"주 소  {p['ADDRESS']}")
        out.append(f"이 메 일  {p['EMAIL']}")
        out.append(f"계좌번호  {p['ACCOUNT']}")
        out.append(f"카드번호  {p['CARD']}")
        out.append("")
    return "\n".join(out)


def text_wrapped() -> str:
    """PDF 추출본처럼 값이 줄바꿈으로 쪼개진 형태."""
    out: list[str] = []
    for p in PEOPLE:
        rrn, addr = p["RRN"], p["ADDRESS"]
        out.append(f"성명 {p['PERSON']}")
        out.append(f"주민등록번호 {rrn[:6]}-\n{rrn[7:]}")
        out.append(f"연락처 {p['PHONE']}")
        out.append(f"주소 {addr[:len(addr) // 2]}\n{addr[len(addr) // 2:]}")
        out.append(f"이메일 {p['EMAIL']}")
        out.append(f"계좌 {p['ACCOUNT']}")
        out.append(f"카드 {p['CARD']}")
        out.append("")
    return "\n".join(out)


TEXT_LAYOUTS = {
    "label_value": text_label_value,
    "prose": text_prose,
    "form_spaced": text_form_spaced,
    "wrapped": text_wrapped,
}
TABLE_LAYOUTS = {"table": rows_table, "transposed": rows_transposed}


# ── 포맷별 writer ───────────────────────────────────────────────────
_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_S = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_A = "http://schemas.openxmlformats.org/drawingml/2006/main"


def _esc(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def w_txt(path: str, text: str) -> str:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def w_csv(path: str, rows: list[list[str]]) -> str:
    with open(path, "w", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows(rows)
    return path


def w_docx(path: str, text: str) -> str:
    paras = "".join(
        f'<w:p><w:r><w:t xml:space="preserve">{_esc(line)}</w:t></w:r></w:p>'
        for line in text.split("\n")
    )
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("word/document.xml",
                   f'<w:document xmlns:w="{_W}"><w:body>{paras}'
                   f"</w:body></w:document>".encode())
    return path


def w_xlsx(path: str, rows: list[list[str]]) -> str:
    xml_rows = []
    for i, row in enumerate(rows, 1):
        cells = "".join(
            f'<c r="{chr(64 + j)}{i}" t="inlineStr"><is>'
            f'<t xml:space="preserve">{_esc(v)}</t></is></c>'
            for j, v in enumerate(row, 1) if v
        )
        xml_rows.append(f'<row r="{i}">{cells}</row>')
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml",
                   f'<worksheet xmlns="{_S}"><sheetData>{"".join(xml_rows)}'
                   f"</sheetData></worksheet>".encode())
    return path


def w_pptx(path: str, text: str) -> str:
    with zipfile.ZipFile(path, "w") as z:
        for i, body in enumerate(text.split("\n\n") or [text], 1):
            paras = "".join(
                f"<a:p><a:r><a:t>{_esc(line)}</a:t></a:r></a:p>"
                for line in body.split("\n") if line
            )
            z.writestr(
                f"ppt/slides/slide{i}.xml",
                f'<p:sld xmlns:p="x" xmlns:a="{_A}"><p:cSld><p:spTree>'
                f"{paras}</p:spTree></p:cSld></p:sld>".encode(),
            )
    return path


def w_hwpx(path: str, text: str) -> str:
    paras = "".join(f"<hp:p><hp:run><hp:t>{_esc(line)}</hp:t></hp:run></hp:p>"
                    for line in text.split("\n"))
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Contents/section0.xml",
                   '<?xml version="1.0" encoding="UTF-8"?>'
                   f'<hs:sec xmlns:hp="h" xmlns:hs="s">{paras}</hs:sec>'.encode())
    return path


def w_pdf(path: str, text: str) -> str:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.pdfgen import canvas

    pdfmetrics.registerFont(UnicodeCIDFont("HYSMyeongJo-Medium"))
    c = canvas.Canvas(path, pagesize=A4)
    c.setFont("HYSMyeongJo-Medium", 10)
    y = 800
    for line in text.split("\n"):
        if y < 50:
            c.showPage()
            c.setFont("HYSMyeongJo-Medium", 10)
            y = 800
        c.drawString(50, y, line)
        y -= 14
    c.save()
    return path


def w_eml(path: str, text: str) -> str:
    import email.message

    message = email.message.EmailMessage()
    message["From"] = "sender@example.com"
    message["To"] = "hr@example.com"
    message["Subject"] = "명부 송부"
    message.set_content(text)
    with open(path, "wb") as f:
        f.write(message.as_bytes())
    return path


def w_sql(path: str, rows: list[list[str]]) -> str:
    body = ["-- columns: " + ",".join(f"'{c}'" for c in rows[0]),
            "INSERT INTO members VALUES"]
    body += ["(" + ",".join(f"'{v}'" for v in row) + ")," for row in rows[1:]]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(body))
    return path


def w_json(path: str, rows: list[list[str]]) -> str:
    header, *data = rows
    with open(path, "w", encoding="utf-8") as f:
        json.dump([dict(zip(header, row)) for row in data], f,
                  ensure_ascii=False, indent=2)
    return path


def w_zip(path: str, rows: list[list[str]]) -> str:
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("명부.csv", buf.getvalue())
    return path


def w_doc(path: str, text: str) -> str:
    return build_doc(path, [(text.replace("\n", "\r") + "\r", False)])


def w_xls(path: str, rows: list[list[str]]) -> str:
    shared: list[str] = []
    index: dict[str, int] = {}
    labels: list[int] = []
    grid: list[tuple[int, int]] = []
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            if not value:
                continue
            if value not in index:
                index[value] = len(shared)
                shared.append(value)
            labels.append(index[value])
            grid.append((c, r))
    return build_xls(path, sheets=["명부"], shared=shared,
                     label_indexes=labels, grid=grid)


def w_ppt(path: str, text: str) -> str:
    return build_ppt(path, slides=[b for b in text.split("\n\n") if b.strip()])


#: 텍스트 레이아웃을 담는 포맷.
TEXT_FORMATS = {"txt": w_txt, "docx": w_docx, "pptx": w_pptx, "hwpx": w_hwpx,
                "pdf": w_pdf, "eml": w_eml, "doc": w_doc, "ppt": w_ppt}

#: 표 레이아웃을 담는 포맷.
TABLE_FORMATS = {"csv": w_csv, "xlsx": w_xlsx, "xls": w_xls, "sql": w_sql,
                 "json": w_json, "zip": w_zip}

#: 옵션 의존성이 필요한 포맷 → 필요한 모듈.
OPTIONAL_DEPS = {"pdf": ("reportlab", "pdfplumber")}
