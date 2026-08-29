"""포맷 × 레이아웃 코퍼스 — 같은 개인정보를 수백 가지 형태로 심는다.

패턴 단위 테스트로는 보이지 않는 축이 있다. 값 자체는 멀쩡한데 **셀 분리·
줄바꿈·양식 칸·구분자** 때문에 검출이 죽는다. 실제로 이 코퍼스가 다음을
잡아냈다.

* ``.ppt`` 가 0x0A 를 지워 "성명 김진호" 와 다음 항목이 한 줄로 붙음 → 이름 미탐
* PDF 줄바꿈 이어붙이기가 이름과 다음 항목 머리글을 붙임 → 이름 미탐
* 명부의 ``계좌번호`` 열 값이 머리글과 다른 셀이라 계좌번호 전량 미탐
* 호몰로그 폴딩이 여권번호 접두 ``S`` 를 ``5`` 로 바꿔 여권번호 전량 미탐

정답 값은 체크섬이 맞는 것으로 고정한다 (주민등록번호·사업자등록번호·
카드 Luhn·법인등록번호).
"""
from __future__ import annotations

import csv
import io
import json
import zipfile

from _docfix import build_doc
from _pptfix import build_ppt
from _xlsfix import build_xls

#: 5 명 × 12 항목. 값의 *모양* 을 최대한 흩었다 — 이동전화/시내/대표번호,
#: 도로명/지번/읍면리/광역시/특별자치시·도, 은행별 계좌 자릿수, 카드 4 종 BIN,
#: 복성(남궁), 2000년대 주민등록번호까지.
PEOPLE: list[dict[str, str]] = [
    {"PERSON": "김진호", "RRN": "880101-1234568", "PHONE": "010-3211-9502",
     "ADDRESS": "경기도 남양주시 화도읍 가곡리 11-21",
     "EMAIL": "jinho.kim@example.co.kr",
     "ACCOUNT": "110-123-456789", "CARD": "4111-1111-1111-1111",
     "BUSINESS_REG": "120-81-47521", "PASSPORT": "M12345678",
     "DRIVER_LICENSE": "11-12-345678-01", "VEHICLE": "23가7384",
     "POSTAL_CODE": "12212"},
    {"PERSON": "이하나", "RRN": "950101-2345676", "PHONE": "02-2148-3847",
     "ADDRESS": "서울특별시 강남구 역삼2동 343-1",
     "EMAIL": "hana.lee@example.com",
     "ACCOUNT": "352-0123-4567-89", "CARD": "5555-5555-5555-4444",
     "BUSINESS_REG": "211-87-22658", "PASSPORT": "S98765432",
     "DRIVER_LICENSE": "12-34-567890-12", "VEHICLE": "45나2916",
     "POSTAL_CODE": "06236"},
    {"PERSON": "남궁민", "RRN": "770515-1234565", "PHONE": "1588-7234",
     "ADDRESS": "부산광역시 해운대구 센텀중앙로 55",
     "EMAIL": "sunwoo@example.org",
     "ACCOUNT": "1002-345-678901", "CARD": "3400-0000-0000-009",
     "BUSINESS_REG": "123-45-67891", "PASSPORT": "R12398745",
     "DRIVER_LICENSE": "13-45-678901-23", "VEHICLE": "67다5061",
     "POSTAL_CODE": "48058"},
    {"PERSON": "박서준", "RRN": "020405-3000007", "PHONE": "070-8912-3456",
     "ADDRESS": "세종특별자치시 한누리대로 2130",
     "EMAIL": "seojun.park@corp.co.kr",
     "ACCOUNT": "123-456789-01-234", "CARD": "6011-0009-9013-9424",
     "BUSINESS_REG": "201-23-45671", "PASSPORT": "M87654321",
     "DRIVER_LICENSE": "14-56-789012-34", "VEHICLE": "89라8473",
     "POSTAL_CODE": "30121"},
    {"PERSON": "최유진", "RRN": "991231-2345671", "PHONE": "031-738-4296",
     "ADDRESS": "제주특별자치도 제주시 첨단로 242",
     "EMAIL": "yujin99@example.net",
     "ACCOUNT": "9-4567-8901-23", "CARD": "4000-0566-5566-5556",
     "BUSINESS_REG": "120-81-47521", "PASSPORT": "M11223344",
     "DRIVER_LICENSE": "15-67-890123-45", "VEHICLE": "12마3456",
     "POSTAL_CODE": "63122"},
]

FIELDS = ("PERSON", "RRN", "PHONE", "ADDRESS", "EMAIL", "ACCOUNT", "CARD",
          "BUSINESS_REG", "PASSPORT", "DRIVER_LICENSE", "VEHICLE",
          "POSTAL_CODE")

HEADERS = {"PERSON": "성명", "RRN": "주민등록번호", "PHONE": "연락처",
           "ADDRESS": "주소", "EMAIL": "이메일", "ACCOUNT": "계좌번호",
           "CARD": "카드번호", "BUSINESS_REG": "사업자등록번호",
           "PASSPORT": "여권번호", "DRIVER_LICENSE": "운전면허번호",
           "VEHICLE": "차량번호", "POSTAL_CODE": "우편번호"}


# ── 텍스트 레이아웃 ─────────────────────────────────────────────────
def text_label_value() -> str:
    """``라벨: 값`` — 신청서·이력서 양식."""
    out: list[str] = []
    for i, p in enumerate(PEOPLE, 1):
        out.append(f"[{i}번 신청인]")
        out += [f"{HEADERS[f]}: {p[f]}" for f in FIELDS]
        out.append("")
    return "\n".join(out)


def text_label_value_nocolon() -> str:
    """콜론 없이 공백만 — 워드 표를 텍스트로 붙여넣은 형태."""
    return "\n".join(
        "\n".join(f"{HEADERS[f]} {p[f]}" for f in FIELDS) + "\n"
        for p in PEOPLE
    )


def text_fullwidth_colon() -> str:
    """전각 콜론 — 한글 워드프로세서 기본 입력."""
    out: list[str] = []
    for i, p in enumerate(PEOPLE, 1):
        out.append(f"■ {i}번 대상자")
        out += [f"{HEADERS[f]}：{p[f]}" for f in FIELDS]
        out.append("")
    return "\n".join(out)


def text_prose() -> str:
    """자유 서술 — 계약서·보고서. 값이 키워드보다 **앞** 에 오는 자리가 있다."""
    return "\n\n".join(
        f"신청인 {p['PERSON']}(주민등록번호 {p['RRN']})은 "
        f"{p['ADDRESS']}(우편번호 {p['POSTAL_CODE']})에 거주하며, "
        f"연락처는 {p['PHONE']}, 전자우편은 {p['EMAIL']}이다. "
        f"환급금은 {p['ACCOUNT']} 계좌로 입금하며 결제수단은 {p['CARD']}이다. "
        f"사업자등록번호 {p['BUSINESS_REG']}로 등록된 사업장을 운영하고, "
        f"여권번호 {p['PASSPORT']}, 운전면허번호 {p['DRIVER_LICENSE']}, "
        f"차량번호 {p['VEHICLE']}를 신고했다."
        for p in PEOPLE
    )


def text_form_spaced() -> str:
    """양식 칸 입력 — 라벨 글자 사이 공백 + 자릿수 사이 공백. 관공서 서식."""
    out: list[str] = []
    for p in PEOPLE:
        out.append(f"성 명  {p['PERSON']}")
        out.append("주민등록번호  " + " ".join(p["RRN"]))
        out.append(f"연 락 처  {p['PHONE']}")
        out.append(f"주 소  {p['ADDRESS']}")
        out.append(f"우편번호  {p['POSTAL_CODE']}")
        out.append(f"이 메 일  {p['EMAIL']}")
        out.append(f"계좌번호  {p['ACCOUNT']}")
        out.append(f"카드번호  {p['CARD']}")
        out.append(f"사업자등록번호  {p['BUSINESS_REG']}")
        out.append(f"여 권 번 호  {p['PASSPORT']}")
        out.append(f"운전면허번호  {p['DRIVER_LICENSE']}")
        out.append(f"차량번호  {p['VEHICLE']}")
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
        out.append(f"우편번호 {p['POSTAL_CODE']}")
        out.append(f"이메일 {p['EMAIL']}")
        out.append(f"계좌 {p['ACCOUNT']}")
        out.append(f"카드 {p['CARD']}")
        out.append(f"사업자등록번호 {p['BUSINESS_REG']}")
        out.append(f"여권번호 {p['PASSPORT']}")
        out.append(f"운전면허번호 {p['DRIVER_LICENSE']}")
        out.append(f"차량번호 {p['VEHICLE']}")
        out.append("")
    return "\n".join(out)


def text_vertical() -> str:
    """라벨이 한 줄, 값이 다음 줄 — 세로 배치 양식."""
    out: list[str] = []
    for p in PEOPLE:
        for f in FIELDS:
            out.append(HEADERS[f])
            out.append(p[f])
        out.append("")
    return "\n".join(out)


def text_bullet() -> str:
    """글머리표 목록 — 회의록·메모."""
    out: list[str] = []
    for i, p in enumerate(PEOPLE, 1):
        out.append(f"{i}. 대상자 정보")
        out += [f"  - {HEADERS[f]}: {p[f]}" for f in FIELDS]
        out.append("")
    return "\n".join(out)


def text_dot_leader() -> str:
    """점선 채움 — 인쇄 서식에서 흔하다."""
    out: list[str] = []
    for p in PEOPLE:
        out += [f"{HEADERS[f]} {'.' * 12} {p[f]}" for f in FIELDS]
        out.append("")
    return "\n".join(out)


def text_paren() -> str:
    """괄호 안 값 — ``성명(김진호)``."""
    return "\n".join(
        " ".join(f"{HEADERS[f]}({p[f]})" for f in FIELDS) + "\n"
        for p in PEOPLE
    )


def text_equals() -> str:
    """``키=값`` — 설정 파일·로그 필드."""
    return "\n".join(
        "\n".join(f"{HEADERS[f]}={p[f]}" for f in FIELDS) + "\n"
        for p in PEOPLE
    )


def text_semicolon_inline() -> str:
    """한 줄에 세미콜론으로 전부 — 로그 한 줄."""
    return "\n".join(
        "; ".join(f"{HEADERS[f]}={p[f]}" for f in FIELDS)
        for p in PEOPLE
    )


def text_quoted() -> str:
    """따옴표로 감싼 값 — 코드·설정에 박힌 개인정보."""
    return "\n".join(
        "\n".join(f'"{HEADERS[f]}": "{p[f]}"' for f in FIELDS) + "\n"
        for p in PEOPLE
    )


def text_indented() -> str:
    """탭 들여쓰기 — 트리 구조 메모."""
    out: list[str] = []
    for i, p in enumerate(PEOPLE, 1):
        out.append(f"대상자 {i}")
        out += [f"\t{HEADERS[f]}\t{p[f]}" for f in FIELDS]
        out.append("")
    return "\n".join(out)


def text_slash_separated() -> str:
    """슬래시 구분 — 명함·서명란 한 줄 표기."""
    return "\n".join(
        " / ".join(f"{HEADERS[f]} {p[f]}" for f in FIELDS)
        for p in PEOPLE
    )


TEXT_LAYOUTS = {
    "label_value": text_label_value,
    "label_value_nocolon": text_label_value_nocolon,
    "fullwidth_colon": text_fullwidth_colon,
    "prose": text_prose,
    "form_spaced": text_form_spaced,
    "wrapped": text_wrapped,
    "vertical": text_vertical,
    "bullet": text_bullet,
    "dot_leader": text_dot_leader,
    "paren": text_paren,
    "equals": text_equals,
    "semicolon_inline": text_semicolon_inline,
    "quoted": text_quoted,
    "indented": text_indented,
    "slash_separated": text_slash_separated,
}


# ── 표 레이아웃 ─────────────────────────────────────────────────────
def rows_table() -> list[list[str]]:
    """사람이 행, 항목이 열 — 가장 흔한 명부."""
    return [[HEADERS[f] for f in FIELDS]] + [
        [p[f] for f in FIELDS] for p in PEOPLE
    ]


def rows_transposed() -> list[list[str]]:
    """항목이 행, 사람이 열 — 카드형 양식."""
    return [[HEADERS[f]] + [p[f] for p in PEOPLE] for f in FIELDS]


def rows_with_title() -> list[list[str]]:
    """제목·작성일 행이 머리글 위에 붙은 형태 — 결재 문서에서 흔하다."""
    width = len(FIELDS)
    pad = [""] * (width - 1)
    return [["2026년 상반기 대상자 명부"] + pad,
            ["작성일 2026-08-29"] + pad,
            [""] * width] + rows_table()


def rows_blank_separated() -> list[list[str]]:
    """레코드 사이에 빈 행 — 사람이 보기 좋게 띄운 엑셀."""
    out = [[HEADERS[f] for f in FIELDS]]
    for p in PEOPLE:
        out.append([p[f] for f in FIELDS])
        out.append([""] * len(FIELDS))
    return out


def rows_two_blocks() -> list[list[str]]:
    """한 파일에 표 두 개 — 부서별로 끊어 놓은 명부."""
    header = [HEADERS[f] for f in FIELDS]
    half = len(PEOPLE) // 2 or 1
    return (
        [["영업1팀"] + [""] * (len(FIELDS) - 1)]
        + [header] + [[p[f] for f in FIELDS] for p in PEOPLE[:half]]
        + [[""] * len(FIELDS)]
        + [["영업2팀"] + [""] * (len(FIELDS) - 1)]
        + [header] + [[p[f] for f in FIELDS] for p in PEOPLE[half:]]
    )


def rows_extra_columns() -> list[list[str]]:
    """알아볼 수 없는 열(연번·구분·비고)이 섞인 표 — 실제 명부의 기본형."""
    header = ["연번"] + [HEADERS[f] for f in FIELDS] + ["구분", "비고"]
    return [header] + [
        [str(i)] + [p[f] for f in FIELDS] + ["정규직", "재직 중"]
        for i, p in enumerate(PEOPLE, 1)
    ]


def rows_repeated_header() -> list[list[str]]:
    """페이지마다 머리글이 반복되는 인쇄용 표."""
    header = [HEADERS[f] for f in FIELDS]
    out: list[list[str]] = []
    for p in PEOPLE:
        out.append(header)
        out.append([p[f] for f in FIELDS])
    return out


def rows_partial() -> list[list[str]]:
    """빈 칸이 섞인 표 — 미기재 항목이 있는 실제 명부."""
    header = [HEADERS[f] for f in FIELDS]
    out = [header]
    for index, p in enumerate(PEOPLE):
        row = [p[f] for f in FIELDS]
        if index % 2:
            row[-1] = ""          # 우편번호 미기재
        out.append(row)
    return out


TABLE_LAYOUTS = {
    "table": rows_table,
    "transposed": rows_transposed,
    "with_title": rows_with_title,
    "blank_separated": rows_blank_separated,
    "two_blocks": rows_two_blocks,
    "extra_columns": rows_extra_columns,
    "repeated_header": rows_repeated_header,
    "partial": rows_partial,
}

#: 레코드 구조를 가정하는 포맷(JSON/XML/SQL)은 머리글 행이 하나뿐인 표만
#: 표현할 수 있다. 제목 행·두 블록 같은 배치는 원래 존재하지 않는다.
RECORD_LAYOUTS = ("table", "transposed", "extra_columns", "partial")


def expected_counts(layout: str) -> dict[str, int]:
    """레이아웃별 기대 건수. 대부분 사람 수와 같다."""
    counts = {field: len(PEOPLE) for field in FIELDS}
    if layout == "partial":
        # 홀수 번째 사람의 우편번호를 비워 둔다 (미기재 항목이 있는 명부).
        counts["POSTAL_CODE"] = sum(1 for i in range(len(PEOPLE)) if not i % 2)
    return counts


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


def w_tsv(path: str, rows: list[list[str]]) -> str:
    with open(path, "w", encoding="utf-8", newline="") as f:
        csv.writer(f, delimiter="\t").writerows(rows)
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
    blocks = [b for b in text.split("\n\n") if b.strip()] or [text]
    with zipfile.ZipFile(path, "w") as z:
        for i, body in enumerate(blocks, 1):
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
    c.setFont("HYSMyeongJo-Medium", 9)
    y = 800
    # PDF 에는 탭이 없다 — 편집기가 좌표로 벌려 놓고, 추출하면 공백으로 나온다.
    for line in text.replace("\t", "    ").split("\n"):
        if y < 40:
            c.showPage()
            c.setFont("HYSMyeongJo-Medium", 9)
            y = 800
        c.drawString(40, y, line)
        y -= 12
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


def w_xml(path: str, rows: list[list[str]]) -> str:
    header, *data = rows
    records = "".join(
        "<record>" + "".join(
            f"<field name=\"{_esc(h)}\">{_esc(v)}</field>"
            for h, v in zip(header, row)) + "</record>"
        for row in data
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(f'<?xml version="1.0" encoding="UTF-8"?><members>{records}</members>')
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
    blocks = [b for b in text.split("\n\n") if b.strip()] or [text]
    return build_ppt(path, slides=blocks)


#: 텍스트 레이아웃을 담는 포맷. 같은 컨테이너를 확장자만 바꿔 넣은 항목은
#: **라우팅** 을 함께 검증한다 — 매크로 문서(.docm)가 plain reader 로 떨어지면
#: ZIP 바이너리를 텍스트로 읽어 안의 개인정보를 통째로 놓친다.
TEXT_FORMATS = {
    "txt": w_txt, "md": w_txt, "log": w_txt,
    "docx": w_docx, "docm": w_docx, "dotx": w_docx,
    "pptx": w_pptx, "pptm": w_pptx, "potx": w_pptx,
    "hwpx": w_hwpx, "pdf": w_pdf, "eml": w_eml,
    "doc": w_doc, "ppt": w_ppt,
}

#: 표 레이아웃을 담는 포맷.
TABLE_FORMATS = {
    "csv": w_csv, "tsv": w_tsv,
    "xlsx": w_xlsx, "xlsm": w_xlsx, "xltx": w_xlsx, "xls": w_xls,
    "sql": w_sql, "json": w_json, "xml": w_xml,
    "zip": w_zip, "jar": w_zip, "dump": w_sql, "bak": w_sql,
}

#: 레코드 구조를 가정해 일부 레이아웃만 표현할 수 있는 포맷.
RECORD_FORMATS = frozenset({"sql", "json", "xml", "dump", "bak"})

#: 옵션 의존성이 필요한 포맷 → 필요한 모듈.
OPTIONAL_DEPS = {"pdf": ("reportlab", "pdfplumber")}


def cases() -> list[tuple[str, str]]:
    """측정할 (포맷, 레이아웃) 조합 전체."""
    out = [(fmt, layout) for layout in TEXT_LAYOUTS for fmt in TEXT_FORMATS]
    for layout in TABLE_LAYOUTS:
        for fmt in TABLE_FORMATS:
            if fmt in RECORD_FORMATS and layout not in RECORD_LAYOUTS:
                continue
            out.append((fmt, layout))
    return out


def write(fmt: str, layout: str, path: str) -> str:
    if layout in TEXT_LAYOUTS:
        return TEXT_FORMATS[fmt](path, TEXT_LAYOUTS[layout]())
    return TABLE_FORMATS[fmt](path, TABLE_LAYOUTS[layout]())
