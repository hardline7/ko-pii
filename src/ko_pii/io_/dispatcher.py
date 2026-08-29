"""확장자 기반 자동 디스패처."""
from __future__ import annotations

import os

from ko_pii.io_ import csv_reader, docx, hwpx, plain, pptx, xlsx

SUPPORTED_EXTENSIONS: tuple[str, ...] = (
    ".txt", ".md", ".log",
    ".csv", ".tsv",
    ".hwpx", ".hwp",              # 한컴 (신/구)
    ".docx", ".docm", ".dotx",    # Word OOXML — 매크로 사용 문서·서식 포함
    ".xlsx", ".xlsm", ".xltx",    # Excel OOXML — 동일
    ".pptx", ".pptm", ".potx",    # PowerPoint OOXML — 동일
    ".doc", ".xls", ".ppt",       # 97-2003 OLE — 국내 사무 PC 에 여전히 다수
    ".pdf",
    ".zip", ".egg", ".jar", ".alz",   # 압축 (1단계 재귀)
    ".eml", ".msg",                   # 로컬 저장 메일
    ".json", ".xml", ".sql", ".dump", ".bak",   # 구조화 텍스트·DB 덤프
)

#: OOXML 계열은 확장자만 다르고 내부 구조가 같다 — 하나의 reader 로 처리.
#: 매크로 사용 문서(.xlsm/.docm/.pptm)와 서식 파일(.xltx/.dotx/.potx)이
#: 라우팅에서 빠져 있으면 plain reader 로 떨어져 ZIP 바이너리를 텍스트로
#: 읽게 되고, 결과적으로 그 안의 PII 를 전부 놓친다.
_WORD_EXTENSIONS = frozenset({".docx", ".docm", ".dotx"})
_EXCEL_EXTENSIONS = frozenset({".xlsx", ".xlsm", ".xltx"})
_POWERPOINT_EXTENSIONS = frozenset({".pptx", ".pptm", ".potx"})

#: 압축 — 한 단계만 풀고 안의 문서를 다시 검사한다.
_ARCHIVE_EXTENSIONS = frozenset({".zip", ".egg", ".jar", ".war", ".alz",
                                 ".7z", ".rar"})
#: 로컬 저장 메일 — 본문·수신자·첨부.
_MAIL_EXTENSIONS = frozenset({".eml", ".msg"})
#: 구조화 텍스트와 DB 덤프. 대용량이라 스트리밍으로 읽는다.
_DUMP_EXTENSIONS = frozenset({".json", ".xml", ".sql", ".dump", ".bak"})


def read_text(path: str) -> str:
    """파일 확장자에 따라 적절한 reader 로 텍스트를 반환.

    HWP 5.x / PDF / 구형 오피스(.doc/.xls/.ppt) / .msg 는 optional extras
    (``pip install ko-pii[file]``) 가 필요하며, 미설치 시 명시적 ImportError 를
    발생시킨다 — 스캐너가 이를 ``parser_missing`` 으로 집계해야 "검사했는데
    깨끗함"과 구분된다.
    """
    from ko_pii.io_.text_normalizer import normalize_for_detection

    ext = os.path.splitext(path)[1].lower()
    if ext == ".hwpx":
        raw = hwpx.read_text(path)
    elif ext == ".hwp":
        from ko_pii.io_ import hwp
        raw = hwp.read_text(path)
    elif ext == ".pdf":
        from ko_pii.io_ import pdf
        raw = pdf.read_text(path)
    elif ext in _WORD_EXTENSIONS:
        raw = docx.read_text(path)
    elif ext in _EXCEL_EXTENSIONS:
        raw = xlsx.read_text(path)
    elif ext in _POWERPOINT_EXTENSIONS:
        raw = pptx.read_text(path)
    elif ext == ".doc":
        from ko_pii.io_ import doc
        raw = doc.read_text(path)
    elif ext == ".xls":
        from ko_pii.io_ import xls
        raw = xls.read_text(path)
    elif ext == ".ppt":
        from ko_pii.io_ import ppt
        raw = ppt.read_text(path)
    elif ext in _ARCHIVE_EXTENSIONS:
        from ko_pii.io_ import archive
        raw = archive.read_text(path)
    elif ext in _MAIL_EXTENSIONS:
        from ko_pii.io_ import mail
        raw = mail.read_text(path)
    elif ext in _DUMP_EXTENSIONS:
        from ko_pii.io_ import dump
        raw = dump.read_text(path)
    elif ext in (".csv", ".tsv"):
        raw = csv_reader.read_text(path)
    else:
        raw = plain.read_text(path)
    # 셀 줄바꿈/래핑(하이픈+개행 `-\n`, 순수 개행 등)으로 쪼개진 PII 를 검출 전에
    # 복원 — *모든 포맷* 공통. 이전엔 pdf.read_text 만 적용돼 xlsx/csv/hwpx/docx
    # 에서 줄바꿈으로 분리된 RRN/전화/카드가 평문 누출됐다. (pdf 는 내부에서도
    # 적용하나 _MID_PII_NEWLINE 은 idempotent.)
    # 한글 줄바꿈 이어붙이기는 *줄맞춤* 인 PDF 에서만 옳다. 표·명부·슬라이드
    # 처럼 줄바꿈이 레코드 구분자인 포맷에 적용하면 한 열짜리 성명 명부가
    # 한 덩어리로 붙어 이름이 전부 사라진다.
    normalized, _ = normalize_for_detection(raw, join_korean_wrap=(ext == ".pdf"))
    return normalized


def read_records(path: str) -> list[dict[str, str]]:
    """CSV/TSV/XLSX 같은 표 형식만 의미가 있는 정형 reader.

    그 외 포맷은 빈 리스트 반환 — 호출자가 분기 처리.
    """
    ext = os.path.splitext(path)[1].lower()
    if ext in (".csv", ".tsv"):
        return csv_reader.read_records(path)
    if ext in _EXCEL_EXTENSIONS:
        return xlsx.read_records(path)
    return []
