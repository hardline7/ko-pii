"""PPTX (Microsoft PowerPoint OOXML) 텍스트 추출 — stdlib only.

PPTX 는 DOCX 와 같은 ZIP + XML 구조지만 본문이 슬라이드별로 쪼개져 있다::

    ppt/slides/slide1.xml, slide2.xml, ...        슬라이드 본문 (도형·표 안의 텍스트)
    ppt/notesSlides/notesSlide1.xml, ...          발표자 노트
    docProps/core.xml                             작성자·수정자 메타

텍스트는 DrawingML 의 ``<a:t>`` 요소에 들어 있고 ``<a:p>`` 가 문단 경계다
(DOCX 의 ``<w:t>`` / ``<w:p>`` 에 대응).

발표자 노트를 포함하는 이유: 사내 발표자료의 노트란에 참석자 명단·연락처가
그대로 남아 있는 경우가 잦다. 슬라이드 본문만 읽으면 이를 놓친다.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile

# slideN.xml / notesSlideN.xml 의 N 을 뽑아 숫자 순으로 정렬하기 위한 패턴.
# 사전순으로 두면 slide10 이 slide2 앞에 와 텍스트 순서가 뒤엉킨다.
_INDEX_RE = re.compile(r"(\d+)\.xml$")


def _sort_key(name: str) -> tuple[int, str]:
    m = _INDEX_RE.search(name)
    return (int(m.group(1)) if m else 0, name)


def _extract_from_xml(xml_bytes: bytes) -> list[str]:
    """DrawingML 텍스트 추출 — ``<a:t>`` 는 텍스트, ``<a:p>`` 는 문단 경계."""
    parts: list[str] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return parts
    for elem in root.iter():
        local = elem.tag.split("}", 1)[-1]
        if local == "t" and elem.text:
            parts.append(elem.text)
        elif local == "br":
            parts.append("\n")
        elif local == "p":
            parts.append("\n")
    return parts


def _extract_metadata(xml_bytes: bytes) -> dict[str, str]:
    """docProps/core.xml 의 작성자·수정자·제목 추출 (docx.py 와 동일 규약)."""
    meta: dict[str, str] = {}
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return meta
    local_keys = {"creator", "lastModifiedBy", "title", "subject", "keywords"}
    for elem in root.iter():
        local = elem.tag.split("}", 1)[-1]
        if local in local_keys and elem.text:
            meta[local] = elem.text
    return meta


def read_text(path: str) -> str:
    out: list[str] = []
    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        # 메타데이터 — 작성자·수정자가 PII 인 경우가 잦음
        if "docProps/core.xml" in names:
            meta = _extract_metadata(zf.read("docProps/core.xml"))
            for key in ("creator", "lastModifiedBy", "title", "subject"):
                if key in meta:
                    out.append(f"[메타:{key}] {meta[key]}\n")

        slides = sorted(
            (n for n in names
             if n.startswith("ppt/slides/slide") and n.endswith(".xml")),
            key=_sort_key,
        )
        notes = sorted(
            (n for n in names
             if n.startswith("ppt/notesSlides/notesSlide") and n.endswith(".xml")),
            key=_sort_key,
        )
        for name in slides + notes:
            out.extend(_extract_from_xml(zf.read(name)))
            out.append("\n")
    return "".join(out)
