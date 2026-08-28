"""PPTX reader — 슬라이드 본문 · 발표자 노트 · 메타데이터 추출."""
from __future__ import annotations

import zipfile

import pytest

from ko_pii.io_ import pptx, read_text

_A = "http://schemas.openxmlformats.org/drawingml/2006/main"


def _slide_xml(paragraphs: list[str]) -> bytes:
    body = "".join(
        f'<a:p xmlns:a="{_A}"><a:r><a:t>{text}</a:t></a:r></a:p>'
        for text in paragraphs
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'
        f' xmlns:a="{_A}"><p:cSld><p:spTree>{body}</p:spTree></p:cSld></p:sld>'
    ).encode("utf-8")


def _core_xml(creator: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cp:coreProperties'
        ' xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
        ' xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:creator>{creator}</dc:creator>"
        "</cp:coreProperties>"
    ).encode("utf-8")


def _build_pptx(path, slides, notes=None, creator=None) -> str:
    with zipfile.ZipFile(path, "w") as zf:
        if creator:
            zf.writestr("docProps/core.xml", _core_xml(creator))
        for i, paragraphs in enumerate(slides, start=1):
            zf.writestr(f"ppt/slides/slide{i}.xml", _slide_xml(paragraphs))
        for i, paragraphs in enumerate(notes or [], start=1):
            zf.writestr(f"ppt/notesSlides/notesSlide{i}.xml", _slide_xml(paragraphs))
    return str(path)


class TestPptxReadText:
    def test_slide_body(self, tmp_path):
        p = _build_pptx(tmp_path / "a.pptx", [["2026년 사업계획", "발표자 홍길동"]])
        text = pptx.read_text(p)
        assert "2026년 사업계획" in text
        assert "발표자 홍길동" in text

    def test_speaker_notes_included(self, tmp_path):
        """발표자 노트란의 연락처는 실무에서 흔한 누락 지점."""
        p = _build_pptx(
            tmp_path / "b.pptx",
            slides=[["개요"]],
            notes=[["문의 010-1234-5678"]],
        )
        text = pptx.read_text(p)
        assert "010-1234-5678" in text

    def test_metadata_creator(self, tmp_path):
        p = _build_pptx(tmp_path / "c.pptx", [["본문"]], creator="김철수")
        text = pptx.read_text(p)
        assert "김철수" in text

    def test_slide_order_is_numeric_not_lexicographic(self, tmp_path):
        """slide10 이 slide2 앞에 오면 안 된다."""
        slides = [[f"슬라이드{i}"] for i in range(1, 12)]
        p = _build_pptx(tmp_path / "d.pptx", slides)
        text = pptx.read_text(p)
        assert text.index("슬라이드2") < text.index("슬라이드10")

    def test_paragraphs_are_separated(self, tmp_path):
        """문단이 이어붙어 없던 토큰이 생기면 안 된다."""
        p = _build_pptx(tmp_path / "e.pptx", [["010", "1234"]])
        text = pptx.read_text(p)
        assert "0101234" not in text

    def test_malformed_xml_is_skipped_not_raised(self, tmp_path):
        path = tmp_path / "f.pptx"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("ppt/slides/slide1.xml", b"<not-closed")
            zf.writestr("ppt/slides/slide2.xml", _slide_xml(["정상 슬라이드"]))
        text = pptx.read_text(str(path))
        assert "정상 슬라이드" in text

    def test_empty_presentation(self, tmp_path):
        path = tmp_path / "g.pptx"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("[Content_Types].xml", b"<Types/>")
        assert pptx.read_text(str(path)) == ""

    def test_not_a_zip_raises(self, tmp_path):
        path = tmp_path / "h.pptx"
        path.write_bytes(b"not a zip at all")
        with pytest.raises(zipfile.BadZipFile):
            pptx.read_text(str(path))


class TestDispatcherRouting:
    @pytest.mark.parametrize("ext", [".pptx", ".pptm", ".potx"])
    def test_powerpoint_extensions_route_to_pptx(self, tmp_path, ext):
        p = _build_pptx(tmp_path / f"deck{ext}", [["주민번호 880101-1234568"]])
        assert "880101-1234568" in read_text(p)

    @pytest.mark.parametrize("ext", [".xlsm", ".xltx"])
    def test_macro_excel_routes_to_xlsx_reader(self, tmp_path, ext):
        """라우팅이 빠지면 plain reader 가 ZIP 바이너리를 읽어 PII 를 통째로 놓친다."""
        p = _build_xlsx(tmp_path / f"book{ext}", ["연락처", "010-9876-5432"])
        assert "010-9876-5432" in read_text(p)

    @pytest.mark.parametrize("ext", [".docm", ".dotx"])
    def test_macro_word_routes_to_docx_reader(self, tmp_path, ext):
        p = _build_docx(tmp_path / f"doc{ext}", "이메일 hong@example.com")
        assert "hong@example.com" in read_text(p)


_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _build_xlsx(path, values: list[str]) -> str:
    rows = "".join(
        f'<row r="{i}"><c r="A{i}" t="inlineStr"><is><t>{v}</t></is></c></row>'
        for i, v in enumerate(values, start=1)
    )
    sheet = (
        f'<worksheet xmlns="{_MAIN}"><sheetData>{rows}</sheetData></worksheet>'
    ).encode("utf-8")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return str(path)


def _build_docx(path, text: str) -> str:
    doc = (
        f'<w:document xmlns:w="{_W}"><w:body><w:p><w:r><w:t>{text}</w:t>'
        "</w:r></w:p></w:body></w:document>"
    ).encode("utf-8")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", doc)
    return str(path)
