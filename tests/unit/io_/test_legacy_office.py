"""구형 오피스 파서 — .doc / .xls / .ppt.

국내 사무 PC 에 아직 다수 남아 있는 포맷이고, 이걸 못 읽으면 그만큼이
점검 사각지대가 된다. 픽스처는 명세대로 조립해 만든다 (``_cfb`` 참고).
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _docfix import build_doc, build_simple_doc  # noqa: E402
from _pptfix import build_ppt  # noqa: E402
from _xlsfix import build_xls, sst_records  # noqa: E402

from ko_pii.detect import detect_all  # noqa: E402
from ko_pii.io_ import doc, ppt, read_text, xls  # noqa: E402


class TestDoc:
    def test_piece_table_mixed_encodings(self, tmp_path):
        """압축(8비트)과 UTF-16 조각이 섞여도 순서대로 이어져야 한다."""
        p = build_doc(str(tmp_path / "a.doc"), [
            ("Employee roster\r", True),
            ("성명 홍길동\r", False),
            ("Phone 010-1234-5678\r", True),
            ("주소 서울특별시 강남구\r", False),
        ])
        text = doc.read_text(p)
        assert "Employee roster" in text
        assert "홍길동" in text
        assert "010-1234-5678" in text
        assert text.index("Employee") < text.index("홍길동") < text.index("Phone")

    def test_layout_order_differs_from_logical_order(self, tmp_path):
        """조각표를 무시하고 순차로 읽는 구현은 여기서 순서가 뒤집힌다."""
        p = build_doc(str(tmp_path / "r.doc"),
                      [("첫번째\r", False), ("두번째\r", False), ("세번째\r", False)],
                      reverse_layout=True)
        text = doc.read_text(p)
        assert text.index("첫번째") < text.index("두번째") < text.index("세번째")

    def test_paragraph_marks_become_newlines(self, tmp_path):
        p = build_doc(str(tmp_path / "n.doc"), [("가\r나\r", False)])
        assert doc.read_text(p) == "가\n나\n"

    def test_cell_marks_become_tabs(self, tmp_path):
        p = build_doc(str(tmp_path / "t.doc"), [("이름\x07번호\x07\r", False)])
        assert doc.read_text(p) == "이름\t번호\t\n"

    def test_field_codes_are_dropped(self, tmp_path):
        """필드 코드(HYPERLINK 등)는 본문이 아니라 지시문이다."""
        p = build_doc(str(tmp_path / "f.doc"),
                      [("\x13 HYPERLINK \\l x \x14보이는 글자\x15\r", False)])
        text = doc.read_text(p)
        assert "보이는 글자" in text and "HYPERLINK" not in text

    def test_simple_document_without_piece_table(self, tmp_path):
        p = build_simple_doc(str(tmp_path / "s.doc"), "Simple body\r")
        assert doc.read_text(p).strip() == "Simple body"

    @pytest.mark.parametrize("use_1table", [True, False])
    def test_both_table_streams(self, tmp_path, use_1table):
        p = build_doc(str(tmp_path / f"{use_1table}.doc"),
                      [("본문\r", False)], use_1table=use_1table)
        assert "본문" in doc.read_text(p)

    def test_clx_without_prc_prefix(self, tmp_path):
        p = build_doc(str(tmp_path / "np.doc"), [("Prc 없음\r", False)],
                      with_prc=False)
        assert "Prc 없음" in doc.read_text(p)

    def test_encrypted_document_is_reported(self, tmp_path):
        """암호 문서를 조용히 빈 결과로 넘기면 '깨끗함'으로 오집계된다."""
        p = build_doc(str(tmp_path / "e.doc"), [("x", True)], encrypted=True)
        with pytest.raises(ValueError, match="encrypted"):
            doc.read_text(p)

    def test_not_a_word_document(self, tmp_path):
        from _cfb import write_cfb

        p = write_cfb(str(tmp_path / "bad.doc"), {"WordDocument": b"\x00" * 600})
        with pytest.raises(ValueError):
            doc.read_text(p)

    def test_missing_stream(self, tmp_path):
        from _cfb import write_cfb

        p = write_cfb(str(tmp_path / "none.doc"), {"Other": b"x" * 100})
        with pytest.raises(ValueError, match="WordDocument"):
            doc.read_text(p)

    def test_pii_survives_extraction(self, tmp_path):
        p = build_doc(str(tmp_path / "pii.doc"),
                      [("홍길동 951230-1850431 010-1234-5678\r", False)])
        labels = {d.label for d in detect_all(read_text(p), exclude=["URL", "IP"])}
        assert {"PERSON", "RRN", "PHONE"} <= labels


class TestXls:
    def test_shared_strings_and_sheet_names(self, tmp_path):
        p = build_xls(str(tmp_path / "a.xls"), sheets=["급여대장", "비고"],
                      shared=["성명", "홍길동", "951230-1850431"],
                      label_indexes=[0, 1, 2])
        text = xls.read_text(p)
        assert "급여대장" in text and "홍길동" in text and "951230-1850431" in text

    def test_string_split_across_continue_boundary(self, tmp_path):
        """CONTINUE 경계 뒤 grbit 재해석을 놓치면 한글 열이 통째로 깨진다."""
        shared = ["성명", "주민등록번호", "홍길동", "951230-1850431",
                  "김철수", "900202-2234567"]
        blob = sst_records(shared)[0]
        # SST 본문 한복판 — 문자열 내부를 가르는 위치
        split = len(blob) // 2
        p = build_xls(str(tmp_path / "c.xls"), sheets=["S"], shared=shared,
                      label_indexes=list(range(len(shared))), split_sst_at=split)
        text = xls.read_text(p)
        assert "김철수" in text and "900202-2234567" in text

    def test_inline_label_record(self, tmp_path):
        p = build_xls(str(tmp_path / "l.xls"), sheets=["S"], shared=["x"],
                      label_indexes=[0], inline_labels=["직접 문자열"])
        assert "직접 문자열" in xls.read_text(p)

    def test_numbers_are_not_floated(self, tmp_path):
        """사번·전화가 숫자 셀이면 '1012345678.0' 이 되어 패턴이 어긋난다."""
        p = build_xls(str(tmp_path / "n.xls"), sheets=["S"], shared=["x"],
                      label_indexes=[0], numbers=[1012345678.0])
        text = xls.read_text(p)
        assert "1012345678" in text and "1012345678.0" not in text

    def test_encrypted_workbook_is_reported(self, tmp_path):
        p = build_xls(str(tmp_path / "e.xls"), sheets=["S"], shared=["x"],
                      label_indexes=[0], encrypted=True)
        with pytest.raises(ValueError, match="encrypted"):
            xls.read_text(p)

    def test_biff5_book_stream(self, tmp_path):
        p = build_xls(str(tmp_path / "b.xls"), sheets=["S"], shared=["구버전"],
                      label_indexes=[0], stream_name="Book")
        assert "구버전" in xls.read_text(p)

    def test_missing_workbook_stream(self, tmp_path):
        from _cfb import write_cfb

        p = write_cfb(str(tmp_path / "none.xls"), {"Other": b"x" * 100})
        with pytest.raises(ValueError, match="Workbook"):
            xls.read_text(p)

    def test_truncated_record_stops_cleanly(self, tmp_path):
        from _cfb import write_cfb
        from _xlsfix import BOUNDSHEET, rec, unicode_string

        body = rec(BOUNDSHEET, b"\x00" * 6 + unicode_string("시트"))
        # 헤더만 있고 본문이 잘린 레코드를 덧붙인다
        p = write_cfb(str(tmp_path / "tr.xls"),
                      {"Workbook": body + b"\xfd\x00\x40\x00\x01"})
        assert "시트" in xls.read_text(p)

    def test_pii_survives_extraction(self, tmp_path):
        p = build_xls(str(tmp_path / "pii.xls"), sheets=["명부"],
                      shared=["홍길동", "951230-1850431", "010-1234-5678"],
                      label_indexes=[0, 1, 2])
        labels = {d.label for d in detect_all(read_text(p), exclude=["URL", "IP"])}
        assert {"PERSON", "RRN", "PHONE"} <= labels


class TestPpt:
    def test_slide_text(self, tmp_path):
        p = build_ppt(str(tmp_path / "a.ppt"), slides=["2026년 사업계획", "담당 홍길동"])
        text = ppt.read_text(p)
        assert "2026년 사업계획" in text and "홍길동" in text

    def test_speaker_notes_included(self, tmp_path):
        """노트란의 참석자 연락처가 실무에서 가장 흔한 누락 지점."""
        p = build_ppt(str(tmp_path / "n.ppt"), slides=["개요"],
                      notes=["참석자 김철수 010-9999-8888"])
        assert "010-9999-8888" in ppt.read_text(p)

    def test_ascii_text_bytes_atom(self, tmp_path):
        p = build_ppt(str(tmp_path / "b.ppt"), slides=["한글"],
                      ascii_slides=["Contact 010-1234-5678"])
        assert "010-1234-5678" in ppt.read_text(p)

    def test_deeply_nested_containers(self, tmp_path):
        p = build_ppt(str(tmp_path / "d.ppt"), slides=["깊은 본문"], nested_depth=10)
        assert "깊은 본문" in ppt.read_text(p)

    def test_encrypted_presentation_is_reported(self, tmp_path):
        p = build_ppt(str(tmp_path / "e.ppt"), slides=["x"], encrypted=True)
        with pytest.raises(ValueError, match="encrypted"):
            ppt.read_text(p)

    def test_missing_stream(self, tmp_path):
        from _cfb import write_cfb

        p = write_cfb(str(tmp_path / "none.ppt"), {"Other": b"x" * 100})
        with pytest.raises(ValueError, match="PowerPoint"):
            ppt.read_text(p)

    def test_pii_survives_extraction(self, tmp_path):
        p = build_ppt(str(tmp_path / "pii.ppt"), slides=["발표자 홍길동"],
                      notes=["연락처 010-1234-5678"])
        labels = {d.label for d in detect_all(read_text(p), exclude=["URL", "IP"])}
        assert {"PERSON", "PHONE"} <= labels


class TestDispatcherRouting:
    def test_doc_routes(self, tmp_path):
        p = build_doc(str(tmp_path / "x.doc"), [("라우팅 확인\r", False)])
        assert "라우팅 확인" in read_text(p)

    def test_xls_routes(self, tmp_path):
        p = build_xls(str(tmp_path / "x.xls"), sheets=["S"], shared=["라우팅"],
                      label_indexes=[0])
        assert "라우팅" in read_text(p)

    def test_ppt_routes(self, tmp_path):
        p = build_ppt(str(tmp_path / "x.ppt"), slides=["라우팅"])
        assert "라우팅" in read_text(p)

    def test_extensions_registered(self):
        from ko_pii.io_ import SUPPORTED_EXTENSIONS

        assert {".doc", ".xls", ".ppt"} <= set(SUPPORTED_EXTENSIONS)
