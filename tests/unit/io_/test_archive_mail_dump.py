"""압축 · 메일 · DB 덤프 파서.

정리한다고 zip 으로 묶어둔 명부, 메일 첨부로 오간 명단, 개발 PC 의 운영
DB 덤프 — 셋 다 점검에서 자주 빠지는 축이다. 동시에 압축 폭탄과 대용량
덤프는 스캔 자체를 멈춰 세울 수 있어 상한이 반드시 필요하다.
"""
from __future__ import annotations

import email.message
import os
import struct
import sys
import zipfile
import zlib

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cfb import write_cfb  # noqa: E402

from ko_pii.detect import detect_all  # noqa: E402
from ko_pii.io_ import archive, dump, mail, read_text  # noqa: E402

ROSTER = "이름,주민등록번호\n" + "\n".join(
    f"홍길{i},95123{i % 9}-1850431" for i in range(6)
)


# ── 압축 ─────────────────────────────────────────────────────────
class TestArchive:
    def _zip(self, path, members: dict[str, bytes]) -> str:
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in members.items():
                zf.writestr(name, data)
        return str(path)

    def test_reads_inner_documents(self, tmp_path):
        p = self._zip(tmp_path / "a.zip", {"명부.csv": ROSTER.encode()})
        text = archive.read_text(p)
        assert "홍길0" in text and "951230-1850431" in text
        assert "명부.csv" in text  # 어느 파일에서 나왔는지 알 수 있어야 한다

    def test_ignores_unscannable_members(self, tmp_path):
        p = self._zip(tmp_path / "b.zip", {
            "명부.csv": ROSTER.encode(),
            "사진.jpg": b"\xff\xd8\xff" + b"\x00" * 100,
            "프로그램.exe": b"MZ" + b"\x00" * 100,
        })
        text = archive.read_text(p)
        assert "951230-1850431" in text
        assert "사진.jpg" not in text

    def test_nested_archive_is_not_recursed(self, tmp_path):
        """중첩 압축까지 풀면 폭탄에 그대로 노출된다 — 한 단계 원칙."""
        inner = tmp_path / "inner.zip"
        self._zip(inner, {"깊은명부.csv": ROSTER.encode()})
        p = self._zip(tmp_path / "outer.zip", {"inner.zip": inner.read_bytes()})
        assert "951230-1850431" not in archive.read_text(p)

    def test_member_size_limit(self, tmp_path):
        path = tmp_path / "big.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("huge.txt", b"A" * (archive.MAX_MEMBER_BYTES + 1))
        with pytest.raises(archive.ArchiveLimitExceeded, match="너무 큽니다"):
            archive.read_text(str(path))

    def test_compression_ratio_limit(self, tmp_path):
        """압축 폭탄 — 상한을 넘으면 조용히 넘어가지 않고 알린다."""
        path = tmp_path / "bomb.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bomb.txt", b"\x00" * (1024 * 1024))
        with pytest.raises(archive.ArchiveLimitExceeded):
            archive.read_text(str(path))

    def test_member_count_limit(self, tmp_path):
        path = tmp_path / "many.zip"
        with zipfile.ZipFile(path, "w") as zf:
            for i in range(archive.MAX_MEMBERS + 5):
                zf.writestr(f"f{i}.txt", b"x")
        with pytest.raises(archive.ArchiveLimitExceeded, match="멤버"):
            archive.read_text(str(path))

    def test_path_traversal_member_skipped(self, tmp_path):
        path = tmp_path / "evil.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("../../etc/passwd.txt", b"root:x:0:0")
            zf.writestr("정상.csv", ROSTER.encode())
        text = archive.read_text(str(path))
        assert "root:x" not in text and "951230-1850431" in text

    def test_broken_member_does_not_abort_archive(self, tmp_path):
        p = self._zip(tmp_path / "mix.zip", {
            "깨진.docx": b"PK\x03\x04broken",
            "정상.csv": ROSTER.encode(),
        })
        text = archive.read_text(p)
        assert "951230-1850431" in text
        assert "열람 실패" in text  # 못 읽은 사실을 숨기지 않는다

    def test_corrupt_archive_raises(self, tmp_path):
        path = tmp_path / "bad.zip"
        path.write_bytes(b"not a zip file at all")
        with pytest.raises(ValueError, match="손상"):
            archive.read_text(str(path))

    @pytest.mark.parametrize("ext", [".7z", ".rar", ".tar", ".gz"])
    def test_unsupported_formats_report_parser_missing(self, tmp_path, ext):
        """미지원 포맷을 조용히 넘기면 커버리지가 부풀려진다."""
        path = tmp_path / f"x{ext}"
        path.write_bytes(b"\x00" * 32)
        with pytest.raises(ImportError, match="지원하지 않습니다"):
            archive.read_text(str(path))

    def test_alz_store_and_deflate(self, tmp_path):
        """ALZ 는 국내 사용이 많아 store/deflate 만이라도 읽는다."""
        payload = ROSTER.encode()
        compressed = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
        packed = compressed.compress(payload) + compressed.flush()

        blob = bytearray(b"ALZ\x01" + b"\x00" * 4)
        name = "명부.csv".encode("cp949")
        blob += b"\x42\x4C\x5A\x01"
        blob += struct.pack("<HBIB", len(name), 0, 0, 0x40)  # 크기 폭 4바이트
        blob += bytes([2, 0])                                # deflate
        blob += b"\x00" * 4                                  # CRC
        blob += struct.pack("<I", len(packed))
        blob += struct.pack("<I", len(payload))
        blob += name + packed
        blob += b"\x43\x4C\x5A\x01"

        path = tmp_path / "a.alz"
        path.write_bytes(bytes(blob))
        text = archive.read_text(str(path))
        assert "951230-1850431" in text

    def test_alz_bad_signature(self, tmp_path):
        path = tmp_path / "b.alz"
        path.write_bytes(b"NOTALZ" + b"\x00" * 20)
        with pytest.raises(ValueError, match="ALZ"):
            archive.read_text(str(path))

    def test_dispatcher_routes_zip(self, tmp_path):
        p = self._zip(tmp_path / "r.zip", {"명부.csv": ROSTER.encode()})
        assert "951230-1850431" in read_text(p)

    def test_pii_survives(self, tmp_path):
        p = self._zip(tmp_path / "pii.zip", {"명부.csv": ROSTER.encode()})
        labels = {d.label for d in detect_all(read_text(p), exclude=["URL", "IP"])}
        assert "RRN" in labels


# ── 메일 ─────────────────────────────────────────────────────────
class TestEml:
    def _build(self, tmp_path, *, html=False, attachment=None) -> str:
        message = email.message.EmailMessage()
        message["From"] = "hong@example.com"
        message["To"] = "kim@example.com, park@example.com"
        message["Subject"] = "명단 송부"
        if html:
            message.set_content("텍스트 없음")
            message.add_alternative(
                "<html><body><p>연락처 010-1234-5678</p>"
                "<script>var x=1</script></body></html>", subtype="html")
        else:
            message.set_content("확인 바랍니다. 문의 010-1234-5678")
        if attachment is not None:
            name, data = attachment
            message.add_attachment(
                data, maintype="text", subtype="csv", filename=name)
        path = tmp_path / "m.eml"
        path.write_bytes(message.as_bytes())
        return str(path)

    def test_headers_included(self, tmp_path):
        """수신자 목록 자체가 개인정보다."""
        text = mail.read_text(self._build(tmp_path))
        assert "kim@example.com" in text and "park@example.com" in text
        assert "명단 송부" in text

    def test_plain_body(self, tmp_path):
        assert "010-1234-5678" in mail.read_text(self._build(tmp_path))

    def test_html_body_is_stripped(self, tmp_path):
        text = mail.read_text(self._build(tmp_path, html=True))
        assert "010-1234-5678" in text
        assert "<p>" not in text and "var x=1" not in text

    def test_attachment_is_scanned(self, tmp_path):
        path = self._build(tmp_path, attachment=("명부.csv", ROSTER.encode()))
        text = mail.read_text(path)
        assert "명부.csv" in text and "951230-1850431" in text

    def test_broken_attachment_is_noted(self, tmp_path):
        path = self._build(tmp_path, attachment=("깨진.csv", b"\xff\xfe\x00"))
        text = mail.read_text(path)
        assert "깨진.csv" in text

    def test_dispatcher_routes(self, tmp_path):
        path = self._build(tmp_path, attachment=("명부.csv", ROSTER.encode()))
        labels = {d.label for d in detect_all(read_text(path), exclude=["URL", "IP"])}
        assert {"RRN", "EMAIL"} <= labels


class TestMsg:
    def _build(self, tmp_path, streams: dict[str, bytes]) -> str:
        return write_cfb(str(tmp_path / "a.msg"), streams)

    def test_body_and_recipients(self, tmp_path):
        path = self._build(tmp_path, {
            "__substg1.0_0037001F": "명단 송부".encode("utf-16-le"),
            "__substg1.0_0C1A001F": "홍길동".encode("utf-16-le"),
            "__substg1.0_0E04001F": "김철수; 박영희".encode("utf-16-le"),
            "__substg1.0_1000001F":
                "연락처 010-1234-5678 입니다".encode("utf-16-le"),
        })
        text = mail.read_text(path)
        assert "명단 송부" in text and "홍길동" in text
        assert "김철수" in text and "010-1234-5678" in text

    def test_ansi_string_property(self, tmp_path):
        path = self._build(tmp_path, {
            "__substg1.0_1000001E": "본문 cp949".encode("cp949"),
        })
        assert "본문 cp949" in mail.read_text(path)

    def test_unknown_properties_ignored(self, tmp_path):
        path = self._build(tmp_path, {
            "__substg1.0_1000001F": "본문".encode("utf-16-le"),
            "__substg1.0_9999001F": "무관한 값".encode("utf-16-le"),
        })
        text = mail.read_text(path)
        assert "본문" in text and "무관한 값" not in text

    def test_dispatcher_routes(self, tmp_path):
        path = self._build(tmp_path, {
            "__substg1.0_1000001F":
                "홍길동 951230-1850431".encode("utf-16-le"),
        })
        labels = {d.label for d in detect_all(read_text(path), exclude=["URL", "IP"])}
        assert "RRN" in labels


# ── DB 덤프 ──────────────────────────────────────────────────────
class TestDump:
    def test_sql_dump(self, tmp_path):
        path = tmp_path / "d.sql"
        path.write_text(
            "INSERT INTO users VALUES\n"
            + "\n".join(f"('u{i}','95123{i % 9}-1850431')," for i in range(20)),
            encoding="utf-8",
        )
        text = dump.read_text(str(path))
        assert "951230-1850431" in text

    def test_cp949_encoding(self, tmp_path):
        path = tmp_path / "k.sql"
        path.write_bytes("INSERT '홍길동','951230-1850431'".encode("cp949"))
        assert "홍길동" in dump.read_text(str(path))

    def test_truncation_is_announced(self, tmp_path):
        """일부만 검사했다는 사실을 담당자가 알아야 한다."""
        path = tmp_path / "big.sql"
        path.write_text("가" * 5000, encoding="utf-8")
        text = dump.read_text(str(path), max_chars=1000)
        assert "앞 1,000자만 검사" in text

    @pytest.mark.parametrize("head", [
        b"TAPE\x00\x01",            # SQL Server 백업
        b"SQLite format 3\x00",
        b"\x1f\x8b\x08",            # gzip
        b"\xd0\xcf\x11\xe0",        # OLE
    ])
    def test_binary_content_is_rejected(self, tmp_path, head):
        """바이너리를 텍스트로 읽으면 깨진 바이트가 패턴에 걸려 오탐이 쏟아진다."""
        path = tmp_path / "b.bak"
        path.write_bytes(head + bytes(range(256)) * 20)
        with pytest.raises(ValueError, match="binary content"):
            dump.read_text(str(path))

    def test_text_bak_is_accepted(self, tmp_path):
        path = tmp_path / "t.bak"
        path.write_text("-- dump\nINSERT '951230-1850431'\n", encoding="utf-8")
        assert "951230-1850431" in dump.read_text(str(path))

    def test_json_and_xml(self, tmp_path):
        for name, body in [
            ("a.json", '{"name":"홍길동","rrn":"951230-1850431"}'),
            ("a.xml", "<r><name>홍길동</name><rrn>951230-1850431</rrn></r>"),
        ]:
            path = tmp_path / name
            path.write_text(body, encoding="utf-8")
            assert "951230-1850431" in read_text(str(path))

    def test_binary_reason_is_distinct_from_corrupt(self, tmp_path):
        from ko_pii.scanner import ScanConfig, UnreadableReason
        from ko_pii.scanner.extract import ExtractFailure, extract

        path = tmp_path / "x.bak"
        path.write_bytes(b"TAPE" + bytes(range(256)) * 20)
        result = extract(str(path), ScanConfig(policy_version="t"))
        assert isinstance(result, ExtractFailure)
        assert result.reason is UnreadableReason.BINARY_CONTENT

    def test_scanner_honours_text_limit(self, tmp_path):
        from ko_pii.scanner import ScanConfig
        from ko_pii.scanner.extract import ExtractFailure, extract

        path = tmp_path / "big.sql"
        path.write_text("A" * 50_000, encoding="utf-8")
        result = extract(str(path), ScanConfig(policy_version="t",
                                               max_text_chars=1000))
        assert not isinstance(result, ExtractFailure)
        assert len(result.text) <= 1200  # 상한 + 알림 문구
