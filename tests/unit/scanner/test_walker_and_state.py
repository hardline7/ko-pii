"""walker 제외 정책 · 증분 지문 · 체크포인트 재개."""
from __future__ import annotations

import os

import pytest

from ko_pii.scanner import ScanConfig, ScanState, Verdict, scan
from ko_pii.scanner.types import FileCandidate, FileFinding, Sample, SkipReason
from ko_pii.scanner.walker import is_excluded_dir, walk


def cfg(tmp_path, **kw) -> ScanConfig:
    kw.setdefault("policy_version", "test")
    kw.setdefault("roots", (str(tmp_path),))
    kw.setdefault("workers", 1)
    return ScanConfig(**kw)


class TestWalkerExclusion:
    def test_excludes_node_modules(self, tmp_path):
        (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
        (tmp_path / "node_modules" / "pkg" / "a.txt").write_text("x", encoding="utf-8")
        (tmp_path / "ok.txt").write_text("x", encoding="utf-8")
        found = [c.path for c in walk(cfg(tmp_path))]
        assert any(p.endswith("ok.txt") for p in found)
        # 경로 *세그먼트* 로 검사한다 — tmp 디렉토리 이름 자체에 부분문자열이
        # 들어갈 수 있어 `in` 검사는 거짓 양성을 만든다.
        assert not any(
            "node_modules" in p.split(os.sep) for p in found
        )

    def test_cloud_sync_excluded_by_default(self, tmp_path):
        (tmp_path / "OneDrive").mkdir()
        (tmp_path / "OneDrive" / "a.txt").write_text("x", encoding="utf-8")
        assert [c.path for c in walk(cfg(tmp_path))] == []

    def test_cloud_sync_included_when_enabled(self, tmp_path):
        (tmp_path / "OneDrive").mkdir()
        (tmp_path / "OneDrive" / "a.txt").write_text("x", encoding="utf-8")
        found = [c.path for c in walk(cfg(tmp_path, follow_cloud_sync=True))]
        assert len(found) == 1

    def test_skips_are_reported_with_reason(self, tmp_path):
        """스킵을 버리면 점검 커버리지를 설명할 수 없다."""
        (tmp_path / "a.exe").write_text("x", encoding="utf-8")
        (tmp_path / "big.txt").write_bytes(b"x" * 200)
        seen: list[tuple[str, SkipReason]] = []
        list(walk(cfg(tmp_path, max_file_bytes=100), on_skip=lambda p, r: seen.append((p, r))))
        reasons = {r for _, r in seen}
        assert SkipReason.EXT_NOT_SCANNED in reasons
        assert SkipReason.TOO_LARGE in reasons

    def test_glob_exclusion(self, tmp_path):
        (tmp_path / "keep.txt").write_text("x", encoding="utf-8")
        (tmp_path / "drop.txt").write_text("x", encoding="utf-8")
        found = [c.path for c in walk(cfg(tmp_path, exclude_globs=("drop*",)))]
        assert len(found) == 1 and found[0].endswith("keep.txt")

    def test_output_is_sorted(self, tmp_path):
        """체크포인트 재개가 '커서 이후'라는 규칙으로 성립하려면 순서가 결정적이어야 한다."""
        for name in ("c.txt", "a.txt", "b.txt"):
            (tmp_path / name).write_text("x", encoding="utf-8")
        found = [c.path for c in walk(cfg(tmp_path))]
        assert found == sorted(found)

    @pytest.mark.skipif(os.name == "nt", reason="POSIX 심볼릭 링크")
    def test_symlink_skipped_by_default(self, tmp_path):
        target = tmp_path / "real.txt"
        target.write_text("x", encoding="utf-8")
        (tmp_path / "link.txt").symlink_to(target)
        found = [c.path for c in walk(cfg(tmp_path))]
        assert all(not p.endswith("link.txt") for p in found)

    def test_is_excluded_dir_absolute_prefix(self, tmp_path):
        config = cfg(tmp_path, exclude_dirs=("/System",))
        assert is_excluded_dir("/System/Library", config)
        assert not is_excluded_dir("/Users/me/System2", config)


class TestIncremental:
    def _finding(self, path: str) -> FileFinding:
        return FileFinding(
            path=path, size=10, mtime_ns=123, verdict=Verdict.HIGH,
            label_counts={"RRN": 1}, identifier_rows=1, combined_risk="CRITICAL",
            samples=[Sample(label="RRN", masked="880101-1******", loc="line 1")],
        )

    def test_roundtrip(self, tmp_path):
        db = str(tmp_path / "s.sqlite")
        cand = FileCandidate(path="/x/a.txt", size=10, mtime_ns=123, ext=".txt")
        with ScanState(db) as st:
            st.remember(self._finding("/x/a.txt"), "fp1")
            st.commit()
            got = st.lookup(cand, "fp1")
        assert got is not None and got.verdict is Verdict.HIGH
        assert got.samples[0].masked == "880101-1******"

    def test_size_change_invalidates(self, tmp_path):
        db = str(tmp_path / "s.sqlite")
        with ScanState(db) as st:
            st.remember(self._finding("/x/a.txt"), "fp1")
            st.commit()
            changed = FileCandidate(path="/x/a.txt", size=99, mtime_ns=123, ext=".txt")
            assert st.lookup(changed, "fp1") is None

    def test_policy_change_invalidates(self, tmp_path):
        """임계값만 바꾸고 재스캔했는데 옛 등급이 남는 사고를 막는다."""
        db = str(tmp_path / "s.sqlite")
        cand = FileCandidate(path="/x/a.txt", size=10, mtime_ns=123, ext=".txt")
        with ScanState(db) as st:
            st.remember(self._finding("/x/a.txt"), "fp1")
            st.commit()
            assert st.lookup(cand, "fp2") is None

    def test_scan_reuses_cache_on_second_run(self, tmp_path):
        (tmp_path / "a.csv").write_text(
            "주민등록번호\n" + "\n".join(["880101-1234568"] * 6), encoding="utf-8"
        )
        db = str(tmp_path / ".state.sqlite")
        config = cfg(tmp_path)
        first = scan(config, state_path=db, lower_priority=False)
        second = scan(config, state_path=db, lower_priority=False)
        assert first.counters.files_scanned == 1
        assert second.counters.files_scanned == 0
        assert second.counters.skip_breakdown.get("unchanged") == 1


class TestCheckpoint:
    def test_resume_skips_completed_prefix(self, tmp_path):
        db = str(tmp_path / "s.sqlite")
        counters_src = scan(cfg(tmp_path), lower_priority=False).counters
        with ScanState(db) as st:
            st.save_checkpoint("scan-1", "fpX", "2026-01-01T00:00:00Z",
                               str(tmp_path / "m.txt"), counters_src)
            saved = st.load_checkpoint("fpX")
        assert saved is not None
        assert saved["scan_id"] == "scan-1"
        assert saved["cursor_path"].endswith("m.txt")

    def test_checkpoint_ignored_when_policy_changed(self, tmp_path):
        """정책이 바뀌면 앞뒤가 다른 기준으로 판정된 결과가 섞인다."""
        db = str(tmp_path / "s.sqlite")
        with ScanState(db) as st:
            from ko_pii.scanner.types import ScanCounters

            st.save_checkpoint("s", "fpA", "t", "/x", ScanCounters())
            assert st.load_checkpoint("fpB") is None

    def test_resume_end_to_end(self, tmp_path):
        for name in ("a.csv", "b.csv", "c.csv"):
            (tmp_path / name).write_text(
                "주민등록번호\n" + "\n".join(["880101-1234568"] * 6), encoding="utf-8"
            )
        db = str(tmp_path / ".state.sqlite")
        config = cfg(tmp_path)
        with ScanState(db) as st:
            from ko_pii.scanner.types import ScanCounters

            st.save_checkpoint(
                "resume-1", config.fingerprint(), "2026-01-01T00:00:00Z",
                str(tmp_path / "a.csv"), ScanCounters(),
            )
        report = scan(config, state_path=db, resume=True, lower_priority=False)
        assert report.scan_id == "resume-1"
        scanned = {os.path.basename(f.path) for f in report.findings}
        assert scanned == {"b.csv", "c.csv"}
