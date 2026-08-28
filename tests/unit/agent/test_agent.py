"""에이전트 — 서명, 오프라인 큐, 설정 우선순위, 고지 기록, 종료 코드."""
from __future__ import annotations

import json
import os

import pytest

from ko_pii.agent import consent, settings as settings_mod, spool, uploader
from ko_pii.agent.cli import EXIT_OK, main


class TestSignature:
    def test_deterministic_for_same_inputs(self):
        body = b'{"a":1}'
        a = uploader.sign(body, "key", "2026-01-01T00:00:00Z", "n1")
        b = uploader.sign(body, "key", "2026-01-01T00:00:00Z", "n1")
        assert a == b and len(a) == 64

    def test_changes_with_body(self):
        ts, nonce = "2026-01-01T00:00:00Z", "n1"
        assert uploader.sign(b"a", "k", ts, nonce) != uploader.sign(b"b", "k", ts, nonce)

    def test_changes_with_key(self):
        body, ts, nonce = b"x", "2026-01-01T00:00:00Z", "n1"
        assert uploader.sign(body, "k1", ts, nonce) != uploader.sign(body, "k2", ts, nonce)

    def test_changes_with_nonce(self):
        """nonce 가 서명에 들어가야 재전송 공격을 막을 수 있다."""
        body, ts = b"x", "2026-01-01T00:00:00Z"
        assert uploader.sign(body, "k", ts, "n1") != uploader.sign(body, "k", ts, "n2")


class TestSpool:
    def _payload(self, scan_id="s1"):
        return {"schema": "ko-pii-scan/1", "scan": {"id": scan_id}, "findings": []}

    def test_enqueue_and_load(self, tmp_path):
        spool.enqueue(self._payload(), str(tmp_path))
        items = list(spool.iter_pending(str(tmp_path)))
        assert len(items) == 1
        assert items[0][1]["scan"]["id"] == "s1"

    def test_no_partial_files_visible(self, tmp_path):
        """원자적 교체 — 부분 기록된 파일이 큐에 보이면 안 된다."""
        spool.enqueue(self._payload(), str(tmp_path))
        names = os.listdir(spool.spool_dir(str(tmp_path)))
        assert all(not n.endswith(".tmp") for n in names)

    def test_discard(self, tmp_path):
        path = spool.enqueue(self._payload(), str(tmp_path))
        spool.discard(path)
        assert spool.pending(str(tmp_path)) == []

    def test_purge_expired(self, tmp_path):
        path = spool.enqueue(self._payload(), str(tmp_path))
        os.utime(path, (0, 0))  # 1970년으로 되돌림
        assert spool.purge_expired(str(tmp_path)) == 1
        assert spool.pending(str(tmp_path)) == []

    def test_corrupt_entry_is_skipped(self, tmp_path):
        directory = spool.spool_dir(str(tmp_path))
        os.makedirs(directory)
        with open(os.path.join(directory, "bad.json"), "w", encoding="utf-8") as f:
            f.write("{not json")
        assert list(spool.iter_pending(str(tmp_path))) == []


class TestSettings:
    def test_env_overrides_file(self, tmp_path, monkeypatch):
        monkeypatch.setattr(settings_mod, "system_config_dir", lambda: str(tmp_path))
        with open(tmp_path / "agent.json", "w", encoding="utf-8") as f:
            json.dump({"server_url": "https://from-file"}, f)
        monkeypatch.setenv("KPII_SERVER_URL", "https://from-env")
        assert settings_mod.load().server_url == "https://from-env"

    def test_cli_overrides_env(self, tmp_path, monkeypatch):
        monkeypatch.setattr(settings_mod, "system_config_dir", lambda: str(tmp_path))
        monkeypatch.setenv("KPII_SERVER_URL", "https://from-env")
        got = settings_mod.load(server_url="https://from-cli")
        assert got.server_url == "https://from-cli"

    def test_none_overrides_are_ignored(self, tmp_path, monkeypatch):
        """CLI 에서 지정하지 않은 값(None)이 파일 설정을 지우면 안 된다."""
        monkeypatch.setattr(settings_mod, "system_config_dir", lambda: str(tmp_path))
        with open(tmp_path / "agent.json", "w", encoding="utf-8") as f:
            json.dump({"server_url": "https://kept"}, f)
        assert settings_mod.load(server_url=None).server_url == "https://kept"

    def test_unknown_keys_ignored(self, tmp_path, monkeypatch):
        monkeypatch.setattr(settings_mod, "system_config_dir", lambda: str(tmp_path))
        with open(tmp_path / "agent.json", "w", encoding="utf-8") as f:
            json.dump({"server_url": "https://x", "bogus": 1}, f)
        assert settings_mod.load().server_url == "https://x"


class TestConsent:
    def test_records_acknowledgement(self, tmp_path):
        record = consent.show_notice(str(tmp_path), "hong", interactive=False)
        assert record.account == "hong" and record.mode == "unattended"
        assert consent.load_ack(str(tmp_path)) is not None

    def test_existing_ack_is_reused(self, tmp_path):
        first = consent.show_notice(str(tmp_path), "hong", interactive=False)
        second = consent.show_notice(str(tmp_path), "hong", interactive=False)
        assert first.acknowledged_at == second.acknowledged_at

    def test_notice_states_originals_are_not_sent(self):
        assert "전송되지 않습니다" in consent.NOTICE_TEXT


class TestCli:
    def test_self_check_does_not_submit(self, tmp_path, capsys):
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "a.csv").write_text(
            "주민등록번호\n" + "\n".join(["880101-1234568"] * 8), encoding="utf-8"
        )
        state = tmp_path / "state"
        code = main([
            "--self-check", "--root", str(docs), "--state-dir", str(state),
            "--workers", "1", "--quiet", "--no-priority-drop",
        ])
        assert code == EXIT_OK
        assert (state / "report.html").is_file()
        assert spool.pending(str(state)) == []
        assert "전송하지 않았습니다" in capsys.readouterr().err

    def test_local_report_has_no_raw_pii(self, tmp_path):
        """로컬 리포트조차 원문을 박아 두지 않는다 — 리포트 자체가 유출 지점이 된다."""
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "a.csv").write_text(
            "주민등록번호\n" + "\n".join(["880101-1234568"] * 8), encoding="utf-8"
        )
        state = tmp_path / "state"
        main([
            "--self-check", "--root", str(docs), "--state-dir", str(state),
            "--workers", "1", "--quiet", "--no-priority-drop",
        ])
        html = (state / "report.html").read_text(encoding="utf-8")
        assert "880101-1234568" not in html
        assert "880101-1******" in html

    def test_dry_run_counts_only(self, tmp_path, capsys):
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "a.txt").write_text("x", encoding="utf-8")
        code = main([
            "--dry-run", "--root", str(docs), "--state-dir", str(tmp_path / "s"),
            "--quiet",
        ])
        assert code == EXIT_OK
        assert "검사 대상 1" in capsys.readouterr().err
        assert not (tmp_path / "s" / "report.html").exists()

    @pytest.mark.parametrize("flag", ["--self-check", "--dry-run"])
    def test_never_writes_outside_state_dir(self, tmp_path, flag):
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "a.txt").write_text("회의 3시", encoding="utf-8")
        before = set(os.listdir(docs))
        main([flag, "--root", str(docs), "--state-dir", str(tmp_path / "s"),
              "--workers", "1", "--quiet", "--no-priority-drop"])
        assert set(os.listdir(docs)) == before
