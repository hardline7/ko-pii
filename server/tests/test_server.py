"""수집 서버 — 스키마 거절, 서명 검증, 권한 필터, 파기.

가장 중요한 것은 **원문이 절대 저장되지 않는다** 는 보증이다. 에이전트가
변조돼 원문을 실어 보내더라도 서버가 거절해야 한다.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("KPII_BOOTSTRAP_KEY", "test-bootstrap")
os.environ.setdefault("KPII_MASTER_KEY", "test-master-key")

from app import auth, db, settings as settings_mod  # noqa: E402
from app.api import ingest as ingest_api  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Action, Asset, Finding, FindingSample, Scan  # noqa: E402
from app.rbac import Role, dev_token  # noqa: E402

RAW_RRN = "880101-1234568"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("KPII_BOOTSTRAP_KEY", "test-bootstrap")
    monkeypatch.setenv("KPII_MASTER_KEY", "test-master-key")
    settings_mod.reset_cache()
    # nonce 캐시는 프로세스 전역이다(단일 인스턴스 전제). 테스트마다 비우지
    # 않으면 앞 테스트가 쓴 nonce 때문에 뒤 테스트가 재전송으로 거절된다.
    ingest_api.reset_nonces()
    app = create_app(f"sqlite:///{tmp_path}/t.sqlite")
    with TestClient(app) as c:
        yield c


def enroll(client) -> tuple[str, str]:
    response = client.post(
        "/api/v1/assets/enroll",
        headers={"X-KPII-Bootstrap": "test-bootstrap"},
        json={"asset": {"hostname": "PC-01", "account": "hong"}},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return body["asset_id"], body["enroll_key"]


def submit(client, asset_id: str, key: str, payload: dict, *, nonce="n1"):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return client.post(
        "/api/v1/scans",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-KPII-Asset": asset_id,
            "X-KPII-Timestamp": timestamp,
            "X-KPII-Nonce": nonce,
            "X-KPII-Signature": auth.expected_signature(
                body, key, timestamp, nonce
            ),
        },
    )


def payload(scan_id="scan-1", **overrides) -> dict:
    base = {
        "schema": "ko-pii-scan/1",
        "asset": {"hostname": "PC-01", "account": "hong", "agent_version": "1.0.0"},
        "scan": {"id": scan_id, "policy_version": "2026H2", "files_scanned": 10},
        "findings": [{
            "path": r"C:\Users\hong\급여대장.xlsx",
            "path_norm": r"~\급여대장.xlsx",
            "filename": "급여대장.xlsx",
            "verdict": "CRITICAL",
            "identifier_rows": 42,
            "labels": {"RRN": 42},
            "samples": [{"label": "RRN", "masked": "880101-1******", "loc": "line 7"}],
        }],
        "unreadable": [],
    }
    base.update(overrides)
    return base


class TestEnrollment:
    def test_requires_bootstrap_key(self, client):
        response = client.post(
            "/api/v1/assets/enroll",
            headers={"X-KPII-Bootstrap": "wrong"},
            json={"asset": {"hostname": "PC-01"}},
        )
        assert response.status_code == 401

    def test_issues_key_and_seals_it(self, client):
        asset_id, key = enroll(client)
        assert asset_id and key
        session = next(db.get_session())
        asset = session.get(Asset, asset_id)
        # 평문으로 저장되지 않는다
        assert key not in (asset.enroll_key_sealed or "")
        from app.keystore import unseal

        assert unseal(asset.enroll_key_sealed) == key


class TestIngestSecurity:
    def test_valid_submission_accepted(self, client):
        asset_id, key = enroll(client)
        response = submit(client, asset_id, key, payload())
        assert response.status_code == 200, response.text
        assert response.json()["findings_stored"] == 1

    def test_extra_field_rejects_whole_request(self, client):
        """변조된 에이전트가 원문을 끼워 넣어도 통째로 거절된다."""
        asset_id, key = enroll(client)
        bad = payload()
        bad["findings"][0]["text"] = RAW_RRN
        response = submit(client, asset_id, key, bad)
        assert response.status_code == 422
        session = next(db.get_session())
        assert session.query(Finding).count() == 0

    def test_unmasked_sample_rejected(self, client):
        asset_id, key = enroll(client)
        bad = payload()
        bad["findings"][0]["samples"] = [{"label": "RRN", "masked": RAW_RRN}]
        response = submit(client, asset_id, key, bad)
        assert response.status_code == 422
        session = next(db.get_session())
        assert session.query(FindingSample).count() == 0

    def test_unreadable_detail_with_message_rejected(self, client):
        """detail 은 예외 타입명까지만 — 메시지에 파일 내용이 섞일 수 있다."""
        asset_id, key = enroll(client)
        bad = payload()
        bad["unreadable"] = [
            {"path": "/x/a.hwp", "reason": "drm", "detail": f"cannot read {RAW_RRN}"}
        ]
        assert submit(client, asset_id, key, bad).status_code == 422

    def test_bad_signature_rejected(self, client):
        asset_id, _ = enroll(client)
        response = submit(client, asset_id, "wrong-key", payload())
        assert response.status_code == 401

    def test_replayed_nonce_rejected(self, client):
        asset_id, key = enroll(client)
        assert submit(client, asset_id, key, payload("s1"), nonce="same").status_code == 200
        replayed = submit(client, asset_id, key, payload("s2"), nonce="same")
        assert replayed.status_code == 401

    def test_stale_timestamp_rejected(self, client):
        asset_id, key = enroll(client)
        body = json.dumps(payload()).encode()
        old = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        response = client.post(
            "/api/v1/scans", content=body,
            headers={
                "Content-Type": "application/json",
                "X-KPII-Asset": asset_id, "X-KPII-Timestamp": old,
                "X-KPII-Nonce": "n9",
                "X-KPII-Signature": auth.expected_signature(body, key, old, "n9"),
            },
        )
        assert response.status_code == 401

    def test_unknown_asset_rejected(self, client):
        response = submit(client, "nonexistent", "k", payload())
        assert response.status_code == 401

    def test_unknown_schema_version_rejected(self, client):
        asset_id, key = enroll(client)
        assert submit(
            client, asset_id, key, payload(**{"schema": "ko-pii-scan/999"})
        ).status_code == 422

    def test_duplicate_scan_id_is_idempotent(self, client):
        """오프라인 큐가 같은 결과를 두 번 올려도 중복 저장되지 않는다."""
        asset_id, key = enroll(client)
        assert submit(client, asset_id, key, payload("dup"), nonce="a").status_code == 200
        second = submit(client, asset_id, key, payload("dup"), nonce="b")
        assert second.status_code == 200
        assert second.json()["findings_stored"] == 0
        session = next(db.get_session())
        assert session.query(Scan).count() == 1

    def test_no_raw_pii_anywhere_in_db(self, client):
        asset_id, key = enroll(client)
        submit(client, asset_id, key, payload())
        session = next(db.get_session())
        for sample in session.query(FindingSample).all():
            assert RAW_RRN not in sample.masked


class TestRbac:
    def _seed(self, client):
        asset_id, key = enroll(client)
        submit(client, asset_id, key, payload())
        return asset_id

    def test_token_required(self, client):
        assert client.get("/api/v1/findings").status_code == 401

    def test_auditor_sees_no_paths_or_samples(self, client):
        self._seed(client)
        response = client.get(
            "/api/v1/findings",
            headers={"X-KPII-Token": dev_token(Role.AUDITOR, "auditor")},
        )
        assert response.status_code == 200
        item = response.json()["items"][0]
        assert item["path"] == "" and item["samples"] == []

    def test_privacy_officer_sees_full_path(self, client):
        self._seed(client)
        response = client.get(
            "/api/v1/findings",
            headers={"X-KPII-Token": dev_token(Role.PRIVACY_OFFICER, "dpo")},
        )
        assert r"C:\Users\hong" in response.json()["items"][0]["path"]

    def test_owner_sees_only_own_assets(self, client):
        self._seed(client)
        mine = client.get(
            "/api/v1/findings",
            headers={"X-KPII-Token": dev_token(Role.OWNER, "hong")},
        ).json()
        others = client.get(
            "/api/v1/findings",
            headers={"X-KPII-Token": dev_token(Role.OWNER, "someone-else")},
        ).json()
        assert mine["total"] == 1 and others["total"] == 0

    def test_full_path_access_is_audited(self, client):
        self._seed(client)
        client.get(
            "/api/v1/findings",
            headers={"X-KPII-Token": dev_token(Role.PRIVACY_OFFICER, "dpo")},
        )
        from app.models import AuditLog

        session = next(db.get_session())
        verbs = [row.verb for row in session.query(AuditLog).all()]
        assert "finding.list_full_paths" in verbs


class TestPendingAssets:
    def test_execution_rate_and_pending_list(self, client):
        asset_id, key = enroll(client)
        submit(client, asset_id, key, payload())
        # 제출하지 않은 자산 하나 추가
        client.post(
            "/api/v1/assets/enroll",
            headers={"X-KPII-Bootstrap": "test-bootstrap"},
            json={"asset": {"hostname": "PC-02", "account": "kim"}},
        )
        response = client.get(
            "/api/v1/assets/pending",
            headers={"X-KPII-Token": dev_token(Role.PRIVACY_OFFICER, "dpo")},
        )
        body = response.json()
        assert body["total_assets"] == 2
        assert body["submitted"] == 1
        assert body["execution_rate"] == 0.5
        assert body["pending"][0]["hostname"] == "PC-02"

    def test_owner_cannot_list_pending(self, client):
        response = client.get(
            "/api/v1/assets/pending",
            headers={"X-KPII-Token": dev_token(Role.OWNER, "hong")},
        )
        assert response.status_code == 403


class TestRetention:
    def test_expired_scans_are_purged_and_logged(self, client):
        asset_id, key = enroll(client)
        submit(client, asset_id, key, payload())
        session = next(db.get_session())
        scan = session.query(Scan).one()
        scan.received_at = datetime.now(timezone.utc) - timedelta(days=4000)
        session.commit()

        from app.retention import purge_expired

        run = purge_expired(session)
        assert run.deleted_scans == 1
        assert session.query(Scan).count() == 0
        # cascade 로 findings/samples 도 함께 사라져야 한다
        assert session.query(Finding).count() == 0
        assert session.query(FindingSample).count() == 0


class TestStartupGuard:
    def test_refuses_to_start_without_master_key(self, monkeypatch):
        monkeypatch.delenv("KPII_MASTER_KEY", raising=False)
        monkeypatch.setenv("KPII_BOOTSTRAP_KEY", "x")
        settings_mod.reset_cache()
        with pytest.raises(settings_mod.ConfigError):
            create_app("sqlite://")
        settings_mod.reset_cache()


class TestActionVerification:
    """조치 이행 확인 — "삭제했다"는 신고를 다음 회차 스캔으로 검증한다."""

    def _submit_with_findings(self, client, asset_id, key, scan_id, paths,
                              *, nonce, unreadable=None, files_scanned=10):
        body = payload(scan_id)
        body["scan"]["files_scanned"] = files_scanned
        body["findings"] = [
            {
                "path": p, "filename": p.rsplit("\\", 1)[-1], "verdict": "HIGH",
                "labels": {"RRN": 1},
                "samples": [{"label": "RRN", "masked": "880101-1******"}],
            }
            for p in paths
        ]
        body["unreadable"] = [
            {"path": p, "reason": "encrypted"} for p in (unreadable or [])
        ]
        return submit(client, asset_id, key, body, nonce=nonce)

    def _record_action(self, client, finding_id):
        return client.post(
            f"/api/v1/findings/{finding_id}/actions",
            params={"kind": "DELETE"},
            headers={"X-KPII-Token": dev_token(Role.PRIVACY_OFFICER, "dpo")},
        )

    def test_deleted_file_gets_verified_on_next_scan(self, client):
        asset_id, key = enroll(client)
        self._submit_with_findings(
            client, asset_id, key, "s1", [r"C:\a.xlsx"], nonce="v1"
        )
        session = next(db.get_session())
        finding_id = session.query(Finding).one().id
        assert self._record_action(client, finding_id).status_code == 201

        # 다음 회차 — 그 파일이 사라졌다
        self._submit_with_findings(
            client, asset_id, key, "s2", [r"C:\b.xlsx"], nonce="v2"
        )
        session = next(db.get_session())
        action = session.query(Action).one()
        assert action.verified_scan_id == "s2"

    def test_still_present_file_is_not_verified(self, client):
        asset_id, key = enroll(client)
        self._submit_with_findings(
            client, asset_id, key, "s1", [r"C:\a.xlsx"], nonce="v1"
        )
        session = next(db.get_session())
        finding_id = session.query(Finding).one().id
        self._record_action(client, finding_id)

        # 파일이 그대로 남아 있다 — 조치 미이행
        self._submit_with_findings(
            client, asset_id, key, "s2", [r"C:\a.xlsx"], nonce="v2"
        )
        session = next(db.get_session())
        assert session.query(Action).one().verified_scan_id is None

    def test_empty_scan_verifies_nothing(self, client):
        """권한 부족·중단으로 0건 스캔이 오면 전부 이행 완료로 둔갑할 수 있다."""
        asset_id, key = enroll(client)
        self._submit_with_findings(
            client, asset_id, key, "s1", [r"C:\a.xlsx"], nonce="v1"
        )
        session = next(db.get_session())
        self._record_action(client, session.query(Finding).one().id)

        self._submit_with_findings(
            client, asset_id, key, "s2", [], nonce="v2", files_scanned=0
        )
        session = next(db.get_session())
        assert session.query(Action).one().verified_scan_id is None

    def test_unreadable_file_is_not_treated_as_gone(self, client):
        """이번에 암호가 걸려 못 읽었을 뿐인 파일을 '없어졌다'고 볼 수 없다."""
        asset_id, key = enroll(client)
        self._submit_with_findings(
            client, asset_id, key, "s1", [r"C:\a.xlsx"], nonce="v1"
        )
        session = next(db.get_session())
        self._record_action(client, session.query(Finding).one().id)

        self._submit_with_findings(
            client, asset_id, key, "s2", [], nonce="v2",
            unreadable=[r"C:\a.xlsx"],
        )
        session = next(db.get_session())
        assert session.query(Action).one().verified_scan_id is None

    def test_other_assets_actions_are_untouched(self, client):
        asset_a, key_a = enroll(client)
        self._submit_with_findings(
            client, asset_a, key_a, "s1", [r"C:\a.xlsx"], nonce="v1"
        )
        session = next(db.get_session())
        self._record_action(client, session.query(Finding).one().id)

        # 다른 자산의 스캔은 A 의 조치를 확인해 주지 못한다
        r = client.post(
            "/api/v1/assets/enroll",
            headers={"X-KPII-Bootstrap": "test-bootstrap"},
            json={"asset": {"hostname": "PC-99", "account": "kim"}},
        ).json()
        self._submit_with_findings(
            client, r["asset_id"], r["enroll_key"], "s9", [r"C:\z.xlsx"], nonce="v9"
        )
        session = next(db.get_session())
        pending = [a for a in session.query(Action).all() if a.verified_scan_id is None]
        assert len(pending) == 1
