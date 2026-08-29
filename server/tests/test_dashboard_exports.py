"""대시보드 화면과 증적 Export.

화면이라고 권한이 느슨해지면 안 된다 — API 와 같은 함수를 타는지, 역할별
경로 노출이 화면에서도 지켜지는지가 이 파일의 핵심이다.
"""
from __future__ import annotations

import io
import json
import os
import sys
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("KPII_BOOTSTRAP_KEY", "test-bootstrap")
os.environ.setdefault("KPII_MASTER_KEY", "test-master-key")
os.environ.setdefault("KPII_OPERATOR_PASSWORD", "test-pw")

from app import auth, db, session as session_mod, settings as settings_mod  # noqa: E402
from app.api import ingest as ingest_api  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Action, Asset, Department, Scan  # noqa: E402
from app.rbac import Role, dev_token  # noqa: E402

RAW_RRN = "880101-1234568"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("KPII_BOOTSTRAP_KEY", "test-bootstrap")
    monkeypatch.setenv("KPII_MASTER_KEY", "test-master-key")
    monkeypatch.setenv("KPII_OPERATOR_PASSWORD", "test-pw")
    settings_mod.reset_cache()
    ingest_api.reset_nonces()
    app = create_app(f"sqlite:///{tmp_path}/t.sqlite")
    with TestClient(app) as c:
        yield c


def _enroll(client, hostname="PC-01", account="hong"):
    r = client.post(
        "/api/v1/assets/enroll",
        headers={"X-KPII-Bootstrap": "test-bootstrap"},
        json={"asset": {"hostname": hostname, "account": account}},
    )
    return r.json()["asset_id"], r.json()["enroll_key"]


def _submit(client, asset_id, key, scan_id, findings, *, unreadable=0, scanned=100):
    body = {
        "schema": "ko-pii-scan/1",
        "asset": {"hostname": "PC-01", "account": "hong", "agent_version": "1.0.0"},
        "scan": {"id": scan_id, "policy_version": "2026H2",
                 "files_scanned": scanned, "files_unreadable": unreadable},
        "findings": findings,
        "unreadable": [
            {"path": f"C:\\x\\lock{i}.hwp", "reason": "drm"} for i in range(unreadable)
        ],
    }
    raw = json.dumps(body, ensure_ascii=False).encode()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return client.post("/api/v1/scans", content=raw, headers={
        "Content-Type": "application/json", "X-KPII-Asset": asset_id,
        "X-KPII-Timestamp": ts, "X-KPII-Nonce": scan_id,
        "X-KPII-Signature": auth.expected_signature(raw, key, ts, scan_id),
    })


def _finding(name="급여대장.xlsx", verdict="CRITICAL", rows=42):
    return {
        "path": f"C:\\Users\\hong\\Documents\\{name}",
        "path_norm": f"~\\Documents\\{name}",
        "filename": name, "verdict": verdict, "identifier_rows": rows,
        "labels": {"RRN": rows},
        "samples": [{"label": "RRN", "masked": "880101-1******", "loc": "line 7"}],
    }


def _seed(client, *, hostname="PC-01", account="hong", verdict="CRITICAL"):
    asset_id, key = _enroll(client, hostname, account)
    _submit(client, asset_id, key, f"scan-{hostname}",
            [_finding(verdict=verdict)], unreadable=2)
    return asset_id


def _login(client, role=Role.PRIVACY_OFFICER, account="dpo", password="test-pw"):
    return client.post(
        "/login",
        data={"account": account, "role": role.value, "password": password},
        follow_redirects=False,
    )


class TestLogin:
    def test_wrong_password_rejected(self, client):
        r = _login(client, password="nope")
        assert r.status_code == 401
        assert session_mod.COOKIE_NAME not in r.cookies

    def test_unset_operator_password_blocks_all_logins(self, client, monkeypatch):
        """비밀번호를 설정하지 않은 서버가 아무 값으로나 열려서는 안 된다.

        `_login` 이 빈 문자열을 보내면 폼 필수 검증(422)에 먼저 걸려 정작
        확인하려는 것을 못 본다. 그래서 *임의의 값* 으로 시도한다.
        """
        monkeypatch.setenv("KPII_OPERATOR_PASSWORD", "")
        settings_mod.reset_cache()
        try:
            assert _login(client, password="anything").status_code == 401
            assert _login(client, password="  ").status_code == 401
        finally:
            settings_mod.reset_cache()

    def test_successful_login_sets_signed_cookie(self, client):
        r = _login(client)
        assert r.status_code == 303
        cookie = r.cookies[session_mod.COOKIE_NAME]
        data = session_mod.verify(cookie)
        assert data is not None and data.role == "privacy_officer"

    def test_cookie_is_httponly(self, client):
        r = _login(client)
        raw = r.headers["set-cookie"]
        assert "HttpOnly" in raw and "SameSite=lax" in raw

    def test_forged_cookie_is_rejected(self, client):
        _seed(client)
        client.cookies.set(session_mod.COOKIE_NAME, "privacy_officer:attacker")
        assert client.get("/dashboard").status_code == 401

    def test_dashboard_requires_auth(self, client):
        assert client.get("/dashboard").status_code == 401

    def test_logout_clears_cookie(self, client):
        _login(client)
        r = client.post("/logout", follow_redirects=False)
        assert r.status_code == 303
        assert r.headers["location"] == "/login"


class TestDashboardPages:
    @pytest.mark.parametrize("path", [
        "/dashboard", "/dashboard/departments", "/dashboard/assets",
        "/dashboard/pending", "/dashboard/actions", "/dashboard/trend",
    ])
    def test_pages_render(self, client, path):
        _seed(client)
        _login(client)
        r = client.get(f"{path}?cycle={_current_cycle()}")
        assert r.status_code == 200
        assert "개인정보 보유현황 점검" in r.text

    def test_overview_shows_unreadable_warning(self, client):
        """열람 실패를 화면에서 숨기면 커버리지를 부풀려 보게 된다."""
        _seed(client)
        _login(client)
        r = client.get("/dashboard")
        assert "개인정보가 없다는 뜻이 아닙니다" in r.text

    def test_pending_lists_unsubmitted_asset(self, client):
        _seed(client, hostname="PC-01")
        _enroll(client, "PC-99", "kim")  # 제출하지 않음
        _login(client)
        r = client.get("/dashboard/pending")
        assert "PC-99" in r.text and "1대 미실행" in r.text

    def test_asset_detail_shows_masked_samples_only(self, client):
        asset_id = _seed(client)
        _login(client)
        r = client.get(f"/dashboard/assets/{asset_id}")
        assert r.status_code == 200
        assert "880101-1******" in r.text
        assert RAW_RRN not in r.text

    def test_auditor_sees_no_paths_on_screen(self, client):
        asset_id = _seed(client)
        _login(client, role=Role.AUDITOR, account="auditor")
        r = client.get(f"/dashboard/assets/{asset_id}")
        assert "C:\\Users\\hong" not in r.text
        assert "880101-1******" not in r.text

    def test_owner_cannot_open_other_assets(self, client):
        asset_id = _seed(client, hostname="PC-01", account="hong")
        _login(client, role=Role.OWNER, account="someone-else")
        assert client.get(f"/dashboard/assets/{asset_id}").status_code == 403

    def test_unknown_asset_is_404(self, client):
        _seed(client)
        _login(client)
        assert client.get("/dashboard/assets/does-not-exist").status_code == 404


class TestActionFromDashboard:
    def test_record_and_show(self, client):
        _seed(client)
        _login(client)
        from app.models import Finding

        session = next(db.get_session())
        finding_id = session.query(Finding).first().id
        r = client.post(
            f"/dashboard/findings/{finding_id}/action",
            data={"kind": "DELETE", "cycle": _current_cycle()},
            follow_redirects=False,
        )
        assert r.status_code == 303
        session = next(db.get_session())
        assert session.query(Action).one().kind == "DELETE"

    def test_auditor_cannot_record_action(self, client):
        _seed(client)
        _login(client, role=Role.AUDITOR, account="auditor")
        from app.models import Finding

        session = next(db.get_session())
        finding_id = session.query(Finding).first().id
        r = client.post(
            f"/dashboard/findings/{finding_id}/action",
            data={"kind": "DELETE", "cycle": ""}, follow_redirects=False,
        )
        assert r.status_code == 403

    def test_invalid_kind_rejected(self, client):
        _seed(client)
        _login(client)
        from app.models import Finding

        session = next(db.get_session())
        finding_id = session.query(Finding).first().id
        r = client.post(
            f"/dashboard/findings/{finding_id}/action",
            data={"kind": "SHRED", "cycle": ""}, follow_redirects=False,
        )
        assert r.status_code == 400


class TestExports:
    def _headers(self, role=Role.PRIVACY_OFFICER, account="dpo"):
        return {"X-KPII-Token": dev_token(role, account)}

    def test_result_report_is_valid_xlsx(self, client):
        _seed(client)
        r = client.get("/api/v1/exports/report.xlsx", headers=self._headers())
        assert r.status_code == 200
        from openpyxl import load_workbook

        wb = load_workbook(io.BytesIO(r.content))
        assert wb.sheetnames == ["전사 요약", "부서별", "자산별", "열람 실패 목록"]

    def test_report_states_unreadable_count(self, client):
        """커버리지의 한계가 문서에 적혀 있어야 한다."""
        _seed(client)
        r = client.get("/api/v1/exports/report.xlsx", headers=self._headers())
        from openpyxl import load_workbook

        ws = load_workbook(io.BytesIO(r.content))["전사 요약"]
        labels = [row[0] for row in ws.iter_rows(values_only=True) if row[0]]
        assert "열람 실패 파일 수" in labels

    def test_no_raw_pii_in_xlsx(self, client):
        _seed(client)
        r = client.get("/api/v1/exports/report.xlsx", headers=self._headers())
        assert RAW_RRN.encode() not in r.content

    def test_action_ledger_marks_unverified(self, client):
        _seed(client)
        from app.models import Finding

        session = next(db.get_session())
        finding_id = session.query(Finding).first().id
        client.post(f"/api/v1/findings/{finding_id}/actions",
                    params={"kind": "DELETE"}, headers=self._headers())
        r = client.get("/api/v1/exports/actions.xlsx", headers=self._headers())
        from openpyxl import load_workbook

        ws = load_workbook(io.BytesIO(r.content)).active
        values = [c for row in ws.iter_rows(values_only=True) for c in row if c]
        assert "미확인" in values

    def test_pending_xlsx_has_reason_column(self, client):
        _seed(client)
        _enroll(client, "PC-99", "kim")
        r = client.get("/api/v1/exports/pending.xlsx", headers=self._headers())
        from openpyxl import load_workbook

        ws = load_workbook(io.BytesIO(r.content)).active
        headers = [c.value for c in ws[5]]
        assert "미실행 사유" in headers

    def test_summary_pdf_renders_korean(self, client):
        _seed(client)
        r = client.get("/api/v1/exports/summary.pdf", headers=self._headers())
        assert r.status_code == 200
        assert r.content.startswith(b"%PDF")
        from pypdf import PdfReader

        text = PdfReader(io.BytesIO(r.content)).pages[0].extract_text()
        assert "개인정보 보유현황 점검 결과 보고서" in text
        assert "열람 실패" in text

    def test_korean_filename_is_rfc5987_encoded(self, client):
        _seed(client)
        r = client.get("/api/v1/exports/report.xlsx", headers=self._headers())
        disposition = r.headers["content-disposition"]
        assert "filename*=UTF-8''" in disposition

    def test_auditor_cannot_download_path_bearing_docs(self, client):
        _seed(client)
        r = client.get("/api/v1/exports/report.xlsx",
                       headers=self._headers(Role.AUDITOR, "auditor"))
        assert r.status_code == 403

    def test_auditor_can_download_summary_pdf(self, client):
        """요약 PDF 에는 경로가 없어 통계 목적 열람은 허용한다."""
        _seed(client)
        r = client.get("/api/v1/exports/summary.pdf",
                       headers=self._headers(Role.AUDITOR, "auditor"))
        assert r.status_code == 200

    def test_owner_cannot_download_summary(self, client):
        _seed(client)
        r = client.get("/api/v1/exports/summary.pdf",
                       headers=self._headers(Role.OWNER, "hong"))
        assert r.status_code == 403

    def test_download_is_audited(self, client):
        _seed(client)
        client.get("/api/v1/exports/report.xlsx", headers=self._headers())
        from app.models import AuditLog

        session = next(db.get_session())
        verbs = [row.verb for row in session.query(AuditLog).all()]
        assert "export.download" in verbs

    def test_manager_export_scoped_to_department(self, client):
        """부서장 문서에 다른 부서 자산이 섞이면 안 된다."""
        mine = _seed(client, hostname="PC-MINE", account="hong")
        _seed(client, hostname="PC-OTHER", account="kim")
        session = next(db.get_session())
        dept = Department(name="경영지원팀", manager_account="mgr")
        session.add(dept)
        session.commit()
        session.get(Asset, mine).department_id = dept.id
        session.commit()

        r = client.get("/api/v1/exports/report.xlsx",
                       headers=self._headers(Role.MANAGER, "mgr"))
        from openpyxl import load_workbook

        ws = load_workbook(io.BytesIO(r.content))["자산별"]
        hosts = {row[0] for row in ws.iter_rows(min_row=6, values_only=True)}
        assert "PC-MINE" in hosts and "PC-OTHER" not in hosts


def _current_cycle() -> str:
    from app.reporting import current_cycle

    return current_cycle()


class TestReportingAggregation:
    def test_latest_scan_wins_within_cycle(self, client):
        """같은 회차에 재실행하면 마지막 결과만 집계돼야 한다."""
        asset_id, key = _enroll(client)
        _submit(client, asset_id, key, "first",
                [_finding("a.xlsx"), _finding("b.xlsx")])
        _submit(client, asset_id, key, "second", [_finding("a.xlsx")])
        from app.reporting import build_cycle_summary

        session = next(db.get_session())
        summary = build_cycle_summary(session, _current_cycle())
        assert summary.by_verdict.get("CRITICAL") == 1
        assert summary.submitted_assets == 1

    def test_trend_without_previous_cycle(self, client):
        _seed(client)
        _login(client)
        r = client.get("/dashboard/trend")
        assert r.status_code == 200
        assert "비교할 전 회차" in r.text

    def test_trend_with_previous_cycle(self, client):
        asset_id, key = _enroll(client)
        _submit(client, asset_id, key, "old", [_finding(), _finding("b.xlsx")])
        session = next(db.get_session())
        session.get(Scan, "old").cycle = "2000H1"
        session.commit()
        _submit(client, asset_id, key, "new", [_finding()])

        from app.reporting import compare_cycles, previous_cycle

        session = next(db.get_session())
        monkey_cycle = "2000H2"
        assert previous_cycle(monkey_cycle) == "2000H1"
        comparison = compare_cycles(session, monkey_cycle)
        assert comparison.previous is not None
        assert comparison.delta("CRITICAL") == -2
