"""사내 LDAP 인증 — 우회 경로와 권한 승격을 막는지.

점검 결과는 "어느 직원 PC 에 무엇이 있다" 는 정보라, 인증이 무너지면 점검
시스템 자체가 새로운 위험원이 된다. 그래서 다음을 개별로 잠근다.

* 빈 비밀번호로 바인드가 성공하는 LDAP 특유의 우회
* 폼으로 역할을 올리는 권한 승격
* 매핑된 그룹이 없는 계정에 기본 역할을 주는 것
* 검색 필터 인젝션
* 디렉터리 장애를 비밀번호 오류로 안내하는 것

실제 서버에 붙지 않는다 — 가짜 커넥션을 주입해 **로직만** 검증한다.
"""
from __future__ import annotations

import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("KPII_BOOTSTRAP_KEY", "test-bootstrap")
os.environ.setdefault("KPII_MASTER_KEY", "test-master-key")

from app import ldap_auth, ldap_settings as ldap_settings_mod  # noqa: E402
from app import settings as settings_mod  # noqa: E402
from app.ldap_settings import LdapSettings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.rbac import Role  # noqa: E402
from app.settings import ConfigError  # noqa: E402

BASE = "dc=example,dc=kr"
USER_DN = "uid=hong,ou=people,dc=example,dc=kr"
OFFICER_GROUP = "cn=privacy-officer,ou=groups,dc=example,dc=kr"
MANAGER_GROUP = "cn=dept-manager,ou=groups,dc=example,dc=kr"


def settings(**overrides) -> LdapSettings:
    base = dict(
        url="ldaps://ldap.example.kr:636",
        base_dn=BASE,
        bind_dn="cn=admin," + BASE,
        bind_password="service-secret",
        role_groups={
            Role.PRIVACY_OFFICER: (OFFICER_GROUP,),
            Role.MANAGER: ("dept-manager",),      # CN 만 적어도 되게
        },
    )
    base.update(overrides)
    return LdapSettings(**base)


# ── 가짜 디렉터리 ──────────────────────────────────────────────────
class FakeEntry:
    def __init__(self, dn: str, attributes: dict):
        self.entry_dn = dn
        self.entry_attributes_as_dict = attributes


class FakeConnection:
    def __init__(self, directory: "FakeDirectory", who: str):
        self.directory = directory
        self.who = who
        self.entries: list[FakeEntry] = []
        self.unbound = False

    def search(self, base, search_filter, attributes=None):
        self.directory.searches.append((base, search_filter))
        self.entries = self.directory.search(search_filter)

    def unbind(self):
        self.unbound = True


class FakeDirectory:
    """uid=hong 한 명. 비밀번호는 ``correct-horse``."""

    def __init__(self, groups=(OFFICER_GROUP,), member_of=True):
        self.groups = list(groups)
        self.member_of = member_of
        self.searches: list[tuple[str, str]] = []
        self.binds: list[tuple[str, str]] = []

    def connect(self, _settings, dn, password):
        self.binds.append((dn, password))
        if dn == "cn=admin," + BASE and password == "service-secret":
            return FakeConnection(self, dn)
        if dn == USER_DN and password == "correct-horse":
            return FakeConnection(self, dn)
        return None

    def search(self, search_filter):
        # 역방향 그룹 검색 필터에도 사용자 DN(= "uid=hong,…")이 들어가므로
        # 그룹 검색을 **먼저** 가른다.
        if "member=" in search_filter:
            return [FakeEntry(dn, {}) for dn in self.groups]
        if "uid=hong" in search_filter and "*" not in search_filter:
            attributes = {"memberOf": list(self.groups)} if self.member_of else {}
            return [FakeEntry(USER_DN, attributes)]
        return []


@pytest.fixture
def directory(monkeypatch):
    fake = FakeDirectory()
    monkeypatch.setattr(ldap_auth, "_connect", fake.connect)
    return fake


# ── 인증 ───────────────────────────────────────────────────────────
class TestAuthenticate:
    def test_success_maps_group_to_role(self, directory):
        identity = ldap_auth.authenticate("hong", "correct-horse", settings())
        assert identity is not None
        assert identity.role is Role.PRIVACY_OFFICER
        assert identity.user_dn == USER_DN
        assert identity.granted_by == OFFICER_GROUP

    def test_password_is_checked_by_rebinding_as_the_user(self, directory):
        """서비스 계정으로 찾기만 하고, 인증은 **본인 DN** 재바인드로 한다."""
        ldap_auth.authenticate("hong", "correct-horse", settings())
        assert directory.binds == [
            ("cn=admin," + BASE, "service-secret"),
            (USER_DN, "correct-horse"),
        ]

    def test_wrong_password_rejected(self, directory):
        assert ldap_auth.authenticate("hong", "wrong", settings()) is None

    @pytest.mark.parametrize("password", ["", "   ", None])
    def test_empty_password_never_binds(self, directory, password):
        """DN + 빈 비밀번호를 *익명 바인드* 로 처리해 성공을 돌려주는 서버가
        많다. 그대로 두면 계정 이름만 알면 로그인되는 우회가 된다."""
        assert ldap_auth.authenticate("hong", password or "", settings()) is None
        assert directory.binds == []      # 바인드 시도 자체를 하지 않는다

    def test_unknown_account_rejected(self, directory):
        assert ldap_auth.authenticate("nobody", "correct-horse", settings()) is None

    def test_filter_injection_is_escaped(self, directory):
        """``*)(uid=*`` 로 다른 사용자를 끌어오지 못해야 한다."""
        assert ldap_auth.authenticate("*)(uid=*", "correct-horse", settings()) is None
        base, search_filter = directory.searches[0]
        assert "*)(uid=*" not in search_filter
        assert "\\2a" in search_filter        # 이스케이프된 형태

    def test_no_mapped_group_is_denied(self, monkeypatch):
        """자격은 맞지만 줄 수 있는 권한이 없다 — 기본 역할을 주지 않는다."""
        fake = FakeDirectory(groups=("cn=everyone,ou=groups," + BASE,))
        monkeypatch.setattr(ldap_auth, "_connect", fake.connect)
        assert ldap_auth.authenticate("hong", "correct-horse", settings()) is None

    def test_reverse_group_search_when_no_memberof(self, monkeypatch):
        """``memberOf`` 오버레이가 없는 OpenLDAP 에서도 그룹을 찾아야 한다."""
        fake = FakeDirectory(member_of=False)
        monkeypatch.setattr(ldap_auth, "_connect", fake.connect)
        identity = ldap_auth.authenticate("hong", "correct-horse", settings())
        assert identity is not None and identity.role is Role.PRIVACY_OFFICER

    def test_directory_outage_is_not_an_auth_failure(self, monkeypatch):
        def boom(*_args, **_kwargs):
            raise ldap_auth.LdapUnavailable("connection refused")

        monkeypatch.setattr(ldap_auth, "_connect", boom)
        with pytest.raises(ldap_auth.LdapUnavailable):
            ldap_auth.authenticate("hong", "correct-horse", settings())


class TestRolePrecedence:
    def test_widest_role_wins(self):
        role, granted = ldap_auth.resolve_role(
            (MANAGER_GROUP, OFFICER_GROUP), settings())
        assert role is Role.PRIVACY_OFFICER
        assert granted == OFFICER_GROUP

    def test_cn_only_configuration_matches(self):
        role, _ = ldap_auth.resolve_role((MANAGER_GROUP,), settings())
        assert role is Role.MANAGER

    def test_unrelated_group_gives_nothing(self):
        assert ldap_auth.resolve_role(("cn=all,ou=groups," + BASE,),
                                      settings()) is None

    def test_similar_name_does_not_match(self):
        """``dept-manager-assistant`` 가 ``dept-manager`` 로 통과하면 안 된다."""
        assert ldap_auth.resolve_role(
            ("cn=dept-manager-assistant,ou=groups," + BASE,), settings()) is None


# ── 설정 ───────────────────────────────────────────────────────────
class TestSettings:
    @pytest.fixture(autouse=True)
    def _clean(self, monkeypatch):
        for key in list(os.environ):
            if key.startswith("KPII_LDAP"):
                monkeypatch.delenv(key, raising=False)
        ldap_settings_mod.reset_cache()
        yield
        ldap_settings_mod.reset_cache()

    def test_disabled_without_url(self):
        assert not ldap_settings_mod.is_configured()

    def test_secrets_come_from_the_environment(self, monkeypatch):
        monkeypatch.setenv("KPII_LDAP_URL", "ldaps://d.example.kr")
        monkeypatch.setenv("KPII_LDAP_BASE_DN", BASE)
        monkeypatch.setenv("KPII_LDAP_BIND_PASSWORD", "from-env")
        monkeypatch.setenv("KPII_LDAP_ROLE_PRIVACY_OFFICER", "privacy-officer")
        assert ldap_settings_mod.ldap_settings().bind_password == "from-env"

    def test_no_role_mapping_is_refused(self, monkeypatch):
        """그룹 매핑이 없으면 전원이 거부된다 — 기동 때 알려준다."""
        monkeypatch.setenv("KPII_LDAP_URL", "ldaps://d.example.kr")
        monkeypatch.setenv("KPII_LDAP_BASE_DN", BASE)
        with pytest.raises(ConfigError, match="그룹"):
            ldap_settings_mod.ldap_settings()

    def test_comma_separated_dns_are_refused_loudly(self, monkeypatch):
        """콤마로 나누면 DN 하나가 네 조각이 난다. 조용히 잘못 쪼개지면
        로그인은 되는데 권한만 안 붙는, 원인을 찾기 어려운 고장이 된다."""
        monkeypatch.setenv("KPII_LDAP_URL", "ldaps://d.example.kr")
        monkeypatch.setenv("KPII_LDAP_BASE_DN", BASE)
        monkeypatch.setenv("KPII_LDAP_ROLE_PRIVACY_OFFICER",
                           f"{OFFICER_GROUP},{MANAGER_GROUP}")
        with pytest.raises(ConfigError, match="콤마"):
            ldap_settings_mod.ldap_settings()

    @pytest.mark.parametrize("separator", ["|", "\n"])
    def test_multiple_groups_use_pipe_or_newline(self, monkeypatch, separator):
        monkeypatch.setenv("KPII_LDAP_URL", "ldaps://d.example.kr")
        monkeypatch.setenv("KPII_LDAP_BASE_DN", BASE)
        monkeypatch.setenv("KPII_LDAP_ROLE_PRIVACY_OFFICER",
                           f"{OFFICER_GROUP}{separator}{MANAGER_GROUP}")
        resolved = ldap_settings_mod.ldap_settings()
        assert resolved.role_groups[Role.PRIVACY_OFFICER] == (
            OFFICER_GROUP, MANAGER_GROUP)

    def test_single_dn_is_kept_whole(self, monkeypatch):
        monkeypatch.setenv("KPII_LDAP_URL", "ldaps://d.example.kr")
        monkeypatch.setenv("KPII_LDAP_BASE_DN", BASE)
        monkeypatch.setenv("KPII_LDAP_ROLE_AUDITOR", OFFICER_GROUP)
        resolved = ldap_settings_mod.ldap_settings()
        assert resolved.role_groups[Role.AUDITOR] == (OFFICER_GROUP,)

    def test_disabling_tls_verification_needs_an_explicit_ack(self, monkeypatch):
        monkeypatch.setenv("KPII_LDAP_URL", "ldaps://d.example.kr")
        monkeypatch.setenv("KPII_LDAP_BASE_DN", BASE)
        monkeypatch.setenv("KPII_LDAP_ROLE_AUDITOR", "audit")
        monkeypatch.setenv("KPII_LDAP_TLS_VERIFY", "0")
        with pytest.raises(ConfigError, match="중간자"):
            ldap_settings_mod.ldap_settings()

        monkeypatch.setenv("KPII_LDAP_TLS_INSECURE_ACK", "yes")
        ldap_settings_mod.reset_cache()
        assert ldap_settings_mod.ldap_settings().tls_verify is False


# ── 로그인 화면 ────────────────────────────────────────────────────
@pytest.fixture
def ldap_client(tmp_path, monkeypatch):
    monkeypatch.setenv("KPII_BOOTSTRAP_KEY", "test-bootstrap")
    monkeypatch.setenv("KPII_MASTER_KEY", "test-master-key")
    monkeypatch.setenv("KPII_OPERATOR_PASSWORD", "pilot-password")
    monkeypatch.setenv("KPII_LDAP_URL", "ldaps://ldap.example.kr:636")
    monkeypatch.setenv("KPII_LDAP_BASE_DN", BASE)
    monkeypatch.setenv("KPII_LDAP_BIND_DN", "cn=admin," + BASE)
    monkeypatch.setenv("KPII_LDAP_BIND_PASSWORD", "service-secret")
    monkeypatch.setenv("KPII_LDAP_ROLE_PRIVACY_OFFICER", OFFICER_GROUP)
    monkeypatch.setenv("KPII_LDAP_ROLE_MANAGER", "dept-manager")
    settings_mod.reset_cache()
    ldap_settings_mod.reset_cache()
    fake = FakeDirectory()
    monkeypatch.setattr(ldap_auth, "_connect", fake.connect)
    app = create_app(f"sqlite:///{tmp_path}/t.sqlite")
    with TestClient(app) as client:
        yield client, fake
    settings_mod.reset_cache()
    ldap_settings_mod.reset_cache()


class TestLoginScreen:
    def test_role_selector_is_gone_under_ldap(self, ldap_client):
        client, _ = ldap_client
        body = client.get("/login").text
        assert 'name="role"' not in body
        assert "그룹" in body

    def test_login_uses_the_directory(self, ldap_client):
        client, _ = ldap_client
        response = client.post(
            "/login", data={"account": "hong", "password": "correct-horse"},
            follow_redirects=False)
        assert response.status_code == 303
        assert "kpii_session" in response.cookies

    def test_pilot_password_stops_working(self, ldap_client):
        """LDAP 이 켜지면 공유 비밀번호로는 절대 들어올 수 없어야 한다."""
        client, _ = ldap_client
        response = client.post(
            "/login", data={"account": "hong", "password": "pilot-password"},
            follow_redirects=False)
        assert response.status_code == 401

    def test_form_cannot_choose_a_role(self, ldap_client):
        """폼에 role 을 실어 보내도 그룹이 정한 역할을 이기지 못한다."""
        client, fake = ldap_client
        fake.groups = [MANAGER_GROUP]
        client.post("/login",
                    data={"account": "hong", "password": "correct-horse",
                          "role": "privacy_officer"},
                    follow_redirects=False)
        from app import session as session_mod

        cookie = client.cookies.get(session_mod.COOKIE_NAME)
        data = session_mod.verify(cookie)
        assert data is not None and data.role == Role.MANAGER.value

    def test_pilot_login_can_be_switched_off_entirely(self, tmp_path, monkeypatch):
        """LDAP 을 아직 안 켠 상태라도, 운영에서는 파일럿 로그인을 끌 수 있어야
        한다 — 공유 비밀번호 하나가 전사 열람 권한이기 때문이다."""
        monkeypatch.setenv("KPII_BOOTSTRAP_KEY", "test-bootstrap")
        monkeypatch.setenv("KPII_MASTER_KEY", "test-master-key")
        monkeypatch.setenv("KPII_OPERATOR_PASSWORD", "pilot-password")
        monkeypatch.setenv("KPII_DEV_AUTH", "0")
        for key in list(os.environ):
            if key.startswith("KPII_LDAP"):
                monkeypatch.delenv(key, raising=False)
        settings_mod.reset_cache()
        ldap_settings_mod.reset_cache()
        app = create_app(f"sqlite:///{tmp_path}/off.sqlite")
        with TestClient(app) as client:
            response = client.post(
                "/login",
                data={"account": "hong", "password": "pilot-password",
                      "role": "privacy_officer"},
                follow_redirects=False)
        assert response.status_code == 401
        settings_mod.reset_cache()

    def test_outage_is_reported_as_such(self, ldap_client, monkeypatch):
        client, _ = ldap_client

        def boom(*_a, **_k):
            raise ldap_auth.LdapUnavailable("connection refused")

        monkeypatch.setattr(ldap_auth, "_connect", boom)
        response = client.post(
            "/login", data={"account": "hong", "password": "correct-horse"})
        assert response.status_code == 503
        assert "인증 서버" in response.text
