"""사내 LDAP 로 대시보드 로그인을 검증한다.

파일럿 로그인은 **공유 비밀번호 하나 + 역할 드롭다운** 이었다. 비밀번호를
아는 사람이면 누구나 ``개인정보보호 담당자`` 를 골라 전사 열람 권한을 가질
수 있다는 뜻이다. 점검 결과는 "어느 직원 PC 에 무엇이 있다" 는 정보라
그대로 두면 점검 시스템 자체가 새로운 위험원이 된다.

그래서 두 가지를 바꾼다.

1. 비밀번호 검증을 **사용자 본인 DN 으로 재바인드** 해서 한다. 서비스 계정은
   사용자 DN 을 *찾는* 데만 쓰고, 인증 자체에는 쓰지 않는다.
2. 역할을 **그룹 소속에서만** 가져온다. 폼에서 받지 않는다. 매핑되는 그룹이
   하나도 없으면 로그인을 거부한다 — 기본 역할을 주지 않는다.

주의해야 할 LDAP 특유의 함정 두 가지를 명시적으로 막는다.

* **빈 비밀번호 바인드** — DN 을 주고 비밀번호를 비우면 다수 서버가 이를
  *익명 바인드* 로 처리해 **성공을 반환한다.** 그대로 두면 계정 이름만 알면
  로그인되는 인증 우회가 된다. 바인드 전에 거절한다.
* **필터 인젝션** — 계정 입력이 검색 필터에 그대로 들어가면
  ``*)(uid=*`` 같은 값으로 다른 사용자를 끌어올 수 있다. 이스케이프한다.
"""
from __future__ import annotations

import logging
import ssl
from dataclasses import dataclass

from app.ldap_settings import LdapSettings, ldap_settings
from app.rbac import Principal, Role

logger = logging.getLogger(__name__)


class LdapUnavailable(RuntimeError):
    """디렉터리에 닿지 못했다. *인증 실패와 구분해야* 한다 — 서버 장애를
    비밀번호 오류로 안내하면 담당자가 엉뚱한 곳을 본다."""


@dataclass(frozen=True)
class LdapIdentity:
    account: str
    user_dn: str
    role: Role
    #: 역할을 정한 그룹. 감사로그에 남긴다.
    granted_by: str
    groups: tuple[str, ...]


def _escape(value: str) -> str:
    from ldap3.utils.conv import escape_filter_chars

    return escape_filter_chars(value)


def _tls(settings: LdapSettings):
    from ldap3 import Tls

    if not settings.tls_verify:
        return Tls(validate=ssl.CERT_NONE)
    return Tls(
        validate=ssl.CERT_REQUIRED,
        ca_certs_file=settings.ca_cert_file or None,
    )


def _server(settings: LdapSettings):
    from ldap3 import Server

    return Server(
        settings.url,
        use_ssl=settings.url.startswith("ldaps://"),
        tls=_tls(settings),
        get_info="NO_INFO",
        connect_timeout=settings.connect_timeout_s,
    )


def _connect(settings: LdapSettings, dn: str, password: str):
    """바인드된 연결. 자격이 틀리면 ``None``, 서버에 못 닿으면 예외."""
    from ldap3 import Connection
    from ldap3.core.exceptions import LDAPException

    try:
        connection = Connection(
            _server(settings), user=dn or None, password=password or None,
            auto_bind=False, receive_timeout=settings.connect_timeout_s,
        )
        if not connection.bind():
            return None
        return connection
    except LDAPException as exc:                      # 네트워크·TLS·프로토콜
        raise LdapUnavailable(str(exc)) from exc


def _cn_of(dn: str) -> str:
    """``cn=privacy,ou=groups,dc=…`` → ``privacy``."""
    head = dn.split(",", 1)[0]
    _, _, value = head.partition("=")
    return value.strip() or dn


def _matches(group_dn: str, configured: str) -> bool:
    """설정에는 그룹 DN 전체를 적어도 되고 CN 만 적어도 되게 한다."""
    configured = configured.strip()
    if not configured:
        return False
    return (
        group_dn.casefold() == configured.casefold()
        or _cn_of(group_dn).casefold() == configured.casefold()
    )


def resolve_role(
    groups: tuple[str, ...], settings: LdapSettings
) -> tuple[Role, str] | None:
    """그룹 소속 → 역할. 매핑이 없으면 ``None`` (= 로그인 거부)."""
    for role in settings.role_precedence:
        for configured in settings.role_groups.get(role, ()):
            for group_dn in groups:
                if _matches(group_dn, configured):
                    return role, group_dn
    return None


def _find_user(connection, settings: LdapSettings, account: str):
    """(사용자 DN, 그룹 목록). 못 찾으면 ``None``."""
    search_filter = settings.user_filter.format(account=_escape(account))
    connection.search(
        settings.base_dn, search_filter,
        attributes=[settings.group_attribute],
    )
    if not connection.entries:
        return None
    entry = connection.entries[0]
    user_dn = str(entry.entry_dn)
    groups: list[str] = []
    values = entry.entry_attributes_as_dict.get(settings.group_attribute) or []
    groups.extend(str(v) for v in values)
    return user_dn, groups


def _reverse_group_search(connection, settings: LdapSettings, user_dn: str):
    """``memberOf`` 오버레이가 없는 OpenLDAP 을 위한 역방향 검색."""
    base = settings.group_base_dn or settings.base_dn
    connection.search(
        base, settings.group_filter.format(user_dn=_escape(user_dn)),
        attributes=["cn"],
    )
    return [str(entry.entry_dn) for entry in connection.entries]


def authenticate(
    account: str, password: str, settings: LdapSettings | None = None
) -> LdapIdentity | None:
    """계정·비밀번호를 디렉터리로 검증하고 역할까지 정해서 돌려준다.

    ``None`` 은 인증 실패, :class:`LdapUnavailable` 은 디렉터리 장애다.
    """
    settings = settings or ldap_settings()
    account = account.strip()
    # 빈 비밀번호는 **바인드 전에** 막는다. 다수 서버가 익명 바인드로 처리해
    # 성공을 반환하기 때문에, 여기서 거르지 않으면 인증 우회가 된다.
    if not account or not password.strip():
        return None

    service = _connect(settings, settings.bind_dn, settings.bind_password)
    if service is None:
        raise LdapUnavailable(
            "서비스 계정 바인드에 실패했습니다 — KPII_LDAP_BIND_DN 과 "
            "KPII_LDAP_BIND_PASSWORD 를 확인하십시오."
        )
    try:
        found = _find_user(service, settings, account)
        if found is None:
            return None
        user_dn, groups = found
        if not groups:
            groups = _reverse_group_search(service, settings, user_dn)
    finally:
        service.unbind()

    # 여기가 진짜 인증이다 — 사용자 **본인 DN** 으로 재바인드.
    user_connection = _connect(settings, user_dn, password)
    if user_connection is None:
        return None
    user_connection.unbind()

    resolved = resolve_role(tuple(groups), settings)
    if resolved is None:
        # 자격은 맞지만 줄 수 있는 권한이 없다. 기본 역할을 주지 않는다.
        logger.warning(
            "LDAP 로그인 거부 — 매핑된 그룹 없음: account=%s groups=%d",
            account, len(groups),
        )
        return None
    role, granted_by = resolved
    return LdapIdentity(
        account=account, user_dn=user_dn, role=role,
        granted_by=granted_by, groups=tuple(groups),
    )


def to_principal(identity: LdapIdentity) -> Principal:
    return Principal(account=identity.account, role=identity.role)
