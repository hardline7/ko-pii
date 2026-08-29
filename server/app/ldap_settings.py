"""사내 LDAP 인증 설정.

**비밀은 코드나 저장소에 두지 않는다.** 전부 환경변수로 읽고, 값이 없으면
LDAP 인증을 *켜지 않는다* — 반쯤 설정된 상태로 조용히 약한 인증으로
떨어지는 것이 가장 나쁜 실패이기 때문이다.

국내 사내 디렉터리는 OpenLDAP 과 Active Directory 가 섞여 있고 트리 구조도
회사마다 다르다. 그래서 사용자 검색 필터와 그룹 조회 방식을 모두 설정으로
빼 두고, 실제 구조는 ``python -m app.ldap_probe`` 로 확인하게 한다.
"""
from __future__ import annotations

import functools
import os
from dataclasses import dataclass, field

from app.rbac import Role
from app.settings import ConfigError

#: 여러 그룹에 동시에 속할 때 어느 역할을 줄지. **폭이 넓은 쪽**이 이긴다.
#: 한 사람이 두 역할에 걸쳐 있는 것 자체가 그룹 정리가 필요하다는 신호이므로
#: 감사로그에 어느 그룹이 역할을 정했는지 남긴다.
DEFAULT_ROLE_PRECEDENCE = (
    Role.PRIVACY_OFFICER, Role.AUDITOR, Role.MANAGER, Role.OWNER,
)

#: OpenLDAP 기본값. AD 는 보통
#: ``(&(objectClass=user)(sAMAccountName={account}))`` 를 쓴다.
DEFAULT_USER_FILTER = "(&(objectClass=inetOrgPerson)(uid={account}))"

#: 그룹 역방향 검색 기본값. ``memberOf`` 오버레이가 없는 OpenLDAP 에서는
#: 이쪽이 유일한 방법이다.
DEFAULT_GROUP_FILTER = "(&(objectClass=groupOfNames)(member={user_dn}))"


@dataclass(frozen=True)
class LdapSettings:
    url: str
    base_dn: str
    #: 사용자 DN 을 찾기 위한 서비스 계정. 익명 검색이 되면 비워 둬도 된다.
    bind_dn: str = ""
    bind_password: str = ""
    user_filter: str = DEFAULT_USER_FILTER
    #: 사용자 엔트리에서 그룹을 담고 있는 속성 (AD·memberOf 오버레이).
    group_attribute: str = "memberOf"
    #: 역방향 그룹 검색 기준 DN. 비우면 ``base_dn`` 을 쓴다.
    group_base_dn: str = ""
    group_filter: str = DEFAULT_GROUP_FILTER
    #: 그룹 DN·CN → 역할.
    role_groups: dict[Role, tuple[str, ...]] = field(default_factory=dict)
    role_precedence: tuple[Role, ...] = DEFAULT_ROLE_PRECEDENCE
    #: TLS 인증서 검증. 끄려면 **명시적으로** 꺼야 한다.
    tls_verify: bool = True
    ca_cert_file: str = ""
    connect_timeout_s: int = 5


#: 그룹 목록 구분자. **콤마를 쓰지 않는다** — DN 안에 콤마가 들어가기 때문에
#: ``cn=a,ou=groups,dc=x`` 하나가 네 조각으로 쪼개진다. 조용히 잘못 쪼개지면
#: 로그인은 되는데 권한만 안 붙는, 원인을 찾기 어려운 고장이 된다.
_GROUP_SEPARATORS = ("\n", "|")


def _looks_like_two_dns(value: str) -> bool:
    """DN 두 개를 콤마로 이어 붙인 것인가.

    DN 의 ``dc=`` 성분은 언제나 **꼬리** 다. ``dc=`` 뒤에 다시 ``cn=`` 이
    나오면 서로 다른 DN 두 개가 붙은 것이다::

        cn=a,ou=groups,dc=example,dc=kr,cn=b,ou=groups,dc=example,dc=kr
                                       ^^^^ 여기서부터 두 번째 DN
    """
    seen_dc = False
    for rdn in value.split(","):
        attribute, separator, _ = rdn.strip().partition("=")
        if not separator:
            return False                       # DN 형태가 아니다 — 판단 보류
        if attribute.strip().lower() == "dc":
            seen_dc = True
        elif seen_dc:
            return True
    return False


def _split_groups(raw: str, variable: str) -> tuple[str, ...]:
    marker = "\x00"
    for separator in _GROUP_SEPARATORS:
        raw = raw.replace(separator, marker)
    names = tuple(part.strip() for part in raw.split(marker) if part.strip())
    for name in names:
        if _looks_like_two_dns(name):
            raise ConfigError(
                f"{variable} 을 콤마로 나눈 것 같습니다. 그룹 DN 에는 콤마가 "
                f"들어 있어 조각나거나 한 덩어리로 붙습니다 — 여러 개는 "
                f"'|' 또는 줄바꿈으로 구분하십시오 "
                f"(예: cn=a,ou=groups,dc=x|cn=b,ou=groups,dc=x)."
            )
    return names


def _role_groups() -> dict[Role, tuple[str, ...]]:
    groups: dict[Role, tuple[str, ...]] = {}
    for role in Role:
        variable = f"KPII_LDAP_ROLE_{role.value.upper()}"
        names = _split_groups(os.environ.get(variable, ""), variable)
        if names:
            groups[role] = names
    return groups


def is_configured() -> bool:
    return bool(os.environ.get("KPII_LDAP_URL", "").strip())


@functools.lru_cache(maxsize=1)
def ldap_settings() -> LdapSettings:
    url = os.environ.get("KPII_LDAP_URL", "").strip()
    if not url:
        raise ConfigError("KPII_LDAP_URL 이 없습니다. LDAP 인증이 꺼져 있습니다.")

    base_dn = os.environ.get("KPII_LDAP_BASE_DN", "").strip()
    if not base_dn:
        raise ConfigError("KPII_LDAP_BASE_DN 이 필요합니다.")

    role_groups = _role_groups()
    if not role_groups:
        raise ConfigError(
            "역할별 그룹이 하나도 설정되지 않았습니다 "
            "(KPII_LDAP_ROLE_PRIVACY_OFFICER 등). 그룹 매핑이 없으면 "
            "로그인에 성공해도 줄 수 있는 권한이 없어, 전원이 거부됩니다."
        )

    tls_verify = os.environ.get("KPII_LDAP_TLS_VERIFY", "1") != "0"
    if url.startswith("ldaps://") and not tls_verify:
        # 끄는 것 자체는 허용하되(사내 사설 CA 도입 전 과도기), 조용히 넘어가지
        # 않도록 별도 확인 변수를 요구한다.
        if os.environ.get("KPII_LDAP_TLS_INSECURE_ACK", "") != "yes":
            raise ConfigError(
                "KPII_LDAP_TLS_VERIFY=0 은 LDAPS 를 중간자 공격에 그대로 "
                "노출시킵니다. 그래도 진행하려면 KPII_LDAP_TLS_INSECURE_ACK=yes "
                "를 함께 설정하십시오. 사설 CA 라면 KPII_LDAP_CA_CERT 로 "
                "인증서를 지정하는 쪽이 맞습니다."
            )

    return LdapSettings(
        url=url,
        base_dn=base_dn,
        bind_dn=os.environ.get("KPII_LDAP_BIND_DN", "").strip(),
        bind_password=os.environ.get("KPII_LDAP_BIND_PASSWORD", ""),
        user_filter=os.environ.get("KPII_LDAP_USER_FILTER", DEFAULT_USER_FILTER),
        group_attribute=os.environ.get("KPII_LDAP_GROUP_ATTRIBUTE", "memberOf"),
        group_base_dn=os.environ.get("KPII_LDAP_GROUP_BASE_DN", "").strip(),
        group_filter=os.environ.get("KPII_LDAP_GROUP_FILTER", DEFAULT_GROUP_FILTER),
        role_groups=role_groups,
        tls_verify=tls_verify,
        ca_cert_file=os.environ.get("KPII_LDAP_CA_CERT", "").strip(),
        connect_timeout_s=int(os.environ.get("KPII_LDAP_TIMEOUT", "5")),
    )


def reset_cache() -> None:
    ldap_settings.cache_clear()
