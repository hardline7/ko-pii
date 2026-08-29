"""사내 디렉터리 구조를 확인하는 진단 명령.

회사마다 트리 구조와 객체 클래스가 달라서, 설정을 맞추려면 **실제 서버를
한 번 들여다봐야** 한다. 이 명령은 조회만 하고 아무것도 바꾸지 않는다.

    python -m app.ldap_probe                # 트리·그룹 훑기
    python -m app.ldap_probe --account hong # 특정 계정이 어떻게 잡히는지

비밀번호는 절대 출력하지 않는다. 설정값도 DN 까지만 보여준다.
"""
from __future__ import annotations

import argparse
import sys

from app.ldap_settings import ldap_settings
from app.ldap_auth import _connect, _find_user, _reverse_group_search, resolve_role
from app.settings import ConfigError


def _line(title: str) -> None:
    print(f"\n── {title} " + "─" * max(0, 60 - len(title)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LDAP 설정 진단")
    parser.add_argument("--account", default="",
                        help="이 계정이 어떻게 검색되는지 확인 (비밀번호 불필요)")
    parser.add_argument("--limit", type=int, default=10,
                        help="샘플로 보여줄 엔트리 수")
    args = parser.parse_args(argv)

    try:
        settings = ldap_settings()
    except ConfigError as exc:
        print(f"설정 오류: {exc}", file=sys.stderr)
        return 2

    _line("설정")
    print(f"  URL           {settings.url}")
    print(f"  base DN       {settings.base_dn}")
    print(f"  서비스 계정    {settings.bind_dn or '(익명)'}")
    print(f"  비밀번호       {'설정됨' if settings.bind_password else '없음'}")
    print(f"  TLS 검증      {'켜짐' if settings.tls_verify else '꺼짐 (위험)'}")
    print(f"  사용자 필터    {settings.user_filter}")
    print(f"  그룹 속성      {settings.group_attribute}")
    print(f"  그룹 필터      {settings.group_filter}")
    for role, groups in settings.role_groups.items():
        print(f"  역할 {role.value:16s} ← {', '.join(groups)}")

    connection = _connect(settings, settings.bind_dn, settings.bind_password)
    if connection is None:
        print("\n서비스 계정 바인드 실패 — DN 또는 비밀번호를 확인하십시오.",
              file=sys.stderr)
        return 3
    print("\n  서비스 계정 바인드 성공")

    try:
        _line("조직 단위 (ou)")
        connection.search(settings.base_dn, "(objectClass=organizationalUnit)",
                          attributes=["ou"])
        for entry in connection.entries[:args.limit]:
            print(f"  {entry.entry_dn}")
        if not connection.entries:
            print("  (없음 — 평평한 트리이거나 검색 권한이 없습니다)")

        _line("그룹")
        connection.search(
            settings.group_base_dn or settings.base_dn,
            "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)"
            "(objectClass=posixGroup)(objectClass=group))",
            attributes=["cn"],
        )
        for entry in connection.entries[:args.limit]:
            print(f"  {entry.entry_dn}")
        if not connection.entries:
            print("  (없음 — KPII_LDAP_GROUP_BASE_DN 을 지정해 보십시오)")

        _line("사용자 샘플")
        connection.search(
            settings.base_dn,
            "(|(objectClass=inetOrgPerson)(objectClass=posixAccount)"
            "(objectClass=user))",
            attributes=["uid", "cn", "sAMAccountName", settings.group_attribute],
        )
        for entry in connection.entries[:args.limit]:
            print(f"  {entry.entry_dn}")

        if args.account:
            _line(f"계정 조회 — {args.account}")
            found = _find_user(connection, settings, args.account)
            if found is None:
                print("  검색 결과 없음 — KPII_LDAP_USER_FILTER 를 확인하십시오.")
                return 4
            user_dn, groups = found
            print(f"  DN      {user_dn}")
            if not groups:
                print(f"  {settings.group_attribute} 없음 → 역방향 검색")
                groups = _reverse_group_search(connection, settings, user_dn)
            for group in groups:
                print(f"  그룹    {group}")
            resolved = resolve_role(tuple(groups), settings)
            if resolved is None:
                print("  → 매핑되는 역할이 없어 **로그인이 거부**됩니다.")
                return 5
            role, granted_by = resolved
            print(f"  → 역할 {role.value} (근거: {granted_by})")
    finally:
        connection.unbind()
    return 0


if __name__ == "__main__":                    # pragma: no cover
    raise SystemExit(main())
