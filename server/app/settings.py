"""서버 설정. 안전에 관한 값은 *기본값을 두지 않고* 없으면 거절한다."""
from __future__ import annotations

import functools
import os
from dataclasses import dataclass


class ConfigError(RuntimeError):
    """운영에 필수인 설정이 빠졌을 때. 조용히 약한 기본값으로 돌지 않는다."""


@dataclass(frozen=True)
class ServerSettings:
    #: 자산 등록에 필요한 공유 비밀. 배포 패키지에 함께 주입한다.
    bootstrap_key: str
    #: 등록키를 봉인 저장할 마스터 키 (32바이트 hex 또는 임의 문자열).
    master_key: str
    #: 대시보드 로그인 비밀번호(파일럿용). 비어 있으면 로그인이 아예 불가능해
    #: 화면이 무인증으로 열리는 사고를 막는다.
    operator_password: str = ""
    #: 결과 보관기간(일). 경과분은 파기 잡이 지운다.
    retention_days: int = 3 * 365
    max_body_bytes: int = 32 * 1024 * 1024


@functools.lru_cache(maxsize=1)
def server_settings() -> ServerSettings:
    bootstrap = os.environ.get("KPII_BOOTSTRAP_KEY", "")
    master = os.environ.get("KPII_MASTER_KEY", "")
    if not bootstrap or not master:
        raise ConfigError(
            "KPII_BOOTSTRAP_KEY 와 KPII_MASTER_KEY 가 필요합니다. "
            "설정하지 않으면 등록키를 안전하게 보관할 수 없어 기동을 거부합니다."
        )
    return ServerSettings(
        bootstrap_key=bootstrap,
        master_key=master,
        operator_password=os.environ.get("KPII_OPERATOR_PASSWORD", ""),
        retention_days=int(os.environ.get("KPII_RETENTION_DAYS", 3 * 365)),
    )


def reset_cache() -> None:
    """테스트에서 환경변수를 바꾼 뒤 호출."""
    server_settings.cache_clear()
