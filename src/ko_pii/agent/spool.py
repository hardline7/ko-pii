"""오프라인 큐 — 전송 실패분을 다음 실행 때 다시 올린다.

노트북은 점검 시각에 사내망 밖에 있을 수 있다. 그때 결과를 버리면 그 자산은
영영 "미실행"으로 남는다. 스풀 파일도 이미 마스킹된 페이로드라 원문을 담지
않는다.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Iterator

#: 보관 상한. 지나면 삭제한다 — 오래된 결과는 이미 무의미하고, 쌓아둘수록
#: 로컬에 남는 정보만 늘어난다.
MAX_AGE_DAYS = 90


def spool_dir(state_dir: str) -> str:
    return os.path.join(state_dir, "spool")


def enqueue(payload: dict[str, Any], state_dir: str) -> str:
    directory = spool_dir(state_dir)
    os.makedirs(directory, exist_ok=True)
    scan_id = str(payload.get("scan", {}).get("id") or int(time.time()))
    path = os.path.join(directory, f"{scan_id}.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)
    os.replace(tmp, path)  # 부분 기록된 파일이 큐에 보이지 않도록 원자적 교체
    return path


def pending(state_dir: str) -> list[str]:
    directory = spool_dir(state_dir)
    if not os.path.isdir(directory):
        return []
    return sorted(
        os.path.join(directory, name)
        for name in os.listdir(directory)
        if name.endswith(".json")
    )


def load(path: str) -> dict[str, Any] | None:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def discard(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def purge_expired(state_dir: str, max_age_days: int = MAX_AGE_DAYS) -> int:
    cutoff = time.time() - max_age_days * 86400
    removed = 0
    for path in pending(state_dir):
        try:
            if os.path.getmtime(path) < cutoff:
                os.remove(path)
                removed += 1
        except OSError:
            continue
    return removed


def iter_pending(state_dir: str) -> Iterator[tuple[str, dict[str, Any]]]:
    for path in pending(state_dir):
        data = load(path)
        if data is not None:
            yield path, data
