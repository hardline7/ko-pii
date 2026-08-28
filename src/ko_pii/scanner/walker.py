"""스캔 대상 선정 — 트리 순회 + 제외 정책 + 크기·확장자 필터.

``os.walk`` 를 쓰되 **제외 디렉토리는 하위로 내려가기 전에 가지치기**한다.
``node_modules`` 안에 들어갔다가 나오는 식이면 파일 수만 수십만 건 늘고
스캔 시간이 몇 배가 된다.

경로는 **정렬된 순서로** 산출한다. 체크포인트 재개가 "마지막으로 끝낸 경로
이후부터"라는 단순한 규칙으로 성립하려면 순서가 결정적이어야 한다.
"""
from __future__ import annotations

import fnmatch
import os
from typing import Callable, Iterator

from ko_pii.scanner.config import CLOUD_SYNC_DIRS, ScanConfig
from ko_pii.scanner.types import FileCandidate, SkipReason

SkipObserver = Callable[[str, SkipReason], None]


def _norm_segment(name: str) -> str:
    return name.strip().lower()


def _excluded_dir_names(config: ScanConfig) -> frozenset[str]:
    names = {_norm_segment(d) for d in config.exclude_dirs if not d.startswith("/")}
    if not config.follow_cloud_sync:
        names |= {_norm_segment(d) for d in CLOUD_SYNC_DIRS}
    return frozenset(names)


def _excluded_prefixes(config: ScanConfig) -> tuple[str, ...]:
    """``/System`` 처럼 절대경로로 지정된 제외 항목."""
    return tuple(
        d.rstrip("/").lower() for d in config.exclude_dirs if d.startswith("/")
    )


def is_excluded_dir(path: str, config: ScanConfig) -> bool:
    """디렉토리 *경로 전체* 가 제외 대상인지."""
    names = _excluded_dir_names(config)
    lowered = path.replace("\\", "/").lower()
    for prefix in _excluded_prefixes(config):
        if lowered == prefix or lowered.startswith(prefix + "/"):
            return True
    return any(_norm_segment(seg) in names for seg in lowered.split("/") if seg)


def _matches_glob(path: str, patterns: tuple[str, ...]) -> bool:
    if not patterns:
        return False
    normalized = path.replace("\\", "/")
    base = os.path.basename(normalized)
    return any(
        fnmatch.fnmatch(normalized, pat) or fnmatch.fnmatch(base, pat)
        for pat in patterns
    )


def walk(
    config: ScanConfig,
    roots: tuple[str, ...] | None = None,
    *,
    on_skip: SkipObserver | None = None,
) -> Iterator[FileCandidate]:
    """스캔 후보를 정렬된 순서로 산출.

    스킵된 파일은 버리지 않고 ``on_skip`` 으로 사유와 함께 통지한다 —
    "못 본 파일"이 집계에서 사라지면 점검 커버리지를 설명할 수 없게 된다.
    """
    from ko_pii.scanner.roots import default_roots

    targets = roots if roots is not None else config.roots
    if not targets:
        targets = default_roots(follow_network_drives=config.follow_network_drives)

    def note(path: str, reason: SkipReason) -> None:
        if on_skip is not None:
            on_skip(path, reason)

    seen: set[str] = set()
    for root in targets:
        if os.path.isfile(root):
            cand = _classify(root, config, note)
            if cand is not None and cand.path not in seen:
                seen.add(cand.path)
                yield cand
            continue
        if not os.path.isdir(root):
            continue
        if is_excluded_dir(root, config):
            note(root, SkipReason.EXCLUDED_DIR)
            continue
        yield from _walk_dir(root, config, note, seen)


def _walk_dir(
    root: str,
    config: ScanConfig,
    note: SkipObserver,
    seen: set[str],
) -> Iterator[FileCandidate]:
    excluded_names = _excluded_dir_names(config)
    prefixes = _excluded_prefixes(config)

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        # 하위로 내려가기 *전에* 가지치기 — 들어갔다 나오면 비용이 그대로 든다.
        kept: list[str] = []
        for name in dirnames:
            full = os.path.join(dirpath, name)
            lowered = full.replace("\\", "/").lower()
            if _norm_segment(name) in excluded_names:
                note(full, SkipReason.EXCLUDED_DIR)
                continue
            if any(lowered == p or lowered.startswith(p + "/") for p in prefixes):
                note(full, SkipReason.EXCLUDED_DIR)
                continue
            if not config.follow_symlinks and os.path.islink(full):
                note(full, SkipReason.SYMLINK)
                continue
            kept.append(name)
        dirnames[:] = sorted(kept)

        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            cand = _classify(full, config, note)
            if cand is None or cand.path in seen:
                continue
            seen.add(cand.path)
            yield cand


def _classify(
    path: str,
    config: ScanConfig,
    note: SkipObserver,
) -> FileCandidate | None:
    """단일 경로를 후보로 승격하거나 사유와 함께 스킵."""
    if not config.follow_symlinks and os.path.islink(path):
        note(path, SkipReason.SYMLINK)
        return None
    if _matches_glob(path, config.exclude_globs):
        note(path, SkipReason.EXCLUDED_GLOB)
        return None

    ext = os.path.splitext(path)[1].lower()
    if ext not in config.extensions:
        note(path, SkipReason.EXT_NOT_SCANNED)
        return None

    try:
        st = os.stat(path, follow_symlinks=False)
    except (PermissionError, OSError):
        note(path, SkipReason.PERMISSION)
        return None
    if not os.path.isfile(path):
        return None
    if st.st_size > config.max_file_bytes:
        note(path, SkipReason.TOO_LARGE)
        return None

    return FileCandidate(
        path=path, size=st.st_size, mtime_ns=st.st_mtime_ns, ext=ext
    )
