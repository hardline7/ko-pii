"""스캔 파이프라인 오케스트레이션.

흐름::

    walker.walk → (증분 캐시 조회) → extract → detect_all → verdict.decide
                → 체크포인트 커밋 → ScanReport

워커 모델
---------
파일당 타임아웃은 **워커 안이 아니라 부모에서** 건다. 파서가 C 확장 안에서
멈추면 시그널로 끊을 수 없기 때문에, 프로세스 경계를 가진 부모가 시간을 재고
초과분은 워커째 교체한다. 그래야 문서 하나가 스캔 전체를 붙잡지 못한다.

증분 DB 쓰기는 부모만 한다 — 워커가 동시에 쓰면 SQLite 가 잠긴다.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Callable, Iterable, Sequence

from ko_pii.core.types import DetectionResult
from ko_pii.scanner.config import ScanConfig
from ko_pii.scanner.extract import ExtractFailure, extract, read_records_safe
from ko_pii.scanner.state import ScanState, restore_counters
from ko_pii.scanner.types import (
    VERDICT_ORDER,
    FileCandidate,
    FileFinding,
    Sample,
    ScanCounters,
    ScanReport,
    SkipReason,
    UnreadableFile,
    UnreadableReason,
    Verdict,
)
from ko_pii.scanner.verdict import count_identifier_rows, decide

if TYPE_CHECKING:
    from multiprocessing.pool import Pool

ProgressCallback = Callable[[int, str], None]

#: 체크포인트 커밋 주기(파일 수). 너무 잦으면 SQLite 쓰기가 병목이고,
#: 너무 뜸하면 재개 시 재검사 구간이 커진다.
CHECKPOINT_EVERY = 1_000


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sample_locator(text: str, detection: DetectionResult) -> str | None:
    """검출 위치를 사람이 찾아갈 수 있는 표기로. 실패하면 None."""
    line = text.count("\n", 0, detection.start) + 1
    return f"line {line}"


def build_samples(
    detections: Sequence[DetectionResult],
    text: str,
    config: ScanConfig,
) -> list[Sample]:
    """업로드용 샘플 생성 — **마스킹을 거친 값만** 담긴다.

    라벨별 개수를 제한하는 이유: 마스킹된 값이라도 전사 규모로 모이면 그
    자체가 표적이 된다. 길이 상한은 마스커가 처리하지 못한 이상 입력이
    통째로 실려 나가는 경로를 막는다.
    """
    if config.samples_per_label <= 0:
        return []
    per_label: dict[str, int] = {}
    out: list[Sample] = []
    for det in detections:
        used = per_label.get(det.label, 0)
        if used >= config.samples_per_label:
            continue
        sample = Sample.from_detection(
            det.label, det.text, _sample_locator(text, det)
        )
        if len(sample.masked) > config.max_sample_chars:
            sample = Sample(
                label=sample.label,
                masked=sample.masked[: config.max_sample_chars],
                loc=sample.loc,
            )
        per_label[det.label] = used + 1
        out.append(sample)
    return out


def scan_one(candidate: FileCandidate, config: ScanConfig) -> FileFinding | UnreadableFile:
    """파일 1건 처리 — 워커 진입점. 예외를 밖으로 내보내지 않는다."""
    from ko_pii.detect import detect_all

    t0 = time.time()
    result = extract(candidate.path, config)
    if isinstance(result, ExtractFailure):
        return UnreadableFile(
            path=candidate.path, reason=result.reason, detail=result.detail
        )

    text = result.text
    if not text:
        return FileFinding(
            path=candidate.path,
            size=candidate.size,
            mtime_ns=candidate.mtime_ns,
            verdict=Verdict.CLEAN,
            elapsed_s=time.time() - t0,
        )

    try:
        detections = detect_all(
            text,
            include=list(config.include_labels) if config.include_labels else None,
            exclude=list(config.exclude_labels) if config.exclude_labels else None,
        )
    except Exception as exc:
        return UnreadableFile(
            path=candidate.path,
            reason=UnreadableReason.UNKNOWN,
            detail=type(exc).__name__,
        )

    records = read_records_safe(candidate.path) if candidate.ext in (
        ".csv", ".tsv", ".xlsx", ".xlsm", ".xltx"
    ) else None
    rows = count_identifier_rows(detections, text, records)
    verdict, counts, combined = decide(detections, rows, config.thresholds)

    return FileFinding(
        path=candidate.path,
        size=candidate.size,
        mtime_ns=candidate.mtime_ns,
        verdict=verdict,
        label_counts=counts,
        identifier_rows=rows,
        combined_risk=combined,
        samples=build_samples(detections, text, config) if verdict != Verdict.CLEAN else [],
        elapsed_s=time.time() - t0,
    )


def _worker_init() -> None:  # pragma: no cover - 자식 프로세스에서 실행
    from ko_pii.scanner.priority import lower_self

    lower_self()


def _worker_entry(
    args: tuple[FileCandidate, ScanConfig],
) -> FileFinding | UnreadableFile:  # pragma: no cover - 자식 프로세스에서 실행
    candidate, config = args
    return scan_one(candidate, config)


def scan(
    config: ScanConfig,
    roots: tuple[str, ...] | None = None,
    *,
    state_path: str | None = None,
    resume: bool = False,
    on_progress: ProgressCallback | None = None,
    lower_priority: bool = True,
) -> ScanReport:
    """전체 스캔 실행."""
    from ko_pii.scanner.priority import lower_self

    if lower_priority:
        lower_self()

    config_fp = config.fingerprint()
    counters = ScanCounters()
    scan_id = uuid.uuid4().hex
    started_at = _now_iso()
    resume_after: str | None = None

    state = ScanState(state_path) if state_path else None
    try:
        if state is not None and resume:
            saved = state.load_checkpoint(config_fp)
            if saved is not None:
                scan_id = str(saved["scan_id"])
                started_at = str(saved["started_at"])
                resume_after = str(saved["cursor_path"])
                counters = restore_counters(saved["counters"])  # type: ignore[arg-type]

        findings, unreadable, truncated = _run(
            config=config,
            roots=roots,
            counters=counters,
            state=state,
            config_fp=config_fp,
            scan_id=scan_id,
            started_at=started_at,
            resume_after=resume_after,
            on_progress=on_progress,
        )
        if state is not None:
            state.clear_checkpoint(scan_id)
    finally:
        if state is not None:
            state.close()

    findings.sort(key=lambda f: (-VERDICT_ORDER.index(f.verdict), f.path))
    return ScanReport(
        scan_id=scan_id,
        started_at=started_at,
        finished_at=_now_iso(),
        policy_version=config.policy_version,
        config_fingerprint=config_fp,
        counters=counters,
        findings=findings,
        unreadable=unreadable,
        truncated_findings=truncated,
    )


def _run(
    *,
    config: ScanConfig,
    roots: tuple[str, ...] | None,
    counters: ScanCounters,
    state: ScanState | None,
    config_fp: str,
    scan_id: str,
    started_at: str,
    resume_after: str | None,
    on_progress: ProgressCallback | None,
) -> tuple[list[FileFinding], list[UnreadableFile], int]:
    from ko_pii.scanner import walker

    findings: list[FileFinding] = []
    unreadable: list[UnreadableFile] = []
    truncated = 0
    processed_since_commit = 0
    last_path = resume_after or ""

    def on_skip(_path: str, reason: SkipReason) -> None:
        counters.note_skip(reason)

    candidates = _pending(
        walker.walk(config, roots, on_skip=on_skip), resume_after
    )

    def absorb(
        candidate: FileCandidate, outcome: FileFinding | UnreadableFile
    ) -> None:
        nonlocal truncated, processed_since_commit, last_path
        if isinstance(outcome, UnreadableFile):
            counters.files_unreadable += 1
            counters.note_verdict(Verdict.UNREADABLE)
            unreadable.append(outcome)
        else:
            counters.files_scanned += 1
            counters.bytes_read += candidate.size
            counters.note_verdict(outcome.verdict)
            if outcome.verdict != Verdict.CLEAN:
                if len(findings) < config.max_findings:
                    findings.append(outcome)
                else:
                    truncated += 1
            if state is not None:
                state.remember(outcome, config_fp)
        last_path = candidate.path
        processed_since_commit += 1
        if on_progress is not None:
            on_progress(counters.files_seen, candidate.path)
        if state is not None and processed_since_commit >= CHECKPOINT_EVERY:
            state.save_checkpoint(
                scan_id, config_fp, started_at, last_path, counters
            )
            processed_since_commit = 0

    if config.workers > 1:
        _run_parallel(config, candidates, counters, state, config_fp, absorb)
    else:
        _run_serial(config, candidates, counters, state, config_fp, absorb)

    if state is not None:
        state.commit()
    return findings, unreadable, truncated


def _pending(
    candidates: Iterable[FileCandidate], resume_after: str | None
) -> Iterable[FileCandidate]:
    """재개 커서 이후만 통과. walker 가 정렬 순서를 보장하므로 성립한다."""
    if not resume_after:
        return candidates
    return (c for c in candidates if c.path > resume_after)


def _reuse_cached(
    candidate: FileCandidate,
    counters: ScanCounters,
    state: ScanState | None,
    config_fp: str,
) -> FileFinding | None:
    if state is None:
        return None
    cached = state.lookup(candidate, config_fp)
    if cached is None:
        return None
    counters.note_skip(SkipReason.UNCHANGED)
    return cached


def _run_serial(
    config: ScanConfig,
    candidates: Iterable[FileCandidate],
    counters: ScanCounters,
    state: ScanState | None,
    config_fp: str,
    absorb: Callable[[FileCandidate, FileFinding | UnreadableFile], None],
) -> None:
    for candidate in candidates:
        counters.files_seen += 1
        cached = _reuse_cached(candidate, counters, state, config_fp)
        if cached is not None:
            continue
        absorb(candidate, scan_one(candidate, config))


def _run_parallel(
    config: ScanConfig,
    candidates: Iterable[FileCandidate],
    counters: ScanCounters,
    state: ScanState | None,
    config_fp: str,
    absorb: Callable[[FileCandidate, FileFinding | UnreadableFile], None],
) -> None:  # pragma: no cover - 멀티프로세싱은 통합 테스트에서 검증
    from multiprocessing import Pool

    pool = Pool(processes=config.workers, initializer=_worker_init)
    try:
        batch: list[FileCandidate] = []
        for candidate in candidates:
            counters.files_seen += 1
            if _reuse_cached(candidate, counters, state, config_fp) is not None:
                continue
            batch.append(candidate)
            if len(batch) >= config.workers:
                pool = _process_batch(pool, batch, config, absorb)
                batch = []
        if batch:
            pool = _process_batch(pool, batch, config, absorb)
    finally:
        pool.terminate()
        pool.join()


def _process_batch(
    pool: "Pool",
    batch: list[FileCandidate],
    config: ScanConfig,
    absorb: Callable[[FileCandidate, FileFinding | UnreadableFile], None],
) -> "Pool":  # pragma: no cover - 멀티프로세싱
    """배치를 제출하고 결과를 회수. 살아 있는 풀을 반환한다.

    파서가 C 확장 안에서 멈추면 그 워커는 되살릴 수 없어 풀을 통째로
    교체해야 한다. 그러면 같은 배치의 *아직 회수하지 않은* 작업도 함께
    사라지므로, 그 항목들은 새 풀에 다시 제출한다. 매 회차마다 타임아웃 난
    항목 하나는 확정 기록되므로 남은 목록은 반드시 줄어든다.
    """
    from multiprocessing import Pool

    remaining = list(batch)
    while remaining:
        submitted = [
            (c, pool.apply_async(_worker_entry, ((c, config),))) for c in remaining
        ]
        resubmit: list[FileCandidate] = []
        pool_died = False
        for candidate, async_result in submitted:
            if pool_died:
                resubmit.append(candidate)
                continue
            try:
                outcome = async_result.get(timeout=config.file_timeout_s)
            except TimeoutError:
                absorb(
                    candidate,
                    UnreadableFile(
                        path=candidate.path,
                        reason=UnreadableReason.TIMEOUT,
                        detail="TimeoutError",
                    ),
                )
                pool.terminate()
                pool.join()
                pool = Pool(processes=config.workers, initializer=_worker_init)
                pool_died = True
                continue
            except Exception as exc:
                absorb(
                    candidate,
                    UnreadableFile(
                        path=candidate.path,
                        reason=UnreadableReason.UNKNOWN,
                        detail=type(exc).__name__,
                    ),
                )
                continue
            absorb(candidate, outcome)
        remaining = resubmit
    return pool
