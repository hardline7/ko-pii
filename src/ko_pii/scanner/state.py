"""로컬 스캔 상태 — 증분 지문 캐시 + 체크포인트.

둘 다 같은 SQLite 파일에 있다. 별도 파일로 두면 재개 시점에 두 상태가
엇갈릴 수 있어(지문은 갱신됐는데 커서는 옛것) 한 트랜잭션으로 묶는다.

증분 재사용 조건
----------------
``path`` · ``size`` · ``mtime_ns`` · ``config_fp`` 가 **모두** 일치할 때만
이전 결과를 재사용한다. 임계값이나 라벨 집합을 바꾸면 ``config_fp`` 가
달라져 자동으로 전량 재스캔된다 — 정책만 고치고 결과가 그대로 남아 있는
사고를 막는다.

내용이 바뀌어도 mtime 을 보존하는 도구가 있으므로, 반기 점검에서는
:meth:`ScanConfig.with_cycle` 로 회차마다 지문을 갈아 전량 재스캔하고
증분은 *같은 회차 내 재실행(중단 후 재개)* 에서만 효과를 보게 한다.
"""
from __future__ import annotations

import json
import os
import sqlite3
from typing import Iterator

from ko_pii.scanner.types import (
    FileCandidate,
    FileFinding,
    ScanCounters,
    Sample,
    Verdict,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS file_fingerprint (
  path            TEXT NOT NULL,
  config_fp       TEXT NOT NULL,
  size            INTEGER NOT NULL,
  mtime_ns        INTEGER NOT NULL,
  verdict         TEXT NOT NULL,
  label_counts    TEXT NOT NULL,
  identifier_rows INTEGER NOT NULL,
  combined_risk   TEXT NOT NULL,
  samples         TEXT NOT NULL,
  scanned_at      INTEGER NOT NULL,
  PRIMARY KEY (path, config_fp)
);

CREATE TABLE IF NOT EXISTS checkpoint (
  scan_id     TEXT PRIMARY KEY,
  config_fp   TEXT NOT NULL,
  started_at  TEXT NOT NULL,
  cursor_path TEXT NOT NULL,
  counters    TEXT NOT NULL,
  updated_at  INTEGER NOT NULL
);
"""


class ScanState:
    """스캔 상태 저장소. 컨텍스트 매니저로 쓴다."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def __enter__(self) -> "ScanState":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    # ── 증분 지문 ────────────────────────────────────────────────
    def lookup(self, candidate: FileCandidate, config_fp: str) -> FileFinding | None:
        """네 값이 모두 일치할 때만 이전 결과를 돌려준다."""
        row = self._conn.execute(
            "SELECT * FROM file_fingerprint WHERE path = ? AND config_fp = ?",
            (candidate.path, config_fp),
        ).fetchone()
        if row is None:
            return None
        if row["size"] != candidate.size or row["mtime_ns"] != candidate.mtime_ns:
            return None
        return FileFinding(
            path=row["path"],
            size=row["size"],
            mtime_ns=row["mtime_ns"],
            verdict=Verdict(row["verdict"]),
            label_counts=json.loads(row["label_counts"]),
            identifier_rows=row["identifier_rows"],
            combined_risk=row["combined_risk"],
            samples=[Sample(**s) for s in json.loads(row["samples"])],
        )

    def remember(self, finding: FileFinding, config_fp: str) -> None:
        """판정 결과를 캐시. 저장되는 샘플은 이미 마스킹된 값이다."""
        self._conn.execute(
            """
            INSERT INTO file_fingerprint
              (path, config_fp, size, mtime_ns, verdict, label_counts,
               identifier_rows, combined_risk, samples, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%s','now'))
            ON CONFLICT(path, config_fp) DO UPDATE SET
              size=excluded.size, mtime_ns=excluded.mtime_ns,
              verdict=excluded.verdict, label_counts=excluded.label_counts,
              identifier_rows=excluded.identifier_rows,
              combined_risk=excluded.combined_risk, samples=excluded.samples,
              scanned_at=excluded.scanned_at
            """,
            (
                finding.path,
                config_fp,
                finding.size,
                finding.mtime_ns,
                finding.verdict.value,
                json.dumps(finding.label_counts, ensure_ascii=False),
                finding.identifier_rows,
                finding.combined_risk,
                json.dumps(
                    [
                        {"label": s.label, "masked": s.masked, "loc": s.loc}
                        for s in finding.samples
                    ],
                    ensure_ascii=False,
                ),
            ),
        )

    def purge_stale(self, config_fp: str) -> int:
        """다른 정책 지문의 캐시를 지운다. 반환값은 삭제 행 수."""
        cur = self._conn.execute(
            "DELETE FROM file_fingerprint WHERE config_fp != ?", (config_fp,)
        )
        self._conn.commit()
        return cur.rowcount

    # ── 체크포인트 ───────────────────────────────────────────────
    def save_checkpoint(
        self,
        scan_id: str,
        config_fp: str,
        started_at: str,
        cursor_path: str,
        counters: ScanCounters,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO checkpoint
              (scan_id, config_fp, started_at, cursor_path, counters, updated_at)
            VALUES (?, ?, ?, ?, ?, strftime('%s','now'))
            ON CONFLICT(scan_id) DO UPDATE SET
              cursor_path=excluded.cursor_path, counters=excluded.counters,
              updated_at=excluded.updated_at
            """,
            (
                scan_id,
                config_fp,
                started_at,
                cursor_path,
                json.dumps(
                    {
                        "files_seen": counters.files_seen,
                        "files_scanned": counters.files_scanned,
                        "files_skipped": counters.files_skipped,
                        "files_unreadable": counters.files_unreadable,
                        "bytes_read": counters.bytes_read,
                        "skip_breakdown": counters.skip_breakdown,
                        "verdict_breakdown": counters.verdict_breakdown,
                    },
                    ensure_ascii=False,
                ),
            ),
        )
        self._conn.commit()

    def load_checkpoint(self, config_fp: str) -> dict[str, object] | None:
        """같은 정책 지문의 가장 최근 체크포인트.

        정책이 바뀌었으면 이어받지 않는다 — 앞부분은 옛 기준, 뒷부분은 새
        기준으로 판정된 결과가 섞이는 걸 막기 위해서다.
        """
        row = self._conn.execute(
            "SELECT * FROM checkpoint WHERE config_fp = ? "
            "ORDER BY updated_at DESC LIMIT 1",
            (config_fp,),
        ).fetchone()
        if row is None:
            return None
        return {
            "scan_id": row["scan_id"],
            "started_at": row["started_at"],
            "cursor_path": row["cursor_path"],
            "counters": json.loads(row["counters"]),
        }

    def clear_checkpoint(self, scan_id: str) -> None:
        self._conn.execute("DELETE FROM checkpoint WHERE scan_id = ?", (scan_id,))
        self._conn.commit()

    def commit(self) -> None:
        self._conn.commit()

    def iter_fingerprints(self, config_fp: str) -> Iterator[sqlite3.Row]:
        yield from self._conn.execute(
            "SELECT * FROM file_fingerprint WHERE config_fp = ? ORDER BY path",
            (config_fp,),
        )


def _as_int(value: object) -> int:
    """체크포인트 JSON 은 손상됐을 수 있다 — 숫자가 아니면 0 으로 본다."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return 0
    return 0


def restore_counters(data: dict[str, object]) -> ScanCounters:
    """체크포인트 JSON 을 :class:`ScanCounters` 로 복원."""
    c = ScanCounters()
    c.files_seen = _as_int(data.get("files_seen"))
    c.files_scanned = _as_int(data.get("files_scanned"))
    c.files_skipped = _as_int(data.get("files_skipped"))
    c.files_unreadable = _as_int(data.get("files_unreadable"))
    c.bytes_read = _as_int(data.get("bytes_read"))
    skip = data.get("skip_breakdown") or {}
    verdicts = data.get("verdict_breakdown") or {}
    c.skip_breakdown = dict(skip) if isinstance(skip, dict) else {}
    c.verdict_breakdown = dict(verdicts) if isinstance(verdicts, dict) else {}
    return c
