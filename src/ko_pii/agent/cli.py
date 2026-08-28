"""``ko-pii-scan`` — 직원 PC 점검 에이전트 진입점.

종료 코드에 의미를 고정한다. 자산관리 에이전트가 무인 실행 후 결과를 수집할
때 이 값으로 성패를 판단하기 때문이다. 특히 **3(권한 부족)** 이 중요하다 —
macOS 에서 전체 디스크 접근 권한이 없으면 문서 폴더가 통째로 비어 보이는데,
이를 0(정상)으로 보고하면 "검사했더니 깨끗함"이 되어 버린다.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Callable, Sequence

from ko_pii import __version__
from ko_pii.agent import consent, credentials, identity, settings as settings_mod
from ko_pii.agent import spool, uploader
from ko_pii.agent.settings import AgentSettings
from ko_pii.scanner import ScanConfig, ScanReport, build_payload, scan
from ko_pii.scanner.local_report import write_report

EXIT_OK = 0
EXIT_UPLOAD_FAILED = 2
EXIT_PERMISSION = 3
EXIT_CONFIG = 4
EXIT_INTERRUPTED = 5

REPORT_FILENAME = "report.html"
STATE_FILENAME = "state.sqlite"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ko-pii-scan",
        description="직원 PC 개인정보 보유현황 점검 — 원문은 전송하지 않습니다.",
    )
    p.add_argument("--self-check", action="store_true",
                   help="자가점검 모드: 로컬 리포트만 생성하고 전송하지 않습니다.")
    p.add_argument("--dry-run", action="store_true",
                   help="대상 파일 수만 세고 종료합니다 (소요시간 가늠용).")
    p.add_argument("--resume", action="store_true",
                   help="중단된 지점부터 이어서 검사합니다.")
    p.add_argument("--flush-spool", action="store_true",
                   help="전송하지 못하고 대기 중인 결과만 다시 보냅니다.")
    p.add_argument("--register", action="store_true",
                   help="반기 점검 스케줄을 등록합니다 (관리자 권한 필요).")
    p.add_argument("--unregister", action="store_true",
                   help="등록된 스케줄을 해제합니다.")
    p.add_argument("--root", action="append", dest="roots", metavar="PATH",
                   help="검사할 경로 (여러 번 지정 가능). 생략하면 OS 기본값.")
    p.add_argument("--server-url", help="결과를 보낼 중앙 서버 URL.")
    p.add_argument("--policy-version", default="dev", help="정책 버전 식별자.")
    p.add_argument("--state-dir", help="상태·리포트·대기 큐를 둘 디렉토리.")
    p.add_argument("--workers", type=int, help="병렬 워커 수.")
    p.add_argument("--no-priority-drop", action="store_true",
                   help="프로세스 우선순위를 낮추지 않습니다 (진단용).")
    p.add_argument("--quiet", action="store_true", help="진행 상황을 표시하지 않습니다.")
    p.add_argument("-V", "--version", action="version",
                   version=f"ko-pii-scan {__version__}")
    return p


def _probe_readability(roots: Sequence[str]) -> bool:
    """대표 경로를 실제로 읽어 권한을 자가 진단.

    macOS 전체 디스크 접근(TCC) 미승인 시 ``os.listdir`` 는 예외 없이 빈
    목록을 돌려준다. 그래서 "홈은 있는데 문서 폴더가 통째로 비었다"를
    권한 문제로 본다.
    """
    home = os.path.expanduser("~")
    probes = [os.path.join(home, name) for name in ("Documents", "Desktop", "문서")]
    existing = [p for p in probes if os.path.isdir(p)]
    if not existing:
        return True  # 판단 근거 없음 — 통과시킨다
    for path in existing:
        try:
            if os.listdir(path):
                return True
        except PermissionError:
            return False
        except OSError:
            continue
    return False


def _progress(quiet: bool) -> Callable[[int, str], None] | None:
    if quiet:
        return None
    def report(seen: int, path: str) -> None:
        if seen % 200 == 0:
            sys.stderr.write(f"\r검사 중… {seen:,}개")
            sys.stderr.flush()

    return report


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.register or args.unregister:
        from ko_pii.agent import schedule

        result = schedule.register() if args.register else schedule.unregister()
        sys.stderr.write(
            f"스케줄 {'등록' if args.register else '해제'}: "
            f"{'성공' if result.ok else '실패'} ({result.backend}) {result.detail}\n"
        )
        return EXIT_OK if result.ok else EXIT_CONFIG

    cfg = settings_mod.load(
        server_url=args.server_url,
        state_dir=args.state_dir,
        submit=False if args.self_check else None,
    )
    state_dir = cfg.resolved_state_dir()
    os.makedirs(state_dir, exist_ok=True)

    if args.flush_spool:
        return _flush_spool(cfg, state_dir)

    asset = identity.collect(__version__)
    consent.show_notice(state_dir, asset["account"], interactive=sys.stderr.isatty())

    roots = tuple(args.roots) if args.roots else ()
    scan_config = ScanConfig(
        policy_version=args.policy_version,
        roots=roots,
        workers=args.workers or 2,
    )

    if args.dry_run:
        return _dry_run(scan_config)

    probe_roots = roots or (os.path.expanduser("~"),)
    if not _probe_readability(probe_roots):
        sys.stderr.write(
            "오류: 파일을 읽을 권한이 없습니다.\n"
            "  macOS 라면 시스템 설정 → 개인정보 보호 및 보안 → 전체 디스크 접근\n"
            "  에서 이 프로그램을 허용한 뒤 다시 실행해 주세요.\n"
            "  (권한 없이 검사하면 '개인정보 없음'으로 잘못 보고됩니다.)\n"
        )
        return EXIT_PERMISSION

    try:
        report = scan(
            scan_config,
            state_path=os.path.join(state_dir, STATE_FILENAME),
            resume=args.resume,
            on_progress=_progress(args.quiet),
            lower_priority=not args.no_priority_drop,
        )
    except KeyboardInterrupt:
        sys.stderr.write("\n중단되었습니다. --resume 으로 이어서 검사할 수 있습니다.\n")
        return EXIT_INTERRUPTED

    if not args.quiet:
        sys.stderr.write("\r" + " " * 40 + "\r")

    report_path = write_report(report, os.path.join(state_dir, REPORT_FILENAME))
    _print_summary(report, report_path)

    if not cfg.submit or args.self_check:
        sys.stderr.write("자가점검 모드 — 결과를 전송하지 않았습니다.\n")
        return EXIT_OK

    payload = build_payload(report, asset)
    return _submit(cfg, state_dir, payload, asset)


def _dry_run(scan_config: ScanConfig) -> int:
    from ko_pii.scanner.walker import walk

    total = 0
    total_bytes = 0
    for candidate in walk(scan_config):
        total += 1
        total_bytes += candidate.size
    sys.stderr.write(
        f"검사 대상 {total:,}개 파일 / {total_bytes / 1024 / 1024:,.0f} MB\n"
        "실제 소요시간은 문서 종류에 따라 다릅니다.\n"
    )
    return EXIT_OK


def _print_summary(report: ScanReport, report_path: str) -> None:
    counters = report.counters
    lines = [
        "",
        f"검사 완료 — 파일 {counters.files_scanned:,}개 검사, "
        f"{len(report.findings):,}개 검토 대상",
    ]
    for verdict in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = counters.verdict_breakdown.get(verdict, 0)
        if n:
            lines.append(f"  {verdict:9s} {n:,}")
    if counters.files_unreadable:
        lines.append(
            f"  열지 못한 파일 {counters.files_unreadable:,}개 "
            "(개인정보가 없다는 뜻이 아닙니다)"
        )
    lines.append(f"상세 결과: {report_path}")
    sys.stderr.write("\n".join(lines) + "\n")


def _submit(
    cfg: AgentSettings,
    state_dir: str,
    payload: dict[str, Any],
    asset: dict[str, Any],
) -> int:
    if not cfg.server_url:
        sys.stderr.write("서버 URL 이 설정되지 않아 결과를 보관만 했습니다.\n")
        spool.enqueue(payload, state_dir)
        return EXIT_CONFIG

    asset_id = cfg.asset_id
    key = credentials.load(settings_mod.system_config_dir())
    if not asset_id or not key:
        if not cfg.bootstrap_key:
            sys.stderr.write("등록키가 없고 부트스트랩 키도 설정되지 않았습니다.\n")
            spool.enqueue(payload, state_dir)
            return EXIT_CONFIG
        enrolled = uploader.enroll(
            server_url=cfg.server_url, bootstrap_key=cfg.bootstrap_key,
            asset=asset, verify_tls=cfg.verify_tls, timeout_s=cfg.timeout_s,
        )
        if enrolled is None:
            sys.stderr.write("자산 등록에 실패해 결과를 보관했습니다.\n")
            spool.enqueue(payload, state_dir)
            return EXIT_UPLOAD_FAILED
        asset_id, key = enrolled
        credentials.store(key, settings_mod.system_config_dir())

    result = uploader.post_scan(
        payload, server_url=cfg.server_url, asset_id=asset_id, enroll_key=key,
        verify_tls=cfg.verify_tls, timeout_s=cfg.timeout_s,
    )
    if result.ok:
        sys.stderr.write("결과를 전송했습니다.\n")
        spool.purge_expired(state_dir)
        return EXIT_OK

    spool.enqueue(payload, state_dir)
    sys.stderr.write(
        f"전송 실패({result.detail}) — 결과를 보관했습니다. "
        "다음 실행 때 다시 시도합니다.\n"
    )
    return EXIT_UPLOAD_FAILED


def _flush_spool(cfg: AgentSettings, state_dir: str) -> int:
    key = credentials.load(settings_mod.system_config_dir())
    if not cfg.server_url or not cfg.asset_id or not key:
        sys.stderr.write("서버 설정 또는 등록키가 없어 전송할 수 없습니다.\n")
        return EXIT_CONFIG
    sent = failed = 0
    for path, payload in spool.iter_pending(state_dir):
        result = uploader.post_scan(
            payload, server_url=cfg.server_url, asset_id=cfg.asset_id,
            enroll_key=key, verify_tls=cfg.verify_tls, timeout_s=cfg.timeout_s,
        )
        if result.ok:
            spool.discard(path)
            sent += 1
        else:
            failed += 1
    sys.stderr.write(f"대기분 전송: 성공 {sent}건, 실패 {failed}건\n")
    return EXIT_OK if failed == 0 else EXIT_UPLOAD_FAILED


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
