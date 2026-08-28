"""PC 로컬 리포트 — 본인이 오탐을 판별하고 정리하는 용도.

**이 파일은 절대 전송되지 않는다.** 중앙 서버로 가는 페이로드와 유일하게
다른 점이 여기에는 원문 맥락이 들어간다는 것인데, 그래야 파일 주인이
"이건 오탐" / "이건 지워야 할 파일"을 판단할 수 있기 때문이다.

판단에 필요한 최소한만 담는다: 어떤 파일에 무엇이 몇 건 있는지, 그리고
*마스킹된* 예시. 원문 스니펫을 그대로 박아 넣으면 리포트 파일 자체가
새로운 유출 지점이 되므로, 위치(줄 번호)만 알려주고 실제 값은 사용자가
파일을 열어 확인하게 한다.
"""
from __future__ import annotations

import html
import os
from datetime import datetime

from ko_pii.scanner.types import ScanReport, Verdict

_VERDICT_STYLE = {
    Verdict.CRITICAL: ("#a62a21", "즉시 조치"),
    Verdict.HIGH: ("#a85f14", "확인 필요"),
    Verdict.MEDIUM: ("#6f6712", "검토 권장"),
    Verdict.LOW: ("#41616f", "참고"),
}

_ACTION_GUIDE = """\
<ol>
  <li><b>업무상 보관이 필요한가?</b> 아니라면 삭제하세요. 휴지통도 비워야 합니다.</li>
  <li><b>필요하다면 여기 있어야 하는가?</b> 업무 시스템에 있어야 할 자료가
      PC 에 사본으로 남아 있는 경우가 가장 많습니다.</li>
  <li><b>꼭 PC 에 둬야 한다면</b> 문서 암호를 걸고 보관 기한을 정하세요.</li>
  <li><b>오탐이면</b> 그대로 두시면 됩니다. 사번·제품코드가 주민번호 형식과
      겹쳐 잡히는 경우가 있습니다.</li>
</ol>"""


def render_html(report: ScanReport) -> str:
    """리포트 HTML. 외부 리소스를 참조하지 않는 단일 파일."""
    rows = []
    for finding in report.findings:
        if finding.verdict == Verdict.CLEAN:
            continue
        color, action = _VERDICT_STYLE.get(finding.verdict, ("#444", "-"))
        labels = ", ".join(
            f"{label} {count}건"
            for label, count in sorted(
                finding.label_counts.items(), key=lambda kv: (-kv[1], kv[0])
            )
        )
        samples = "<br>".join(
            f"<code>{html.escape(s.masked)}</code>"
            f"<span class='loc'>{html.escape(s.loc or '')}</span>"
            for s in finding.samples
        )
        rows.append(
            f"<tr>"
            f"<td><span class='pill' style='background:{color}'>"
            f"{finding.verdict.value}</span><div class='act'>{action}</div></td>"
            f"<td class='path'>{html.escape(finding.path)}</td>"
            f"<td>{html.escape(labels)}</td>"
            f"<td>{finding.identifier_rows or '-'}</td>"
            f"<td class='samples'>{samples}</td>"
            f"</tr>"
        )

    unreadable_rows = "".join(
        f"<tr><td class='path'>{html.escape(u.path)}</td>"
        f"<td>{html.escape(u.reason.value)}</td></tr>"
        for u in report.unreadable
    )
    unreadable_block = (
        "<h2>열어보지 못한 파일</h2>"
        "<p>암호가 걸렸거나 스캔 이미지라 내용을 확인하지 못했습니다. "
        "개인정보가 <b>없다는 뜻이 아니므로</b> 직접 확인해 주세요.</p>"
        f"<table><thead><tr><th>파일</th><th>사유</th></tr></thead>"
        f"<tbody>{unreadable_rows}</tbody></table>"
        if unreadable_rows else ""
    )

    counters = report.counters
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>내 PC 개인정보 점검 결과</title>
<style>
 body {{ font-family: "Malgun Gothic","Apple SD Gothic Neo",system-ui,sans-serif;
        margin: 0; padding: 32px; background: #f4f6f4; color: #131c1a;
        line-height: 1.7; word-break: keep-all; }}
 .wrap {{ max-width: 1100px; margin: 0 auto; }}
 h1 {{ font-size: 26px; margin: 0 0 8px; }}
 h2 {{ font-size: 18px; margin: 36px 0 8px; }}
 .sub {{ color: #4c5c58; margin: 0 0 24px; }}
 .notice {{ border: 1px solid #d6dedb; border-left: 3px solid #0b6e63;
            background: #fff; padding: 14px 18px; margin: 20px 0; }}
 .stats {{ display: flex; flex-wrap: wrap; gap: 1px; background: #d6dedb;
           border: 1px solid #d6dedb; margin: 20px 0; }}
 .stat {{ background: #fff; padding: 12px 18px; flex: 1 1 140px; }}
 .stat b {{ display: block; font-size: 22px; }}
 .stat span {{ font-size: 12px; color: #778783; }}
 table {{ width: 100%; border-collapse: collapse; background: #fff;
          border: 1px solid #d6dedb; font-size: 14px; }}
 th {{ text-align: left; padding: 10px 12px; background: #eaeeec;
       border-bottom: 1px solid #d6dedb; font-size: 12px; color: #4c5c58; }}
 td {{ padding: 10px 12px; border-bottom: 1px solid #e5eae8;
       vertical-align: top; }}
 .path {{ font-family: ui-monospace, Menlo, monospace; font-size: 12px;
          word-break: break-all; }}
 .pill {{ color: #fff; padding: 2px 8px; border-radius: 3px; font-size: 11px; }}
 .act {{ font-size: 11px; color: #4c5c58; margin-top: 4px; }}
 .samples code {{ font-size: 12px; background: #eaeeec; padding: 1px 5px; }}
 .loc {{ color: #778783; font-size: 11px; margin-left: 6px; }}
 ol {{ padding-left: 20px; }}
</style></head><body><div class="wrap">
<h1>내 PC 개인정보 점검 결과</h1>
<p class="sub">{generated} 생성 · 정책 {html.escape(report.policy_version)}</p>

<div class="notice">
<b>이 파일은 이 PC 에만 저장되며 회사로 전송되지 않습니다.</b><br>
회사로는 파일 경로와 검출 건수, 마스킹된 예시만 전달됩니다.
</div>

<div class="stats">
  <div class="stat"><b>{counters.files_scanned:,}</b><span>검사한 파일</span></div>
  <div class="stat"><b>{len(report.findings):,}</b><span>조치 검토 대상</span></div>
  <div class="stat"><b>{counters.files_unreadable:,}</b><span>열지 못한 파일</span></div>
  <div class="stat"><b>{counters.files_skipped:,}</b><span>검사 대상 아님</span></div>
</div>

<h2>어떻게 해야 하나요</h2>
{_ACTION_GUIDE}

<h2>검토 대상 파일</h2>
<table><thead><tr>
  <th>등급</th><th>파일</th><th>검출 항목</th><th>행 수</th><th>예시(마스킹)</th>
</tr></thead><tbody>
{''.join(rows) or '<tr><td colspan="5">검출된 파일이 없습니다.</td></tr>'}
</tbody></table>

{unreadable_block}
</div></body></html>"""


def write_report(report: ScanReport, path: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_html(report))
    return path
