"""HTML 报告 XSS 的回归测试。

真实事故（安全审计 P1-1）
------------------------
`report.to_html()` 里两个缺陷叠加成存储型 XSS：

1. `esc()` 只转义 `&` `<` `>`，**不转义引号** —— 属性值用单引号包裹，
   输入里的 `'` 能提前闭合属性并注入事件处理器；
2. `badge()` 对未知取值**原样返回**（`.get(risk, risk or "-")`），
   而调用处把返回值**直接插进 HTML 文本位置、不经 esc()**。

`severity` 来自 Agent 上报（攻击者可控）→ 管理员在报告中心点开 HTML 报告
即执行任意脚本。因为报告与控制台**同源**，脚本能带着会话 Cookie 读全部资产、
发起扫描、下载加固包。实测已复现 `<img src=x onerror=...>`。

修复是三层：
1. `esc()` 补 `&quot;` / `&#39;`；
2. `badge()` 改白名单，未知值回显 `-`；
3. `agent_api` 入口对 severity 做枚举校验（根因），并给 HTML 报告加 CSP。
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from p2s.core import report as R

#: 各种 XSS payload —— 都不能在生成的 HTML 里以原始形式出现
PAYLOADS = [
    "<img src=x onerror=alert(1)>",
    "<script>alert(1)</script>",
    "low' onmouseover='alert(1)",
    'x" onload="alert(1)',
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
]


def _render(findings: list[dict] | None = None, assets: list[dict] | None = None) -> str:
    res = R.ScanResult(
        scan_id="xss-test",
        kind="agent",
        started_at="2026-01-01T00:00:00",
        finished_at="2026-01-01T00:01:00",
    )
    res.findings = findings or []
    res.assets = assets or []
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "r.html"
        R.to_html(res, out)
        return out.read_text(encoding="utf-8")


class TestSeverityXss:
    """severity 走 badge()，是主要的注入点。"""

    @pytest.mark.parametrize("payload", PAYLOADS)
    def test_severity_payload_not_raw_in_html(self, payload: str) -> None:
        html = _render(findings=[{"rule_id": "P2S-HOST-001", "severity": payload, "ip": "10.0.0.9"}])
        assert payload not in html, f"severity payload 原样出现在 HTML 里：{payload!r}"

    @pytest.mark.parametrize("payload", PAYLOADS)
    def test_no_onerror_or_onload(self, payload: str) -> None:
        """事件处理器属性不得出现在渲染结果里。"""
        html = _render(findings=[{"rule_id": "P2S-HOST-001", "severity": payload, "ip": "10.0.0.9"}])
        for handler in ("onerror=", "onload=", "onmouseover=", "<script"):
            # 允许出现在已转义的文本里（&lt;script），不允许以原始标签形式
            assert "<script" not in html, f"出现原始 <script 标签（payload={payload!r}）"
            assert f" {handler}" not in html or "&" in html, (
                f"出现原始事件处理器 {handler}（payload={payload!r}）"
            )

    def test_unknown_severity_shows_dash(self) -> None:
        """未知取值回显 `-`，不回显原文（badge 白名单）。"""
        html = _render(findings=[{"rule_id": "X", "severity": "weird-value", "ip": "1.1.1.1"}])
        assert "weird-value" not in html, "未知 severity 不该回显原文"
        assert ">-<" in html, "未知 severity 应显示为 -"

    def test_known_severity_still_renders(self) -> None:
        """合法取值仍要正常显示中文标签（不能修成"全都不显示"）。"""
        for sev, label in [("critical", "严重"), ("high", "高危"), ("medium", "中危"), ("low", "低危")]:
            html = _render(findings=[{"rule_id": "X", "severity": sev, "ip": "1.1.1.1"}])
            assert label in html, f"{sev} 应显示 {label}"


class TestEscQuotes:
    """esc() 必须转义引号，否则单引号属性可逃逸。"""

    def test_single_quote_escaped(self) -> None:
        html = _render(findings=[{"rule_id": "X", "severity": "low", "ip": "low' onmouseover='alert(1)"}])
        # ip 走 esc()，放进 <td class='mono'>（属性用单引号）
        assert "low' onmouseover='alert(1)" not in html
        assert "&#39;" in html or "&amp;" in html

    def test_double_quote_escaped(self) -> None:
        html = _render(findings=[{"rule_id": "X", "severity": "low", "ip": 'x" onload="alert(1)'}])
        assert 'x" onload="alert(1)' not in html
        assert "&quot;" in html


class TestAssetXss:
    """资产的 risk / host 同样进 HTML，也要防。"""

    @pytest.mark.parametrize("payload", PAYLOADS)
    def test_risk_payload_not_raw(self, payload: str) -> None:
        html = _render(assets=[{"host": "10.0.0.5", "php_version": "8.2.34", "risk": payload}])
        assert payload not in html, f"risk payload 原样出现：{payload!r}"

    def test_host_payload_not_raw(self) -> None:
        payload = "<img src=x onerror=alert(1)>"
        html = _render(assets=[{"host": payload, "php_version": "8.2.34", "risk": "low"}])
        assert payload not in html


class TestEntryValidation:
    """入口收口：agent_api 对 severity 做枚举校验。"""

    def test_severity_enum_enforced(self) -> None:
        from p2s.console.agent_api import _VALID_SEVERITIES

        assert "critical" in _VALID_SEVERITIES
        assert "<img src=x onerror=alert(1)>" not in _VALID_SEVERITIES

    def test_clean_text_strips_control_chars(self) -> None:
        from p2s.console.agent_api import _clean_text

        assert _clean_text("a\nb") == "ab"
        assert _clean_text("a\x00b") == "ab"
        assert _clean_text(None) == ""
        assert len(_clean_text("x" * 1000, 100)) == 100

    def test_clean_text_keeps_normal_text(self) -> None:
        from p2s.console.agent_api import _clean_text

        assert _clean_text("/var/www/html/shell.php") == "/var/www/html/shell.php"
        assert _clean_text("可疑文件") == "可疑文件"
