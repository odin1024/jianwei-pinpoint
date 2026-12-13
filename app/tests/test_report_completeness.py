"""HTML/Markdown 报告完整性与呈现的回归测试（1.8.5）。

真实缺陷
--------
1. **HTML 报告漏掉失败信息**：`ScanResult.errors` 一直在数据里、Markdown 也
   一直渲染，但 `to_html` 从未引用 —— 客户拿到的 HTML 比内部看的 MD 少了
   "采集异常"，会把"没扫到"读成"没问题"。违反"失败必须可见"。
2. **品牌名截断**：`APP_TAGLINE = "PHP 暴露面评估"`，报告页眉/页脚印出
   半截名字，与控制台「PHP2Shell暴露面评估系统」不一致。
3. **内部枚举直出**：「版本判定」列印 `vulnerable` / `patched`，客户看不懂。
4. **摘要与明细自相矛盾**：KPI 只统计命中条数，资产表里有「严重」资产时
   摘要全 0；且 `risk` 对 critical 资产只返回 `high`，右上角徽章与明细打架。
5. **目标只显示数量**：`target_label`（扫的是什么）从未渲染；日志扫描时
   "目标 10 个"其实是日志条数，极易误解。
6. **报告无工具版本**：交付物无法追溯到哪个版本生成。
7. **标题恒定**：日志分析也印"PHP 暴露面检测报告"。
8. **覆盖缺口只在 MD 有**：HTML 丢了「规则覆盖缺口」。
9. **资产变化从不渲染**：设备发现的核心信息（新增/变更/消失）完全缺失。
"""

from __future__ import annotations

import pytest

from p2s.core import brand
from p2s.core.report import ScanResult, to_html, to_markdown
from p2s.core.versions import Status, status_label


def _result(**kw) -> ScanResult:
    base = dict(
        scan_id="t-1",
        kind="discover",
        started_at="2026-12-13T00:00:00",
        finished_at="2026-12-13T00:05:00",
        target_count=254,
        target_label="192.168.1.0/24（深度模式）",
    )
    base.update(kw)
    return ScanResult(**base)


@pytest.fixture
def render(tmp_path):
    def _r(res, fmt="html") -> str:
        p = tmp_path / f"r.{fmt}"
        (to_html if fmt == "html" else to_markdown)(res, p)
        return p.read_text(encoding="utf-8")

    return _r


class TestBrandComplete:
    def test_tagline_is_complete(self) -> None:
        assert brand.APP_TAGLINE == "PHP2Shell 暴露面评估系统"

    def test_report_header_has_full_tagline(self, render) -> None:
        html = render(_result())
        assert "PHP2Shell 暴露面评估系统" in html
        # 不允许出现被截断的旧文案
        assert ">PHP 暴露面评估<" not in html

    def test_report_footer_has_full_tagline(self, render) -> None:
        html = render(_result())
        footer = html.split("<footer>")[-1]
        assert "PHP2Shell 暴露面评估系统" in footer


class TestErrorsVisible:
    def test_errors_rendered_in_html(self, render) -> None:
        html = render(_result(errors=["10.0.0.9 探测超时", "10.0.0.8 拒绝连接"]))
        assert "10.0.0.9 探测超时" in html
        assert "10.0.0.8 拒绝连接" in html
        assert "采集/扫描异常" in html

    def test_errors_also_in_markdown(self, render) -> None:
        md = render(_result(errors=["10.0.0.9 探测超时"]), "md")
        assert "10.0.0.9 探测超时" in md

    def test_no_error_block_when_clean(self, render) -> None:
        html = render(_result(errors=[]))
        assert "采集/扫描异常" not in html


class TestStatusLabels:
    @pytest.mark.parametrize(
        "st,expect",
        [
            (Status.VULNERABLE, "受影响"),
            (Status.PATCHED, "已修复"),
            (Status.UNKNOWN, "无法判定"),
            (Status.EOL_UNPATCHABLE, "已停止维护"),
        ],
    )
    def test_status_label_map(self, st: str, expect: str) -> None:
        assert expect in status_label(st)

    def test_empty_status_is_dash(self) -> None:
        assert status_label("") == "-"
        assert status_label(None) == "-"

    def test_unknown_status_preserved(self) -> None:
        """未知值原样返回，不吞信息。"""
        assert status_label("brand_new_status") == "brand_new_status"

    def test_report_never_shows_raw_enum(self, render) -> None:
        html = render(
            _result(
                assets=[
                    {"host": "10.0.0.5", "php_version": "8.2.34", "exposure": "exposed", "risk": "critical"},
                ]
            )
        )
        assert "vulnerable" not in html, "报告不应出现内部枚举 vulnerable"
        assert "受影响" in html


class TestRiskConsistency:
    def test_critical_asset_makes_scan_critical(self) -> None:
        """资产有 critical 时整体风险必须是 critical（此前错记为 high）。"""
        r = _result(assets=[{"host": "h", "risk": "critical"}], findings=[])
        assert r.risk == "critical"

    def test_asset_risk_counts_separate_unit(self) -> None:
        r = _result(
            assets=[
                {"host": "a", "risk": "critical"},
                {"host": "b", "risk": "medium"},
                {"host": "c", "risk": "low"},
            ],
            findings=[{"severity": "high"}],
        )
        assert r.severity_counts == {"high": 1}  # 单位：条
        assert r.asset_risk_counts == {"critical": 1, "medium": 1, "low": 1}  # 单位：台

    def test_report_shows_both_units(self, render) -> None:
        html = render(
            _result(
                assets=[{"host": "10.0.0.5", "risk": "critical", "php_version": "8.2.34"}],
                findings=[{"rule_id": "R", "severity": "medium", "rule_name": "x"}],
            )
        )
        assert "日志/扫描命中（条）" in html
        assert "资产风险分布（台）" in html


class TestTargetAndKind:
    def test_target_label_rendered(self, render) -> None:
        html = render(_result())
        assert "192.168.1.0/24（深度模式）" in html

    @pytest.mark.parametrize(
        "kind,title",
        [
            ("logs", "日志分析报告"),
            ("discover", "设备发现报告"),
            ("host", "本地取证报告"),
            ("url", "URL 探测报告"),
            ("agent", "Agent 上报报告"),
        ],
    )
    def test_title_per_kind(self, kind: str, title: str, render) -> None:
        html = render(_result(kind=kind))
        assert title in html

    def test_unknown_kind_falls_back(self, render) -> None:
        html = render(_result(kind="weird"))
        assert "PHP 暴露面检测报告" in html

    def test_kind_label_is_chinese(self, render) -> None:
        """类型列不能直接印 logs/discover 这种内部值。"""
        html = render(_result(kind="logs"))
        assert "日志分析" in html


class TestSectionsParity:
    def test_coverage_section_in_html(self, render) -> None:
        html = render(_result(coverage={"uncovered": ["P2S-RES-001", "P2S-RES-002"]}))
        assert "规则覆盖缺口" in html
        assert "P2S-RES-001" in html

    def test_changes_section_in_html(self, render) -> None:
        html = render(
            _result(
                changes=[
                    {
                        "host": "10.0.0.5",
                        "kind": "changed",
                        "at": "2026-12-13T00:01:00",
                        "fields": {"exposure": "patched→exposed"},
                    },
                ]
            )
        )
        assert "资产变化" in html
        assert "变更" in html
        # dict 不应以 Python 字面量形式出现
        assert "{'exposure'" not in html
        assert "exposure = patched→exposed" in html

    def test_changes_section_in_markdown(self, render) -> None:
        md = render(
            _result(changes=[{"host": "10.0.0.5", "kind": "gone", "at": "2026-12-13T00:01:00"}]),
            "md",
        )
        assert "资产变化" in md
        assert "消失" in md


class TestToolVersion:
    def test_html_footer_has_version(self, render) -> None:
        import p2s

        html = render(_result())
        assert f"v{p2s.__version__}" in html

    def test_markdown_has_version(self, render) -> None:
        import p2s

        md = render(_result(), "md")
        assert f"v{p2s.__version__}" in md


class TestEmptyStatePerKind:
    def test_logs_scan_does_not_claim_no_web_assets(self, render) -> None:
        """日志扫描不该说"本次未发现可评估的 Web 资产"——那是"扫了没发现"的误导。"""
        html = render(_result(kind="logs", assets=[]))
        assert "本次为日志分析，不含 Web 资产探测结果" in html
        assert "本次未发现可评估的 Web 资产" not in html

    def test_discover_scan_keeps_its_own_wording(self, render) -> None:
        html = render(_result(kind="discover", assets=[]))
        assert "本次发现未识别出可评估的 Web 资产" in html


class TestEolAdvice:
    def test_eol_asset_advises_migration_not_upgrade(self, render) -> None:
        """EOL 分支没有"升级到修复版"这条路，必须建议迁移分支。"""
        html = render(
            _result(
                assets=[
                    {"host": "10.0.0.7", "php_version": "7.4.33", "exposure": "exposed", "risk": "critical"},
                ]
            )
        )
        assert "已停止维护" in html
        assert "迁移到受支持分支" in html


class TestNoRegressions:
    def test_html_is_selfcontained(self, render) -> None:
        """报告必须能离线打开：不得引用外部资源（CSP 也是 default-src none）。"""
        html = render(_result())
        assert "http://" not in html.replace("http://www.w3.org", "")
        assert "<script" not in html

    def test_escapes_dangerous_input(self, render) -> None:
        html = render(_result(target_label="<img src=x onerror=alert(1)>"))
        assert "<img src=x onerror" not in html
