"""主机侧结论保护的回归测试（P0-3 / P0-4 / P0-5）。

这三条的共同主题：**不能把"不知道"说成"安全"**。

产品核心原则是"所有失败降级为 `unknown`，永不降级为 `safe`"。但三条路径都
违反了它：

**P0-3 报告渲染**
`report.verdict_of` 只单向修正 `exposure == "exposed"`，完全忽略 `unknown`。
于是主机侧因证据矛盾降级为 unknown 的资产，被报告用版本号重新算成
`patched`，HTML 写"本次未发现低于修复基线的 PHP 资产" —— **交付给客户的
报告比台账更"安全"，方向错了**。

**P0-4 远程覆盖主机侧**
`_run_discover` 落库时只保留 4 个字段（id/group/owner/first_seen），
`host_verified` / `host_report` / `remediation_status` / `note` 全被远程推断
覆盖；`alive=False` 还直接**硬删除**资产。远程探测看不到反代后面的 PHP，
它的"没找到"不能推翻主机侧的"找到了"。

**P0-5 检测失败判 low**
`installs` 为空就直接判 `not_php` + `risk=low`。但 `installs` 为空可能是
采集没跑完（PATH 极简 / 非标准路径 / 容器清点被预算跳过）—— `errors` 字段
一直在采，却**从不参与判定**。检测失败被渲染成"低风险"。
"""

from __future__ import annotations

import pytest

from p2s.console.agent_api import _verdict_from_host_report
from p2s.console.scan_api import _preserve_host_side
from p2s.core import report as R
from p2s.core.hostcheck import HostReport


def _hr(**kw) -> HostReport:
    base = dict(hostname="h", platform="Linux", platform_release="5.0", checked_at="2026-01-01T00:00:00")
    base.update(kw)
    return HostReport(**base)


class TestCollectionIncomplete:
    """P0-5：采集失败不能判 not_php / low。"""

    def test_clean_no_php_is_not_php(self) -> None:
        exp, _reason, _present = _verdict_from_host_report({"installs": [], "errors": []})
        assert exp == "not_php", "采集完整且没找到 PHP → 确认没有"

    def test_errors_with_no_installs_is_unknown(self) -> None:
        rep = {"installs": [], "errors": ["本地取证已跳过：已达 60 秒总预算"]}
        exp, reason, _ = _verdict_from_host_report(rep)
        assert exp == "unknown", "采集未完成时不能判 not_php（那是把'没找到'说成'确认没有'）"
        assert "采集未完成" in reason or "无法确认" in reason

    def test_all_patched_but_incomplete_is_unknown(self) -> None:
        """已见的都达基线，但采集没跑完 → 无法排除遗漏的安装点。"""
        rep = {
            "installs": [{"path": "/usr/bin/php", "version": "8.3.36", "verdict_status": "patched"}],
            "errors": ["容器清点已跳过"],
        }
        exp, _reason, _ = _verdict_from_host_report(rep)
        assert exp == "unknown", "采集未完成时'全部 patched'不可靠"

    def test_host_report_risk_not_low_on_errors(self) -> None:
        assert _hr().risk == "low", "采集完整且无 PHP → low"
        assert _hr(errors=["采集失败"]).risk != "low", "采集失败不能给 low"


class TestHostSidePreserved:
    """P0-4：远程扫描不得覆盖主机侧结论与处置状态。"""

    @pytest.fixture
    def old(self) -> dict:
        return {
            "host": "10.0.0.5",
            "exposure": "exposed",
            "risk": "critical",
            "host_verified": True,
            "host_report": {"installs": [{"patch_flag": "bool(false)"}]},
            "host_reason": "主机侧确认受影响",
            "host_issues": [{"name": "expose_php", "actual": "On"}],
            "evidence_level": "host",
            "remediation_status": "in_progress",
            "hardening_status": "verified",
            "note": "生产节点，升级需切流量",
            "remediation": ["升级到 8.2.35"],
            "evidence": ["主机侧安装点 /usr/bin/php v8.2.34"],
        }

    def test_preserves_all_host_side_fields(self, old: dict) -> None:
        rec = {"host": "10.0.0.5", "exposure": "not_php", "risk": "low", "remediation": [], "evidence": []}
        _preserve_host_side(old, rec)
        for key in (
            "host_verified",
            "host_report",
            "host_reason",
            "host_issues",
            "remediation_status",
            "hardening_status",
            "note",
        ):
            assert key in rec, f"{key} 被远程推断覆盖了"

    def test_keeps_host_side_exposed(self, old: dict) -> None:
        """远程判 not_php 不能推翻主机侧已确认的 exposed。"""
        rec = {"host": "10.0.0.5", "exposure": "not_php", "risk": "low", "remediation": [], "evidence": []}
        _preserve_host_side(old, rec)
        assert rec["exposure"] == "exposed", "已确认 exposed 被远程的 not_php 覆盖 —— 漏报"
        assert rec["risk"] == "critical"
        assert "_remote_downgraded" in rec, "应标注为何保留主机侧结论"

    def test_adopts_new_remote_finding(self) -> None:
        """反向：远程发现真问题（exposed）时必须采纳，不能因为主机侧说 patched 就忽略。"""
        old = {"host": "h", "exposure": "patched", "host_verified": True, "note": "x"}
        rec = {"host": "h", "exposure": "exposed", "risk": "critical"}
        _preserve_host_side(old, rec)
        assert rec["exposure"] == "exposed"

    def test_no_host_side_leaves_remote_alone(self) -> None:
        """没有主机侧结论时，远程推断原样生效。"""
        old = {"host": "h", "exposure": "patched"}
        rec = {"host": "h", "exposure": "not_php", "risk": "low"}
        _preserve_host_side(old, rec)
        assert rec["exposure"] == "not_php"


class TestReportUnknown:
    """P0-3：报告不得把主机侧的 unknown 渲染成 patched。"""

    @pytest.fixture
    def unknown_asset(self) -> dict:
        return {
            "host": "10.0.0.5",
            "php_version": "8.2.35",  # 版本号看着已达基线
            "exposure": "unknown",
            "risk": "medium",
            "host_verified": True,
            "host_reason": "changelog 与补丁标志矛盾，需人工确认",
        }

    def test_verdict_of_keeps_unknown(self, unknown_asset: dict) -> None:
        vv = R.verdict_of(unknown_asset)
        assert vv.get("status") == "unknown", f"被版本号重算成 {vv.get('status')} —— 报告比台账更'安全'"
        assert vv.get("needs_action") is False

    def test_not_counted_as_exposed_but_needs_review(self, unknown_asset: dict) -> None:
        assert not R.is_exposed(unknown_asset), "unknown 不该算已确认暴露"
        assert R.needs_manual_review(unknown_asset), "unknown 必须进人工复核清单"

    def test_html_does_not_claim_safe(self, unknown_asset: dict) -> None:
        import tempfile
        from pathlib import Path

        res = R.ScanResult(
            scan_id="t", kind="agent", started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:01:00"
        )
        res.assets = [unknown_asset]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "r.html"
            R.to_html(res, out)
            html = out.read_text(encoding="utf-8")

        assert "本次未发现低于修复基线的 PHP 资产" not in html, (
            "有 unknown 资产时不该声称'未发现低于修复基线' —— 那是虚假的安全感"
        )
        assert "必须人工复核" in html, "unknown 资产必须出现在人工复核清单里"

    def test_normal_exposed_unaffected(self) -> None:
        """普通资产不受影响（修复不能把正常判定弄坏）。"""
        a = {"host": "h", "php_version": "8.2.34", "exposure": "exposed", "risk": "critical"}
        assert R.verdict_of(a).get("status") == "vulnerable"
        assert R.is_exposed(a)
        assert not R.needs_manual_review(a)

    def test_remote_unknown_without_host_verified(self) -> None:
        """远程判 unknown（没有主机侧取证）时，仍按版本号走原逻辑。"""
        a = {"host": "h", "php_version": "8.2.34", "exposure": "unknown", "risk": "medium"}
        vv = R.verdict_of(a)
        assert vv.get("status") == "vulnerable", "无主机侧取证时不该被特殊处理"
        assert not R.needs_manual_review(a)
