"""changelog 归属与补丁标志的回归测试。

真实事故（逻辑审计 P0-1 + P0-2）
-------------------------------
两个缺陷叠加成漏报：

**P0-2（序列化丢字段）**
`PhpInstall` 是 dataclass，但 `patch_flag` / `build_id` / `build_time` /
`toolchain` 用**动态属性**赋值（`installs[-1].patch_flag = ...`），而
`to_dict()` 走 `asdict(self)` 只导出**已声明字段** → 四个字段全丢。
`HostReport.to_dict()` 里也没有 `php_changelog_hit`（不在声明字段里）。

后果：`agent_api` 拿不到 patch_flag → `apply_patch_flag` 的降级分支永不执行
→ 版本号被改成已修复但实际没打补丁的机器被判 `patched`（漏报）。

**P0-1（主机级信号覆盖逐安装点证据）**
`agent_api._normalize_host_report` 里 `if changelog_hit:` 用**主机级**信号
无条件覆盖**每一个**安装点，且执行在补丁标志**之后**。

后果（实测）：一台同时装了「发行版 php（changelog 命中）」与
「源码编译 php 8.2.34（patch_flag=bool(false)）」的机器，两个安装点都被判
`patched`，整台 `exposure=patched`、`risk=low` —— 真 vulnerable 被漏报。

**顺带发现的第三个问题**：`parse_patch_flag` 只认 `var_dump` 形态
（`bool(true)`），不认 `str(bool)`（`"True"`/`"False"`）—— 而 `hostcheck`
产出的正是布尔值。于是 hostcheck 路径（控制台本地取证、CLI `p2s host`）
的补丁标志**整条静默失效**。
"""

from __future__ import annotations

import pytest

from p2s.console.agent_api import _normalize_host_report
from p2s.core import hostcheck as H
from p2s.core.versions import parse_patch_flag


class TestSerialization:
    """P0-2：证据字段必须能被 to_dict() 导出。"""

    def test_php_install_exports_binary_evidence(self) -> None:
        inst = H.PhpInstall(
            path="/usr/bin/php",
            version="8.2.34",
            patch_flag=False,
            changelog_hit=True,
            build_id="abc",
            build_time="2024-01-01T00:00:00",
            toolchain="gcc",
        )
        d = inst.to_dict()
        for key in ("patch_flag", "changelog_hit", "build_id", "build_time", "toolchain"):
            assert key in d, f"to_dict() 丢了 {key} —— 证据无法传到 agent_api"

    def test_host_report_exports_changelog_hit(self) -> None:
        rep = H.HostReport(
            hostname="h",
            platform="Linux",
            platform_release="5.0",
            checked_at="2026-01-01T00:00:00",
            php_changelog_hit="php8.3 (8.3.36-1)",
        )
        d = rep.to_dict()
        assert "php_changelog_hit" in d, "HostReport.to_dict() 缺 php_changelog_hit"
        assert d["php_changelog_hit"] == "php8.3 (8.3.36-1)"

    def test_install_changelog_is_per_install(self) -> None:
        """changelog 必须是**逐安装点**字段，不能只有主机级。"""
        d = H.PhpInstall(path="/usr/bin/php").to_dict()
        assert "changelog_hit" in d


class TestPatchFlagParsing:
    """hostcheck 产出的布尔值必须能被解析。"""

    @pytest.mark.parametrize(
        "raw,expected",
        [
            # 真实 var_dump 形态（agentkit.py:151 采集）
            ("bool(false)", False),  # 指令不存在 → 未打补丁
            ('string(4) "1.00"', True),  # 指令存在 → 已打补丁
            ('string(1) "0"', True),
            ('string(0) ""', True),
            ("null", None),
            ("", None),
            (None, None),
            ("garbage", None),
            # hostcheck 的 Python 路径产出（str(bool)）
            ("True", True),
            ("False", False),
        ],
    )
    def test_parse(self, raw, expected) -> None:
        assert parse_patch_flag(raw) is expected

    def test_python_bool_forms_are_not_silently_none(self) -> None:
        """关键：`str(bool)` 形态之前返回 None → hostcheck 路径静默失效。

        `hostcheck` 产出的 `patch_flag` 是布尔值，经 `str()` 后是 "True"/"False"。
        修之前这两个形态一律返回 None，于是控制台本地取证与 CLI `p2s host`
        的补丁标志整条失效（`apply_patch_flag` 的降级分支永不执行）。
        """
        assert parse_patch_flag("True") is True
        assert parse_patch_flag("False") is False


class TestChangelogAttribution:
    """P0-1：主机级 changelog 不得覆盖逐安装点证据。"""

    def test_multi_install_no_false_patched(self) -> None:
        """多安装点 + 主机级 changelog：未打补丁的那个必须保持 vulnerable。"""
        rep = {
            "hostname": "web01",
            "php_changelog_hit": "php8.3 (8.3.36-1)",
            "installs": [
                {"path": "/usr/bin/php", "version": "8.3.36", "patch_flag": 'string(4) "1.00"'},
                {"path": "/www/server/php/82/bin/php", "version": "8.2.34", "patch_flag": "bool(false)"},
            ],
        }
        out = _normalize_host_report(rep)
        unpatched = out["installs"][1]
        assert unpatched["verdict_status"] != "patched", "8.2.34（patch_flag=false）被判 patched —— 漏报！"
        assert unpatched["needs_action"] is True, "未打补丁的安装点必须 needs_action"

    def test_multi_install_marks_unattributed(self) -> None:
        """无法归属时必须标记出来，让人复核。"""
        rep = {
            "php_changelog_hit": "php8.3",
            "installs": [
                {"path": "/a/php", "version": "8.3.36"},
                {"path": "/b/php", "version": "8.2.34"},
            ],
        }
        out = _normalize_host_report(rep)
        for i in out["installs"]:
            assert i.get("changelog_unattributed") is True, "多安装点 + 主机级信号必须标 unattributed"

    def test_single_install_adopts_host_level(self) -> None:
        """单安装点时主机级信号可以正常采纳（没有归属歧义）。"""
        rep = {
            "php_changelog_hit": "php8.2 (8.2.35-1)",
            "installs": [{"path": "/usr/bin/php", "version": "8.2.35", "patch_flag": None}],
        }
        out = _normalize_host_report(rep)
        assert out["installs"][0]["verdict_status"] == "patched"

    def test_per_install_changelog_wins(self) -> None:
        """逐安装点的 changelog_hit 优先于主机级。"""
        rep = {
            "php_changelog_hit": "php8.3",
            "installs": [
                {"path": "/a/php", "version": "8.3.36", "changelog_hit": True},
                {"path": "/b/php", "version": "8.2.34", "changelog_hit": False, "patch_flag": "bool(false)"},
            ],
        }
        out = _normalize_host_report(rep)
        assert out["installs"][0]["verdict_status"] == "patched"
        assert out["installs"][1]["verdict_status"] != "patched", (
            "本安装点 changelog_hit=False 不该被主机级覆盖"
        )


class TestEvidenceConflict:
    """证据矛盾时必须降级 unknown，绝不判 patched。"""

    def test_changelog_vs_patch_flag_conflict(self) -> None:
        rep = {
            "php_changelog_hit": "php8.2",
            "installs": [
                {
                    "path": "/usr/bin/php",
                    "version": "8.2.35",
                    "changelog_hit": True,
                    "patch_flag": "bool(false)",
                }
            ],
        }
        out = _normalize_host_report(rep)
        i = out["installs"][0]
        assert i["verdict_status"] == "unknown", (
            f"changelog 说已修 vs patch_flag 说不存在 → 应降级 unknown，实际 {i['verdict_status']}"
        )
        assert i.get("conflict") == "changelog_vs_patch_flag"
        assert "矛盾" in i["reason"] or "人工" in i["reason"]
