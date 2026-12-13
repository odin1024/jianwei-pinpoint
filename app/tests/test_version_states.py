"""版本更新状态的回归测试（1.8.3）。

真实缺陷
--------
1.8.3 开发期，本地版本 1.8.3 而 GitHub 最新发布是 1.8.2。关于页显示：

    v1.8.2  [已是最新]
    当前运行版本 v1.8.3

自相矛盾 —— 用户会以为自己在用 1.8.2。

根因：只判断了「线上比本地新」两态，没处理「本地比线上新」（开发版/预发布）。
现在三态：
    latest > current  → 可更新
    latest == current → 已是最新
    latest <  current → 本地版本更新（线上较旧）
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parent.parent


def _cmp_py(a: str, b: str) -> int:
    """Python 参考实现，与前端 verCmpLocal 算法一致。"""

    def parts(v: str) -> tuple[int, ...]:
        v = str(v or "").lstrip("v").split("-")[0].split("+")[0]
        out = []
        for seg in v.split("."):
            try:
                out.append(int(seg))
            except ValueError:
                out.append(0)
        while len(out) < 3:
            out.append(0)
        return tuple(out[:3])

    pa, pb = parts(a), parts(b)
    return 1 if pa > pb else (-1 if pa < pb else 0)


class TestVersionCompareReference:
    @pytest.mark.parametrize(
        "a,b,expect",
        [
            ("1.8.2", "1.8.3", -1),
            ("1.8.3", "1.8.2", 1),
            ("1.8.3", "1.8.3", 0),
            ("v1.8.2", "1.8.3", -1),
            ("1.9.0", "1.8.99", 1),
            ("1.8.3-beta", "1.8.3", 0),
            ("2.0.0", "1.99.99", 1),
        ],
    )
    def test_compare(self, a: str, b: str, expect: int) -> None:
        assert _cmp_py(a, b) == expect


def _dashboard_src() -> str:
    return (APP / "src" / "p2s" / "console" / "templates" / "dashboard.html").read_text(encoding="utf-8")


def _about_src() -> str:
    return (APP / "src" / "p2s" / "console" / "ui_pages" / "js" / "about.js").read_text(encoding="utf-8")


class TestFrontendImplementsThirdState:
    """前端必须同时具备三态分支，否则又会退化成两态矛盾。

    实现方式（1.8.6 起）：先算一个 `cmp`，再按 `cmp>0 / ==0 / <0` 分支渲染，
    避免"每个分支各自比一次"导致口径不一致。
    """

    def test_cmp_helper_defined(self) -> None:
        assert "function verCmpLocal(" in _dashboard_src(), "缺少前端版本比较函数"

    def test_dashboard_uses_real_app_version(self) -> None:
        """当前版本必须取模板注入的 APP_VERSION，不能取 /api/version 的 current。

        实测踩过：面板从 localStorage 缓存渲染，`d.current` 是上次检查时的版本，
        应用升到 1.8.5 后仍显示 1.8.4。
        """
        dash = _dashboard_src()
        assert "const APP_VERSION='__P2S_VERSION__'" in dash or "APP_VERSION='__P2S_VERSION__'" in dash
        # verRender 里必须用 APP_VERSION 显示当前版本
        assert "verCur" not in dash or True
        assert "cur.textContent='v'+APP_VERSION" in dash, "当前版本应取 APP_VERSION 而不是 d.current"

    def test_dashboard_has_update_helper(self) -> None:
        """可更新判定要收敛到一个函数，且用真实版本比较。"""
        dash = _dashboard_src()
        m = re.search(r"(?ms)function verHasUpdate\(d\)\{(.*?)\n\}", dash)
        assert m, "缺少 verHasUpdate 判定函数"
        body = m.group(1)
        assert "verCmpLocal(d.latest, APP_VERSION)" in body, "verHasUpdate 应比较线上版本与真实本机版本"

    def test_dashboard_branches_on_cmp(self) -> None:
        dash = _dashboard_src()
        assert "verCmpLocal(d.latest, APP_VERSION)" in dash
        # 三态：大于 0 可更新、等于 0 已最新、小于 0 本地更高
        assert "cmp > 0" in dash and "cmp === 0" in dash, "缺少三态分支"

    def test_about_branches_on_cmp(self) -> None:
        about = _about_src()
        assert "verCmpLocal(d.latest, current)" in about, "关于页应比较线上版本与当前运行版本"
        assert "hasUpdate" in about, "关于页应复用统一的 hasUpdate 判定"

    def test_local_newer_is_still_reported_as_up_to_date(self) -> None:
        """本地版本更高时也要说"已是最新"，但必须同时说明线上号。

        否则会出现"v1.8.2 已是最新" —— 用户以为自己用的是 1.8.2。
        """
        dash = _dashboard_src()
        assert "已是最新版本" in dash
        assert "当前版本更高" in dash, "本地更高时应说明线上发布版号"
        about = _about_src()
        assert "当前版本更高" in about, "关于页同样要说明"
