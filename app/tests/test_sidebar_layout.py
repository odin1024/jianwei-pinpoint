"""侧栏布局与导航徽章的回归测试。

真实缺陷（1.8.4）
----------------
1. **折叠按钮挤换行**：把折叠按钮放进 `.brand` 的 flex 流里，它占掉 24px，
   品牌文字区从 140px 掉到 107px，副标题「PHP2Shell暴露面评估系统」被挤成
   两行，品牌区高度 56 → 66px，排版立刻变丑。
   修法：按钮改为 `position:absolute` 浮在侧栏右 border 上，**不占布局宽度**；
   副标题加 `nowrap + ellipsis`，宁可省略也不换行。

2. **折叠后找不到恢复入口**：mini 态按钮定位在 `top:50%`（整栏垂直中心，
   实测 y=439），22px 小圆点飘在边框上，离 logo 很远，用户找不到。
   修法：与品牌行同高（top:50% 相对 `.brand`）；mini 态**点 logo 也能展开**
   （手型光标 + title 提示），给用户一个大目标。

3. **两个死徽章**：`#nav-php` / `#nav-harden` 在 HTML 里声明了 `<span class="cnt">`，
   但从未被赋值 —— 永远空且 hide，用户看不到"3 台暴露"这个最关键信号。
   修法：`renderNavBadges()` 从 `/api/overview` 回填。

4. **死函数**：`renderSideStat()` 找 `#side-stat-body`，该元素早已不存在，
   函数永远第二行 return —— 纯死代码，还导致改名时漏掉一处调用而报
   `renderSideStat is not defined`（页面整体"加载失败"）。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

CONSOLE = Path(__file__).resolve().parent.parent / "src" / "p2s" / "console"
CSS = CONSOLE / "templates" / "app.css"
DASH = CONSOLE / "templates" / "dashboard.html"
OVERVIEW_JS = CONSOLE / "ui_pages" / "js" / "overview.js"


def _css() -> str:
    return CSS.read_text(encoding="utf-8")


def _dash() -> str:
    return DASH.read_text(encoding="utf-8")


class TestBrandNotSqueezed:
    """折叠按钮不得占用品牌区的布局宽度。"""

    def test_toggle_is_absolute_not_flex(self) -> None:
        css = _css()
        # 抓 .side-toggle 的规则块
        m = re.search(r"(?ms)^\.side-toggle\{([^}]*)\}", css)
        assert m, "找不到 .side-toggle 规则"
        body = m.group(1)
        assert "position:absolute" in body, (
            "折叠按钮必须在布局流之外（absolute），否则会挤占品牌区宽度导致副标题换行"
        )
        assert "flex:0 0 auto" not in body, "折叠按钮不应参与 flex 布局"

    def test_brand_is_positioned_parent(self) -> None:
        css = _css()
        m = re.search(r"(?ms)^\.brand\{([^}]*)\}", css)
        assert m, "找不到 .brand 规则"
        assert "position:relative" in m.group(1), (
            ".brand 必须是定位父级，否则 absolute 的折叠按钮会以 .sidebar 为基准跑偏"
        )

    def test_subtitle_never_wraps(self) -> None:
        css = _css()
        m = re.search(r"(?ms)^\.brand-txt span\{([^}]*)\}", css)
        assert m, "找不到 .brand-txt span 规则"
        body = m.group(1)
        assert "white-space:nowrap" in body, "副标题必须禁止换行（换行会把品牌区撑成 3 行）"
        assert "text-overflow:ellipsis" in body, "副标题应省略号截断而不是换行"

    def test_toggle_aligned_with_brand_row(self) -> None:
        """折叠按钮必须与品牌行同高，不能跑到整栏垂直中心。"""
        css = _css()
        m = re.search(r"(?ms)^\.side-toggle\{([^}]*)\}", css)
        assert m
        body = m.group(1)
        assert "top:50%" in body and "translateY(-50%)" in body
        # 定位基准必须是 .brand（position:relative），否则 50% 会按整栏高度算
        assert "right:-" in body, "折叠按钮应浮在侧栏右 border 上"


class TestMiniModeAffordance:
    def test_mini_hides_text_but_keeps_toggle(self) -> None:
        css = _css()
        assert ".sidebar.mini .brand-txt" in css
        assert ".sidebar.mini .nav-group" in css
        # mini 态不得隐藏折叠按钮，否则无法恢复
        assert not re.search(r"\.sidebar\.mini \.side-toggle\{[^}]*display:none", css), (
            "mini 态不允许隐藏折叠按钮 —— 那是唯一的恢复入口"
        )

    def test_logo_click_expands_in_mini(self) -> None:
        dash = _dash()
        assert "toggleSidebarMini" in dash
        # 品牌区点击可展开
        assert re.search(r"brand\.addEventListener\('click'", dash), "mini 态应支持点 logo 展开"
        assert "cursor = mini ? 'pointer'" in dash or "cursor=mini?'pointer'" in dash, (
            "mini 态品牌区应显示手型光标，提示可点"
        )

    def test_mobile_hides_handle(self) -> None:
        css = _css()
        m = re.search(r"@media\(max-width:900px\)\{([^}]*\.side-toggle[^}]*)\}", css)
        assert m, "移动端应隐藏折叠把手（顶部已有 ☰）"
        assert "display:none" in m.group(1)


class TestSidebarDefaultsExpanded:
    """每次打开都必须是**展开**的侧栏（用户反馈：折叠后找不到菜单）。"""

    def test_startup_forces_expanded(self) -> None:
        dash = _dash()
        assert "setSidebarMini(false)" in dash, "启动时应强制展开侧栏"

    def test_startup_does_not_restore_collapsed(self) -> None:
        """启动时不得依据 localStorage 恢复折叠态。

        曾经把折叠偏好存 localStorage 并在下次自动恢复，结果用户折叠一次后
        每次打开只有图标，认不出是哪个菜单 —— 对不熟悉产品的人是纯困惑。
        """
        dash = _dash()
        assert not re.search(r"If\(?.*getItem\(SB_MINI_KEY\)\)?[^\n]*setSidebarMini\(true\)", dash), (
            "启动时不应从 localStorage 恢复折叠态"
        )
        # 反而应清掉历史遗留偏好
        assert "removeItem(SB_MINI_KEY)" in dash, "应清理历史遗留的折叠偏好"

    def test_toggle_state_not_persisted(self) -> None:
        """折叠状态只在本次会话内有效，不写 localStorage。"""
        dash = _dash()
        body = re.search(r"(?ms)function setSidebarMini\(mini\)\{(.*?)\n\}", dash)
        assert body, "找不到 setSidebarMini"
        assert "setItem(SB_MINI_KEY" not in body.group(1), "setSidebarMini 不应写 localStorage"


class TestNavBadges:
    """导航徽章必须真的接线，不能是死元素。"""

    def test_badges_exist_in_html(self) -> None:
        dash = _dash()
        for badge in ("nav-assets", "nav-php", "nav-harden", "nav-run"):
            assert f'id="{badge}"' in dash, f"缺少徽章元素 {badge}"

    def test_render_nav_badges_defined(self) -> None:
        dash = _dash()
        assert "function renderNavBadges()" in dash

    def test_php_and_harden_badges_are_wired(self) -> None:
        dash = _dash()
        block = re.search(r"(?ms)function renderNavBadges\(\)\{(.*?)\n\}", dash)
        assert block, "找不到 renderNavBadges 函数体"
        body = block.group(1)
        assert "#nav-php" in body, "PHP 暴露面徽章未接线"
        assert "#nav-harden" in body, "配置加固徽章未接线"

    def test_dead_render_side_stat_removed(self) -> None:
        """renderSideStat 是死代码（#side-stat-body 不存在），不得残留调用。"""
        for f in (_dash(), OVERVIEW_JS.read_text(encoding="utf-8")):
            assert "renderSideStat(" not in f, (
                "renderSideStat 是死代码：它引用的 #side-stat-body 元素不存在，"
                "函数永远提前 return。残留调用会直接抛 ReferenceError 让页面整体加载失败。"
            )

    def test_overview_calls_badges(self) -> None:
        ov = OVERVIEW_JS.read_text(encoding="utf-8")
        assert "renderNavBadges()" in ov, "overview 加载后应回填导航徽章"


class TestMiniCountDot:
    """mini 态徽章被隐藏 → 用圆点补偿，避免丢失告警信号。"""

    def test_dot_rule_exists(self) -> None:
        css = _css()
        assert ".sidebar.mini .nav a:has(.cnt:not(.hide))::after" in css, (
            "mini 态应有计数圆点规则（:has 限定只有存在计数时才画点）"
        )

    def test_running_jobs_dot_uses_accent(self) -> None:
        css = _css()
        assert re.search(r"\.sidebar\.mini \.nav a:has\(\.cnt\.run:not\(\.hide\)\)::after\{[^}]*accent", css)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
