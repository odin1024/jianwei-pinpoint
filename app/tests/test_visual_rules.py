"""视觉规范在**源码层**的回归测试。

这些是静态断言，不需要浏览器 —— 与 check_visual.py（浏览器实测）互补：
  · check_visual.py 量的是**计算样式**（实际渲染成什么样）
  · 本文件查的是**源码约定**（令牌、占位符、CSS 卫生），跑得快、进 CI 无依赖
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

CONSOLE = Path(__file__).resolve().parent.parent / "src/p2s/console"
CSS = CONSOLE / "templates/app.css"
DASHBOARD = CONSOLE / "templates/dashboard.html"
LOGIN = CONSOLE / "templates/login.html"
JS_DIR = CONSOLE / "ui_pages/js"


@pytest.fixture(scope="module")
def css() -> str:
    return CSS.read_text(encoding="utf-8")


class TestTypeScale:
    def test_scale_tokens_defined(self, css):
        for tok in ("--fs-2xs", "--fs-xs", "--fs-s", "--fs-m", "--fs-l", "--fs-xl", "--fs-2xl", "--fs-3xl"):
            assert f"{tok}:" in css, f"缺少字号令牌 {tok}"

    def test_scale_values_ordered(self, css):
        block = re.search(r"--fs-2xs:[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;", css)
        assert block, "字号令牌没有连成一段"
        vals = [float(v) for v in re.findall(r"--fs-[\w-]+:([\d.]+)px", block.group(0))]
        assert vals == sorted(vals), f"字号令牌没有递增：{vals}"

    def test_scale_gaps_at_least_1px(self, css):
        block = re.search(r"--fs-2xs:[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;[^;]+;", css)
        vals = [float(v) for v in re.findall(r"--fs-[\w-]+:([\d.]+)px", block.group(0))]
        for a, b in zip(vals, vals[1:], strict=False):
            assert b - a >= 1.0, f"相邻字号差 {b - a}px < 1px：{a} → {b}"

    def test_no_hardcoded_font_size_in_css(self, css):
        """CSS 里不该再有硬编码字号 —— 全部走令牌，否则标尺会再次漂移。"""
        hits = []
        for i, line in enumerate(css.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith(("/*", "*", "//")):
                continue
            if re.search(r"font-size:\s*[\d.]+px", line):
                hits.append(f"L{i}: {stripped[:70]}")
        assert not hits, "CSS 仍有硬编码字号：\n" + "\n".join(hits)

    def test_no_hardcoded_font_size_in_js(self):
        hits = []
        for f in sorted(JS_DIR.glob("*.js")):
            for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"font-size:\s*[\d.]+px", line):
                    hits.append(f"{f.name}:L{i}")
        assert not hits, "JS 仍有硬编码字号：" + ", ".join(hits)

    def test_login_page_has_same_scale(self):
        """登录页不加载 app.css，所以要自带一份**同样**的标尺。"""
        html = LOGIN.read_text(encoding="utf-8")
        for tok in ("--fs-2xs", "--fs-xs", "--fs-s", "--fs-m", "--fs-l", "--fs-xl"):
            assert f"{tok}:" in html, f"登录页缺少字号令牌 {tok}"


class TestCssHygiene:
    def test_mono_class_is_defined(self, css):
        """.mono 被全仓用了 60 多处（标识符 / 版本号 / 路径 / 哈希），
        但之前**根本没有定义** —— 于是回落到正文字体，
        等宽文本该有的竖向对齐与逐字符比对能力全没了。"""
        assert re.search(r"\.mono\s*\{[^}]*font-family:[^}]*monospace", css), (
            ".mono 没有定义等宽字体（标识符/版本号/路径会跟中文正文一个字体）"
        )

    def test_no_duplicate_property_in_rule(self, css):
        """同一规则内重复写同一个属性 —— 后写的会覆盖前面的，
        看起来能跑，但一旦有人"清理"就会静默改外观。"""
        bad = []
        for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
            sel, body = m.group(1).strip(), m.group(2)
            if not body.strip() or sel.startswith("@"):
                continue
            props = [d.split(":")[0].strip() for d in body.split(";") if d.strip() and ":" in d]
            dup = {p for p in props if props.count(p) > 1}
            if dup:
                bad.append(f"{sel[:40]} -> {sorted(dup)}")
        assert not bad, "规则内属性重复：\n" + "\n".join(bad)

    def test_no_unbalanced_parentheses(self, css):
        """声明里的括号必须配平。

        只在**声明块内部**检查 —— 按行扫会误报 @media（括号在下一行闭合）
        和跨行的 repeating-linear-gradient。
        """
        bad = []
        for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
            sel, body = m.group(1).strip(), m.group(2)
            if not body.strip() or sel.startswith("@"):
                continue
            for d in body.split(";"):
                d = d.strip()
                if ":" not in d:
                    continue
                val = d.split(":", 1)[1]
                if val.count("(") != val.count(")"):
                    bad.append(f"{sel[:40]} -> {d[:60]}")
        assert not bad, "声明括号不配平：\n" + "\n".join(bad)

    def test_no_uppercase_on_chinese_labels(self, css):
        """text-transform:uppercase 对中文无效，只让 "PHP" 这类英文变 shouting，
        而 letter-spacing 会同时作用在中文上 —— 中英混排字距不一致。"""
        for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
            sel, body = m.group(1).strip(), m.group(2)
            if "text-transform:uppercase" in body:
                assert sel.strip() not in ("th", ".sect-t", ".side-stat-t", ".nav-group"), (
                    f"「{sel.strip()}」用了 uppercase —— 对中文无效"
                )


class TestDashboardMarkup:
    def test_version_placeholder_present(self):
        assert "__P2S_VERSION__" in DASHBOARD.read_text(encoding="utf-8")

    def test_version_placeholder_is_replaced(self):
        """ui.py 必须替换 dashboard.html 里的版本占位符，
        否则侧栏底部会直接显示 __P2S_VERSION__。"""
        from p2s.console.ui import DASHBOARD_HTML

        assert "__P2S_VERSION__" not in DASHBOARD_HTML
        assert "v" in DASHBOARD_HTML

    def test_kpi_grid_declares_columns(self):
        """KPI 网格列数必须由页面显式声明 —— auto-fit 会多算轨道，
        右侧空出一大块。"""
        for f in sorted(JS_DIR.glob("*.js")):
            text = f.read_text(encoding="utf-8")
            for m in re.finditer(r'class="grid kpis"([^>]*)>', text):
                assert "--kpi-cols" in m.group(1), (
                    f"{f.name} 的 KPI 网格没有声明 --kpi-cols：{m.group(0)[:60]}"
                )

    def test_fmt_time_returns_markup_with_absolute_hint(self):
        """时间格式必须带绝对时间（title），否则相对时间无法核对 ——
        这是"结论可信"的底线。"""
        html = DASHBOARD.read_text(encoding="utf-8")
        assert "function fmtTime" in html
        body = html[html.index("function fmtTime") : html.index("function fmtTime") + 1600]
        assert "title=" in body, "fmtTime 没有输出 title（绝对时间）"
        assert "周前" in body, "fmtTime 缺少「周前」档"
        assert "刚刚" in body

    def test_row_live_marker_exists(self):
        """表格行 hover 只给含交互元素的行 —— 否则 hover 高亮在撒谎。"""
        html = DASHBOARD.read_text(encoding="utf-8")
        assert "function markLiveRows" in html
        assert "row-live" in html

    def test_refresh_button_gives_feedback(self):
        html = DASHBOARD.read_text(encoding="utf-8")
        idx = html.index("btn-refresh').onclick")
        block = html[idx : idx + 500]
        assert "toast(" in block, "刷新按钮没有反馈（用户不知道是否生效）"


class TestChartGeometry:
    def test_donut_labels_not_in_hole(self):
        """环形图分段数字原本画在半径 36，而环带在 50.5~61.5 ——
        数字飘在空心区，和环心的「暴露 1」抢焦点。"""
        text = (JS_DIR / "overview.js").read_text(encoding="utf-8")
        assert "80+36*Math.sin" not in text, "环形图分段标签仍画在空心区（半径 36）"

    def test_donut_center_shows_exposure(self):
        text = (JS_DIR / "overview.js").read_text(encoding="utf-8")
        assert "暴露</text>" in text, "环心没有「暴露」标签"


class TestPhpPageCopy:
    def test_baseline_explained(self):
        """「修复基线」这列必须解释来源 —— 客户看不到它为什么是这个数。"""
        text = (JS_DIR / "php.js").read_text(encoding="utf-8")
        assert "修复基线怎么来的" in text
        assert "按最差的一个" in text
        assert "不能因为没有版本号就当作已修复" in text

    def test_no_markdown_bold_in_html(self):
        """页面上直接写 **粗体** 会原样显示星号。"""
        text = (JS_DIR / "php.js").read_text(encoding="utf-8")
        assert "**" not in text.replace("**/*", ""), "php.js 里残留了 markdown 星号"


class TestMarkdownBold:
    """规则库 / 整改建议的文案是按 markdown 写的（**不等于修复** 这类强调）。

    页面按纯文本渲染时，星号会原样显示出来 —— 界面上出现 "**" 很像渲染失败。
    所以：① 提供 escb() 渲染成 <b>；② 凡是渲染规则库文案的地方都要用 escb；
    ③ 门禁 check_visual.py 会扫所有页面，残留即失败。
    """

    def test_escb_helper_defined(self):
        html = DASHBOARD.read_text(encoding="utf-8")
        assert "const escb=" in html, "缺少 escb（转义 + 渲染 **粗体**）"

    def test_escb_escapes_before_replacing(self):
        """顺序很重要：先转义再替换标签，反过来会把标签转义掉。"""
        html = DASHBOARD.read_text(encoding="utf-8")
        idx = html.index("const escb=")
        body = html[idx : idx + 400]
        esc_at = body.find("esc(")
        bold_at = body.find(r"\*\*")
        assert esc_at != -1 and bold_at != -1
        assert esc_at < bold_at, "escb 必须先转义再替换 —— 顺序反了会渲染不出粗体"

    def test_rulebook_text_uses_escb(self):
        """渲染规则库文案的位置必须用 escb 而不是 esc。"""
        targets = {
            "rules.js": "x.description",
            "harden.js": "r.why",
            "ops.js": "a.why",
            "drawer.js": "x.remediation",
        }
        for fname, needle in targets.items():
            text = (JS_DIR / fname).read_text(encoding="utf-8")
            hit = [
                line for line in text.splitlines() if needle in line and ("esc(" in line or "escb(" in line)
            ]
            assert hit, f"{fname} 里找不到渲染 {needle} 的地方"
            assert any("escb(" in line for line in hit), (
                f"{fname} 渲染 {needle} 用的是 esc()，markdown 星号会原样显示"
            )

    def test_boundaries_have_no_markdown(self):
        """后端返回的边界文案是纯文本，不该带 markdown —— 那里没有渲染器。"""
        from p2s.console.app import api_about

        data = api_about()
        for b in data.get("boundaries", []):
            assert "**" not in b, f"边界文案带 markdown，但后端不渲染它：{b}"

    def test_rulebook_data_uses_markdown(self):
        """反向确认：规则库文案确实带 markdown —— 说明 escb 是必要的。"""
        from p2s.core import rulebook

        st = rulebook.stats()
        cats = list(st.get("by_category", {}))
        assert cats, "规则库统计里没有分类"
        rows = []
        for c in cats:
            rows.extend(rulebook.by_category(c))
        assert rows, "规则库读不到任何规则"
        md = [r for r in rows if "**" in str(getattr(r, "why", ""))]
        assert md, "规则库文案里没有 markdown 了 —— escb 可以退化成 esc"
        assert len(md) >= 2, "带 markdown 的规则太少，可能取样范围不对"
