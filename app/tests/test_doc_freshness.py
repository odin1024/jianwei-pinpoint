"""文档数字漂移检查：README 声称的指标必须与仓库实际一致。

为什么需要
----------
README 里写着"537 passed（43 个用例文件）"这类数字。代码一改，这些数字就过期，
而**没有任何门禁会发现**——文档开始说谎，读者却以为是真的。
本项目已经踩过：README 曾长期写"134 passed / 版本 1.0.4"，实际早已是 500+。

做法
----
只校验**能静态判定**的项（不跑测试，避免门禁跑测试导致递归/变慢）：
  · 用例文件数
  · 版本号（README / pyproject / __init__ 三者一致）
  · 规则条数
运行 `pytest` 时若 README 写死 passed 数，无法静态核对 ——
所以规定：**README 只写"用例文件数"与"版本号"，不写 passed 数**（会随环境变）。

为什么**不能**用 pytest.skip
---------------------------
这条门禁历史上就因为"README 写法不匹配正则"而**静默跳过多年**，
等于没检查（当时的注释还写着"曾经因为不接受加粗，这个门禁静默跳过了"）。

修的是那一个具体写法，结构没变 —— 换成别的写法又会静默失效。实测确认：
以下很普通的写法**全部**会跳过：

    58 个用例文件（2026-12）      <- 括号里加了日期
    `58` 个用例文件                <- 数字加了反引号
    58 个测试文件                  <- 用了"测试"而非"用例"
    58 个用例文件                  <- 没加中文括号

所以现在：找不到声明就 **fail**（"README 必须声明，否则门禁无法生效"），
并且正则放宽到接受这些变体。静默跳过是文档门禁最坏的失败模式 ——
它让人以为有保护，实际没有。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT.parent / "README.md"


def _readme() -> str:
    if not README.exists():
        pytest.fail(f"未找到项目根 README：{README}（文档门禁无法生效）")
    return README.read_text(encoding="utf-8")


#: 匹配"N 个用例文件"的各种写法：
#:   （58 个用例文件） / `58` 个用例文件 / 58 个测试文件 / 58 个用例文件(2026-12)
#: 数字允许被反引号或加粗包裹，允许"用例"或"测试"，允许后跟括号补充说明。
_COUNT_RE = re.compile(r"[（(`*]*\s*(\d+)\s*[)`*]*\s*个(?:用例|测试)文件")


def test_test_file_count_matches_readme() -> None:
    """README 里的"N 个用例文件"必须等于实际 test_*.py 数量。

    找不到声明就 fail —— 见模块 docstring 的"为什么不能用 pytest.skip"。
    """
    text = _readme()
    m = _COUNT_RE.search(text)
    if not m:
        pytest.fail(
            "README 里找不到「N 个用例文件」的声明 —— 文档门禁无法生效。\n"
            "请在 README 里写明实际数量，例如：「（58 个用例文件）」。\n"
            "（静默跳过是文档门禁最坏的失败模式：让人以为有保护，实际没有。）"
        )
    claimed = int(m.group(1))
    actual = len(list((ROOT / "tests").glob("test_*.py")))
    assert claimed == actual, f"README 写 {claimed} 个用例文件，实际 {actual} 个 —— 改了测试请同步 README"


def test_version_consistent() -> None:
    """版本号：__init__.py / pyproject.toml 必须一致（README 允许不写）。"""
    import p2s

    declared = p2s.__version__
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
    assert m, "pyproject.toml 缺少 version"
    assert m.group(1) == declared, f"pyproject {m.group(1)} != __init__ {declared}"


def test_rule_count_matches_readme() -> None:
    """README 若声明规则条数，必须与 rulebook 实际一致。

    首列允许加粗（`| **加固规则库** |`）—— 曾经因为不接受加粗，
    这个门禁静默跳过了，等于没检查。

    现在找不到声明也 fail，且正则放宽（条数可以不加粗）。
    """
    text = _readme()
    m = re.search(r"\*{0,2}加固规则库\*{0,2}\s*\|\s*\*{0,2}(\d+)\s*条", text)
    if not m:
        pytest.fail(
            "README 里找不到「加固规则库 | N 条」的声明 —— 文档门禁无法生效。\n"
            "请在 README 的能力表里写明实际条数。"
        )
    claimed = int(m.group(1))
    from p2s.core import rulebook

    actual = len(rulebook.ALL)
    assert claimed == actual, f"README 写 {claimed} 条规则，实际 {actual} 条"


def test_version_badge_matches_package() -> None:
    """README 顶部的版本徽章必须与包版本一致。

    徽章是静态文本（shields.io 的 `badge/version-X-...`），不会自动更新。
    发版时忘了改，首页就会长期挂着一个旧版本号 —— 这正是"文档说谎"最典型的形态。
    所以把徽章也纳入门禁。

    找不到徽章也 fail（徽章是项目主页的门面，不该没有）。
    """
    text = _readme()
    m = re.search(r"badge/version-([0-9]+\.[0-9]+\.[0-9]+)-", text)
    if not m:
        pytest.fail("README 没有版本徽章（badge/version-X.Y.Z-…）—— 首页会缺少版本信息")
    import p2s

    assert m.group(1) == p2s.__version__, (
        f"README 版本徽章写 {m.group(1)}，实际包版本 {p2s.__version__} —— 发版时请同步徽章"
    )


def test_readme_does_not_hardcode_passed_count() -> None:
    """README 不应写死 passed 数：它随 Python 版本/跳过条件变化，必然漂移。

    允许出现"537 passed"这种形式**仅当**它出现在测试命令的注释里作为示例，
    但正文表格里的"单元测试 | N passed"会误导读者 —— 改为要求写明实测日期。

    注意：这条**不**强制 README 必须有那一行（README 可以选择完全不写 passed 数，
    这是推荐的），所以没有匹配时直接通过 —— 它守的是"别写没有日期的 passed 数"。
    """
    text = _readme()
    # 匹配表格里的"…测试… | **N passed**"（行名放宽：单元测试/单元与契约测试）
    rows = re.findall(r"\|\s*[^|]*测试[^|]*\|\s*\*{0,2}(\d+)\s*passed", text)
    if not rows:
        return  # 没写就不违规（这也是推荐做法）
    # 写了就必须注明验证日期，读者才能判断新鲜度
    assert re.search(r"（20\d\d-\d\d", text), (
        f"README 声明了 passed 数（{rows}），但未注明验证日期（如「（2026-12-01 实测）」）—— "
        f"数字会过期，必须带日期"
    )
