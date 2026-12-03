"""发布流水线的可测部分：从 CHANGELOG 摘版本章节。

为什么单独测这个：
  发布说明的提取只在**打 tag 时**才跑到。如果正则写错、CHANGELOG 结构变了、
  或者版本号对不上，问题会在"已经推了 tag"之后才爆发 —— 那是最不该发现的时机。
  把它抽成脚本 + 单测后，`pytest` 就能提前拦住。

顺带锁住几条发布约定：
  · tag 名允许带 `v` 前缀，内部一律归一化
  · 章节必须截到下一条 `## [` 之前（不能把下一版内容带进来）
  · 章节尾部的水平分隔线要剥掉（否则正文以 `---` 结尾，渲染出多余横线）
  · 找不到版本必须**报错**，不能静默返回空正文
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import release_notes as R  # noqa: E402

SAMPLE = """# 变更记录

## 版本节奏

说明性文字，不属于任何版本。

---

## [1.7.0] - 2026-12-02

主题：**大版本**

### 新增

- 甲

---

## [1.6.8] - 2026-12-01

主题：**上一版**

### 修复

- 乙
"""


class TestNormalize:
    @pytest.mark.parametrize("raw", ["1.7.0", "v1.7.0", "V1.7.0", " v1.7.0 "])
    def test_strips_v_prefix(self, raw):
        assert R.normalize(raw) == "1.7.0"

    def test_keeps_plain_version(self):
        assert R.normalize("1.6.8") == "1.6.8"


class TestExtract:
    def test_gets_only_requested_section(self):
        body = R.extract(SAMPLE, "1.7.0")
        assert "主题：**大版本**" in body
        assert "- 甲" in body
        # 关键：不能把下一版内容带进来
        assert "1.6.8" not in body
        assert "- 乙" not in body

    def test_accepts_v_prefix(self):
        assert R.extract(SAMPLE, "v1.7.0") == R.extract(SAMPLE, "1.7.0")

    def test_older_version_also_works(self):
        body = R.extract(SAMPLE, "1.6.8")
        assert "- 乙" in body
        assert "- 甲" not in body

    def test_strips_trailing_hr(self):
        """章节尾部的 `---` 要去掉，否则正文渲染出多余横线。"""
        body = R.extract(SAMPLE, "1.7.0")
        assert not body.rstrip().endswith("---"), body[-40:]

    def test_missing_version_raises(self):
        """找不到版本必须报错 —— 静默返回空正文会发出一个空 Release。"""
        with pytest.raises(LookupError):
            R.extract(SAMPLE, "9.9.9")

    def test_does_not_match_similar_version(self):
        """1.7 不能匹配到 1.7.0（避免写入错版本的说明）。"""
        with pytest.raises(LookupError):
            R.extract(SAMPLE, "1.7")


class TestBuildBody:
    def test_includes_download_table_and_section(self):
        body = R.build_body(SAMPLE, "1.7.0")
        assert "## 下载" in body
        assert "p2s-1.7.0-py3-none-any.whl" in body
        assert "jianwei-pinpoint-v1.7.0-delivery.zip" in body
        assert "主题：**大版本**" in body

    def test_no_unfilled_placeholder(self):
        body = R.build_body(SAMPLE, "1.7.0")
        assert "{v}" not in body


class TestAgainstRealChangelog:
    """对真实 CHANGELOG 跑一遍 —— 结构变了会在这里失败。"""

    def test_current_version_extractable(self):
        from p2s import __version__

        body = R.build_body(R.CHANGELOG.read_text(encoding="utf-8"), __version__)
        assert len(body) > 200, "发布说明太短，可能提取失败"
        assert "## 下载" in body
        # 当前版本章节标题里的主题行应该被带进来
        assert "主题" in body

    def test_changelog_latest_matches_package(self):
        """CHANGELOG 首条必须是当前版本（与 test_version.py 同口径，此处更直白）。"""
        import re

        from p2s import __version__

        text = R.CHANGELOG.read_text(encoding="utf-8")
        headings = re.findall(r"(?m)^## \[([^\]]+)\]", text)
        assert headings[0] == __version__
