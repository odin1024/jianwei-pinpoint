"""Release 标题修正逻辑的测试。

为什么这道门禁重要
------------------
`fix_release_title.py` 会**批量改写已发布 Release 的标题**。如果判定规则
写宽了，就会把用户自己定制过的标题覆盖掉 —— 那是破坏性的操作，
而且不可逆（GitHub 的 release 编辑历史不会保留）。

所以"什么该改、什么不该改"必须有单元测试，而不是藏在 workflow 的
heredoc 里（heredoc 里的逻辑要等发版才跑到）。

规则：
  · 期望标题 = "见微 Pinpoint <tag>"；
  · 已经对上了 → 不改；
  · 只是多了一个 v（已知笔误）→ 改成期望标题；
  · 其它任何标题 → **一律不动**。
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import fix_release_title as F  # noqa: E402


class TestExpectedTitle:
    def test_format(self):
        assert F.expected_title("v1.7.0") == "见微 Pinpoint v1.7.0"

    def test_keeps_full_tag(self):
        """tag 里的前缀/后缀要原样保留，不能只取版本号。"""
        assert F.expected_title("v1.7.0-rc1") == "见微 Pinpoint v1.7.0-rc1"


class TestPlanFix:
    def test_fixes_double_v(self):
        """这就是 v1.7.0 的实际情况。"""
        assert F.plan_fix("v1.7.0", "见微 Pinpoint vv1.7.0") == "见微 Pinpoint v1.7.0"

    def test_skips_already_correct(self):
        assert F.plan_fix("v1.7.1", "见微 Pinpoint v1.7.1") is None

    def test_skips_custom_title(self):
        """用户自己改过的标题不能动。"""
        assert F.plan_fix("v1.0.0", "我的私有部署包") is None

    def test_skips_empty_name(self):
        assert F.plan_fix("v1.0.0", "") is None

    def test_skips_unrelated_name(self):
        assert F.plan_fix("v1.0.0", "Release 1.0") is None

    def test_does_not_fix_missing_v(self):
        """漏了 v 不在已知笔误范围内 —— 不动（保守优先于"顺手修好"）。"""
        assert F.plan_fix("v1.8.0", "见微 Pinpoint 1.8.0") is None

    def test_does_not_fix_prefix_without_product_name(self):
        assert F.plan_fix("v1.8.0", "vv1.8.0") is None

    def test_fixes_triple_v(self):
        assert F.plan_fix("v1.9.0", "见微 Pinpoint vvv1.9.0") == "见微 Pinpoint v1.9.0"

    def test_is_idempotent(self):
        """改一次之后再判定，应返回 None（可重复运行）。"""
        tag, name = "v1.7.0", "见微 Pinpoint vv1.7.0"
        fixed = F.plan_fix(tag, name)
        assert fixed is not None
        assert F.plan_fix(tag, fixed) is None


class TestTypoRegex:
    def test_matches_double_v(self):
        assert F.TYPO_RE.fullmatch("见微 Pinpoint vv1.7.0")

    def test_matches_single_v(self):
        """单个 v 也算这个格式 —— 但 plan_fix 会因为"已正确"先跳过。"""
        assert F.TYPO_RE.fullmatch("见微 Pinpoint v1.7.0")

    def test_rejects_plain_text(self):
        assert not F.TYPO_RE.fullmatch("随便写点什么")

    def test_rejects_empty(self):
        assert not F.TYPO_RE.fullmatch("")
