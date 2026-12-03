"""二进制补丁标记的**类型契约**测试。

真实事故（CI 连挂 8 轮）
------------------------
`patchmarkers.match_binary()` 返回 ``{"hits": [标记 id 字符串], ...}``，
而 `binforensics.verdict()` 期望 ``[{"id":…, "meaning": …}, ...]``。

hostcheck 把前者直接传给了后者，verdict() 内部对每个元素调
`h.get("meaning")` —— 字符串没有 `.get` →

    AttributeError: 'str' object has no attribute 'get'
    src/p2s/core/binforensics.py:209

**为什么本地永远看不到**：这段代码只在**读到符合条件的 PHP 二进制**时
才走到。Windows 开发机上基本读不到（而且这段本来就在 try/except 里，
异常被吞掉后取证结果为空，看起来"只是没查到"）；CI runner 上 Linux 有
php 二进制，一读就崩 —— 整个 host 任务 failed，44 个依赖 client fixture
的用例连带 setup ERROR，pytest 十几秒就结束。

这类"只在特定环境才走到"的分支，必须有**直接构造输入**的单元测试
盯着类型契约 —— 等真实环境触发代价太大。

这里锁住三条：
  1. `hits_to_meanings` 把 id 列表正确转成 dict 列表，语义映射正确；
  2. `verdict()` 收到字符串元素时**不崩**，而是当作"没有标记信息"；
  3. `verdict()` 收到正确形态时判定正确（patched / vulnerable）。
"""

from __future__ import annotations

from p2s.core import binforensics, patchmarkers


class TestHitsToMeanings:
    def test_converts_ids_to_dicts(self):
        out = patchmarkers.hits_to_meanings(["MK-OOM-SYM-1"])
        assert out, "应产出非空结果"
        assert all(isinstance(o, dict) for o in out), "每个元素必须是 dict"
        assert all("meaning" in o for o in out), "每个元素必须含 meaning"

    def test_meaning_maps_patched(self):
        """标记的 verdict_if_present=patched → meaning 应为 patched。"""
        out = patchmarkers.hits_to_meanings(["MK-OOM-SYM-1"])
        assert out[0]["meaning"] == "patched", out

    def test_unknown_id_becomes_unknown_meaning(self):
        out = patchmarkers.hits_to_meanings(["不存在的标记"])
        assert out[0]["meaning"] == "unknown", out

    def test_skips_non_string_elements(self):
        """防御：混入非字符串不应崩。"""
        out = patchmarkers.hits_to_meanings(["MK-OOM-SYM-1", None, 123])
        assert len(out) == 1, out

    def test_empty_input(self):
        assert patchmarkers.hits_to_meanings([]) == []


class TestVerdictRobustness:
    """verdict() 收到类型不对的输入时，必须降级而不是崩。"""

    def test_string_hits_do_not_crash(self):
        """这正是 CI 上崩的那条路径。"""
        status, reason = binforensics.verdict("8.2.34", None, False, ["MK-OOM-SYM-1"])
        assert status in ("patched", "vulnerable", "unknown"), status
        assert reason, "必须给出理由"

    def test_mixed_hits_do_not_crash(self):
        status, _ = binforensics.verdict("8.2.34", None, False, ["MK-OOM-SYM-1", {"meaning": "patched"}])
        assert status == "patched", "合法的 dict 元素仍应生效"

    def test_none_hits_do_not_crash(self):
        status, _ = binforensics.verdict("8.2.34", None, False, None)
        assert status == "unknown"

    def test_dict_hits_still_work(self):
        status, reason = binforensics.verdict("8.2.34", None, False, [{"id": "x", "meaning": "patched"}])
        assert status == "patched", reason
        status, _ = binforensics.verdict("8.2.34", None, False, [{"id": "x", "meaning": "vulnerable"}])
        assert status == "vulnerable"


class TestEndToEndShape:
    """match_binary 的真实返回结构必须能被 verdict 消化。"""

    def test_match_binary_output_feeds_verdict(self):
        """拿真实标记库跑一遍：match_binary → hits_to_meanings → verdict。

        这条链在真实环境（读到二进制）里才走到，所以这里直接构造输入。
        """
        blob = b"zend_handle_delayed_oom"  # MK-OOM-SYM-1 的 needle
        mr = patchmarkers.match_binary(blob)
        assert "hits" in mr, mr
        hits = mr.get("hits") or []
        assert all(isinstance(h, str) for h in hits), "match_binary 的 hits 必须是 id 字符串"

        marker_hits = patchmarkers.hits_to_meanings(hits)
        status, reason = binforensics.verdict("8.2.34", None, False, marker_hits)
        assert status == "patched", f"命中补丁标记却判成 {status}：{reason}"

    def test_empty_blob_is_unknown(self):
        mr = patchmarkers.match_binary(b"")
        marker_hits = patchmarkers.hits_to_meanings(mr.get("hits") or [])
        status, _ = binforensics.verdict("8.2.34", None, False, marker_hits)
        assert status == "unknown"
