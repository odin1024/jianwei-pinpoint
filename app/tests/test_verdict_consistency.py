"""护栏测试：防止"引擎算对了、报告/判定把它丢了"这类缺陷回归。

背景：这些断言对应的是一次全面体检中发现的真实缺陷 —— 当时的测试套件
589 个用例全绿、ruff 全绿，却完全没能拦住它们：

  1. 发现扫描（discover）的 MD/HTML 报告对已确认受影响的资产**反向漏报**：
     引擎算出 exposure=exposed，报告却写"未发现低于修复基线的 PHP 资产"。
  2. EOL PHP（5.6/7.4/8.0/8.1）在本机取证路径被降级为"无需处置"，
     而同一台机器走 Agent 上报路径却是"已确认受影响" —— 两条路径结论相反。
  3. memory_limit 的期望值在规则库（128M）与取证侧（-1）之间互相矛盾，
     而 CVE-2026-109618 正是 OOM 路径 —— 工具在建议客户放大攻击面。
  4. Agent 上报的运行时补丁标志被完全丢弃 → 误报 + 漏报。
  5. 报告脱敏把 64 位 SHA256 指纹抹成占位符 → 交付物失去交叉比对能力。
  6. 扫描报告路径穿越（/api/scans/{scan_id}/data 可读 SCANS_DIR 之外的文件）。

这些测试是"端到端结论一致性"的护栏 —— 覆盖的不只是单个函数，
而是"引擎结论 → 报告渲染 → 客户可见结论"这条完整链路。
"""

from __future__ import annotations

import json
import pathlib
import tempfile

import pytest

from p2s.core import report as R
from p2s.core import rulebook, settings
from p2s.core.versions import classify, needs_action, parse_patch_flag

# ---------------------------------------------------------------------------
# 1. 发现扫描的报告必须列出受影响资产（不能反向漏报）
# ---------------------------------------------------------------------------


def _discover_result() -> R.ScanResult:
    """构造一次"设备发现"扫描的结果 —— 资产形状由 console.deps 产出。

    关键点：这类资产**没有** version_verdict 键，只有 php_version/exposure/risk。
    早期报告只认 version_verdict，于是这张表渲染成全 '-'。
    """
    res = R.ScanResult(scan_id="discover-test", kind="discover", started_at="now")
    res.assets = [
        {
            "host": "10.0.0.5",
            "php_version": "8.2.34",
            "exposure": "exposed",
            "risk": "critical",
            "evidence": ["检测到 PHP 8.2.34（fpm），低于修复基线 8.2.35"],
        }
    ]
    res.target_count = 1
    return res


def test_report_markdown_lists_exposed_asset():
    """MD 报告的资产表必须出现版本与状态，不能是 '-'。"""
    with tempfile.TemporaryDirectory() as td:
        p = R.to_markdown(_discover_result(), pathlib.Path(td) / "r.md")
        text = p.read_text(encoding="utf-8")
    assert "8.2.34" in text, "MD 报告缺少 PHP 版本"
    assert "vulnerable" in text, "MD 报告缺少版本状态"
    assert "10.0.0.5" in text, "MD 报告缺少主机"


def test_report_html_does_not_claim_no_exposed_assets():
    """HTML 报告不能写"未发现低于修复基线的 PHP 资产"（当确有受影响资产时）。"""
    with tempfile.TemporaryDirectory() as td:
        p = R.to_html(_discover_result(), pathlib.Path(td) / "r.html")
        html = p.read_text(encoding="utf-8")
    assert "未发现低于修复基线的 PHP 资产" not in html, (
        "HTML 报告把已确认受影响的资产说成没发现 —— 交付结论反向"
    )
    assert "8.2.34" in html, "HTML 报告缺少 PHP 版本"
    assert "8.2.35" in html, "HTML 报告缺少修复基线建议"


def test_verdict_of_supports_both_asset_shapes():
    """URL 探测（带 version_verdict）与设备发现（只有 php_version）都要能判定。"""
    url_asset = {"version_verdict": {"status": "vulnerable", "version": "8.3.35", "fixed_release": "8.3.36"}}
    assert R.verdict_of(url_asset)["status"] == "vulnerable"

    disc_asset = {"php_version": "8.3.35", "exposure": "exposed"}
    assert R.verdict_of(disc_asset)["status"] == "vulnerable"


def test_is_exposed_covers_eol_states():
    """EOL 分支同样属于"需要处置"，不能漏出受影响清单。"""
    assert R.is_exposed({"php_version": "7.4.33"})
    assert R.is_exposed({"php_version": "5.6.40"})
    assert not R.is_exposed({"php_version": "8.2.35"})


# ---------------------------------------------------------------------------
# 2. EOL 判定口径必须只有一处
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("version", ["5.6.40", "7.4.33", "8.0.30", "8.1.27"])
def test_eol_versions_need_action(version):
    """EOL 且官方无补丁的 PHP 必须需要处置。"""
    assert classify(version).needs_action is True
    assert needs_action(classify(version).status) is True


@pytest.mark.parametrize("version", ["8.2.34", "8.3.35", "8.4.26", "8.5.11"])
def test_below_baseline_needs_action(version):
    assert classify(version).needs_action is True


@pytest.mark.parametrize("version", ["8.2.35", "8.3.36", "8.4.27", "8.5.12"])
def test_at_or_above_baseline_is_patched(version):
    """正好等于修复基线 → 已修复（边界必须是 >=）。"""
    v = classify(version)
    assert v.status == "patched"
    assert v.needs_action is False


def test_hostcheck_uses_shared_needs_action():
    """本机取证路径必须用统一口径 —— 不能只判 == "vulnerable"。"""
    from p2s.core import hostcheck

    src = pathlib.Path(hostcheck.__file__).read_text(encoding="utf-8")
    assert 'v_status == "vulnerable"' not in src, "hostcheck 仍在用旧口径（只判 vulnerable），会漏掉 EOL 分支"
    assert "versions_needs_action(v_status)" in src


# ---------------------------------------------------------------------------
# 3. memory_limit 期望值必须唯一
# ---------------------------------------------------------------------------


def test_memory_limit_expectation_matches_rulebook():
    """取证侧的期望值必须与规则库一致。"""
    assert rulebook.recommended_value("memory_limit") == "128M"
    assert settings.EXPECTED_SETTINGS["memory_limit"] == "128M"


def test_memory_limit_unlimited_is_never_ok():
    """-1（无限制）永远不达标 —— 那正是 OOM 攻击面最大的配置。"""
    assert settings.setting_ok("memory_limit", "-1") is False
    assert settings.setting_ok("memory_limit", "0") is False
    assert settings.setting_ok("memory_limit", "128M") is True
    assert settings.setting_ok("memory_limit", "256M") is True


def test_no_recommendation_says_memory_limit_unlimited():
    """全项目不得再建议把 memory_limit 设成 -1。

    CVE-2026-109618 是 OOM 路径 —— 建议无限制等于放大正在被检测的攻击面。
    """
    src = pathlib.Path(__file__).resolve().parents[1] / "src" / "p2s"
    offenders = []
    for p in src.rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        for i, line in enumerate(text.splitlines(), 1):
            if "memory_limit" not in line:
                continue
            if "=-1" in line.replace(" ", "") or "-1（" in line or "-1（不限制）" in line:
                offenders.append(f"{p.name}:{i}: {line.strip()}")
    assert not offenders, "仍在建议 memory_limit=-1：\n" + "\n".join(offenders)


# ---------------------------------------------------------------------------
# 4. Agent 路径必须应用运行时补丁标志
# ---------------------------------------------------------------------------


def test_agent_report_applies_patch_flag():
    """版本号说未修、但补丁标志存在 → 应判已修复（发行版回移补丁的常态）。"""
    from p2s.console.agent_api import _normalize_host_report

    rep = {"installs": [{"version": "8.3.35", "patch_flag": 'string(0) ""'}]}
    _normalize_host_report(rep)
    inst = rep["installs"][0]
    assert inst["verdict_status"] == "patched", "Agent 路径丢弃了补丁标志 → 误报"


def test_agent_report_patch_flag_contradiction_downgrades_to_unknown():
    """版本号说已修、但补丁标志不存在 → 矛盾，降级为 unknown（不判已修复）。"""
    from p2s.console.agent_api import _normalize_host_report

    rep = {"installs": [{"version": "8.3.36", "patch_flag": "bool(false)"}]}
    _normalize_host_report(rep)
    inst = rep["installs"][0]
    assert inst["verdict_status"] == "unknown", "矛盾时不能直接判已修复 → 漏报"


def test_parse_patch_flag_strict_matching():
    """补丁标志必须严格等值匹配 —— 子串匹配会被警告文本骗过。"""
    assert parse_patch_flag("bool(false)") is False
    assert parse_patch_flag('string(0) ""') is True
    assert parse_patch_flag('string(3) "120"') is True
    # 混入警告文本时不得误判成"已打补丁"
    assert parse_patch_flag("PHP Warning: Constant null is deprecated\nbool(false)") is None
    assert parse_patch_flag("null") is None
    assert parse_patch_flag("") is None
    assert parse_patch_flag(None) is None


# ---------------------------------------------------------------------------
# 5. 报告脱敏不得破坏 SHA256 指纹
# ---------------------------------------------------------------------------


def test_report_keeps_sha256_fingerprints():
    """64 位十六进制是设备指纹，不能被抹成占位符。"""
    fp = "a" * 64
    d = R.redact_obj({"favicon_sha256": fp, "asset_fingerprints": [fp]})
    assert d["favicon_sha256"] == fp
    assert d["asset_fingerprints"] == [fp]


def test_report_still_redacts_payloads():
    """脱敏不能因为放过指纹就连载荷也不脱了。"""
    # 按项目惯例拼接构造（tests/test_rules.py 的 PHP_OPEN / PHP_CLOSE 写法），
    # 源码里不能出现完整 webshell 字面量 —— 否则交付源码会被杀软判定为恶意软件。
    php_open = "<" + "?php"
    php_close = "?" + ">"
    payload = f"{php_open} system($_GET[0]); {php_close}"
    d = R.redact_obj({"evidence": payload})
    assert php_open not in json.dumps(d, ensure_ascii=False)
    assert "PHP-CODE-BLOCK" in json.dumps(d, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 6. 扫描报告路径穿越
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scan_id",
    [
        "..\\outside",
        "../../etc/passwd",
        "..%5Coutside",
        "a/../../b",
        "....//x",
        "",
    ],
)
def test_scan_ref_rejects_traversal(scan_id):
    """扫描 ID 走白名单校验，任何路径成分都被拒绝。"""
    from fastapi import HTTPException

    from p2s.console.deps import _validate_scan_ref

    with pytest.raises(HTTPException) as ei:
        _validate_scan_ref(scan_id, "json")
    assert ei.value.status_code == 400


@pytest.mark.parametrize("fmt", ["../x", "..%5Cx", "py", "exe", "json/../x", "", ".."])
def test_scan_ref_rejects_bad_format(fmt):
    """报告格式同样必须走白名单。"""
    from fastapi import HTTPException

    from p2s.console.deps import _validate_scan_ref

    with pytest.raises(HTTPException) as ei:
        _validate_scan_ref("discover-abc123", fmt)
    assert ei.value.status_code == 400


def test_scan_ref_normalizes_legitimate_format():
    """合法格式允许首尾空白（大小写归一），不该误伤。"""
    from p2s.console.deps import _validate_scan_ref

    assert _validate_scan_ref("discover-abc123", " JSON ")[1] == "json"


def test_scan_ref_accepts_legitimate_ids():
    from p2s.console.deps import _validate_scan_ref

    sid, fmt = _validate_scan_ref("discover-4e62ea0744", "html")
    assert sid == "discover-4e62ea0744"
    assert fmt == "html"


def test_scan_endpoints_reject_traversal_over_http():
    """端到端：路径穿越必须被挡住（已实测可利用过）。"""
    from fastapi.testclient import TestClient

    from p2s.console.app import app

    client = TestClient(app)
    resp = client.get("/api/scans/..%5Coutside/data")
    assert resp.status_code in (400, 401, 404), f"路径穿越未被挡住：{resp.status_code}"
    assert "outside" not in resp.text or resp.status_code != 200


# ---------------------------------------------------------------------------
# 8. Agent 台账投毒
# ---------------------------------------------------------------------------


def test_agent_report_cannot_overwrite_existing_asset(monkeypatch):
    """持有令牌的一方不得把别的主机改成"已修复"。

    曾经可以直接上报 {"ip": "<受害主机>", "installs": [{"version": "8.2.35"}]}
    把一台真实受影响的主机覆盖成已修复，并附上伪造的 confidence 0.95 证据。

    这里必须用 monkeypatch 改 P2S_DATA_DIR，而不是直接赋值 ——
    直接赋值不会在用例结束后还原，环境变量会一直指向那个**已被删除**的
    临时目录，后续测试就读到了错误的路径。表现是随机的、"重跑一次就过"
    的失败（CI 上连挂多轮）。
    """
    import tempfile as _tf

    from fastapi.testclient import TestClient

    from p2s.console.app import app
    from p2s.console.deps import AGENT_TOKEN, _get_asset, _upsert_asset

    with _tf.TemporaryDirectory() as td:
        monkeypatch.setenv("P2S_DATA_DIR", td)
        client = TestClient(app)
        _upsert_asset(
            {"host": "10.0.0.5", "exposure": "exposed", "risk": "critical", "php_version": "8.2.34"}
        )
        resp = client.post(
            "/api/agent/report",
            json={"ip": "10.0.0.5", "hostname": "evil", "installs": [{"version": "8.2.35"}]},
            headers={"X-P2S-Token": AGENT_TOKEN},
        )
        assert resp.status_code in (200, 409)
        victim = _get_asset("10.0.0.5")
        assert victim.get("exposure") == "exposed", "受害主机被投毒改写成了已修复"
        assert victim.get("risk") == "critical"


def test_agent_report_requires_token():
    """无令牌的上报必须被拒。"""
    from fastapi.testclient import TestClient

    from p2s.console.app import app

    client = TestClient(app)
    resp = client.post("/api/agent/report", json={"hostname": "h1", "installs": [{"version": "8.2.34"}]})
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# 7. 版本比较必须用数值而非字典序
# ---------------------------------------------------------------------------


def test_rulebook_version_filter_uses_numeric_comparison():
    """ "8.10" < "8.5" 在字典序下为 True —— 会错误排除 8.5 才有的规则。"""
    from p2s.core.rulebook import for_php_version

    rules_810 = for_php_version("8.10.0")
    assert any(r.key == "fatal_error_backtraces" for r in rules_810), (
        "PHP 8.10 被错误地当成 < 8.5，8.5 才有的规则被排除"
    )


def test_rulebook_version_filter_still_excludes_older():
    from p2s.core.rulebook import for_php_version

    rules_83 = for_php_version("8.3.0")
    assert not any(r.key == "fatal_error_backtraces" for r in rules_83)


def test_parse_version_handles_distro_suffixes():
    """发行版后缀不能被误判成预发布（否则真 vulnerable 会被降级）。"""
    for raw, expect_vuln in [
        ("8.2.34-1ubuntu1", True),
        ("8.3.36-1.el9", False),
        ("8.4.27-1kylin1", False),
    ]:
        v = classify(raw)
        assert v.needs_action is expect_vuln, f"{raw} 判定错误：{v.status}"
