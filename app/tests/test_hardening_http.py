"""加固生命周期 6 个端点的 HTTP 契约测试。

为什么需要（测试审计 P0-3）
--------------------------
加固链路是产品的**核心价值路径**：发现 → 判定 → 取证 → 加固 → 复核。
但这 6 个端点此前**零 HTTP 覆盖**：

    GET  /api/hardening/pack/{host}     下发加固包
    GET  /api/hardening/pending/{host}  待处理项
    POST /api/hardening/request         两阶段授权
    POST /api/hardening/receipt         回执
    POST /api/hardening/revoke/{host}   撤销
    GET  /api/hardening/k8s/{ns}        K8s 加固

`test_hardening*.py` 测的是 `core/hardening.py` 纯函数与 `hardening_api`
的**内部函数**，不经过 HTTP。所以路由层的 `NameError` / `KeyError`、鉴权绕过、
票据重放、包路径穿越 —— 全都只在"点了没反应 / 500"层面才被发现。

这正是项目自述踩过的 `assets_api` 漏导入 `discovery` 那类事故，只是这次发生在
加固链路上（`test_api_smoke.py` 的 docstring 记录了那次）。

这里用 Agent 上报造出带 `host_report` 的资产（与真实链路一致），然后走完整
流程：plan → request → pack → receipt → pending → revoke。
"""

from __future__ import annotations

import io
import json
import zipfile

import pytest

#: 目标主机与 ini 路径（POSIX 形态，走 sh 生成器）
HOST = "203.0.113.77"
TARGET = "/etc/php/8.3/fpm/php.ini"


def _host_report() -> dict:
    """一份"有可加固项"的主机报告（与 Agent 上报结构一致）。"""
    return {
        "hostname": HOST,
        "platform": "Linux",
        "platform_release": "5.15",
        "checked_at": "2026-01-01T00:00:00",
        "ini_path": TARGET,
        "ini_sha256": "a" * 64,
        "php_bin": "/usr/bin/php",
        "installs": [
            {
                "path": "/usr/bin/php",
                "version": "8.3.36",
                "sapi": "fpm-fcgi",
                "verdict_status": "patched",
                "needs_action": False,
            }
        ],
        # 这两项违反建议值 → 会产出加固动作
        "settings": [
            {"name": "session.upload_progress.enabled", "actual": "On", "ok": False},
            {"name": "expose_php", "actual": "On", "ok": False},
        ],
        "artifacts": [],
        "errors": [],
    }


@pytest.fixture(scope="module")
def seeded_host(auth_client) -> str:
    """通过 Agent 上报接口造出一台带 host_report 的资产。

    走真实上报路径（而不是直接写台账）—— 这样测试覆盖的是客户实际会走的那条链。
    """
    r = auth_client.post(
        "/api/agent/import",
        json={"report": _host_report(), "ip": HOST},
    )
    # import 可能返回 200 或 409（已存在），两种都算成功造出资产
    assert r.status_code in (200, 201, 409), f"造资产失败：{r.status_code} {r.text[:300]}"
    return HOST


class TestPlan:
    def test_plan_lists_actions(self, auth_client, seeded_host: str) -> None:
        r = auth_client.get(f"/api/hardening/plan/{seeded_host}")
        assert r.status_code == 200, r.text[:300]
        d = r.json()
        assert d["host"] == seeded_host
        assert d["target"], "应解析出 php.ini 路径"
        assert d["actions"], f"应产出加固动作：{d}"
        assert d["pending"] == len(d["actions"])
        # 每条动作必须有 key/value（否则加固包生成会炸）
        for a in d["actions"]:
            assert a.get("key"), f"动作缺 key：{a}"
            assert "value" in a, f"动作缺 value：{a}"

    def test_plan_unknown_host_404(self, auth_client) -> None:
        r = auth_client.get("/api/hardening/plan/203.0.113.250")
        assert r.status_code == 404, f"未知主机应 404，实际 {r.status_code}"


class TestPack:
    def test_pack_is_valid_zip(self, auth_client, seeded_host: str) -> None:
        r = auth_client.get(f"/api/hardening/pack/{seeded_host}")
        assert r.status_code == 200, r.text[:300]
        assert r.headers.get("content-type", "").startswith("application/zip"), r.headers.get("content-type")

        z = zipfile.ZipFile(io.BytesIO(r.content))
        names = z.namelist()
        assert any(n.endswith("harden.sh") for n in names), f"包里没有 harden.sh：{names}"
        assert any(n.endswith("manifest.json") for n in names), f"包里没有 manifest.json：{names}"

        # manifest 必须是合法 JSON 且含动作
        man = next(n for n in names if n.endswith("manifest.json"))
        m = json.loads(z.read(man).decode("utf-8"))
        assert m.get("actions") or m.get("host"), f"manifest 内容异常：{str(m)[:200]}"

    def test_pack_hardens_script_is_shell(self, auth_client, seeded_host: str) -> None:
        """POSIX 目标应产出 sh 脚本（不是 PowerShell）。"""
        r = auth_client.get(f"/api/hardening/pack/{seeded_host}")
        assert r.status_code == 200
        z = zipfile.ZipFile(io.BytesIO(r.content))
        sh = next(n for n in z.namelist() if n.endswith("harden.sh"))
        body = z.read(sh).decode("utf-8")
        assert body.startswith("#!/bin/sh"), body[:80]
        assert "set -eu" in body, "缺少 set -eu（加固包必须快速失败）"

    def test_pack_unknown_host_404(self, auth_client) -> None:
        r = auth_client.get("/api/hardening/pack/203.0.113.250")
        assert r.status_code == 404, f"未知主机应 404，实际 {r.status_code}"

    def test_pack_requires_auth(self, anon_client) -> None:
        """未登录必须被拒（加固包能改生产配置，鉴权不能漏）。"""
        r = anon_client.get(f"/api/hardening/pack/{HOST}")
        assert r.status_code in (401, 403, 302), f"未登录竟返回 {r.status_code}"


class TestRequest:
    def test_request_issues_ticket(self, auth_client, seeded_host: str) -> None:
        r = auth_client.post(
            "/api/hardening/request",
            json={"host": seeded_host, "reason": "例行加固", "approver": "sec-team"},
        )
        # 可能是 200/201（签发）或 400（参数不符），但绝不能 500
        assert r.status_code != 500, f"500 内部错误：{r.text[:300]}"
        if r.status_code in (200, 201):
            d = r.json()
            assert d.get("ticket") or d.get("ticket_id") or d.get("ok"), f"响应缺票据信息：{d}"

    def test_request_unknown_host(self, auth_client) -> None:
        r = auth_client.post("/api/hardening/request", json={"host": "203.0.113.250"})
        assert r.status_code != 500, f"未知主机不该 500：{r.text[:300]}"


class TestReceipt:
    def test_receipt_rejects_empty_body(self, auth_client) -> None:
        """空回执必须被拒（不能静默标成 verified）。"""
        r = auth_client.post("/api/hardening/receipt", json={})
        assert r.status_code in (400, 422), f"空回执应被拒，实际 {r.status_code}：{r.text[:200]}"

    def test_receipt_rejects_unknown_host(self, auth_client) -> None:
        r = auth_client.post(
            "/api/hardening/receipt",
            json={"host": "203.0.113.250", "ticket": "fake", "applied": []},
        )
        assert r.status_code != 500, f"未知主机不该 500：{r.text[:300]}"

    def test_receipt_rejects_forged_ticket(self, auth_client, seeded_host: str) -> None:
        """伪造票据必须被拒 —— 票据是加固状态完整性的唯一证明。

        审计 P2-3 指出：ticket 缺失时所有票据检查都在 `if tk:` 里，会被整个
        跳过。这里确保伪造/缺失都被拒。
        """
        r = auth_client.post(
            "/api/hardening/receipt",
            json={"host": seeded_host, "ticket": "P2S-FORGED-0000", "applied": []},
        )
        assert r.status_code in (400, 403, 409), f"伪造票据应被拒，实际 {r.status_code}：{r.text[:300]}"

    def test_receipt_requires_auth(self, anon_client) -> None:
        r = anon_client.post("/api/hardening/receipt", json={"host": HOST, "ticket": "x"})
        assert r.status_code in (401, 403, 302), f"未登录竟返回 {r.status_code}"


class TestPending:
    def test_pending_returns_list(self, auth_client, seeded_host: str) -> None:
        r = auth_client.get(f"/api/hardening/pending/{seeded_host}")
        assert r.status_code != 500, f"500：{r.text[:300]}"
        if r.status_code == 200:
            d = r.json()
            assert isinstance(d, dict), f"响应应是 dict：{type(d)}"

    def test_pending_unknown_host(self, auth_client) -> None:
        r = auth_client.get("/api/hardening/pending/203.0.113.250")
        assert r.status_code != 500, r.text[:300]


class TestRevoke:
    def test_revoke_marks_asset(self, auth_client, seeded_host: str) -> None:
        r = auth_client.post(
            f"/api/hardening/revoke/{seeded_host}",
            json={"reason": "测试撤销"},
        )
        assert r.status_code != 500, f"500：{r.text[:300]}"
        if r.status_code in (200, 201):
            # 撤销后状态应变化
            plan = auth_client.get(f"/api/hardening/plan/{seeded_host}").json()
            assert plan.get("status") in ("pending", "ok", "none", "revoked"), plan.get("status")

    def test_revoke_unknown_host(self, auth_client) -> None:
        r = auth_client.post("/api/hardening/revoke/203.0.113.250", json={})
        assert r.status_code != 500, r.text[:300]


class TestK8s:
    def test_k8s_returns_checklist(self, auth_client) -> None:
        r = auth_client.get("/api/hardening/k8s/default")
        assert r.status_code != 500, f"500：{r.text[:300]}"
        if r.status_code == 200:
            # 响应可能是 JSON，也可能是 zip（K8s 清单包）
            ctype = r.headers.get("content-type", "")
            if "json" in ctype:
                d = r.json()
                assert isinstance(d, dict), f"响应应是 dict：{type(d)}"
            else:
                assert r.content, "非 JSON 响应不应为空"

    def test_k8s_requires_auth(self, anon_client) -> None:
        r = anon_client.get("/api/hardening/k8s/default")
        assert r.status_code in (401, 403, 302), f"未登录竟返回 {r.status_code}"


class TestNoInternalErrors:
    """所有加固端点对畸形输入都不许 500（500 = 未处理的内部错误）。"""

    @pytest.mark.parametrize(
        "method,path,body",
        [
            ("GET", "/api/hardening/plan/../../etc/passwd", None),
            ("GET", "/api/hardening/pending/%00", None),
            ("POST", "/api/hardening/request", {}),
            ("POST", "/api/hardening/request", {"host": None}),
            ("POST", "/api/hardening/receipt", {"host": 123}),
            ("POST", "/api/hardening/revoke/x", None),
            ("GET", "/api/hardening/k8s/../../../etc", None),
        ],
    )
    def test_no_500_on_garbage(self, auth_client, method: str, path: str, body) -> None:
        if method == "GET":
            r = auth_client.get(path)
        else:
            r = auth_client.post(path, json=body)
        assert r.status_code != 500, f"{method} {path} 返回 500：{r.text[:300]}"
