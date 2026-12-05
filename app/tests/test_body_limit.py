"""请求体上限的回归测试。

真实事故（文档审计 P0-1）
------------------------
全局只有 4 MB 的 `RequestBodyLimitMiddleware`，但它对**所有**请求生效 ——
包括 `/api/scan/logs/upload`。于是 `MAX_UPLOAD_BYTES`(100MB) /
`MAX_LOG_BYTES`(256MB) 成了**死代码**：永远到不了那两道判断。

而部署文档教客户把 nginx 配成 `client_max_body_size 120m`，
UI 也提示"单文件建议 ≤ 100MB" —— 客户按文档配完，>4MB 的日志照样 413。

这是"文档教你配置却依然不可用"的典型：用户会怀疑自己的配置，而不是怀疑产品。

修复：按路径区分上限（JSON 接口 4MB 防内存 DoS，日志上传 100MB 满足真实需求）。
"""

from __future__ import annotations

import pytest

from p2s.console.app import MAX_REQUEST_BODY, MAX_UPLOAD_BODY, _body_limit_for


class TestPathAwareLimits:
    def test_default_is_4mb(self) -> None:
        assert MAX_REQUEST_BODY == 4 * 1024 * 1024

    def test_upload_is_100mb(self) -> None:
        assert MAX_UPLOAD_BODY == 100 * 1024 * 1024

    @pytest.mark.parametrize(
        "path,expect_upload",
        [
            ("/api/scan/logs/upload", True),
            ("/api/login", False),
            ("/api/assets", False),
            ("/api/agent/import", False),
            ("/api/assets/restore", False),
            ("/api/schedules", False),
            ("/api/scan/logs/upload/extra", False),  # 精确匹配，不吃前缀
            ("/api/scan/logs/upload/../upload", False),
        ],
    )
    def test_path_mapping(self, path: str, expect_upload: bool) -> None:
        want = MAX_UPLOAD_BODY if expect_upload else MAX_REQUEST_BODY
        assert _body_limit_for(path) == want, f"{path} 的限额不对"


class TestEnforcement:
    """真实请求走一遍（不只是查函数）。"""

    def test_large_json_rejected(self, auth_client) -> None:
        """5 MB JSON 必须 413 —— 这是防内存 DoS 的底线。"""
        r = auth_client.post("/api/assets", json={"host": "x", "note": "A" * (5 * 1024 * 1024)})
        assert r.status_code == 413, f"5MB JSON 应被拒，实际 {r.status_code}"

    def test_moderate_log_upload_accepted(self, auth_client) -> None:
        """5.7 MB 日志必须能上传（修之前必然 413）。"""
        log = b'127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1\n' * 90000
        assert len(log) > MAX_REQUEST_BODY, "夹具必须超过默认上限，否则测不到区分"
        r = auth_client.post("/api/scan/logs/upload", files={"file": ("a.log", log, "text/plain")})
        assert r.status_code != 413, f"{len(log) / 1024 / 1024:.1f}MB 日志仍被 413 拦 —— 按路径区分上限没生效"

    def test_oversized_upload_rejected(self, auth_client) -> None:
        """超过 100 MB 必须 413。"""
        huge = b"x" * (101 * 1024 * 1024)
        r = auth_client.post("/api/scan/logs/upload", files={"file": ("h.log", huge, "text/plain")})
        assert r.status_code == 413, f"101MB 应被拒，实际 {r.status_code}"


class TestNoSilentFailure:
    """中间件缺失时必须告警，不能静默失效。"""

    def test_warning_path_exists(self) -> None:
        """旧版 Starlette 没有该中间件时，代码必须明确告警（而不是裸 pass）。

        静默 pass 让人以为有请求体上限，实际没有 —— 接受大 JSON 的接口
        可以被内存 DoS。
        """
        import ast
        from pathlib import Path

        p = Path(__file__).resolve().parent.parent / "src" / "p2s" / "console" / "app.py"
        tree = ast.parse(p.read_text(encoding="utf-8"))

        found = False
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            # 找 except ImportError 分支
            if not (isinstance(node.type, ast.Name) and node.type.id == "ImportError"):
                continue
            found = True
            body = node.body
            # 分支体不能是裸 pass
            bare_pass = len(body) == 1 and isinstance(body[0], ast.Pass)
            assert not bare_pass, "ImportError 分支是裸 pass —— 中间件缺失会静默失效"
            # 必须有 print（告警）
            has_print = any(
                isinstance(n, ast.Expr)
                and isinstance(n.value, ast.Call)
                and isinstance(n.value.func, ast.Name)
                and n.value.func.id == "print"
                for n in body
            )
            assert has_print, "ImportError 分支没有告警输出"
        assert found, "app.py 里找不到 except ImportError 分支"
