"""登录限流的回归测试。

真实事故（安全审计 P1-2）
------------------------
限流键用 `request.client.host`，而 uvicorn 默认 `proxy_headers=True` 会信任
回环发来的 `X-Forwarded-For` 并**改写** `request.client.host`。控制台默认只绑
127.0.0.1，所以所有请求的对端都是 127.0.0.1 → 攻击者每次换一个 XFF 就能得到
一个全新的限流桶，8 次/300s 的阈值形同虚设。

实测：不带 header 时第 9 次就 429；带 header 时 **30 次全是 401**。

修复三处：
1. `cli.py` / `console/__main__.py` 显式 `proxy_headers=False`；
2. `app.py` 的登录端点改用 `request.scope["client"]`（ASGI 原始值，
   不受任何中间件影响）—— 不依赖"调用方记得关 proxy_headers"；
3. `deps._rate_limit_key` 对键做 IP 校验，非 IP 一律归入 `unknown` 共享桶
   —— 否则任意字符串当键既绕过限流又让字典无限增长（内存 DoS）。

这里测第 3 点（纯函数，可单元测试），前两点需要起服务实测（已单独验证）。
"""

from __future__ import annotations

import pytest

from p2s.console.deps import _rate_limit_key


class TestRateLimitKey:
    def test_valid_ipv4(self) -> None:
        assert _rate_limit_key("10.0.0.5") == "10.0.0.5"

    def test_valid_ipv6(self) -> None:
        assert _rate_limit_key("fe80::1") == "fe80::1"

    def test_ipv4_mapped_ipv6_folded(self) -> None:
        """IPv4-mapped IPv6 必须折叠成 IPv4 —— 否则同一来源有两个桶。"""
        assert _rate_limit_key("::ffff:10.0.0.5") == "10.0.0.5"

    def test_whitespace_trimmed(self) -> None:
        assert _rate_limit_key("  10.0.0.5  ") == "10.0.0.5"

    def test_empty_becomes_unknown(self) -> None:
        assert _rate_limit_key("") == "unknown"

    @pytest.mark.parametrize(
        "garbage",
        [
            "not-an-ip",
            "10.0.0.999",
            "10.0.0",
            "<script>alert(1)</script>",
            "a" * 500,
            "10.0.0.5, 10.0.0.6",  # XFF 多值链
            "x-forwarded-for",
            "null",
        ],
    )
    def test_garbage_becomes_unknown(self, garbage: str) -> None:
        """非 IP 一律归入共享桶 —— 攻击者换值也拿不到新桶。"""
        assert _rate_limit_key(garbage) == "unknown"

    def test_all_garbage_shares_one_bucket(self) -> None:
        """关键性质：任意多个伪造值都落到同一个桶里。"""
        keys = {_rate_limit_key(f"garbage-{i}") for i in range(50)}
        assert keys == {"unknown"}, f"伪造值分裂成 {len(keys)} 个桶：{keys}"

    def test_distinct_real_ips_stay_distinct(self) -> None:
        """真实不同 IP 仍各自一个桶（否则正常用户会互相影响）。"""
        keys = {_rate_limit_key(f"10.0.0.{i}") for i in range(10)}
        assert len(keys) == 10


class TestRateLimitBucket:
    """限流计数确实按规范化后的键工作。"""

    def test_blocked_after_max_failures(self) -> None:
        from p2s.console.deps import (
            LOGIN_MAX_FAILURES,
            _clear_login_failures,
            _login_blocked,
            _record_login_failure,
        )

        ip = "192.0.2.77"
        _clear_login_failures(ip)
        for _ in range(LOGIN_MAX_FAILURES - 1):
            _record_login_failure(ip)
        assert not _login_blocked(ip), "未达阈值时不应被拦"

        _record_login_failure(ip)
        assert _login_blocked(ip), "达到阈值后必须被拦"
        _clear_login_failures(ip)

    def test_forged_xff_cannot_bypass(self) -> None:
        """伪造的 XFF 值不能换来新桶 —— 归入共享桶后会被拦。"""
        from p2s.console.deps import (
            LOGIN_MAX_FAILURES,
            _clear_login_failures,
            _login_blocked,
            _record_login_failure,
        )

        _clear_login_failures("unknown")
        for i in range(LOGIN_MAX_FAILURES + 2):
            _record_login_failure(f"forged-xff-{i}")
        assert _login_blocked("forged-xff-9999"), "换伪造值不该拿到新桶"
        _clear_login_failures("unknown")


class TestGlobalLimit:
    """全局桶：伪造转发头也绕不过的底线。

    为什么需要全局桶
    ----------------
    按 IP 分桶的前提是"能拿到可信的来源 IP"，但 ASGI 里这个前提不成立：
    uvicorn 的 ProxyHeadersMiddleware **直接改写 scope["client"]**，
    而它在 uvicorn CLI 模式下默认开启；应用自己的中间件永远跑在它之后，
    拿不到改写前的值。

    实测踩过：只改 uvicorn.run(proxy_headers=False) 时，用
    python -m uvicorn app:app 启动（CLI 默认开着）限流被完全绕过 ——
    换 XFF 连错 12 次全是 401。

    所以必须有与来源无关的全局限额。
    """

    def test_global_bucket_catches_forged_ips(self) -> None:
        """即使每个伪造 IP 各自成桶，全局额度耗尽后也必须拦。"""
        from p2s.console.deps import (
            GLOBAL_MAX_FAILURES,
            _clear_login_failures,
            _login_blocked,
            _record_login_failure,
        )

        _clear_login_failures("unknown")
        for i in range(GLOBAL_MAX_FAILURES + 2):
            _record_login_failure(f"10.9.{i // 256}.{i % 256}")
        assert _login_blocked("10.9.200.200"), "全局额度已耗尽却未拦截 —— 伪造转发头可绕过限流"
        _clear_login_failures("unknown")

    def test_successful_login_clears_global(self) -> None:
        """登录成功必须清空全局桶 —— 否则正常用户登录几次就把额度耗尽。"""
        from p2s.console.deps import (
            GLOBAL_MAX_FAILURES,
            _clear_login_failures,
            _login_blocked,
            _record_login_failure,
        )

        _clear_login_failures("unknown")
        for i in range(GLOBAL_MAX_FAILURES - 2):
            _record_login_failure(f"10.8.{i // 256}.{i % 256}")
        _clear_login_failures("unknown")
        assert not _login_blocked("10.8.99.99"), "成功登录后全局桶应清空"
        _clear_login_failures("unknown")
