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
    """全局桶：**只对 unknown 来源**生效的底线。

    为什么全局桶只统计 unknown 来源（1.8.2 修复 1.8.1 的 DoS）
    ----------------------------------------------------------
    关于 XFF 绕过的真相（1.8.1 曾严重误判）：
    uvicorn 的 ProxyHeadersMiddleware 改写 scope["client"] 的那整段，
    **包在 `if client_host in trusted_hosts:` 里**，默认只信回环。
    真实远程攻击者的对端不是回环 → XFF 被忽略 → 按 IP 分桶一直有效。
    1.8.1 在 localhost 测出"换 XFF 绕过"，误以为生产也能绕 —— 那是本机假象。

    1.8.1 的全局桶统计**所有**来源，于是任何人每 5 分钟发 40 次错误登录，
    就能让控制台对所有人（含带正确口令的管理员）返回 429 —— 人人可触发的
    登录面 DoS。现在只统计 unknown 来源：合法独立 IP 走分桶、不受全局桶影响。
    """

    def _reset(self) -> None:
        from p2s.console.deps import _login_failures, _login_global, _login_lock

        with _login_lock:
            _login_failures.clear()
            _login_global.clear()

    def test_global_bucket_only_catches_unknown(self) -> None:
        """unknown 洪水打满全局桶后，unknown 被拦、但合法 IP 不受影响（DoS 修复）。"""
        from p2s.console.deps import (
            GLOBAL_MAX_FAILURES,
            _login_blocked,
            _record_login_failure,
        )

        self._reset()
        for _ in range(GLOBAL_MAX_FAILURES + 5):
            _record_login_failure("")  # 空 -> unknown
        assert _login_blocked(""), "unknown 洪水打满后，全局底线必须拦 unknown"
        assert not _login_blocked("192.168.1.100"), (
            "合法 IP 管理员被全局桶误伤 —— 这正是 1.8.1 的 DoS，必须不发生"
        )
        self._reset()

    def test_legit_ip_never_enters_global_bucket(self) -> None:
        """合法 IP 的失败不进全局桶 —— 否则会被攻击者借力触发 DoS。"""
        from p2s.console.deps import (
            GLOBAL_MAX_FAILURES,
            _login_blocked,
            _record_login_failure,
        )

        self._reset()
        # 大量不同合法 IP 各失败一次（模拟多人手滑）
        for i in range(GLOBAL_MAX_FAILURES + 10):
            _record_login_failure(f"10.9.{i // 256}.{i % 256}")
        # 全局桶应为空 —— 合法 IP 不进全局桶
        assert not _login_blocked("10.9.200.200"), "多个合法 IP 的失败不该触发全局拦截"
        self._reset()

    def test_success_does_not_dilute_global(self) -> None:
        """合法管理员成功登录不清空全局桶 —— 否则全局底线被正常活动稀释。"""
        from p2s.console.deps import (
            GLOBAL_MAX_FAILURES,
            _clear_login_failures,
            _login_blocked,
            _record_login_failure,
        )

        self._reset()
        for _ in range(GLOBAL_MAX_FAILURES + 2):
            _record_login_failure("")  # unknown 洪水
        _clear_login_failures("192.168.1.100")  # 合法 IP 成功登录
        assert _login_blocked(""), "合法 IP 的成功登录不该清空全局底线"
        self._reset()

    def test_unknown_success_clears_global(self) -> None:
        """unknown 来源自己登录成功，可清自己（它证明了不是爆破）。"""
        from p2s.console.deps import (
            GLOBAL_MAX_FAILURES,
            _clear_login_failures,
            _login_blocked,
            _record_login_failure,
        )

        self._reset()
        for _ in range(GLOBAL_MAX_FAILURES + 2):
            _record_login_failure("")
        _clear_login_failures("")  # unknown 自己成功
        assert not _login_blocked(""), "unknown 来源成功登录后应清空全局桶"
        self._reset()


class TestLoginDosRegression:
    """1.8.1 全局桶 DoS 的端到端回归：带正确口令的管理员不能被洪水锁死。"""

    def test_admin_can_login_despite_unknown_flood(self, anon_client) -> None:
        """unknown 洪水打满全局桶后，管理员（有真实 client IP）仍能登录。

        TestClient 的对端是固定的 'testclient'（会被 _rate_limit_key 归一），
        所以这里直接在单元层验证全局桶不拦非 unknown 来源；端到端的 IP 行为
        由 uvicorn 实测覆盖（见 CHANGELOG 1.8.2）。
        """
        from p2s.console.deps import (
            GLOBAL_MAX_FAILURES,
            _login_blocked,
            _login_failures,
            _login_global,
            _login_lock,
            _record_login_failure,
        )

        with _login_lock:
            _login_failures.clear()
            _login_global.clear()
        for _ in range(GLOBAL_MAX_FAILURES + 5):
            _record_login_failure("")
        # 一个有真实 IP 的管理员不该被全局桶挡住
        assert not _login_blocked("203.0.113.50")
        with _login_lock:
            _login_failures.clear()
            _login_global.clear()
