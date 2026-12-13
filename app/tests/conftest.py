"""测试全局配置：在导入 p2s 之前把数据目录与口令固定下来。

控制台模块在 import 时就会创建数据目录并构造 JobManager，
因此必须在任何 `from p2s...` 之前设置环境变量。
"""

import os
import tempfile

import pytest

os.environ["P2S_DATA_DIR"] = tempfile.mkdtemp(prefix="p2s-test-")
# 强制覆盖，不用 setdefault：开发者 shell 里导出的真实口令/令牌不能影响测试。
# 注意 P2S_ADMIN_PASSWORD 的优先级高于 P2S_CONSOLE_PASSWORD，两个都必须覆盖，
# 否则 shell 里 export 的 P2S_ADMIN_PASSWORD 会让所有登录 fixture 401
# （表现为 44 个 setup ERROR，看起来像"测试全挂"，其实是环境泄漏）。
os.environ["P2S_CONSOLE_PASSWORD"] = "test-pass"
os.environ["P2S_ADMIN_PASSWORD"] = "test-pass"
os.environ["P2S_AGENT_TOKEN"] = "test-agent-token"
# 测试里跳过验证码（生产千万别设）—— 否则每个登录测试都要先 GET captcha、
# 解题再带 id 提交，门打击面太大。_captcha_verify 读这个变量即可 bypass。
os.environ["P2S_CAPTCHA_DISABLED"] = "1"


@pytest.fixture(scope="session")
def client():
    """未登录的客户端（follow_redirects=False，便于断言 302）。"""
    from fastapi.testclient import TestClient

    from p2s.console.app import app

    with TestClient(app, follow_redirects=False) as c:
        yield c


@pytest.fixture(scope="session")
def auth_client(client):
    """已登录的客户端，供各测试模块共用。"""
    r = client.post("/api/login", json={"password": "test-pass"})
    assert r.status_code == 200, r.text
    return client


@pytest.fixture
def anon_client():
    """**真正未登录**的客户端（独立实例，不带任何会话 Cookie）。

    为什么需要单独的 fixture
    ------------------------
    `auth_client` 复用了 `client` 这个 session 级实例并给它登录了 —— 所以
    拿到 `client` 的测试**其实也是已登录状态**。用它断言"未登录应 401"
    会永远失败（实测踩过：`/api/hardening/pack` 未登录测试拿到 200，
    看着像鉴权漏了，实际是测试自己带着会话）。

    鉴权断言必须用独立实例，且不登录。
    """
    from fastapi.testclient import TestClient

    from p2s.console.app import app

    with TestClient(app, follow_redirects=False) as c:
        yield c
