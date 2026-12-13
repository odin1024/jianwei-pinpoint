"""登录验证码（数学题）的回归测试。

设计目标回顾（1.8.3）：
    · 验证码是**一次性**的：无论对错，id 用完即焚（防重放）
    · 生产环境不能被绕过；测试环境允许 ``P2S_CAPTCHA_DISABLED=1`` 跳过
    · 空的 captcha_id / captcha_answer 直接拒绝
    · 过期 id 拒绝
"""

from __future__ import annotations

import pytest

from p2s.console import app as app_mod


def _run_in_scope(enabled: bool):
    """临时启用 captcha（不动全局环境变量，不影响其它测试）。"""
    import contextlib

    orig = app_mod._CAPTCHA_DISABLED

    @contextlib.contextmanager
    def ctx():
        app_mod._CAPTCHA_DISABLED = not enabled
        try:
            yield
        finally:
            app_mod._CAPTCHA_DISABLED = orig

    return ctx()


def test_generate_returns_id_and_question():
    d = app_mod._captcha_generate()
    assert "id" in d and d["id"]
    assert "question" in d and "?" in d["question"]


@pytest.mark.parametrize("op", ["+", "-"])
def test_question_is_parseable(op: str):
    """题目文本"A op B = ?"必须能解析出答案（人类不会被歧义题目困住）。"""
    with _run_in_scope(enabled=True):
        # 多试几次（随机运算），只要有同类题目就验证能解
        for _ in range(50):
            d = app_mod._captcha_generate()
            q = d["question"]
            if f" {op} " in q:
                left = q.split(" = ")[0]
                a, _op, b = left.split()
                expected = int(a) + int(b) if op == "+" else int(a) - int(b)
                err = app_mod._captcha_verify(d["id"], str(expected))
                assert err == "", f"正确答案应通过：{q} = {expected}  err={err!r}"
                return
        pytest.skip(f"50 次采样里没出现 {op!r} 题目，概率问题跳过")


def test_wrong_answer_rejected():
    with _run_in_scope(enabled=True):
        d = app_mod._captcha_generate()
        err = app_mod._captcha_verify(d["id"], "99999")  # 极不可能正确
        assert "不正确" in err or "过期" in err


def test_id_is_one_time():
    """即使答错，再用同一个 id 也应被拒（一次性消费）。"""
    with _run_in_scope(enabled=True):
        d = app_mod._captcha_generate()
        app_mod._captcha_verify(d["id"], "0")
        err2 = app_mod._captcha_verify(d["id"], "0")
        assert "过期或无效" in err2 or "过期" in err2


def test_missing_id_or_answer_rejected():
    with _run_in_scope(enabled=True):
        assert app_mod._captcha_verify("", "1") != ""
        assert app_mod._captcha_verify("abc", "") != ""


def test_non_integer_answer_rejected():
    with _run_in_scope(enabled=True):
        d = app_mod._captcha_generate()
        err = app_mod._captcha_verify(d["id"], "abc")
        assert "数字" in err
        # 当前实现：非数字格式错**不消耗** id，允许用户改正后再提交。
        # 这是和"答案错误要消耗"有意区分：手滑打成'abc'不应该损失一次机会。


def test_captcha_required_in_login(client):
    """登录接口在**启用 captcha 时**必须拒绝无 captcha 的请求。

    通过运行时翻转 _CAPTCHA_DISABLED 来测试（conftest 默认关掉）。
    """
    with _run_in_scope(enabled=True):
        r = client.post("/api/login", json={"username": "admin", "password": "test-pass"})
        assert r.status_code == 400, r.text
        assert "验证码" in r.json().get("detail", "")


def test_captcha_disabled_bypass_in_tests(client):
    """P2S_CAPTCHA_DISABLED=1（conftest 的默认）下不校验 captcha。"""
    # client fixture 不带 captcha 字段，若 bypass 正常则 /api/login 能走到口令校验
    r = client.post("/api/login", json={"username": "admin", "password": "wrong-pass"})
    # 应该是 401（口令错）而不是 400（验证码错）
    assert r.status_code == 401, r.text


def test_captcha_endpoint_is_anon_accessible(anon_client):
    """/api/captcha/new 必须匿名可访问（登录前需要拿它）。"""
    r = anon_client.get("/api/captcha/new")
    assert r.status_code == 200
    d = r.json()
    assert d.get("id") and d.get("question")
