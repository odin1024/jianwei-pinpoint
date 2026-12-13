"""门禁脚本登录必须携带验证码的回归测试（1.9.1）。

真实事故
--------
1.9.0 上线登录验证码后，CI 的「界面门禁」job 直接失败（本地却全绿）。

原因是本地的验证码被测试习惯性关掉了：
     set P2S_CAPTCHA_DISABLED=1
而 CI 没有设这个变量 → 门禁脚本用「只有用户名+口令」的载荷登录 → 服务端先判
验证码 → 返回 400 → 脚本拿不到会话 → 后续断言全部失败。

教训有两条，都用测试锁住：
1. **门禁脚本登录必须带验证码**，不能依赖任何"关掉功能"的开关 ——
   否则门禁跑的不是交付配置，功能坏了也发现不了。
2. **验证码的解法必须能自动化**（算术题可解析），所以选型上不能是图片验证码。
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"

#: CI 里实际会跑的门禁脚本（与 .github/workflows/ci.yml 的 ui-gates 一致）
GATE_SCRIPTS = [
    "check_page_js.py",
    "check_page_html.py",
    "check_api_consistency.py",
    "check_page_layout.py",
    "check_responsive.py",
    "check_ui_interaction.py",
    "check_visual.py",
    "audit_pages.py",
    "verify_console.py",
]


class TestLoginHelperProvidesCaptcha:
    def test_module_importable(self) -> None:
        import sys

        sys.path.insert(0, str(SCRIPTS))
        import _console_auth

        assert hasattr(_console_auth, "login_payload")
        assert hasattr(_console_auth, "login_js")
        assert hasattr(_console_auth, "solve_captcha")

    def test_solve_captcha_handles_add_sub(self) -> None:
        import sys

        sys.path.insert(0, str(SCRIPTS))
        from _console_auth import solve_captcha

        assert solve_captcha("7 + 3 = ?") == "10"
        assert solve_captcha("12 - 5 = ?") == "7"
        assert solve_captcha("1 - 1 = ?") == "0"

    def test_payload_includes_captcha_fields(self, monkeypatch) -> None:
        """login_payload 必须产出 captcha_id / captcha_answer。"""
        import sys

        sys.path.insert(0, str(SCRIPTS))
        import _console_auth

        monkeypatch.setattr(
            _console_auth,
            "fetch_captcha",
            lambda *_a, **_k: {"id": "x1", "question": "2 + 2 = ?", "answer": "4"},
        )
        body = _console_auth.login_payload("http://127.0.0.1:18080")
        assert body["captcha_id"] == "x1"
        assert body["captcha_answer"] == "4"

    def test_login_js_navigates_home(self) -> None:
        """浏览器端登录必须跳首页，否则后续 go() 未定义。"""
        import sys

        sys.path.insert(0, str(SCRIPTS))
        import _console_auth

        js = _console_auth.login_js("http://127.0.0.1:18080")
        assert "location.href='/'" in js
        assert "captcha_answer" in js
        assert "/api/captcha/new" in js


class TestNoScriptReliesOnCaptchaBypass:
    """门禁脚本不得依赖 P2S_CAPTCHA_DISABLED —— 那会让 CI 与本地不一致。"""

    def test_no_bypass_env_in_gate_scripts(self) -> None:
        offenders = []
        for name in GATE_SCRIPTS:
            p = SCRIPTS / name
            text = p.read_text(encoding="utf-8")
            if "P2S_CAPTCHA_DISABLED" in text:
                offenders.append(name)
        assert not offenders, (
            "门禁脚本不得设置/依赖 P2S_CAPTCHA_DISABLED：那会让门禁跑在与交付配置"
            f"不同的服务上。违规文件：{offenders}"
        )


class TestEveryGateLogsInWithCaptcha:
    """每个会登录的门禁脚本都必须走带验证码的登录入口。"""

    def _login_calls(self, name: str) -> list[str]:
        """粗粒度扫描登录调用（源码文本，跨行已并入）。"""
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        flat = re.sub(r"\s+", " ", text)
        return [m.group(0) for m in re.finditer(r"/api/login[^\"']{0,80}", flat)]

    def test_uses_login_payload_or_login_js(self) -> None:
        """登录要么用 login_payload(...)（Python），要么 login_js(...)（浏览器）。"""
        offenders = []
        for name in GATE_SCRIPTS:
            text = (SCRIPTS / name).read_text(encoding="utf-8")
            if "/api/login" not in text:
                continue  # 不登录的脚本（如 check_page_js 只取 HTML）
            has_helper = ("login_payload(" in text) or ("login_js(" in text)
            # 允许"故意用错口令验证 401"的场景，但必须自己带验证码
            if not has_helper and "definitely-wrong" not in text:
                offenders.append(name)
        assert not offenders, f"这些门禁脚本登录时没有带验证码：{offenders}"

    def test_wrong_password_probe_supplies_captcha(self) -> None:
        """verify_console 用错口令验证 401 时也必须带验证码，否则拿到 400。"""
        text = (SCRIPTS / "verify_console.py").read_text(encoding="utf-8")
        idx = text.find("definitely-wrong")
        assert idx > 0, "找不到错误口令用例"
        window = text[idx : idx + 400]
        assert "captcha_id" in window and "captcha_answer" in window, (
            "错误口令用例没带验证码 —— 服务端会先判验证码返回 400，用例会把「口令拒绝逻辑」误报为失败"
        )


class TestGateScriptsCompile:
    def test_all_gate_scripts_parse(self) -> None:
        for name in GATE_SCRIPTS:
            src = (SCRIPTS / name).read_text(encoding="utf-8")
            ast.parse(src, filename=name)  # 语法错误直接抛
