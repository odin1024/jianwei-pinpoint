"""``.env`` 加载与登录页渲染的回归测试。

为什么要有这些测试：
  · ``.env`` 是本项目"固定口令"的唯一落点，一旦解析出错，用户会再次遇到
    "登不上去"（口令没生效），而这种问题在启动日志里不报错。
  · 登录页要显示**实际生效**的账号名与口令来源；渲染层的占位符替换
    如果漏了，页面会直接把 ``__P2S_USER__`` 显示给用户。
"""

from __future__ import annotations

import os
from pathlib import Path

from p2s.core.dotenv import _parse_env_text, find_env_files, load_dotenv


class TestParseEnvText:
    def test_basic_key_value(self):
        assert _parse_env_text("A=1\nB=2") == {"A": "1", "B": "2"}

    def test_skips_comments_and_blanks(self):
        assert _parse_env_text("# c\n\nA=1\n") == {"A": "1"}

    def test_export_prefix(self):
        assert _parse_env_text("export A=1") == {"A": "1"}

    def test_quoted_value_kept_verbatim(self):
        assert _parse_env_text('P="a # b"') == {"P": "a # b"}

    def test_unquoted_trailing_comment_stripped(self):
        assert _parse_env_text("P=value # note") == {"P": "value"}

    def test_value_containing_equals_is_preserved(self):
        # 口令里常有 = 和 :，不能被截断
        assert _parse_env_text("P=a=b:c") == {"P": "a=b:c"}

    def test_password_with_special_chars(self):
        assert _parse_env_text("P=Pinpoint@2026!") == {"P": "Pinpoint@2026!"}

    def test_line_without_equals_ignored(self):
        assert _parse_env_text("garbage\nA=1") == {"A": "1"}

    def test_empty_key_ignored(self):
        assert _parse_env_text("=1") == {}

    def test_continuation_line(self):
        assert _parse_env_text("P=a\\\nb") == {"P": "a\nb"}


class TestFindEnvFiles:
    def test_finds_in_current_dir(self, tmp_path: Path):
        (tmp_path / ".env").write_text("A=1", encoding="utf-8")
        assert tmp_path / ".env" in find_env_files(tmp_path)

    def test_walks_up(self, tmp_path: Path):
        (tmp_path / ".env").write_text("A=1", encoding="utf-8")
        sub = tmp_path / "a" / "b"
        sub.mkdir(parents=True)
        assert (tmp_path / ".env") in find_env_files(sub)

    def test_missing_returns_empty(self, tmp_path: Path):
        assert find_env_files(tmp_path) == []


class TestLoadDotenv:
    def test_real_env_wins_over_file(self, tmp_path: Path, monkeypatch):
        (tmp_path / ".env").write_text("P2S_CONSOLE_PASSWORD=from-file", encoding="utf-8")
        monkeypatch.setenv("P2S_CONSOLE_PASSWORD", "from-env")
        monkeypatch.delenv("P2S_UNSET", raising=False)
        applied = load_dotenv(tmp_path)
        assert os.environ["P2S_CONSOLE_PASSWORD"] == "from-env"
        assert "P2S_CONSOLE_PASSWORD" not in applied

    def test_file_used_when_env_absent(self, tmp_path: Path, monkeypatch):
        monkeypatch.delenv("P2S_TEST_ONLY_KEY", raising=False)
        (tmp_path / ".env").write_text("P2S_TEST_ONLY_KEY=from-file", encoding="utf-8")
        applied = load_dotenv(tmp_path)
        assert applied.get("P2S_TEST_ONLY_KEY") == "from-file"
        assert os.environ["P2S_TEST_ONLY_KEY"] == "from-file"

    def test_override_true_lets_file_win(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("P2S_TEST_ONLY_KEY", "from-env")
        (tmp_path / ".env").write_text("P2S_TEST_ONLY_KEY=from-file", encoding="utf-8")
        applied = load_dotenv(tmp_path, override=True)
        assert applied.get("P2S_TEST_ONLY_KEY") == "from-file"
        assert os.environ["P2S_TEST_ONLY_KEY"] == "from-file"

    def test_nearer_file_wins_over_farther(self, tmp_path: Path, monkeypatch):
        monkeypatch.delenv("P2S_TEST_ONLY_KEY", raising=False)
        (tmp_path / ".env").write_text("P2S_TEST_ONLY_KEY=far", encoding="utf-8")
        near = tmp_path / "app"
        near.mkdir()
        (near / ".env").write_text("P2S_TEST_ONLY_KEY=near", encoding="utf-8")
        applied = load_dotenv(near)
        assert applied.get("P2S_TEST_ONLY_KEY") == "near"

    def test_missing_file_is_noop(self, tmp_path: Path, monkeypatch):
        monkeypatch.delenv("P2S_TEST_ONLY_KEY", raising=False)
        assert load_dotenv(tmp_path) == {}


class TestLoginPageRendering:
    """登录页必须显示实际生效的账号名与口令来源，且不泄露口令本身。"""

    def _page(self) -> str:
        from p2s.console.ui import render_login

        return render_login("admin", "dotenv")

    def test_username_substituted(self):
        html = self._page()
        assert "__P2S_USER__" not in html
        assert "admin" in html

    def test_pw_hint_removed(self):
        """1.8.3：登录页不再显示"口令来自 .env / 启动日志随机"提示。

        这类提示适合开发态，但生产部署给用户的是一个干净的登录页，不要
        出现实现细节。保留 `password_hint` 形参只为向后兼容调用处。
        """
        html = self._page()
        assert "__P2S_PW_HINT__" not in html, "占位符必须被替换掉"
        # 老提示文案不应再出现
        for stale in ("启动日志", "P2S_CONSOLE_PASSWORD", "想固定口令", "当前账号"):
            assert stale not in html, f"登录页仍残留开发态提示：{stale!r}"

    def test_captcha_present(self):
        """1.8.3 登录页必须含验证码区域（问题占位 + 输入 + 刷新按钮）。"""
        html = self._page()
        for key in ('id="cap"', 'id="cap-q"', 'id="cap-refresh"', "/api/captcha/new"):
            assert key in html, f"登录页缺少验证码要素：{key}"

    def test_password_never_rendered(self):
        from p2s.console.ui import render_login

        # 即使传入含口令的 hint，也不能原样吐出口令
        html = render_login("admin", "Pinpoint@2026")
        assert "Pinpoint@2026" not in html

    def test_custom_username_substituted(self):
        from p2s.console.ui import render_login

        html = render_login("operator", "env")
        assert "__P2S_USER__" not in html
        assert "operator" in html

    def test_version_placeholder_replaced(self):
        html = self._page()
        assert "__P2S_VERSION__" not in html


class TestLoginPageAssets:
    """登录页是自包含的（不引 app.css），样式必须自带。"""

    def _html(self) -> str:
        from p2s.console.ui import LOGIN_HTML

        return LOGIN_HTML

    def test_spinner_style_defined(self):
        # 之前登录页用了 <span class="spinner"> 但 .spinner 定义在 app.css 里，
        # 登录页不加载 app.css —— 加载圈不转、看不出在加载。
        assert ".spinner{" in self._html()

    def test_spinner_has_animation(self):
        html = self._html()
        assert "@keyframes spin" in html

    def test_button_recovery_after_network_error(self):
        # catch 分支必须恢复按钮，否则一次网络抖动后按钮永久禁用、无法重试
        html = self._html()
        assert "finally" in html
        assert "btn.disabled=false" in html

    def test_error_region_is_announced(self):
        html = self._html()
        assert 'aria-live="polite"' in html
        assert 'role="alert"' in html

    def test_decorative_ring_is_anchored(self):
        # .panel::after 之前没有 left/right 锚定，窄屏下溢出 80~100px
        html = self._html()
        assert ".panel::after{" in html
        assert "right:-80px" in html
