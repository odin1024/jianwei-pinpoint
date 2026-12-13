"""p2s 控制台前端（单文件，零外部依赖，内网离线可用）。

界面取向：**企业级工具**，不是营销页。
  - 无 emoji，统一使用单色线性 SVG 图标
  - 单一强调色 + 语义状态色（其余一律中性）
  - 扁平化：1px 描边分层，不用渐变、不用装饰性阴影
  - 紧凑的行距与信息密度，等宽数字
  - 所有交互走真实后端 API，无任何模拟数据
"""

from __future__ import annotations

import pathlib

from .. import __version__
from ..core.brand import APP_TAGLINE
from .ui_css import STYLESHEET
from .ui_pages import PAGES

_TDIR = pathlib.Path(__file__).with_name("templates")


def _load_template(name: str) -> str:
    """从 templates/ 读模板：模板是 HTML 文件，不再是 Python 字符串。"""
    p = _TDIR / name
    if not p.exists():  # 兜底：打包漏了资源时给出明确错误
        raise RuntimeError(f"模板缺失：{p}")
    return p.read_text(encoding="utf-8")


DASHBOARD_HTML = _load_template("dashboard.html")
LOGIN_HTML = _load_template("login.html")


# 占位符替换（每个请求都很便宜：字符串 replace，缓存由 lru 之外的调用方负责）
DASHBOARD_HTML = DASHBOARD_HTML.replace("/*__P2S_CSS__*/", STYLESHEET)
DASHBOARD_HTML = DASHBOARD_HTML.replace("/*__P2S_PAGES__*/", PAGES)
# 侧栏底部要显示版本号 —— dashboard.html 也有这个占位符，别忘了替换
DASHBOARD_HTML = DASHBOARD_HTML.replace("__P2S_VERSION__", __version__)
LOGIN_HTML = LOGIN_HTML.replace("__P2S_VERSION__", __version__)
# 副标题统一取 core.brand.APP_TAGLINE（单一来源）：
# 之前控制台写「PHP2Shell暴露面评估系统」、报告写「PHP 暴露面评估」，
# 两处不一致，客户拿到的报告像另一个产品。
DASHBOARD_HTML = DASHBOARD_HTML.replace("__P2S_TAGLINE__", APP_TAGLINE)
LOGIN_HTML = LOGIN_HTML.replace("__P2S_TAGLINE__", APP_TAGLINE)


def render_login(user: str = "admin", password_hint: str = "") -> str:
    """渲染登录页。

    `password_hint` 曾经用来在页面底部显示"口令来源"（.env / 环境变量 /
    启动日志随机生成）。在 1.8.3 中为简化登录页视觉、并引入验证码，移除了
    这段提示；保留该参数只为向后兼容调用处（忽略值）。
    """
    del password_hint  # 现在不再使用
    return LOGIN_HTML.replace("__P2S_USER__", user or "admin")
