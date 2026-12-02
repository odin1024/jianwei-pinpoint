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


def render_login(user: str = "admin", password_hint: str = "") -> str:
    """渲染登录页 —— 把**实际生效**的账号名与口令来源提示带进去。

    之前登录页写死 "admin" 与一句"请通过环境变量修改"，但用户真正遇到
    的是"登不上去"：口令是启动时随机生成的，只在启动日志里出现过一次。
    现在页面直接说明口令从哪来（.env / 环境变量 / 随机），用户不用去猜。

    `password_hint` 只描述**来源**，绝不回显口令本身。
    """
    hints = {
        "env": "口令来自环境变量 P2S_ADMIN_PASSWORD / P2S_CONSOLE_PASSWORD",
        "dotenv": "口令来自项目根的 .env（P2S_CONSOLE_PASSWORD）",
        "random": "本次启动随机生成，查看启动日志 [p2s] 口令 一行",
    }
    html = LOGIN_HTML.replace("__P2S_USER__", user or "admin")
    html = html.replace("__P2S_PW_HINT__", hints.get(password_hint, hints["random"]))
    return html
