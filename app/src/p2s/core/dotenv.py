"""读取项目本地的 ``.env`` 配置文件（口令等固定配置用它持久化）。

为什么需要：
  控制台的登录口令此前只能通过环境变量传入。环境变量的两个痛点：
    · 每次重启都要重新 export，Windows 上还得开"系统属性 → 环境变量"；
    · 容易忘记设，于是控制台每次启动随机生成一个口令，用户根本不知道
      当前该用哪个（本次会话的"登不上去"就是这个原因）。

  加一个项目根的 ``.env`` 文件后，口令可以固定下来、跨重启生效，
  而且**不进版本库**（``.env`` 已在 .gitignore 里）。

优先级：**真实环境变量 > .env 文件**。
  这样 CI / Docker 仍可以用环境变量覆盖本地配置，不需要改文件。

格式（与常见的 dotenv 兼容的子集）：
    # 注释
    P2S_CONSOLE_PASSWORD=你的口令
    P2S_ADMIN_USER=admin
    P2S_SIGNING_KEY=xxx

支持：``KEY=VALUE``、``export KEY=VALUE``、``#`` 注释行、空行、
      单/双引号包裹的值（引号内 ``#`` 不当注释）、行尾 ``\\`` 续行。
"""

from __future__ import annotations

import os
from pathlib import Path


def _parse_env_text(text: str) -> dict[str, str]:
    """解析 dotenv 文本。"""
    out: dict[str, str] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if not key:
            continue
        val = val.strip()
        # 行尾续行符：把下一行接上来
        while val.endswith("\\") and i < len(lines):
            val = val[:-1].rstrip() + "\n" + lines[i].strip()
            i += 1
        # 引号包裹：整段原样保留（内部的 # 不是注释）
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        else:
            # 无引号时去掉行尾注释
            hash_pos = val.find(" #")
            if hash_pos >= 0:
                val = val[:hash_pos].rstrip()
        out[key] = val
    return out


def find_env_files(start: Path | None = None) -> list[Path]:
    """从当前目录向上找 ``.env``（最多 3 层），返回存在的文件。"""
    here = (start or Path.cwd()).resolve()
    found: list[Path] = []
    for _ in range(3):
        p = here / ".env"
        if p.is_file():
            found.append(p)
        if here.parent == here:
            break
        here = here.parent
    return found


def load_dotenv(start: Path | None = None, *, override: bool = False) -> dict[str, str]:
    """加载 ``.env`` 到 ``os.environ``。

    ``override=False``（默认）：**真实环境变量优先**，.env 只补齐缺失的键。
    返回本次实际生效的键值对（便于启动日志提示）。
    """
    applied: dict[str, str] = {}
    for path in find_env_files(start):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for k, v in _parse_env_text(text).items():
            if not k or k in applied:
                continue
            if not override and os.environ.get(k):
                continue  # 真实环境变量优先
            os.environ[k] = v
            applied[k] = v
    return applied
