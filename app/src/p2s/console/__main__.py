"""让 `python -m p2s.console` 能直接起控制台（`make console` 依赖它）。"""

from __future__ import annotations

import sys


def main() -> int:
    try:
        import uvicorn

        from .app import app
    except ImportError as exc:  # pragma: no cover - 缺依赖时给可执行的提示
        print(f'缺少控制台依赖，请安装：pip install -e ".[console]"（{exc}）', file=sys.stderr)
        return 2
    # proxy_headers=False：见 cli.py 的同名字段的说明。
    # uvicorn 默认信任回环发来的 X-Forwarded-For 并改写 request.client.host，
    # 而控制台默认只绑回环 → 攻击者换 XFF 就能绕过登录限流（实测已复现）。
    uvicorn.run(app, host="127.0.0.1", port=18080, log_level="info", proxy_headers=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
