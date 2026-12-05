"""截图工具：用 Chrome CDP 打开控制台并截取指定页面。"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import websocket

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _console_auth import credentials_json  # noqa: E402
from _toolpath import chrome as _chrome  # noqa: E402
from _toolpath import user_data_dir as _udd

PORT = 9340
BASE = "http://127.0.0.1:18080"
CHROME = None  # 运行时由 _chrome() 定位（环境变量 P2S_CHROME 可覆盖）


def launch() -> subprocess.Popen:
    return subprocess.Popen(
        [
            _chrome(),
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--force-device-scale-factor=1",
            "--window-size=1600,1000",
            "--no-first-run",
            "--no-default-browser-check",
            f"--remote-debugging-port={PORT}",
            "--user-data-dir=" + _udd("shot"),
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def ws_url() -> str:
    for _ in range(40):
        try:
            data = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json/list", timeout=2))
            pages = [t for t in data if t.get("type") == "page"]
            if pages:
                return pages[0]["webSocketDebuggerUrl"]
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("找不到调试目标")


class CDP:
    def __init__(self, url: str) -> None:
        self.ws = websocket.create_connection(url, timeout=30, suppress_origin=True)
        self.i = 0
        self.send("Page.enable")
        self.send("Runtime.enable")

    def send(self, method: str, **params):
        self.i += 1
        self.ws.send(json.dumps({"id": self.i, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.i:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})

    def eval(self, expr):
        r = self.send("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        # 必须检查 exceptionDetails：JS 抛异常时 result.value 是 None，
        # 调用方随后 json.loads(None) 会崩，报错信息与真实原因无关。
        # （多个门禁脚本都踩过这个坑 —— 只有 check_responsive 检查了。）
        details = r.get("exceptionDetails")
        if details:
            exc = details.get("exception") or {}
            desc = exc.get("description") or details.get("text") or "未知 JS 异常"
            raise RuntimeError(f"JS 执行异常：{desc[:300]}")
        return r.get("result", {}).get("value")

    def press_key(self, key: str = "Tab", shift: bool = False) -> None:
        """派发**真实**按键事件（CDP Input.dispatchKeyEvent）。

        为什么不能用合成 KeyboardEvent
        ------------------------------
        浏览器只对**可信（trusted）事件**执行默认动作。合成的
        `new KeyboardEvent('keydown', {key:'Tab'})` **不会移动焦点** ——
        所以任何"按 Tab 看焦点是否逃出弹窗"的探针，用合成事件都恒为"没逃出"，
        哪怕焦点陷阱被整个删掉也测不出来（实测踩过：M3 曾是假门禁）。

        `Input.dispatchKeyEvent` 走的是浏览器输入管线，等价于真实按键。
        """
        code = 9 if key == "Tab" else 0
        vk = 9 if key == "Tab" else 0
        modifiers = 8 if shift else 0  # 8 = Shift
        for typ in ("keyDown", "keyUp"):
            self.send(
                "Input.dispatchKeyEvent",
                type=typ,
                key=key,
                code=key,
                windowsVirtualKeyCode=vk,
                nativeVirtualKeyCode=code,
                modifiers=modifiers,
                text="\t" if (key == "Tab" and typ == "keyDown" and not shift) else "",
            )

    def wait_for(self, expr: str, timeout: float = 20.0, interval: float = 0.4) -> bool:
        """等某个 JS 条件成立，返回是否等到。

        为什么门禁要用它而不是 sleep
        --------------------------
        固定 sleep 隐含假设"页面在 N 秒内渲染完"。开发机够快，CI runner 慢，
        门禁于是**偶发**失败 —— 而且是那种"重跑一次就过"的失败，最难定位。

        实测踩过：CI 上「布局与弹窗」失败，而诊断里重跑同样的脚本却是
        "[OK] 布局 + 对比度检查通过" —— 典型的时序竞态。

        等条件成立才是稳定做法：条件不成立就一直等到超时。
        """
        import time as _t

        deadline = _t.monotonic() + timeout
        while _t.monotonic() < deadline:
            try:
                if self.eval(expr):
                    return True
            except Exception:
                pass
            _t.sleep(interval)
        return False

    def shot(self, path: str, full: bool = False) -> None:
        r = self.send("Page.captureScreenshot", format="png", captureBeyondViewport=full)
        with open(path, "wb") as f:
            f.write(base64.b64decode(r["data"]))


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "overview.png"
    tab = sys.argv[2] if len(sys.argv) > 2 else "overview"
    theme = sys.argv[3] if len(sys.argv) > 3 else "light"
    proc = launch()
    try:
        c = CDP(ws_url())
        c.send("Page.navigate", url=BASE + "/login")
        time.sleep(2.5)
        c.eval(
            """(async()=>{await fetch('/api/login',{method:'POST',
          headers:{'Content-Type':'application/json'},
          body:JSON.stringify({__CRED__})});location.href='/'})()""".replace("{__CRED__}", credentials_json())
        )
        time.sleep(3.5)
        if theme == "dark":
            c.eval("document.documentElement.dataset.theme='dark';'ok'")
        c.eval(f"void go('{tab}');'ok'")
        time.sleep(2.5)
        c.shot(out)
        print(f"saved {out}")
        return 0
    finally:
        proc.terminate()


if __name__ == "__main__":
    raise SystemExit(main())
