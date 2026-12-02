"""响应式与可达性门禁：多视口 × 全页面 × 登录页。

为什么需要这一道：
  现有四个门禁（check_page_html / check_page_js / check_page_layout / audit_pages）
  **全都通过**的情况下，仍然存在这些真实缺陷：

    · 登录页在 320–414px 横向溢出（装饰伪元素没锚定）—— 4 个门禁从不访问 /login
    · 报告中心的分段筛选器在 360px 下最后一个按钮**永久不可点**
      （.seg 同时 overflow:hidden + nowrap + flex:0 0 auto，父容器也滚不动）
    · 弹窗在矮视口（360×640）底部按钮溢出视口，用户既不能保存也不能取消
    · 弹窗/抽屉没有焦点陷阱，Tab 会跑到背景页面上
    · 任务删除没有二次确认

  根因有两个，都不是"样式写错"：
    ① 现有门禁只量 ``documentElement.scrollWidth - clientWidth``，
       而 ``overflow:hidden`` 的元素把溢出**藏在自身内部**，该指标结构上发现不了；
    ② 只在 1600px 一个宽度下测。

  所以这里加两类探针：
    · 多视口（320 / 360 / 414 / 768 / 1200 / 1440）
    · **遍历所有 overflow:hidden 元素**，断言 scrollWidth <= clientWidth
      （直接抓 .seg 那种"内部裁切"）
"""

from __future__ import annotations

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
from _toolpath import user_data_dir as _udd  # noqa: E402

PORT = 9347
BASE = "http://127.0.0.1:18080"

#: 需要检查的页面（与 dashboard.html 的 PAGES 一致）
PAGES = [
    "overview",
    "discover",
    "tasks",
    "assets",
    "php",
    "logs",
    "agents",
    "host",
    "harden",
    "rules",
    "ioc",
    "schedule",
    "audit",
    "remediation",
    "reports",
    "about",
]

#: 视口矩阵（宽度, 高度, 名字）
VIEWPORTS = [
    (320, 700, "320-phone"),
    (360, 740, "360-phone"),
    (414, 896, "414-phone"),
    (768, 1024, "768-tablet"),
    (1200, 900, "1200-small"),
    (1440, 900, "1440-desktop"),
]

#: 页面级探针：横向溢出 + 内部裁切 + 可点击元素是否越界
PAGE_PROBE = r"""
(() => {
  const iw = window.innerWidth;
  const de = document.documentElement;
  const over = [];
  const clipped = [];
  // 关闭状态的抽屉/弹层是**故意**停在视口外的（transform 移出），
  // 不算横向溢出 —— 只在它"处于打开态"时才检查。
  const drawerOpen = !!document.querySelector('.drawer.on');
  const popOpen = !!document.querySelector('.pop:not(.hide)');
  // 关闭状态的抽屉/弹层是**故意**停在视口外的（transform 移出），
  // 不算横向溢出 —— 只在它"处于打开态"时才检查。
  // 注意：抽屉是固定定位的兄弟节点，不能用 closest() 找祖先，
  // 要用「它自己是不是那个抽屉」。
  const inClosedDrawer = el => {
    if (drawerOpen) return false;
    if (el.classList && el.classList.contains('drawer')) return true;
    const p = el.parentElement;
    return !!(p && p.classList && p.classList.contains('drawer'));
  };
  document.querySelectorAll('*').forEach(el => {
    const b = el.getBoundingClientRect();
    if (b.width > 0 && b.right > iw + 1) {
      if (inClosedDrawer(el)) return;
      if (popOpen === false && el.closest && el.closest('.pop')) return;
      over.push((el.tagName + '.' + (el.className || '').toString().split(' ')[0]).slice(0, 44));
    }
    // 内部裁切：overflow:hidden 的元素里还有横向溢出的内容。
    // 只有「不可滚动」才算缺陷 —— overflow-x:auto/scroll 的容器能滑到，
    // 内容仍然可达；hidden 才是真的把内容裁没了（.seg 就是这种）。
    const cs = getComputedStyle(el);
    const scrollable = cs.overflowX === 'auto' || cs.overflowX === 'scroll';
    if (!scrollable &&
        (cs.overflowX === 'hidden' || cs.overflow === 'hidden') &&
        el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0) {
      // 只报可交互元素（按钮/分段控件/输入），纯装饰裁切不算问题
      const interactive = el.matches('button,input,select,textarea,a,[role="button"]') ||
                          el.querySelector('button,input,[role="button"]');
      if (interactive) {
        clipped.push((el.tagName + '.' + (el.className || '').toString().split(' ')[0]).slice(0, 44) +
                     ' scrollW=' + el.scrollWidth + ' clientW=' + el.clientWidth);
      }
    }
  });
  return JSON.stringify({
    iw: iw,
    sw: de.scrollWidth,
    hOverflow: de.scrollWidth > iw + 1,
    over: [...new Set(over)].slice(0, 4),
    overCount: over.length,
    clipped: [...new Set(clipped)].slice(0, 4),
    clippedCount: clipped.length
  });
})()
"""

#: 登录页探针（不登录也能测）
LOGIN_PROBE = r"""
(() => {
  const iw = window.innerWidth;
  const de = document.documentElement;
  const over = [];
  document.querySelectorAll('*').forEach(el => {
    const b = el.getBoundingClientRect();
    if (b.width > 0 && b.right > iw + 1) {
      over.push((el.tagName + '.' + (el.className || '').toString().split(' ')[0]).slice(0, 44));
    }
  });
  const h1 = document.querySelector('.hero h1');
  const brand = document.querySelector('.brand');
  let clipped = false;
  if (h1 && brand) {
    clipped = Math.round(h1.getBoundingClientRect().bottom) >
              Math.round(brand.getBoundingClientRect().bottom);
  }
  // spinner 只在提交时才出现（.spinner 元素是动态插入的），
  // 所以这里查**样式表里有没有这条规则**，而不是查元素存不存在。
  let spinnerRule = false;
  for (const s of document.styleSheets) {
    try {
      for (const r of s.cssRules) {
        if (r.selectorText && /\.spinner/.test(r.selectorText) &&
            r.style && r.style.animation) { spinnerRule = true; }
      }
    } catch (e) {}
  }
  return JSON.stringify({
    iw: iw,
    sw: de.scrollWidth,
    hOverflow: de.scrollWidth > iw + 1,
    over: [...new Set(over)].slice(0, 4),
    overCount: over.length,
    h1Clipped: clipped,
    spinner: spinnerRule
  });
})()
"""

#: 弹窗探针：底部按钮是否在视口内
MODAL_PROBE = r"""
(() => {
  const m = document.querySelector('.modal.on');
  if (!m) return JSON.stringify({found: false});
  const btns = [...m.querySelectorAll('.mfoot button, [data-r="1"], #sd-ok')];
  const out = {found: true, unreachable: []};
  btns.forEach(b => {
    const r = b.getBoundingClientRect();
    if (r.top < 0 || r.bottom > window.innerHeight + 1) {
      out.unreachable.push((b.textContent || b.id || '?').trim() +
                          ' top=' + Math.round(r.top) + ' bottom=' + Math.round(r.bottom));
    }
  });
  const body = m.querySelector('.mbody');
  out.bodyLen = body ? body.textContent.trim().length : -1;
  out.vh = window.innerHeight;
  return JSON.stringify(out);
})()
"""


class CDP:
    def __init__(self, url: str) -> None:
        self.ws = websocket.create_connection(url, timeout=30, suppress_origin=True)
        self.i = 0

    def send(self, method: str, **params):
        self.i += 1
        self.ws.send(json.dumps({"id": self.i, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.i:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})

    def ev(self, expr):
        r = self.send("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        res = r.get("result", {})
        if res.get("subtype") == "error":
            raise RuntimeError(res.get("description", "eval error"))
        return res.get("value")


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


def main() -> int:
    fails: list[str] = []
    proc = subprocess.Popen(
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
            "--user-data-dir=" + _udd("layout"),
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        c = CDP(ws_url())
        c.send("Page.enable")
        c.send("Runtime.enable")

        # ---------- 登录页（不登录） ----------
        print("=== 登录页 ===")
        for w, h, name in VIEWPORTS:
            c.send(
                "Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=(w < 700)
            )
            c.send("Page.navigate", url=BASE + "/login")
            time.sleep(1.4)
            d = json.loads(c.ev(LOGIN_PROBE))
            if d["hOverflow"]:
                fails.append(f"登录页 {name}: 横向溢出 scrollW={d['sw']} > {d['iw']}（{d['over']}）")
            if d.get("h1Clipped"):
                fails.append(f"登录页 {name}: 标题被裁切")
            if w >= 320 and not d.get("spinner"):
                fails.append(f"登录页 {name}: .spinner 无动画样式（加载圈不转）")
            print(
                f"  {name}: overflow={d['hOverflow']} 越界={d['overCount']} "
                f"标题裁切={d.get('h1Clipped')} spinner={d.get('spinner')}"
            )

        # ---------- 登录 ----------
        c.send(
            "Emulation.setDeviceMetricsOverride", width=1440, height=900, deviceScaleFactor=1, mobile=False
        )
        c.send("Page.navigate", url=BASE + "/login")
        time.sleep(1.5)
        c.ev(
            """(async()=>{await fetch('/api/login',{method:'POST',
          headers:{'Content-Type':'application/json'},
          body:JSON.stringify({__CRED__})});location.href='/'})()""".replace("{__CRED__}", credentials_json())
        )
        time.sleep(3.5)

        # ---------- 各页面 × 各视口 ----------
        print("\n=== 页面 × 视口 ===")
        for w, h, name in VIEWPORTS:
            c.send(
                "Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=(w < 700)
            )
            for tab in PAGES:
                c.ev(f"void go({tab!r});'ok'")
                time.sleep(0.8)
                try:
                    d = json.loads(c.ev(PAGE_PROBE))
                except Exception as exc:
                    fails.append(f"{tab}@{name}: 探针异常 {exc}")
                    continue
                if d["hOverflow"]:
                    fails.append(f"{tab}@{name}: 横向溢出 scrollW={d['sw']} > {d['iw']}（{d['over']}）")
                if d["clippedCount"]:
                    fails.append(f"{tab}@{name}: 内部裁切导致内容不可达 —— {d['clipped']}")
            print(f"  {name}: 16 页检查完毕")

        # ---------- 弹窗在矮视口 ----------
        print("\n=== 弹窗可达性（矮视口）===")
        for w, h in [(360, 640), (360, 740)]:
            c.send("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=True)
            c.ev("void go('schedule')")
            time.sleep(1.4)
            c.ev("(()=>{const b=document.querySelector('#sc-add'); if(b)b.click(); return !!b})()")
            time.sleep(1.0)
            d = json.loads(c.ev(MODAL_PROBE))
            if not d.get("found"):
                fails.append(f"弹窗@{w}x{h}: 未打开")
            else:
                if d["unreachable"]:
                    fails.append(f"弹窗@{w}x{h}: 底部按钮在视口外 —— {d['unreachable']}")
                if d.get("bodyLen", 0) <= 0:
                    fails.append(f"弹窗@{w}x{h}: 正文为空")
            print(f"  {w}x{h}: found={d.get('found')} 不可达按钮={d.get('unreachable')}")
            c.ev("(()=>{const b=document.querySelector('#sd-cancel'); if(b)b.click(); return true})()")
            time.sleep(0.4)

    finally:
        proc.terminate()

    print()
    if fails:
        print(f"[FAIL] {len(fails)} 项问题：")
        for f in fails[:40]:
            print("   -", f)
        return 1
    print("[OK] 响应式与可达性检查全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
