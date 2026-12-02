"""视觉规范门禁：把"设计系统的一致性"变成可自动检查的规则。

为什么需要这道：
  字号层级是**看不出来**的东西 —— 12 档挤在 10~13.5px 时，
  单元测试、ruff、node --check、HTML 配平全都通过，肉眼只觉得"有点挤"，
  但说不清哪里不对。上一轮实测就发现全站 12 档字号、其中 7 档相邻只差 0.5px，
  令牌注释写着"5 档"，实现层早已漂移。

  这道门禁用 CDP 量**计算样式**，把下面这些变成硬约束：
    ① 字号档数 ≤ 9，相邻档差 ≥ 1px（角标等例外单独放行）
    ② 同页 KPI 卡的数值字号必须一致（不能 32px 和 20px 混排）
    ③ 同一 form row 内控件的垂直中心必须对齐
    ④ CSS 里不得出现"同规则内重复属性"或"括号不配平的声明"
    ⑤ 表头不得用 text-transform:uppercase（对中文无效，只让英文变 shouting）
    ⑥ 页面文字对比度 ≥ 4.5:1（WCAG AA）
    ⑦ 页面不得残留 markdown 粗体标记（**）—— 规则库文案是按 markdown 写的，
       页面按纯文本渲染会把星号原样显示出来，看着像渲染失败
"""

from __future__ import annotations

import json
import re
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

PORT = 9348
BASE = "http://127.0.0.1:18080"
CSS_PATH = Path(__file__).resolve().parent.parent / "src/p2s/console/templates/app.css"

#: 允许出现"极小字号"的选择器（角标这类叠在图标上的浮标）
EXEMPT_FONT_SEL = ("badge", "cnt")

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

#: 收集页面上所有字号（带选择器路径，便于判断是否属于例外）
FONT_PROBE = r"""
(() => {
  const cs = el => getComputedStyle(el);
  const out = {};
  const push = (sel, size) => { (out[sel] = out[sel] || []).push(size); };
  document.querySelectorAll('body *').forEach(el => {
    if (!el.innerText || el.children.length) return;
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) return;
    const cls = (el.className || '').toString().split(' ').filter(Boolean);
    const tag = el.tagName.toLowerCase() + (cls.length ? '.' + cls.join('.') : '');
    push(tag, cs(el).fontSize);
  });
  return JSON.stringify(out);
})()
"""

#: 页面上是否残留 markdown 粗体标记
#: 规则库 / 整改建议的文案是按 markdown 写的（**不等于修复** 这类强调），
#: 页面按纯文本渲染就会把星号原样显示出来 —— 界面上出现 "**" 很像渲染失败。
MD_PROBE = r"""
(() => {
  const root = document.querySelector('#content');
  const out = [];
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = walk.nextNode())) {
    const t = n.nodeValue || '';
    // 只认成对的 **：单个 * 可能是用户数据里的乘号或通配符
    // （例如 User-Agent 模式 "php2shell-scan/*"），不是 markdown 残留。
    if (/\*\*[^*\n]{1,200}\*\*/.test(t)) {
      out.push({
        text: t.trim().slice(0, 80),
        parent: (n.parentElement.tagName + '.' +
          (n.parentElement.className || '').toString().split(' ')[0]).slice(0, 40),
      });
    }
  }
  return JSON.stringify(out);
})()
"""

#: KPI 数值字号
#: 有些卡片的 .v 装的是**文字**而不是数字（如「总体风险 CRITICAL」、
#: 「覆盖漏洞 2026-109618」），这类卡片用小一号字排版是合理的，
#: 不该和纯数字卡片放在一起比。靠 class 区分：文字型加 .kpi-text。
KPI_PROBE = r"""
(() => {
  const out = [];
  document.querySelectorAll('.kpi').forEach(k => {
    const v = k.querySelector('.v');
    if (!v) return;
    out.push({
      size: getComputedStyle(v).fontSize,
      cls: k.className,
      isText: k.classList.contains('kpi-text'),
    });
  });
  return JSON.stringify(out);
})()
"""

#: 同一 form row 内控件的垂直中心
#: 只取**真正的表单控件**（input / select / textarea / button / 复选框）——
#: 纯文本 span、说明文字与输入框不在同一基线上，拿来比会误报。
ROW_PROBE = r"""
(() => {
  const out = [];
  document.querySelectorAll('.row').forEach((row, i) => {
    const ctrls = [...row.children].filter(k => {
      const r = k.getBoundingClientRect();
      if (!r.width || !r.height) return false;
      if (k.matches('input,select,textarea,button')) return true;
      return !!k.querySelector('input,select,textarea');
    });
    if (ctrls.length < 2) return;
    const centers = ctrls.map(k => {
      const inp = k.querySelector('input,select,textarea') || k;
      const r = inp.getBoundingClientRect();
      return { tag: inp.tagName, c: Math.round((r.top + r.bottom) / 2) };
    });
    const vals = centers.map(x => x.c);
    out.push({ row: i, spread: Math.max(...vals) - Math.min(...vals), centers });
  });
  return JSON.stringify(out);
})()
"""

#: 文字对比度抽查
CONTRAST_PROBE = r"""
(() => {
  const cs = el => getComputedStyle(el);
  const lum = c => {
    const m = c.match(/[0-9.]+/g);
    if (!m || m.length < 3) return null;
    const [r, g, b] = m.slice(0, 3).map(Number).map(v => {
      v /= 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const ratio = (a, b) => {
    const l1 = lum(a), l2 = lum(b);
    if (l1 === null || l2 === null) return null;
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  };
  const bgOf = el => {
    let n = el, bg = 'rgba(0, 0, 0, 0)';
    while (n && bg === 'rgba(0, 0, 0, 0)') { bg = cs(n).backgroundColor; n = n.parentElement; }
    return bg;
  };
  const out = [];
  ['.muted', '.hint', '.sub', '.kpi .k', '.kpi .d', '.nav a', '.card-h h3', 'th', 'td'].forEach(sel => {
    const el = document.querySelector(sel);
    if (!el) return;
    const bg = bgOf(el);
    const r = ratio(cs(el).color, bg);
    if (r) out.push({ sel, ratio: Math.round(r * 100) / 100, size: cs(el).fontSize });
  });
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


def check_css_source(fails: list[str]) -> None:
    """静态检查：CSS 源码层的规则 ④⑤。"""
    text = CSS_PATH.read_text(encoding="utf-8")

    # ④ 同规则内重复属性 / 括号不配平
    for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", text):
        sel, body = m.group(1).strip(), m.group(2)
        if not body.strip() or sel.startswith("@"):
            continue
        decls = [d.strip() for d in body.split(";") if d.strip()]
        seen: dict[str, int] = {}
        for d in decls:
            prop = d.split(":")[0].strip()
            if prop:
                seen[prop] = seen.get(prop, 0) + 1
        dup = {k: v for k, v in seen.items() if v > 1}
        if dup:
            line = text[: m.start()].count("\n") + 1
            fails.append(f"CSS L{line} 规则「{sel[:40]}」内属性重复：{list(dup)}")
        for d in decls:
            if ":" not in d:
                continue
            val = d.split(":", 1)[1]
            if val.count("(") != val.count(")"):
                line = text[: m.start()].count("\n") + 1
                fails.append(f"CSS L{line} 声明括号不配平：{d[:60]}")

    # ⑤ 表头不得 uppercase（对中文无效）
    for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", text):
        sel, body = m.group(1).strip(), m.group(2)
        if "text-transform:uppercase" in body and sel.strip() in (
            "th",
            ".sect-t",
            ".side-stat-t",
            ".nav-group",
        ):
            fails.append(f"CSS 规则「{sel.strip()}」用了 text-transform:uppercase —— 对中文无效")


def main() -> int:
    fails: list[str] = []
    check_css_source(fails)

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
            "--user-data-dir=" + _udd("visual"),
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        c = CDP(ws_url())
        c.send("Page.enable")
        c.send("Runtime.enable")
        c.send("Page.navigate", url=BASE + "/login")
        time.sleep(1.6)
        c.ev(
            """(async()=>{await fetch('/api/login',{method:'POST',
          headers:{'Content-Type':'application/json'},
          body:JSON.stringify({__CRED__})});location.href='/'})()""".replace("{__CRED__}", credentials_json())
        )
        time.sleep(3.5)

        all_sizes: dict[str, set[str]] = {}
        for tab in PAGES:
            c.ev(f"void go({tab!r});'ok'")
            time.sleep(0.8)
            for sel, sizes in json.loads(c.ev(FONT_PROBE)).items():
                bucket = all_sizes.setdefault(sel, set())
                bucket.update(sizes)

            # ② KPI 数值字号必须一致
            # 例外：.kpi.primary（主指标，独占一行、用更大字号做强调）与
            # .kpi.hero（中性强调卡）**刻意**与普通卡不同 —— 这正是
            # 「用空间做强调而不是混排字号」的设计。
            # .kpi-text 装的是文字（如 CVE 编号）而非数字，单独排版，不参与比较。
            kpis = json.loads(c.ev(KPI_PROBE))
            plain = [
                k
                for k in kpis
                if "primary" not in k["cls"] and "hero" not in k["cls"] and not k.get("isText")
            ]
            if len(plain) > 1:
                sizes = {k["size"] for k in plain}
                if len(sizes) > 1:
                    fails.append(f"{tab}: 同页普通 KPI 数值字号不一致 {sorted(sizes)}")

            # ③ form row 控件垂直对齐
            # 只比较**真正的输入控件**（input/select/textarea/按钮/复选框），
            # 纯文本 span 与说明文字不在同一基线上，不该拿来比。
            for r in json.loads(c.ev(ROW_PROBE)):
                if r["spread"] > 3:
                    fails.append(
                        f"{tab}: 第 {r['row']} 行控件垂直中心相差 {r['spread']}px（应 ≤3） —— {r['centers']}"
                    )

            # ⑥ 对比度
            for s in json.loads(c.ev(CONTRAST_PROBE)):
                if s["ratio"] < 4.5:
                    fails.append(f"{tab}: {s['sel']} 对比度 {s['ratio']}:1 < 4.5（WCAG AA）")

            # ⑦ 页面上不得残留 markdown 粗体标记
            for m in json.loads(c.ev(MD_PROBE)):
                fails.append(f"{tab}: 残留 markdown 粗体标记 ** —— {m['parent']} 「{m['text']}」")

        # ① 字号档数与相邻差
        merged: set[str] = set()
        for sizes in all_sizes.values():
            merged.update(sizes)
        # 排除例外选择器（角标）
        exempt: set[str] = set()
        for sel, sizes in all_sizes.items():
            if any(e in sel for e in EXEMPT_FONT_SEL):
                exempt.update(sizes)
        scale = sorted(
            (float(s.replace("px", "")) for s in (merged - exempt)),
        )
        print(f"字号档数（排除角标）：{len(scale)} -> {scale}")
        if len(scale) > 9:
            fails.append(f"字号档数 {len(scale)} > 9（层级会糊）")
        for a, b in zip(scale, scale[1:], strict=False):
            if b - a < 1:
                fails.append(f"字号相邻差 {a} → {b} = {round(b - a, 2)}px < 1px（分辨不出）")

    finally:
        proc.terminate()

    print()
    if fails:
        print(f"[FAIL] {len(fails)} 项视觉规范问题：")
        for f in fails[:40]:
            print("   -", f)
        return 1
    print("[OK] 视觉规范检查全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
