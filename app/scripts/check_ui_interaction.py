"""交互与可达性门禁：把"人能操作的路径"逐条走一遍。

为什么单独一道：
  响应式门禁（check_responsive.py）管的是"能不能看"，这一道管的是"能不能用"。
  两者查的缺陷不同，都不可省略：

    H1 登录页横向溢出（装饰伪元素没锚定，窄屏页面能左右拖）
    H2 报告中心筛选器 .seg 最后一个按钮被裁掉 → 永久不可点
    H3 计划任务删除确认弹窗正文为空 / 按钮不是危险色
    M1 页面轮询定时器泄漏（进出 N 次就有 N 个定时器活着）
    M2 任务删除没有二次确认（连点三下就是三条 DELETE）
    M3 弹窗没有焦点陷阱（Tab 会跑到背景页面上）
    M4 抽屉不是无障碍对话框（打开后焦点留在背景，关闭不还原）
    M5 键盘不可达（证据行 / 设备卡片只能鼠标点）
    + 弹窗在矮视口（360×640）底部按钮够不着

  这些缺陷现有四个门禁一个都抓不到：它们不访问 /login、只测 1600px 单宽度、
  不派发真实键盘事件、不查 role/aria-*、不统计定时器、不看弹窗正文文案。
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _console_auth import credentials_json  # noqa: E402
from screenshot import CDP, launch, ws_url  # noqa: E402
from ui_gate_seed import (  # noqa: E402
    cleanup_assets,
    cleanup_job,
    seed_assets,
    seed_devices,
    seed_job,
    wait_for_discover,
)

BASE = "http://127.0.0.1:18080"
results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}  {detail}")


proc = launch()
#: 门禁自备的资产（finally 里要清理，所以先初始化）
created: list[str] = []
#: 门禁自备的任务 id
seeded_job = ""
try:
    c = CDP(ws_url())

    # ---------- H1: 登录页横向溢出 ----------
    print("\n=== H1 登录页横向溢出 ===")
    for w, h in [(320, 700), (360, 740), (414, 896), (768, 1024)]:
        c.send("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=(w < 700))
        c.send("Page.navigate", url=BASE + "/login")
        time.sleep(1.6)
        r = c.eval(
            """(()=>{const de=document.documentElement;
              const over=[];
              document.querySelectorAll('*').forEach(el=>{
                const b=el.getBoundingClientRect();
                if(b.width>0&&b.right>window.innerWidth+1) over.push(el.tagName+'.'+el.className);
              });
              return JSON.stringify({sw:de.scrollWidth,iw:window.innerWidth,
                over:over.slice(0,3),n:over.length});})()"""
        )
        d = json.loads(r)
        check(
            f"登录页 {w}px 无横向溢出",
            d["sw"] <= d["iw"] + 1 and d["n"] == 0,
            f"scrollW={d['sw']} innerW={d['iw']} 越界元素={d['n']} {d['over']}",
        )

    # ---------- 登录 ----------
    c.send("Emulation.setDeviceMetricsOverride", width=1440, height=900, deviceScaleFactor=1, mobile=False)
    c.send("Page.navigate", url=BASE + "/login")
    time.sleep(1.8)
    c.eval(
        """(async()=>{await fetch('/api/login',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({__CRED__})});location.href='/'})()""".replace("{__CRED__}", credentials_json())
    )
    time.sleep(3.5)

    # ---------- H2: 报告中心筛选器可达 ----------
    print("\n=== H2 报告中心 .seg 可达 ===")
    for w in (360, 768):
        c.send(
            "Emulation.setDeviceMetricsOverride", width=w, height=740, deviceScaleFactor=1, mobile=(w < 700)
        )
        c.eval("void go('reports');'ok'")
        time.sleep(1.5)
        r = c.eval(
            """(()=>{const seg=document.querySelector('.seg');
              if(!seg) return JSON.stringify({err:'no-seg'});
              const btns=[...seg.querySelectorAll('button')];
              const last=btns[btns.length-1];
              const lr=last.getBoundingClientRect();
              // 滚到最右，看最后一个按钮能否进入视口
              seg.scrollLeft=seg.scrollWidth;
              const after=last.getBoundingClientRect();
              return JSON.stringify({
                n:btns.length, lastText:last.textContent.trim(),
                scrollable: seg.scrollWidth>seg.clientWidth,
                scrollLeftMax: seg.scrollWidth-seg.clientWidth,
                lastRightBefore:Math.round(lr.right),
                lastRightAfter:Math.round(after.right),
                reachable: after.right<=window.innerWidth+1 && after.left>=0
              });})()"""
        )
        d = json.loads(r)
        check(
            f"报告中心 {w}px 最后一个筛选按钮可达",
            bool(d.get("reachable")),
            f"按钮='{d.get('lastText')}' 可滚动={d.get('scrollable')} "
            f"滚动余量={d.get('scrollLeftMax')} 滚后right={d.get('lastRightAfter')}",
        )

    # ---------- H3: 计划任务删除确认弹窗 ----------
    print("\n=== H3 删除计划确认弹窗 ===")
    c.send("Emulation.setDeviceMetricsOverride", width=1440, height=900, deviceScaleFactor=1, mobile=False)
    # 门禁要**自己造前置条件**，不能依赖环境里恰好有计划任务：
    # 空数据目录下原来会直接 fail（no-row），看起来像功能坏了，其实是没数据。
    seeded = c.eval(
        """(async()=>{
          const cur=await (await fetch('/api/schedules')).json();
          if((cur.items||[]).length) return '';
          const r=await fetch('/api/schedules',{method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({name:'门禁用临时计划',cidr:'203.0.113.0/24',every_minutes:60})});
          if(!r.ok) return 'create-failed:'+r.status;
          const j=await r.json();
          return j.id||'';})()"""
    )
    c.eval("void go('schedule');'ok'")
    time.sleep(1.6)
    r = c.eval(
        """(async()=>{
          const rows=document.querySelectorAll('tr[data-id]');
          if(!rows.length) return JSON.stringify({err:'no-row'});
          const btn=rows[0].querySelector('[data-act="del"]');
          if(!btn) return JSON.stringify({err:'no-del-btn'});
          btn.click();
          await new Promise(r=>setTimeout(r,600));
          const m=document.querySelector('.modal.on');
          if(!m) return JSON.stringify({err:'no-modal'});
          const body=m.querySelector('.mbody');
          const ok=m.querySelector('[data-r="1"]');
          return JSON.stringify({
            bodyText:(body&&body.textContent||'').trim(),
            bodyLen:(body&&body.textContent||'').trim().length,
            okText:ok?ok.textContent.trim():null,
            okDanger: ok?ok.className.includes('danger'):false,
            ariaModal:m.getAttribute('aria-modal')
          });})()"""
    )
    d = json.loads(r)
    check(
        "H3 删除计划弹窗正文非空", d.get("bodyLen", 0) > 0, f"正文='{d.get('bodyText')}' 探针={d.get('err')}"
    )
    check(
        "H3 删除计划按钮为危险色",
        bool(d.get("okDanger")),
        f"按钮='{d.get('okText')}' class含danger={d.get('okDanger')}",
    )
    check("H3 弹窗有 aria-modal", d.get("ariaModal") == "true", f"aria-modal={d.get('ariaModal')}")
    c.eval("document.querySelector('.modal.on [data-r=\"0\"]')?.click();'ok'")
    time.sleep(0.5)
    # 清理：只删门禁自己造的那条，不动环境里已有的计划
    if seeded:
        c.eval(
            """(async()=>{try{await fetch('/api/schedules/__ID__',{method:'DELETE'})}catch(e){};return 'ok'})()""".replace(
                "__ID__", str(seeded)
            )
        )
        time.sleep(0.4)

    # ---------- M1: 定时器泄漏 ----------
    print("\n=== M1 定时器泄漏 ===")
    # 探针必须能**真的观测到泄漏**。
    #
    # 原来的实现是数 window 属性名：
    #     count = () => Object.keys(window).filter(k => /_p2s|Sched/i.test(k)).length
    # 但 setInterval 返回的是**数字句柄**，永远不会成为 window 属性；
    # 而 ops.js 只用一个变量 window._p2sSchedTimer（进出都是同一个属性名）。
    # 所以无论泄漏多少 interval，count() 恒定不变 —— 断言 `after <= base+1`
    # **永远成立**。删掉 ops.js 里的 clearInterval，这条门禁照样 PASS。
    #
    # 现在改为**包装 setInterval/clearInterval 统计存活句柄**：这是唯一
    # 能真正观测"有没有定时器没被清掉"的方式。
    c.eval(
        """(()=>{
          // 包一层：记录每个新建的 interval 句柄，clearInterval 时移除
          const live=new Set();
          const _si=window.setInterval, _ci=window.clearInterval;
          window.setInterval=function(f,d,...rest){ const id=_si.call(window,f,d,...rest); live.add(id); return id; };
          window.clearInterval=function(id){ live.delete(id); return _ci.call(window,id); };
          window.__p2sLiveTimers=live;
          window.__p2sOrigSI=_si; window.__p2sOrigCI=_ci;
          return 'ok';})()"""
    )
    r = c.eval(
        """(async()=>{
          const live=window.__p2sLiveTimers;
          const base=live.size;
          for(let i=0;i<4;i++){ await go('schedule'); await new Promise(r=>setTimeout(r,300));
                                   await go('overview'); await new Promise(r=>setTimeout(r,300)); }
          const after=live.size;
          // 恢复原生实现，避免影响后续用例
          window.setInterval=window.__p2sOrigSI; window.clearInterval=window.__p2sOrigCI;
          return JSON.stringify({base, after, leaked: after-base});})()"""
    )
    d = json.loads(r)
    # 关键：进 4 次计划任务页后，存活句柄**不应增长**
    check(
        "M1 进出计划任务页不再累积定时器",
        d["after"] <= d["base"],
        f"进页前存活={d['base']} 进页后={d['after']} 泄漏={d['leaked']}",
    )

    # ---------- M2: 任务删除有确认 ----------
    print("\n=== M2 任务删除确认 ===")
    # 需要任务列表里至少有一条，才能找到删除按钮。
    # 空数据目录下没有任务（err=no-btn）—— 门禁必须自备前置条件。
    seeded_job = seed_job()
    c.eval("void go('tasks');'ok'")
    # 等任务列表渲染出删除按钮，而不是等固定秒数
    c.wait_for("!!document.querySelector('[onclick*=\"deleteJob\"]')")
    time.sleep(0.5)
    r = c.eval(
        """(async()=>{
          const rows=document.querySelectorAll('#t-table tbody tr[data-id], tbody tr[data-id]');
          const btn=document.querySelector('[onclick*="deleteJob"]');
          if(!btn) return JSON.stringify({err:'no-btn'});
          btn.click();
          await new Promise(r=>setTimeout(r,600));
          const m=document.querySelector('.modal.on');
          const shown=!!m;
          if(m) m.querySelector('[data-r="0"]').click();
          return JSON.stringify({shown, bodyLen:m?m.querySelector('.mbody').textContent.trim().length:0});})()"""
    )
    d = json.loads(r)
    check("M2 删除任务前弹确认框", bool(d.get("shown")), f"弹窗={d.get('shown')}")

    # ---------- M3: 弹窗焦点陷阱 ----------
    print("\n=== M3 弹窗焦点陷阱 ===")
    # 必须用**真实按键**（CDP Input.dispatchKeyEvent），不能用合成 KeyboardEvent。
    #
    # 浏览器只对**可信（trusted）事件**执行默认动作。合成的
    # `new KeyboardEvent('keydown',{key:'Tab'})` **不会移动焦点**；
    # 而焦点陷阱只在 activeElement===first/last 时才 preventDefault+focus()。
    # 所以合成事件既不触发默认动作、也不满足 first/last 条件 → `escaped` 恒为 false，
    # **整个焦点陷阱删掉这条门禁也照样 PASS**（反向验证确认过是假门禁）。
    #
    # 测两个弹窗：askConfirm（6 处在用的统一确认框）与 scheduleDialog（计划任务）。
    # 后者原来**根本没有焦点陷阱**（只有 Esc），是这次审计发现的真实 a11y 缺陷。
    c.eval("void go('tasks');'ok'")
    c.wait_for("!!document.querySelector('[onclick*=\"deleteJob\"]')")
    time.sleep(0.5)
    # 触发 askConfirm（删除任务的二次确认）
    c.eval("(()=>{const b=document.querySelector('[onclick*=\"deleteJob\"]'); if(b)b.click(); return !!b})()")
    c.wait_for("!!document.querySelector('.modal.on')")
    time.sleep(0.4)

    def _probe_trap(presses: int, shift: bool) -> tuple[bool, str]:
        """按 N 次 Tab，检查焦点是否逃出弹窗。"""
        for _ in range(presses):
            c.press_key("Tab", shift=shift)
            time.sleep(0.06)
            st = c.eval(
                """(()=>{const m=document.querySelector('.modal.on');
                  if(!m) return JSON.stringify({noModal:true});
                  const ae=document.activeElement;
                  return JSON.stringify({inside: !!(ae&&m.contains(ae)),
                    tag: ae?ae.tagName+'.'+ae.className:null});})()"""
            )
            s = json.loads(st)
            if s.get("noModal"):
                return False, "弹窗意外关闭"
            if not s.get("inside"):
                return True, str(s.get("tag"))
        return False, ""

    escaped, where = _probe_trap(8, False)
    escaped_back, where_back = (False, "") if escaped else _probe_trap(4, True)

    c.eval(
        "(()=>{const m=document.querySelector('.modal.on'); if(m){const b=m.querySelector('[data-r=\"0\"]'); if(b)b.click();} return 'ok'})()"
    )
    time.sleep(0.3)
    check("M3 askConfirm 焦点不逃出（Tab）", not escaped, f"逃出={escaped} 落到={where}")
    check("M3 askConfirm 焦点不逃出（Shift+Tab）", not escaped_back, f"逃出={escaped_back} 落到={where_back}")

    # 再测计划任务对话框（原来无陷阱，已补）
    c.eval("void go('schedule');'ok'")
    c.wait_for("!!document.querySelector('#sc-add')")
    time.sleep(0.4)
    c.eval("(()=>{const b=document.querySelector('#sc-add'); if(b)b.click(); return !!b})()")
    c.wait_for("!!document.querySelector('.modal.on')")
    time.sleep(0.4)
    esc2, where2 = _probe_trap(10, False)
    c.eval(
        "(()=>{const m=document.querySelector('.modal.on'); if(m){const b=m.querySelector('#sd-cancel'); if(b)b.click();} return 'ok'})()"
    )
    time.sleep(0.3)
    check("M3 计划任务对话框焦点不逃出", not esc2, f"逃出={esc2} 落到={where2}")

    # ---------- M4: 抽屉焦点 ----------
    print("\n=== M4 抽屉焦点 ===")
    # 门禁要**自己造前置条件**：抽屉的焦点行为依赖"台账里有资产"，
    # 空数据目录下会退化成"找不到资产"，断言根本走不到 ——
    # 在开发机上有数据时它一直绿，在 CI 上稳定红，读起来像"功能坏了"。
    created = seed_assets(note="交互门禁临时数据")
    # 清掉上一个用例可能残留的弹层（否则焦点会被弹窗的还原逻辑带走）
    c.eval("document.querySelectorAll('.modal,.modal-bg').forEach(e=>e.remove());'ok'")
    c.eval("void go('assets');'ok'")
    # 等资产表格真的渲染出数据行，而不是等固定秒数（CI runner 慢）
    c.wait_for("document.querySelectorAll('tbody tr').length > 0")
    time.sleep(0.6)
    r = c.eval(
        """(async()=>{
          if(!S.assets.length) S.assets=(await api('/api/assets')).assets;
          const host=S.assets[0]&&S.assets[0].host; if(!host) return JSON.stringify({err:'no-host'});
          // 模拟真实操作：先聚焦一个元素作为"触发点"，再打开抽屉
          const trigger=document.querySelector('#content button');
          if(trigger) trigger.focus();
          const before=document.activeElement;
          await openAsset(host);
          await new Promise(r=>setTimeout(r,600));
          const d=document.querySelector('#drawer.on');
          if(!d) return JSON.stringify({err:'no-drawer'});
          const ae=document.activeElement;
          const info={inDrawer: !!(ae&&d.contains(ae)),
            role:d.getAttribute('role'), ariaModal:d.getAttribute('aria-modal'),
            activeTag:ae?ae.tagName+'.'+ae.className:null,
            triggerTag: before?(before.tagName+'.'+before.className):null,
            triggerExists: !!trigger,
            restoreTarget: (d._restoreFocus)?(d._restoreFocus.tagName+'.'+d._restoreFocus.className):null};
          closeDrawer(); await new Promise(r=>setTimeout(r,400));
          const ae2=document.activeElement;
          info.focusRestored = !!(ae2 && ae2!==document.body);
          info.afterTag = ae2?(ae2.tagName+'.'+ae2.className):null;
          return JSON.stringify(info);})()"""
    )
    d = r if isinstance(r, dict) else json.loads(r)
    check(
        "M4 抽屉打开后焦点在抽屉内",
        bool(d.get("inDrawer")),
        f"active={d.get('activeTag')} role={d.get('role')}",
    )
    check(
        "M4 抽屉有 role/aria-modal",
        d.get("role") == "dialog" and d.get("ariaModal") == "true",
        f"role={d.get('role')} aria-modal={d.get('ariaModal')}",
    )
    check(
        "M4 关闭抽屉后焦点还原",
        bool(d.get("focusRestored")),
        f"trigger={d.get('triggerTag')}(存在={d.get('triggerExists')}) "
        f"还原目标={d.get('restoreTarget')} 关闭后active={d.get('afterTag')}",
    )

    # ---------- M5: 键盘可达 ----------
    print("\n=== M5 键盘可达 ===")
    # .dev 设备卡片在「设备发现」页的结果区（refreshDiscoverResults 渲染）。
    # 结果来自扫描任务 —— 空数据目录下压根没有卡片（err=no-dev）。
    # 这里自己跑一次轻量发现来造数据，测完清理。
    dev_hosts = seed_devices()
    if dev_hosts:
        wait_for_discover(dev_hosts)
        # 发现任务 save=True 会把设备**写进台账**，所以这些 host 也要清理 ——
        # 否则它们会留给下一个门禁（实测：下一个门禁看到"原有 2 台"，
        # 于是布局测量多出两行，偶发失败）。
        created.extend(dev_hosts)
    c.eval("void go('discover');'ok'")
    # 等设备卡片渲染出来，而不是等固定秒数
    c.wait_for("!!document.querySelector('.dev')")
    time.sleep(0.5)
    r = c.eval(
        """(()=>{const d=document.querySelector('.dev');
          if(!d) return JSON.stringify({err:'no-dev'});
          return JSON.stringify({tabindex:d.getAttribute('tabindex'), role:d.getAttribute('role')});})()"""
    )
    d = r if isinstance(r, dict) else json.loads(r)
    check(
        "M5 设备卡片可聚焦",
        d.get("tabindex") == "0" and d.get("role") == "button",
        f"tabindex={d.get('tabindex')} role={d.get('role')} err={d.get('err')}",
    )

    # 证据行（抽屉内）
    c.eval("void go('assets');'ok'")
    time.sleep(1.8)
    r = c.eval(
        """(async()=>{
          if(!S.assets.length) S.assets=(await api('/api/assets')).assets;
          const host=S.assets[0]&&S.assets[0].host; if(!host) return JSON.stringify({err:'no-host'});
          await openAsset(host); await new Promise(r=>setTimeout(r,600));
          const ev=document.querySelector('#drawer-body .evi[role="button"]');
          closeDrawer();
          return JSON.stringify({found:!!ev, tabindex:ev?ev.getAttribute('tabindex'):null});})()"""
    )
    d = r if isinstance(r, dict) else json.loads(r)
    check(
        "M5 证据行可键盘触发",
        bool(d.get("found")) and d.get("tabindex") == "0",
        f"found={d.get('found')} tabindex={d.get('tabindex')}",
    )

    # ---------- 弹窗在矮视口按钮可达 ----------
    print("\n=== 弹窗在矮视口按钮可达 ===")
    for w, h in [(360, 640), (360, 740)]:
        c.send("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=(w < 700))
        c.eval("void go('schedule');'ok'")
        time.sleep(1.5)
        r = c.eval(
            """(async()=>{const b=document.querySelector('#sc-add');
              if(!b) return JSON.stringify({err:'no-btn'});
              b.click(); await new Promise(r=>setTimeout(r,500));
              const m=document.querySelector('.modal.on'); if(!m) return JSON.stringify({err:'no-modal'});
              // 计划任务对话框用 #sd-ok（不是 askConfirm 的 data-r）
              const ok=m.querySelector('#sd-ok')||m.querySelector('[data-r="1"]');
              if(!ok) return JSON.stringify({err:'no-ok-btn'});
              const or=ok.getBoundingClientRect();
              const info={clickable: or.top>=0 && or.bottom<=window.innerHeight+1,
                top:Math.round(or.top), bottom:Math.round(or.bottom), vh:window.innerHeight};
              ok.click();
              return info;})()"""
        )
        d = r if isinstance(r, dict) else json.loads(r)
        check(
            f"弹窗按钮在 {w}x{h} 可点击",
            bool(d.get("clickable")),
            f"按钮 bottom={d.get('bottom')} vh={d.get('vh')}",
        )

finally:
    proc.terminate()
    # 清理门禁自备的数据（只删自己建的）
    try:
        cleanup_assets(created)
    except Exception as exc:  # noqa: BLE001
        print(f"  [WARN] 清理临时资产失败：{exc}")
    try:
        cleanup_job(seeded_job)
    except Exception as exc:  # noqa: BLE001
        print(f"  [WARN] 清理临时任务失败：{exc}")

print("\n" + "=" * 62)
bad = [n for n, ok, _ in results if not ok]
print(f"通过 {len(results) - len(bad)}/{len(results)}")
if bad:
    print("失败项：")
    for n in bad:
        print("   -", n)
sys.exit(1 if bad else 0)
