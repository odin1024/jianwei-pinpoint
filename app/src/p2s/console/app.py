"""p2s Web 控制台 API（FastAPI）。

形态定位：给客户交付时的主要交互界面。
  - 总览：全局风险视图
  - 设备发现：网段/批量主机 -> 设备类型 + PHP 暴露面
  - 资产台账：设备画像持久化、分组、负责人、导出
  - PHP 暴露面：只看跑 PHP 的资产，版本 vs 修复基线矩阵
  - 日志分析 / 本地取证 / 规则中心 / IOC 库 / 报告中心
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel

from .. import __version__ as VERSION
from ..core.brand import APP_TAGLINE as _BRAND_TAGLINE
from ..core.ioc import IocLibrary
from ..core.rules import RULES
from ..core.versions import FIXED_RELEASES
from .ui import DASHBOARD_HTML, render_login

app = FastAPI(
    title="p2s — php2shell 检测控制台",
    description="CVE-2026-109618 / CVE-2026-109619 检测与暴露面评估",
    version=VERSION,
)

#: 请求体上限（字节）。
#:
#: 为什么需要按路径区分
#: --------------------
#: 原来只有一个全局 4 MB（Starlette 的 `RequestBodyLimitMiddleware`），
#: 但它对**所有**请求生效 —— 包括 `/api/scan/logs/upload`。
#: 于是 `MAX_UPLOAD_BYTES`(100MB) / `MAX_LOG_BYTES`(256MB) 成了**死代码**：
#: 永远到不了那两道判断，而部署文档还在教客户把 nginx 配成 120m，
#: UI 也提示"单文件建议 ≤ 100MB"。客户按文档配完，>4MB 的日志照样 413。
#: （文档教你配置却依然不可用 —— 审计 P0-1。）
#:
#: 现在分两档：
#:   · 默认 4 MB —— 覆盖所有 JSON 接口，防止超大 dict 灌进内存（内存 DoS）；
#:   · 日志上传 100 MB —— 真实访问日志常有几十 MB，4 MB 不够用。
#:     上传走 multipart，服务端按 chunk 累积后处理，不会一次性把整个
#:     body 读成 JSON dict（那才是内存放大的来源）。
MAX_REQUEST_BODY = 4 * 1024 * 1024
MAX_UPLOAD_BODY = 100 * 1024 * 1024

#: 走大额上限的路径（**精确匹配**，当前只有日志上传一个）
_UPLOAD_PATHS = ("/api/scan/logs/upload",)


def _body_limit_for(path: str) -> int:
    """按路径给出请求体上限。"""
    if path in _UPLOAD_PATHS:
        return MAX_UPLOAD_BODY
    return MAX_REQUEST_BODY


class _PathAwareBodyLimit:
    """按路径区分上限的请求体限流中间件。

    Starlette 自带的 `RequestBodyLimitMiddleware` 只接受一个全局值，
    而日志上传需要比 JSON 接口大得多的额度。

    实现方式：**复用 Starlette 的 responder**，只在 scope 里写入本请求的额度。
    `RequestBodyLimitResponder.__call__` 会把 `self.max_body_size` 写进
    `scope[MAX_BODY_SIZE_SCOPE_KEY]`，所以我们只要**先**把额度放进去，
    再委托给它 —— 它会覆盖成同一个值。

    不要自己 new 一个 responder 实例传进去：ASGI 中间件是工厂，
    每次请求要新实例；而且它的 `__call__` 已经处理了"嵌套 responder"的情况。
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        limit = _body_limit_for(scope.get("path", ""))
        scope[_BODY_LIMIT_SCOPE_KEY] = limit
        inner = _StarletteBodyLimit(self.app, max_body_size=limit)
        await inner(scope, receive, send)


try:
    from starlette.middleware.body_limit import (
        MAX_BODY_SIZE_SCOPE_KEY as _BODY_LIMIT_SCOPE_KEY,
    )
    from starlette.middleware.body_limit import (
        RequestBodyLimitMiddleware as _StarletteBodyLimit,
    )

    app.add_middleware(_PathAwareBodyLimit)
except ImportError:  # pragma: no cover —— 旧版 Starlette 没有该中间件
    # 不能静默失效：缺了中间件就等于没有请求体上限，JSON 接口可被内存 DoS。
    # 所以明确告警（而不是 pass 掉让人以为有保护）。
    print(
        "[p2s] 警告：当前 Starlette 版本没有 body_limit 中间件，"
        "请求体上限**未生效** —— 接受大 JSON 的接口可能被内存 DoS。\n"
        "       升级 starlette 或自行实现限流后再对外提供服务。",
        file=sys.stderr,
    )

# 共享底座（路径/存储/鉴权/任务/CSV）已拆到 deps.py
from .deps import (  # noqa: F401  —— 显式导入，避免星号导入掩盖未定义名
    _ENV_APPLIED,
    _UNAUTH_OK,
    ADMIN_USER,
    DATA_DIR,
    SCANS_DIR,
    SESSION_COOKIE,
    SESSION_TTL,
    _change_admin_password,
    _clear_login_failures,
    _cookie_secure,
    _credentials_ok,
    _csv_response,
    _issue_session,
    _load_assets,
    _load_scans,
    _login_blocked,
    _record_login_failure,
    _scan_summary,
    _session_valid,
    _sessions,
    _sessions_lock,
)

# 关于 X-Forwarded-For 与限流可信来源的说明（1.8.1 曾有一段无效代码，已删）
# ---------------------------------------------------------------------------
# 曾经加过一个 `_CaptureRealClient` 中间件，声称"在 uvicorn 改写 scope 之前
# 存下真实对端"。那是**错的**：uvicorn 的 ProxyHeadersMiddleware 包在整个
# ASGI app 的最外层，任何 `app.add_middleware` 都在它内层执行，不可能抢在前面。
#
# 真相（已用 ProxyHeadersMiddleware 对非回环对端实测确认）：
#   XFF 改写整段包在 `if client_host in trusted_hosts:` 里，默认只信回环。
#   · 真实远程攻击者的对端不是回环 → XFF 被忽略 → client 保持真实 IP；
#   · 只有 localhost 自测时 XFF 才被采信（当年"绕过"只是本机假象）。
# 所以登录端点直接读 `request.client.host` 即可，不需要任何前置中间件。
# 可信来源的保证在部署层：proxy_headers=False（cli.py/__main__ 已设），
# 或反代后正确配置 forwarded_allow_ips=<反代IP>。详见 deps 的全局桶注释。


@app.middleware("http")
async def _auth_and_headers(request: Request, call_next):
    path = request.url.path
    if path in _UNAUTH_OK or _session_valid(request.cookies.get(SESSION_COOKIE)):
        response = await call_next(request)
    elif path.startswith("/api/"):
        return JSONResponse({"detail": "未登录或会话已过期"}, status_code=401)
    else:
        return RedirectResponse(url="/login", status_code=302)

    # 控制台是单页 + 内联样式脚本，缓存旧版本会让"改了看不到"，
    # 对 HTML 一律禁缓存；静态资源本来就没有外链，不影响性能。
    # 审计：记录所有写操作（失败不影响主请求）
    try:
        record_audit(
            request.method,
            path,
            response.status_code,
            ADMIN_USER if _session_valid(request.cookies.get(SESSION_COOKIE)) else "",
            request.client.host if request.client else "",
        )
    except Exception:
        pass

    ctype = response.headers.get("Content-Type", "")
    if "text/html" in ctype:
        response.headers["Cache-Control"] = "no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


# --------------------------------------------------------------------------
# 存储
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# 模型
# --------------------------------------------------------------------------


class AgentReportIn(BaseModel):
    hostname: str = ""
    data: dict[str, Any] = {}


# --------------------------------------------------------------------------
# 登录
# --------------------------------------------------------------------------
class LoginIn(BaseModel):
    username: str = ADMIN_USER
    password: str = ""
    captcha_id: str = ""
    captcha_answer: str = ""


# --------------------------------------------------------------------------
# 简易数学题验证码（防脚本撞口令）
#
# 选型说明
# --------
# 本工具是内网评估平台，不是公网注册页。威胁模型是「低成本脚本连续
# 撞口令」而不是「人类众包识别」。因此选**数学题**：
#   · 服务器生成一个随机加/减法题目，前端把问题文本给用户；
#   · 答案存在后端进程内（id→int），用完即焚；
#   · 不需要图片资源 / Canvas / OCR 库，离线内网也能用；
#   · 对无障碍/读屏友好（题目是文本而不是图）。
# 失败消耗一次性 id，用户必须拉新题 —— 攻击脚本每次撞口令都要先解一题，
# 配合分桶/全局限流，撞号成本足够高。
_CAPTCHA_TTL = 300.0  # 5 分钟：够人类看完输完
_CAPTCHA_MAX = 2000  # 进程内最多同时存这么多题目（防内存爆炸）
_captcha_store: dict[str, tuple[int, float]] = {}
_captcha_lock = threading.Lock()


def _captcha_prune(now: float) -> None:
    """清掉过期的题目。O(n) 但 n 有上限（_CAPTCHA_MAX），可以每次调。"""
    cutoff = now - _CAPTCHA_TTL
    dead = [k for k, (_, t) in _captcha_store.items() if t < cutoff]
    for k in dead:
        _captcha_store.pop(k, None)


def _captcha_generate() -> dict:
    """生成一道新题目并存进 store。返回 {id, question}。"""
    import secrets as _secrets

    now = time.time()
    with _captcha_lock:
        _captcha_prune(now)
        # 到达上限：强制踢掉最老的 100 条，避免服务卡死
        if len(_captcha_store) >= _CAPTCHA_MAX:
            oldest = sorted(_captcha_store.items(), key=lambda kv: kv[1][1])[:100]
            for k, _ in oldest:
                _captcha_store.pop(k, None)
        # 简单加/减（结果都 ≥ 0 且 ≤ 20，人类一眼能算）
        op = _secrets.choice(["+", "-"])
        if op == "+":
            a, b = _secrets.randbelow(10) + 1, _secrets.randbelow(10) + 1
            ans = a + b
        else:
            a = _secrets.randbelow(15) + 5
            b = _secrets.randbelow(a) + 1
            ans = a - b
        cid = _secrets.token_urlsafe(9)
        _captcha_store[cid] = (ans, now)
        return {"id": cid, "question": f"{a} {op} {b} = ?"}


#: 测试环境用：设为 1 跳过验证码校验（pytest/CI 不便于交互式解题）。
#: **只应在测试里打开**；生产环境里务必不要设这个变量。
_CAPTCHA_DISABLED = os.environ.get("P2S_CAPTCHA_DISABLED") == "1"


def _captcha_verify(cid: str, answer: str) -> str:
    """校验验证码。返回错误消息（空=通过）。一次性消费：无论对错都 pop。"""
    if _CAPTCHA_DISABLED:
        return ""
    if not cid or not answer:
        return "请完成验证码"
    try:
        ans_int = int(str(answer).strip())
    except (ValueError, TypeError):
        return "验证码答案必须是数字"
    now = time.time()
    with _captcha_lock:
        rec = _captcha_store.pop(cid, None)
        if rec is None:
            return "验证码已过期或无效，请刷新"
        expected, created = rec
        if now - created > _CAPTCHA_TTL:
            return "验证码已过期，请刷新"
        if ans_int != expected:
            return "验证码答案不正确"
    return ""


@app.get("/login", response_class=HTMLResponse)
def login_page() -> str:
    """登录页。只带入账号名；口令来源提示已移除（1.8.3 简化登录页）。"""
    return render_login(ADMIN_USER)


@app.get("/api/about")
def api_about() -> dict:
    """关于页数据：版本、覆盖范围、能力清单、数据位置、使用边界。

    刻意只返回**可核对的事实**（版本号、规则条数、路径），不放宣传语。
    """
    import platform as _pf
    import sys as _sys

    from .. import __version__
    from ..core import rulebook

    st = rulebook.stats()
    scans = len(list(SCANS_DIR.glob("*.json"))) if SCANS_DIR.exists() else 0
    assets = 0
    try:
        ap = DATA_DIR / "assets.json"
        if ap.exists():
            assets = len(json.loads(ap.read_text(encoding="utf-8")))
    except Exception:
        assets = 0

    from ..core import patchmarkers

    return {
        "patch_markers": patchmarkers.summary(),
        "product": "见微 Pinpoint",
        "tagline": _BRAND_TAGLINE,
        "version": __version__,
        "runtime": {
            "python": _pf.python_version(),
            "platform": _pf.platform(),
            "frozen": bool(getattr(_sys, "frozen", False)),
        },
        "scope": {
            "cves": ["CVE-2026-109618", "CVE-2026-109619"],
            "fixed_releases": {"8.5": "8.5.12", "8.4": "8.4.27", "8.3": "8.3.36", "8.2": "8.2.35"},
            "layers": ["PHP ini", "PHP-FPM", "Web 服务器", "systemd", "Kubernetes"],
        },
        "rules": st,
        "data": {"dir": str(DATA_DIR), "assets": assets, "scans": scans},
        "capabilities": [
            {"k": "发现", "v": "端口/协议/指纹/设备识别，证据分 T1/T2/T3 三级"},
            {"k": "判定", "v": "四分支基线 + 补丁标记指纹 + changelog 回移，冲突降级为未知"},
            {"k": "加固", "v": "生成加固包 → 人工执行 → 回执校验；一次性票据 + 计划指纹防篡改"},
            {"k": "取证", "v": "Agent 只读采集安装点/生效配置/痕迹/进程/连接"},
            {"k": "监控", "v": "多条定时计划、失败重试、Webhook 通知"},
        ],
        "boundaries": [
            "平台不主动扫描任何外部地址，只扫描你填写的内网目标",
            "平台不直连业务主机执行命令：加固以「包」交付，由你在目标机执行",
            "配置加固是风险缓解，不等于修复；唯一完整修复是升级到修复版本",
            "存储态写入成功 ≠ 运行时生效：必须重启服务并用 phpinfo / 业务请求确认",
        ],
    }


# --------------------------------------------------------------------------
# 版本更新检查：被动触发（前端点开侧栏版本号才查），进程内缓存 24h。
#
# 为什么是被动 + 缓存
# ------------------
# 启动时主动查会让首次响应变慢 + 产生无感的外网调用；用户没打开看就浪费。
# 前端点开版本面板时才查，结果缓存到进程 → 同一进程寿命内后续点击秒出。
# 失败时返回 latest=None + 具体原因，前端静默降级（显示"检查失败"而非崩）。
# --------------------------------------------------------------------------
_VERSION_CACHE: dict = {"at": 0.0, "data": None}
_VERSION_TTL = 24 * 3600.0
_VERSION_REPO = "odin1024/jianwei-pinpoint"


def _version_cmp(a: str, b: str) -> int:
    """比较两个 x.y.z 版本号。a > b 返回 1，a < b 返回 -1，相等返回 0。"""

    def parts(v: str) -> tuple[int, ...]:
        v = v.lstrip("v").split("-")[0].split("+")[0]
        out: list[int] = []
        for seg in v.split("."):
            try:
                out.append(int(seg))
            except ValueError:
                out.append(0)
        # 补齐到 3 段，避免 1.8 vs 1.8.0 判成不等
        while len(out) < 3:
            out.append(0)
        return tuple(out[:3])

    pa, pb = parts(a), parts(b)
    if pa > pb:
        return 1
    if pa < pb:
        return -1
    return 0


@app.get("/api/version")
def api_version(force: int = 0) -> dict:
    """查询版本更新信息（当前 vs GitHub Releases latest）。

    参数：
      · force=1：**绕过**进程内 24h 缓存，强制回源 GitHub（前端"重新检查"用）

    响应：
        {
          "current": "1.8.2",
          "latest": "1.8.2" | None,
          "update_available": bool,
          "published_at": "2026-12-12T...",
          "html_url": "https://github.com/.../releases/tag/v1.8.2",
          "notes": "...",            # Release body 前若干字符
          "checked_at": "ISO",       # 结果时间（用于前端提示"X 分钟前"）
          "error": "...."            # 失败原因；成功时不含此字段
        }
    """
    from .. import __version__

    now = time.time()
    # 命中进程内缓存（force=1 时跳过）
    if not force and _VERSION_CACHE["data"] and now - _VERSION_CACHE["at"] < _VERSION_TTL:
        return dict(_VERSION_CACHE["data"])

    out: dict = {
        "current": __version__,
        "latest": None,
        "update_available": False,
        "published_at": "",
        "html_url": f"https://github.com/{_VERSION_REPO}/releases",
        "notes": "",
        "checked_at": datetime.now().isoformat(timespec="seconds"),
    }
    try:
        import httpx

        # GitHub Releases API：不需要鉴权；UA 必填
        r = httpx.get(
            f"https://api.github.com/repos/{_VERSION_REPO}/releases/latest",
            headers={
                "User-Agent": f"jianwei-pinpoint/{__version__}",
                "Accept": "application/vnd.github+json",
            },
            timeout=6.0,
        )
        if r.status_code == 404:
            out["error"] = "仓库尚无 Release（或仓库不可见）"
        elif r.status_code != 200:
            out["error"] = f"GitHub 返回 HTTP {r.status_code}"
        else:
            data = r.json()
            tag = str(data.get("tag_name") or "").lstrip("v")
            out["latest"] = tag or None
            out["published_at"] = str(data.get("published_at") or "")
            out["html_url"] = str(data.get("html_url") or out["html_url"])
            # Release body 可能很长，截前 800 字作摘要（面板里能完整看到）
            notes = str(data.get("body") or "").strip()
            out["notes"] = notes[:800] + ("..." if len(notes) > 800 else "")
            if tag:
                out["update_available"] = _version_cmp(tag, __version__) > 0
    except Exception as exc:  # noqa: BLE001 —— 版本检查失败不该影响主功能
        out["error"] = f"检查失败：{type(exc).__name__}"

    _VERSION_CACHE["at"] = now
    _VERSION_CACHE["data"] = out
    return dict(out)


# --------------------------------------------------------------------------
# 账户：/api/me 返回当前登录身份；/api/me/password 修改口令
#
# 为什么要有 /api/me
# -----------------
# 前端右上角要显示用户名、头像首字母；侧栏可能也要显示角色。先前这些信息
# 是在模板里写死 ADMIN_USER，但一旦将来支持多账号（哪怕只是读 .env 里的
# 第二个用户），模板写死就要改一堆地方。统一走 API 更可持续，且前端能
# 独立做"会话失效 → 跳登录"的处理。
# --------------------------------------------------------------------------
@app.get("/api/me")
def api_me() -> dict:
    """返回当前登录身份。鉴权中间件保证到这里时已登录。"""
    return {
        "username": ADMIN_USER,
        "role": "admin",
        # 提示前端"这个口令是环境变量注入的，改也只在本进程生效"
        "password_persistent": bool(
            _ENV_APPLIED.get("P2S_CONSOLE_PASSWORD") or _ENV_APPLIED.get("P2S_ADMIN_PASSWORD")
        ),
    }


@app.get("/api/captcha/new")
def api_captcha_new() -> dict:
    """给登录页签发一道验证码。登录时必须附带 id + answer。"""
    return _captcha_generate()


class ChangePwIn(BaseModel):
    old_password: str
    new_password: str


@app.post("/api/me/password")
def api_change_password(body: ChangePwIn, request: Request) -> Response:
    """修改当前账户口令（运行时生效；重启后会回到 .env 中的值）。

    成功后**不作废当前会话**（用户正在用的那个），只是让新口令对后续登录
    生效 —— 否则用户改完就被踢出去再登录一遍，体验差而无收益。
    但同时会清掉当前来源的失败计数（相当于一次成功操作）。
    """
    err = _change_admin_password(body.old_password, body.new_password)
    if err:
        # 失败按登录失败同等限流（防"猜旧口令"）
        ip = request.client.host if request.client else ""
        _record_login_failure(ip)
        raise HTTPException(status_code=400, detail=err)
    # 成功：清失败计数
    ip = request.client.host if request.client else ""
    _clear_login_failures(ip)
    return JSONResponse({"ok": True, "message": "密码已更新（仅当前运行期）"})


@app.post("/api/login")
def api_login(body: LoginIn, request: Request) -> Response:
    # 限流键用客户端对端地址。
    #
    # 对真实远程攻击者，`request.client.host` 就是其真实 IP：uvicorn 的
    # ProxyHeadersMiddleware 只在对端受信（默认回环）时才采信 XFF，远程对端
    # 的 XFF 会被忽略（已实测确认）。所以这里直接用它即可。
    # 若运维把 forwarded_allow_ips 放宽到不可信网段，XFF 可被伪造 —— 那种
    # 配置下所有来源都落到 deps 的全局桶底线（见 _login_blocked）。
    ip = request.client.host if request.client else ""
    if _login_blocked(ip):
        raise HTTPException(status_code=429, detail="尝试过于频繁，请稍后再试")
    # 验证码校验先于口令比对：
    # · 验证码本身是一次性的（通过与不通过都会从 store 里 pop）
    # · 失败也要记一次限流失败，避免攻击者用无 captcha 请求绕开验证码消耗
    cap_err = _captcha_verify(body.captcha_id, body.captcha_answer)
    if cap_err:
        _record_login_failure(ip)
        raise HTTPException(status_code=400, detail=cap_err)
    if not _credentials_ok(body.username, body.password):
        _record_login_failure(ip)
        time.sleep(0.4)  # 拖慢暴力破解
        raise HTTPException(status_code=401, detail="口令错误")
    _clear_login_failures(ip)
    sid = _issue_session()
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        SESSION_COOKIE,
        sid,
        max_age=SESSION_TTL,
        httponly=True,
        samesite="lax",
        path="/",
        secure=_cookie_secure(request),
    )
    return resp


@app.post("/api/logout")
def api_logout(request: Request) -> Response:
    sid = request.cookies.get(SESSION_COOKIE)
    if sid:
        with _sessions_lock:
            _sessions.pop(sid, None)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


# --------------------------------------------------------------------------
# 总览
# --------------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "time": datetime.now().isoformat(timespec="seconds"), "version": VERSION}


#: 扫描报告摘要键：列表页只需要这些，不必把每份报告里的 assets/findings 全传出去


@app.get("/api/overview")
def api_overview() -> dict:
    assets = _load_assets()
    scans = _load_scans(50)
    scan_total = len(list(SCANS_DIR.glob("*.json"))) if SCANS_DIR.exists() else 0

    by_type: dict[str, int] = {}
    by_exposure: dict[str, int] = {}
    by_risk: dict[str, int] = {"critical": 0, "medium": 0, "low": 0}
    php_versions: dict[str, int] = {}
    for a in assets:
        by_type[a.get("device_label", "未识别设备")] = by_type.get(a.get("device_label", "未识别设备"), 0) + 1
        exp = a.get("exposure", "unknown")
        by_exposure[exp] = by_exposure.get(exp, 0) + 1
        r = a.get("risk", "low")
        by_risk[r] = by_risk.get(r, 0) + 1
        if a.get("php_version"):
            php_versions[a["php_version"]] = php_versions.get(a["php_version"], 0) + 1

    # 资产变化：从最近若干次扫描的 changes 里聚合
    change_counts = {"new": 0, "changed": 0, "gone": 0}
    recent_changes: list[dict] = []
    for s in scans[:20]:
        for ch in s.get("changes") or []:
            kind = ch.get("kind")
            if kind in change_counts:
                change_counts[kind] += 1
            recent_changes.append(ch)
    recent_changes = recent_changes[:20]

    return {
        "total_assets": len(assets),
        "alive": sum(1 for a in assets if a.get("alive")),
        "php_present": sum(1 for a in assets if a.get("php_present")),
        "exposed": sum(1 for a in assets if a.get("exposure") == "exposed"),
        "patched": sum(1 for a in assets if a.get("exposure") == "patched"),
        "not_php": sum(1 for a in assets if a.get("exposure") == "not_php"),
        "unknown": sum(1 for a in assets if a.get("exposure") == "unknown"),
        "by_type": by_type,
        "by_exposure": by_exposure,
        "by_risk": by_risk,
        "php_versions": php_versions,
        "fixed_releases": FIXED_RELEASES,
        "scan_count": scan_total,
        "config_issues": sum(1 for a in assets if a.get("host_issues")),
        "recent_scans": [_scan_summary(s) for s in scans[:8]],
        "groups": sorted({a.get("group", "default") for a in assets}),
        "changes": change_counts,
        "recent_changes": recent_changes,
    }


# --------------------------------------------------------------------------
# 设备发现
#
# 注意：这里不再保留同步版本的 /api/discover —— 网段扫描是分钟级操作，
# 同步端点会占住线程池、绕过任务队列、也无法取消。统一走 /api/jobs。
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# 资产台账
# --------------------------------------------------------------------------
# 资产台账路由已拆到 assets_api.py
from .assets_api import AssetIn, api_php_exposure  # noqa: F401  兼容再导出（导出接口仍在此文件复用）
from .assets_api import router as assets_router

app.include_router(assets_router)


# --------------------------------------------------------------------------
# 扫描
#
# 只保留 URL 探测的后台执行入口（_run_url）。原先的同步 /api/scan/url、
# /api/scan/logs、/api/scan/host 一律移除：它们绕过任务队列，且 scan/logs
# 直接读任意路径构成任意文件读取。
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# 规则 / IOC / 报告
# --------------------------------------------------------------------------
@app.get("/api/rules")
def api_rules() -> dict:
    return {"count": len(RULES), "rules": [r.to_dict() for r in RULES]}


#: 规则 → 导出用的关键字（Sigma / IDS 只能做字面量匹配，映射到规则的主特征串）
_RULE_KEYWORDS: dict[str, list[str]] = {
    "upload_progress": ["PHP_SESSION_UPLOAD_PROGRESS"],
    "phpsessid_in_body": ["PHPSESSID"],
    "php_in_filename": ["<?php", "<?="],
    "serialized_in_filename": ["|O:", "|C:", "|a:"],
    "oversized_filename": ["Content-Disposition: form-data"],
    "chunked_multipart": ["chunked"],
    "session_path_in_uri": ["sess_"],
    "oom_in_response": ["Allowed memory size"],
    "session_destruction_failed": ["Session object destruction failed"],
    "anomalous_sessionid_length": ["PHPSESSID="],
    "probe_burst": ["PHP_SESSION_UPLOAD_PROGRESS"],
    "scanner_user_agent": ["php2shell", "p2srun"],
    "vulnerable_version_banner": ["X-Powered-By"],
}

#: 规则所需字段 → Suricata 粘性缓冲区
_SURICATA_BUFFER = {
    "body": "http_client_body",
    "req_headers": "http_header",
    "uri": "http_uri",
    "ua": "http_user_agent",
    "resp_body": "file_data",
    "resp_headers": "http_header",
}

_SURICATA_CLASSTYPE = {
    "critical": "web-application-attack",
    "high": "web-application-attack",
    "medium": "policy-violation",
    "low": "misc-activity",
    "info": "misc-activity",
}


def _rule_keywords(matcher: str | None) -> list[str]:
    return _RULE_KEYWORDS.get(matcher or "", ["PHP_SESSION_UPLOAD_PROGRESS"])


def _yaml_quote(s: str) -> str:
    """用 JSON 字符串作 YAML 标量：对 `<?php`、`|O:` 这类字符都安全。"""
    return json.dumps(s, ensure_ascii=False)


def _export_sigma() -> str:
    today = datetime.now().date().isoformat()
    blocks: list[str] = []
    for r in RULES:
        kws = "\n".join(f"      - {_yaml_quote(k)}" for k in _rule_keywords(r.matcher))
        blocks.append(
            "\n".join(
                [
                    "title: " + _yaml_quote(f"p2s {r.id} {r.name}"),
                    "id: " + uuid.uuid5(uuid.NAMESPACE_DNS, r.id).hex,
                    "status: experimental",
                    "description: " + _yaml_quote(r.description),
                    "references:",
                    "  - "
                    + _yaml_quote("https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w"),
                    "  - "
                    + _yaml_quote("https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp"),
                    "author: p2s",
                    f"date: {today}",
                    "tags:",
                    "  - cve.2026.109618",
                    "  - cve.2026.109619",
                    "logsource:",
                    "  category: webserver",
                    "detection:",
                    "  keywords:",
                    kws,
                    "  condition: keywords",
                    f"level: {r.severity}",
                    f"# matcher={r.matcher} requires={r.requires} dimension={r.dimension}",
                ]
            )
        )
    return "\n---\n".join(blocks) + "\n"


#: 规则所需字段 → ModSecurity 变量（每条规则取主特征串，单条 SecRule，便于维护）
_MODSEC_VAR = {
    "body": "REQUEST_BODY",
    "req_headers": "REQUEST_HEADERS",
    "uri": "REQUEST_URI",
    "ua": "REQUEST_HEADERS:User-Agent",
    "resp_body": "RESPONSE_BODY",
    "resp_headers": "RESPONSE_HEADERS",
    "any": "REQUEST_URI",
}


def _export_modsecurity() -> str:
    lines = [
        "# p2s — php2shell ModSecurity 规则（自动生成，勿手改）",
        "# 放置到 modsecurity 的 conf.d 目录后 reload 即可",
        "SecRuleEngine On",
        "",
    ]
    for idx, r in enumerate(RULES):
        rule_id = 9900100 + idx * 10
        kw = _rule_keywords(r.matcher)[0].replace('"', '\\"')
        phase = 4 if r.requires in ("resp_body", "resp_headers") else 2
        var = _MODSEC_VAR.get(r.requires, "REQUEST_URI")
        msg = f"p2s {r.id} {r.name}".replace("'", "’")
        lines.append(
            f'SecRule {var} "@contains {kw}" \\\n'
            f'    "id:{rule_id},phase:{phase},pass,log,'
            f"tag:'CVE-2026-109618',tag:'CVE-2026-109619',"
            f"severity:'{r.severity.upper()}',msg:'{msg}'\""
        )
    return "\n".join(lines) + "\n"


def _export_suricata() -> str:
    lines = [
        "# p2s — php2shell Suricata 规则（自动生成）",
        "# 每条规则对应核心 detectors/rules.py 里的一条检测规则",
    ]
    for idx, r in enumerate(RULES):
        kw = _rule_keywords(r.matcher)[0].replace("\\", "\\\\").replace('"', '\\"')
        msg = f"p2s {r.id} {r.name}".replace('"', "'")
        buf = _SURICATA_BUFFER.get(r.requires, "")
        sticky = f" {buf};" if buf else ""
        ctype = _SURICATA_CLASSTYPE.get(r.severity, "misc-activity")
        lines.append(
            f'alert http any any -> any any (msg:"{msg}"; '
            f'flow:established,to_server; content:"{kw}"; nocase;{sticky} '
            f"classtype:{ctype}; sid:{9900100 + idx * 10}; rev:1;)"
        )
    return "\n".join(lines)


@app.get("/api/rules/export/{fmt}")
def api_rules_export(fmt: str) -> Response:
    """导出规则：sigma / modsecurity / suricata。

    导出内容由 RULES 数据驱动，不是写死的模板 —— 加一条规则就会多一条导出。
    """
    builders = {
        "sigma": (_export_sigma, "text/yaml; charset=utf-8", "p2s-php2shell.sigma.yml"),
        "modsecurity": (_export_modsecurity, "text/plain; charset=utf-8", "p2s-php2shell-modsecurity.conf"),
        "suricata": (_export_suricata, "text/plain; charset=utf-8", "p2s-php2shell-suricata.rules"),
    }
    if fmt not in builders:
        raise HTTPException(status_code=400, detail="仅支持 sigma / modsecurity / suricata")
    fn, media, filename = builders[fmt]
    return Response(
        content=fn(),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/ioc")
def api_ioc() -> dict:
    lib = IocLibrary()
    return {
        "summary": lib.summary(),
        "ips": list(lib.ips),
        "domains": list(lib.domains),
        "urls": list(lib.urls),
        "hashes": lib.hashes,
        "user_agents": list(lib.user_agents),
    }


# 扫描/任务路由已拆到 scan_api.py
from .hardening_api import router as hardening_router
from .ops_api import record_audit, start_scheduler
from .ops_api import router as ops_router
from .scan_api import _is_specific_product  # noqa: F401  兼容再导出（测试从这里取）
from .scan_api import router as scan_router

app.include_router(scan_router)
app.include_router(ops_router)
app.include_router(hardening_router)


#: 配置项的期望值（服务端统一判定，避免脚本版本差异导致结论不一致）
# Agent 路由（/api/agent/*、主机报告归一化）已拆到 agent_api.py
# 兼容再导出：测试与外部脚本历史上从 app 导入这两个归一化函数
from .agent_api import (  # noqa: F401
    _normalize_host_report,
    _verdict_from_host_report,
)
from .agent_api import router as agent_router

app.include_router(agent_router)


# --------------------------------------------------------------------------
# 任务中心（长耗时操作走后台队列，支持进度、取消、持久化）
# --------------------------------------------------------------------------


#: 判定"资产发生变化"时比较的字段。
#: 只认会改变结论的字段 —— product/device_label 只是文案（例如"捷普设备（证书域名）"这类
#: 推断标签每次可能微调），把它们算作变化会让"变化"列全亮，失去信号价值。


# --------------------------------------------------------------------------
# 日志文件上传（客户未必能访问服务器本地路径）
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# 删除与导出
# --------------------------------------------------------------------------


@app.get("/api/php-exposure/export")
def api_php_export() -> Response:
    rows: list[list[Any]] = [
        [
            "host",
            "device",
            "php_version",
            "sapi",
            "fixed_release",
            "status",
            "exposure",
            "risk",
            "owner",
            "group",
        ]
    ]
    for r in api_php_exposure()["rows"]:
        rows.append(
            [
                r.get("host", ""),
                r.get("device_label", ""),
                r.get("php_version") or "",
                r.get("sapi") or "",
                r.get("fixed_release") or "",
                r.get("status", ""),
                r.get("exposure", ""),
                r.get("risk", ""),
                r.get("owner") or "",
                r.get("group") or "",
            ]
        )
    return _csv_response(rows, "p2s-php-exposure.csv")


@app.get("/api/host/export")
def api_host_export() -> Response:
    assets = _load_assets()
    rows: list[list[Any]] = [
        [
            "host",
            "device_type",
            "device_label",
            "vendor",
            "os_hint",
            "php_present",
            "php_version",
            "sapi",
            "exposure",
            "risk",
            "group",
            "owner",
            "note",
        ]
    ]
    for a in assets:
        rows.append(
            [
                a.get("host", ""),
                a.get("device_type", ""),
                a.get("device_label", ""),
                a.get("vendor") or "",
                a.get("os_hint") or "",
                a.get("php_present"),
                a.get("php_version") or "",
                a.get("sapi") or "",
                a.get("exposure", ""),
                a.get("risk", ""),
                a.get("group") or "",
                a.get("owner") or "",
                a.get("note") or "",
            ]
        )
    return _csv_response(rows, "p2s-host-assets.csv")


# --------------------------------------------------------------------------
# 界面
# --------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML


# 定时扫描调度（随进程启动，daemon 线程）
start_scheduler()
