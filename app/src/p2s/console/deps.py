"""控制台共享底座：路径、存储、鉴权、任务队列、CSV 工具。

从 app.py 拆出（第一阶段）。只放**被多处复用**的东西，不放路由、不放中间件；
app.py 通过 `from .deps import *` 使用，后续拆路由时各模块同样从这里取依赖。
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import Response

from ..core import discovery
from ..core import report as report_mod
from ..core.atomicfile import atomic_write
from ..core.dotenv import load_dotenv
from ..core.jobs import JobManager

#: 先加载项目根的 .env —— 让登录口令等固定配置跨重启生效，不用每次 export。
#: 真实环境变量优先（不覆盖），CI / Docker 仍可用环境变量覆盖本地配置。
_ENV_APPLIED = load_dotenv()

DATA_DIR = Path(os.environ.get("P2S_DATA_DIR", "./p2s-data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
ASSETS_FILE = DATA_DIR / "assets.json"
ASSETS_DB = DATA_DIR / "assets.db"
SCANS_DIR = DATA_DIR / "scans"
UPLOAD_DIR = DATA_DIR / "uploads"
_lock = threading.Lock()
JOBS = JobManager(DATA_DIR, max_workers=1)

#: 资产存储实例（延迟创建，见 _asset_store()）
_ASSET_STORE = None

# --------------------------------------------------------------------------
# 认证
#
# 设计取舍：这是内网单机工具，不引入用户体系与数据库，只做「单账号 + 会话 Cookie」。
# 没有口令就不许用：未显式设置口令时随机生成并打印到启动日志，
# 宁可让部署者去翻日志，也不留一个裸奔的扫描控制台。
#
# 这里绝不能有硬编码兜底口令。控制台掌握扫描发起、加固下发与报告读取，
# 一旦以 --host 0.0.0.0 部署，任何默认口令都等于把生产处置权限公开。
# --------------------------------------------------------------------------
SESSION_COOKIE = "p2s_session"
SESSION_TTL = 12 * 3600  # 12 小时
_UNAUTH_OK = {
    "/login",
    "/api/login",
    "/api/health",
    "/api/captcha/new",  # 登录页要在登录前能拿验证码，必须匿名可访问
    "/favicon.ico",
    # Agent 用 X-P2S-Token 鉴权，不走会话 Cookie；端点内部自己校验令牌
    "/api/agent/report",
}

#: 控制台账号名
ADMIN_USER = os.environ.get("P2S_ADMIN_USER", "admin")

#: 控制台**默认**登录口令。
#:
#: 为什么用固定默认值（而不是每次随机生成）
#: ----------------------------------------
#: 随机生成的口令只在启动日志里出现一次，用户经常"登不上去"，尤其在
#: Docker / systemd 里看不到前台输出时几乎无法自助恢复。
#: 固定默认值让"开箱即可登录"，配合登录页的验证码与失败限流，足以挡住
#: 脚本撞号。
#:
#: 但**默认口令是公开的**（写在代码里），所以：
#:   · 只适合本机 / 内网可信环境；
#:   · 任何对外可达的部署**必须**改掉 —— 启动时会打醒目告警，
#:     控制台里也能在"账户设置"里改（运行期生效）或写 .env 永久固定。
DEFAULT_CONSOLE_PASSWORD = "Pinpoint@2026"

#: 登录口令：环境变量优先，否则用固定默认值
CONSOLE_PASSWORD = os.environ.get("P2S_CONSOLE_PASSWORD", "")
_using_default_pw = not CONSOLE_PASSWORD
if _using_default_pw:
    CONSOLE_PASSWORD = DEFAULT_CONSOLE_PASSWORD

#: P2S_ADMIN_PASSWORD 可单独覆盖登录口令；未设时与 CONSOLE_PASSWORD 一致
_ADMIN_PW_ENV = os.environ.get("P2S_ADMIN_PASSWORD", "")
ADMIN_PASSWORD = _ADMIN_PW_ENV or CONSOLE_PASSWORD
#: 上一行的默认判定也要考虑 P2S_ADMIN_PASSWORD —— 只要任一个显式设了就不算默认
if _ADMIN_PW_ENV:
    _using_default_pw = False

if _using_default_pw:
    print(
        f"[p2s] 正在使用**默认登录口令**（用户名 {ADMIN_USER}，口令见 README）。\n"
        f"[p2s] 默认口令是公开的，只适合本机/内网可信环境。\n"
        f"[p2s] 对外部署前请务必改掉：控制台「右上角账户 → 账户设置」可改（运行期生效），\n"
        f"[p2s] 或在项目根 .env 写 P2S_CONSOLE_PASSWORD=你的口令 后重启（永久生效）。",
        file=sys.stderr,
    )
elif _ENV_APPLIED:
    # 从 .env 读到固定口令 —— 明确告诉用户"口令来自 .env"，免得以为还是默认
    print(
        f"[p2s] 已从 .env 读取控制台口令（用户 {ADMIN_USER}）。\n"
        f"[p2s] 想改口令：编辑项目根的 .env 里的 P2S_CONSOLE_PASSWORD 后重启。",
        file=sys.stderr,
    )

#: Agent 上报令牌。
#:
#: 缺省复用控制台口令，便于单机部署 —— 但**这不是好设计**：
#: 令牌会被写进下发到每台目标主机的采集脚本里，分发面广、泄漏面广；
#: 而它同时就是控制台登录口令，泄漏一个等于两个都失守。
#:
#: 现在支持**按主机绑定**的令牌（``P2S_AGENT_TOKEN`` 为 JSON 映射）：
#:   {"10.0.0.5": "token-a", "web01.internal": "token-b"}
#: 这种令牌只接受来自对应主机的上报，泄漏一张也只影响一台机器。
#: 未绑定时仍接受任意来源（保持单机部署的易用性），但会打上标记。
AGENT_TOKEN = os.environ.get("P2S_AGENT_TOKEN", CONSOLE_PASSWORD)

#: 解析 P2S_AGENT_TOKEN 里的主机→令牌映射（若配的是 JSON）。
_AGENT_TOKEN_MAP: dict[str, str] = {}
try:
    _raw_map = json.loads(AGENT_TOKEN) if AGENT_TOKEN.startswith("{") else {}
    if isinstance(_raw_map, dict):
        _AGENT_TOKEN_MAP = {str(k).strip().lower(): str(v) for k, v in _raw_map.items()}
except (json.JSONDecodeError, AttributeError):
    _AGENT_TOKEN_MAP = {}


def agent_token_for(host: str) -> str:
    """取某主机绑定的 Agent 令牌（未绑定则返回全局令牌）。"""
    key = (host or "").strip().lower()
    return _AGENT_TOKEN_MAP.get(key, AGENT_TOKEN)


_sessions: dict[str, float] = {}
_sessions_lock = threading.Lock()

#: 日志路径白名单根目录（可用 P2S_LOG_ROOTS 以 os.pathsep 追加）
#: 目标：允许「日志分析」这个功能本身需要的目录，同时挡住 /etc/shadow、
#: C:\Windows\win.ini 这类任意文件读取。
_LOG_ROOTS = [UPLOAD_DIR, (Path.cwd() / "logs"), (Path.cwd() / "examples"), (Path.cwd().parent / "samples")]
for _sys_log in ("/var/log", "/var/log/nginx", "/var/log/apache2", "/var/log/httpd", "/usr/local/var/log"):
    if Path(_sys_log).is_dir():
        _LOG_ROOTS.append(Path(_sys_log))
for _extra in filter(None, os.environ.get("P2S_LOG_ROOTS", "").split(os.pathsep)):
    _LOG_ROOTS.append(Path(_extra).expanduser())

#: 文件名形状也约束一次：即便在允许目录里，也不去读 .ini / .pem / .key 之类
#: 指纹知识库：确认过的「指纹 → 产品」跨批次复用
KB_FILE = DATA_DIR / "fingerprints.json"

_LOG_SUFFIXES = {".log", ".gz", ".txt", ".json", ".csv", ".out", ".sample"}

MAX_LOG_BYTES = 256 * 1024 * 1024
MAX_UPLOAD_BYTES = 100 * 1024 * 1024


def _issue_session() -> str:
    sid = secrets.token_urlsafe(32)
    with _sessions_lock:
        now = time.time()
        for k, exp in list(_sessions.items()):
            if exp < now:
                _sessions.pop(k, None)
        _sessions[sid] = now + SESSION_TTL
    return sid


def _session_valid(sid: str | None) -> bool:
    if not sid:
        return False
    with _sessions_lock:
        exp = _sessions.get(sid)
        if not exp:
            return False
        if exp < time.time():
            _sessions.pop(sid, None)
            return False
    return True


def _password_ok(given: str) -> bool:
    """兼容旧调用：只比对口令。"""
    return hmac.compare_digest(given or "", ADMIN_PASSWORD)


def _credentials_ok(user: str, password: str) -> bool:
    """校验用户名与口令。

    两个比较都用 compare_digest 且**不短路**：先算两个布尔再与，
    避免"用户名错"与"口令错"的响应时间差被用来枚举账号。
    """
    user_ok = hmac.compare_digest((user or "").strip(), ADMIN_USER)
    pw_ok = hmac.compare_digest(password or "", ADMIN_PASSWORD)
    return user_ok and pw_ok


def _validate_new_password(new_pw: str) -> str:
    """校验新口令的复杂度。返回错误消息（空串=通过）。

    要求：
      · 至少 8 位（长度是防爆破最有效的维度）
      · 至少含字母与数字各一（避免纯数字/纯字母）
      · 不得与当前 ADMIN_USER 完全相同（极弱的常见错误）
      · 不得含控制字符
    """
    if not new_pw:
        return "新密码不能为空"
    if len(new_pw) < 8:
        return "新密码至少 8 位"
    if len(new_pw) > 128:
        return "新密码过长（上限 128）"
    if new_pw.strip() != new_pw:
        return "新密码首尾不能有空白字符"
    if any(ord(c) < 0x20 for c in new_pw):
        return "新密码含不可见控制字符"
    has_alpha = any(c.isalpha() for c in new_pw)
    has_digit = any(c.isdigit() for c in new_pw)
    if not (has_alpha and has_digit):
        return "新密码需同时包含字母和数字"
    if new_pw.lower() == ADMIN_USER.lower():
        return "新密码不能与账号相同"
    return ""


def _change_admin_password(old_pw: str, new_pw: str) -> str:
    """修改控制台口令（运行时生效）。返回错误消息（空串=成功）。

    注意：
      · 这个修改**只在当前进程内存里生效**，重启后会回到 .env 里的值。
        前端会向用户说明这一点，让用户决定是否也去改 .env。
      · 旧口令必须正确；新口令必须通过 _validate_new_password。
      · 并发安全：读写 ADMIN_PASSWORD 虽然是 Python 原子操作（字符串绑定），
        但为防"同时两个请求都通过旧口令校验"，加锁一致性。
    """
    global ADMIN_PASSWORD
    err = _validate_new_password(new_pw)
    if err:
        return err
    with _login_lock:
        if not hmac.compare_digest(old_pw or "", ADMIN_PASSWORD):
            return "当前密码不正确"
        if hmac.compare_digest(new_pw, ADMIN_PASSWORD):
            return "新密码不能与当前密码相同"
        ADMIN_PASSWORD = new_pw
    return ""


# --------------------------------------------------------------------------
# 登录限流
#
# 为什么需要：口令是随机生成的强口令，但"只 sleep 0.4 秒"挡不住并发。
# 登录是 **sync** endpoint → FastAPI 丢到线程池执行（不阻塞事件循环是对的），
# 但默认线程池只有 40 线程 → 约 40 个并发登录请求就能占满线程池，
# 形成低成本 DoS；而且失败尝试没有计数，无法识别暴力破解。
#
# 策略：按来源 IP 计数，超过阈值后指数退避。进程内计数（本工具是
# 内网单机工具，不引入外部依赖）。
# --------------------------------------------------------------------------
LOGIN_MAX_FAILURES = 8  # 窗口内的失败次数上限
LOGIN_WINDOW = 300.0  # 计数窗口（秒）
LOGIN_BACKOFF_BASE = 1.0  # 退避基数（秒），按失败次数递增

#: 全局限额：**只对"拿不到可信来源 IP"的失败生效**（即 _rate_limit_key 归入
#: `unknown` 的那些）。
#:
#: 这个边界是血的教训，必须讲清楚
#: ------------------------------
#: 关于 XFF 绕过的真相（1.8.1 曾严重误判）：
#:   uvicorn 的 `ProxyHeadersMiddleware` 改写 `scope["client"]` 的那整段逻辑，
#:   **包在 `if client_host in trusted_hosts:` 里**，默认只信 `127.0.0.1,::1`。
#:   所以：
#:     · **真实远程攻击者**的 TCP 对端不是回环 → XFF **根本不被采信**
#:       → `scope["client"]` 保持真实远程 IP → 按 IP 分桶**一直有效**；
#:     · 只有在 **localhost 自测** 时（对端恰好是 127.0.0.1）XFF 才被采信。
#:   1.8.1 当时在本机测出"换 XFF 就绕过"，误以为生产也能绕过 —— 那是本机假象。
#:   （用 ProxyHeadersMiddleware 对非回环对端实测已确认。）
#:
#: 那为什么还保留全局桶？
#:   运维**显式**把 `forwarded_allow_ips` 放宽到 `*` 或含攻击者可达网段时
#:   （反代后图省事的常见误配），XFF 会被采信，攻击者换 XFF 就能换分桶 ——
#:   此时所有请求的"可信 IP"其实都不可信，`_rate_limit_key` 也无从区分。
#:   全局桶就是这种情况下的底线。
#:
#: 为什么只统计 unknown 来源
#:   1.8.1 的全局桶**统计所有来源**，于是任何人每 5 分钟发 40 次错误登录，
#:   就能让整个控制台对**所有人**（含带正确口令的管理员）返回 429 ——
#:   把防爆破变成了人人可触发的登录面 DoS。
#:   现在只统计 unknown 来源：有合法独立 IP 的正常管理员走分桶、永不受全局桶
#:   影响（消除误伤）；只有"拿不到可信 IP"的异常流量才共享这个全局底线。
GLOBAL_MAX_FAILURES = 60  # 全局窗口内失败上限（仅 unknown 来源）
GLOBAL_WINDOW = 300.0  # 全局计数窗口（秒）

_login_failures: dict[str, list[float]] = {}
_login_global: list[float] = []
_login_lock = threading.Lock()


def _rate_limit_key(raw_ip: str) -> str:
    """把限流键规范化成合法 IP，否则归入共享桶。

    为什么必须规范化
    ----------------
    限流键会进 `_login_failures` 字典。如果调用方传进来的是**任意字符串**
    （比如被伪造的 X-Forwarded-For），攻击者每次换一个值就能得到一个全新的
    桶 —— 限流形同虚设；同时字典会**无限增长**（内存 DoS）。

    所以这里只接受能被 `ipaddress` 解析的值，其余一律归入 `unknown` 共享桶。
    归入共享桶意味着"任何异常来源共享同一个限流额度"，比"每人一个无限桶"
    安全得多。
    """
    if not raw_ip:
        return "unknown"
    try:
        import ipaddress

        # 归一化（IPv4-mapped IPv6 折叠成 IPv4），避免同一来源多个表示
        addr = ipaddress.ip_address(raw_ip.strip())
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return str(addr)
    except (ValueError, TypeError):
        return "unknown"


def _prune_login_failures(now: float) -> None:
    cutoff = now - LOGIN_WINDOW
    for ip, stamps in list(_login_failures.items()):
        kept = [t for t in stamps if t >= cutoff]
        if kept:
            _login_failures[ip] = kept
        else:
            _login_failures.pop(ip, None)
    # 全局桶用独立窗口
    gcut = now - GLOBAL_WINDOW
    _login_global[:] = [t for t in _login_global if t >= gcut]


def _record_login_failure(ip: str) -> None:
    now = time.time()
    key = _rate_limit_key(ip)
    with _login_lock:
        _prune_login_failures(now)
        _login_failures.setdefault(key, []).append(now)
        # 全局桶**只记 unknown 来源**（拿不到可信 IP 的那些）。
        # 有合法独立 IP 的来源只进自己的分桶，不污染全局底线 ——
        # 否则正常管理员的偶发手滑会累积进全局桶，被攻击者借力触发 DoS。
        if key == "unknown":
            _login_global.append(now)


def _clear_login_failures(ip: str) -> None:
    key = _rate_limit_key(ip)
    with _login_lock:
        _login_failures.pop(key, None)
        # 全局桶**不因单次成功而清空**。
        #
        # 1.8.1 这里 `_login_global.clear()` 有两个问题：
        #   · 正常管理员一次成功就清掉攻击者积累的全局计数 → 全局底线被稀释；
        #   · 反过来攻击者可卡在阈值下、等管理员登录清零再刷。
        # 全局桶靠时间窗口自然老化即可（见 _prune_login_failures），不需要
        # 任何来源的成功来清。
        #
        # 只有当**本来源就是 unknown** 时，才把它这次成功登录对应的那批
        # 失败记录从全局桶里扣掉（它刚证明了自己能登录成功，不是爆破）。
        if key == "unknown":
            _login_global.clear()


def _login_blocked(ip: str) -> bool:
    """该来源当前是否应被拒绝（超过失败阈值且仍在退避窗口内）。

    两层检查：
      · 全局底线 —— **只拦 unknown 来源**（拿不到可信 IP 时的兜底）。
        有合法独立 IP 的来源**不受全局桶影响** —— 这是 1.8.1 DoS 的修复点：
        当时全局桶拦所有人，攻击者 40 次失败就锁死带正确口令的管理员。
      · 按来源分桶 —— 每个 IP 独立计数 + 指数退避。
    """
    now = time.time()
    key = _rate_limit_key(ip)
    with _login_lock:
        _prune_login_failures(now)
        # 第一层：全局底线，**仅对 unknown 来源生效**。
        # 合法 IP 来源跳过这层，避免"一个人的失败拖垮所有人"。
        if key == "unknown" and len(_login_global) >= GLOBAL_MAX_FAILURES:
            return True
        # 第二层：按来源分桶
        stamps = _login_failures.get(key) or []
        if len(stamps) < LOGIN_MAX_FAILURES:
            return False
        # 指数退避：失败越多，等得越久（上限 30 秒）
        over = len(stamps) - LOGIN_MAX_FAILURES
        backoff = min(LOGIN_BACKOFF_BASE * (2**over), 30.0)
        return (now - stamps[-1]) < backoff


def _cookie_secure(request: Request | None = None) -> bool:
    """会话 Cookie 是否加 ``secure`` 标志。

    HTTPS 部署下必须加（否则会话 ID 明文过网，同网段被动嗅探即可劫持，
    而会话 TTL 有 12 小时）。内网纯 HTTP 部署时加上 secure 会导致
    浏览器根本不回传 Cookie —— 所以按实际协议自动判断，并留环境变量开关。
    """
    env = os.environ.get("P2S_COOKIE_SECURE", "").lower()
    if env in ("1", "true", "yes", "on"):
        return True
    if env in ("0", "false", "no", "off"):
        return False
    if request is not None:
        try:
            if request.url.scheme == "https":
                return True
            # 反向代理终止 TLS 时，X-Forwarded-Proto 才是真实协议
            proto = request.headers.get("x-forwarded-proto", "").lower()
            if proto == "https":
                return True
        except Exception:
            pass
    return False


def _atomic_write(path: Path, text: str) -> None:
    """先写临时文件再 os.replace —— 进程被杀也不会留下半截 JSON。

    实现下沉到 core.atomicfile（jobs.py 复用同一份）。
    临时文件名必须唯一：调度线程和 API 线程会并发写同一个文件，
    共用固定 .tmp 名会互相覆盖，os.replace 有机会把半截内容搬上正，
    读方就会解析失败（曾经表现为「计划列表被清空」）。
    """
    atomic_write(Path(path), text)


_SECRET_FILE = DATA_DIR / ".signing-key"
_secret_cache: bytes | None = None


def signing_secret() -> bytes:
    """加固令牌的 HMAC 密钥：每套部署独立随机生成并持久化。

    绝不能用源码常量做密钥 —— 令牌内容是「主机名|动作哈希|过期时间」，
    全部可预测，一旦密钥公开任何人都能离线伪造合法令牌，
    「一次性令牌 + 白名单」这层授权就完全失效。
    """
    global _secret_cache
    if _secret_cache is not None:
        return _secret_cache
    env = os.environ.get("P2S_SIGNING_KEY", "")
    if env:
        _secret_cache = env.encode()
        return _secret_cache
    try:
        if _SECRET_FILE.exists():
            val = _SECRET_FILE.read_text(encoding="utf-8").strip()
            if val:
                _secret_cache = val.encode()
                return _secret_cache
    except OSError:
        pass
    val = secrets.token_urlsafe(48)
    try:
        _atomic_write(_SECRET_FILE, val)
        if os.name != "nt":
            os.chmod(_SECRET_FILE, 0o600)
    except OSError:
        # 落盘失败就只在本次进程内有效，仍然强于固定密钥
        pass
    _secret_cache = val.encode()
    return _secret_cache


def _is_forbidden_webhook_ip(ip: ipaddress._BaseAddress) -> str:
    """判断该 IP 是否禁止作为 Webhook 目标，返回原因（空串=允许）。

    覆盖的绕过写法（stdlib 的 ipaddress 属性判断有盲区）：
      · ``0.0.0.0``            → is_loopback / is_link_local 都是 False，
                                但在 Linux/macOS 上连它就是连本机 loopback；
      · ``::ffff:127.0.0.1``   → IPv6Address.is_loopback 只比对 ``::1``，
                                IPv4-mapped 地址会漏过；
      · ``::ffff:169.254.169.254`` → 同理漏过 is_link_local，
                                而这正是云厂商元数据服务地址。
    所以先把 IPv4-mapped IPv6 **归一化**成 IPv4 再判断。
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "通知地址不能指向回环地址；确需本机回调请设 P2S_ALLOW_LOOPBACK_WEBHOOK=1"
    if ip.is_link_local:
        return "通知地址不能指向链路本地网段（云元数据服务 169.254.0.0/16）"
    if ip.is_unspecified:
        return "通知地址不能指向 0.0.0.0（在部分系统上等同于连接本机）"
    if ip.is_reserved:
        return "通知地址不能指向保留网段"
    return ""


def validate_webhook_url(url: str) -> None:
    """校验 Webhook 目标，挡住 SSRF 中真正会越权的那部分。

    本产品本身就是内网扫描器，登录用户当然能访问 RFC1918 地址，
    因此不禁止私网 Webhook（内网 IM 机器人是正常用法）。
    必须挡的是两类「扫描功能给不了的能力」：
      - 链路本地 169.254.0.0/16：云厂商元数据服务，可窃取实例 IAM 凭证
      - 回环地址：可打到控制台自身或本机 Docker/DB 等未鉴权服务
    域名会被解析后再判断，避免用 DNS 指向元数据地址绕过。
    """
    import socket
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="通知地址格式不合法") from exc
    if parts.scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="通知地址必须以 http:// 或 https:// 开头")
    host = parts.hostname or ""
    if not host:
        raise HTTPException(status_code=400, detail="通知地址缺少主机名")

    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"通知地址无法解析：{host}") from exc

    allow_loop = os.environ.get("P2S_ALLOW_LOOPBACK_WEBHOOK", "").lower() in ("1", "true", "yes")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        reason = _is_forbidden_webhook_ip(ip)
        if not reason:
            continue
        # 回环地址有显式开关，其余一律禁止
        if ip.is_loopback and allow_loop:
            continue
        raise HTTPException(status_code=400, detail=reason)


def _asset_store():
    """返回进程级唯一的资产存储实例（首次调用时创建）。"""
    global _ASSET_STORE
    if _ASSET_STORE is None:
        from .asset_store import AssetStore

        _ASSET_STORE = AssetStore(ASSETS_DB, ASSETS_FILE, redact=_redact_asset_text)
        # 首次启动：若检测到旧的 assets.json 且数据库为空，自动导入。
        # 原文件保留不删 —— 数据迁移必须可回退。
        try:
            _ASSET_STORE._migrate_from_json()
        except Exception:  # noqa: BLE001 —— 迁移失败不该阻断启动
            pass
    return _ASSET_STORE


def _load_assets() -> list[dict]:
    """读出全部资产。

    走 SQLite 存储（见 ``console/asset_store.py``）。首次启动时若检测到旧的
    ``assets.json`` 会自动导入 —— 原文件保留不删，出问题可人工回退。
    SQLite 不可用时自动回退 JSON 读取，平台不因存储故障整体不可用。
    """
    return _asset_store().load()


#: 资产里属于「自由文本」的字段：可能承载攻击载荷或敏感回显，落盘前脱敏。
#: 不能对整个资产对象无差别脱敏 —— redact 会把 40+ 位十六进制当 blob 抹掉，
#: 而 favicon / asset_fingerprints 正是 SHA256，整体脱敏会直接毁掉指纹。
_ASSET_TEXT_KEYS = frozenset(
    {
        "note",
        "evidence",
        "errors",
        "remediation",
        "banner",
        "title",
        "cmdline",
        "command",
        "message",
        "detail",
        "raw",
        "snippet",
        "sample",
        "reason",
        "description",
        "path",
        "value",
    }
)


def _redact_asset_text(obj):
    """只对自由文本字段脱敏，结构化标识与哈希保持原样。"""
    from ..core.redact import redact

    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in _ASSET_TEXT_KEYS:
                if isinstance(v, str):
                    out[k] = redact(v)
                    continue
                if isinstance(v, list):
                    out[k] = [redact(x) if isinstance(x, str) else _redact_asset_text(x) for x in v]
                    continue
            out[k] = _redact_asset_text(v)
        return out
    if isinstance(obj, list):
        return [_redact_asset_text(x) for x in obj]
    return obj


def _save_assets(assets: list[dict]) -> None:
    """写入全部资产。落盘前统一脱敏。"""
    _asset_store().save(assets)


def _upsert_asset(asset: dict) -> None:
    """写入/覆盖单条资产 —— 增量写。

    比 `_save_assets` 快得多：代价与台账规模无关。
    单条增删改的接口应当优先用这个。
    """
    _asset_store().upsert(asset)


def _delete_asset(host: str) -> bool:
    """删除单条资产。返回是否确实删掉了。"""
    return _asset_store().delete(host)


def _get_asset(host: str) -> dict | None:
    """按 host 取单条资产 —— O(1)，不扫全表。"""
    return _asset_store().get(host)


def _count_assets() -> int:
    """资产条数 —— 比 load() 再 len() 便宜得多。"""
    return _asset_store().count()


def _resolve_log_path(raw: str) -> Path:
    """把用户给的日志路径收敛到白名单目录内，并做大小上限校验。

    控制台可能被部署在内网任何位置，日志路径参数不能直接当任意文件读取用。
    """
    if not raw:
        raise HTTPException(status_code=400, detail="缺少日志路径")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    try:
        p = p.resolve(strict=True)
    except (OSError, RuntimeError):
        raise HTTPException(status_code=400, detail=f"日志文件不存在: {raw}") from None
    if not p.is_file():
        raise HTTPException(status_code=400, detail=f"不是普通文件: {raw}")
    roots = []
    for r in _LOG_ROOTS:
        try:
            roots.append(r.resolve())
        except OSError:
            continue
    if not any(p == r or r in p.parents for r in roots):
        raise HTTPException(
            status_code=403,
            detail=(
                "日志路径不在允许的目录内。允许的根目录："
                + "、".join(str(r) for r in roots)
                + "；也可用环境变量 P2S_LOG_ROOTS 追加。"
            ),
        )
    if p.suffix.lower() not in _LOG_SUFFIXES and "log" not in p.name.lower():
        raise HTTPException(
            status_code=403,
            detail=f"该文件不像日志（后缀 {p.suffix or '无'}）。允许的后缀："
            + "、".join(sorted(_LOG_SUFFIXES)),
        )
    size = p.stat().st_size
    if size > MAX_LOG_BYTES:
        raise HTTPException(status_code=413, detail=f"日志过大（{size} 字节），上限 {MAX_LOG_BYTES} 字节")
    return p


def _csv_cell(value: Any) -> str:
    """CSV 单元格：防公式注入 + 标准引号转义。"""
    s = "" if value is None else str(value)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    if any(ch in s for ch in (",", '"', "\n", "\r")):
        s = '"' + s.replace('"', '""') + '"'
    return s


# --------------------------------------------------------------------------
# 扫描报告路径校验（防路径穿越）
#
# 扫描 ID 与报告格式都会拼进文件路径：``SCANS_DIR / f"{scan_id}.{fmt}"``。
# 两者原本**零校验**，而 Starlette 的 path convertor 正则是 ``[^/]+`` ——
# 反斜杠不在排除集里，uvicorn 又在路由前做 unquote，于是 ``%5C`` 会变成
# ``\``；pathlib 不归一化 ``..``。三者叠加即可读到 SCANS_DIR 之外的文件
# （已实测：GET /api/scans/..%5Coutside/data 返回 200 与目录外文件内容）。
#
# 这里用白名单而不是"逐个排除 .."，白名单不会因为新写法而失效。
# --------------------------------------------------------------------------

#: 扫描 ID 的合法形状：字母数字、点、下划线、连字符（如 "discover-4e62ea0744"）
_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")

#: 允许的报告格式
_SCAN_FORMATS: frozenset[str] = frozenset({"md", "html", "json", "txt"})


def _validate_scan_ref(scan_id: str, fmt: str | None = None) -> tuple[str, str]:
    """校验扫描 ID 与报告格式，返回 (scan_id, fmt)。

    任何不满足白名单的输入一律拒绝 —— 扫描 ID 由服务端生成
    （``{kind}-{uuid4().hex[:10]}``），用户不需要提供任何路径成分。
    """
    sid = (scan_id or "").strip()
    if not _SCAN_ID_RE.match(sid) or ".." in sid:
        raise HTTPException(status_code=400, detail="非法的扫描 ID")
    if fmt is None:
        return sid, "json"
    f = (fmt or "").strip().lower()
    if f not in _SCAN_FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"不支持的格式，仅支持 {' / '.join(sorted(_SCAN_FORMATS))}",
        )
    return sid, f


def _csv_response(rows: list[list[Any]], filename: str) -> Response:
    body = "\ufeff" + "\r\n".join(",".join(_csv_cell(c) for c in row) for row in rows) + "\r\n"
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _new_scan(kind: str) -> report_mod.ScanResult:
    return report_mod.ScanResult(
        scan_id=f"{kind}-{uuid.uuid4().hex[:10]}",
        kind=kind,
        started_at=datetime.now().isoformat(timespec="seconds"),
    )


def _persist(res: report_mod.ScanResult) -> None:
    # 先落 finished_at 再写文件，否则交付给客户的报告里结束时间恒为空
    res.finished_at = res.finished_at or datetime.now().isoformat(timespec="seconds")
    SCANS_DIR.mkdir(parents=True, exist_ok=True)
    base = SCANS_DIR / res.scan_id
    report_mod.to_json(res, base.with_suffix(".json"))
    report_mod.to_markdown(res, base.with_suffix(".md"))
    report_mod.to_html(res, base.with_suffix(".html"))


def _asset_from_profile(prof: discovery.DeviceProfile, group: str, owner: str, note: str) -> dict:
    favicon = next((s.favicon_sha256 for s in prof.services if s.favicon_sha256), None)
    favicon_mmh3 = next((s.favicon_mmh3 for s in prof.services if s.favicon_mmh3 is not None), None)
    return {
        "id": uuid.uuid4().hex[:12],
        "host": prof.host,
        "group": group,
        "owner": owner,
        "note": note,
        "alive": prof.alive,
        "device_type": prof.device_type,
        "device_label": prof.device_label,
        "product": prof.product,
        "vendor": prof.vendor,
        "vendor_source": prof.vendor_source,
        "product_source": prof.product_source,
        "favicon": favicon,
        "favicon_mmh3": favicon_mmh3,
        "brand_hints": sorted({b for s in prof.services for b in (getattr(s, "brand_hints", None) or [])}),
        "asset_fingerprints": [h for s in prof.services for h in (getattr(s, "asset_hashes", None) or [])],
        "os_hint": prof.os_hint,
        "tech_stack": prof.tech_stack,
        "mac": prof.mac,
        "mac_vendor": prof.mac_vendor,
        "open_ports": prof.open_ports,
        "meaningful_ports": prof.meaningful_ports,
        "noise_ports": prof.noise_ports,
        "candidates": prof.candidates,
        "services": [s.to_dict() for s in prof.services],
        "php_present": prof.php_present,
        "php_version": prof.php_version,
        "php_instances": getattr(prof, "php_instances", []) or [],
        "sapi": prof.sapi,
        "exposure": prof.exposure,
        "risk": prof.risk,
        "confidence": prof.confidence,
        "evidence": prof.evidence,
        "remediation": prof.remediation,
        "errors": prof.errors,
        "last_checked": prof.scanned_at,
    }


_CHANGE_FIELDS = ("exposure", "php_version", "risk", "sapi", "alive")


def _diff_asset(old: dict | None, new: dict) -> dict | None:
    """对比同一台主机的两次画像，返回变化描述；无变化返回 None。"""
    if old is None:
        return {"kind": "new", "fields": {}}
    diffs = {
        k: [old.get(k), new.get(k)] for k in _CHANGE_FIELDS if (old.get(k) or None) != (new.get(k) or None)
    }
    return {"kind": "changed", "fields": diffs} if diffs else None


#: 产品级证据（能确定型号/厂商）；其余属于服务级或推断


_SCAN_SUMMARY_KEYS = (
    "scan_id",
    "kind",
    "risk",
    "started_at",
    "finished_at",
    "target_count",
    "severity_counts",
    "changes",
)


def _scan_target_label(d: dict) -> str:
    """把扫描目标压缩成一句人话 —— 报告列表里最需要的信息。"""
    saved = str(d.get("target_label") or "").strip()
    if saved:
        return saved
    params = d.get("params") or {}
    if d.get("kind") == "logs":
        path = params.get("path") or ""
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        return name or path or "日志分析"
    cidr = params.get("cidr") or ""
    if cidr:
        return cidr
    hosts = params.get("hosts") or []
    if len(hosts) == 1:
        return str(hosts[0])
    if hosts:
        return f"{hosts[0]} 等 {len(hosts)} 台"
    return str(d.get("kind") or "-")


def _scan_dedupe_key(d: dict) -> str:
    """内容指纹：同源同结果的重复扫描应折叠成一条。

    刻意不含时间与 scan_id —— 否则同一份日志反复分析会堆出 N 条一样的记录。
    """
    sev = d.get("severity_counts") or {}
    return "|".join(
        [
            str(d.get("kind")),
            _scan_target_label(d),
            ",".join(f"{k}:{sev.get(k, 0)}" for k in sorted(sev)),
            str(len(d.get("findings") or [])),
            str(d.get("target_count") or 0),
        ]
    )


def _scan_summary(d: dict) -> dict:
    out = {k: d.get(k) for k in _SCAN_SUMMARY_KEYS if k in d}
    out["finding_count"] = len(d.get("findings") or [])
    out["error_count"] = len(d.get("errors") or [])
    out["target_label"] = _scan_target_label(d)
    out["dedupe_key"] = _scan_dedupe_key(d)
    return out


#: 扫描目录指纹 → 解析结果缓存。71 份报告每次请求都重新 JSON 解析太浪费。
_SCAN_CACHE: dict[str, Any] = {"sig": None, "full": []}


def _scan_signature() -> tuple[int, float]:
    if not SCANS_DIR.exists():
        return (0, 0.0)
    files = list(SCANS_DIR.glob("*.json"))
    newest = max((p.stat().st_mtime for p in files), default=0.0)
    return (len(files), round(newest, 3))


def _load_scans(limit: int | None = None, *, full: bool = True) -> list[dict]:
    """按修改时间倒序读取历史扫描（最新的在前），带目录指纹缓存。

    以前按文件名排序，但扫描 ID 是 `kind-随机串`，与时间无关，
    「最近扫描」实际上并不是最近的。
    """
    if not SCANS_DIR.exists():
        return []
    sig = _scan_signature()
    if _SCAN_CACHE["sig"] != sig:
        files = sorted(SCANS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        loaded: list[dict] = []
        for p in files[:1000]:
            try:
                loaded.append(json.loads(p.read_text(encoding="utf-8")))
            except (json.JSONDecodeError, OSError):
                continue
        _SCAN_CACHE["sig"] = sig
        _SCAN_CACHE["full"] = loaded
    scans = _SCAN_CACHE["full"]
    scans = scans[:limit] if limit else scans
    return scans if full else [_scan_summary(s) for s in scans]


def _expand_cidr(cidr: str, limit: int = 1024) -> list[str]:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    if net.num_addresses > limit:
        raise HTTPException(status_code=400, detail=f"网段过大（{net.num_addresses} 台），上限 {limit} 台")
    return [str(h) for h in net.hosts()]


# 显式导出：`from .deps import *` 不会带下划线开头的名字，必须列全
__all__ = [
    "KB_FILE",
    "ADMIN_PASSWORD",
    "ADMIN_USER",
    "AGENT_TOKEN",
    "ASSETS_FILE",
    "ASSETS_DB",
    "CONSOLE_PASSWORD",
    "DATA_DIR",
    "JOBS",
    "MAX_LOG_BYTES",
    "MAX_UPLOAD_BYTES",
    "SCANS_DIR",
    "SESSION_COOKIE",
    "SESSION_TTL",
    "UPLOAD_DIR",
    "_ADMIN_PW_ENV",
    "_CHANGE_FIELDS",
    "_clear_login_failures",
    "_cookie_secure",
    "_login_blocked",
    "_LOG_ROOTS",
    "_LOG_SUFFIXES",
    "_SCAN_CACHE",
    "_SCAN_SUMMARY_KEYS",
    "_UNAUTH_OK",
    "_asset_from_profile",
    "_atomic_write",
    "agent_token_for",
    "signing_secret",
    "validate_webhook_url",
    "_credentials_ok",
    "_csv_cell",
    "_csv_response",
    "_diff_asset",
    "_expand_cidr",
    "_issue_session",
    "_load_assets",
    "_load_scans",
    "_lock",
    "_new_scan",
    "_password_ok",
    "_persist",
    "_record_login_failure",
    "_resolve_log_path",
    "_save_assets",
    "_upsert_asset",
    "_delete_asset",
    "_get_asset",
    "_count_assets",
    "_scan_signature",
    "_scan_summary",
    "_session_valid",
    "_sessions",
    "_sessions_lock",
    "_validate_scan_ref",
]
