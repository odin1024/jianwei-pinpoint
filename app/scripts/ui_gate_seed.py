"""UI 门禁的公共设施：登录、自备数据、清理。

为什么要有这个模块
------------------
UI 门禁要断言"表格里有行时渲染是否正确"、"抽屉里的证据行能否键盘触发"。
但**数据从哪来**是个长期问题：

· 开发机上 `p2s-data/` 里有数据 → 门禁通过；
· CI runner 上数据目录是空的 → 门禁报 `no-dev` / `no-host` 失败。

看起来像"功能坏了"，其实是**门禁依赖了环境**。这类门禁有两个害处：
  1. 在 CI 上稳定误报，把真正的问题淹没在噪声里（实测连挂 8 轮 CI）；
  2. 在开发机上**测不到**真正的问题 —— 因为有数据时那些断言根本没走到。

所以门禁必须**自己造前置条件**：需要数据就建，测完就删，
只删自己建的那些，绝不碰环境里已有的。

各门禁的具体需求不同（资产 / 设备发现结果），但"登录 + 建 + 删"这套骨架相同，
所以抽到这里共用，避免每个脚本各写一遍（各写一遍 = 各错一遍）。
"""

from __future__ import annotations

import http.cookiejar
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

#: 默认控制台地址（与 CI、本地一致）
BASE = "http://127.0.0.1:18080"

#: 门禁临时数据统一用 127.0.0.x 的高位地址 —— 环回段且不常用，
#: 不会撞上任何真实服务；用文档段（203.0.113.x）反而可能让某些探测器误判。
SEED_GROUP = "ui-gate"

#: 资产台账用的临时主机
SEED_HOSTS = ["127.0.0.71", "127.0.0.72", "127.0.0.73"]

#: 设备发现结果用的临时主机（要能被识别成"设备"，所以带上厂商特征）
SEED_DEVICE_HOSTS = ["127.0.0.81", "127.0.0.82"]


def credentials_json() -> str:
    """读取门禁用的登录凭据（与各门禁脚本的约定一致）。"""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _console_auth import credentials_json as _cj

    return _cj()


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
_JAR = http.cookiejar.CookieJar()
_OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(_JAR))


def http(method: str, path: str, body: dict | None = None) -> tuple[int, str]:
    """极简 HTTP 调用（带 Cookie，不引第三方依赖）。"""
    url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with _OPENER.open(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def login() -> bool:
    """登录并保持会话。返回是否成功。"""
    # 登录页启用验证码：先取题解题再提交
    from _console_auth import login_payload

    code, body = http("POST", "/api/login", login_payload(BASE))
    if code != 200:
        print(f"  [WARN] 门禁登录失败 HTTP {code}: {body[:120]}")
        return False
    return True


def existing_hosts() -> set[str]:
    code, body = http("GET", "/api/assets")
    if code != 200:
        print(f"  [WARN] 读取资产失败 HTTP {code}（登录态可能无效）")
        return set()
    return {a.get("host") for a in json.loads(body).get("assets", [])}


# ---------------------------------------------------------------------------
# 资产台账数据
# ---------------------------------------------------------------------------
def seed_assets(hosts: list[str] | None = None, note: str = "门禁临时数据") -> list[str]:
    """确保资产台账里有指定主机，返回**本次新建**的 host 列表（供清理）。

    只返回新建的：清理时按这个列表删，不会误删环境里原有的资产。
    """
    login()
    before = existing_hosts()
    hosts = hosts or SEED_HOSTS
    created: list[str] = []
    for host in hosts:
        if host in before:
            continue
        code, _ = http("POST", "/api/assets", {"host": host, "group": SEED_GROUP, "note": note})
        if code in (200, 201):
            created.append(host)
    print(f"  门禁自备资产：新建 {len(created)} 台（原有 {len(before)} 台）")
    return created


def cleanup_assets(created: list[str]) -> None:
    """只删自己建的资产。"""
    for host in created:
        http("DELETE", f"/api/assets?host={urllib.parse.quote(host)}")
    if created:
        print(f"  已清理门禁临时资产 {len(created)} 台")


# ---------------------------------------------------------------------------
# 设备发现结果
# ---------------------------------------------------------------------------
def seed_devices(hosts: list[str] | None = None) -> list[str]:
    """造出「设备发现」页要显示的设备卡片。

    设备发现结果来自扫描任务，不是台账资产 —— 门禁没法直接"新增一行"，
    所以走真实的任务接口跑一次轻量发现。地址用环回高位段，
    扫描会很快收敛（这些地址在 CI runner 上都没有服务）。

    返回本次用到的 host 列表（供清理）。
    """
    hosts = hosts or SEED_DEVICE_HOSTS
    login()
    code, body = http(
        "POST",
        "/api/jobs",
        {"kind": "discover", "hosts": hosts, "group": SEED_GROUP, "quick": True, "save": True},
    )
    if code not in (200, 201):
        print(f"  [WARN] 设备发现任务提交失败 HTTP {code}: {body[:120]}")
        return []
    print(f"  门禁自备设备：已提交发现任务（{', '.join(hosts)}）")
    return hosts


def wait_for_discover(hosts: list[str], timeout: float = 90.0) -> bool:
    """等设备发现任务跑完，返回是否成功。"""
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        code, body = http("GET", "/api/assets")
        if code == 200:
            got = {a.get("host") for a in json.loads(body).get("assets", [])}
            if hosts and not set(hosts) - got:
                return True
        time.sleep(2)
    return False


# ---------------------------------------------------------------------------
# 任务
# ---------------------------------------------------------------------------
def seed_job(hosts: list[str] | None = None) -> str:
    """建一条任务，让任务列表里有东西可删。

    返回任务 id（失败时返回空串）。
    用 discover 而不是 host：host 是本地取证，跑起来慢且依赖本机环境，
    discover 对环回地址会很快收敛。
    """
    login()
    code, body = http(
        "POST",
        "/api/jobs",
        {
            "kind": "discover",
            "hosts": hosts or ["127.0.0.91"],
            "group": SEED_GROUP,
            "quick": True,
            "save": False,
        },
    )
    if code not in (200, 201):
        print(f"  [WARN] 门禁任务创建失败 HTTP {code}: {body[:120]}")
        return ""
    try:
        job_id = json.loads(body).get("id", "")
    except json.JSONDecodeError:
        job_id = ""
    print(f"  门禁自备任务：{job_id or '(id 未返回)'}")
    return job_id


def cleanup_job(job_id: str) -> None:
    """删掉门禁自己建的任务。"""
    if not job_id:
        return
    http("DELETE", f"/api/jobs/{job_id}")
