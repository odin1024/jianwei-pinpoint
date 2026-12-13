"""PHP 版本 -> php2shell 修复状态判定。

数据来源：PHP 官方 2026-10-21 安全公告
https://www.php.net/archive/2026.php#2026-10-21-5
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

#: 各维护分支的已修复版本
FIXED_RELEASES: dict[str, str] = {
    "8.2": "8.2.35",
    "8.3": "8.3.36",
    "8.4": "8.4.27",
    "8.5": "8.5.12",
}

#: 开发中分支（含修复但为 RC，不建议上生产）
DEV_BRANCHES: frozenset[str] = frozenset({"8.6"})

#: 官方已停止安全维护的最高分支（需依赖发行版 / LTS 回补）
LAST_SUPPORTED_BRANCH = "8.2"

#: 官方已 EOL 的分支，PHP 团队仅提供 7.4 / 8.0 / 8.1 最小源码回补
EOL_BACKPORT_BRANCHES: frozenset[str] = frozenset({"7.4", "8.0", "8.1"})

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:[-.]?([A-Za-z0-9.\-]+))?")


class Status:
    """判定结果状态。"""

    PATCHED = "patched"
    VULNERABLE = "vulnerable"
    EOL_UNPATCHABLE = "eol_unpatchable"
    EOL_BACKPORT_AVAILABLE = "eol_backport_available"
    DEV = "dev_branch"
    UNKNOWN = "unknown"


#: 状态 → 客户可读中文。**报告/界面一律用它**，不要把内部英文枚举直接暴露给客户
#: （曾经 HTML 报告的「版本判定」列直接印 `vulnerable` / `patched`，
#:  交付物里出现内部枚举名，读者不知道那是什么意思）。
STATUS_LABELS = {
    Status.PATCHED: "已修复",
    Status.VULNERABLE: "受影响",
    Status.EOL_UNPATCHABLE: "已停止维护（无修复）",
    Status.EOL_BACKPORT_AVAILABLE: "已停止维护（可回移）",
    Status.DEV: "开发版（不可判定）",
    Status.UNKNOWN: "无法判定",
}


def status_label(status: str | None) -> str:
    """把状态枚举翻成中文；未知值原样返回（不吞信息），空值返回 "-"。"""
    if not status:
        return "-"
    return STATUS_LABELS.get(status, str(status))


#: 需要处置的全部状态 —— **唯一来源**。
#: 历史问题：``hostcheck.enumerate_php_installs`` 只判 ``== "vulnerable"``，
#: 而容器路径与 Agent 路径用的是完整集合，于是同一台装 EOL PHP 的机器，
#: 本机取证说"无法判定 / 低风险"，Agent 上报却说"已确认受影响"。
#: 口径必须只有一处。
NEEDS_ACTION_STATUSES: frozenset[str] = frozenset(
    {
        Status.VULNERABLE,
        Status.EOL_UNPATCHABLE,
        Status.EOL_BACKPORT_AVAILABLE,
    }
)


def needs_action(status: str | None) -> bool:
    """该状态是否需要处置（版本判定口径的唯一入口）。"""
    return status in NEEDS_ACTION_STATUSES


#: 运行时补丁标志的取值形态 → 布尔含义。
#: 该 ini 指令只在含 2026-10-21 修复的 PHP 里存在：
#:   bool(false)      → 指令不存在 → 未打补丁
#:   string(0) ""     → 指令存在但未设值 → 已打补丁
#:   string(N) "120"  → 指令存在且有值 → 已打补丁（用户自己设的）
#: 判定必须**严格等值**，不能用子串搜索：PHP 把警告打到 stdout 时
#: 输出里会混入 "null" / "false" 之类的字样，子串匹配会把真正的
#: bool(false) 误判成 True —— 那等于把一台未修复的机器判成已修复。
_PATCH_FLAG_FALSE = "bool(false)"
_PATCH_FLAG_TRUE_PREFIX = "string("
_PATCH_FLAG_TRUE_RE = re.compile(r'^string\(\d+\)\s+".*"\s*$')


def parse_patch_flag(raw: str | None) -> bool | None:
    """解析运行时补丁标志，归一为 True/False/None。

    接受三种形态（来源不同，语义一致）：
      1. `var_dump` 输出 —— shell/PowerShell 采集脚本用：
         `bool(true)` / `bool(false)` / `null`
      2. **JSON 布尔** —— hostcheck 的 Python 路径产出：
         `True` / `False`（`str(bool)` 的结果）
      3. `var_export` 形态 —— `''` 或 `"值"`

    返回 True=指令存在（补丁已编入）、False=指令不存在、None=读不到/无法判定。

    为什么必须支持第 2 种
    --------------------
    `hostcheck` 产出的 `patch_flag` 是**布尔值**，经 `str()` 后是 `"True"` /
    `"False"`。之前这里不认这两个形态 → 一律返回 None → **hostcheck 路径
    （控制台本地取证、CLI p2s host）的补丁标志整条静默失效**，
    `apply_patch_flag` 的降级分支永远不执行。

    实测确认：修之前 `parse_patch_flag("False")` 与 `parse_patch_flag("True")`
    都返回 None。
    """
    got = (raw or "").strip()
    if not got:
        return None
    if got == _PATCH_FLAG_FALSE:
        return False
    if got == "null":
        # 指令不存在时某些版本会输出 null —— 但这也可能是"读错了目标"，
        # 无法区分，故返回 None（未知），不猜。
        return None
    if got.startswith(_PATCH_FLAG_TRUE_PREFIX) and _PATCH_FLAG_TRUE_RE.match(got):
        return True
    # JSON / Python 布尔形态（hostcheck 路径）：str(True) / str(False)
    if got == "False":
        return False
    if got == "True":
        return True
    # var_export 形态：'' 或 "值"
    if got == "''" or got == '""':
        return True
    return None


def apply_patch_flag(verdict: Verdict, patch_flag: bool | None) -> Verdict:
    """把运行时补丁标志并入版本判定 —— **所有路径共用的唯一实现**。

    原则：**标记是证据，版本号是声明**。标记比版本号硬：
      · 标记说「存在」而版本号说「低于基线」→ 判已修复（发行版回移了补丁，
        版本号没升是常态）；
      · 标记说「不存在」而版本号说「已达基线」→ 两者矛盾，**降级为 unknown**，
        绝不直接判已修复（否则版本号被改过就等于骗过检测）。

    历史问题：这条逻辑只在 hostcheck 里实现，Agent 上报路径（生产主力路径）
    把 patch_flag 整个丢掉了，导致发行版回移补丁 → 误报、版本号造假 → 漏报。
    """
    if patch_flag is None:
        return verdict
    if patch_flag and verdict.status != Status.PATCHED:
        return Verdict(
            version=verdict.version,
            status=Status.PATCHED,
            branch=verdict.branch,
            fixed_release=verdict.fixed_release,
            confidence=max(verdict.confidence, 0.9),
            reason=(f"运行时补丁标志存在 → 判定补丁已编入二进制（原判定：{verdict.reason}）"),
        )
    if not patch_flag and verdict.status == Status.PATCHED:
        return Verdict(
            version=verdict.version,
            status=Status.UNKNOWN,
            branch=verdict.branch,
            fixed_release=verdict.fixed_release,
            confidence=0.5,
            reason=("版本号显示已修复，但运行时补丁标志不存在，两者矛盾 → 降级为无法判定，需人工核对"),
        )
    return verdict


@dataclass
class Verdict:
    """单个版本的判定结论。"""

    version: str
    status: str
    branch: str | None
    fixed_release: str | None
    confidence: float
    reason: str

    @property
    def needs_action(self) -> bool:
        return needs_action(self.status)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["needs_action"] = self.needs_action
        return d


#: 真正的上游预发布标识。发行版修订号（-1ubuntu1 / -1.el9 / -1kylin1）不在此列，
#: 它们不改变上游版本序，必须落到正常版本比较，否则 Debian/RHEL/麒麟 上
#: 一台真 vulnerable 的机器会被误判成「开发分支」而被降级到接近已修复。
_PRERELEASE_RE = re.compile(r"^(?:RC|alpha|beta|dev|pre|preview)\d*", re.IGNORECASE)


def parse_version(raw: str | None) -> tuple[int, int, int, str | None] | None:
    """从任意字符串中提取 PHP 版本号。

    支持 '8.5.12'、'PHP/8.4.27'、'8.3.36-1'、'8.2.35RC1'、
    '8.2.35-1ubuntu1'、'8.3.36-1.el9'、'8.2.35-1kylin1' 等形态。

    返回的第 4 元素只表示「上游预发布标识」；发行版修订号返回 None，
    因为它是打包序号，不代表该 PHP 是预发布版本。
    """
    if not raw:
        return None
    m = _VERSION_RE.search(str(raw))
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    raw_suffix = m.group(4)
    suffix: str | None = None
    if raw_suffix:
        pm = _PRERELEASE_RE.match(raw_suffix)
        if pm:
            token = pm.group(0)
            suffix = "RC" if token.upper().startswith("RC") else token.lower()
    return major, minor, patch, suffix


def _cmp(version: tuple[int, int, int, str | None], target: str) -> int:
    tv = parse_version(target)
    assert tv is not None
    a = (version[0], version[1], version[2])
    b = (tv[0], tv[1], tv[2])
    return (a > b) - (a < b)


def classify(raw_version: str | None, *, prerelease_is_dev: bool = True) -> Verdict:
    """判定一个 PHP 版本相对 php2shell 修复基线的状态。"""
    parsed = parse_version(raw_version)
    if parsed is None:
        return Verdict(
            version=str(raw_version or ""),
            status=Status.UNKNOWN,
            branch=None,
            fixed_release=None,
            confidence=0.0,
            reason="未能解析出版本号",
        )

    major, minor, patch, suffix = parsed
    branch = f"{major}.{minor}"

    # 预发布 / RC 版本
    if suffix and prerelease_is_dev:
        return Verdict(
            version=f"{major}.{minor}.{patch}",
            status=Status.DEV,
            branch=branch,
            fixed_release=None,
            confidence=0.9,
            reason=f"检测到预发布版本标识 '{suffix}'，不可用于生产",
        )

    # 8.1 及更早
    if branch in EOL_BACKPORT_BRANCHES or (major, minor) < (8, 2):
        if branch in EOL_BACKPORT_BRANCHES:
            reason = (
                f"PHP {branch} 已停止官方安全维护；PHP 团队提供最小源码回补，"
                "但更推荐使用发行版/LTS 厂商的补丁或升级到 8.3+"
            )
            status = Status.EOL_BACKPORT_AVAILABLE
        else:
            reason = f"PHP {branch} 已 EOL，官方无补丁可用，必须依赖发行版回补或立即升级"
            status = Status.EOL_UNPATCHABLE
        return Verdict(
            version=f"{major}.{minor}.{patch}",
            status=status,
            branch=branch,
            fixed_release=None,
            confidence=0.95,
            reason=reason,
        )

    # 开发中分支
    if branch in DEV_BRANCHES:
        return Verdict(
            version=f"{major}.{minor}.{patch}",
            status=Status.DEV,
            branch=branch,
            fixed_release=None,
            confidence=0.8,
            reason=f"PHP {branch} 为开发中分支，不建议用于生产",
        )

    # 受支持分支
    fixed = FIXED_RELEASES.get(branch)
    if fixed is None:
        return Verdict(
            version=f"{major}.{minor}.{patch}",
            status=Status.UNKNOWN,
            branch=branch,
            fixed_release=None,
            confidence=0.4,
            reason=f"未收录的分支 {branch}，需人工确认",
        )

    cmp_result = _cmp(parsed, fixed)
    if cmp_result >= 0:
        return Verdict(
            version=f"{major}.{minor}.{patch}",
            status=Status.PATCHED,
            branch=branch,
            fixed_release=fixed,
            confidence=0.95,
            reason=f"已修复基线 {fixed} 及以上",
        )
    return Verdict(
        version=f"{major}.{minor}.{patch}",
        status=Status.VULNERABLE,
        branch=branch,
        fixed_release=fixed,
        confidence=0.95,
        reason=f"低于修复基线 {fixed}，受影响",
    )
