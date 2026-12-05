"""Agent 路由：采集脚本下载 / 上报入口 / 主机报告归一化。

从 app.py 拆出（第二阶段）。依赖方向是单向的：agent_api → deps，
app.py 只负责 `include_router`，不再持有 Agent 相关逻辑。
"""

from __future__ import annotations

import hmac
import json
import re
import uuid
from datetime import datetime

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from ..core import agentkit, settings
from ..core.versions import Verdict, apply_patch_flag, classify, parse_patch_flag
from .deps import (  # noqa: F401  —— 显式导入，避免星号导入掩盖未定义名
    AGENT_TOKEN,
    _diff_asset,
    _get_asset,
    _load_assets,
    _lock,
    _new_scan,
    _persist,
    _save_assets,
    agent_token_for,
)

router = APIRouter()

#: 期望值统一来自 core.settings（上游是规则库 rulebook），不再在 Agent 侧另写一份。
_EXPECTED_SETTINGS = settings.EXPECTED_SETTINGS

#: 主机标识白名单：字母数字 + 少量分隔符，长度 ≤255。
#:
#: 必须**不含换行与控制字符** —— host 会被裸插值进加固包的 shell 脚本注释行，
#: 换行会让注入内容变成可执行语句（实测已复现 root RCE）。
_HOST_ID_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]/\\@]{1,255}$")

#: 允许的主机标识最大长度（同时也是文件系统路径安全边界）
_MAX_HOST_ID = 255

#: findings.severity 的合法取值 —— 白名单外一律回落 medium。
#: 这个字段会进 HTML 报告的 badge()，必须可控。
_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


def _clean_text(value: object, limit: int = 255) -> str:
    """把上报里的自由文本收口：转字符串、去控制字符、截断。

    用于 kind / detail / path 这类会进报告正文的字段。
    控制字符（含换行）全部去掉 —— 报告是 HTML，换行既没意义又是注入面。
    """
    if value is None:
        return ""
    s = str(value)
    s = "".join(ch for ch in s if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    return s[:limit]


def _safe_host_id(value: str, field: str) -> str:
    """校验主机标识（IP / hostname），不合法直接 400 拒绝。

    这是**入口收口**：host 会流到加固包生成（shell 脚本插值）、HTML 报告、
    台账主键等多处。在入口拦住一处，顶得上在每个下游各写一遍校验。

    规则：
    · 空值放行（上游本来就会 fallback 到 source_ip / 其它键）；
    · 含控制字符（`\\n` `\\r` `\\x00` 等）**直接拒绝**，不做清洗 ——
      清洗会让人以为"输入被处理过了"，而实际语义已经改变；
    · 超长拒绝；
    · 只允许白名单字符。
    """
    if not value:
        return ""
    # 先查控制字符（比正则更直白，错误信息更准）
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise HTTPException(
            status_code=400,
            detail=f"{field} 含控制字符（如换行），拒绝：主机标识必须是单行普通字符串",
        )
    if len(value) > _MAX_HOST_ID:
        raise HTTPException(status_code=400, detail=f"{field} 超过 {_MAX_HOST_ID} 字符上限")
    if not _HOST_ID_RE.match(value):
        raise HTTPException(
            status_code=400,
            detail=f"{field} 含不允许的字符（只接受字母数字与 . _ : - [ ] / \\ @）",
        )
    return value


def _setting_ok(name: str, actual: str) -> bool:
    """判定口径统一在 core.settings，避免 Agent 侧与取证侧出现两套标准。"""
    return settings.setting_ok(name, actual)


def _normalize_host_report(rep: dict) -> dict:
    """把"客户端只报事实"的报告补全为"服务端可判定的结论"。

    现场下载脚本只采集原始事实（版本、SAPI、ini 实际值、changelog 是否命中），
    判定统一在服务端做 —— 这样脚本改版不会改变结论口径。
    """
    installs = rep.get("installs") or []
    changelog_hit = rep.get("php_changelog_hit") or ""

    for i in installs:
        ver = i.get("version")
        if not i.get("verdict_status"):
            v = classify(ver)
            i["verdict_status"] = v.status
            i["needs_action"] = v.needs_action
            i["fixed_release"] = v.fixed_release
            i["reason"] = v.reason

        # 运行时补丁标志：**版本号是声明，标记是证据**。
        # 采集脚本一直在采这个字段（patch_flag），但服务端此前完全没用它，
        # 于是：发行版回移补丁（版本号没升）→ 误报；
        #       版本号被改成已修复但实际没打补丁 → 漏报。
        # 判定逻辑与 hostcheck 共用 versions.apply_patch_flag，口径只有一处。
        raw_flag = i.get("patch_flag")
        if raw_flag is not None and str(raw_flag).strip() != "":
            flag = parse_patch_flag(str(raw_flag))
            if flag is not None:
                merged = apply_patch_flag(
                    Verdict(
                        version=str(i.get("version") or ""),
                        status=str(i.get("verdict_status") or "unknown"),
                        branch=None,
                        fixed_release=i.get("fixed_release"),
                        confidence=0.95,
                        reason=str(i.get("reason") or ""),
                    ),
                    flag,
                )
                i["verdict_status"] = merged.status
                i["needs_action"] = merged.needs_action
                i["reason"] = merged.reason
                i["patch_flag_detected"] = flag

        # 包 changelog 命中 = 发行版已回移补丁，比版本号更可信。
        #
        # 但**必须逐安装点归属**，且不能压过补丁标志的硬证据。
        #
        # 原来这里写的是 `if changelog_hit:` —— 用**主机级**信号无条件覆盖
        # **每一个**安装点，而且执行在补丁标志之后。后果（实测确认）：
        # 一台同时装了「发行版 php（changelog 命中）」与「源码编译 php 8.2.34
        # （patch_flag 明确为 false）」的机器，两个安装点都被判 patched，
        # 整台资产 exposure=patched、risk=low —— 真 vulnerable 被漏报。
        #
        # 正确口径：
        #   1. 优先用**本安装点**自己的 changelog_hit（hostcheck 已逐点记录）；
        #   2. 主机级信号只在"本安装点无自己的记录"时作为兜底；
        #   3. 与 patch_flag 冲突（标志说不存在、changelog 说已修）时
        #      **降级为 unknown**，交人工确认 —— 绝不判 patched。
        #      这与 versions.apply_patch_flag 的既有纪律一致。
        own_hit = i.get("changelog_hit")
        if own_hit is None:
            own_hit = bool(changelog_hit) if len(installs) == 1 else False
        patch_flag_seen = i.get("patch_flag_detected")

        if own_hit:
            if patch_flag_seen is False:
                # 硬证据说"补丁标志不存在" vs changelog 说"已回移" —— 矛盾。
                # 判 unknown 让人工核对，绝不能判 patched（那是漏报方向）。
                i["verdict_status"] = "unknown"
                i["needs_action"] = False
                i["reason"] = (
                    "包 changelog 命中 CVE，但运行时补丁标志显示不存在 —— "
                    "两条证据矛盾，需人工确认该安装点是否真的含修复"
                )
                i["conflict"] = "changelog_vs_patch_flag"
            else:
                i["needs_action"] = False
                i["verdict_status"] = "patched"
                i["reason"] = f"包 changelog 命中 CVE（{changelog_hit or '本安装点'}），判定已回移补丁"
        elif changelog_hit and len(installs) > 1:
            # 多安装点 + 只有主机级信号：无法归属到具体安装点。
            # 不能判 patched（可能漏报），标出来让复核。
            i["changelog_unattributed"] = True
            if i.get("verdict_status") == "patched":
                # 版本号恰好显示已修复，但主机级 changelog 无法证明是它 —— 降级
                i["verdict_status"] = "unknown"
                i["reason"] = (
                    "主机级 changelog 命中 CVE，但无法归属到本安装点"
                    f"（共 {len(installs)} 个安装点），需人工确认"
                )

    settings = rep.get("settings") or []
    # fatal_error_backtraces 只有 PHP 8.5+ 才有；8.3/8.4 上取不到值是正常的，不能报红
    versions = [str(i.get("version") or "") for i in installs]
    has_85 = any(v.startswith("8.5") or v.startswith("9.") for v in versions)
    for s in settings:
        if "ok" in s:
            continue
        name = str(s.get("name") or "")
        if name == "fatal_error_backtraces" and not has_85:
            s["expected"] = ""
            s["ok"] = True
            s.setdefault("note", "PHP 8.5 才有该配置，当前版本不适用")
            continue
        s["expected"] = _EXPECTED_SETTINGS.get(name, "")
        s["ok"] = _setting_ok(name, str(s.get("actual") or ""))
        s.setdefault("note", "")

    return rep


#: 每个配置项的整改动作（给客户看的可执行建议，不是复述问题）
#: 统一引用 core.settings.SETTING_ADVICE，保证与取证侧、规则库口径一致。
_SETTING_ADVICE = settings.SETTING_ADVICE


def _host_evidence(rep: dict, exposure: str) -> list[str]:
    """把主机侧事实转成人能读的证据条目（与远程探测的证据同一展示口径）。"""
    ev: list[str] = []
    for i in rep.get("installs") or []:
        ev.append(
            f"主机侧安装点：{i.get('path')} v{i.get('version')}（{i.get('sapi') or '未知 SAPI'}）"
            f" → {i.get('reason') or i.get('verdict_status')}"
        )
    if rep.get("php_changelog_hit"):
        ev.append(f"包 changelog 命中 CVE：{rep['php_changelog_hit']}")
    for s in rep.get("settings") or []:
        if s.get("ok") is False:
            ev.append(
                f"生效配置不达标：{s.get('name')} = {s.get('actual') or '空'}（建议 {s.get('expected')}）"
            )
    arts = _strip_self_artifacts(rep.get("artifacts") or [])
    rep["artifacts"] = arts
    if arts:
        ev.append(f"落地痕迹：近 7 天新增可疑文件 {len(arts)} 个（首个：{arts[0].get('path')}）")
    procs = rep.get("processes") or []
    if procs:
        ev.append(f"运行中的 PHP/Apache 进程 {len(procs)} 个（首个：{str(procs[0])[:80]}）")
    ev.append(f"判定方式：主机侧只读取证（非远程推断），结论 = {exposure}")
    return ev


def _remediation(rep: dict, exposure: str) -> list[str]:
    """根据采集到的事实生成整改建议。

    为什么放在服务端而不是脚本里：建议要跟判定口径一致，
    脚本只报事实、判定与建议都应该由一个地方出。
    """
    out: list[str] = []
    installs = rep.get("installs") or []

    if exposure == "exposed":
        bad = [i for i in installs if i.get("needs_action")]
        vers = "、".join(sorted({str(i.get("version") or "?") for i in bad})) or "当前版本"
        fixed = sorted({str(i.get("fixed_release") or "") for i in bad if i.get("fixed_release")})
        target = "、".join(fixed) if fixed else "8.2.35 / 8.3.36 / 8.4.27 / 8.5.12"
        out.append(f"升级 PHP {vers} 到修复版本 {target}；若为发行版包，先确认其 changelog 是否已回移补丁")
        out.append("升级顺序建议：先切流量到备节点 → 升级 → 跑一次本工具的「复扫」确认 exposure 变为已修复")

    for s in rep.get("settings") or []:
        if s.get("ok") is False:
            name = str(s.get("name") or "")
            advice = _SETTING_ADVICE.get(name)
            if advice:
                out.append(f"{name} 当前为 {s.get('actual') or '空'}（建议 {s.get('expected')}）：{advice}")

    if rep.get("php_changelog_hit"):
        out.append(
            "该主机的发行版 changelog 已包含 CVE 修复记录，升级前请勿降级到更低版本；若分支已 EOL，可参考社区回补补丁 https://github.com/Anton-Barinov/php2shell-patches"
        )

    return out


def _collection_incomplete(rep: dict) -> str:
    """判断采集是否**未完成**，返回原因（完成则返回空串）。

    为什么必须区分「确认没有 PHP」与「没找到 PHP」
    ------------------------------------------
    原来 `installs` 为空就直接判 `not_php` + `risk=low`。但 `installs` 为空
    有两种截然不同的原因：
      · **确认没有 PHP** —— 采集完整跑完，确实没装；
      · **没找到 PHP** —— 采集没跑完 / 跑错了地方：
        Agent 脚本在 cron/systemd 下 PATH 极简，`command -v php` 找不到；
        PHP 装在非标准路径；容器清点因总预算被跳过；权限不足读不到……

    后者判 `low` 意味着**检测失败被渲染成"低风险"**，客户以为这台机器安全。
    这直接违反产品的核心原则：**所有失败降级为 unknown，永不降级为 safe**。

    `errors` 字段一直在采集（hostcheck 往里写"已跳过：本次取证已达 N 秒总预算"
    等），但之前**只被存进 host_report、从不参与判定**。
    """
    errors = rep.get("errors") or []
    if not errors:
        return ""
    # 取出最关键的错误说明（第一条通常是最早失败的那步）
    first = str(errors[0] or "").strip()
    return first[:200] or "采集过程报告了错误"


def _verdict_from_host_report(rep: dict) -> tuple[str, str, bool]:
    """把主机侧报告折算成台账口径的 exposure。

    这是"本地检测"相对远程探测的核心增量：远程只能看版本号，
    本地能读到**实际安装的二进制 + 包 changelog + 生效配置**，从而回答
    "这个运行时到底有没有包含修复"。返回 (exposure, 说明, 是否有 PHP)。
    """
    installs = rep.get("installs") or []
    if not installs:
        # 采集未完成 → 不能判 not_php（那等于把"没找到"说成"确认没有"）
        incomplete = _collection_incomplete(rep)
        if incomplete:
            return (
                "unknown",
                f"主机侧采集未完成，无法确认是否有 PHP：{incomplete}。"
                f"请在目标主机上以完整 PATH 重跑采集，或人工核对安装点",
                False,
            )
        return "not_php", "主机侧未发现 PHP 安装点（采集完整）", False

    bad = [i for i in installs if i.get("needs_action")]
    if bad:
        vers = "、".join(sorted({str(i.get("version") or "?") for i in bad}))
        return "exposed", f"主机侧确认受影响：PHP {vers} 低于修复基线（以实际安装的二进制为准）", True

    patched = [i for i in installs if i.get("verdict_status") == "patched"]
    if patched and len(patched) == len(installs):
        # 全部判 patched，但采集不完整时这个结论也不可靠
        incomplete = _collection_incomplete(rep)
        if incomplete:
            return (
                "unknown",
                f"已见的安装点均达基线，但采集未完成（{incomplete}），无法排除遗漏的安装点 —— 需人工复核",
                True,
            )
        vers = "、".join(sorted({str(i.get("version") or "?") for i in installs}))
        return "patched", f"主机侧确认已修复：全部 PHP 安装点（{vers}）已达修复基线", True

    unknown = [i for i in installs if i.get("verdict_status") != "patched"]
    vers = "、".join(sorted({str(i.get("version") or "?") for i in (unknown or installs)}))
    return "unknown", f"主机侧见到的 PHP 安装点（{vers}）版本无法判定，需人工确认", True


def _ingest_host_report(rep: dict, host: str, *, source: str = "agent") -> dict:
    """把一份主机侧报告落成扫描记录，并**合并进资产台账**（R-05）。

    以前 agent 上报只写了一条 scan，台账里看不到任何东西 ——
    等于白采了本地证据。现在本地结论会覆盖远程推断。
    """
    exposure, reason, php_present = _verdict_from_host_report(rep)
    now = datetime.now().isoformat(timespec="seconds")

    installs = rep.get("installs") or []
    # risk 映射：unknown 必须给 medium（不能给 low）。
    # 原来 `low if exposure in ("patched","not_php")` 把 unknown 落到 medium 是对的，
    # 但 not_php 那个分支现在只在"采集完整"时才会走到。
    risk = (
        "critical" if exposure == "exposed" else ("low" if exposure in ("patched", "not_php") else "medium")
    )

    with _lock:
        assets = _load_assets()
        by_host = {a["host"]: a for a in assets}
        old = by_host.get(host) or {}
        rec = (
            dict(old)
            if old
            else {
                "id": uuid.uuid4().hex[:12],
                "host": host,
                "group": "default",
                "owner": "",
                "note": "",
                "first_seen": now,
                "device_label": "主机（本地取证）",
                "device_type": "host",
                "product": rep.get("platform") or "",
                "vendor": "",
            }
        )
        rec.update(
            {
                "alive": True,
                "php_present": php_present,
                "php_version": next((str(i.get("version")) for i in installs if i.get("version")), None),
                "sapi": next((i.get("sapi") for i in installs if i.get("sapi")), None) or rec.get("sapi"),
                "exposure": exposure,
                "risk": risk,
                "confidence": 0.95,  # 本地取证置信度高于任何远程推断
                "product_source": "host",
                "vendor_source": rec.get("vendor_source") or "host",
                "evidence_level": "host",
                "host_verified": True,
                "host_reason": reason,
                # 配置风险单独成列，便于总览统计与台账筛选（不再埋在 host_report 里）
                "host_issues": [
                    {
                        "name": s.get("name"),
                        "actual": s.get("actual"),
                        "expected": s.get("expected"),
                        "note": s.get("note") or "",
                    }
                    for s in (rep.get("settings") or [])
                    if s.get("ok") is False
                ],
                "remediation": _remediation(rep, exposure),
                # 证据必须可追溯：本地结论也要能点开看到"凭什么这么判"
                "evidence": _host_evidence(rep, exposure),
                "host_report": {
                    "hostname": rep.get("hostname"),
                    "platform": rep.get("platform"),
                    "checked_at": rep.get("checked_at"),
                    "risk": rep.get("risk"),
                    "php_bin": rep.get("php_bin") or "",
                    "ini_path": rep.get("ini_path") or "",
                    "ini_sha256": rep.get("ini_sha256") or "",
                    "ini_candidates": [p for p in str(rep.get("ini_candidates_raw") or "").split() if p],
                    "ini_files": _parse_ini_files(rep.get("ini_files_raw") or ""),
                    "pool_overrides": _parse_pool_overrides(rep.get("pool_overrides_raw") or ""),
                    "installs": installs,
                    "settings": rep.get("settings") or [],
                    "artifacts": (rep.get("artifacts") or [])[:50],
                    "processes": (rep.get("processes") or [])[:30],
                    "errors": rep.get("errors") or [],
                },
                "last_checked": now,
                "source": source,
            }
        )
        diff = _diff_asset(old or None, rec)
        if diff:
            rec["change"] = {"at": now, **diff}
            rec.setdefault("change_history", [])
            rec["change_history"] = (old.get("change_history") or [])[-9:] + [rec["change"]]
        by_host[host] = rec
        _save_assets(list(by_host.values()))

    res = _new_scan("agent" if source == "agent" else "host")
    res.target_count = 1
    rep.setdefault("hostname", host)
    res.host_reports = [rep]
    res.assets = [rec]
    if diff:
        res.changes = [{"host": host, "at": now, **diff}]
    for a in rep.get("artifacts", []):
        # severity / kind / detail 都来自上报（攻击者可控），必须收口：
        #   · severity 会进 HTML 报告的 badge() —— 白名单外一律回落 medium；
        #   · kind / detail 会进报告正文 —— 截断 + 去控制字符，避免注入与超长。
        # （实测：severity='<img src=x onerror=...>' 曾能形成存储型 XSS。）
        sev = str(a.get("severity") or "medium").strip().lower()
        if sev not in _VALID_SEVERITIES:
            sev = "medium"
        kind = _clean_text(a.get("kind"), 64) or "unknown"
        detail = _clean_text(a.get("detail"), 500)
        res.findings.append(
            {
                "rule_id": "P2S-HOST-001",
                "rule_name": f"主机侧痕迹: {kind}",
                "severity": sev,
                "dimension": "host",
                "cves": list(("CVE-2026-109618", "CVE-2026-109619")),
                "ts": rep.get("checked_at"),
                "ip": host,
                "uri": _clean_text(a.get("path"), 255),
                "evidence": detail,
            }
        )
    _persist(res)
    return {
        "ok": True,
        "scan_id": res.scan_id,
        "host": host,
        "exposure": exposure,
        "reason": reason,
        "asset": rec,
    }


def _same_host_proof(claimed_ip: str, source_ip: str, hostname: str) -> bool:
    """本次上报能否证明"说的就是 claimed_ip 这台主机"。

    可接受的证明：
      · 请求来源 IP 就是 claimed_ip（Agent 从本机直连控制台）；
      · 来源不可得（反向代理 / 测试客户端），但自报的 hostname 与台账里
        该资产的 hostname 一致（能对上号）。

    两者都不成立 → 来源不可证 → 不得改写既有资产。
    """
    if source_ip and source_ip == claimed_ip:
        return True
    if not source_ip and hostname:
        existing = _get_asset(claimed_ip)
        if existing and str(existing.get("hostname") or "") == hostname:
            return True
    return False


def _agent_token_ok(token: str, host: str) -> bool:
    """校验 Agent 上报令牌。

    · 配置了**按主机绑定**的令牌（P2S_AGENT_TOKEN 为 JSON 映射）时，
      该主机必须出示自己的令牌（用全局令牌上报到绑定主机也算通过 ——
      便于一台主机同时用全局令牌与专属令牌两种方式接入）。
    · 未配置绑定时，退回全局令牌比较。

    比较一律用 ``hmac.compare_digest``（常量时间），避免时序侧信道。
    """
    if not token:
        return False
    if hmac.compare_digest(token, AGENT_TOKEN):
        return True
    bound = agent_token_for(host)
    if bound and bound != AGENT_TOKEN and hmac.compare_digest(token, bound):
        return True
    return False


@router.post("/api/agent/report")
async def api_agent_report(request: Request) -> dict:
    """Agent 上报入口。

    鉴权：X-P2S-Token（无鉴权的上报端点等于让任何人往台账里投毒）。
    体积：单份报告上限 2 MB，避免一次 POST 打满内存。

    同时接受两种 body 形态：
      · 扁平报告 {"hostname": "...", "installs": [...]} —— 现场下载的脚本发这个
      · 包装格式 {"hostname": "...", "data": {...}} —— Python agent 发这个
    以前只认后者，导致脚本上报被 Pydantic 丢成空报告（真机联调才暴露）。
    """
    token = request.headers.get("x-p2s-token", "")
    if not token:
        raise HTTPException(status_code=401, detail="缺少 X-P2S-Token")

    raw_body = await request.body()
    if len(raw_body) > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="上报内容过大")
    try:
        raw = json.loads(raw_body.decode("utf-8", "replace") or "{}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="body 不是合法 JSON") from None
    if not isinstance(raw, dict):
        raise HTTPException(status_code=400, detail="body 必须是 JSON 对象")

    nested = raw.get("data")
    data = nested if isinstance(nested, dict) and nested else raw
    # 优先用 IP 作为资产主键：远程扫描也是按 IP 建档，两者才能对上。
    # Agent 脚本常拿不到公网 IP（hostname -I 只有内网地址），此时用请求来源 IP 兜底。
    client_ip = ""
    try:
        client_ip = request.client.host if request.client else ""
    except Exception:
        client_ip = ""
    _ip = str(data.get("ip") or "").strip()
    _name = str(data.get("hostname") or raw.get("hostname") or "").strip()
    # 入口收口：主机标识必须通过白名单（**这是最关键的一道防线**）。
    #
    # 为什么在入口拦而不是在加固包生成时拦：
    #   host 会一路流到 hardening.build_pack()，被**裸插值**进 shell 脚本的注释行
    #   （`# 主机: {host}`）。含换行的 host 会让注入内容变成独立的可执行行，
    #   且位于 `set -eu` 之前 —— 运维按包内 README 执行 `sudo sh harden.sh`
    #   就是 root RCE。实测已复现。
    #
    #   在入口拦能同时挡住：加固包注入、HTML 报告 XSS、台账里出现脏数据、
    #   以及任何未来新增的、把 host 当普通字符串拼接的代码路径。
    _ip = _safe_host_id(_ip, "ip")
    _name = _safe_host_id(_name, "hostname")
    # 只有**看起来是 IP** 的来源地址才能当资产主键；否则退回 hostname，
    # 避免把测试客户端名（如 "testclient"）或代理名写进台账。
    import ipaddress as _ipmod

    try:
        _ipmod.ip_address(client_ip)
        _client_is_ip = True
    except ValueError:
        _client_is_ip = False
    source_ip = client_ip if (_client_is_ip and client_ip not in ("127.0.0.1", "::1")) else ""

    # 客户端自报的 ip **不得**用来覆盖一个已存在、且来源不同的资产。
    # 否则任何持有令牌的一方都能伪造任意主机的取证结论（台账投毒）：
    # 上报 {"ip": "10.0.0.5", "installs": [{"version": "8.2.35"}]} 就能把
    # 一台真实受影响的主机改成"已修复"，并附上伪造的 confidence 0.95 证据。
    #
    # 注意：判定**不能**依赖"来源 IP 与自报 IP 不一致"这个前提 ——
    # 来源 IP 可能拿不到（反向代理后是代理地址、TestClient 是 "testclient"），
    # 那种情况下若直接信任自报 IP，防护就等于没有。
    #
    # 规则：自报 ip 若**已存在**于台账，而本次上报的来源无法证明就是这台主机，
    #       则拒绝改写它 —— 改为写入以来源/hostname 为键的新记录。
    #       即"只有能自证来源的上报才能覆盖既有资产"。
    claimed_ip = _ip
    host = _ip or source_ip or _name
    if claimed_ip:
        existing = _get_asset(claimed_ip)
        if existing is not None and not _same_host_proof(claimed_ip, source_ip, _name):
            # 来源无法自证是这台主机 → 不得覆盖既有资产
            host = source_ip or _name or claimed_ip
            if host == claimed_ip:
                # 连备用键都没有 → 明确拒绝，而不是默默改写别人的资产
                raise HTTPException(
                    status_code=409,
                    detail="该主机标识已存在，且本次上报无法证明来源，拒绝覆盖既有记录",
                )
    if not host:
        raise HTTPException(status_code=400, detail="缺少主机标识（hostname / ip）")

    # 令牌校验放在确定主机之后：若配置了**按主机绑定**的令牌，
    # 这里能校验"这台主机是否持有自己的令牌"，从而让令牌可单独吊销、
    # 单张令牌泄漏也只影响一台机器。
    if not _agent_token_ok(token, host):
        raise HTTPException(status_code=401, detail="缺少或错误的 X-P2S-Token")

    _normalize_host_report(data)
    _merge_hostname_alias(_name, host)
    return _ingest_host_report(data, host, source="agent")


@router.get("/api/agent/download")
def api_agent_download(request: Request, os: str = "linux", base: str = "", host: str = "") -> Response:
    """下载可直接运行的采集脚本，平台地址与令牌已注入。

    客户在业务主机上执行后自动上报，无需安装 Python、无需改配置。

    ``host`` 可指定要绑定的主机名 / IP：若配置了按主机绑定的令牌，
    则注入该主机专属令牌（可单独吊销），否则注入全局令牌。
    """
    if os not in agentkit.KINDS:
        raise HTTPException(status_code=400, detail="仅支持 os=linux 或 os=windows")
    meta = agentkit.KINDS[os]
    # 默认用当前访问地址；反向代理场景可用 ?base=https://p2s.corp.local 覆盖
    host_url = (base or str(request.base_url)).rstrip("/")
    token = agent_token_for(host) if host else AGENT_TOKEN
    try:
        text = agentkit.render(os, host_url, token)
    except ValueError as exc:
        # base 是用户可控参数，且会被拼进要在生产主机上执行的脚本，
        # 非法输入必须拒绝生成，不能生成一份带注入的脚本让运维去跑。
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return Response(
        content=text,
        media_type=meta["content_type"],
        headers={"Content-Disposition": f'attachment; filename="{meta["filename"]}"'},
    )


@router.get("/api/agent/kits")
def api_agent_kits(request: Request) -> dict:
    """给界面用的元信息：两种脚本的说明与下载地址。"""
    base = str(request.base_url).rstrip("/")
    return {
        "base_url": base,
        "kits": [
            {
                "os": k,
                "label": v["label"],
                "filename": v["filename"],
                "url": f"{base}/api/agent/download?os={k}",
            }
            for k, v in agentkit.KINDS.items()
        ],
    }


def _merge_hostname_alias(hostname: str, ip: str) -> None:
    """把按 hostname 建的旧档案合并进 IP 档案（保留 id / first_seen / 处置状态）。"""
    if not hostname or not ip or hostname == ip:
        return
    with _lock:
        assets = _load_assets()
        by_host = {a["host"]: a for a in assets}
        alias = by_host.get(hostname)
        if alias is None:
            return
        target = by_host.get(ip)
        if target is None:
            alias["host"] = ip
            alias["hostname"] = hostname
            _save_assets(assets)
            return
        # 两边都有：保留 IP 档案为主，合并处置状态与首次发现时间
        for key in ("remediation_status", "owner", "ignored_reason", "remediation_updated_at"):
            if alias.get(key) and not target.get(key):
                target[key] = alias[key]
        if alias.get("first_seen") and (
            not target.get("first_seen") or alias["first_seen"] < target["first_seen"]
        ):
            target["first_seen"] = alias["first_seen"]
        target["hostname"] = hostname
        assets = [a for a in assets if a.get("host") != hostname]
        _save_assets(assets)


#: Agent 自身产物：不能当成"可疑文件"上报（否则每台机器都会带一条噪声告警）
_SELF_ARTIFACT_HINTS = ("p2s-agent", "p2s_agent", "p2s-agentkit", "run_agent.sh")


def _strip_self_artifacts(arts: list) -> list:
    out = []
    for a in arts:
        name = str((a or {}).get("path") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if any(h in name for h in _SELF_ARTIFACT_HINTS):
            continue
        out.append(a)
    return out


@router.post("/api/agent/import")
async def api_agent_import(payload: dict) -> dict:
    """导入离线采集结果（Agent 在无网/跨网环境用 `--out` 导出的 JSON）。

    场景：云主机访问不到控制台，先在目标机执行
        sh p2s-agent.sh --out report.json
    再把文件带回内网导入。**导入走与在线上报完全相同的归一化与入库逻辑**，
    因此两种方式的结论口径一致。
    """
    rep = payload.get("report") if isinstance(payload.get("report"), dict) else payload
    if not isinstance(rep, dict) or not (rep.get("hostname") or rep.get("installs") is not None):
        raise HTTPException(status_code=400, detail="不是有效的采集报告（缺少 hostname）")
    ip_override = str(payload.get("ip") or "").strip()
    if ip_override:
        rep = {**rep, "ip": ip_override}
    name = str(rep.get("ip") or rep.get("hostname") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="缺少主机标识（hostname / ip）")
    _normalize_host_report(rep)
    _merge_hostname_alias(str(rep.get("hostname") or ""), str(rep.get("ip") or ""))
    res = _ingest_host_report(rep, name, source="agent-offline")
    return {"ok": True, **{k: res.get(k) for k in ("scan_id", "host", "exposure", "reason")}}


def _parse_ini_files(raw: str) -> list[dict]:
    """把 "路径|k=v;k=v;" 的多行串解析成结构化列表。"""
    out: list[dict] = []
    for line in str(raw or "").splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        path, _, rest = line.partition("|")
        vals: dict[str, str] = {}
        for pair in rest.split(";"):
            if "=" not in pair:
                continue
            k, _, v = pair.partition("=")
            if k:
                vals[k.strip()] = v.strip()
        out.append({"path": path.strip(), "values": vals})
    return out


def _parse_pool_overrides(raw: str) -> list[dict]:
    """解析 `grep -H` 输出：`/path/www.conf:php_admin_value[key] = value`。

    返回 [{path, key, value}]，只保留与本漏洞相关的四个键。
    """
    import re as _re

    keys = (
        "session.upload_progress.enabled",
        "session.use_only_cookies",
        "session.use_strict_mode",
        "display_errors",
    )
    out: list[dict] = []
    pat = _re.compile(r"php_(?:admin_)?value\[([^\]]+)\]\s*=\s*(.+)$")
    for line in str(raw or "").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        path, _, rest = line.partition(":")
        if rest.lstrip().startswith(";"):  # 注释掉的默认配置不算覆盖
            continue
        m = pat.search(rest)
        if not m:
            continue
        key, value = m.group(1).strip(), m.group(2).strip().strip('"')
        if key in keys and value:
            out.append({"path": path.strip(), "key": key, "value": value})
    return out
