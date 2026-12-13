"""统一报告输出：JSON / Markdown / HTML。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .redact import redact, redact_obj
from .rules import SEVERITY_ORDER

SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}


def verdict_of(asset: dict) -> dict:
    """取出一条资产的版本判定结论。

    两种资产形状都出现过，报告必须都能渲染：
      · URL 探测（``probe.Assessment.to_dict``）→ 直接带 ``version_verdict``；
      · 设备发现（``console/deps._asset_from_profile``）→ 只有
        ``php_version`` / ``exposure`` / ``risk``，**没有** ``version_verdict``。

    早期版本只认 ``version_verdict``，于是设备发现这条主流程产出的报告里
    PHP 版本、版本状态两列恒为 ``-``，HTML 还会写"本次未发现低于修复基线的
    PHP 资产" —— 而同一份扫描的 JSON 里明明是 ``exposure: exposed``。
    引擎算对了，报告把它丢了，属于最坏的一种失败：结论相反但看起来很专业。

    这里统一从 ``php_version`` 重新判定，并让 ``exposure`` 参与修正，
    保证"引擎结论 → 报告渲染"这一段不会出现口径分叉。
    """
    vv = asset.get("version_verdict")
    if isinstance(vv, dict) and vv:
        return vv

    # 主机侧已确认「无法判定」时，**不能**用版本号重算覆盖它。
    #
    # 原来这里完全不看 exposure == "unknown"，于是：
    #   Agent 上报因补丁标志与版本号矛盾而降级为 unknown（需人工核对），
    #   报告却用版本号重新算成 patched → HTML 写"未发现低于修复基线的
    #   PHP 资产"。**交付给客户的报告比台账更"安全"，方向错了。**
    #
    # 主机侧取证能读到实际安装的二进制与生效配置，它的"无法判定"比
    # 版本号更可信 —— 版本号只是声明。
    if asset.get("host_verified") and asset.get("exposure") == "unknown":
        return {
            "status": "unknown",
            "needs_action": False,
            "version": asset.get("php_version"),
            "reason": asset.get("host_reason") or "主机侧取证无法判定该安装点是否含修复，需人工确认",
        }

    ver = asset.get("php_version")
    if not ver:
        return {}
    try:
        from .versions import classify

        v = classify(str(ver))
    except Exception:
        return {}
    out = v.to_dict()
    # 远程判定的 exposure 是综合结论，优先级不低于版本号判定：
    # 采集脚本已经识别到「低于修复基线」时，不能因为版本串解析不出而漏报。
    if asset.get("exposure") == "exposed" and out.get("status") != "vulnerable":
        out["status"] = "vulnerable"
        out["needs_action"] = True
    return out


def is_exposed(asset: dict) -> bool:
    """这条资产是否需要按「低于修复基线」处置。

    主机侧判 `unknown` 的资产**不算**暴露 —— 但也绝不能算"已确认安全"。
    报告应把它列进"待确认"，而不是当成"未发现低于修复基线的资产"。
    """
    if asset.get("exposure") == "exposed":
        return True
    if asset.get("host_verified") and asset.get("exposure") == "unknown":
        # 主机侧无法判定：不进"已确认暴露"，但要进"待确认"
        return False
    vv = verdict_of(asset)
    return vv.get("status") in ("vulnerable", "eol_unpatchable", "eol_backport_available")


def needs_manual_review(asset: dict) -> bool:
    """这条资产是否需要人工复核（主机侧无法判定）。

    报告必须单独列出这类资产 —— 否则它们会同时从"已确认暴露"和
    "整改建议"两个清单里消失，客户以为一切正常。
    """
    return bool(asset.get("host_verified")) and asset.get("exposure") == "unknown"


@dataclass
class ScanResult:
    """一次扫描的聚合结果。"""

    scan_id: str
    kind: str
    started_at: str
    finished_at: str = ""
    target_count: int = 0
    #: 本次扫描的目标（网段 / 主机 / 日志文件名），报告与列表都靠它区分
    target_label: str = ""
    assets: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    host_reports: list[dict] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    #: 资产变化（新增 / 变更 / 消失），只在设备发现类扫描里产生
    changes: list[dict] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        """日志/扫描**命中条数**按级别统计（不含资产，单位是"条"）。"""
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
        return counts

    @property
    def asset_risk_counts(self) -> dict[str, int]:
        """资产按风险等级统计（单位是"台"）。

        为什么单列：`severity_counts` 的单位是"条命中"，把它和"台资产"混在
        一组 KPI 里会让读者误读（曾出现「严重 0」但下面的资产表里躺着一条
        严重资产 —— 摘要与明细自相矛盾）。
        """
        counts: dict[str, int] = {}
        for a in self.assets or []:
            k = str(a.get("risk") or "low")
            counts[k] = counts.get(k, 0) + 1
        return counts

    @property
    def risk(self) -> str:
        """整体风险等级：**取命中与资产中的最高者**。

        历史问题：资产里有 critical 时这里只返回 "high"，于是报告右上角
        徽章显示「高危」，而资产明细里写着「严重」，同一份报告自相矛盾。
        """
        counts = self.severity_counts
        if counts.get("critical"):
            return "critical"
        if counts.get("high"):
            return "high"
        if counts.get("medium"):
            return "medium"
        asset_counts = self.asset_risk_counts
        if asset_counts.get("critical"):
            return "critical"
        if asset_counts.get("high"):
            return "high"
        if asset_counts.get("medium"):
            return "medium"
        return "low"

    def to_dict(self) -> dict:
        return redact_obj(
            {
                "scan_id": self.scan_id,
                "kind": self.kind,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "risk": self.risk,
                "target_count": self.target_count,
                "target_label": self.target_label,
                "severity_counts": self.severity_counts,
                "assets": self.assets,
                "findings": self.findings,
                "host_reports": self.host_reports,
                "coverage": self.coverage,
                "changes": self.changes,
                "errors": self.errors,
            }
        )


def to_json(result: ScanResult, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def to_markdown(result: ScanResult, path: str | Path) -> Path:
    from .. import __version__ as _tool_version
    from .brand import scan_kind_label

    d = result.to_dict()
    kind_label = scan_kind_label(result.kind)
    target_desc = str(result.target_label or "").strip() or f"{result.target_count or 0} 个目标"
    lines: list[str] = []
    lines.append(f"# {kind_label}报告 `{result.scan_id}`\n")
    lines.append(f"- 扫描类型：{kind_label}（{result.kind}）")
    lines.append(f"- 扫描目标：{target_desc}")
    lines.append(f"- 开始：{result.started_at}　结束：{result.finished_at}")
    lines.append(f"- 目标数：{result.target_count}　整体风险：**{d['risk'].upper()}**")
    lines.append(f"- 生成工具：见微 Pinpoint v{_tool_version}")
    counts = d["severity_counts"]
    if counts:
        lines.append(
            "- 命中分布："
            + "　".join(
                f"{SEV_LABEL.get(k, k)} {v}"
                for k, v in sorted(counts.items(), key=lambda x: SEVERITY_ORDER.get(x[0], 9))
            )
        )
    lines.append("")

    if result.assets:
        lines.append("## 资产结论\n")
        lines.append("| 目标 | PHP 版本 | SAPI | 版本状态 | 探测结论 | 风险 |")
        lines.append("|---|---|---|---|---|---|")
        for a in result.assets:
            v = verdict_of(a)
            lines.append(
                f"| {a.get('host') or a.get('url')} | {v.get('version', '-')} | {a.get('fingerprint', {}).get('sapi_label', '-')} "
                f"| {v.get('status', '-')} | {a.get('probe_verdict', '-')} | **{a.get('risk', '-')}** |"
            )
        lines.append("")

    if result.findings:
        lines.append("## 命中明细\n")
        lines.append("| 规则 | 等级 | 维度 | 时间 | 来源 IP | URI | 证据 |")
        lines.append("|---|---|---|---|---|---|---|")
        for f in sorted(result.findings, key=lambda x: SEVERITY_ORDER.get(x.get("severity", "info"), 9)):
            lines.append(
                f"| {f.get('rule_id')} {f.get('rule_name')} | {SEV_LABEL.get(f.get('severity', ''), f.get('severity'))} "
                f"| {f.get('dimension')} | {f.get('ts') or '-'} | {f.get('ip') or '-'} "
                f"| {redact(str(f.get('uri') or '-'))[:60]} | {redact(str(f.get('evidence') or ''))[:110]} |"
            )
        lines.append("")

    if result.host_reports:
        lines.append("## 本地取证\n")
        for h in result.host_reports:
            lines.append(
                f"### {h.get('hostname')}（{h.get('platform')}） 风险 **{h.get('risk', '').upper()}**\n"
            )
            for inst in h.get("installs", []):
                lines.append(
                    f"- PHP {inst.get('version')} @ `{inst.get('path')}` "
                    f"SAPI={inst.get('sapi')} → **{inst.get('verdict_status')}**"
                )
            for s in h.get("settings", []):
                mark = "OK " if s.get("ok") else "!! "
                lines.append(
                    f"  - {mark}`{s.get('name')}` = `{s.get('actual')}`（期望 `{s.get('expected')}`）"
                )
            for a in h.get("artifacts", [])[:50]:
                lines.append(
                    f"- **{a.get('severity').upper()}** {a.get('kind')}: `{a.get('path')}` — {a.get('detail')}"
                )
            lines.append("")

    if result.changes:
        kind_cn = {"new": "新增", "changed": "变更", "gone": "消失"}
        lines.append(f"## 资产变化（{len(result.changes)} 项）\n")
        lines.append("| 主机 | 变化 | 时间 |")
        lines.append("|---|---|---|")
        for c in result.changes[:50]:
            lines.append(
                f"| {c.get('host') or '-'} | {kind_cn.get(str(c.get('kind')), c.get('kind') or '-')} "
                f"| {c.get('at') or '-'} |"
            )
        lines.append("")

    if result.coverage.get("uncovered"):
        lines.append("## 规则覆盖缺口\n")
        lines.append("以下规则因日志缺少相应字段而无法覆盖，建议开启请求体/响应体落盘：\n")
        lines.append(", ".join(f"`{r}`" for r in result.coverage["uncovered"]))
        lines.append("")

    if result.errors:
        lines.append("## 错误\n")
        lines.extend(f"- {e}" for e in result.errors)
        lines.append("")

    lines.append("---\n")
    lines.append(
        "> 处置优先级：先升级 PHP 到 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35 并重启 worker；"
        "无法升级则按官方缓解建议配置并考虑将受影响资产下线。"
    )

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines), encoding="utf-8")
    return p


def to_html(result: ScanResult, path: str | Path) -> Path:
    """客户可读的 HTML 报告：浅色、可打印、结论 + 证据 + 整改建议三段式。"""

    def esc(s: Any) -> str:
        # 必须转义引号：只转 & < > 是不够的 —— 属性值用单引号包裹时，
        # 输入里的 `'` 能提前闭合属性、注入 onmouseover 之类的事件处理器。
        # （实测：severity='low\' onmouseover=\'alert(1)' 能逃逸出 class 属性。）
        return (
            str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )

    def badge(risk: str) -> str:
        # **白名单**：未知取值不能回显原文。
        #
        # 原来写 `.get(risk, risk or "-")` —— 未知值原样返回，而调用处
        # （第 246 行）把返回值**直接插进 HTML 文本位置、不经 esc()**。
        # severity 来自 Agent 上报（攻击者可控）→ 存储型 XSS：
        # 管理员打开报告即执行，实测已复现 `<img src=x onerror=...>`。
        return {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}.get(risk, "-")

    def risk_class(risk: Any) -> str:
        # class 属性同样走白名单：未知值不能原样进 class（脏数据，且会让人
        # 误以为那是一种合法的风险等级）。esc() 能挡住引号逃逸，但挡不住
        # "把任意字符串写进 class"这件事本身。
        return str(risk) if str(risk) in ("critical", "high", "medium", "low") else "low"

    counts = result.severity_counts
    assets = list(result.assets or [])
    exposed = [a for a in assets if is_exposed(a)]

    from .versions import status_label as _status_label

    # ── 空态文案按扫描类型区分 ─────────────────────────────
    # 日志扫描时报 "本次未发现可评估的 Web 资产" 会让人误读为"扫过但没发现"，
    # 实际是"这类扫描压根不含 Web 资产探测"。说清楚差别，避免误解。
    if result.kind == "logs":
        asset_empty = "本次为日志分析，不含 Web 资产探测结果"
        finding_empty = "本次日志未命中任何已知攻击特征"
    elif result.kind == "discover":
        asset_empty = "本次发现未识别出可评估的 Web 资产"
        finding_empty = "设备发现扫描不含日志分析内容"
    else:
        asset_empty = "本次未发现可评估的 Web 资产"
        finding_empty = "未发现日志侧攻击痕迹"

    asset_rows = (
        "".join(
            f"<tr><td class='mono'>{esc(a.get('url') or a.get('host'))}</td>"
            f"<td>{esc(verdict_of(a).get('version') or '-')}</td>"
            f"<td>{esc((a.get('fingerprint') or {}).get('sapi_label') or a.get('sapi') or '-')}</td>"
            f"<td>{esc(_status_label(verdict_of(a).get('status')))}</td>"
            f"<td><span class='tag {risk_class(a.get('risk'))}'>{badge(a.get('risk'))}</span></td></tr>"
            for a in assets
        )
        or f"<tr><td colspan='5' class='empty'>{esc(asset_empty)}</td></tr>"
    )

    finding_rows = (
        "".join(
            f"<tr><td class='mono nowrap'>{esc(f.get('rule_id'))}</td>"
            f"<td class='rulename'>{esc(f.get('rule_name'))}</td>"
            f"<td><span class='tag {risk_class(f.get('severity'))}'>{badge(f.get('severity'))}</span></td>"
            f"<td class='mono nowrap'>{esc(f.get('ip') or '-')}</td>"
            f"<td class='evi'>{esc(redact(str(f.get('evidence') or '')[:200]))}</td></tr>"
            for f in result.findings
        )
        or f"<tr><td colspan='5' class='empty'>{esc(finding_empty)}</td></tr>"
    )

    # 整改建议：只给真正需要的资产，按"版本→SAPI→复测"三步走，避免套话
    from .versions import classify as _classify

    advice: list[str] = []
    for a in exposed:
        vv = verdict_of(a)
        ver = vv.get("version") or a.get("php_version") or "未知版本"
        # 注意：verdict_of 会把 "远程判 exposed" 覆盖成 status=vulnerable，
        # 那会**盖掉 EOL 分支的信息**。所以这里单独用版本号重新判一次，
        # 只为回答"这个分支还维护吗"这个问题。
        raw_status = ""
        try:
            raw_status = str(_classify(str(ver)).status)
        except Exception:  # noqa: BLE001 —— 版本串怪就不做 EOL 判断
            raw_status = ""
        sapi = (a.get("fingerprint") or {}).get("sapi_label") or a.get("sapi") or ""
        target = a.get("host") or a.get("url") or "该资产"
        # 已停止维护的分支没有"升级到修复版"这条路 —— 必须明确说清是**迁移分支**。
        # 之前一律套用"升级到 官方修复版本"，EOL 资产会拿到一句无法执行的话。
        if raw_status in ("eol_unpatchable", "eol_backport_available"):
            advice.append(
                f"<li><b>{esc(target)}</b>：PHP {esc(ver)} 所在分支<b>已停止维护</b>，"
                f"该分支不再提供安全修复。请迁移到受支持分支"
                f"（<b>8.2.35 / 8.3.36 / 8.4.27 / 8.5.12</b> 或更新）。"
                + (
                    f" 该站点以 <code>{esc(sapi)}</code> 方式运行，迁移后需同步调整 SAPI 配置并重启。"
                    if sapi
                    else ""
                )
                + " 迁移前建议先在测试环境验证业务兼容性。</li>"
            )
            continue
        fixed = vv.get("fixed_release") or "官方修复版本"
        advice.append(
            f"<li><b>{esc(target)}</b>：PHP {esc(ver)} 低于修复基线，升级到 <b>{esc(fixed)}</b>；"
            f"若为发行版包，先核对 changelog 是否已回移补丁。"
            + (f" 该站点以 <code>{esc(sapi)}</code> 方式运行，升级后需重启对应服务。" if sapi else "")
            + " 升级完成后重新扫描，确认状态变为「已修复」。</li>"
        )

    # 主机侧判 unknown 的资产必须**单独列出** —— 不能让它们从报告里消失。
    #
    # 否则这类资产既不进"已确认暴露"、也不进整改建议，客户看到的是
    # "未发现低于修复基线的 PHP 资产"，而实际上是有机器**没查清楚**。
    # 那是把"不知道"说成"没问题"。
    pending = [a for a in assets if needs_manual_review(a)]
    if pending:
        items = []
        for a in pending:
            tgt = a.get("host") or a.get("url") or "该资产"
            rsn = a.get("host_reason") or verdict_of(a).get("reason") or "无法判定"
            items.append(f"<li><b>{esc(tgt)}</b>：{esc(str(rsn)[:160])}</li>")
        advice.append(
            "<li><b>以下资产主机侧取证无法判定，必须人工复核</b>"
            "（不能视为安全，也不能直接算暴露）：<ul>" + "".join(items) + "</ul></li>"
        )

    if not advice:
        advice.append("<li>本次未发现低于修复基线的 PHP 资产；建议保持定期复扫，持续覆盖新增资产。</li>")
    advice.append(
        "<li>确认 <code>session.upload_progress.enabled=0</code> 等缓解配置在目标主机上生效"
        "（需在目标机执行 Agent 采集脚本核实，远程无法判断）。</li>"
    )

    # 品牌标识：复用 core.brand 的矢量图标，不另画一套
    from .. import __version__ as _tool_version
    from . import brand as _brand
    from .brand import APP_NAME_CN, APP_NAME_EN, APP_TAGLINE, icon_svg

    logo_svg = icon_svg(size=34, radius=6)

    # 扫描类型：标题随类型变化，不要所有报告都叫"PHP 暴露面检测报告"。
    kind_label = _brand.scan_kind_label(result.kind)
    kind_title = {
        "logs": "日志分析报告",
        "discover": "设备发现报告",
        "host": "本地取证报告",
        "url": "URL 探测报告",
        "agent": "Agent 上报报告",
    }.get(result.kind, "PHP 暴露面检测报告")

    # 目标描述：target_label 才是"扫的是什么"，只有数量容易被误解
    # （日志扫描时 target_count 是日志条数，写成"目标 10 个"会让人以为是 10 台主机）
    target_desc = str(result.target_label or "").strip()
    if not target_desc:
        target_desc = f"{result.target_count or 0} 个目标"

    # ── 错误区（P1：必须可见）──────────────────────────────────
    # ScanResult.errors 一直在数据里、Markdown 报告也一直在渲染，但 HTML 报告
    # 从未引用 —— 客户拿到的 HTML 比内部看的 MD **少了失败信息**，会让人把
    # "没扫到"读成"没问题"。这与产品原则"失败必须降级为 unknown、必须可见"冲突。
    errors = [str(e) for e in (result.errors or []) if str(e).strip()]
    error_block = ""
    if errors:
        items = "".join(f"<li>{esc(e)}</li>" for e in errors[:20])
        more = f"<li class='more'>另有 {len(errors) - 20} 条同类信息未展示</li>" if len(errors) > 20 else ""
        error_block = f"""
<div class="banner warn">
  <div class="banner-h">{len(errors)} 条采集/扫描异常 —— 相关结论可能不完整</div>
  <ul class="banner-list">{items}{more}</ul>
  <div class="banner-f">异常项涉及的资产应视为「未查清」，不可据此判定为安全。</div>
</div>"""

    # ── 规则覆盖缺口（P1：与 MD 对齐）────────────────────────
    uncovered = list((result.coverage or {}).get("uncovered") or [])
    coverage_block = ""
    if uncovered:
        chips = "".join(f"<code>{esc(r)}</code>" for r in uncovered)
        coverage_block = f"""
<h2>规则覆盖缺口</h2>
<div class="note">以下规则因日志缺少相应字段而无法判定，建议开启请求体/响应体落盘后复扫：</div>
<div class="chips">{chips}</div>"""

    # ── 资产变化（设备发现类扫描的核心信息）──────────────────
    changes = list(result.changes or [])
    changes_block = ""
    if changes:
        KIND_CN = {"new": "新增", "changed": "变更", "gone": "消失"}

        def _fmt_fields(fields: Any) -> str:
            """把 {'exposure': 'patched→exposed'} 渲染成可读文本。

            直接 str(dict) 会印出 Python 字典字面量（引号、花括号），
            放在给客户的报告里像程序调试输出。
            """
            if not isinstance(fields, dict) or not fields:
                return "-"
            parts = []
            for k, v in list(fields.items())[:6]:
                if isinstance(v, dict):  # 嵌套（如 before/after）就再摊一层
                    v = "、".join(f"{ik}={iv}" for ik, iv in list(v.items())[:4])
                parts.append(f"{k} = {v}")
            return "；".join(parts)

        rows = "".join(
            f"<tr><td class='mono'>{esc(c.get('host') or '-')}</td>"
            f"<td>{esc(KIND_CN.get(str(c.get('kind')), str(c.get('kind') or '-')))}</td>"
            f"<td class='mono nowrap'>{esc(c.get('at') or '-')}</td>"
            f"<td>{esc(_fmt_fields(c.get('fields'))[:160])}</td></tr>"
            for c in changes[:50]
        )
        changes_block = f"""
<h2>资产变化（{len(changes)} 项）</h2>
<table><thead><tr><th>主机</th><th>变化</th><th>时间</th><th>字段</th></tr></thead>
<tbody>{rows}</tbody></table>"""

    # 资产风险分布（单位"台"）—— 与上面的"命中条数"分开，避免单位混淆。
    ac = result.asset_risk_counts
    asset_kpis = ""
    if assets:
        asset_kpis = (
            '<div class="note" style="margin:14px 0 6px">资产风险分布（台）</div>'
            '<div class="kpis">'
            + "".join(
                f'<div class="kpi {cls}{"" if ac.get(lv) else " zero"}">'
                f'<div class="k">{cn}</div><div class="v">{ac.get(lv, 0)}</div></div>'
                for lv, cls, cn in (
                    ("critical", "crit", "严重"),
                    ("high", "high", "高危"),
                    ("medium", "mid", "中危"),
                    ("low", "low", "低危"),
                )
            )
            + "</div>"
        )

    # 方法论说明：报告的核心差异正是"怎么判的"，必须写进交付物里。
    # 口径与 CHANGELOG / docs 一致，不夸大能力。
    methodology_rows = "".join(
        f"<tr><td class='mono'>{esc(a)}</td><td>{esc(b)}</td></tr>"
        for a, b in (
            ("证据分级", "T1 = 协议层可复现响应；T2 = 指纹与版本交叉印证；T3 = 仅凭特征推测"),
            ("确认受影响", "PHP 版本低于该分支修复基线，且证据等级 ≥ T2"),
            ("无法判定", "版本不可识别，或证据等级不足 —— 不猜，明确标注待确认"),
            ("已修复", "版本不低于修复基线，且未命中任何利用特征"),
            ("判定优先级", "发行版 changelog 回移 > 补丁标记 > 构建时间 > 版本号"),
            ("能力边界", "远程只能给出「疑似」，本地采集才能给出「确认」"),
        )
    )

    html = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(kind_title)} · {esc(result.scan_id)}</title>
<style>
  :root{{--ink:#0f172a;--ink2:#475569;--ink3:#7c8798;--line:#e6e9ef;--line2:#eef1f5;
        --bg:#fff;--soft:#f8fafc;--crit:#b42318;--high:#b54708;--mid:#a16207;--low:#067647;
        --accent:#1d4ed8;--accent-soft:#eef2fd}}
  *{{box-sizing:border-box}}
  body{{margin:0;background:#eceff3;color:var(--ink);
       font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
       -webkit-font-smoothing:antialiased;font-size:13px;line-height:1.6}}
  .page{{max-width:940px;margin:28px auto;background:var(--bg);padding:40px 48px 40px;
        border-radius:2px;box-shadow:0 1px 2px rgba(16,24,40,.06),0 16px 40px -16px rgba(16,24,40,.18)}}

  /* ── 页眉：品牌行 + 标题 + 元信息 + 风险徽章 ── */
  header{{display:flex;align-items:flex-start;gap:20px;padding-bottom:18px;
         border-bottom:1px solid var(--line);margin-bottom:8px}}
  header .t{{flex:1;min-width:0}}
  .logo{{display:flex;align-items:center;gap:10px;margin-bottom:14px}}
  .logo .mark{{display:block;flex:0 0 auto;line-height:0}}
  .logo .nm{{font-size:13.5px;font-weight:660;letter-spacing:.2px;color:var(--ink)}}
  .logo .nm em{{font-style:normal;color:var(--ink3);font-weight:500;margin-left:2px}}
  .logo .tg{{font-size:11.5px;color:var(--ink3);border-left:1px solid var(--line);
            padding-left:10px;white-space:nowrap}}
  h1{{font-size:25px;margin:0 0 10px;letter-spacing:-.4px;font-weight:680;line-height:1.25}}
  .meta{{color:var(--ink3);font-size:12px;line-height:1.75}}
  .meta b{{color:var(--ink2);font-weight:600}}
  .meta .mono{{color:var(--ink2)}}
  /* 风险徽章：右上角，颜色随等级 */
  .sev{{flex:0 0 auto;text-align:center;border:1px solid var(--line);border-radius:10px;
       padding:10px 16px;background:var(--soft);min-width:96px}}
  .sev .k{{font-size:10.5px;color:var(--ink3);letter-spacing:.5px}}
  .sev b{{display:block;font-size:19px;line-height:1.3;margin-top:3px;letter-spacing:.5px}}
  .sev.critical{{background:#fdf3f2;border-color:#f3cdc8}} .sev.critical b{{color:var(--crit)}}
  .sev.high{{background:#fdf7ee;border-color:#f0dcc2}}     .sev.high b{{color:var(--high)}}
  .sev.medium{{background:#fdfaee;border-color:#ece0b9}}   .sev.medium b{{color:var(--mid)}}
  .sev.low{{background:#f0f9f4;border-color:#c6e5d3}}      .sev.low b{{color:var(--low)}}

  /* ── 标题 ── */
  h2{{font-size:14.5px;margin:32px 0 10px;padding-left:10px;border-left:3px solid var(--accent);
     line-height:1.3;font-weight:650}}
  h2 .cnt{{color:var(--ink3);font-weight:500;font-size:12.5px;margin-left:6px}}

  /* ── 异常横幅（必须在最上方，影响结论可信度）── */
  .banner{{border-radius:8px;padding:14px 16px;margin:20px 0 0;border:1px solid}}
  .banner.warn{{background:#fffbeb;border-color:#f3e0b0}}
  .banner-h{{font-weight:650;font-size:13px;color:#8a5a00}}
  .banner-list{{margin:8px 0 0;padding-left:18px;color:#7a5200;font-size:12px;line-height:1.7;
               max-height:180px;overflow:auto}}
  .banner-list li.more{{color:#a07a2a;list-style:none;margin-left:-18px}}
  .banner-f{{margin-top:8px;padding-top:8px;border-top:1px dashed #e8d49a;
            font-size:11.5px;color:#96702a}}

  /* ── KPI ── */
  .kpis{{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0 8px}}
  .kpi{{flex:1 1 130px;border:1px solid var(--line);border-radius:10px;padding:13px 16px;
       background:var(--soft);position:relative;overflow:hidden}}
  .kpi::before{{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--line)}}
  .kpi .k{{font-size:11.5px;color:var(--ink3)}}
  .kpi .v{{font-size:24px;font-weight:680;font-variant-numeric:tabular-nums;margin-top:3px;
          line-height:1.15;letter-spacing:-.5px}}
  .kpi.crit::before{{background:var(--crit)}} .kpi.crit .v{{color:var(--crit)}}
  .kpi.high::before{{background:var(--high)}} .kpi.high .v{{color:var(--high)}}
  .kpi.mid::before{{background:var(--mid)}}   .kpi.mid .v{{color:var(--mid)}}
  .kpi.low::before{{background:var(--low)}}   .kpi.low .v{{color:var(--low)}}
  /* 计数为 0 时**一律灰化** —— 0 用语义色会让人以为"有个 0 级的风险要处理"。
     注意选择器权重：必须写成 .kpi.zero .v 且排在最后才压得住上面的语义色。 */
  .kpi.zero::before{{background:var(--line)}}
  .kpi.zero .v{{color:var(--ink3)}}

  /* ── 表格 ── */
  table{{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:4px}}
  th{{text-align:left;font-size:11px;letter-spacing:.3px;color:var(--ink3);font-weight:600;
     border-bottom:1px solid var(--line);padding:8px 10px;background:var(--soft);white-space:nowrap}}
  td{{padding:9px 10px;border-bottom:1px solid var(--line2);vertical-align:top}}
  tbody tr:last-child td{{border-bottom:1px solid var(--line)}}
  tbody tr:hover td{{background:#fafbfd}}
  .mono{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11.5px;
        font-variant-numeric:tabular-nums}}
  .nowrap{{white-space:nowrap}}
  .rulename{{min-width:180px;max-width:260px}}
  .evi{{color:var(--ink2);word-break:break-word;max-width:360px;font-size:12px}}
  .empty{{text-align:center;color:var(--ink3);padding:22px;font-size:12.5px}}

  /* ── 标签 ── */
  .tag{{display:inline-block;padding:1px 8px;border-radius:5px;font-size:11px;font-weight:600;
       border:1px solid transparent;white-space:nowrap;line-height:1.7}}
  .tag.critical{{color:var(--crit);background:#fdf2f1;border-color:#f5d3cf}}
  .tag.high{{color:var(--high);background:#fdf6ec;border-color:#f2ddc0}}
  .tag.medium{{color:var(--mid);background:#fdfaeb;border-color:#eee2b8}}
  .tag.low{{color:var(--low);background:#eef8f2;border-color:#bfe3cd}}

  /* ── 说明块 / 代码片 ── */
  .note{{color:var(--ink3);font-size:12px;line-height:1.75;margin:-2px 0 10px}}
  .chips{{display:flex;gap:6px;flex-wrap:wrap}}
  .chips code,.adv code{{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;
       background:var(--soft);border:1px solid var(--line);border-radius:5px;padding:1px 6px;
       color:var(--ink2)}}
  ol.adv{{margin:6px 0 0 20px;padding:0;font-size:12.5px;line-height:1.9;color:var(--ink2)}}
  ol.adv li{{margin-bottom:7px}}
  ol.adv li::marker{{color:var(--accent);font-weight:600}}

  /* ── 页脚 ── */
  footer{{margin-top:36px;padding-top:16px;border-top:1px solid var(--line);
         color:var(--ink3);font-size:11.5px;line-height:1.85}}
  footer .brand{{display:flex;align-items:center;gap:8px;margin-top:10px;color:var(--ink2);
                font-size:11.5px}}

  /* ── 打印 ── */
  @media print{{
    @page{{margin:14mm}}
    body{{background:#fff;font-size:11.5px}}
    .page{{box-shadow:none;margin:0;padding:0;max-width:none;border-radius:0}}
    h2{{break-after:avoid}} tr,{{break-inside:avoid}}
    thead{{display:table-header-group}}
    .logo svg,.sev,.tag,.kpi{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
  }}
</style></head>
<body><div class="page">
<header>
  <div class="t">
    <div class="logo">
      <span class="mark">{logo_svg}</span>
      <span class="nm">{esc(APP_NAME_CN)} <em>{esc(APP_NAME_EN)}</em></span>
      <span class="tg">{esc(APP_TAGLINE)}</span>
    </div>
    <h1>{esc(kind_title)}</h1>
    <div class="meta">
      扫描编号 <span class="mono">{esc(result.scan_id)}</span> ·
      类型 <b>{esc(kind_label)}</b> · 目标 <b>{esc(target_desc)}</b><br>
      开始 {esc(result.started_at or "-")} · 结束 {esc(result.finished_at or "-")}
    </div>
  </div>
  <div class="sev {risk_class(result.risk)}">
    <div class="k">风险等级</div><b>{badge(result.risk)}</b>
  </div>
</header>
{error_block}

<h2>结论摘要</h2>
<div class="note" style="margin:0 0 6px">日志/扫描命中（条）</div>
<div class="kpis">
  <div class="kpi crit{"" if counts.get("critical") else " zero"}"><div class="k">严重</div><div class="v">{counts.get("critical", 0)}</div></div>
  <div class="kpi high{"" if counts.get("high") else " zero"}"><div class="k">高危</div><div class="v">{counts.get("high", 0)}</div></div>
  <div class="kpi mid{"" if counts.get("medium") else " zero"}"><div class="k">中危</div><div class="v">{counts.get("medium", 0)}</div></div>
  <div class="kpi low{"" if counts.get("low") else " zero"}"><div class="k">低危</div><div class="v">{counts.get("low", 0)}</div></div>
</div>
{asset_kpis}
<div class="note">
  共评估 <b>{len(assets)}</b> 个 Web 资产，其中 <b>{len(exposed)}</b> 个 PHP 版本低于修复基线；
  日志侧命中 <b>{len(result.findings)}</b> 条。
</div>

<h2>Web 资产</h2>
<table><thead><tr><th>目标</th><th>PHP 版本</th><th>SAPI</th><th>版本判定</th><th>风险</th></tr></thead>
<tbody>{asset_rows}</tbody></table>
{coverage_block}
{changes_block}

<h2>日志侧发现<span class="cnt">（{len(result.findings)} 条）</span></h2>
<table><thead><tr><th>规则</th><th>名称</th><th>级别</th><th>来源</th><th>证据</th></tr></thead>
<tbody>{finding_rows}</tbody></table>

<h2>整改建议</h2>
<ol class="adv">{"".join(advice)}</ol>

<h2>检测方法与判据</h2>
<div class="note">本节说明报告中每条结论是怎么得出的，便于复核与质疑。</div>
<table><thead><tr><th>口径</th><th>说明</th></tr></thead>
<tbody>{methodology_rows}</tbody></table>

<footer>
  本报告基于远程探测与本地采集的事实生成，结论区分「确认受影响 / 无法判定」两类；
  未标注为确认的条目需结合目标主机实际情况复核。<br>
  生成时间 {esc(result.finished_at or result.started_at or "-")} ·
  生成工具 见微 Pinpoint v{esc(_tool_version)}
  <div class="brand">{logo_svg}<span>{esc(APP_NAME_CN)} {esc(APP_NAME_EN)} · {esc(APP_TAGLINE)}</span></div>
</footer>
</div></body></html>
"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(html, encoding="utf-8")
    return p
