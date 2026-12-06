"""生成用于截图/演示的数据集（不接触任何真实目标）。

为什么需要这个脚本：

  1. **截图要能复现**。README 里的界面图如果是"某次碰巧扫到的数据"，
     下次想更新就得再编一份；有了脚本，`make demo` 就能重建同一套画面。
  2. **地址必须安全**。README 声称截图用的是 RFC 5737 文档专用段，
     那就必须真的是 `203.0.113.0/24` —— 而不是随手写的 `127.0.0.1`。
     文档段永远不会被路由，任何人照着截图去扫也不会波及真实资产。
  3. **要展示真实的产品形态**。一套"全绿"或者"全红"的假数据看不出工具价值；
     这套数据刻意做成 **3 暴露 / 3 已修复 / 1 待确认 / 3 不涉及**，
     连"待确认"这种诚实的能力边界也放进去。

用法::

    python scripts/seed_demo.py --data-dir ./p2s-data-demo
    P2S_DATA_DIR=./p2s-data-demo python -m p2s.cli serve --port 18080
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from datetime import datetime, timedelta
from pathlib import Path

#: 演示基准时间：默认取"现在"，让截图里的相对时间（"12 分钟前"）读起来自然。
#: 需要固定时间点复现时用 --now 覆盖。
NOW = datetime.now().replace(microsecond=0)


def _id(host: str) -> str:
    return hashlib.sha1(host.encode()).hexdigest()[:12]


def _ts(minutes_ago: int = 0, days_ago: int = 0) -> str:
    t = NOW - timedelta(minutes=minutes_ago, days=days_ago)
    return t.strftime("%Y-%m-%dT%H:%M:%S")


def _asset(
    host: str,
    *,
    device_type: str,
    device_label: str,
    product: str,
    exposure: str,
    php_version: str | None = None,
    sapi: str | None = None,
    risk: str = "low",
    confidence: float = 0.95,
    vendor: str = "",
    group: str = "生产环境",
    owner: str = "",
    evidence: list[str] | None = None,
    remediation: list[str] | None = None,
    evidence_level: str = "service",
    first_days: int = 30,
    checked_minutes: int = 30,
    host_report: dict | None = None,
) -> dict:
    return {
        "id": _id(host),
        "host": host,
        "group": group,
        "owner": owner,
        "note": "",
        "first_seen": _ts(days_ago=first_days),
        "last_checked": _ts(minutes_ago=checked_minutes),
        "alive": True,
        "confidence": confidence,
        "device_type": device_type,
        "device_label": device_label,
        "vendor": vendor,
        "vendor_source": "signature" if vendor else "",
        "product": product,
        "product_source": "signature",
        "php_present": php_version is not None or exposure == "unknown",
        "php_version": php_version,
        "sapi": sapi,
        "exposure": exposure,
        "risk": risk,
        "evidence": evidence or [],
        "evidence_level": evidence_level,
        "remediation": remediation or [],
        "remediation_status": "open" if exposure == "exposed" else "none",
        "remediation_updated_at": _ts(days_ago=2) if exposure == "exposed" else "",
        "change": {"at": _ts(days_ago=first_days), "kind": "new", "fields": {}},
        "change_history": [{"at": _ts(days_ago=first_days), "kind": "new", "fields": {}}],
        "host_verified": bool(host_report),
        "host_report": host_report,
        "host_issues": (
            [s["name"] for s in host_report["settings"] if not s.get("ok", True)] if host_report else []
        ),
        "host_reason": host_report["installs"][0]["reason"] if host_report else "",
        "ignored_reason": "",
        "source": "discover",
    }


def _host_report(
    hostname: str,
    *,
    version: str,
    sapi: str,
    ini: str,
    fixed_release: str,
    verdict: str,
    needs_action: bool,
    reason: str,
    settings: list[dict],
    checked_minutes: int = 30,
) -> dict:
    """一份本地取证报告。

    加固页的目标列表来自这里：没有 host_report 的主机会显示「无需加固」，
    截图就全是空状态 —— 那样看不出"生成加固包"这个能力到底长什么样。
    """
    return {
        "hostname": hostname,
        "ip": hostname,
        "platform": "Linux x86_64（Debian 12）",
        "checked_at": _ts(minutes_ago=checked_minutes),
        "risk": "critical" if needs_action else "low",
        "php_bin": "/usr/bin/php",
        "ini_path": ini,
        "ini_sha256": hashlib.sha256(ini.encode()).hexdigest(),
        # ini_files 的真实格式是 [{"path":..., "values":{k: v}}] —— 加固计划
        # 就是按这里记录的**目标 ini 文件实际值**算动作的（不是按运行值，
        # 因为 CLI 和 FPM 的 ini 常常不是同一个）。
        "ini_files": [{"path": ini, "values": {s["name"]: str(s["actual"]) for s in settings}}],
        "ini_candidates": [],
        "installs": [
            {
                "path": "/usr/bin/php",
                "real_path": "/usr/bin/php8.2" if version.startswith("8.2") else "/usr/bin/php8.4",
                "version": version,
                "sapi": sapi,
                "ini": ini,
                "verdict_status": verdict,
                "needs_action": needs_action,
                "fixed_release": fixed_release,
                "reason": reason,
            }
        ],
        "settings": settings,
        "pool_overrides": [],
        "processes": [f'"php-fpm: pool www","{1000 + len(settings)}","www-data","0","48 M"'],
        "artifacts": [],
        "errors": [],
    }


def build_assets() -> list[dict]:
    """10 台资产，覆盖三种结论 + 四类非 PHP 设备。

    刻意让"暴露"占 3 台而不是 0 台 —— 一个演示环境如果全绿，
    看的人无法判断这个工具到底能不能发现问题。
    """
    return [
        _asset(
            "203.0.113.11",
            device_type="php_app",
            device_label="PHP 应用站点",
            product="订单服务（Nginx + PHP-FPM）",
            php_version="8.2.34",
            sapi="fpm-fcgi",
            exposure="exposed",
            risk="critical",
            owner="张岚",
            evidence=[
                "响应头 X-Powered-By: PHP/8.2.34（T1 服务级标识）",
                "GET /index.php 返回 PHP 会话 Cookie PHPSESSID",
                "版本 8.2.34 < 修复基线 8.2.35",
            ],
            remediation=[
                "升级 PHP 到 8.2.35 或更高（唯一完整修复）",
                "临时缓解：在 php.ini 关闭 session.upload_progress.enabled 并重启 php-fpm",
                "复扫确认：升级后重启服务，用本工具「资产测绘」重新判定",
            ],
            host_report=_host_report(
                "203.0.113.11",
                version="8.2.34",
                sapi="fpm-fcgi",
                ini="/etc/php/8.2/fpm/php.ini",
                fixed_release="8.2.35",
                verdict="exposed",
                needs_action=True,
                reason="版本 8.2.34 < 修复基线 8.2.35，且 4 项高危配置未收敛",
                checked_minutes=25,
                settings=[
                    {
                        "name": "session.upload_progress.enabled",
                        "actual": "1",
                        "expected": "0",
                        "ok": False,
                        "note": "上传进度特性是 PHP2Shell 攻击链的入口，未使用时应关闭",
                    },
                    {
                        "name": "expose_php",
                        "actual": "On",
                        "expected": "Off",
                        "ok": False,
                        "note": "响应头暴露 PHP 版本，等于主动告知攻击者该用哪个 PoC",
                    },
                    {
                        "name": "allow_url_include",
                        "actual": "On",
                        "expected": "Off",
                        "ok": False,
                        "note": "允许远程包含，配合文件包含可直接远程执行",
                    },
                    {
                        "name": "memory_limit",
                        "actual": "-1",
                        "expected": "128M",
                        "ok": False,
                        "note": "不限制内存会放大 OOM 型攻击的效果",
                    },
                    {
                        "name": "display_errors",
                        "actual": "Off",
                        "expected": "Off",
                        "ok": True,
                        "note": "",
                    },
                ],
            ),
        ),
        _asset(
            "203.0.113.12",
            device_type="php_app",
            device_label="PHP 应用站点",
            product="订单服务（Nginx + PHP-FPM）",
            php_version="8.3.36",
            sapi="fpm-fcgi",
            exposure="patched",
            risk="low",
            owner="张岚",
            evidence=[
                "响应头 X-Powered-By: PHP/8.3.36（T1 服务级标识）",
                "版本 8.3.36 ≥ 修复基线 8.3.36",
            ],
            checked_minutes=45,
        ),
        _asset(
            "203.0.113.13",
            device_type="php_app",
            device_label="PHP 应用站点",
            product="开放 API（Apache + mod_php）",
            php_version="8.4.26",
            sapi="apache2handler",
            exposure="exposed",
            risk="critical",
            owner="李维",
            evidence=[
                "响应头 X-Powered-By: PHP/8.4.26（T1 服务级标识）",
                "Server: Apache/2.4.62 (Debian)",
                "版本 8.4.26 < 修复基线 8.4.27",
            ],
            remediation=[
                "升级 PHP 到 8.4.27 或更高（唯一完整修复）",
                "升级后需重启 apache2 并在 phpinfo 确认生效",
            ],
            host_report=_host_report(
                "203.0.113.13",
                version="8.4.26",
                sapi="apache2handler",
                ini="/etc/php/8.4/apache2/php.ini",
                fixed_release="8.4.27",
                verdict="exposed",
                needs_action=True,
                reason="版本 8.4.26 < 修复基线 8.4.27；2 项配置未收敛",
                checked_minutes=40,
                settings=[
                    {
                        "name": "session.upload_progress.enabled",
                        "actual": "1",
                        "expected": "0",
                        "ok": False,
                        "note": "上传进度特性是 PHP2Shell 攻击链的入口，未使用时应关闭",
                    },
                    {
                        "name": "session.use_strict_mode",
                        "actual": "0",
                        "expected": "1",
                        "ok": False,
                        "note": "未开启严格模式时，服务端接受客户端自选的会话 ID",
                    },
                    {
                        "name": "expose_php",
                        "actual": "Off",
                        "expected": "Off",
                        "ok": True,
                        "note": "",
                    },
                ],
            ),
        ),
        _asset(
            "203.0.113.14",
            device_type="php_app",
            device_label="PHP 应用站点",
            product="开放 API（Apache + mod_php）",
            php_version="8.4.27",
            sapi="apache2handler",
            exposure="patched",
            risk="low",
            owner="李维",
            evidence=[
                "响应头 X-Powered-By: PHP/8.4.27（T1 服务级标识）",
                "版本 8.4.27 ≥ 修复基线 8.4.27",
            ],
            checked_minutes=50,
        ),
        _asset(
            "203.0.113.15",
            device_type="php_app",
            device_label="PHP 应用站点",
            product="后台管理（Nginx + PHP-FPM）",
            php_version="8.5.12",
            sapi="fpm-fcgi",
            exposure="patched",
            risk="low",
            owner="王琛",
            evidence=[
                "响应头 X-Powered-By: PHP/8.5.12（T1 服务级标识）",
                "版本 8.5.12 ≥ 修复基线 8.5.12",
            ],
            checked_minutes=90,
        ),
        _asset(
            "203.0.113.18",
            device_type="php_app",
            device_label="PHP 应用站点",
            product="内容站（Nginx + PHP-FPM）",
            php_version="8.5.11",
            sapi="fpm-fcgi",
            exposure="exposed",
            risk="critical",
            owner="王琛",
            evidence=[
                "响应头 X-Powered-By: PHP/8.5.11（T1 服务级标识）",
                "版本 8.5.11 < 修复基线 8.5.12",
            ],
            remediation=[
                "升级 PHP 到 8.5.12 或更高（唯一完整修复）",
                "该站点为外网可访问，建议优先处置",
            ],
            checked_minutes=75,
        ),
        _asset(
            "203.0.113.25",
            device_type="php_app",
            device_label="PHP 应用站点",
            product="旧版门户",
            php_version=None,
            sapi="fpm-fcgi",
            exposure="unknown",
            risk="medium",
            confidence=0.62,
            owner="",
            evidence=[
                "检测到 PHPSESSID Cookie（T2 行为级标识）",
                "响应头无 X-Powered-By，版本号被 hide 或由代理剥离",
                "结论：无法从远程确认版本，需要本地取证补一次",
            ],
            remediation=[
                "跑一次「本地取证」（Agent 只读采集）确认实际版本",
                "在拿到版本之前，不能当作已修复",
            ],
            checked_minutes=120,
        ),
        _asset(
            "203.0.113.31",
            device_type="firewall",
            device_label="防火墙 / 安全网关",
            product="企业下一代防火墙",
            exposure="not_php",
            risk="low",
            confidence=0.88,
            vendor="示例网络",
            group="网络设备",
            evidence=["登录页标题命中产品级特征（T1）", "443 端口 TLS 证书 O 字段与产品一致"],
            checked_minutes=180,
        ),
        _asset(
            "203.0.113.32",
            device_type="switch",
            device_label="交换机",
            product="接入交换机",
            exposure="not_php",
            risk="low",
            confidence=0.81,
            vendor="示例网络",
            group="网络设备",
            evidence=["TLS 证书 CN 命中设备型号（T2）", "无 PHP 迹象"],
            checked_minutes=200,
        ),
        _asset(
            "203.0.113.41",
            device_type="storage",
            device_label="存储设备",
            product="NAS 文件服务器",
            exposure="not_php",
            risk="low",
            confidence=0.9,
            vendor="示例存储",
            group="网络设备",
            evidence=["管理界面标题命中产品级特征（T1）", "无 HTTP 动态语言迹象"],
            checked_minutes=240,
        ),
    ]


def build_scans(assets: list[dict]) -> list[dict]:
    """三份扫描报告 —— 让「最近扫描」有内容，且三种类型都有。"""
    by_host = {a["host"]: a for a in assets}

    def report(scan_id: str, kind: str, label: str, started: str, targets: list[dict]) -> dict:
        exposed = sum(1 for t in targets if t["exposure"] == "exposed")
        return {
            "scan_id": scan_id,
            "kind": kind,
            "target_label": label,
            "target_count": len(targets),
            "started_at": started,
            "finished_at": started,
            "risk": "critical" if exposed else "low",
            "severity_counts": {"critical": exposed} if exposed else {},
            "assets": targets,
            "findings": [],
            "host_reports": [],
            "changes": [],
            "coverage": {},
            "errors": [],
        }

    return [
        report(
            "discover-8f31c2a4e7",
            "discover",
            "203.0.113.0/24",
            _ts(minutes_ago=30),
            [by_host[h] for h in ("203.0.113.11", "203.0.113.12", "203.0.113.13", "203.0.113.14")],
        ),
        report(
            "discover-4c90be17d2",
            "discover",
            "203.0.113.16/28",
            _ts(minutes_ago=75),
            [by_host[h] for h in ("203.0.113.18", "203.0.113.25")],
        ),
        report(
            "logs-2ab7f05614",
            "logs",
            "access.log（样例）",
            _ts(minutes_ago=120),
            [],
        ),
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description="生成截图/演示用数据集")
    ap.add_argument("--data-dir", default="./p2s-data-demo", help="数据目录")
    ap.add_argument("--force", action="store_true", help="覆盖已存在的目录")
    ap.add_argument("--now", default="", help="固定基准时间（ISO 格式），默认取当前时间")
    args = ap.parse_args()

    if args.now:
        global NOW
        NOW = datetime.fromisoformat(args.now)

    data = Path(args.data_dir).resolve()
    if data.exists():
        if not args.force:
            print(f"目录已存在：{data}\n加 --force 覆盖，或换个 --data-dir。")
            return 1
        shutil.rmtree(data)
    data.mkdir(parents=True)
    (data / "scans").mkdir(exist_ok=True)
    (data / "uploads").mkdir(exist_ok=True)
    (data / "hardening").mkdir(exist_ok=True)

    assets = build_assets()
    # 写成 assets.json：控制台首次启动会自动导入 SQLite
    (data / "assets.json").write_text(json.dumps(assets, ensure_ascii=False, indent=1), encoding="utf-8")

    for rep in build_scans(assets):
        (data / "scans" / f"{rep['scan_id']}.json").write_text(
            json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        # 同步生成 .md / .html —— 否则「报告中心」的 HTML / MD 下载按钮会 404。
        #
        # 之前只写 .json，于是演示数据下点「HTML」必然 404（实测确认）。
        # 而 README 的截图正是用这套数据拍的 —— 演示数据必须能走完
        # 客户实际会走的那条路，否则演示就是假的。
        try:
            import dataclasses

            from p2s.core import report as R

            # JSON 里含 ScanResult 的**属性**（risk / severity_counts），
            # 它们不是构造参数 —— 只传真正的字段。
            field_names = {f.name for f in dataclasses.fields(R.ScanResult)}
            res = R.ScanResult(**{k: v for k, v in rep.items() if k in field_names})
            R.to_markdown(res, data / "scans" / f"{rep['scan_id']}.md")
            R.to_html(res, data / "scans" / f"{rep['scan_id']}.html")
        except Exception as exc:  # noqa: BLE001 —— 报告生成失败不该让整个 seed 挂掉
            print(f"  [WARN] {rep['scan_id']} 的 md/html 生成失败：{exc}")

    exp: dict[str, int] = {}
    for a in assets:
        exp[a["exposure"]] = exp.get(a["exposure"], 0) + 1
    print(f"已生成演示数据：{data}")
    print(f"  资产 {len(assets)} 台  " + "  ".join(f"{k}={v}" for k, v in sorted(exp.items())))
    print("  扫描报告 3 份")
    print("\n启动：")
    print(f"  set P2S_DATA_DIR={data}")
    print("  python -m p2s.cli serve --port 18080")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
