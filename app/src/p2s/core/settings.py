"""关键 ini 配置的**期望值与整改建议**——全工具唯一来源。

为什么单独抽一个模块：
  历史上同一个配置项在 5 个地方各写了一份期望值 / 建议文案，结果互相矛盾。
  最典型的是 ``memory_limit``：
    · ``rulebook.RES-001`` 明确写「设为 -1（无限制）会让 OOM 更快、更彻底」，
      建议 128M；
    · 而取证判定与整改文案却一律建议 ``-1``。

  CVE-2026-109618 正是 OOM 路径 —— 建议客户把 memory_limit 设成无限制，
  等于**主动放大正在被检测的攻击面**；同时把规则库认为正确的 128M 标红。

现在所有位置统一从这里取：
    ``EXPECTED_SETTINGS`` —— 期望值
    ``SETTING_ADVICE``    —— 整改建议文案
    ``setting_ok()``      —— 判定是否达标
规则库（``rulebook``）仍是规则的**权威来源**，本模块只做"取证口径"的对齐。

注意：这只是**攻击面缓解**，不等于修复 —— 唯一完整修复是升级 PHP 到修复版本。
"""

from __future__ import annotations

from . import rulebook

#: 期望值来源：优先取规则库的 recommended，规则库没有的才用这里的兜底表。
#: 这样"规则库说 128M、取证说 -1"这类矛盾就不可能再出现。
_FALLBACK_EXPECTED: dict[str, str] = {
    "session.upload_progress.enabled": "0",
    "fatal_error_backtraces": "0",
    "memory_limit": "128M",
    "post_max_size": "8M",
}


def expected_value(name: str, default: str = "") -> str:
    """取某配置项的期望值（规则库优先）。"""
    val = rulebook.recommended_value(name, "")
    if val:
        return val
    return _FALLBACK_EXPECTED.get(name, default)


#: 关键配置项的期望值（取证判定用）
EXPECTED_SETTINGS: dict[str, str] = {
    name: expected_value(name, fallback) for name, fallback in _FALLBACK_EXPECTED.items()
}

#: 某些配置项允许多个合格取值（如 post_max_size 业务需求不同）
_ACCEPTED: dict[str, set[str]] = {
    "post_max_size": {"8M", "32M"},
    "memory_limit": {"128M", "256M", "512M"},
}


def setting_ok(name: str, actual: str) -> bool:
    """判断某配置项的实际值是否达标。

    ``memory_limit`` 不能简单地判"等于期望值"：业务体量不同，128M/256M/512M
    都可能是合理选择。但**无限（-1）永远不达标** —— 那正是 OOM 攻击面最大
    的配置，绝不能因为"业务需要"就放行。
    """
    a = (actual or "").strip()
    if name not in EXPECTED_SETTINGS:
        return True
    if name == "memory_limit":
        if a.upper() in {"-1", "0"}:
            return False
        return a.upper() in _ACCEPTED["memory_limit"]
    exp = EXPECTED_SETTINGS[name]
    if name == "post_max_size":
        return a.upper() in _ACCEPTED["post_max_size"]
    return a.lower() == exp.lower()


#: 整改建议文案（给客户看的可执行建议，不是复述问题）
SETTING_ADVICE: dict[str, str] = {
    "session.upload_progress.enabled": "在 php.ini 设 session.upload_progress.enabled=0 并重启 php-fpm / apache。"
    "这是两条 CVE 共用的主触发点（rfc1867 上传进度处理器在 SAPI 启动阶段就执行，"
    "**不依赖应用是否调用 session_start()**）；最快的临时缓解是在 WAF/反代里"
    "直接拦截 multipart 请求体中的 PHP_SESSION_UPLOAD_PROGRESS 字样。"
    "注意：关闭它只是减少攻击面，"
    "CVE-2026-109618 的 OOM 路径位于 Zend 引擎核心，**唯一完整修复是升级 PHP 到修复版本**",
    "fatal_error_backtraces": "在 php.ini 设 fatal_error_backtraces=0（PHP 8.5 起可用），改完重启 php-fpm / apache",
    "memory_limit": "在 php.ini 设一个**有限的** memory_limit（建议 128M，按业务测算后调整），"
    "改完重启 php-fpm / apache。"
    "**不要设成 -1（不限制）**：CVE-2026-109618 的 OOM 路径就是耗尽 worker 内存，"
    "不限制等于让 OOM 攻击更快、更彻底。"
    "设得过低会让图像处理、导入导出类业务直接 OOM，需按业务峰值测算",
    "post_max_size": "在 php.ini 设 post_max_size=8M 或 32M（与业务匹配），改完重启 php-fpm / apache",
}


def advice_for(name: str) -> str:
    """取某配置项的整改建议（无对应建议则返回空串）。"""
    return SETTING_ADVICE.get(name, "")
