"""敏感内容脱敏。

为什么需要：
  检测命中时，证据里会包含攻击者的原始载荷（例如上传文件名里的 PHP 代码）。
  如果原样写进报告，会造成两个问题：
    1. 报告文件本身会被客户的杀毒 / EDR 判定为恶意文件，无法打开或上传
    2. 载荷在报告里二次传播，扩大暴露面

策略：保留可判定的结构性特征（长度、是否存在代码标记），抹掉可执行内容。
"""

from __future__ import annotations

import re

# PHP 代码块（含开标签到结束标签）
_PHP_BLOCK = re.compile(r"<\?(?:php|=).*?\?>", re.IGNORECASE | re.DOTALL)

# 序列化对象前缀
_SERIALIZED = re.compile(r"\|(?:O|C|a|r):\d+:")

# 长 base64 / hex 串
#
# 匹配顺序与形状判定：
#   SHA256 是 64 个十六进制字符，而 base64 字母表 [A-Za-z0-9+/] 同样覆盖 0-9a-f，
#   若一律先按 hex 处理，"A"*200 这种纯 base64 载荷就会被误判成 hex blob；
#   反过来若一律按 base64 处理，64 位 SHA256 指纹就会被抹掉 ——
#   资产的 favicon / asset_fingerprints 正是 SHA256，抹掉等于交付物失去价值。
#
# 因此按**长度 + 字符集**判定：
#   · 长度 40/64/128 且全是十六进制字符 → hex（SHA1 / SHA256 / SHA512 指纹）
#   · 其它长串 → base64（攻击载荷）
# 这样两种形态各归各的，占位符也如实反映原串。
_HEX_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")
_HEX = re.compile(r"\b[0-9a-fA-F]{40,}\b")
_B64 = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")

# 命令执行类调用
_CMD = re.compile(
    r"\b(system|exec|shell_exec|passthru|popen|proc_open|eval|assert)\s*\([^)]{0,120}\)",
    re.IGNORECASE,
)


def _mask_blob(m: re.Match) -> str:
    """把一段长串按其形状脱敏：标准哈希长度 → HEX-BLOB，否则 → BASE64-BLOB。

    形状判定保证：
      · 64 位 SHA256（纯十六进制、长度正好 64）→ HEX-BLOB，指纹语义不丢；
      · 真正的 base64 载荷（含 + / = 或长度不符哈希）→ BASE64-BLOB。
    两者都仍然被抹掉内容 —— 这里只是让占位符如实反映原串的形态。
    """
    raw = m.group(0)
    if _HEX_HASH_RE.match(raw):
        return f"[HEX-BLOB len={len(raw)}]"
    return f"[BASE64-BLOB len={len(raw)}]"


def redact(text: str, *, max_len: int = 240) -> str:
    """把文本中的可执行载荷替换为结构占位符。"""
    if not text:
        return text
    out = text
    out = _PHP_BLOCK.sub(lambda m: f"[PHP-CODE-BLOCK len={len(m.group(0))}]", out)
    out = _SERIALIZED.sub(lambda m: f"[SERIALIZED-OBJ len={len(m.group(0))}]", out)
    out = _CMD.sub(lambda m: f"[{m.group(1)}-CALL len={len(m.group(0))}]", out)
    # base64 优先：先吃掉含 + / = 的长串，剩下的纯 hex 由 _HEX 处理。
    # 两者都用形状判定，避免把 SHA256 指纹当成 base64 载荷。
    out = _B64.sub(_mask_blob, out)
    out = _HEX.sub(_mask_blob, out)
    if len(out) > max_len:
        out = out[:max_len] + "..."
    return out


#: 这些键的值是**结构化标识或哈希**，不是自由文本，绝不能脱敏：
#:   - favicon / favicon_sha256 / asset_fingerprints：设备指纹哈希，
#:     客户要靠它去 Shodan / Fofa 交叉比对，抹掉等于交付物失去价值；
#:   - ini_sha256：加固前后的配置一致性校验依据；
#:   - 版本号 / 状态 / 风险等级：结论字段，不能被 max_len 截断改写。
STRUCTURED_KEYS: frozenset[str] = frozenset(
    {
        "favicon",
        "favicon_sha256",
        "favicon_mmh3",
        "asset_fingerprints",
        "ini_sha256",
        "version",
        "fixed_release",
        "status",
        "risk",
        "confidence",
        "severity",
        "cves",
        "rule_id",
        "scan_id",
        "host",
        "id",
        "verdict_status",
        "exposure",
        "needs_action",
    }
)


def redact_obj(obj, *, max_len: int = 240, skip_keys: frozenset[str] | None = None):
    """递归脱敏任意可 JSON 序列化的结构。

    `skip_keys` 里的键**原样保留**：结构化标识（哈希、版本号、结论字段）
    不是攻击载荷，脱敏它们会毁掉交付物的可用性。
    """
    skip = STRUCTURED_KEYS if skip_keys is None else skip_keys
    if isinstance(obj, str):
        return redact(obj, max_len=max_len)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in skip and isinstance(v, (str, int, float, bool, list, tuple, type(None))):
                out[k] = v
                continue
            out[k] = redact_obj(v, max_len=max_len, skip_keys=skip)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v, max_len=max_len, skip_keys=skip) for v in obj]
    return obj
