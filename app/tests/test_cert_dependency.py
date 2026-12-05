"""证书取证依赖的回归测试。

真实事故（安全审计 P1-3）
------------------------
`discovery._cert_fields()` 里 `from cryptography import x509` 被包在
`except Exception: pass` 中。而 `cryptography` **没有声明在任何依赖清单里**
（pyproject 注释还写着"核心只依赖 httpx"），锁文件也没有 —— Makefile 的
`lock:` 目标甚至**主动把它当 cloudtest 闭包过滤掉**。

后果：干净 venv 装完，`import cryptography` 抛 ImportError → 被
`except Exception: pass` 吞掉 → **证书取证静默失效**：
- `subject` / `issuer` / `self_signed` / `san` / `expired` 全空；
- `identification.TIER1_FIELDS` 里的 `CERT` / `CERT_CN` 永远拿不到；
- README 承诺的 T1 级证据「TLS 证书 CN/O」实际不存在，厂商判定悄悄降级。

开发机"能用"纯属偶然（paramiko 闭包带入了 cryptography）。

这里锁三件事：
1. cryptography 必须声明在 pyproject 的核心依赖里；
2. 必须出现在锁文件里（否则 CI 的干净 venv 装不上）；
3. 缺失时必须**明确告警**，不能静默降级。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parent.parent
ROOT = APP.parent


class TestDependencyDeclared:
    def test_in_pyproject_core_dependencies(self) -> None:
        """cryptography 必须是无条件核心依赖，不能只是某个 extra。"""
        text = (APP / "pyproject.toml").read_text(encoding="utf-8")
        # 找到 [project] 下的 dependencies 块（第一个 dependencies = [）
        m = re.search(r"(?ms)^dependencies\s*=\s*\[(.*?)\]", text)
        assert m, "pyproject.toml 里找不到 dependencies 块"
        block = m.group(1)
        assert "cryptography" in block, (
            "cryptography 不在核心 dependencies 里 —— 干净 venv 装完证书取证会"
            "静默失效（T1 级证据「TLS 证书 CN/O」拿不到）。"
        )

    def test_in_lock_file(self) -> None:
        """锁文件里必须有，否则 CI 的干净 venv 装不上。"""
        text = (APP / "requirements.lock.txt").read_text(encoding="utf-8")
        assert re.search(r"(?m)^cryptography==", text), (
            "requirements.lock.txt 缺 cryptography —— CI 干净 venv 装不上，证书取证静默失效"
        )

    def test_cffi_in_lock_file(self) -> None:
        """cryptography 的依赖 cffi 也要在锁文件里。"""
        text = (APP / "requirements.lock.txt").read_text(encoding="utf-8")
        assert re.search(r"(?m)^cffi==", text), "锁文件缺 cffi（cryptography 的依赖）"

    def test_makefile_lock_does_not_filter_it(self) -> None:
        """Makefile 的 lock 目标不能再把 cryptography 过滤掉。

        之前它被列在"cloudtest 闭包"的过滤列表里 —— 这正是它被漏掉的机制。
        """
        mk = (APP / "Makefile").read_text(encoding="utf-8")
        m = re.search(r"(?ms)^lock:.*?(?=^\w|\Z)", mk)
        assert m, "Makefile 里找不到 lock 目标"
        block = m.group(0)
        # 过滤行里不应出现 cryptography / cffi
        for line in block.splitlines():
            if "grep -v" in line and "freeze" not in line:
                assert "cryptography" not in line, f"lock 目标仍在过滤 cryptography：{line.strip()}"
                assert "cffi" not in line, f"lock 目标仍在过滤 cffi：{line.strip()}"


class TestNotSilentOnMissing:
    """缺失时必须告警，不能静默降级。"""

    def test_import_error_is_not_swallowed(self) -> None:
        """`_cert_fields` 必须单独捕获 ImportError 并告警。

        原来只有一个 `except Exception: pass` —— 缺依赖与"证书畸形"被当成
        同一件事，用户永远不知道自己的 T1 证据没拿到。
        """
        src = (APP / "src" / "p2s" / "core" / "discovery.py").read_text(encoding="utf-8")
        idx = src.find("from cryptography import x509")
        assert idx > 0, "找不到 cryptography 的 import"
        tail = src[idx : idx + 2500]
        assert "except ImportError" in tail, (
            "证书解析没有单独捕获 ImportError —— 缺 cryptography 时会静默降级"
        )
        assert "警告" in tail or "warn" in tail.lower(), "缺依赖时没有任何告警输出"

    def test_warning_mentions_t1_evidence(self) -> None:
        """告警要说明后果（否则运维不知道这意味着什么）。"""
        src = (APP / "src" / "p2s" / "core" / "discovery.py").read_text(encoding="utf-8")
        idx = src.find("except ImportError")
        assert idx > 0
        tail = src[idx : idx + 900]
        assert "T1" in tail or "证书" in tail, "告警没说明会丢失 T1 级证据"


class TestCertFieldsAvailable:
    """依赖在时，证书取证必须真的可用。"""

    def test_cryptography_importable(self) -> None:
        x509 = pytest.importorskip("cryptography.x509")
        assert hasattr(x509, "load_der_x509_certificate")

    def test_cert_fields_function_exists(self) -> None:
        from p2s.core import discovery

        assert hasattr(discovery, "_tls_info"), "discovery 缺少 _tls_info（TLS 取证入口）"
        # 它必须产出证书相关字段（否则 T1 证据拿不到）
        src = (APP / "src" / "p2s" / "core" / "discovery.py").read_text(encoding="utf-8")
        idx = src.find("def _tls_info")
        assert idx > 0
        block = src[idx : idx + 400]
        for key in ("subject", "issuer", "self_signed"):
            assert key in block, f"_tls_info 不产出 {key}"
