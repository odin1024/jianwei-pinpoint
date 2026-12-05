"""部署清单的版本一致性门禁。

真实事故（文档审计 P1-4）
------------------------
`Dockerfile` 的 `org.opencontainers.image.version` 与 `docker-compose.yml` 的
`image: p2s-console:` 都写死 `1.6.8`，而包版本早已到 1.7.x。

后果：镜像标签长期挂旧版本号 —— 运维按标签判断"这是哪个版本"会被误导，
回滚时也会选错。而且 `test_doc_freshness.py` 只校验 `__init__` ↔ `pyproject`
↔ README 徽章，**没有任何门禁覆盖这两处**，所以漂移一直没人发现。

现在两处都改成从 `P2S_VERSION` 注入（不再写死），这条门禁守住
"不许再出现写死的版本号"，同时确认注入点存在。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parent.parent
DOCKERFILE = APP / "Dockerfile"
COMPOSE = APP / "docker-compose.yml"


@pytest.fixture(scope="module")
def pkg_version() -> str:
    import p2s

    return p2s.__version__


class TestNoHardcodedVersion:
    """部署清单里不许写死版本号 —— 写死必漂移。"""

    def test_dockerfile_has_no_hardcoded_version(self, pkg_version: str) -> None:
        text = DOCKERFILE.read_text(encoding="utf-8")
        # 只看**有效代码行**：注释里举的反面例子（"之前这里是 …1.6.8…"）不算。
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        m = re.search(r'org\.opencontainers\.image\.version\s*=\s*"?([0-9]+\.[0-9]+\.[0-9]+)"?', code)
        assert not m, (
            f"Dockerfile 写死了版本号 {m.group(1) if m else ''}（包版本 {pkg_version}）—— "
            f"写死必漂移，应改成 ARG 注入"
        )

    def test_compose_has_no_hardcoded_tag(self, pkg_version: str) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        m = re.search(r"image:\s*p2s-console:([0-9]+\.[0-9]+\.[0-9]+)", code)
        assert not m, (
            f"docker-compose.yml 写死了镜像 tag {m.group(1) if m else ''}"
            f"（包版本 {pkg_version}）—— 应改成变量注入"
        )


class TestVersionInjectionWired:
    """注入点必须真的接上（否则 ARG 永远是 dev）。"""

    def test_dockerfile_declares_arg(self) -> None:
        text = DOCKERFILE.read_text(encoding="utf-8")
        assert "ARG P2S_VERSION" in text, "Dockerfile 没有 ARG P2S_VERSION —— 版本注入点缺失"
        assert "${P2S_VERSION}" in text or "$P2S_VERSION" in text, "ARG 声明了但没用上"

    def test_compose_passes_build_arg(self) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        assert "P2S_VERSION" in text, "docker-compose.yml 没有传 P2S_VERSION"

    def test_compose_tag_uses_variable(self) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        assert re.search(r"image:\s*p2s-console:\$\{?P2S_VERSION", text), (
            "docker-compose.yml 的 image tag 没有用 P2S_VERSION 变量"
        )


class TestDocsMentionVersionInjection:
    """发版手册要说明怎么传版本，否则运维不知道。"""

    def test_releasing_doc_mentions_it(self) -> None:
        p = APP.parent / "docs" / "RELEASING.md"
        if not p.exists():
            pytest.fail("缺少 docs/RELEASING.md")
        text = p.read_text(encoding="utf-8")
        assert "P2S_VERSION" in text, "docs/RELEASING.md 没提 P2S_VERSION —— 运维不知道构建镜像时要传版本"
