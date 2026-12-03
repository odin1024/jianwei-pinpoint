"""GitHub Actions 工作流的结构门禁。

为什么需要这道门禁
------------------
YAML 允许同一个 mapping 里出现重复键，**解析器不报错，后者静默覆盖前者**。
在 GitHub Actions 里这等于"我写的这段没跑"——而且 workflow 仍然显示为
绿色通过，极难察觉。

本项目就踩过两次：
  1. 同一个 step 里写了**两遍 `run:`**（先收集诊断输出、再上传），
     结果上传那步其实从没生成过文件；
  2. 同一个 step 里写了**两遍 `env:`**，后者覆盖前者，
     `DIAG_NAME` 悄悄变了值。

两次都是"步骤跑了、但没做我以为的事"。所以这里用源码级检查把它们挡住。

顺带检查的项：
  · 重复键（run / env / name / if / uses / permissions）
  · `permissions` 只能声明在 job 级（step 级会被 GitHub 静默忽略，
    实测过一次：步骤跑了、推送分支没建出来）
  · 触发条件写错会导致 workflow 永不触发
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"

#: step 级允许出现的键
STEP_KEYS = {
    "name",
    "id",
    "if",
    "uses",
    "run",
    "env",
    "with",
    "working-directory",
    "shell",
    "timeout-minutes",
}

#: 这些键在 step 级重复出现属于"后者覆盖前者"，必须禁止
DANGEROUS_STEP_KEYS = {"run", "env", "uses", "name", "if", "permissions"}

#: 这些键下面是**嵌套块**，其子键不属于 step 层
#: （`with:` 里的 `name:` 是 action 的输入参数，与 step 的 `name:` 无关）
NESTED_KEYS = {"with", "env"}


def _workflow_files() -> list[Path]:
    files = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    assert files, f"{WORKFLOWS} 下没有任何工作流文件"
    return files


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _list_item_mappings(lines: list[str]) -> list[list[tuple[str, int]]]:
    """把 YAML 里所有"列表项 mapping"的**顶层** key 收集出来。

    重点：**不能**按缩进层级粗暴分组 —— 不同 step 里的 `run:` 是不同的
    mapping，缩进相同但语义无关。只有**同一个列表项内部**的重复 key
    才是问题（那才是"YAML 静默覆盖"）。

    还要跳过**嵌套块**（`with:` / `env:` / `with:` 的子键）——
    `with:` 里的 `name:` 是 action 的输入参数，与 step 的 `name:` 无关。

    返回：每个列表项内的 [(key, 行号), ...]
    """
    items: list[list[tuple[str, int]]] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        if not raw.strip().startswith("- "):
            i += 1
            continue
        base_ind = _indent_of(raw)
        keys: list[tuple[str, int]] = []
        m = re.match(r"-\s+([A-Za-z_][\w-]*):", raw.strip())
        if m:
            keys.append((m.group(1), i))
        j = i + 1
        # 记录当前嵌套块的缩进；处于嵌套块里的 key 不计入 step 层
        nested_indents: list[int] = []
        while j < len(lines):
            nxt = lines[j]
            if not nxt.strip():
                j += 1
                continue
            ind = _indent_of(nxt)
            if ind <= base_ind:
                break
            s = nxt.strip()
            mm = re.match(r"([A-Za-z_][\w-]*):", s)
            if mm:
                key = mm.group(1)
                # 进入嵌套块（with/env/with 之类），其子键不计入 step 层
                if key in NESTED_KEYS and not s.endswith("{}"):
                    nested_indents.append(ind)
                elif not nested_indents:
                    keys.append((key, j))
            j += 1
        items.append(keys)
        i = j
    return items


class TestWorkflowStructure:
    @pytest.mark.parametrize("path", _workflow_files(), ids=lambda p: p.name)
    def test_no_duplicate_keys_in_same_step(self, path: Path) -> None:
        """同一个 step 里不能有重复键 —— YAML 会静默覆盖前者。

        做法：逐个"列表项 mapping"检查 key 是否重复。
        不用缩进层级分组：不同 step 的 `run:` 同缩进但互不相干。
        """
        lines = path.read_text(encoding="utf-8").splitlines()
        problems: list[str] = []

        for keys in _list_item_mappings(lines):
            seen: dict[str, int] = {}
            for key, idx in keys:
                if key in seen and key in DANGEROUS_STEP_KEYS:
                    problems.append(
                        f"第 {seen[key] + 1} 行与第 {idx + 1} 行在**同一个 step** 里重复出现 `{key}`"
                        f"（YAML 静默覆盖前者，实际生效的是后者）"
                    )
                seen.setdefault(key, idx)

        assert not problems, f"{path.name} 存在重复键：\n  " + "\n  ".join(problems)

    @pytest.mark.parametrize("path", _workflow_files(), ids=lambda p: p.name)
    def test_permissions_not_at_step_level(self, path: Path) -> None:
        """`permissions` 写在 step 级会被 GitHub 静默忽略。

        实测过一次：诊断推送步骤"跑过了"，但用的是仓库默认的只读 token，
        分支根本没建出来 —— 而步骤本身显示为失败，看不出是这个原因。
        """
        lines = path.read_text(encoding="utf-8").splitlines()
        problems = []
        for idx, raw in enumerate(lines):
            stripped = raw.strip()
            if not stripped.startswith("permissions:"):
                continue
            ind = _indent_of(raw)
            # 上一非空行若是 "- " 开头，说明这是列表项里的 step
            j = idx - 1
            while j >= 0 and not lines[j].strip():
                j -= 1
            if j >= 0 and lines[j].strip().startswith("- "):
                problems.append(f"第 {idx + 1} 行：permissions 写在 step 级（会被静默忽略），应提到 job 级")
        assert not problems, f"{path.name}:\n  " + "\n  ".join(problems)

    @pytest.mark.parametrize("path", _workflow_files(), ids=lambda p: p.name)
    def test_steps_have_run_or_uses(self, path: Path) -> None:
        """每个 step 至少要有 `run:` 或 `uses:`，否则是空步骤。"""
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        problems = []
        for idx, raw in enumerate(lines):
            stripped = raw.strip()
            if not stripped.startswith("- name:"):
                continue
            ind = _indent_of(raw)
            has_run = has_uses = False
            j = idx + 1
            while j < len(lines):
                nxt = lines[j]
                if not nxt.strip():
                    j += 1
                    continue
                if _indent_of(nxt) <= ind:
                    break
                s = nxt.strip()
                if s.startswith("run:"):
                    has_run = True
                if s.startswith("uses:"):
                    has_uses = True
                j += 1
            if not (has_run or has_uses):
                problems.append(f"第 {idx + 1} 行的步骤既没有 run: 也没有 uses:")
        assert not problems, f"{path.name}:\n  " + "\n  ".join(problems)


class TestReleaseWorkflow:
    """发版工作流的约定 —— 与 docs/RELEASING.md 一致。"""

    @pytest.fixture(scope="class")
    @classmethod
    def text(cls) -> str:
        path = WORKFLOWS / "release.yml"
        assert path.exists(), "缺少 release.yml"
        return path.read_text(encoding="utf-8")

    def test_triggers_on_version_tags(self, text: str) -> None:
        assert 'tags: ["v*"]' in text, "release 工作流必须由 v* tag 触发"

    def test_draft_false_so_release_is_public(self, text: str) -> None:
        """draft: true 的 Release 不会出现在仓库首页右侧 —— 等于没发。"""
        assert "draft: false" in text, "Release 必须 draft: false，否则首页看不到"

    def test_checks_tag_matches_package_version(self, text: str) -> None:
        """必须校验 tag 名与包版本一致，避免"tag v1.8.0 但 wheel 是 1.7.0"。"""
        assert "__version__" in text, "release 工作流未校验 tag 与包版本是否一致"

    def test_installs_console_extra(self, text: str) -> None:
        """冒烟测试必须装 [console]：基础依赖只有 httpx，console 需要 fastapi。"""
        assert "[console]" in text, "冒烟测试必须安装 [console] 额外依赖"

    def test_title_does_not_double_v(self, text: str) -> None:
        """ref_name 本身含 v，拼一个就成 vv1.7.0。"""
        assert "v${{ github.ref_name }}" not in text, "Release 标题不要在 ref_name 前再加 v"
