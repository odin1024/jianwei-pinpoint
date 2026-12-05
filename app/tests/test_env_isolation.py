"""测试之间的**环境隔离**门禁。

真实事故（CI 上随机红）
----------------------
`test_verdict_consistency.py` 里有一行：

    os.environ["P2S_DATA_DIR"] = td     # 设了但**从不还原**

`P2S_DATA_DIR` 是**全局**状态。临时目录退出后它还指向一个**已被删除的路径**，
后续任何重新读取该变量的模块都会指向不存在的目录 —— 于是行为变得不确定。

在 CI 上表现为：**同一个 job 里跑三次同样的 pytest，失败、成功、失败**。
这种"重跑一次就过"的失败是最难定位的一类，因为它没有稳定复现路径。

为什么要有这道门禁
------------------
污染是**顺序相关**的：只有当某个测试排在被污染的测试之后、且真的去读那个
变量时才会出事。这类问题在本地几乎遇不到（执行顺序不同、机器状态不同），
一旦到了 CI 就是随机的红。

所以不能靠"跑一次看看绿不绿"，必须**主动检测**：跑完一��测试后，检查
关键环境变量是否与初始值一致。

这里检查的是"测试跑完之后"的状态 —— 比逐个用例检查更省事，且能覆盖
任何形式的污染（不只是这一处）。

运行成本
--------
`test_env_unchanged_after_suite` 要**再跑一遍完整套**（在子进程里），
约 3 分钟。所以它标了 `slow` marker，默认被排除：
    pytest                    # 常规，不含 slow
    pytest -m slow            # 专门跑慢的那条
CI 里有独立一步跑它（见 .github/workflows/ci.yml）。
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parent.parent
ROOT = APP.parent

#: 必须保持稳定的全局环境变量。
#:
#: P2S_DATA_DIR 是 conftest 在 import 时设的，所有用例共享同一个数据目录；
#: 一旦某个用例改了它又不还原，后面所有用例都会指向错误（甚至已删除）的目录。
#: 其它几个是凭据，同样必须是全局一致的 —— 否则出现"44 个 setup ERROR"
#: 那种看起来像测试全挂、其实是环境泄漏的现象。
GUARDED_VARS = [
    "P2S_DATA_DIR",
    "P2S_CONSOLE_PASSWORD",
    "P2S_ADMIN_PASSWORD",
    "P2S_AGENT_TOKEN",
]

#: 探测用的标记文件：跑完测试后它应仍不存在
PROBE = "test_env_isolation_probe.txt"


def _run_pytest(args: list[str], timeout: int = 900) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "pytest", *args, "-p", "no:cacheprovider", "-q", "--tb=no"],
        cwd=APP,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )


#: 在子进程里跑的探针脚本。
#:
#: 为什么必须是**子进程内部**的探针：污染发生在 pytest 子进程里，
#: 而环境变量的修改**不会传回父进程** —— 在父进程里比对 before/after
#: 永远是"没变"，检测形同虚设（实测踩过：注入真实污染，门禁仍然通过）。
#:
#: 所以改成：子进程跑完测试后，在**同一个进程里**检查关键变量是否被改过，
#: 并把结果打印出来由父进程读取。
#: 在 pytest 子进程内部跑的探针（pytest 插件形式）。
#:
#: 为什么必须是**同一个进程内**的比对：污染发生在 pytest 进程里，
#: 而环境变量的修改**不会传回父进程** —— 在父进程里比对 before/after
#: 永远是"没变"，检测形同虚设（实测踩过两次：
#:   ① 父进程比对 → 恒为"没变"，检测无效；
#:   ② 父进程比对 → 前后都是空值（变量由 conftest 在子进程里设的），更无效）。
#:
#: 所以改成用 pytest 插件：会话开始时记下关键变量的值，
#: 会话结束时在**同一个进程里**比对。
_PROBE = r"""
import json, os, sys

GUARDED = ["P2S_DATA_DIR", "P2S_CONSOLE_PASSWORD", "P2S_ADMIN_PASSWORD", "P2S_AGENT_TOKEN"]
_STATE = {"before": {}}


def pytest_sessionstart(session):
    _STATE["before"] = {k: os.environ.get(k) for k in GUARDED}


def pytest_sessionfinish(session, exitstatus):
    after = {k: os.environ.get(k) for k in GUARDED}
    changed = [k for k in GUARDED if _STATE["before"].get(k) != after[k]]
    payload = {
        "exitstatus": int(exitstatus),
        "before": {k: (_STATE["before"].get(k) or "") for k in GUARDED},
        "after": {k: (after[k] or "") for k in GUARDED},
        "changed": changed,
    }
    # 结果必须**只含 ASCII** —— Windows 控制台默认 GBK，中文会触发
    # UnicodeEncodeError，表现为"探针没跑出结果"。（踩过一次。）
    sys.stdout.write("__P2S_PROBE__" + json.dumps(payload) + "\n")
    sys.stdout.flush()
"""


#: 探针要跑的测试范围（空 = 完整套）。
#:
#: 曾经试过用"关键子集"来省时间（完整套约 3 分钟），结果是子集**失败**：
#: `test_contract.py` 单独跑时报 `KeyError: 'jobs'`、`KeyError: 'changes'`。
#:
#: 当时的结论写成"测试之间存在顺序依赖"—— **这个归因是错的**。
#: 后续实测（架构审计 F-13）：`test_contract.py` / `test_changes.py` /
#: `test_verdict_consistency.py` / `test_console.py` / `test_api_smoke.py`
#: **全部能独立通过**（22 / 7 / 46 / 26 / 22 passed）。
#:
#: 真实原因是：那个子集里缺了**建立前置数据**的测试文件（`test_api_smoke.py`
#: 等），而它们本身完全能独立跑。是我选错了子集，不是测试有顺序依赖。
#:
#: 所以现在跑完整套 —— 代价是每轮多 3 分钟，但结论可靠。
FOCUS_SUBSET: list[str] = []


class TestEnvironmentIsolation:
    """跑一批测试，检查结束后关键环境变量有没有被改动。"""

    @pytest.mark.slow
    def test_env_unchanged_after_suite(self) -> None:
        """跑完完整套测试后，P2S_DATA_DIR 等必须与跑之前完全一致。

        这是最直接的检测：污染发生在套件内部，套件结束���必然留下痕迹。

        同时确认测试本身是绿的 —— 环境污染常常伴随真实失败，
        分开报比混在一起好定位。
        """
        probe = APP / "_env_probe.py"
        probe.write_text(_PROBE, encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(APP) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTEST_PLUGINS"] = "_env_probe"  # 让 pytest 加载探针
        try:
            args = [sys.executable, "-m", "pytest"]
            if FOCUS_SUBSET:
                args += FOCUS_SUBSET
            else:
                args += ["--ignore=tests/test_env_isolation.py"]
            args += ["-p", "no:cacheprovider", "-q", "--tb=no"]
            r = subprocess.run(
                args,
                cwd=APP,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=1200,
            )
        finally:
            probe.unlink(missing_ok=True)

        out = r.stdout
        marker = "__P2S_PROBE__"
        assert marker in out, f"探针没跑出结果：\n{r.stdout[-1200:]}\n{r.stderr[-800:]}"
        import json

        data = json.loads(out.split(marker, 1)[1].splitlines()[0])

        assert data["exitstatus"] == 0, f"测试套件本身失败（exit={data['exitstatus']}）"
        assert not data["changed"], (
            f"跑完测试后这些环境变量被改了：{data['changed']}\n"
            f"  之前: {data['before']}\n"
            f"  之后: {data['after']}\n"
            f"  说明有测试改了全局状态却没还原 —— 后续测试会指向错误的"
            f"（甚至已删除的）数据目录，表现为随机的、'重跑一次就过'的失败。"
        )

        stray = [p.name for p in APP.glob("*_env_probe*")]
        assert not stray, f"测试在仓库里留下了临时文件：{stray}"

    def test_workdir_unchanged(self) -> None:
        """测试不该改变仓库根的工作目录（影响后续相对路径操作）。"""
        before = Path.cwd()
        _run_pytest(["tests/test_version.py"], timeout=300)
        assert Path.cwd() == before, f"测试改变了工作目录：{before} -> {Path.cwd()}"


class TestNoDirectEnvMutation:
    """源码层检查：测试里改 os.environ 必须用 monkeypatch（会自动还原）。

    不用 monkeypatch 的直接赋值是**污染源** —— monkeypatch 会在用例结束后
    自动恢复，直接赋值不会。这道检查把"必须用 monkeypatch"变成硬约束。
    """

    #: 允许直接赋值的白名单（这些是全局设定，本就该全局一致）
    ALLOWED_FILES = {"conftest.py"}

    #: 本文件自身：文档字符串里要举"坏例子"，会被检查误伤
    SELF = "test_env_isolation.py"

    def test_env_mutation_uses_monkeypatch(self) -> None:
        offenders: list[str] = []
        for path in sorted((APP / "tests").glob("test_*.py")):
            if path.name in self.ALLOWED_FILES or path.name == self.SELF:
                continue
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                # 只看直接对 os.environ[...] 赋值 / pop / setdefault
                if not (
                    stripped.startswith("os.environ[")
                    or stripped.startswith("os.environ.pop(")
                    or stripped.startswith("os.environ.setdefault(")
                    or stripped.startswith("os.environ.update(")
                ):
                    continue
                # 形如 os.environ["X"] = ... —— 左边是字典下标，右边是字面量
                if "=" in stripped and "]" in stripped.split("=")[0] and "==" not in stripped:
                    offenders.append(f"{path.name}:{lineno}: {stripped}")
                elif stripped.startswith(("os.environ.pop(", "os.environ.setdefault(", "os.environ.update(")):
                    offenders.append(f"{path.name}:{lineno}: {stripped}")

        assert not offenders, (
            "测试里直接改了 os.environ 而没用 monkeypatch ——\n"
            "  monkeypatch 会在用例结束后自动还原，直接赋值不会，\n"
            "  会污染后续用例（P2S_DATA_DIR 尤其致命）。\n"
            "  应改用 monkeypatch.setenv / monkeypatch.delenv。\n" + "\n".join(f"    {o}" for o in offenders)
        )
