"""README 引用资产的完整性门禁。

为什么需要
----------
README 顶部的横幅、界面截图都是**仓库里的文件**。GitHub 渲染 README 时，
引用了不存在的图片会显示成一个破图图标 —— 而**本地的 Markdown 预览和
所有单元测试都不会报错**，只有真正访问 GitHub 页面的人才看得到。

这个门禁把"破图"变成 CI 失败：
  · README 里引用的每个本地图片都必须真实存在；
  · 每个引用的文件都必须**真的被 git 跟踪**（存在但没入库 = 线上还是破图）；
  · 横幅的尺寸与体积在合理范围内（太大拖慢首页，太小看不清）。

顺带守住一条容易破的约定：横幅由 `tools/make_banner.py` 生成，
所以横幅的**尺寸**必须与脚本里定义的一致 —— 改了脚本却没重新出图，
门禁会报出来。
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
README = ROOT / "README.md"
APP_README = ROOT / "app" / "README.md"

#: 横幅的期望尺寸（与 tools/make_banner.py 的 W/H 一致）
BANNER_SIZE = (1200, 400)

#: 单个图片文件的大小上限（KB）—— 首页不该被一张巨图拖慢
MAX_IMAGE_KB = 400


def _readme_images(path: Path) -> list[str]:
    """取出 markdown 里引用的**本地**图片路径（跳过 http 链接）。"""
    text = path.read_text(encoding="utf-8")
    out: list[str] = []
    for m in re.finditer(r"!\[[^\]]*\]\(([^)\s]+)", text):
        ref = m.group(1).strip()
        if ref.startswith(("http://", "https://", "data:")):
            continue
        # 去掉 title 部分与锚点
        ref = ref.split(" ")[0].split("#")[0]
        if ref:
            out.append(ref)
    # HTML 形式的 <img src="...">
    for m in re.finditer(r'<img[^>]+src="([^"]+)"', text):
        ref = m.group(1).strip()
        if ref.startswith(("http://", "https://", "data:")):
            continue
        if ref:
            out.append(ref)
    return out


def _png_size(path: Path) -> tuple[int, int]:
    """只读 PNG 头拿尺寸（不引 Pillow —— 那不是项目依赖）。"""
    raw = path.read_bytes()[:24]
    assert raw[:8] == b"\x89PNG\r\n\x1a\n", f"{path.name} 不是 PNG"
    w, h = struct.unpack(">II", raw[16:24])
    return w, h


class TestReadmeImages:
    @pytest.mark.parametrize("readme", [README, APP_README], ids=lambda p: p.name)
    def test_all_local_images_exist(self, readme: Path) -> None:
        missing = []
        for ref in _readme_images(readme):
            # 相对 README 所在目录解析
            target = (readme.parent / ref).resolve()
            if not target.exists():
                missing.append(ref)
        assert not missing, f"{readme.name} 引用了不存在的图片：{missing}"

    @pytest.mark.parametrize("readme", [README, APP_README], ids=lambda p: p.name)
    def test_all_local_images_are_tracked_by_git(self, readme: Path) -> None:
        """存在但没入库 = 线上照样是破图。"""
        import subprocess

        r = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
        if r.returncode != 0:
            pytest.skip("git 不可用")
        tracked = {ln.strip() for ln in r.stdout.splitlines() if ln.strip()}
        untracked = []
        for ref in _readme_images(readme):
            try:
                rel = (readme.parent / ref).resolve().relative_to(ROOT.resolve())
            except ValueError:
                continue
            if str(rel).replace("\\", "/") not in tracked:
                untracked.append(str(rel))
        assert not untracked, f"这些图片没被 git 跟踪（线上会显示破图）：{untracked}"


class TestBanner:
    def test_banner_exists(self) -> None:
        path = ROOT / "docs" / "images" / "banner.png"
        assert path.exists(), f"横幅不存在：{path}"

    def test_banner_dimensions(self) -> None:
        path = ROOT / "docs" / "images" / "banner.png"
        assert path.exists(), "横幅不存在"
        w, h = _png_size(path)
        assert (w, h) == BANNER_SIZE, (
            f"横幅尺寸 {w}x{h} != {BANNER_SIZE[0]}x{BANNER_SIZE[1]} —— "
            f"改了 tools/make_banner.py 却没重新出图？"
        )

    def test_banner_not_too_large(self) -> None:
        path = ROOT / "docs" / "images" / "banner.png"
        kb = path.stat().st_size / 1024
        assert kb <= MAX_IMAGE_KB, f"横幅 {kb:.0f} KB，超过上限 {MAX_IMAGE_KB} KB"

    def test_banner_is_referenced_by_readme(self) -> None:
        assert "docs/images/banner.png" in README.read_text(encoding="utf-8"), (
            "README 顶部没有引用横幅 —— 横幅生成了却没用上"
        )

    def test_generator_script_exists(self) -> None:
        """横幅必须能从源码重建，否则它就是一张会悄悄过期的图。"""
        assert (ROOT / "tools" / "make_banner.py").exists(), "缺少 tools/make_banner.py"

    def test_generator_matches_banner_dimensions(self) -> None:
        """脚本里定义的画布尺寸必须与横幅实际尺寸一致。"""
        src = (ROOT / "tools" / "make_banner.py").read_text(encoding="utf-8")
        m = re.search(r"^W,\s*H\s*=\s*(\d+)\s*,\s*(\d+)", src, re.M)
        assert m, "tools/make_banner.py 里找不到 W, H = ..."
        assert (int(m.group(1)), int(m.group(2))) == BANNER_SIZE, (
            f"脚本画布尺寸 {m.group(1)}x{m.group(2)} 与门禁期望 {BANNER_SIZE} 不一致"
        )
