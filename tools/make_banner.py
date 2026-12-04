"""生成 README 顶部的横幅海报。

为什么要有这个脚本
------------------
横幅是**会被审阅的资产**：logo 改了、版本号变了、界面重新设计之后，
横幅上的截图和文案就会过期。与其让一个 PNG 悄悄过期，不如让生成它的
脚本一起进仓库 —— 改文案、改版式，跑一次就重新出图。

设计约束（与产品 UI 一致）
--------------------------
· **深色底**用 GitHub 深色主题的底色（#0d1117 / #161b22），这样横幅在
  深色主题下像是"界面的一部分"，而不是贴上去的广告图；
· **单一强调色**沿用 logo 的 #1d4ed8，不引入第二套色相；
· **不画假界面** —— 右下角嵌的是真实截图。安全工具的读者是工程师，
  插画和 3D 效果会降低专业感；
· **文字要能在 400px 宽下可读**（GitHub 会按容器宽度缩放）；
· **事实条用事实，不用形容词**："CVSS 9.2" 比 "业界领先" 有说服力；
· **logo 直接绘制**而不是转 SVG —— 不引入 cairo 这类原生依赖，
  在任何装了 Pillow 的机器上都能跑出同样的结果。

用法::

    python tools/make_banner.py                     # 输出到 docs/images/banner.png
    python tools/make_banner.py --out path.png
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - 只给类型检查器看
    from PIL.Image import Image

ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------- 画布
W, H = 1200, 400

# ---------------------------------------------------------------- 配色
BG_TOP = (13, 17, 23)  # GitHub 深色主题底
BG_BOTTOM = (22, 27, 34)
ACCENT = (29, 78, 216)  # logo 蓝 #1d4ed8
TEXT = (230, 237, 243)
TEXT_DIM = (139, 148, 158)
TEXT_FAINT = (110, 118, 129)
HAIRLINE = (48, 54, 61)

# 事实条上的状态色，与产品 UI 的语义色一致
SEV_CRIT = (180, 35, 24)  # --exp-exposed
SEV_WARN = (181, 71, 8)  # --exp-unknown
SEV_OK = (6, 118, 71)  # --exp-patched

# ---------------------------------------------------------------- 文案
TITLE = "见微 Pinpoint"
SUBTITLE = "PHP2Shell 暴露面评估与加固平台"
TAGLINE = "查清内网哪些 PHP 实例真的受 CVE-2026-109618 / 109619 影响，\n并给出可直接执行、可回滚、可复核的处置方案。"

# 事实条：每项是 (标签, 值, 颜色)
FACTS = [
    ("定级", "CVSS 9.2 Critical", SEV_CRIT),
    ("在野", "CISA KEV 已收录", SEV_WARN),
    ("修复基线", "PHP 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35", SEV_OK),
]

# ---------------------------------------------------------------- 字体
FONT_CANDIDATES = {
    "regular": [
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/msyh.ttf",
    ],
    "bold": [
        "C:/Windows/Fonts/msyhbd.ttc",
        "C:/Windows/Fonts/msyhbd.ttf",
        "C:/Windows/Fonts/simhei.ttf",
    ],
    "mono": [
        "C:/Windows/Fonts/consola.ttf",
        "C:/Windows/Fonts/consolab.ttf",
    ],
}


def _font(kind: str, size: int):
    from PIL import ImageFont

    for path in FONT_CANDIDATES[kind]:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                continue
    raise RuntimeError(f"找不到可用的{kind}字体：{FONT_CANDIDATES[kind]}")


# ---------------------------------------------------------------- 底图
def _gradient(size: tuple[int, int]) -> Image.Image:
    """竖向渐变底。"""
    from PIL import Image

    w, h = size
    img = Image.new("RGB", (1, h))
    px = img.load()
    for y in range(h):
        t = y / max(1, h - 1)
        px[0, y] = tuple(round(BG_TOP[i] + (BG_BOTTOM[i] - BG_TOP[i]) * t) for i in range(3))
    return img.resize((w, h), Image.BILINEAR)


def _radial_glow(
    size: tuple[int, int], center: tuple[int, int], radius: int, color: tuple[int, int, int]
) -> Image.Image:
    """径向渐变光晕 —— 用逐像素距离衰减，避免出现硬边圆弧。

    之前用 ImageDraw.ellipse 画实心椭圆再混合，结果是背景上出现一道
    明显的圆弧边界（很"假"）。这里改成按距离算 alpha。
    """
    from PIL import Image

    w, h = size
    glow = Image.new("RGB", (w, h), (0, 0, 0))
    px = glow.load()
    cx, cy = center
    r2 = radius * radius
    for y in range(h):
        dy2 = (y - cy) ** 2
        for x in range(w):
            d2 = (x - cx) ** 2 + dy2
            if d2 >= r2:
                continue
            t = 1.0 - (d2 / r2) ** 0.5
            a = t * t  # 二次衰减，边缘更软
            px[x, y] = tuple(round(c * a) for c in color)
    return glow


def _rounded_mask(size: tuple[int, int], radius: int) -> Image.Image:
    from PIL import Image, ImageDraw

    mask = Image.new("L", size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, size[0] - 1, size[1] - 1], radius=radius, fill=255)
    return mask


# ---------------------------------------------------------------- logo
def _draw_logo(size: int = 64):
    """按 logo.svg 的规格直接绘制：蓝色圆角方块 + 四个角括线 + 中心圆点。

    不转 SVG：cairosvg 需要 cairo 原生库，在很多机器上装不上；
    而且这个图形足够简单，画出来和 SVG 完全一致，还省一个依赖。
    """
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 32.0  # SVG 原始 viewBox 是 32×32

    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=7 * s, fill=ACCENT + (255,))

    white = (255, 255, 255, 255)
    lw = max(1, int(round(2.3 * s)))
    # 四个角的括线（与 SVG 的 path 一致）
    #   左上：从 (4,11.5) 竖到 (4,6.5)，再圆角横到 (6.5,4)，再横到 (11.5,4)
    corners = [
        # (起点, 折点, 终点)
        ((4, 11.5), (4, 6.5), (11.5, 4)),  # 左上
        ((28, 11.5), (28, 6.5), (20.5, 4)),  # 右上
        ((4, 20.5), (4, 25.5), (11.5, 28)),  # 左下
        ((28, 20.5), (28, 25.5), (20.5, 28)),  # 右下
    ]
    for p0, p1, p2 in corners:
        pts = [(p0[0] * s, p0[1] * s), (p1[0] * s, p1[1] * s), (p2[0] * s, p2[1] * s)]
        d.line(pts, fill=white, width=lw, joint="curve")
        # 圆角连接处补一个小圆，模拟 round join
        r = lw / 2
        for px, py in (pts[1],):
            d.ellipse([px - r, py - r, px + r, py + r], fill=white)

    # 中心圆点
    cr = 3.6 * s
    d.ellipse([16 * s - cr, 16 * s - cr, 16 * s + cr, 16 * s + cr], fill=white)
    return img


# ---------------------------------------------------------------- 界面缩略
def _prepare_shot(path: Path, target_w: int) -> Image.Image:
    """裁切界面截图：取侧栏 + 总览上部（KPI + 图表），缩到目标宽度。

    为什么不直接用整张：1582×904 整张缩到 450px 宽，界面里的字会糊成
    一片灰。裁出有代表性的部分反而更像"产品实拍"。

    裁切下边界取在"修复进度"堆叠条之后 —— 再往下是"复核看板"表格，
    只露出半行反而像被切断了。
    """
    from PIL import Image

    img = Image.open(path).convert("RGB")
    src_w, src_h = img.size
    crop = img.crop((0, 0, int(src_w * 0.76), int(src_h * 0.72)))
    scale = target_w / crop.width
    return crop.resize((target_w, int(crop.height * scale)), Image.LANCZOS)


def render(out: Path) -> None:
    from PIL import Image, ImageDraw, ImageFilter

    canvas = _gradient((W, H))

    # ---- 品牌蓝的柔和光晕（唯一的装饰）----
    glow = _radial_glow((W, H), (140, 120), 520, (16, 44, 104))
    canvas = Image.blend(canvas, glow, 0.55)
    draw = ImageDraw.Draw(canvas)

    left = 64
    # ---------------------------------------------------------------- 标题区
    title_y = 58
    logo = _draw_logo(58)
    canvas.paste(logo, (left, title_y + 2), logo)

    f_title = _font("bold", 44)
    f_sub = _font("regular", 18)
    f_tag = _font("regular", 19)

    tx = left + 58 + 18
    draw.text((tx, title_y + 2), TITLE, font=f_title, fill=TEXT)
    # 副标题放在标题**下方**（原来放在右侧，会撞进截图区域）
    draw.text((tx, title_y + 54), SUBTITLE, font=f_sub, fill=TEXT_DIM)

    # ---- 价值主张 ----
    ty = title_y + 106
    for line in TAGLINE.split("\n"):
        draw.text((left, ty), line, font=f_tag, fill=TEXT_DIM)
        ty += 30

    # ---------------------------------------------------------------- 界面缩略
    shot_src = ROOT / "docs" / "images" / "overview.png"
    if shot_src.exists():
        shot = _prepare_shot(shot_src, 430)
        # 截图不能压到事实条：上边界留 44，下边界停在分隔线之上 18px
        top = 44
        bottom_limit = H - 88
        if shot.height > bottom_limit - top:
            scale = (bottom_limit - top) / shot.height
            shot = shot.resize((int(shot.width * scale), int(shot.height * scale)), Image.LANCZOS)
        sx = W - shot.width - 64
        sy = top

        # 投影：制造悬浮感（用高斯模糊，不是实心矩形）
        shadow = Image.new("RGBA", (shot.width + 56, shot.height + 56), (0, 0, 0, 0))
        ImageDraw.Draw(shadow).rounded_rectangle(
            [28, 28, shot.width + 28, shot.height + 28], radius=14, fill=(0, 0, 0, 190)
        )
        shadow = shadow.filter(ImageFilter.GaussianBlur(16))
        canvas.paste(shadow, (sx - 28, sy - 14), shadow)

        # 截图本体：圆角 + 1px 边框
        canvas.paste(shot, (sx, sy), _rounded_mask(shot.size, 8))
        ImageDraw.Draw(canvas).rounded_rectangle(
            [sx - 1, sy - 1, sx + shot.width, sy + shot.height], radius=9, outline=HAIRLINE, width=1
        )

    # ---------------------------------------------------------------- 事实条
    fy = H - 62
    draw = ImageDraw.Draw(canvas)
    # 分隔线只画左半边 —— 横穿整幅会从截图底下穿过去，看起来打架
    draw.line([(left, fy - 20), (left + 560, fy - 20)], fill=HAIRLINE, width=1)

    f_fact_k = _font("regular", 13)
    f_fact_v = _font("bold", 15)
    x = left
    for label, value, color in FACTS:
        draw.rectangle([x, fy + 3, x + 3, fy + 18], fill=color)
        draw.text((x + 11, fy - 1), label, font=f_fact_k, fill=TEXT_FAINT)
        draw.text((x + 11, fy + 15), value, font=f_fact_v, fill=TEXT)
        # 固定步进 = 标签宽 + 值宽 + 间距，三者都实测，不做累加估算
        step = max(draw.textlength(label, font=f_fact_k), draw.textlength(value, font=f_fact_v)) + 46
        x += step

    out.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out, "PNG", optimize=True)
    print(f"已生成 {out}（{canvas.width}x{canvas.height}，{out.stat().st_size // 1024} KB）")


def main() -> int:
    ap = argparse.ArgumentParser(description="生成 README 横幅海报")
    ap.add_argument("--out", default=str(ROOT / "docs" / "images" / "banner.png"))
    args = ap.parse_args()
    try:
        render(Path(args.out))
    except ImportError as exc:
        print(f"缺少依赖：{exc}（需要 Pillow）", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
