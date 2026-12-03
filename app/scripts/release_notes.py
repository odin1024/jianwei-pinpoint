"""从 CHANGELOG 摘出指定版本的章节，生成 GitHub Release 正文。

为什么不写在 workflow 的 heredoc 里：
  这段正则（定位 `## [x.y.z]`、截到下一条 `## [`、去掉尾部水平线）
  是发布流程里最容易出错的一环，而**它只在打 tag 时才会跑到** ——
  等到那时才发现"CHANGELOG 里找不到版本"或"正文被切坏"，已经晚了。
  抽成脚本后可以本地直接跑、也能进单元测试。

用法::

    python scripts/release_notes.py 1.7.0                 # 打印到 stdout
    python scripts/release_notes.py 1.7.0 -o body.md      # 写文件
    python scripts/release_notes.py v1.7.0 -o body.md     # 也接受 v 前缀
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

#: 仓库根（本脚本在 app/scripts/ 下）
ROOT = Path(__file__).resolve().parent.parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"

#: 下载说明表：附件名由 workflow 生成，这里只负责文案
DOWNLOAD_DOC = """完整变更记录见 [CHANGELOG.md](CHANGELOG.md)。

## 下载

| 文件 | 用途 |
|---|---|
| `p2s-{v}-py3-none-any.whl` | Python 包（`pip install` 后可用 `p2s` 命令） |
| `p2s-{v}.tar.gz` | 源码包（sdist） |
| `jianwei-pinpoint-v{v}-delivery.zip` | 完整交付包（文档 + 源码 + 样例） |
| `php2shell-sentinel-v{v}-src.zip` | 仅源码包 |

> 全部附件均由本 tag 的源码构建；wheel 已通过「包数据完整 + 干净环境安装冒烟」校验。

---
"""


def normalize(version: str) -> str:
    """接受 `1.7.0` 或 `v1.7.0`。"""
    v = version.strip()
    return v[1:] if v[:1] in ("v", "V") else v


def extract(changelog_text: str, version: str) -> str:
    """取出某版本的章节正文（不含标题行本身）。

    定位 `## [<ver>]`，截到下一条 `## [` 之前。
    允许标题行后面跟任意文字（日期、主题等）。
    """
    ver = normalize(version)
    pat = re.compile(rf"^## \[{re.escape(ver)}\][^\n]*\n(.*?)(?=^## \[|\Z)", re.S | re.M)
    m = pat.search(changelog_text)
    if not m:
        raise LookupError(f"CHANGELOG 里找不到版本 {ver} 的章节")
    body = m.group(1).strip()
    # 章节尾部常有分隔线 `---`（下一节的开始标记前），去掉避免正文以它结尾
    body = re.sub(r"\n-{3,}\s*$", "", body).strip()
    return body


def build_body(changelog_text: str, version: str) -> str:
    ver = normalize(version)
    return DOWNLOAD_DOC.format(v=ver) + "\n" + extract(changelog_text, ver) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="从 CHANGELOG 生成 Release 正文")
    ap.add_argument("version", help="版本号，如 1.7.0 或 v1.7.0")
    ap.add_argument("-o", "--out", default="", help="输出文件（默认打印到 stdout）")
    ap.add_argument("--changelog", default="", help="CHANGELOG 路径（默认仓库根）")
    args = ap.parse_args(argv)

    path = Path(args.changelog) if args.changelog else CHANGELOG
    if not path.exists():
        print(f"找不到 CHANGELOG：{path}", file=sys.stderr)
        return 1

    try:
        body = build_body(path.read_text(encoding="utf-8"), args.version)
    except LookupError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.out:
        Path(args.out).write_text(body, encoding="utf-8")
        print(f"已写入 {args.out}（{len(body)} 字符）")
    else:
        sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
