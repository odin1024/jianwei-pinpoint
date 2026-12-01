"""原子文件写入（先写临时文件，再 os.replace）。

为什么需要：
  进程被杀 / 写一半崩溃会留下半截 JSON，读方解析失败就丢数据。
  ``os.replace`` 在同一文件系统上是原子替换，能保证读方要么看到旧文件、
  要么看到完整新文件。

为什么临时文件名必须唯一：
  多个线程可能同时写同一个文件（调度线程 + API 线程 + 任务进度线程）。
  共用固定的 ``xxx.tmp`` 名会互相覆盖：两个写者都把内容写进同一个文件，
  一个 ``os.replace`` 可能把**半截内容**搬上正，读方解析失败。
  这个坑真实发生过，表现是"计划列表被清空"。

所以临时名带 pid + uuid4，保证并发写互不干扰。
"""

from __future__ import annotations

import os
import time
import uuid
from pathlib import Path


def atomic_write(path: Path, text: str, *, retries: int = 25, retry_delay: float = 0.02) -> None:
    """把 ``text`` 原子地写入 ``path``。

    Windows 上目标文件正被别的线程/进程打开时 ``os.replace`` 会抛
    ``PermissionError``，读方恰好开着时就会撞上 —— 重试几次即可。
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        for attempt in range(retries):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == retries - 1:
                    raise
                time.sleep(retry_delay)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
