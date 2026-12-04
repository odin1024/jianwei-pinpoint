"""修正已发布 Release 的标题。

为什么需要这个脚本
------------------
v1.7.0 的标题误成「见微 Pinpoint vv1.7.0」—— release.yml 里写的是
``name: "见微 Pinpoint v${{ github.ref_name }}"``，而 `ref_name` 本身就是
"v1.7.0"，于是多拼了一个 v。

release.yml 已修好（改成直接用 `ref_name`），但**已发布的那一次不会自己变**。
而改 Release 标题需要 GitHub API token：本地没有，SSH key 只能做 git 传输。
所以由 CI 来做 —— 仓库的 GITHUB_TOKEN 带 contents: write，正好够。

为什么把逻辑抽出来
------------------
这段"什么该改、什么不该改"的判断是**有风险的**：改错了会把用户自己
定制过的标题覆盖掉。所以它必须有单元测试，而不是埋在 workflow 的 heredoc 里
（heredoc 里的逻辑只能等发版时才跑到）。

判定规则
--------
· 期望标题 = ``见微 Pinpoint <tag>``；已经对上了就跳过；
· 只修正"多了一个 v"这一类**已知笔误**（正则 ``见微 Pinpoint v+v?...``）；
· 其它任何标题（用户可能自己改过的）一律不动。
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

#: 标题前缀（产品名 + 空格）
PREFIX = "见微 Pinpoint "

#: 已知笔误：多了一个或多个 v
TYPO_RE = re.compile(r"见微 Pinpoint v+v?[\w.\-+]+")


def expected_title(tag: str) -> str:
    """该 tag 对应的正确标题。"""
    return f"{PREFIX}{tag}"


def plan_fix(tag: str, name: str) -> str | None:
    """该 Release 需不需要改标题？要改的话返回新标题，否则返回 None。"""
    want = expected_title(tag)
    if name == want:
        return None
    if not TYPO_RE.fullmatch(name):
        # 不是已知笔误（可能是用户自己定制过的）—— 不动
        return None
    return want


def _api(method: str, url: str, token: str, payload: dict | None = None) -> tuple[int, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "fix-release-title",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def fix_all(repo: str, token: str) -> tuple[int, int]:
    """修正仓库里所有 Release 的标题，返回 (修正数, 跳过数)。"""
    api = f"https://api.github.com/repos/{repo}/releases"
    code, body = _api("GET", api, token)
    if code != 200:
        raise SystemExit(f"读取 Release 列表失败 HTTP {code}: {body[:200]}")

    fixed = skipped = 0
    for rel in json.loads(body):
        tag = rel.get("tag_name", "")
        name = rel.get("name") or ""
        want = plan_fix(tag, name)
        if want is None:
            print(f"  [跳过] {tag}  {name!r}")
            skipped += 1
            continue
        code, body = _api("PATCH", f"{api}/{rel['id']}", token, {"name": want})
        if code == 200:
            print(f"  [修正] {tag}  {name!r} -> {want!r}")
            fixed += 1
        else:
            print(f"  [失败] {tag}  HTTP {code}: {body[:200]}")
    return fixed, skipped


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not token or not repo:
        print("缺少 GITHUB_TOKEN / GITHUB_REPOSITORY", flush=True)
        return 2
    fixed, skipped = fix_all(repo, token)
    print(f"\n修正 {fixed} 个，跳过 {skipped} 个")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
