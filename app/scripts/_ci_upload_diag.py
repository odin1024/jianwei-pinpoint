"""把 CI 诊断文件上传到 GitHub 的 ci-diagnostics 分支。

为什么用 REST API 而不是 `git push`
------------------------------------
· git push 在 Windows runner 上要处理凭据助手与换行符，容易**静默失败**；
  实测第一次尝试就是"步骤跑了、分支没建出来"，因为失败被 `|| true` 吞掉了。
· API 上传失败会返回明确的错误码，便于判断是权限、分支不存在还是内容问题。
· 不需要在 runner 上配置 git identity，也不用处理 `safe.directory`。

用法::

    GITHUB_REPOSITORY=owner/repo GITHUB_TOKEN=xxx DIAG_NAME=foo \\
      python scripts/_ci_upload_diag.py .ci-diagnostics/foo.txt
"""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.request

BRANCH = "ci-diagnostics"


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "ci-diagnostics",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _api(method: str, url: str, payload: dict | None, token: str) -> tuple[int, str]:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=_headers(token), method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def ensure_branch(repo: str, token: str, sha: str) -> bool:
    """分支不存在就基于当前 commit 建一个。"""
    code, body = _api(
        "POST",
        f"https://api.github.com/repos/{repo}/git/refs",
        {"ref": f"refs/heads/{BRANCH}", "sha": sha},
        token,
    )
    if code in (201, 422):  # 422 = 已存在
        return True
    print(f"[WARN] 建分支失败 HTTP {code}: {body[:200]}")
    return False


def upload(repo: str, token: str, path: str, sha: str) -> int:
    with open(path, "rb") as fh:
        content = base64.b64encode(fh.read()).decode()

    name = os.path.basename(path)
    api = f"https://api.github.com/repos/{repo}/contents/.ci-diagnostics/{name}"
    payload = {
        "message": f"ci 诊断: {name}",
        "content": content,
        "branch": BRANCH,
    }

    code, body = _api("PUT", api, payload, token)
    if code in (200, 201):
        print(f"[OK] 已上传 {name}（{len(content)} base64 字符）")
        return 0

    if code == 404:
        # 分支不存在（或文件所在目录不存在）→ 建分支后重试
        if ensure_branch(repo, token, sha):
            code, body = _api("PUT", api, payload, token)
            if code in (200, 201):
                print(f"[OK] 已上传 {name}（建分支后重试成功）")
                return 0

    print(f"[FAIL] 上传失败 HTTP {code}: {body[:300]}")
    return 1


def purge_stale(repo: str, token: str, keep: str) -> None:
    """删掉诊断目录里的陈旧文件，只保留本次的。

    为什么需要：诊断分支是**累积**的，早期版本留下的文件（比如空文件）
    会一直躺在那里，让人以为当前也有问题。诊断目录应该只反映最近一次。
    """
    listing = f"https://api.github.com/repos/{repo}/contents/.ci-diagnostics?ref={BRANCH}"
    code, body = _api("GET", listing, None, token)
    if code != 200:
        return
    try:
        items = json.loads(body)
    except json.JSONDecodeError:
        return
    for item in items:
        fname = item.get("name", "")
        if not fname or fname == keep:
            continue
        code, _ = _api(
            "DELETE",
            f"https://api.github.com/repos/{repo}/contents/.ci-diagnostics/{fname}?ref={BRANCH}",
            {"message": f"清理陈旧诊断: {fname}", "sha": item.get("sha", "")},
            token,
        )
        if code in (200, 204):
            print(f"[OK] 已清理陈旧诊断 {fname}")


def main(argv: list[str]) -> int:
    if not argv:
        print("用法: python scripts/_ci_upload_diag.py <文件路径>", file=sys.stderr)
        return 2
    path = argv[0]
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    sha = os.environ.get("GITHUB_SHA", "")
    if not repo or not token:
        print("[FAIL] 缺少 GITHUB_REPOSITORY / GITHUB_TOKEN", file=sys.stderr)
        return 2
    if not os.path.exists(path):
        print(f"[FAIL] 文件不存在: {path}", file=sys.stderr)
        return 2
    rc = upload(repo, token, path, sha)
    if rc == 0:
        purge_stale(repo, token, os.path.basename(path))
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
