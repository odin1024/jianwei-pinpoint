"""从环境变量读取控制台凭据，供验收脚本共用。

控制台自 1.0.5 起不再有内置默认口令，所有脚本必须显式拿到凭据：
  P2S_ADMIN_USER      登录用户名，缺省 admin
  P2S_ADMIN_PASSWORD  登录口令
  P2S_CONSOLE_PASSWORD 控制台口令（未设 P2S_ADMIN_PASSWORD 时回退用）

自 1.9.0 起登录页启用了**一次性算术验证码**，登录时必须一并提交答案，
否则得到 400（CI 的「JS 语法」门禁曾因此失败）。故提供三个入口：

  · credentials()            只要用户名/口令（不含验证码）
  · login_payload(base_url)  **完整登录体**（含验证码），Python 端用
  · login_js(base_url)       完整登录的 JS（取题 → 解题 → 登录 → 跳转首页）

为什么不在 CI 里设 P2S_CAPTCHA_DISABLED=1：
  那等于让门禁跑在与交付配置不同的服务上，验证码自身出错也发现不了。
  让脚本自己解题，既保持环境一致，也顺带验证了验证码链路。
"""

from __future__ import annotations

import json
import os
import re
import urllib.request

USER = os.environ.get("P2S_ADMIN_USER", "admin")
PASSWORD = os.environ.get("P2S_ADMIN_PASSWORD") or os.environ.get("P2S_CONSOLE_PASSWORD") or ""

#: 题目形如 "7 + 3 = ?" / "12 - 5 = ?"
_QUESTION_RE = re.compile(r"(\d+)\s*([+\-*/])\s*(\d+)")


def credentials() -> dict[str, str]:
    if not PASSWORD:
        raise SystemExit("未设置 P2S_ADMIN_PASSWORD / P2S_CONSOLE_PASSWORD，无法登录控制台")
    return {"username": USER, "password": PASSWORD}


def credentials_json() -> str:
    """可直接嵌进 JS 的 JSON 字面量（不含验证码）。"""
    return json.dumps(credentials(), ensure_ascii=False)


def solve_captcha(question: str) -> str:
    """把题目文本算出答案。无法解析时返回空串（由调用方报错）。"""
    m = _QUESTION_RE.search(question or "")
    if not m:
        return ""
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    if op == "+":
        return str(a + b)
    if op == "-":
        return str(a - b)
    if op == "*":
        return str(a * b)
    if b == 0:
        return ""
    return str(a // b)


def fetch_captcha(base_url: str, timeout: float = 10.0) -> dict:
    """向服务端要一道题，返回 {id, question, answer}。"""
    url = base_url.rstrip("/") + "/api/captcha/new"
    with urllib.request.urlopen(url, timeout=timeout) as r:
        data = json.loads(r.read().decode("utf-8"))
    q = str(data.get("question") or "")
    ans = solve_captcha(q)
    if not data.get("id") or not ans:
        raise SystemExit(f"验证码获取/解析失败：{data!r}")
    return {"id": data["id"], "question": q, "answer": ans}


def login_payload(base_url: str) -> dict:
    """完整登录体（用户名 + 口令 + 验证码）。Python 端 POST /api/login 用。"""
    body = credentials()
    cap = fetch_captcha(base_url)
    body.update({"captcha_id": cap["id"], "captcha_answer": cap["answer"]})
    return body


def login_payload_json(base_url: str) -> str:
    """完整登录体的 JSON 字面量（含验证码），可嵌进 JS。"""
    return json.dumps(login_payload(base_url), ensure_ascii=False)


def login_js(base_url: str) -> str:
    """返回一段**浏览器端**可 await 的登录 JS。

    依次：取题目 → 前端解题 → 带答案登录 → 成功后跳转首页。
    必须跳转：调用方（各门禁脚本）随后直接在首页上执行 `go('...')`，
    停在 /login 会得到 "go is not defined"。
    """
    base = base_url.rstrip("/")
    cred = json.dumps(credentials(), ensure_ascii=False)
    return f"""(async()=>{{
  const q=await (await fetch('{base}/api/captcha/new',{{cache:'no-store'}})).json();
  const m=/(\\d+)\\s*([+\\-*/])\\s*(\\d+)/.exec(q.question||'');
  if(!m) throw new Error('验证码解析失败: '+q.question);
  const a=+m[1], op=m[2], b=+m[3];
  const ans = op==='+'?a+b : op==='-'?a-b : op==='*'?a*b : (b?Math.floor(a/b):0);
  const cred={cred};
  const r=await fetch('{base}/api/login',{{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{...cred, captcha_id:q.id, captcha_answer:String(ans)}})
  }});
  if(!r.ok) throw new Error('登录失败 HTTP '+r.status);
  location.href='/';
  return r.status;
}})()"""
