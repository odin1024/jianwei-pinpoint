"""报告下载端点的 HTTP 契约测试。

为什么需要（测试审计 P0-4）
--------------------------
`GET /api/scans/{scan_id}/report?fmt=md|html` 是**交付物出口** —— 客户拿到的
报告就是这个端点给的。但它此前在 pytest 与所有门禁脚本里**零引用**：

  · pytest：没有一条用例请求它；
  · `check_api_consistency.py`：前端 `reports.js` 用的是**裸 `fetch`**（不走
    `api()`），所以前后端一致性门禁也看不到它；
  · `report.to_markdown` / `to_html` 只在 `test_verdict_consistency.py` 里用
    **手工构造的 ScanResult** 测过，不经过 `_persist` 的落盘路径。

漏检风险：`_persist` 写错目录、`fmt` 参数处理错、`api_report` 找不到文件 ——
表现是"下载报告按钮 404"，而 775 个用例 + 9 道 UI 门禁全绿。

这里走真实链路：提交一个 logs 任务 → 等它跑完 → 下载三种格式的报告。
"""

from __future__ import annotations

import json

import pytest

SAMPLE = "app/examples/access.log.sample"


@pytest.fixture(scope="module")
def scan_id(auth_client) -> str:
    """提交一个日志分析任务并等它完成，返回 scan_id。"""
    from pathlib import Path

    p = Path(SAMPLE)
    if not p.exists():
        # 样例日志路径不对时用最小构造
        content = b'127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET /index.php?x=../../etc/passwd HTTP/1.1" 200 12\n'
    else:
        content = p.read_bytes()

    r = auth_client.post(
        "/api/scan/logs/upload",
        files={"file": ("access.log", content, "text/plain")},
    )
    assert r.status_code == 200, f"上传失败：{r.status_code} {r.text[:300]}"
    d = r.json()
    sid = d.get("scan_id") or d.get("id")
    assert sid, f"响应里没有 scan_id：{d}"
    return sid


class TestReportDownload:
    def test_json_report(self, auth_client, scan_id: str) -> None:
        r = auth_client.get(f"/api/scans/{scan_id}/report?fmt=json")
        assert r.status_code == 200, f"JSON 报告下载失败：{r.status_code} {r.text[:300]}"
        d = json.loads(r.content.decode("utf-8"))
        assert isinstance(d, dict), "JSON 报告应是对象"
        assert d.get("scan_id") == scan_id or d.get("kind"), f"JSON 报告内容异常：{str(d)[:200]}"

    def test_markdown_report(self, auth_client, scan_id: str) -> None:
        r = auth_client.get(f"/api/scans/{scan_id}/report?fmt=md")
        assert r.status_code == 200, f"MD 报告下载失败：{r.status_code} {r.text[:300]}"
        body = r.content.decode("utf-8")
        assert body.strip(), "MD 报告不应为空"
        assert "#" in body or "报告" in body or "PHP" in body, f"MD 报告内容异常：{body[:200]}"

    def test_html_report(self, auth_client, scan_id: str) -> None:
        r = auth_client.get(f"/api/scans/{scan_id}/report?fmt=html")
        assert r.status_code == 200, f"HTML 报告下载失败：{r.status_code} {r.text[:300]}"
        assert "text/html" in r.headers.get("content-type", ""), r.headers.get("content-type")
        body = r.content.decode("utf-8")
        assert "<html" in body.lower() or "<!doctype" in body.lower(), "HTML 报告缺 doctype/html"

    def test_html_report_has_csp(self, auth_client, scan_id: str) -> None:
        """HTML 报告与控制台同源，必须带 CSP 封死脚本执行（XSS 纵深防御）。"""
        r = auth_client.get(f"/api/scans/{scan_id}/report?fmt=html")
        assert r.status_code == 200
        csp = r.headers.get("content-security-policy", "")
        assert csp, "HTML 报告缺 Content-Security-Policy —— 同源 XSS 无纵深防御"
        assert "default-src 'none'" in csp or "sandbox" in csp, f"CSP 太宽松：{csp}"

    def test_unknown_scan_404(self, auth_client) -> None:
        r = auth_client.get("/api/scans/nonexistent-scan-id/report?fmt=md")
        assert r.status_code == 404, f"未知 scan 应 404，实际 {r.status_code}"

    def test_requires_auth(self, anon_client) -> None:
        r = anon_client.get("/api/scans/x/report?fmt=md")
        assert r.status_code in (401, 403, 302), f"未登录竟返回 {r.status_code}"


class TestScanRefValidation:
    """scan_id 与 fmt 必须走白名单（防路径穿越）。"""

    @pytest.mark.parametrize(
        "bad_id",
        [
            "../../../etc/passwd",
            "..%2F..%2Fetc%2Fpasswd",
            "a" * 200,
            "scan/../../etc",
            "scan\\..\\..\\etc",
        ],
    )
    def test_rejects_path_traversal(self, auth_client, bad_id: str) -> None:
        r = auth_client.get(f"/api/scans/{bad_id}/report?fmt=md")
        assert r.status_code in (400, 404, 422), f"{bad_id!r} 应被拒，实际 {r.status_code}"

    @pytest.mark.parametrize("bad_fmt", ["../../../etc/passwd", "exe", "sh", "php", ""])
    def test_rejects_bad_format(self, auth_client, scan_id: str, bad_fmt: str) -> None:
        r = auth_client.get(f"/api/scans/{scan_id}/report?fmt={bad_fmt}")
        assert r.status_code in (400, 404, 422), f"fmt={bad_fmt!r} 应被拒，实际 {r.status_code}"


class TestScanList:
    """扫描列表端点（报告页的数据源）。"""

    def test_list_returns_scans(self, auth_client) -> None:
        r = auth_client.get("/api/scans")
        assert r.status_code == 200, f"{r.status_code} {r.text[:300]}"
        d = r.json()
        # 可能是 {"scans": [...]} 或 [...]
        items = d.get("scans") if isinstance(d, dict) else d
        assert isinstance(items, list), f"响应结构异常：{str(d)[:200]}"

    def test_list_requires_auth(self, anon_client) -> None:
        r = anon_client.get("/api/scans")
        assert r.status_code in (401, 403, 302), f"未登录竟返回 {r.status_code}"
