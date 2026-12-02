"""加固计划的输入**容错**测试。

`_actions_for` 会优先读 `host_report.ini_files` 里记录的"目标 ini 实际值"，
因为 CLI 与 FPM 的 ini 常常不是同一个文件，按运行值算会算错。

约定格式是 `[{"path": ..., "values": {...}}]`，但这个字段可能来自：
历史版本、人工编辑的台账、第三方导入 —— 都可能写成字符串列表或别的形状。
原来的实现直接 `f.get("path")`，遇到字符串就抛 AttributeError，
一个「查看方案」按钮点出 500 内部错误。

这里锁住"坏数据不得变成 500"这条底线。
"""

from __future__ import annotations

from p2s.console.hardening_api import _actions_for

TARGET = "/etc/php/8.2/fpm/php.ini"


def _asset(ini_files: object, settings: list[dict]) -> dict:
    return {
        "host": "203.0.113.11",
        "host_report": {
            "ini_path": TARGET,
            "ini_files": ini_files,
            "settings": settings,
        },
    }


SETTINGS = [
    {"name": "session.upload_progress.enabled", "actual": "1"},
    {"name": "expose_php", "actual": "On"},
]


def test_well_formed_ini_files_used() -> None:
    """正常格式：按 ini_files 里的目标值算动作。"""
    asset = _asset([{"path": TARGET, "values": {"session.upload_progress.enabled": "1"}}], SETTINGS)
    acts = _actions_for(asset, TARGET)
    assert acts, "正常格式应产出动作"
    keys = {a["key"] for a in acts}
    assert "session.upload_progress.enabled" in keys


def test_ini_files_as_strings_does_not_crash() -> None:
    """历史/手改数据把 ini_files 写成字符串列表 —— 不得抛异常。"""
    acts = _actions_for(_asset([TARGET], SETTINGS), TARGET)
    # 回退到顶层 settings，仍应算出动作
    assert isinstance(acts, list)
    assert acts, "应回退到顶层 settings 并产出动作"


def test_ini_files_as_none_does_not_crash() -> None:
    acts = _actions_for(_asset(None, SETTINGS), TARGET)
    assert isinstance(acts, list)
    assert acts


def test_ini_files_values_not_a_dict_does_not_crash() -> None:
    """values 不是 dict（例如写成字符串）时跳过该项，回退顶层。"""
    acts = _actions_for(_asset([{"path": TARGET, "values": "oops"}], SETTINGS), TARGET)
    assert isinstance(acts, list)
    assert acts


def test_ini_files_mixed_garbage_then_valid() -> None:
    """列表里混着垃圾与合法项：应跳过垃圾、用上合法项。"""
    asset = _asset(
        [
            "not-a-dict",
            None,
            42,
            {"path": "/other/php.ini", "values": {"expose_php": "Off"}},
            {"path": TARGET, "values": {"session.upload_progress.enabled": "1"}},
        ],
        SETTINGS,
    )
    acts = _actions_for(asset, TARGET)
    assert isinstance(acts, list)
    assert acts
    keys = {a["key"] for a in acts}
    assert "session.upload_progress.enabled" in keys, "应使用命中 target 的那一项"
