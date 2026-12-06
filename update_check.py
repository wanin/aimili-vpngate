"""版本检查：支持公开/私有 GitHub 仓库（私有需只读 Token）。

只读 Contents 权限即可；Token 不会出现在返回值、日志或异常信息里。
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

API_TEMPLATE = "https://api.github.com/repos/{repo}/releases/latest"
TAG_PATTERN = re.compile(r"^v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})$")
_MAX_BYTES = 64 * 1024


def version_tuple(value: str) -> tuple[int, int, int] | None:
    """把 2.2.1 / v2.2.1 解析成可比较的元组，非法返回 None。"""
    match = TAG_PATTERN.fullmatch(str(value or "").strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _result(**kwargs: object) -> dict[str, object]:
    payload: dict[str, object] = {"ok": False, "has_update": False, "latest": "", "tag": "", "url": "", "error": ""}
    payload.update(kwargs)
    return payload


def check_latest_release(repo: str, current_version: str, token: str = "", timeout: float = 8.0) -> dict[str, object]:
    """查询 GitHub 最新 Release；失败时返回结构化原因，不抛异常。"""
    repo = str(repo or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        return _result(reason="bad_repo", error="仓库名不合法")

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "AimiliVPN-UpdateCheck",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(API_TEMPLATE.format(repo=repo), headers=headers)

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return _result(
                reason="auth",
                error="Token 无效或权限不足（私有仓库需要 Contents: Read）",
            )
        if exc.code == 404:
            return _result(
                reason="not_found",
                error="仓库为私有或不存在，请在下方填写只读 Token 后重试",
            )
        if exc.code == 429:
            return _result(reason="rate_limit", error="GitHub 接口限流，请稍后再试")
        return _result(reason="http", error=f"GitHub 返回 HTTP {exc.code}")
    except Exception as exc:  # 网络不可达、DNS 失败、超时等
        return _result(reason="network", error=f"无法连接 GitHub：{exc}")

    if len(raw) > _MAX_BYTES:
        return _result(reason="too_large", error="GitHub 返回内容异常")

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _result(reason="bad_json", error="GitHub 返回内容无法解析")

    tag = str(data.get("tag_name") or "").strip()
    latest = version_tuple(tag)
    if latest is None:
        return _result(reason="no_release", error="仓库暂无可用 Release", tag=tag)
    current = version_tuple(current_version)
    return _result(
        ok=True,
        tag=tag,
        latest=f"{latest[0]}.{latest[1]}.{latest[2]}",
        has_update=bool(current is None or latest > current),
        url=str(data.get("html_url") or ""),
        error="",
        reason="ok",
    )