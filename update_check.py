"""版本检查与在线升级支撑。

只走公开仓库：Release 与资产都不需要 Token。
仓库若为私有，接口会返回 404 或 403，这里会提示先把仓库设为 public。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

API_TEMPLATE = "https://api.github.com/repos/{repo}/releases/latest"
TAG_PATTERN = re.compile(r"^v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})$")
_MAX_BYTES = 64 * 1024
_MAX_ASSET_BYTES = 64 * 1024 * 1024
SOURCE_ASSET_SUFFIX = "-linux-source.tar.gz"
CHECKSUMS_ASSET = "sha256sums.txt"

PRIVATE_REPO_HINT = "仓库为私有或不存在：需要更新时请把 GitHub 仓库设为 public，本功能不需要 Token"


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


def _release_payload(repo: str, timeout: float) -> tuple[dict[str, object] | None, str, str]:
    """取 latest release 的 JSON，返回 (data, error, reason)。"""
    repo = str(repo or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        return None, "仓库名不合法", "bad_repo"

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "AimiliVPN-UpdateCheck",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    request = urllib.request.Request(API_TEMPLATE.format(repo=repo), headers=headers)

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, PRIVATE_REPO_HINT, "not_found"
        if exc.code in (401, 403):
            return None, f"GitHub 拒绝访问（HTTP {exc.code}）：仓库可能为私有，请先设为 public", "auth"
        if exc.code == 429:
            return None, "GitHub 接口限流，请稍后再试", "rate_limit"
        return None, f"GitHub 返回 HTTP {exc.code}", "http"
    except Exception as exc:  # 网络不可达、DNS 失败、超时等
        return None, f"无法连接 GitHub：{exc}", "network"

    if len(raw) > _MAX_BYTES:
        return None, "GitHub 返回内容异常", "too_large"

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "GitHub 返回内容无法解析", "bad_json"
    if not isinstance(data, dict):
        return None, "GitHub 返回内容无法解析", "bad_json"
    return data, "", "ok"


def check_latest_release(repo: str, current_version: str, timeout: float = 8.0) -> dict[str, object]:
    """查询 GitHub 最新 Release；失败时返回结构化原因，不抛异常。"""
    data, error, reason = _release_payload(repo, timeout)
    if data is None:
        return _result(reason=reason, error=error)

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


def list_release_assets(repo: str, timeout: float = 10.0) -> dict[str, object]:
    """返回最新 Release 的资产清单：{ok, tag, version, assets:[{name,size,url}], error, reason}"""
    data, error, reason = _release_payload(repo, timeout)
    if data is None:
        return {**_result(reason=reason, error=error), "assets": []}

    tag = str(data.get("tag_name") or "").strip()
    version = version_tuple(tag)
    assets = []
    for item in data.get("assets") or []:
        if not isinstance(item, dict):
            continue
        assets.append(
            {
                "name": str(item.get("name") or ""),
                "size": int(item.get("size") or 0),
                "url": str(item.get("url") or ""),
            }
        )
    return {
        "ok": True,
        "tag": tag,
        "version": f"{version[0]}.{version[1]}.{version[2]}" if version else "",
        "assets": assets,
        "error": "",
        "reason": "ok",
    }


def _curl_available() -> bool:
    try:
        return subprocess.run(["curl", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except Exception:
        return False


def download_asset(asset_url: str, dest: Path, timeout: float = 60.0) -> tuple[bool, str]:
    """下载 Release 资产到 dest，返回 (ok, error)。公开资产无需任何凭据。

    优先用 curl；没有 curl 时退回 urllib。
    """
    asset_url = str(asset_url or "").strip()
    if not asset_url.startswith("https://"):
        return False, "下载地址不合法"
    dest.parent.mkdir(parents=True, exist_ok=True)

    if _curl_available():
        completed = None
        try:
            completed = subprocess.run(
                [
                    "curl",
                    "--silent",
                    "--show-error",
                    "--location",
                    "--fail",
                    "--retry",
                    "2",
                    "--connect-timeout",
                    "15",
                    "--max-time",
                    str(int(timeout)),
                    "--header",
                    "Accept: application/octet-stream",
                    "-o",
                    str(dest),
                    "--url",
                    asset_url,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout + 30,
            )
        except Exception as exc:
            return False, f"下载失败：{exc}"
        if completed.returncode != 0:
            detail = (completed.stderr or b"").decode("utf-8", "replace").strip()[:200]
            return False, f"下载失败（curl 退出码 {completed.returncode}）{('：' + detail) if detail else ''}"
        if not dest.is_file() or dest.stat().st_size == 0:
            return False, "下载失败：文件为空"
        if dest.stat().st_size > _MAX_ASSET_BYTES:
            return False, "下载失败：文件过大"
        return True, ""

    headers = {"Accept": "application/octet-stream", "User-Agent": "AimiliVPN-Updater"}
    try:
        request = urllib.request.Request(asset_url, headers=headers)
        with urllib.request.urlopen(request, timeout=timeout) as response, dest.open("wb") as handle:
            total = 0
            while True:
                chunk = response.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_ASSET_BYTES:
                    return False, "下载失败：文件过大"
                handle.write(chunk)
    except Exception as exc:
        return False, f"下载失败：{exc}"
    if not dest.is_file() or dest.stat().st_size == 0:
        return False, "下载失败：文件为空"
    return True, ""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_checksums(checksums_path: Path, filename: str, actual: str) -> tuple[bool, str]:
    """按 sha256sums.txt 校验单个文件。"""
    try:
        text = checksums_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return False, f"无法读取校验文件：{exc}"
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        expected, name = parts[0].strip().lower(), parts[1].lstrip("*").strip()
        if name == filename:
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                continue
            if expected != actual.lower():
                return False, "安装包校验失败（sha256 不匹配），已中止升级"
            return True, ""
    return False, "校验文件中没有该安装包的记录，已中止升级"