#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

import snapshot_utils


DEFAULT_SOURCE = "https://www.vpngate.net/api/iphone/"

# 拉取快照的有限重试：仅对可恢复故障（限流 429、5xx、网络/超时）重试，
# 4xx 等确定性错误直接失败，不拖延本轮镜像发布。
MAX_ATTEMPTS = int(os.environ.get("MIRROR_FETCH_ATTEMPTS", "3"))
BACKOFF_SECONDS = (5, 10, 20)
RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


def fetch_snapshot(url: str, timeout: int) -> str:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "AimiliVPN-Mirror/1.0",
            "Accept": "text/plain,*/*",
        },
    )
    chunks: list[bytes] = []
    total = 0
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if getattr(response, "status", 200) != 200:
            raise RuntimeError(f"VPNGate returned HTTP {response.status}")
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > snapshot_utils.MAX_SNAPSHOT_BYTES:
                raise RuntimeError("VPNGate response exceeds the size limit")
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="strict")


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in RETRYABLE_STATUSES
    if isinstance(exc, (urllib.error.URLError, TimeoutError, socket.timeout)):
        return True
    return False


def _retry_after_seconds(exc: BaseException) -> int | None:
    if not isinstance(exc, urllib.error.HTTPError) or not exc.headers:
        return None
    raw = str(exc.headers.get("Retry-After", "") or "").strip()
    if not raw:
        return None
    try:
        return max(0, min(int(raw), 60))
    except ValueError:
        return None


def fetch_snapshot_with_retry(url: str, timeout: int, attempts: int = MAX_ATTEMPTS) -> str:
    last_exc: BaseException | None = None
    for attempt in range(1, attempts + 1):
        try:
            return fetch_snapshot(url, timeout)
        except Exception as exc:  # noqa: BLE001 - 按分类决定是否重试
            last_exc = exc
            if attempt >= attempts or not _is_retryable(exc):
                raise
            delay = _retry_after_seconds(exc)
            if delay is None:
                delay = BACKOFF_SECONDS[min(attempt - 1, len(BACKOFF_SECONDS) - 1)]
            print(f"[镜像快照] 第 {attempt} 次尝试失败：{exc}，{delay} 秒后重试", flush=True)
            time.sleep(delay)
    if last_exc:
        raise last_exc
    raise RuntimeError("镜像快照拉取失败")


def atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_bytes(content)
    temp_path.replace(path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a validated VPNGate mirror snapshot")
    parser.add_argument("--output-dir", default="mirror")
    parser.add_argument("--source", default=os.environ.get("VPNGATE_API_HTTPS_URL", DEFAULT_SOURCE))
    parser.add_argument("--timeout", type=int, default=20)
    args = parser.parse_args()

    text = fetch_snapshot_with_retry(args.source, args.timeout)
    summary = snapshot_utils.snapshot_summary(text)
    encoded = text.encode("utf-8")
    now = time.time()
    metadata = {
        "schema_version": 1,
        "source": args.source,
        "generated_at": now,
        "generated_at_iso": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "row_count": summary["row_count"],
        "byte_count": summary["byte_count"],
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }

    output_dir = Path(args.output_dir).resolve()
    atomic_write(output_dir / "vpngate.csv", encoded)
    atomic_write(
        output_dir / "vpngate.meta.json",
        (json.dumps(metadata, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    print(json.dumps(metadata, ensure_ascii=False))


if __name__ == "__main__":
    main()
