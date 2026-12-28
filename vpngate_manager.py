#!/usr/bin/env python3
from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import ipaddress
import json
import os
import queue
import re
import secrets
import select
import shlex
import signal
import errno
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections import deque, Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging import LogRecord
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
import concurrent.futures
import sys
import uuid

class DualStackHTTPServer(ThreadingHTTPServer):
    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        host, port = server_address
        if ":" in host or host == "":
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET
        
        try:
            super().__init__(server_address, RequestHandlerClass, bind_and_activate)
        except OSError as e:
            if self.address_family == socket.AF_INET6 and e.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                fallback_host = "0.0.0.0" if host in ("::", "") else "127.0.0.1"
                print(f"[警告] 绑定 Web 管理后台 IPv6 {host}:{port} 失败 ({e})，正在尝试回退至 IPv4 {fallback_host} ...", flush=True)
                # 关闭第一次失败时可能已创建的 socket
                try:
                    self.socket.close()
                except Exception:
                    pass
                self.address_family = socket.AF_INET
                super().__init__((fallback_host, port), RequestHandlerClass, bind_and_activate)
            else:
                raise e

    worker_slots = threading.BoundedSemaphore(64)

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(10)
        return conn, address

    def process_request(self, request, client_address):
        if not self.worker_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.worker_slots.release()

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()

import auth_store
import panel_access
import vpn_utils
import proxy_server
import snapshot_utils
import update_check
import web_update

def env_int(name: str, default: int, min_value: int | None = None, max_value: int | None = None) -> int:
    raw = os.environ.get(name)
    try:
        value = int(raw) if raw not in (None, "") else default
    except (TypeError, ValueError):
        print(f"[配置警告] 环境变量 {name}={raw!r} 不是有效整数，使用默认值 {default}", flush=True)
        value = default
    if min_value is not None and value < min_value:
        print(f"[配置警告] 环境变量 {name}={value} 小于允许值 {min_value}，使用默认值 {default}", flush=True)
        return default
    if max_value is not None and value > max_value:
        print(f"[配置警告] 环境变量 {name}={value} 大于允许值 {max_value}，使用默认值 {default}", flush=True)
        return default
    return value

def bounded_int(value: Any, default: int, min_value: int | None = None, max_value: int | None = None) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if min_value is not None and parsed < min_value:
        return default
    if max_value is not None and parsed > max_value:
        return default
    return parsed

def normalize_channel_count(value: Any) -> int:
    """Clamp the configured proxy-channel count into 1..MAX_PROXY_CHANNELS."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 1
    return max(1, min(MAX_PROXY_CHANNELS, parsed))


def _net_dev_info(interface: str) -> dict[str, Any]:
    """读取网卡的 IPv4 地址、链路状态与 MTU（Linux 走 iproute2 与 /sys，失败时留空）。"""
    info: dict[str, Any] = {"name": interface or "", "ip": "", "state": "", "mtu": 0}
    if not interface:
        return info
    try:
        proc = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", interface],
            capture_output=True, text=True, timeout=2,
        )
        if proc.returncode == 0:
            matched = re.search(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})", proc.stdout)
            if matched:
                info["ip"] = matched.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    sys_net = Path("/sys/class/net") / interface
    try:
        info["mtu"] = int((sys_net / "mtu").read_text(encoding="utf-8").strip() or 0)
    except (OSError, ValueError):
        pass
    try:
        info["state"] = (sys_net / "operstate").read_text(encoding="utf-8").strip()
    except OSError:
        pass
    if not info["state"] and not info["mtu"]:
        info["state"] = "不存在"
    return info


def _uplink_interface() -> str:
    """默认路由所在网卡，用于在网关自检里展示物理出口链路。"""
    try:
        proc = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=2)
        matched = re.search(r"\bdev\s+(\S+)", proc.stdout)
        if matched:
            return matched.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _channel_heartbeat(port: int, primary: bool, healthy_at: float = 0.0) -> dict[str, Any]:
    """通道心跳：主通道取后台巡检线程心跳，附加通道优先取其最近健康时间。"""
    now = time.time()
    stamps: list[float] = []
    if primary:
        stamps.extend([last_pinger_heartbeat, last_checker_heartbeat, last_collector_heartbeat])
    if healthy_at > 0:
        stamps.append(float(healthy_at))
    activity = proxy_server.channel_activity(port)
    stamps.append(max(float(activity.get("last_conn") or 0.0), float(activity.get("last_traffic") or 0.0)))
    last_at = max(stamps) if stamps else 0.0
    return {
        "last_at": int(last_at) if last_at > 0 else 0,
        "age_seconds": int(now - last_at) if last_at > 0 else None,
        "check_interval_seconds": CHECK_INTERVAL_SECONDS if primary else 0,
        "online": int(activity.get("connected", 0)),
    }


def _channel_nic(tunnel_dev: str) -> dict[str, Any]:
    return {"tunnel": _net_dev_info(tunnel_dev), "uplink": _net_dev_info(_uplink_interface())}


def normalize_channel_index_list(value: Any, count: int | None = None) -> list[int]:
    """Normalize the manually disabled channel indexes (1..MAX-1, sorted, unique)."""
    if not isinstance(value, (list, tuple, set)):
        return []
    upper = MAX_PROXY_CHANNELS - 1 if count is None else max(0, min(MAX_PROXY_CHANNELS - 1, int(count) - 1))
    result: list[int] = []
    for item in value:
        try:
            index = int(item)
        except (TypeError, ValueError):
            continue
        if 1 <= index <= upper and index not in result:
            result.append(index)
    result.sort()
    return result


_CHANNEL_PROFILE_IP_TYPES = {"all", "residential", "hosting"}
_CHANNEL_PROFILE_PREFERS = {"latency", "score", "speed"}


def _clean_channel_text(value: Any, limit: int) -> str:
    text = re.sub(r"[^\w一-龥\- ]", "", str(value or "").strip(), flags=re.UNICODE)
    return text.strip()[:limit]


def _clean_tag_text(value: Any, limit: int) -> str:
    """标签关键词保留逗号 / 分号作为多值分隔符，其余字符仍按白名单过滤。"""
    text = re.sub(r"[^\w一-龥\- ,，;；/|.:]", "", str(value or "").strip(), flags=re.UNICODE)
    text = re.sub(r"\s{2,}", " ", text)
    # 分隔符前后统一去掉空格，避免出现 "RU , JP" 这类脏数据。
    text = re.sub(r"\s*([,，;；/|])\s*", r"\1", text)
    return text.strip()[:limit]


def normalize_channel_profiles(raw: Any, count: int | None = None) -> dict[str, dict[str, str]]:
    """归一化每通道独立策略：{ "0": {...}, "1": {...}, ... }，0 为主连接通道。"""
    if not isinstance(raw, dict):
        return {}
    upper = MAX_PROXY_CHANNELS - 1 if count is None else max(0, min(MAX_PROXY_CHANNELS - 1, int(count) - 1))
    profiles: dict[str, dict[str, str]] = {}
    for key, value in raw.items():
        try:
            index = int(key)
        except (TypeError, ValueError):
            continue
        if not (0 <= index <= upper) or not isinstance(value, dict):
            continue
        ip_type = str(value.get("routing_ip_type") or "").strip()
        if ip_type not in _CHANNEL_PROFILE_IP_TYPES:
            ip_type = ""
        prefer = str(value.get("prefer") or "").strip()
        if prefer not in _CHANNEL_PROFILE_PREFERS:
            prefer = ""
        # 此处只做轻量清洗，避免在模块初始化阶段前向引用后面才定义的
        # normalize_routing_country（会被 init 的 except 吞掉，导致端口回落到默认值）。
        force_country = str(value.get("force_country") or "").strip().upper()
        node_tag = _clean_tag_text(value.get("node_tag"), 64)
        tag_mode = str(value.get("tag_mode") or "").strip().lower()
        if tag_mode not in ("any", "chain", "prefer_first"):
            tag_mode = ""
        profiles[str(index)] = {
            "alias": _clean_channel_text(value.get("alias"), 20),
            "force_country": force_country,
            "routing_ip_type": ip_type,
            "node_tag": node_tag,
            "tag_mode": tag_mode if node_tag else "",
            "prefer": prefer,
            "rotate_interval_minutes": normalize_rotate_minutes(value.get("rotate_interval_minutes")),
        }
    return profiles


def normalize_rotate_minutes(value: Any) -> int:
    """通道轮换间隔（分钟）：0 关闭；否则收敛到 5 ~ 1440。非法值按 0 处理。"""
    try:
        n = int(round(float(value)))
    except (TypeError, ValueError):
        return 0
    if n <= 0:
        return 0
    return min(ROTATE_MAX_MINUTES, max(ROTATE_MIN_MINUTES, n))


def get_channel_profile(index: int, ui_cfg: dict[str, Any]) -> dict[str, str]:
    profiles = ui_cfg.get("channel_profiles") or {}
    if not isinstance(profiles, dict):
        return {"alias": "", "force_country": "", "routing_ip_type": "", "node_tag": "", "tag_mode": "", "prefer": "", "rotate_interval_minutes": 0}
    profile = profiles.get(str(index)) or {}
    if not isinstance(profile, dict):
        return {"alias": "", "force_country": "", "routing_ip_type": "", "node_tag": "", "tag_mode": "", "prefer": "", "rotate_interval_minutes": 0}
    node_tag = _clean_tag_text(profile.get("node_tag"), 64)
    tag_mode = str(profile.get("tag_mode") or "").strip().lower()
    if tag_mode not in ("any", "chain", "prefer_first"):
        tag_mode = ""
    return {
        "alias": _clean_channel_text(profile.get("alias"), 20),
        "force_country": str(profile.get("force_country") or "").strip().upper(),
        "routing_ip_type": str(profile.get("routing_ip_type") or "").strip(),
        "node_tag": node_tag,
        "tag_mode": tag_mode if node_tag else "",
        "prefer": str(profile.get("prefer") or "").strip(),
        "rotate_interval_minutes": normalize_rotate_minutes(profile.get("rotate_interval_minutes")),
    }


def effective_channel_config(
    index: int, ui_cfg: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, str], bool]:
    """解析某条通道最终生效的选路配置。

    全局配置作为基线；通道策略按字段覆盖。通道一旦配置了国家 / IP 类型 / 标签中
    任意一项，即视为独立通道：不再继承全局收藏列表、固定地区或固定节点约束，
    仅按自身约束选路；策略全空时完全跟随全局。

    返回 (生效配置, 通道策略, 是否独立)。
    """
    profile = get_channel_profile(index, ui_cfg)
    eff = dict(ui_cfg)
    independent = bool(
        profile["force_country"] or profile["routing_ip_type"] or profile["node_tag"]
    )
    if independent:
        if profile["force_country"]:
            eff["routing_mode"] = "fixed_region"
            eff["force_country"] = profile["force_country"]
        else:
            eff["routing_mode"] = "auto"
            eff["force_country"] = ""
        if profile["routing_ip_type"]:
            eff["routing_ip_type"] = profile["routing_ip_type"]
        # 独立通道不继承全局收藏 / 固定节点。
        eff["favorite_node_ids"] = []
        eff.pop("fixed_node_id", None)
    return eff, profile, independent


def validate_channel_node_allowed(
    node: dict[str, Any], index: int, ui_cfg: dict[str, Any]
) -> None:
    """按通道生效规则校验目标节点是否允许连接（含标签关键词）。"""
    eff, profile, _independent = effective_channel_config(index, ui_cfg)
    validate_node_allowed_by_routing(node, eff)
    if profile["node_tag"] and not node_matches_tag(node, profile["node_tag"]):
        raise RuntimeError("节点不符合该通道的标签关键词")


def ports_conflict(web_port: Any, proxy_port: Any) -> bool:
    try:
        return int(web_port) == int(proxy_port)
    except (TypeError, ValueError):
        return False

API_HTTPS_URL = os.environ.get("VPNGATE_API_HTTPS_URL", "https://www.vpngate.net/api/iphone/").strip()
API_HTTP_URL = os.environ.get("VPNGATE_API_HTTP_URL", "").strip()
MIRROR_HTTPS_URL = os.environ.get(
    "VPNGATE_MIRROR_HTTPS_URL",
    "https://wanin.github.io/aimili-vpngate/vpngate.csv",
).strip()
MIRROR_HTTP_URL = os.environ.get(
    "VPNGATE_MIRROR_HTTP_URL",
    "",
).strip()
MIRROR_META_URL = os.environ.get(
    "VPNGATE_MIRROR_META_URL",
    "https://wanin.github.io/aimili-vpngate/vpngate.meta.json",
).strip()
# 镜像快照只允许向前推进。本次生成时间早于上次已接受值即判为回滚，直接放弃该源；
# 容忍窗口用于吸收 CDN 与本地时钟的小幅抖动，不构成放行旧快照的依据。
MIRROR_ROLLBACK_TOLERANCE_SECONDS = env_int("VPNGATE_MIRROR_ROLLBACK_TOLERANCE_SECONDS", 300, 0, 3600)
# Kept as the primary URL for diagnostics and backwards-compatible state output.
API_URL = API_HTTPS_URL
FETCH_INTERVAL_SECONDS = env_int("FETCH_INTERVAL_SECONDS", 1260, 1)
CHECK_INTERVAL_SECONDS = env_int("CHECK_INTERVAL_SECONDS", 1260, 1)
MAX_SCAN_ROWS = env_int("MAX_SCAN_ROWS", 300, 1)
# VPN Gate 按请求方地址下发不同子集：同一时刻两个出口看到的列表交集可能极小，
# 单视角永远只有一部分。并集只补主源没有的出口，按 IP 去重，总条数受 MAX_SCAN_ROWS 约束。
UNION_SOURCES_ENABLED = str(os.environ.get("VPNGATE_UNION_SOURCES", "1")).strip().lower() not in {
    "0", "false", "no", "off",
}
UNION_SUPPLEMENT_DEADLINE_SECONDS = env_int("VPNGATE_UNION_DEADLINE_SECONDS", 30, 5, 60)
CHANNEL_SOURCE_ENABLED = str(os.environ.get("VPNGATE_CHANNEL_SOURCE", "1")).strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
# 经通道节点出口取官方源要慢一些（实测一圈 60～90 秒），时限单独放开。
CHANNEL_SOURCE_DEADLINE_SECONDS = env_int("VPNGATE_CHANNEL_DEADLINE_SECONDS", 90, 10, 180)
# 累积池补充：原有取源链路不变，额外并入 GX 镜像滚动累积池。池内历史节点按
# 现役（present_in_latest_source）与探针状态（vpn_probe.status）收紧过滤后再入列表；
# 默认只纳入官方探针已验证（verified）的节点，unknown/null 未经验证不进候选。
POOL_ENABLED = str(os.environ.get("VPNGATE_POOL_SOURCE", "1")).strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
POOL_BASE_URL = os.environ.get(
    "VPNGATE_POOL_BASE_URL",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/pool",
).strip().rstrip("/")
# 备用池源：GitHub raw 在部分线路上会被限速到几 KB/s（7MB 清单根本下不完），
# 主源失败时按序回退，任一源拿到可解析清单即停。
POOL_FALLBACK_BASE_URLS = [
    item.strip().rstrip("/")
    for item in os.environ.get(
        "VPNGATE_POOL_FALLBACK_BASE_URLS",
        "https://gh-proxy.com/https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool,"
        "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool",
    ).split(",")
    if item.strip()
]
POOL_DEADLINE_SECONDS = env_int("VPNGATE_POOL_DEADLINE_SECONDS", 40, 10, 120)
POOL_CONFIG_DEADLINE_SECONDS = env_int("VPNGATE_POOL_CONFIG_DEADLINE_SECONDS", 12, 3, 30)
POOL_MAX_NODES = env_int("VPNGATE_POOL_MAX_NODES", 200, 10, 2000)
POOL_ACCEPT_STATUSES = {
    s.strip().lower()
    for s in os.environ.get("VPNGATE_POOL_ACCEPT_STATUSES", "verified").split(",")
    if s.strip()
}
API_FETCH_TIMEOUT_SECONDS = env_int("API_FETCH_TIMEOUT_SECONDS", 30, 1, 60)
API_SOURCE_DEADLINE_SECONDS = env_int("API_SOURCE_DEADLINE_SECONDS", 30, 2, 60)
OPENVPN_TEST_TIMEOUT_SECONDS = env_int("OPENVPN_TEST_TIMEOUT_SECONDS", 35, 1)
MANUAL_TEST_NODE_LIMIT = env_int("MANUAL_TEST_NODE_LIMIT", 5, 1, 20)
NODE_PROBE_WORKERS = env_int("NODE_PROBE_WORKERS", 5, 1, 20)
# 探活单次握手超时：免费节点链路差，12s 偏紧，慢节点容易被误判。
PROBE_HANDSHAKE_TIMEOUT_SECONDS = env_int("PROBE_HANDSHAKE_TIMEOUT_SECONDS", 18, 5, 30)
# 间歇类失败二次握手：超时/不可达/TLS 抖动/UNKNOWN/部分间歇 AUTH/出口 DNS，
# 首次失败后间隔一小段时间再握一次，过滤链路抖动；系统级故障（TUN/命令/权限）不重试。
PROBE_MAX_RETRIES = env_int("PROBE_MAX_RETRIES", 1, 0, 3)
PROBE_RETRY_DELAY_SECONDS = env_int("PROBE_RETRY_DELAY_SECONDS", 8, 1, 30)
PROBE_RETRYABLE_CODES = {2003, 2004, 2005, 2006, 2010}
# 不可用节点低频复核：不等整轮全量探测，冷却期后小批量复查可能恢复的节点。
UNREACHABLE_RECHECK_COOLDOWN_SECONDS = env_int("UNREACHABLE_RECHECK_COOLDOWN_SECONDS", 600, 60, 3600)
UNREACHABLE_RECHECK_BATCH = env_int("UNREACHABLE_RECHECK_BATCH", 20, 1, 100)
PROXY_FAILURE_THRESHOLD = env_int("PROXY_FAILURE_THRESHOLD", 3, 1, 10)
SWITCH_PREFLIGHT_MAX_AGE_SECONDS = env_int("SWITCH_PREFLIGHT_MAX_AGE_SECONDS", 180, 0, 3600)
OPENVPN_CMD = os.environ.get("OPENVPN_CMD", "openvpn")
OPENVPN_AUTH_USER = os.environ.get("OPENVPN_AUTH_USER", "vpn")
OPENVPN_AUTH_PASS = os.environ.get("OPENVPN_AUTH_PASS", "vpn")
LOCAL_PROXY_HOST = os.environ.get("LOCAL_PROXY_HOST", "127.0.0.1")
LOCAL_PROXY_PORT = env_int("LOCAL_PROXY_PORT", 7928, 1, 65535)
# Additional proxy endpoints (channels) each own one tunnel: 7928 / tun0,
# 7929 / tun1 ... The base port and this cap bound how many can exist.
MAX_PROXY_CHANNELS = 20
CHANNEL_HEALTH_INTERVAL_SECONDS = 90
CHANNEL_RETRY_SECONDS = 20
CHANNEL_NODE_COOLDOWN_SECONDS = 300
CHANNEL_RECLAIM_CHECK_SECONDS = 60
# 通道级定时轮换出口：0 关闭；有效值 5 ~ 1440 分钟。
ROTATE_MIN_MINUTES = 5
ROTATE_MAX_MINUTES = 1440
# 轮换时若最近有过流量，视为活跃连接，跳过本轮。
ROTATE_BUSY_TRAFFIC_SECONDS = 30
# 进程存活但长时间无流量、且出口探测失败，判定为僵死隧道并重启该通道。
CHANNEL_STUCK_NO_TRAFFIC_SECONDS = 180
UI_HOST = os.environ.get("UI_HOST", "0.0.0.0")
UI_SESSION_TTL_SECONDS = env_int("UI_SESSION_TTL_SECONDS", 12 * 3600, 60, 30 * 86400)
UI_TRUST_LOOPBACK_PROXY = os.environ.get("UI_TRUST_LOOPBACK_PROXY") == "1"
# 可选：为 Web 后台启用 TLS（HTTPS）。证书与私钥 PEM 路径同时提供且可读才生效，否则保持 HTTP。
UI_TLS_CERT = os.environ.get("UI_TLS_CERT", "").strip()
UI_TLS_KEY = os.environ.get("UI_TLS_KEY", "").strip()
POLICY_ROUTE_TABLE = env_int("VPNGATE_ROUTE_TABLE", 19709, 256, 2**31 - 1)
POLICY_ROUTE_PRIORITY = env_int("VPNGATE_ROUTE_PRIORITY", 19709, 1, 32765)
POLICY_ROUTE_PROTOCOL = "231"
UI_PORT = env_int("UI_PORT", 8787, 1, 65535)
INVALID_BACKOFF_SECONDS = env_int("INVALID_BACKOFF_SECONDS", 30 * 60, 1)
DEPLOYMENT_MODE = os.environ.get("DEPLOYMENT_MODE", "source").strip().lower()
if DEPLOYMENT_MODE not in {"source", "docker"}:
    DEPLOYMENT_MODE = "source"
DEPLOYMENT_MODE_LABEL = "Docker 容器" if DEPLOYMENT_MODE == "docker" else "Python 源码"
UPDATE_COMMAND = (
    "docker compose pull && docker compose up -d"
    if DEPLOYMENT_MODE == "docker"
    else "ml update"
)

ROOT_DIR = Path(sys.executable).resolve().parent if globals().get("__compiled__") else Path(__file__).resolve().parent
DEFAULT_APP_VERSION = "2.2.1"
try:
    _version_text = (ROOT_DIR / "VERSION").read_text(encoding="utf-8").strip()
except OSError:
    _version_text = DEFAULT_APP_VERSION
APP_VERSION = _version_text if re.fullmatch(r"\d+\.\d+(?:\.\d+)?", _version_text) else DEFAULT_APP_VERSION
APP_VERSION_LABEL = f"V{APP_VERSION} 正式版"
GITHUB_REPOSITORY = "wanin/aimili-vpngate"
GITHUB_REPOSITORY_URL = f"https://github.com/{GITHUB_REPOSITORY}"
GITHUB_MAIN_BRANCH_URL = f"{GITHUB_REPOSITORY_URL}/tree/main"
DATA_DIR = Path(os.environ["VPNGATE_DATA_DIR"]).resolve() if os.environ.get("VPNGATE_DATA_DIR") else ROOT_DIR / "vpngate_data"
CONFIG_DIR = DATA_DIR / "configs"
NODES_FILE = DATA_DIR / "nodes.json"
STATE_FILE = DATA_DIR / "state.json"
AUTH_FILE = DATA_DIR / "vpngate_auth.txt"
UPSTREAM_PROXY_AUTH_FILE = DATA_DIR / "upstream_proxy_auth.txt"
BLACKLIST_FILE = DATA_DIR / "blacklist.json"
API_CACHE_FILE = DATA_DIR / "api_snapshot.csv"
API_CACHE_META_FILE = DATA_DIR / "api_snapshot.meta.json"
# 附加代理通道上次成功使用的节点：服务重启（改配置/升级/崩溃拉起）后据此自动接回。
CHANNEL_LAST_NODES_FILE = DATA_DIR / "channel_last_nodes.json"
BUNDLED_SNAPSHOT_FILE = ROOT_DIR / "mirror" / "vpngate.csv"
WEB_LOG_MAX_ENTRIES = 500
_last_cleanup_time = 0.0

lock = threading.RLock()
node_changes = threading.Condition(lock)
node_revision = time.time_ns()
node_watch_slots = threading.BoundedSemaphore(16)
policy_routing_lock = threading.RLock()
service_stopping = threading.Event()
service_http_server: ThreadingHTTPServer | None = None
openvpn_processes: set[subprocess.Popen[str]] = set()
login_attempts: dict[str, deque[float]] = {}  # 每个来源 IP 的失败时间戳
maintenance_lock = threading.Lock()
connection_attempt_lock = threading.Lock()
channel_last_node_lock = threading.Lock()
background_refill_lock = threading.Lock()
background_refill_cancel_event = threading.Event()
background_refill_thread: threading.Thread | None = None
# Expiration and the credentials in effect at login. External changes by ml
# invalidate existing sessions just as changes made through the Web UI do.
active_sessions: dict[str, tuple[float, str, str]] = {}
# 只记失败。限速窗口内直接拒绝，不再执行高成本口令校验。
MAX_LOGIN_FAILURES = 10
MAX_LOGIN_FAILURES_GLOBAL = 30
LOGIN_WINDOW_SECONDS = 60.0
# 同时在跑的 PBKDF2 校验数量上限：超出直接 429，避免并发登录把 CPU 拉满。
LOGIN_PBKDF2_SLOTS = env_int("UI_LOGIN_PBKDF2_SLOTS", 4, 1, 64)
login_pbkdf2_slots = threading.BoundedSemaphore(LOGIN_PBKDF2_SLOTS)
# 敏感操作（改凭据 / 在线升级）额外要求重新输入当前密码。
SENSITIVE_REAUTH_ENABLED = os.environ.get("UI_SENSITIVE_REAUTH", "1").strip().lower() not in {"0", "false", "no", "off"}
login_global_failures: deque[float] = deque()
active_openvpn_process: subprocess.Popen[str] | None = None
pending_openvpn_process: subprocess.Popen[str] | None = None
active_connection_cancel_event: threading.Event | None = None
connection_epoch = 0
active_openvpn_node_id = ""
is_connecting = False
last_active_ping_time = 0.0
last_active_latency = 0
consecutive_proxy_failures = 0
last_proxy_failure_node_id = ""
# 配置文件名 -> (握手耗时毫秒, 记录时间)。仅用于展示「建链耗时」，不参与选型。
handshake_stats: dict[str, tuple[int, float]] = {}
handshake_stats_lock = threading.Lock()

last_collector_heartbeat = 0.0
last_checker_heartbeat = 0.0
last_pinger_heartbeat = 0.0
server_start_time = time.time()
ip_enrichment_wakeup = threading.Event()
verified_node_wakeup = threading.Event()
connecting_node_id = ""

IP_ENRICHMENT_FIELDS = (
    "owner",
    "asn",
    "as_name",
    "location",
    "ip_type",
    "quality",
    "is_proxy",
    "is_hosting",
    "is_mobile",
    "ip_type_reason",
    "ip_type_confidence",
    "ip_type_sources",
    "geo_country_short",
)

class ConnectionCancelled(RuntimeError):
    pass

class NodeNotReady(RuntimeError):
    pass

class SourceDeadlineExceeded(TimeoutError):
    pass

def purge_expired_sessions(now: float | None = None) -> int:
    current_time = time.time() if now is None else now
    with lock:
        expired_tokens = [
            token for token, session in active_sessions.items()
            if session[0] <= current_time
        ]
        for token in expired_tokens:
            active_sessions.pop(token, None)
    if expired_tokens:
        save_sessions()
    return len(expired_tokens)

UI_SESSIONS_NAME = "ui_sessions.json"

def ui_sessions_path() -> Path:
    return DATA_DIR / UI_SESSIONS_NAME

def session_key(token: str) -> str:
    """会话在内存与落盘文件里一律用 token 的 SHA-256 作键。

    浏览器持有原 token，服务端只保存摘要：ui_sessions.json 泄露也无法直接复用会话。
    """
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()

def save_sessions() -> None:
    """把会话落盘，重启（升级/改端口/建服务）后管理员不会被踢下线。"""
    try:
        with lock:
            # active_sessions 的键本身就是 token 摘要，直接落盘即可
            payload = {key: [exp, user, pwd] for key, (exp, user, pwd) in active_sessions.items()}
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        target = ui_sessions_path()
        fd, name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        tmp = Path(name)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(payload, handle, ensure_ascii=False)
            tmp.replace(target)
            try:
                target.chmod(0o600)
            except OSError:
                pass
        finally:
            tmp.unlink(missing_ok=True)
    except (OSError, ValueError) as exc:
        log_to_json("WARNING", "Web", f"无法保存登录会话：{exc}")

def load_sessions() -> int:
    """启动时恢复会话；过期的、或与当前账号密码不匹配的一律丢弃。"""
    try:
        raw = json.loads(ui_sessions_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    if not isinstance(raw, dict):
        return 0
    ui_cfg = load_ui_config()
    current_user = str(ui_cfg.get("username") or "")
    current_hash = ui_cfg.get("password_hash")
    now = time.time()
    restored: dict[str, tuple[float, str, str]] = {}
    for token, item in raw.items():
        # 老版本把明文 token 直接落盘：长度/字符集不像 SHA-256 摘要的一律丢弃，
        # 升级后所有旧会话失效一次，重新登录即可。
        if not isinstance(token, str) or len(token) != 64 or not re.fullmatch(r"[0-9a-f]{64}", token):
            continue
        if not isinstance(item, list) or len(item) != 3:
            continue
        exp, user, pwd = item
        try:
            exp_value = float(exp)
        except (TypeError, ValueError):
            continue
        if exp_value <= now or not current_hash:
            continue
        if str(user) != current_user or pwd != current_hash:
            continue
        restored[token] = (exp_value, str(user), pwd)
    with lock:
        active_sessions.update(restored)
    return len(restored)

def write_private_text(path: Path, text: str) -> None:
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def ensure_dirs() -> None:
    DATA_DIR.mkdir(exist_ok=True, parents=True)
    CONFIG_DIR.mkdir(exist_ok=True, parents=True)
    if not AUTH_FILE.exists():
        write_private_text(AUTH_FILE, f"{OPENVPN_AUTH_USER}\n{OPENVPN_AUTH_PASS}\n")
    else:
        AUTH_FILE.chmod(0o600)

def upstream_proxy_auth_file() -> str | None:
    username, password = vpn_utils.get_upstream_proxy_auth()
    if username is None:
        return None
    try:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        write_private_text(UPSTREAM_PROXY_AUTH_FILE, f"{username}\n{password or ''}\n")
        return str(UPSTREAM_PROXY_AUTH_FILE)
    except Exception as exc:
        print(f"[上游代理认证] 写入认证文件失败: {exc}", flush=True)
        return None

def notify_node_changes() -> None:
    global node_revision
    with node_changes:
        node_revision += 1
        node_changes.notify_all()


def write_json(path: Path, data: Any) -> None:
    with lock:
        write_private_text(path, json.dumps(data, ensure_ascii=False, indent=2))
        if path in (NODES_FILE, STATE_FILE, DATA_DIR / "ui_auth.json"):
            notify_node_changes()


def read_json(path: Path, default: Any) -> Any:
    with lock:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return default

import hashlib

def generate_random_password() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        pwd = "".join(secrets.choice(chars) for _ in range(12))
        # Ensure it contains at least one lowercase, one uppercase, and one digit
        has_lower = any(c.islower() for c in pwd)
        has_upper = any(c.isupper() for c in pwd)
        has_digit = any(c.isdigit() for c in pwd)
        if has_lower and has_upper and has_digit:
            return pwd

def generate_random_username() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        uname = "".join(secrets.choice(chars) for _ in range(12))
        # Ensure it starts with a letter and contains at least one lowercase, one uppercase, and one digit
        if uname[0].isalpha():
            has_lower = any(c.islower() for c in uname)
            has_upper = any(c.isupper() for c in uname)
            has_digit = any(c.isdigit() for c in uname)
            if has_lower and has_upper and has_digit:
                return uname

def normalize_discovery_countries(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    normalized: list[str] = []
    seen: set[str] = set()
    for item in value:
        code = str(item or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code) or code in seen:
            continue
        normalized.append(code)
        seen.add(code)
        if len(normalized) >= 250:
            break
    return normalized

def load_ui_config() -> dict[str, Any]:
    with lock:
        auth_file = DATA_DIR / "ui_auth.json"
        config = {
            "username": "",
            "secret_path": "",
            "password_hash": "",
            "host": UI_HOST,
            "port": UI_PORT,
            "proxy_port": LOCAL_PROXY_PORT,
            "proxy_channel_count": 1,
            "disabled_channel_indexes": [],
            "routing_mode": "auto",
            "force_country": "",
            "routing_ip_type": "all",
            "connection_enabled": True,
            "fixed_node_id": "",
            "favorite_node_ids": [],
            "fav_fail_fallback": False,
            "discovery_countries": [],
            "channel_profiles": {},
            "channel_proxy_auth": {},
        }
        updated = False
        if auth_file.exists():
            try:
                auth_file.chmod(0o600)
            except OSError:
                pass
            try:
                data = json.loads(auth_file.read_text(encoding="utf-8"))
                for key, val in data.items():
                    config[key] = val
                for key in ["host", "port", "proxy_port", "proxy_channel_count", "disabled_channel_indexes", "routing_mode", "force_country", "routing_ip_type", "connection_enabled", "fixed_node_id", "favorite_node_ids", "fav_fail_fallback", "discovery_countries", "channel_profiles"]:
                    if key not in data:
                        updated = True
            except (OSError, ValueError, AttributeError) as exc:
                raise ValueError(f"无法读取管理配置 {auth_file}") from exc

        if not config.get("secret_path"):
            config["secret_path"] = secrets.token_hex(12)
            updated = True
        if not config.get("username"):
            config["username"] = generate_random_username()
            updated = True
            
        initial_password = None
        if config.get("password") and not config.get("password_hash"):
            auth_store.set_password(config, str(config["password"]))
            updated = True
        elif not config.get("password_hash"):
            initial_password = generate_random_password()
            auth_store.set_password(config, initial_password)
            updated = True
        if "password" in config:
            config.pop("password")
            updated = True

        normalized_port = bounded_int(config.get("port"), UI_PORT, 1, 65535)
        if normalized_port != config.get("port"):
            config["port"] = normalized_port
            updated = True

        normalized_proxy_port = bounded_int(config.get("proxy_port"), LOCAL_PROXY_PORT, 1024, 65535)
        if normalized_proxy_port == normalized_port:
            fallback_proxy_port = LOCAL_PROXY_PORT if LOCAL_PROXY_PORT != normalized_port else 7928
            if fallback_proxy_port == normalized_port:
                fallback_proxy_port = 7929
            normalized_proxy_port = fallback_proxy_port
        if normalized_proxy_port != config.get("proxy_port"):
            config["proxy_port"] = normalized_proxy_port
            updated = True

        normalized_channel_count = normalize_channel_count(config.get("proxy_channel_count"))
        if normalized_channel_count != config.get("proxy_channel_count"):
            config["proxy_channel_count"] = normalized_channel_count
            updated = True

        normalized_disabled_channels = normalize_channel_index_list(
            config.get("disabled_channel_indexes"), normalized_channel_count
        )
        if normalized_disabled_channels != config.get("disabled_channel_indexes"):
            config["disabled_channel_indexes"] = normalized_disabled_channels
            updated = True

        normalized_discovery_countries = normalize_discovery_countries(config.get("discovery_countries"))
        if normalized_discovery_countries != config.get("discovery_countries"):
            config["discovery_countries"] = normalized_discovery_countries
            updated = True

        normalized_profiles = normalize_channel_profiles(
            config.get("channel_profiles"), normalized_channel_count
        )
        if normalized_profiles != config.get("channel_profiles"):
            config["channel_profiles"] = normalized_profiles
            updated = True

        config.pop("external_ports", None)
        # 旧版本的全局公网总开关已下放到通道级，此处丢弃，不再迁移。
        config.pop("proxy_external_enabled", None)

        # 清理旧版本通道鉴权条目里残留的口令明文字段（口令只保留 PBKDF2 哈希）。
        auth_table = config.get("channel_proxy_auth")
        if isinstance(auth_table, dict):
            for _entry in auth_table.values():
                if isinstance(_entry, dict) and "password" in _entry:
                    _entry.pop("password", None)
                    updated = True

        if not auth_file.exists() or updated:
            try:
                DATA_DIR.mkdir(exist_ok=True, parents=True)
                if initial_password:
                    write_json(DATA_DIR / "ui_bootstrap.json", {
                        "username": config["username"], "password": initial_password,
                        "secret_path": config["secret_path"],
                    })
                write_json(auth_file, config)
            except OSError as exc:
                raise ValueError(f"无法保存管理配置 {auth_file}") from exc
                
        return config

def persist_discovery_countries(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("国家筛选范围必须是国家代码列表")
    countries = normalize_discovery_countries(value)
    ui_cfg = load_ui_config()
    ui_cfg["discovery_countries"] = countries
    auth_file = DATA_DIR / "ui_auth.json"
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        write_json(auth_file, ui_cfg)
    return countries

# 初始化时优先从 ui_auth.json 加载保存的代理出站端口和网页端口配置以覆盖环境变量
try:
    _init_cfg = load_ui_config()
    if "proxy_port" in _init_cfg:
        LOCAL_PROXY_PORT = bounded_int(_init_cfg["proxy_port"], LOCAL_PROXY_PORT, 1024, 65535)
    if "port" in _init_cfg:
        UI_PORT = bounded_int(_init_cfg["port"], UI_PORT, 1, 65535)
    if "host" in _init_cfg:
        UI_HOST = _init_cfg["host"]
except Exception:
    pass

def cleanup_old_logs(logs_dir: Path) -> None:
    global _last_cleanup_time
    now = time.time()
    with lock:
        if now - _last_cleanup_time < 3600:
            return
        _last_cleanup_time = now
    try:
        three_days_sec = 3 * 24 * 60 * 60
        for path in logs_dir.glob("*.json"):
            match = re.match(r"^(\d{4}-\d{2}-\d{2})\.json$", path.name)
            if match:
                date_str = match.group(1)
                try:
                    file_time = time.mktime(time.strptime(date_str, "%Y-%m-%d"))
                    today_str = time.strftime("%Y-%m-%d", time.localtime())
                    today_time = time.mktime(time.strptime(today_str, "%Y-%m-%d"))
                    if today_time - file_time >= three_days_sec:
                        with lock:
                            path.unlink()
                        print(f"[清理] 已删除3天前的旧日志文件: {path.name}", flush=True)
                except Exception:
                    if now - path.stat().st_mtime > three_days_sec:
                        with lock:
                            path.unlink()
    except Exception as e:
        print(f"[清理错误] 清理旧日志失败: {e}", flush=True)

def read_recent_log_entries(log_file: Path, limit: int = WEB_LOG_MAX_ENTRIES) -> list[dict[str, Any]]:
    if limit <= 0 or not log_file.exists():
        return []
    entries: deque[dict[str, Any]] = deque(maxlen=limit)
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except (TypeError, ValueError):
                continue
            if isinstance(entry, dict):
                entries.append(entry)
    return list(entries)

def log_to_json(level: str, module: str, message: str) -> None:
    try:
        logs_dir = DATA_DIR / "logs"
        logs_dir.mkdir(exist_ok=True, parents=True)
        date_str = time.strftime("%Y-%m-%d", time.localtime())
        log_file = logs_dir / f"{date_str}.json"
        entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "level": level,
            "module": module,
            "message": message
        }
        with lock:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        cleanup_old_logs(logs_dir)
    except Exception as e:
        print(f"[Log Error] Failed to write JSON log: {e}", flush=True)

def set_state(**updates: Any) -> None:
    # Keep the read-modify-write transaction atomic across background threads.
    with lock:
        state = get_state()
        new_exit = updates.get("proxy_ip", state.get("proxy_ip"))
        exit_changed = new_exit != state.get("proxy_ip") or (updates.get("proxy_ok") and not state.get("proxy_ok"))
        if exit_changed or updates.get("proxy_ok") is False:
            state.pop("exit_ip_info", None)
        state.update(updates)
        write_json(STATE_FILE, state)
        if exit_changed and state.get("proxy_ok"):
            ip_enrichment_wakeup.set()

def read_nodes() -> list[dict[str, Any]]:
    raw = read_json(NODES_FILE, [])
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]

def get_state() -> dict[str, Any]:
    global active_openvpn_node_id, is_connecting
    state = read_json(STATE_FILE, {})
    state.pop("password", None)
    state["active_openvpn_node_id"] = active_openvpn_node_id
    state["is_connecting"] = is_connecting
    state["maintenance_running"] = maintenance_lock.locked()
    state.setdefault("api_url", API_URL)
    state.setdefault("mirror_url", MIRROR_HTTPS_URL)
    state.setdefault("last_fetch_source", "")
    state.setdefault("fetch_interval_seconds", FETCH_INTERVAL_SECONDS)
    state.setdefault("check_interval_seconds", CHECK_INTERVAL_SECONDS)
    _proxy_display = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
    state["local_proxy"] = f"http://{_proxy_display}:{LOCAL_PROXY_PORT}"
    state.setdefault("last_fetch_status", "not_started")
    state.setdefault("last_check_message", "")
    state["pending_node_id"] = connecting_node_id
    state.setdefault("tunnel_ready", False)
    state.setdefault("proxy_ready", bool(state.get("proxy_ok", False)))
    state.setdefault("blacklisted_nodes", 0)
    state["app_version"] = APP_VERSION
    state["app_version_label"] = APP_VERSION_LABEL
    state["deployment_mode"] = DEPLOYMENT_MODE
    state["deployment_mode_label"] = DEPLOYMENT_MODE_LABEL
    state["update_command"] = UPDATE_COMMAND
    
    # Pre-populate settings inputs in UI
    ui_cfg = load_ui_config()
    state["username"] = ui_cfg.get("username", "admin")
    state["port"] = ui_cfg.get("port", 8787)
    state["secret_path"] = ui_cfg["secret_path"]
    state["password_set"] = bool(ui_cfg.get("password_hash"))
    state["proxy_port"] = ui_cfg.get("proxy_port", 7928)
    state["routing_mode"] = ui_cfg.get("routing_mode", "auto")
    state["force_country"] = ui_cfg.get("force_country", "")
    state["routing_ip_type"] = ui_cfg.get("routing_ip_type", "all")
    state["connection_enabled"] = ui_cfg.get("connection_enabled", True)
    state["fixed_node_id"] = ui_cfg.get("fixed_node_id", "")
    state["favorite_node_ids"] = ui_cfg.get("favorite_node_ids", [])
    state["discovery_countries"] = normalize_discovery_countries(ui_cfg.get("discovery_countries"))
    state["fav_fail_fallback"] = False
    state["proxy_channel_count"] = normalize_channel_count(ui_cfg.get("proxy_channel_count"))
    state["disabled_channel_indexes"] = normalize_channel_index_list(
        ui_cfg.get("disabled_channel_indexes"), state["proxy_channel_count"]
    )
    state["channel_profiles"] = normalize_channel_profiles(
        ui_cfg.get("channel_profiles"), state["proxy_channel_count"]
    )
    state["proxy_channels"] = build_proxy_channels_state(
        state, state["proxy_channel_count"], state["disabled_channel_indexes"]
    )
    state["blacklist"] = load_blacklist()

    return state

def safe_name(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip())
    return value.strip("._") or "node"

def clear_active_connection_state(message: str) -> None:
    stop_active_openvpn()
    with lock:
        nodes = read_nodes()
        for item in nodes:
            item["active"] = False
        write_json(NODES_FILE, nodes)
    set_state(
        active_openvpn_node_id="",
        is_connecting=False,
        pending_node_id="",
        active_node_latency="无活动连接",
        proxy_ok=False,
        tunnel_ready=False,
        proxy_ready=False,
        proxy_ip="-",
        proxy_latency_ms=0,
        proxy_error=message,
        last_check_message=message,
    )

def parse_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0

def proxy_basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Proxy-Authorization: Basic {token}\r\n"

def recv_exact_from_socket(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("Unexpected EOF while reading proxy response")
        data += chunk
    return data

def read_http_response_head(sock: socket.socket, limit: int = 65536) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > limit:
            raise RuntimeError("Proxy response header too large")
    if b"\r\n\r\n" not in data:
        raise RuntimeError("Incomplete HTTP proxy response header")
    return data

def socks5_address_bytes(host: str) -> tuple[int, bytes]:
    try:
        return 1, socket.inet_aton(host)
    except OSError:
        pass
    try:
        return 4, socket.inet_pton(socket.AF_INET6, host)
    except OSError:
        pass
    host_bytes = host.encode("idna")
    if len(host_bytes) > 255:
        raise RuntimeError("SOCKS5 target host name is too long")
    return 3, bytes([len(host_bytes)]) + host_bytes

def read_socks5_connect_reply(sock: socket.socket) -> None:
    header = recv_exact_from_socket(sock, 4)
    if header[0] != 5:
        raise RuntimeError("Invalid SOCKS5 reply version")
    atyp = header[3]
    if atyp == 1:
        recv_exact_from_socket(sock, 4)
    elif atyp == 3:
        domain_len = recv_exact_from_socket(sock, 1)[0]
        recv_exact_from_socket(sock, domain_len)
    elif atyp == 4:
        recv_exact_from_socket(sock, 16)
    else:
        raise RuntimeError(f"Invalid SOCKS5 reply address type: {atyp}")
    recv_exact_from_socket(sock, 2)
    if header[1] != 0:
        raise RuntimeError(f"SOCKS5 connection request rejected, code={header[1]}")

def format_host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"

def fetch_api_text_via_proxy(
    url: str,
    ptype: str,
    phost: str,
    pport: int,
    use_ssl_verify: bool = True,
    timeout_seconds: int | None = None,
) -> str:
    import socket
    import ssl
    import urllib.parse

    parsed = urllib.parse.urlsplit(url)
    domain = parsed.hostname or "www.vpngate.net"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_https = parsed.scheme == "https"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    is_ipv6 = ":" in phost
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    s = None
    try:
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(timeout_seconds or API_FETCH_TIMEOUT_SECONDS)
        s.connect((phost, pport))
        proxy_user, proxy_pass = vpn_utils.get_upstream_proxy_auth()
        if ptype == "socks":
            # SOCKS5 Handshake
            if proxy_user is not None:
                s.sendall(b"\x05\x02\x00\x02")
            else:
                s.sendall(b"\x05\x01\x00")
            resp = recv_exact_from_socket(s, 2)
            if len(resp) < 2 or resp[0] != 5:
                raise RuntimeError("SOCKS5 authentication failed or unsupported")
            if resp[1] == 2:
                if proxy_user is None:
                    raise RuntimeError("SOCKS5 proxy requires username/password authentication")
                user_bytes = proxy_user.encode("utf-8")
                pass_bytes = (proxy_pass or "").encode("utf-8")
                if len(user_bytes) > 255 or len(pass_bytes) > 255:
                    raise RuntimeError("SOCKS5 proxy credentials are too long")
                s.sendall(b"\x01" + bytes([len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes)
                auth_resp = recv_exact_from_socket(s, 2)
                if len(auth_resp) < 2 or auth_resp[1] != 0:
                    raise RuntimeError("SOCKS5 username/password authentication failed")
            elif resp[1] != 0:
                raise RuntimeError("SOCKS5 authentication method unsupported")
            # SOCKS5 Connect
            atyp, addr_bytes = socks5_address_bytes(domain)
            req = b"\x05\x01\x00" + bytes([atyp]) + addr_bytes + port.to_bytes(2, 'big')
            s.sendall(req)
            read_socks5_connect_reply(s)
            # If HTTPS, wrap socket with SSL
            if is_https:
                ctx = ssl.create_default_context() if use_ssl_verify else ssl._create_unverified_context()
                s = ctx.wrap_socket(s, server_hostname=domain)
        else: # http proxy
            if is_https:
                # HTTP CONNECT tunnel
                authority = format_host_port(domain, port)
                auth_header = proxy_basic_auth_header(proxy_user, proxy_pass or "") if proxy_user is not None else ""
                req_str = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0 vpngate-openvpn-manager/2.0\r\n{auth_header}Proxy-Connection: Keep-Alive\r\n\r\n"
                s.sendall(req_str.encode('ascii'))
                resp = read_http_response_head(s)
                status_line = resp.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
                status_parts = status_line.split()
                status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
                if status_code != 200:
                    raise RuntimeError(f"HTTP CONNECT tunnel failed: {status_line}")
                # Wrap socket with SSL
                ctx = ssl.create_default_context() if use_ssl_verify else ssl._create_unverified_context()
                s = ctx.wrap_socket(s, server_hostname=domain)
            else:
                # Direct HTTP request through proxy: request URI must be absolute
                pass

        # Send HTTP GET request
        if ptype == "http" and not is_https:
            request_uri = url
        else:
            request_uri = path
            
        req_headers = (
            f"GET {request_uri} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: Mozilla/5.0 vpngate-openvpn-manager/2.0\r\n"
            f"Accept: text/plain,*/*\r\n"
            f"{proxy_basic_auth_header(proxy_user, proxy_pass or '') if ptype == 'http' and not is_https and proxy_user is not None else ''}"
            f"Connection: close\r\n\r\n"
        )
        s.sendall(req_headers.encode('utf-8'))

        # Read response
        response_data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response_data += chunk
            if len(response_data) > snapshot_utils.MAX_SNAPSHOT_BYTES + 65536:
                raise RuntimeError("API response exceeds the maximum allowed size")
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

    # Parse HTTP response
    header_end = response_data.find(b"\r\n\r\n")
    if header_end == -1:
        raise RuntimeError("Invalid HTTP response format")
    
    headers_part = response_data[:header_end].decode('utf-8', errors='replace')
    body_part = response_data[header_end+4:]

    # Check for HTTP status code
    lines = headers_part.splitlines()
    if not lines:
        raise RuntimeError("Empty response headers")
    status_line = lines[0]
    status_parts = status_line.split()
    if len(status_parts) >= 2:
        try:
            status_code = int(status_parts[1])
            if status_code != 200:
                raise RuntimeError(f"HTTP Server returned status {status_code}: {status_line}")
        except ValueError:
            pass

    # Handle chunked transfer encoding
    is_chunked = False
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "transfer-encoding" and "chunked" in v.lower():
                is_chunked = True
                break

    if is_chunked:
        decoded = b""
        idx = 0
        while idx < len(body_part):
            c_end = body_part.find(b"\r\n", idx)
            if c_end == -1:
                break
            chunk_size_str = body_part[idx:c_end].split(b";")[0].strip()
            try:
                chunk_size = int(chunk_size_str, 16)
            except ValueError:
                break
            if chunk_size == 0:
                break
            idx = c_end + 2
            decoded += body_part[idx : idx + chunk_size]
            idx += chunk_size + 2
        body_part = decoded

    return body_part.decode('utf-8', errors='replace')

def fetch_api_text(url: str | None = None, use_ssl_verify: bool = True) -> str:
    if url is None:
        url = API_URL
    
    ptype, phost, pport = vpn_utils.get_upstream_proxy()
    if ptype and phost and pport:
        try:
            print(f"[fetch_api_text] 监测到上游代理 ({ptype}://{phost}:{pport})，尝试通过代理获取 API...", flush=True)
            return fetch_api_text_via_proxy(url, ptype, phost, pport, use_ssl_verify)
        except Exception as e:
            print(f"[fetch_api_text] 通过代理获取 API 失败: {e}，尝试使用直连/默认系统代理...", flush=True)
            log_to_json("WARNING", "Main", f"使用代理 {ptype}://{phost}:{pport} 获取 API 失败: {e}")

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"Mozilla/5.0 AimiliVPN/{APP_VERSION}",
            "Accept": "text/plain,*/*",
        },
    )
    def read_limited(response: Any) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > snapshot_utils.MAX_SNAPSHOT_BYTES:
                raise RuntimeError("API response exceeds the maximum allowed size")
            chunks.append(chunk)
        return b"".join(chunks)

    if url.startswith("https://") and not use_ssl_verify:
        import ssl
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(request, timeout=API_FETCH_TIMEOUT_SECONDS, context=ctx) as response:
            return read_limited(response).decode("utf-8", errors="replace")
    else:
        with urllib.request.urlopen(request, timeout=API_FETCH_TIMEOUT_SECONDS) as response:
            return read_limited(response).decode("utf-8", errors="replace")

def fetch_api_text_with_deadline(
    url: str,
    use_ssl_verify: bool = True,
    deadline_seconds: int | None = None,
) -> str:
    deadline = deadline_seconds or API_SOURCE_DEADLINE_SECONDS
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def worker() -> None:
        try:
            result_queue.put((True, fetch_api_text(url, use_ssl_verify)))
        except BaseException as exc:
            result_queue.put((False, exc))

    threading.Thread(target=worker, daemon=True).start()
    try:
        ok, value = result_queue.get(timeout=deadline)
    except queue.Empty as exc:
        raise SourceDeadlineExceeded(f"节点源超过 {deadline} 秒总时限") from exc
    if ok:
        return str(value)
    raise value

def parse_release_version(value: Any) -> tuple[int, int, int]:
    match = re.search(r"(?i)(?:^|[^a-z0-9])v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(value or "").strip())
    if not match:
        raise ValueError("GitHub Release 版本号格式无效")
    return tuple(int(part or 0) for part in match.groups())

def parse_vpngate_rows(text: str) -> list[dict[str, str]]:
    return snapshot_utils.parse_and_validate_snapshot(text, max_rows=MAX_SCAN_ROWS)

def decode_config(encoded: str) -> str:
    return snapshot_utils.decode_config(encoded)

def load_blacklist() -> dict[str, dict[str, Any]]:
    now = time.time()
    raw = read_json(BLACKLIST_FILE, {})
    if not isinstance(raw, dict):
        return {}
    cleaned: dict[str, dict[str, Any]] = {}
    changed = False
    for key, entry in raw.items():
        if not isinstance(entry, dict):
            changed = True
            continue
        until = float(entry.get("until", 0) or 0)
        # until == 0 表示手动永久拉黑，不过期；其余按到期时间剔除。
        if until == 0 or until > now:
            cleaned[str(key)] = entry
        else:
            changed = True
    if changed:
        write_json(BLACKLIST_FILE, cleaned)
    return cleaned

def mark_blacklisted(node: dict[str, Any], message: str, manual: bool = False) -> None:
    node_id = str(node.get("id") or "").strip()
    if not node_id:
        return
    blacklist = load_blacklist()
    now = time.time()
    blacklist[node_id] = {
        "id": node_id,
        "ip": node.get("ip") or node.get("remote_host") or "",
        "country": node.get("country", ""),
        "reason": message,
        "manual": bool(manual),
        "marked_at": now,
        # 手动拉黑永久有效（until=0）；自动失败拉黑按退避时长过期。
        "until": 0 if manual else now + INVALID_BACKOFF_SECONDS,
    }
    write_json(BLACKLIST_FILE, blacklist)

def unblacklist_node(node_id: str) -> None:
    node_id = str(node_id or "").strip()
    if not node_id:
        return
    blacklist = load_blacklist()
    if node_id in blacklist:
        del blacklist[node_id]
        write_json(BLACKLIST_FILE, blacklist)

def clear_blacklist() -> None:
    write_json(BLACKLIST_FILE, {})

def blacklist_entries() -> list[dict[str, Any]]:
    now = time.time()
    entries: list[dict[str, Any]] = []
    for entry in load_blacklist().values():
        until = float(entry.get("until", 0) or 0)
        entries.append({
            "id": entry.get("id", ""),
            "ip": entry.get("ip", ""),
            "country": entry.get("country", ""),
            "reason": entry.get("reason", ""),
            "manual": bool(entry.get("manual", False)),
            "marked_at": entry.get("marked_at", 0),
            "until": until,
            "expired": until != 0 and until <= now,
        })
    entries.sort(key=lambda item: item.get("marked_at", 0), reverse=True)
    return entries

def row_to_node(row: dict[str, str], config_text: str) -> dict[str, Any]:
    ip = row.get("IP", "")
    country_short = row.get("CountryShort", "")
    remote_host, remote_port, proto = vpn_utils.parse_remote(config_text, ip)
    node_id = safe_name("_".join([country_short or "XX", ip or remote_host, str(remote_port), proto]))
    config_path = CONFIG_DIR / f"{node_id}.ovpn"
    
    country_long = row.get("CountryLong", "")
    country_zh = vpn_utils.country_to_zh(country_long, country_short)
    return {
        "id": node_id,
        "country": country_zh,
        "country_short": country_short,
        "host_name": row.get("HostName", ""),
        "ip": ip,
        "score": parse_int(row.get("Score")),
        "ping": parse_int(row.get("Ping")),
        "speed": parse_int(row.get("Speed")),
        "sessions": parse_int(row.get("NumVpnSessions")),
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": str(config_path),
        "config_text": config_text,
        "proto": proto,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "fetched_at": time.time(),
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
    }

def api_network_sources() -> list[tuple[str, str]]:
    configured = [
        ("official_https", API_HTTPS_URL),
        ("github_pages_https", MIRROR_HTTPS_URL),
        ("official_http", API_HTTP_URL),
        ("github_pages_http_redirect_https", MIRROR_HTTP_URL),
    ]
    sources: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, url in configured:
        normalized = str(url or "").strip()
        if not normalized or normalized in seen:
            continue
        if not normalized.startswith(("https://", "http://")):
            print(f"[配置警告] 忽略不支持的节点源 URL: {normalized}", flush=True)
            continue
        seen.add(normalized)
        sources.append((label, normalized))
    return sources

def read_snapshot_file(path: Path) -> str:
    size = path.stat().st_size
    if size <= 0 or size > snapshot_utils.MAX_SNAPSHOT_BYTES:
        raise ValueError(f"本地快照大小无效: {size}")
    return path.read_bytes().decode("utf-8", errors="strict")

def cache_api_snapshot(text: str, source: str) -> None:
    validated_rows = snapshot_utils.parse_and_validate_snapshot(text, max_rows=MAX_SCAN_ROWS)
    encoded = text.encode("utf-8")
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        tmp = API_CACHE_FILE.with_suffix(API_CACHE_FILE.suffix + ".tmp")
        tmp.write_bytes(encoded)
        tmp.replace(API_CACHE_FILE)
        write_json(
            API_CACHE_META_FILE,
            {
                "source": source,
                "cached_at": time.time(),
                "row_count": len(validated_rows),
                "byte_count": len(encoded),
                "sha256": hashlib.sha256(encoded).hexdigest(),
            },
        )

def read_mirror_freshness(csv_text: str) -> tuple[float, str]:
    if not MIRROR_META_URL.startswith("https://"):
        raise ValueError("镜像元数据需要 HTTPS 地址")
    raw = fetch_api_text_with_deadline(MIRROR_META_URL, True, deadline_seconds=5)
    meta = json.loads(raw)
    encoded = csv_text.encode("utf-8")
    if meta.get("sha256") != hashlib.sha256(encoded).hexdigest() or meta.get("byte_count") != len(encoded):
        raise ValueError("GitHub Pages 快照与元数据不一致")
    generated_at = float(meta["generated_at"])
    if not 0 < generated_at <= time.time() + 300:
        raise ValueError("GitHub Pages 快照生成时间无效")
    age_seconds = max(0, int(time.time() - generated_at))
    if age_seconds < 3600:
        age = f"{max(1, age_seconds // 60)} 分钟"
    else:
        age = f"{age_seconds / 3600:.1f} 小时"
    freshness = "，超过 30 分钟更新目标" if age_seconds > 1800 else ""
    return generated_at, f"镜像生成于 {age}前{freshness}"

def guard_mirror_rollback(csv_text: str, generated_at: float) -> str:
    """拒绝比上次已接受快照更旧的镜像，返回给日志用的说明。

    只记录“已接受的镜像快照”，不会被官方源或通道兜底的成功结果清空，
    因此官方源长期可用后再回落到镜像时，判断基准仍然有效。
    抛出的异常由 fetch_candidates 按源失败处理：继续尝试下一个源，不落到缓存。
    """
    encoded = csv_text.encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    state = get_state()
    try:
        accepted_at = float(state.get("mirror_accepted_generated_at") or 0)
    except (TypeError, ValueError):
        accepted_at = 0.0
    accepted_sha = str(state.get("mirror_accepted_sha256") or "")
    if accepted_at > 0:
        if generated_at + MIRROR_ROLLBACK_TOLERANCE_SECONDS < accepted_at:
            raise ValueError(
                f"镜像快照回滚：本次生成于 {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(generated_at))}，"
                f"已接受过 {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(accepted_at))}"
            )
        if generated_at == accepted_at and accepted_sha and accepted_sha != digest:
            raise ValueError("镜像快照冲突：同一生成时间出现不同内容")
    set_state(
        mirror_accepted_generated_at=generated_at,
        mirror_accepted_sha256=digest,
        mirror_accepted_at=time.time(),
    )
    if accepted_at <= 0:
        return ""
    delta = int(generated_at - accepted_at)
    if delta <= 0:
        return f"，镜像快照在容忍窗口内回退 {-delta} 秒"
    return f"，镜像快照前进 {delta} 秒"


def rows_to_candidates(
    rows: list[dict[str, str]],
    blacklist: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_ips: set[str] = set()
    for row in rows[:MAX_SCAN_ROWS]:
        ip = row.get("IP", "")
        if not ip or ip in seen_ips:
            continue
        try:
            config_text = snapshot_utils.validate_openvpn_config(
                decode_config(row.get("OpenVPN_ConfigData_Base64", ""))
            )
            node = row_to_node(row, config_text)
        except Exception as row_exc:
            print(f"[fetch_candidates] 跳过损坏或不安全的节点配置记录: {row_exc}", flush=True)
            log_to_json("WARNING", "Main", f"跳过损坏或不安全的节点配置记录: {row_exc}")
            continue
        entry = blacklist.get(node["id"])
        if entry:
            until = float(entry.get("until", 0) or 0)
            if until == 0 or until > time.time():
                continue
        candidates.append(node)
        seen_ips.add(ip)
    return candidates

def filter_candidates_by_discovery_countries(
    candidates: list[dict[str, Any]],
    country_codes: Any,
) -> list[dict[str, Any]]:
    selected = set(normalize_discovery_countries(country_codes))
    if not selected:
        return candidates
    return [
        candidate
        for candidate in candidates
        if str(candidate.get("country_short") or "").strip().upper() in selected
    ]

def candidate_union_key(node: dict[str, Any]) -> str:
    """并集去重键：按出口 IP，与 rows_to_candidates 里的 seen_ips 口径一致。"""
    return str(node.get("ip") or "").strip()

def merge_candidate_union(
    base: list[dict[str, Any]],
    extra: list[dict[str, Any]],
    limit: int = MAX_SCAN_ROWS,
) -> tuple[list[dict[str, Any]], int]:
    """把第二个视角的候选按 IP 并入主列表，返回 (合并结果, 新增数量)。

    主列表顺序优先，重复 IP 一律保留主列表那份，避免同一出口被两份配置覆盖。
    """
    seen = {candidate_union_key(node) for node in base if candidate_union_key(node)}
    merged = list(base[:limit])
    added = 0
    for node in extra:
        if len(merged) >= limit:
            break
        ip = candidate_union_key(node)
        if not ip or ip in seen:
            continue
        seen.add(ip)
        merged.append(node)
        added += 1
    return merged, added

def supplement_candidate_sources(
    base: list[dict[str, Any]],
    attempted: set[str],
    blacklist: dict[str, dict[str, Any]],
    official_failed: bool = False,
) -> tuple[list[dict[str, Any]], str]:
    """用本次还没试过的节点源补充候选，返回 (合并结果, 说明文字)。

    只补充尚未尝试过的源：主循环已经失败的源不再重试，避免在受限网络上重复付出超时。
    任何一个补充源失败都只记日志，绝不影响已经拿到的列表。
    """
    merged = list(base)
    notes: list[str] = []
    for label, url in api_network_sources():
        if label in attempted:
            continue
        try:
            text = fetch_api_text_with_deadline(url, True, UNION_SUPPLEMENT_DEADLINE_SECONDS)
            candidates = rows_to_candidates(parse_vpngate_rows(text), blacklist)
            if not candidates:
                continue
            merged, added = merge_candidate_union(merged, candidates)
            if added > 0:
                notes.append(f"{label} +{added}")
                log_to_json("INFO", "Main", f"并集补充 {label}：新增 {added} 个候选节点")
        except Exception as exc:
            print(f"[fetch_candidates] 并集补充源 {label} 失败: {exc}", flush=True)
            log_to_json("WARNING", "Main", f"并集补充源 {label} 失败: {exc}")
    if CHANNEL_SOURCE_ENABLED and official_failed:
        merged, channel_added = supplement_official_via_channel(merged, blacklist)
        if channel_added > 0:
            notes.append(f"channel_official +{channel_added}")
    if POOL_ENABLED:
        pool_candidates, pool_total = fetch_pool_candidates(blacklist)
        if pool_total > 0:
            merged, pool_added = merge_candidate_union(merged, pool_candidates)
            if pool_added > 0:
                notes.append(f"pool +{pool_added}")
    return merged, "、".join(notes)


def pool_base_urls() -> list[str]:
    """返回按优先级排列的池源 base，去重且跳过空值。"""
    urls: list[str] = []
    for candidate in [POOL_BASE_URL, *POOL_FALLBACK_BASE_URLS]:
        if candidate and candidate not in urls:
            urls.append(candidate)
    return urls


def _pool_config_url(entry: dict[str, Any], base: str) -> str:
    cfg = entry.get("config") or {}
    path = str(cfg.get("path") or "")
    if not path:
        return ""
    if path.startswith("pool/"):
        path = path[len("pool/"):]
    return f"{base}/{path}"


def _build_pool_node(
    entry: dict[str, Any], blacklist: dict[str, dict[str, Any]], base: str
) -> dict[str, Any] | None:
    cfg_url = _pool_config_url(entry, base)
    if not cfg_url:
        return None
    text = fetch_api_text_with_deadline(cfg_url, True, POOL_CONFIG_DEADLINE_SECONDS)
    doc = json.loads(text)
    config_text = snapshot_utils.validate_openvpn_config(
        snapshot_utils.decode_config(str(doc.get("openvpn_config_base64") or ""))
    )
    row = {
        "HostName": str(entry.get("hostname") or ""),
        "IP": str(entry.get("ip") or ""),
        "CountryLong": str(entry.get("country_name") or ""),
        "CountryShort": str(entry.get("country_code") or ""),
        "Score": str(entry.get("score") or 0),
        "Ping": str(entry.get("ping_ms") or 0),
        "Speed": str(entry.get("speed_bps") or 0),
        "NumVpnSessions": str(entry.get("num_vpn_sessions") or 0),
    }
    node = row_to_node(row, config_text)
    entry_bl = blacklist.get(node["id"])
    if entry_bl:
        until = float(entry_bl.get("until", 0) or 0)
        if until == 0 or until > time.time():
            return None
    return node


def fetch_pool_candidates(blacklist: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """从 GX 镜像累积池补充候选；原有取源链路保持不变。

    池是历史观测的滚动累积：present_in_latest_source=False 的历史节点不进候选；
    探针状态不在 POOL_ACCEPT_STATUSES（默认仅 verified）内的节点同样丢弃。
    配置按池内 config 引用下载并走现有校验。任何异常只记日志，返回空列表。
    """
    try:
        servers: Any = None
        used_base = ""
        for base in pool_base_urls():
            try:
                servers_doc = json.loads(
                    fetch_api_text_with_deadline(f"{base}/servers.json", True, POOL_DEADLINE_SECONDS)
                )
            except Exception as exc:
                print(f"[pool] 池清单源失败 {base}: {exc}", flush=True)
                log_to_json("WARNING", "Main", f"累积池清单源失败 {base}: {exc}")
                continue
            candidate_servers = servers_doc.get("servers") if isinstance(servers_doc, dict) else None
            if isinstance(candidate_servers, list):
                servers = candidate_servers
                used_base = base
                break
        if not isinstance(servers, list):
            print("[pool] 累积池补充失败: 所有池清单源均不可用", flush=True)
            log_to_json("WARNING", "Main", "累积池补充失败: 所有池清单源均不可用")
            return [], 0
        live = [x for x in servers if isinstance(x, dict) and x.get("present_in_latest_source")]
        retained = [
            x for x in live
            if str((x.get("vpn_probe") or {}).get("status") or "").lower() in POOL_ACCEPT_STATUSES
        ]
        retained = retained[:POOL_MAX_NODES]
        status_count = Counter(
            str((x.get("vpn_probe") or {}).get("status") or "null") for x in live
        )
        log_to_json(
            "INFO", "Main",
            f"累积池：总数 {len(servers)}，现役 {len(live)}，纳入状态 {dict(status_count)}，"
            f"按 {sorted(POOL_ACCEPT_STATUSES)} 过滤后纳入 {len(retained)}",
        )
        candidates: list[dict[str, Any]] = []
        seen: set[str] = set()
        workers = min(NODE_PROBE_WORKERS, max(1, len(retained)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {pool.submit(_build_pool_node, x, blacklist, used_base): x for x in retained}
            for future in concurrent.futures.as_completed(future_map):
                entry = future_map[future]
                try:
                    node = future.result()
                except Exception as exc:
                    print(f"[pool] 跳过池节点 {entry.get('ip')}: {exc}", flush=True)
                    log_to_json("WARNING", "Main", f"累积池节点 {entry.get('ip')} 跳过: {exc}")
                    continue
                if not node or not node.get("ip") or node["ip"] in seen:
                    continue
                seen.add(node["ip"])
                candidates.append(node)
        return candidates, len(candidates)
    except Exception as exc:
        print(f"[pool] 累积池补充失败: {exc}", flush=True)
        log_to_json("WARNING", "Main", f"累积池补充失败: {exc}")
        return [], 0

def call_with_deadline(func: Any, deadline_seconds: int) -> Any:
    """在独立线程里执行 func，超过时限抛 TimeoutError。"""
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def worker() -> None:
        try:
            result_queue.put((True, func()))
        except BaseException as exc:
            result_queue.put((False, exc))

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        ok, value = result_queue.get(timeout=deadline_seconds)
    except queue.Empty:
        raise TimeoutError(f"操作超过 {deadline_seconds} 秒总时限")
    if ok:
        return value
    raise value


def channel_proxy_ports() -> list[int]:
    """返回本机正在监听的通道代理端口（SOCKS5），用于经节点出口取源。"""
    ports: list[int] = []
    try:
        count = normalize_channel_count(load_ui_config().get("proxy_channel_count"))
    except Exception:
        count = 1
    for index in range(max(1, min(count, MAX_PROXY_CHANNELS))):
        port = LOCAL_PROXY_PORT + index
        if port > 65535:
            continue
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                ports.append(port)
        except OSError:
            continue
    return ports


def supplement_official_via_channel(
    base: list[dict[str, Any]],
    blacklist: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """经通道节点出口再取一次官方源，返回 (合并结果, 新增数量)。

    本机地址被 VPNGate 拉黑（429）时，官方子集只有节点出口能拿到。
    通道刚起来时常见 SOCKS 拒绝（code=4 / 3004 找不到 tun 设备），这种「路由未就绪」
    会等几秒再试，最多 3 轮；其它错误直接放弃，绝不影响已拿到的结果。
    """
    try:
        deadline_at = time.time() + CHANNEL_SOURCE_DEADLINE_SECONDS
        last_err: Exception | None = None
        for attempt in range(1, 7):
            ports = channel_proxy_ports()
            if not ports:
                log_to_json("INFO", "Main", "并集补充跳过通道代理：没有在监听的通道端口")
                return base, 0
            route_not_ready = False
            for port in ports:
                remaining = int(deadline_at - time.time())
                if remaining < 15:
                    break
                try:
                    text = call_with_deadline(
                        lambda p=port, t=remaining: fetch_api_text_via_proxy(
                            API_HTTPS_URL, "socks", "127.0.0.1", p, True, t
                        ),
                        remaining,
                    )
                    candidates = rows_to_candidates(parse_vpngate_rows(text), blacklist)
                    if not candidates:
                        raise ValueError("通道代理返回的快照没有可用候选")
                    merged, added = merge_candidate_union(base, candidates)
                    if added > 0:
                        log_to_json(
                            "INFO",
                            "Main",
                            f"并集补充 通道代理端口 {port} 取官方源：新增 {added} 个候选节点",
                        )
                    return merged, added
                except Exception as exc:
                    last_err = exc
                    msg = str(exc)
                    if "code=4" in msg or "3004" in msg or "ERR_ROUTE" in msg:
                        route_not_ready = True
                    print(
                        f"[fetch_candidates] 通道代理端口 {port} 取官方源失败（第 {attempt} 轮）: {exc}",
                        flush=True,
                    )
                    if remaining < 25:
                        break
            remaining = int(deadline_at - time.time())
            if not route_not_ready or remaining < 25 or attempt >= 6:
                break
            time.sleep(10)
        if last_err is not None:
            log_to_json("WARNING", "Main", f"并集补充源 通道代理失败: {last_err}")
        return base, 0
    except Exception as exc:
        print(f"[fetch_candidates] 通道代理取官方源异常: {exc}", flush=True)
        log_to_json("WARNING", "Main", f"通道代理取官方源异常: {exc}")
        return base, 0


def _channel_fetch_url(
    url: str,
    blacklist: dict[str, dict[str, Any]],
    deadline_at: float,
    label: str,
) -> tuple[list[dict[str, Any]], int | None]:
    """经在线通道端口取一个 URL，返回 (候选节点, 命中端口)。

    遍历当前在监听的通道代理端口；路由未就绪（3004 / code=4 / ERR_ROUTE）
    只记标记继续下一个端口，不在这里长轮询。全部失败则抛出最后一个异常。
    """
    last_err: Exception | None = None
    used_port: int | None = None
    for port in channel_proxy_ports():
        remaining = int(deadline_at - time.time())
        if remaining < 10:
            break
        try:
            text = call_with_deadline(
                lambda p=port, t=remaining: fetch_api_text_via_proxy(
                    url, "socks", "127.0.0.1", p, True, t
                ),
                remaining,
            )
            candidates = rows_to_candidates(parse_vpngate_rows(text), blacklist)
            if not candidates:
                raise ValueError(f"通道代理 {label} 返回的快照没有可用候选")
            return candidates, port
        except Exception as exc:
            last_err = exc
            print(
                f"[fetch_candidates] 通道代理端口 {port} 取 {label} 失败: {exc}",
                flush=True,
            )
    if last_err is not None:
        raise last_err
    return [], used_port


def supplement_fallback_via_channels(
    base: list[dict[str, Any]],
    blacklist: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    """在线源全失败时，经在线通道出口补拉官方/镜像源兜底。

    与成功路径的并集补充不同，这里不依赖某个直连源先成功：直连官方、镜像
    都超时后，再走已连上的节点隧道出口依次取官方源、镜像源，按出口 IP 并入。
    任一来源失败只记日志，不影响其它来源；全部拿不到则返回空列表。
    """
    merged = list(base)
    notes: list[str] = []
    if not CHANNEL_SOURCE_ENABLED:
        return merged, ""
    deadline_at = time.time() + CHANNEL_SOURCE_DEADLINE_SECONDS
    for label, url in api_network_sources():
        if time.time() >= deadline_at:
            break
        try:
            candidates, port = _channel_fetch_url(url, blacklist, deadline_at, label)
            if not candidates:
                continue
            merged, added = merge_candidate_union(merged, candidates)
            if added > 0:
                notes.append(f"channel_{label} +{added}")
                log_to_json(
                    "INFO",
                    "Main",
                    f"兜底补充 通道代理端口 {port} {label}：新增 {added} 个候选节点",
                )
        except Exception as exc:
            log_to_json("WARNING", "Main", f"兜底补充源 通道代理 {label} 失败: {exc}")
    return merged, "、".join(notes)


def fetch_candidates() -> list[dict[str, Any]]:
    blacklist = load_blacklist()
    discovery_countries = normalize_discovery_countries(
        load_ui_config().get("discovery_countries")
    )
    last_err: Exception | None = None
    log_to_json("INFO", "Main", "开始按官方、GitHub Pages、本地缓存顺序拉取节点列表...")

    attempted_sources: set[str] = set()
    failed_sources: set[str] = set()
    for source_name, url in api_network_sources():
        attempted_sources.add(source_name)
        try:
            msg = f"尝试节点源 {source_name}: {url}"
            print(f"[fetch_candidates] {msg}", flush=True)
            log_to_json("INFO", "Main", msg)
            api_text = fetch_api_text_with_deadline(url, True)
            rows = parse_vpngate_rows(api_text)
            candidates = rows_to_candidates(rows, blacklist)
            if not candidates:
                raise ValueError("节点源通过格式校验，但没有未被屏蔽的候选节点")

            primary_count = len(candidates)
            union_note = ""
            if UNION_SOURCES_ENABLED:
                candidates, union_note = supplement_candidate_sources(
                    candidates,
                    attempted_sources,
                    blacklist,
                    official_failed=any(
                        name.startswith("official") for name in failed_sources
                    ),
                )

            mirror_generated_at = 0.0
            mirror_freshness = ""
            if source_name.startswith("github_pages"):
                mirror_generated_at, mirror_freshness = read_mirror_freshness(api_text)
                mirror_freshness += guard_mirror_rollback(api_text, mirror_generated_at)

            # Plain HTTP remains available for older machines, but never replaces
            # the last snapshot obtained through an authenticated HTTPS channel.
            if url.startswith("https://"):
                cache_api_snapshot(api_text, source_name)

            filtered_candidates = filter_candidates_by_discovery_countries(
                candidates,
                discovery_countries,
            )
            scope_message = (
                f"按国家范围 {', '.join(discovery_countries)} 筛选后保留 {len(filtered_candidates)} 个"
                if discovery_countries
                else f"保留全部 {len(filtered_candidates)} 个"
            )
            source_note = f"，{mirror_freshness}" if mirror_freshness else ""

            set_state(
                last_fetch_at=time.time(),
                last_fetch_status="ok",
                last_fetch_source=source_name,
                last_fetch_message=(
                    f"从 {source_name} 成功获取 {primary_count} 个候选节点，{scope_message}"
                    f"{source_note}"
                    f"{'；并集补充 ' + union_note + f'，合计 {len(candidates)} 个' if union_note else ''}。"
                ),
                mirror_generated_at=mirror_generated_at,
                mirror_freshness=mirror_freshness,
                blacklisted_nodes=len(blacklist),
            )
            log_to_json(
                "INFO",
                "Main",
                f"节点源 {source_name} 获取成功，共 {len(candidates)} 个候选节点，{scope_message}"
                + (f"；并集补充 {union_note}" if union_note else ""),
            )
            return filtered_candidates
        except Exception as e:
            last_err = e
            failed_sources.add(source_name)
            print(f"[fetch_candidates] 节点源 {source_name} 失败: {e}", flush=True)
            log_to_json("WARNING", "Main", f"节点源 {source_name} 失败: {e}")

    # 在线源全部失败：直连官方/镜像都超时后，经在线通道出口补拉一次兜底，
    # 仍拿不到候选才回落本地缓存。通道兜底快照不覆盖现有缓存，避免把通道子集当全量。
    fallback_candidates: list[dict[str, Any]] = []
    fallback_note = ""
    try:
        fallback_candidates, fallback_note = supplement_fallback_via_channels([], blacklist)
    except Exception as exc:
        log_to_json("WARNING", "Main", f"通道兜底补充异常: {exc}")
    if fallback_candidates:
        primary_count = len(fallback_candidates)
        filtered_candidates = filter_candidates_by_discovery_countries(
            fallback_candidates,
            discovery_countries,
        )
        scope_message = (
            f"按国家范围 {', '.join(discovery_countries)} 筛选后保留 {len(filtered_candidates)} 个"
            if discovery_countries
            else f"保留全部 {len(filtered_candidates)} 个"
        )
        set_state(
            last_fetch_at=time.time(),
            last_fetch_status="ok",
            last_fetch_source="channel_fallback",
            last_fetch_message=(
                f"经通道兜底获取 {primary_count} 个候选节点"
                + (f"；并集补充 {fallback_note}" if fallback_note else "")
                + f"，{scope_message}。"
            ),
            mirror_generated_at=0.0,
            mirror_freshness="",
            blacklisted_nodes=len(blacklist),
        )
        log_to_json(
            "INFO",
            "Main",
            f"通道兜底获取 {primary_count} 个候选节点"
            + (f"；并集补充 {fallback_note}" if fallback_note else "")
            + f"，{scope_message}",
        )
        return filtered_candidates

    local_sources = [("local_cache", API_CACHE_FILE)]
    if BUNDLED_SNAPSHOT_FILE != API_CACHE_FILE:
        local_sources.append(("bundled_initial", BUNDLED_SNAPSHOT_FILE))
    for source_name, path in local_sources:
        try:
            if not path.exists():
                continue
            api_text = read_snapshot_file(path)
            rows = parse_vpngate_rows(api_text)
            candidates = rows_to_candidates(rows, blacklist)
            if not candidates:
                raise ValueError("本地快照没有未被屏蔽的候选节点")
            if source_name == "bundled_initial" and not API_CACHE_FILE.exists():
                cache_api_snapshot(api_text, source_name)
            filtered_candidates = filter_candidates_by_discovery_countries(
                candidates,
                discovery_countries,
            )
            scope_message = (
                f"按国家范围 {', '.join(discovery_countries)} 筛选后保留 {len(filtered_candidates)} 个"
                if discovery_countries
                else f"保留全部 {len(filtered_candidates)} 个"
            )
            set_state(
                last_fetch_at=time.time(),
                last_fetch_status="cached",
                last_fetch_source=source_name,
                last_fetch_message=(
                    f"网络节点源不可用，已载入 {source_name} 的 {len(candidates)} 个候选节点，"
                    f"{scope_message}。"
                ),
                blacklisted_nodes=len(blacklist),
            )
            log_to_json(
                "WARNING",
                "Main",
                f"网络节点源不可用，使用 {source_name}，共 {len(candidates)} 个候选节点，{scope_message}",
            )
            return filtered_candidates
        except Exception as e:
            last_err = e
            print(f"[fetch_candidates] 本地节点源 {source_name} 失败: {e}", flush=True)
            log_to_json("WARNING", "Main", f"本地节点源 {source_name} 失败: {e}")

    err_code, diag_msg = vpn_utils.diagnose_api_failure(API_URL)
    full_err_msg = f"所有节点源和本地缓存均失败: {last_err} | 诊断结果: {diag_msg}"
    print(f"[错误代码 {err_code}] {full_err_msg}", flush=True)
    log_to_json("ERROR", "Main", f"[错误代码 {err_code}] {full_err_msg}")
    set_state(
        last_fetch_status="error",
        last_fetch_error_code=err_code,
        last_fetch_source="",
        last_fetch_message=diag_msg,
    )
    if last_err:
        raise RuntimeError(diag_msg) from last_err
    raise RuntimeError(diag_msg)

def cached_nodes() -> list[dict[str, Any]]:
    return read_nodes()

_openvpn_version = None

def split_openvpn_command() -> list[str]:
    try:
        return shlex.split(OPENVPN_CMD, posix=(os.name != "nt")) or ["openvpn"]
    except ValueError as exc:
        raise RuntimeError(f"OPENVPN_CMD 配置无法解析: {exc}") from exc

def get_openvpn_version() -> float:
    global _openvpn_version
    if _openvpn_version is not None:
        return _openvpn_version
    try:
        cmd = split_openvpn_command()
        res = subprocess.run(cmd + ["--version"], capture_output=True, text=True, timeout=2)
        match = re.search(r"OpenVPN\s+(\d+\.\d+)", res.stdout or res.stderr)
        if match:
            _openvpn_version = float(match.group(1))
            return _openvpn_version
    except Exception:
        pass
    _openvpn_version = 2.4
    return _openvpn_version

def openvpn_command(config_file: str, route_nopull: bool, dev: str = "tun0") -> list[str]:
    command = split_openvpn_command()
    command.extend(
        [
            "--config",
            config_file,
            "--dev",
            dev,
            "--dev-type",
            "tun",
            "--pull-filter",
            "ignore",
            "route-ipv6",
            "--pull-filter",
            "ignore",
            "ifconfig-ipv6",
            "--route-delay",
            "2",
            "--connect-retry-max",
            "1",
            "--connect-timeout",
            "15",
            "--auth-user-pass",
            str(AUTH_FILE),
            "--auth-nocache",
            "--remote-cert-tls",
            "server",
            "--script-security",
            "1",
            "--tls-version-min",
            "1.2",
        ]
    )
    
    version = get_openvpn_version()
    if version >= 2.5:
        command.extend(["--allow-compression", "no"])
        command.extend(["--data-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])
    else:
        command.extend(["--ncp-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])

    command.extend(["--verb", "3"])
    
    try:
        content = Path(config_file).read_text(encoding="utf-8", errors="replace")
        if vpn_utils.is_config_tcp(content):
            ptype, host, port = vpn_utils.get_upstream_proxy()
            auth_file = upstream_proxy_auth_file()
            if ptype == "socks" and host and port:
                command.extend(["--socks-proxy", host, str(port)])
                if auth_file:
                    command.append(auth_file)
            elif ptype == "http" and host and port:
                command.extend(["--http-proxy", host, str(port)])
                if auth_file:
                    command.append(auth_file)
    except Exception:
        pass
        
    if route_nopull:
        command.append("--route-nopull")
    return command

def stop_process(process: subprocess.Popen[str] | None) -> None:
    if process is None:
        return
    try:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        pass
    finally:
        with lock:
            openvpn_processes.discard(process)

def begin_connection_attempt(node_id: str = "") -> tuple[int, threading.Event]:
    global connection_epoch, active_connection_cancel_event, is_connecting, connecting_node_id
    if service_stopping.is_set():
        raise ConnectionCancelled("服务正在停止")
    if not connection_attempt_lock.acquire(blocking=False):
        raise RuntimeError("当前已有连接切换任务正在运行，请稍后再试")

    cancel_event = threading.Event()
    with lock:
        if is_connecting:
            connection_attempt_lock.release()
            raise RuntimeError("当前已有连接或节点检测任务正在运行，请稍后再试")
        connection_epoch += 1
        token = connection_epoch
        active_connection_cancel_event = cancel_event
        connecting_node_id = node_id
        is_connecting = True
    return token, cancel_event

def connection_attempt_is_current(token: int, cancel_event: threading.Event) -> bool:
    with lock:
        return token == connection_epoch and not cancel_event.is_set()

def finish_connection_attempt(token: int, cancel_event: threading.Event) -> None:
    global active_connection_cancel_event, is_connecting, connecting_node_id
    with lock:
        if active_connection_cancel_event is cancel_event:
            active_connection_cancel_event = None
            connecting_node_id = ""
        if token == connection_epoch:
            is_connecting = False
    connection_attempt_lock.release()
    notify_node_changes()

def cancel_pending_connection_attempt() -> None:
    global connection_epoch, pending_openvpn_process, is_connecting
    pending = None
    with lock:
        if active_connection_cancel_event is None:
            return
        connection_epoch += 1
        active_connection_cancel_event.set()
        pending = pending_openvpn_process
        pending_openvpn_process = None
        is_connecting = False
    stop_process(pending)

def kill_existing_openvpn_processes() -> None:
    if not sys.platform.startswith("linux"):
        return
    try:
        own_markers = [
            str(DATA_DIR),
            str(CONFIG_DIR),
            str(AUTH_FILE),
            str(UPSTREAM_PROXY_AUTH_FILE),
        ]
        killed_pids: list[int] = []
        proc_root = Path("/proc")
        if not proc_root.exists():
            return
        for proc_dir in proc_root.iterdir():
            if not proc_dir.name.isdigit():
                continue
            pid = int(proc_dir.name)
            if pid == os.getpid():
                continue
            try:
                raw = (proc_dir / "cmdline").read_bytes()
            except OSError:
                continue
            if not raw:
                continue
            args = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
            if not args:
                continue
            cmdline = " ".join(args)
            executable = Path(args[0]).name.lower()
            if executable != Path(split_openvpn_command()[0]).name.lower():
                continue
            if any(marker and marker in cmdline for marker in own_markers):
                try:
                    os.kill(pid, signal.SIGTERM)
                    killed_pids.append(pid)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    print(f"[Cleanup] No permission to terminate OpenVPN PID {pid}", flush=True)
        if killed_pids:
            time.sleep(0.5)
            for pid in killed_pids:
                try:
                    raw = (proc_root / str(pid) / "cmdline").read_bytes()
                    cmdline = " ".join(part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part)
                    if any(marker and marker in cmdline for marker in own_markers):
                        os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except (OSError, PermissionError):
                    pass
            print(f"[Cleanup] Terminated AimiliVPN OpenVPN processes: {killed_pids}", flush=True)
    except Exception as e:
        print(f"[Cleanup Error] Failed to kill existing OpenVPN processes: {e}", flush=True)

def cleanup_stale_configs(now: float | None = None) -> None:
    cutoff = (time.time() if now is None else now) - 7 * 86400
    current = {f"{node['id']}.ovpn" for node in read_nodes() if node.get("id")}
    for path in CONFIG_DIR.glob("*.ovpn"):
        if path.name in current or not re.fullmatch(r"[A-Za-z0-9_.-]+\.ovpn", path.name):
            continue
        try:
            if not path.is_symlink() and path.is_file() and path.stat().st_mtime < cutoff:
                path.unlink()
        except OSError:
            continue


def classify_openvpn_level(line_str: str) -> str:
    """把单行 OpenVPN 输出映射成日志级别。

    部分节点服务端会推送 dhcp-option / redirect-gateway，客户端在
    PUSH-OPTIONS 上下文里直接忽略这类选项，隧道仍能正常建立；它们带
    有 "Options error" 字样但并非真故障，先识别为 INFO，避免污染 ERROR 日志。
    """
    lower = line_str.lower()
    harmless_option = "dhcp-option" in lower or "redirect-gateway" in lower
    pushed_context = "push" in lower and "context" in lower
    if harmless_option and pushed_context:
        return "INFO"
    if "error" in lower or "failed" in lower or "cannot" in lower or "fatal" in lower or "permission denied" in lower:
        return "ERROR"
    if "warning" in lower or "warn" in lower or "deprecated" in lower:
        return "WARNING"
    return "INFO"


def update_handshake_status(line_lower: str) -> None:
    status_map = {
        "resolving": ("解析域名", "正在解析服务器域名与 IP 地址..."),
        "udp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tcp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tls: initial packet": ("证书握手", "已成功发送首包，正在与远程服务器建立 TLS 安全通道..."),
        "verify ok": ("证书校验", "服务器证书校验成功，正在进行身份验证..."),
        "peer connection initiated": ("协商加密", "控制通道已建立，已初始化与服务器的加密对等连接..."),
        "push_request": ("请求配置", "正在向服务器发送 PUSH_REQUEST 请求配置参数与 IP 分配..."),
        "push_reply": ("应用配置", "已接收服务器 PUSH_REPLY，获取到 IP 分配，正在准备配置网卡..."),
        "tun/tap device": ("创建网卡", "正在创建虚拟通道并打开 TUN 虚拟网卡设备..."),
        "do_ifconfig": ("网卡配置", "正在为虚拟网卡配置 IP 地址及相关网络属性..."),
    }
    for key, (short_status, detailed_desc) in status_map.items():
        if key in line_lower:
            set_state(active_node_latency=short_status, last_check_message=detailed_desc)
            break

def remember_handshake(config_file: str, handshake_ms: int) -> None:
    """记录某个节点配置最近一次成功建链的耗时（毫秒）。"""
    if handshake_ms <= 0:
        return
    key = Path(str(config_file or "")).name
    if not key:
        return
    with handshake_stats_lock:
        handshake_stats[key] = (int(handshake_ms), time.time())
        if len(handshake_stats) > 512:
            for stale_key, _ in sorted(handshake_stats.items(), key=lambda item: item[1][1])[:128]:
                handshake_stats.pop(stale_key, None)


def handshake_for_node(node: dict[str, Any]) -> tuple[int, float]:
    """返回 (握手耗时毫秒, 记录时间)；没有记录时返回 (0, 0)。"""
    key = Path(str(node.get("config_file") or "")).name
    if not key:
        return 0, 0.0
    with handshake_stats_lock:
        return handshake_stats.get(key, (0, 0.0))


web_update_state: dict[str, Any] = {
    "running": False,
    "phase": "idle",
    "message": "尚未升级",
    "from_version": "",
    "to_version": "",
    "error": "",
    "updated_at": 0.0,
}
web_update_lock = threading.Lock()
LAST_UPDATE_FILE = DATA_DIR / "last_update.json"
_UPDATE_STATE_FIELDS = ("phase", "message", "from_version", "to_version", "error", "backup", "updated_at")


def _persist_update_state(snapshot: dict[str, Any]) -> None:
    payload = {key: snapshot.get(key) for key in _UPDATE_STATE_FIELDS}
    try:
        write_private_text(LAST_UPDATE_FILE, json.dumps(payload, ensure_ascii=False))
    except OSError:
        pass


def _load_last_update() -> None:
    try:
        data = json.loads(LAST_UPDATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(data, dict) or data.get("phase") not in {"done", "failed"}:
        return
    for key in _UPDATE_STATE_FIELDS:
        if data.get(key) is not None:
            web_update_state[key] = data.get(key)
    web_update_state["running"] = False


def start_web_update(expected_version: str = "") -> dict[str, Any]:
    """在后台线程里执行面板内升级；返回启动结果。"""
    with web_update_lock:
        if web_update_state.get("running"):
            return {"ok": False, "error": "已有升级任务正在进行，请稍候"}
        web_update_state.update(
            {
                "running": True,
                "phase": "start",
                "message": "正在准备升级…",
                "from_version": APP_VERSION,
                "to_version": str(expected_version or ""),
                "error": "",
                "updated_at": time.time(),
            }
        )

    def on_phase(name: str, message: str) -> None:
        with web_update_lock:
            web_update_state.update({"phase": name, "message": message, "updated_at": time.time()})
        log_to_json("INFO", "Update", message)

    def worker() -> None:
        try:
            result = web_update.install_release(GITHUB_REPOSITORY, ROOT_DIR, DATA_DIR, expected_version, on_phase)
            message = f"已升级到 V{result.get('to_version')}，服务正在重启，约 10 秒后页面自动刷新"
            with web_update_lock:
                web_update_state.update(
                    {
                        "running": False,
                        "phase": "done",
                        "message": message,
                        "to_version": str(result.get("to_version") or expected_version),
                        "error": "",
                        "backup": str(result.get("backup") or ""),
                        "updated_at": time.time(),
                    }
                )
                _persist_update_state(dict(web_update_state))
            log_to_json("INFO", "Update", f"面板内升级完成：V{result.get('from_version')} → V{result.get('to_version')}")
        except Exception as exc:  # noqa: BLE001 - 任何异常都要反馈到界面
            with web_update_lock:
                web_update_state.update(
                    {
                        "running": False,
                        "phase": "failed",
                        "message": "升级失败，线上文件保持原样",
                        "error": str(exc) if isinstance(exc, ValueError) else "升级过程出现内部错误，请查看后台日志",
                        "updated_at": time.time(),
                    }
                )
                _persist_update_state(dict(web_update_state))
            log_to_json("ERROR", "Update", f"面板内升级失败：{exc}")

    threading.Thread(target=worker, name="web-update", daemon=True).start()
    return {"ok": True}


_load_last_update()


def run_openvpn_until_ready(
    config_file: str,
    keep_alive: bool,
    route_nopull: bool,
    timeout: int | None = None,
    dev: str = "tun0",
    cancel_event: threading.Event | None = None,
    track_pending: bool = False,
) -> tuple[bool, str, subprocess.Popen[str] | None]:
    global pending_openvpn_process
    limit = timeout if timeout is not None else OPENVPN_TEST_TIMEOUT_SECONDS
    if service_stopping.is_set():
        return False, "服务正在停止", None
    try:
        path = Path(config_file)
        sanitized = snapshot_utils.validate_openvpn_config(path.read_bytes().decode("utf-8"))
        write_private_text(path, sanitized)
    except (ValueError, OSError) as exc:
        return False, f"[ERR_OVPN_CONFIG_INVALID] 不安全或无法读取的节点配置: {exc}", None
    try:
        process = subprocess.Popen(
            openvpn_command(config_file, route_nopull, dev),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(ROOT_DIR),
        )
    except FileNotFoundError:
        return False, "[错误代码 2001] [ERR_OVPN_CMD_NOT_FOUND] 未找到 openvpn 命令。原因: 系统未安装 openvpn，或 PATH 环境变量不正确。", None
    except OSError as exc:
        return False, f"[错误代码 2002] [ERR_OVPN_START_FAILED] openvpn 启动失败: {exc}。原因: 系统权限不足或配置冲突。", None

    with lock:
        openvpn_processes.add(process)
        cancelled_before_start = service_stopping.is_set() or (cancel_event is not None and cancel_event.is_set())
        if track_pending and not cancelled_before_start:
            pending_openvpn_process = process
    if cancelled_before_start:
        stop_process(process)
        return False, "连接操作已取消", None

    lines: queue.Queue[str | None] = queue.Queue()
    startup_done = [False]
    openvpn_logs: list[str] = []

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            line_str = line.rstrip()
            if not startup_done[0]:
                openvpn_logs.append(line_str)
                lines.put(line_str)
            else:
                if keep_alive:
                    print(f"[OpenVPN] {line_str}", flush=True)
                    level = classify_openvpn_level(line_str)
                    log_to_json(level, "VPN", f"[OpenVPN] {line_str}")
        if not startup_done[0]:
            lines.put(None)

    threading.Thread(target=reader, daemon=True).start()
    started = time.time()
    tail: list[str] = []
    ok = False
    cancelled = False
    message = "OpenVPN did not complete initialization."
    while time.time() - started < limit:
        if service_stopping.is_set() or (cancel_event is not None and cancel_event.is_set()):
            cancelled = True
            message = "连接操作已取消"
            break
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            if process.poll() is not None:
                break
            continue
        if line is None:
            break
        if line:
            tail.append(line)
            tail = tail[-50:]
            if keep_alive:
                print(f"[OpenVPN] {line}", flush=True)
        lower = line.lower()
        if keep_alive:
            update_handshake_status(lower)
        if "initialization sequence completed" in lower:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                message = "连接操作已取消"
            else:
                ok = True
                handshake_ms = int((time.time() - started) * 1000)
                message = f"OpenVPN connected in {handshake_ms} ms."
                remember_handshake(config_file, handshake_ms)
            break
        if "auth_failed" in lower or "authentication failed" in lower:
            message = "AUTH_FAILED"
            break
        if "cannot ioctl" in lower or "fatal error" in lower:
            message = line[-220:]
            break
    else:
        message = f"OpenVPN timeout after {limit}s."

    # Bulk write accumulated startup logs
    for line_str in openvpn_logs:
        level = classify_openvpn_level(line_str)
        log_to_json(level, "VPN", f"[OpenVPN] {line_str}")

    if not ok and not cancelled:
        err_code, diag_msg = vpn_utils.diagnose_openvpn_failure(tail)
        message = f"[错误代码 {err_code}] {diag_msg} (原始日志尾部: {tail[-1][-100:] if tail else '无'})"
    startup_done[0] = True
    if not keep_alive or not ok:
        stop_process(process)
        process = None
    if track_pending:
        with lock:
            if pending_openvpn_process is process or pending_openvpn_process is not None and pending_openvpn_process.poll() is not None:
                pending_openvpn_process = None
    return ok, message, process


def _routing_specs(interface: str, table: int | None = None, priority: int | None = None) -> tuple[list[str], list[str]]:
    table_no = POLICY_ROUTE_TABLE if table is None else int(table)
    priority_no = POLICY_ROUTE_PRIORITY if priority is None else int(priority)
    table = str(table_no)
    route = ["default", "dev", interface, "table", table, "proto", POLICY_ROUTE_PROTOCOL]
    rule = ["pref", str(priority_no), "oif", interface, "table", table, "protocol", POLICY_ROUTE_PROTOCOL]
    return route, rule


def setup_policy_routing(interface: str = "tun0", table: int | None = None, priority: int | None = None) -> bool:
    with policy_routing_lock:
        cleanup_policy_routing(interface, table, priority)
        route, rule = _routing_specs(interface, table, priority)
        route_added = False
        try:
            subprocess.run(["ip", "-4", "route", "add", *route], check=True, capture_output=True, timeout=2)
            route_added = True
            subprocess.run(["ip", "-4", "rule", "add", *rule], check=True, capture_output=True, timeout=2)
        except (OSError, subprocess.SubprocessError) as exc:
            if route_added:
                cleanup_policy_routing(interface)
            log_to_json("ERROR", "Routing", f"[ERR_ROUTE_TABLE_ADD_FAILED] 策略路由配置失败: {exc}")
            return False
        # Scope loose reverse-path filtering to the transient VPN interface.
        try:
            subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{interface}.rp_filter=2"], capture_output=True, timeout=2)
        except (OSError, subprocess.SubprocessError):
            pass
        print(f"[policy_routing] Enabled dedicated routing for {interface}", flush=True)
        return True


def cleanup_policy_routing(interface: str = "tun0", table: int | None = None, priority: int | None = None) -> None:
    with policy_routing_lock:
        route, rule = _routing_specs(interface, table, priority)
        for args in (["rule", "del", *rule], ["route", "del", *route]):
            try:
                subprocess.run(["ip", "-4", *args], capture_output=True, timeout=2)
            except (OSError, subprocess.SubprocessError):
                pass


def stop_active_openvpn() -> None:
    global active_openvpn_process, active_openvpn_node_id
    with policy_routing_lock:
        with lock:
            process = active_openvpn_process
            active_openvpn_process = None
            active_openvpn_node_id = ""
        cleanup_policy_routing()
        stop_process(process)


def active_openvpn_running() -> bool:
    return active_openvpn_process is not None and active_openvpn_process.poll() is None


# ---------------------------------------------------------------------------
# 多代理通道（每条通道 = 一个本地代理端口 + 独立的 OpenVPN 隧道/出口节点）
# 通道 0 复用主连接（tun0 / 基础端口），通道 1..N-1 使用 tun1..tun19，
# 端口从基础端口往后顺延，互不共享出口 IP。
# ---------------------------------------------------------------------------
channel_state_lock = threading.Lock()
proxy_channels: dict[int, "ProxyChannel"] = {}


class ProxyChannel:
    def __init__(self, index: int, port: int) -> None:
        self.index = index
        self.port = port
        self.dev = f"tun{index}"
        self.route_table = POLICY_ROUTE_TABLE + index
        self.route_priority = POLICY_ROUTE_PRIORITY + index
        self.node_id = ""
        self.status = "idle"  # idle | connecting | online | error
        self.error = ""
        self.ip = ""
        self.latency_ms = 0
        self.process: subprocess.Popen[str] | None = None
        self.listener: socket.socket | None = None
        self.listener_thread: threading.Thread | None = None
        self.listener_stop_event: threading.Event | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.failed_node_id = ""
        self.failed_at = 0.0
        self.desired_node_id = ""
        self.pending_node_id = ""
        self.reconnect_requested = False
        self.last_healthy_at = 0.0
        self.consecutive_failures = 0
        self.connected_since = 0.0
        self.alias = ""

    def snapshot(self) -> dict[str, Any]:
        host = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
        return {
            "index": self.index,
            "dev": self.dev,
            "port": self.port,
            "url": f"http://{host}:{self.port}",
            "node_id": self.node_id,
            "pending_node_id": self.pending_node_id,
            "status": self.status,
            "error": self.error,
            "ip": self.ip,
            "latency_ms": self.latency_ms,
            "disabled": self.status == "disabled",
            "alias": self.alias,
            "last_healthy_at": self.last_healthy_at,
            "consecutive_failures": self.consecutive_failures,
            "worker_alive": bool(self.thread and self.thread.is_alive()),
            "listener_alive": bool(self.listener_thread and self.listener_thread.is_alive()),
        }

    def set_status(self, status: str, error: str = "", **fields: Any) -> None:
        with channel_state_lock:
            self.status = status
            self.error = error
            for key, value in fields.items():
                setattr(self, key, value)


def channel_proxy_url(index: int) -> str:
    host = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
    return f"http://{host}:{LOCAL_PROXY_PORT + index}"


def channel_bind_host(index: int) -> str:
    """通道监听绑定地址：开放公网则绑 0.0.0.0，否则只绑本机回环。"""
    try:
        if get_channel_auth_config(index)["external"]:
            return "0.0.0.0"
    except Exception:
        pass
    return LOCAL_PROXY_HOST


def load_channel_last_nodes() -> dict[str, str]:
    """读取各附加通道上次成功连上的节点 ID，用于服务重启后自动接回。"""
    raw = read_json(CHANNEL_LAST_NODES_FILE, {})
    if not isinstance(raw, dict):
        return {}
    result: dict[str, str] = {}
    for key, value in raw.items():
        text = str(key or "").strip()
        node_id = str(value or "").strip()
        if text.isdigit() and 0 < int(text) < MAX_PROXY_CHANNELS and node_id:
            result[text] = node_id
    return result


def save_channel_last_node(index: int, node_id: str) -> None:
    """记住附加通道正在用的节点；写入失败只记日志，不影响通道本身。"""
    if index <= 0:
        return
    node_id = str(node_id or "").strip()
    with channel_last_node_lock:
        table = load_channel_last_nodes()
        if node_id:
            if table.get(str(index)) == node_id:
                return
            table[str(index)] = node_id
        elif str(index) in table:
            table.pop(str(index), None)
        else:
            return
        try:
            write_json(CHANNEL_LAST_NODES_FILE, table)
        except OSError as exc:
            log_to_json("WARNING", "Proxy", f"通道 #{index + 1} 上次节点记录保存失败: {exc}")


def build_proxy_channels_state(
    current_state: dict[str, Any],
    count: int,
    disabled_indexes: list[int] | None = None,
) -> list[dict[str, Any]]:
    count = max(1, min(MAX_PROXY_CHANNELS, int(count or 1)))
    disabled = set(disabled_indexes or [])
    if current_state.get("proxy_ok"):
        primary_status = "online"
    elif current_state.get("is_connecting"):
        primary_status = "connecting"
    elif current_state.get("active_openvpn_node_id"):
        primary_status = "error"
    else:
        primary_status = "idle"
    primary_profile = get_channel_profile(0, load_ui_config())
    ui_cfg = load_ui_config()
    primary = {
        "index": 0,
        "dev": "tun0",
        "port": LOCAL_PROXY_PORT,
        "url": f"http://{'[' + LOCAL_PROXY_HOST + ']' if ':' in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
        "node_id": current_state.get("active_openvpn_node_id", ""),
        "pending_node_id": "",
        "status": primary_status,
        "error": "" if primary_status == "online" else str(current_state.get("proxy_error") or ""),
        "ip": str(current_state.get("proxy_ip") or "") if current_state.get("proxy_ok") else "",
        "latency_ms": parse_int(current_state.get("proxy_latency_ms")),
        "primary": True,
        "disabled": False,
        "alias": primary_profile["alias"],
        "last_healthy_at": 0.0,
        "consecutive_failures": 0,
        "worker_alive": False,
        "listener_alive": False,
    }
    channels = [primary]
    with channel_state_lock:
        for index in range(1, count):
            channel = proxy_channels.get(index)
            profile = get_channel_profile(index, ui_cfg)
            if channel is None:
                channels.append({
                    "index": index,
                    "dev": f"tun{index}",
                    "port": LOCAL_PROXY_PORT + index,
                    "url": channel_proxy_url(index),
                    "node_id": "",
                    "pending_node_id": "",
                    "status": "disabled" if index in disabled else "idle",
                    "error": "" if index not in disabled else "已手动断开",
                    "ip": "",
                    "latency_ms": 0,
                    "primary": False,
                    "disabled": index in disabled,
                    "alias": profile["alias"],
                    "last_healthy_at": 0.0,
                    "consecutive_failures": 0,
                    "worker_alive": False,
                    "listener_alive": False,
                })
            else:
                snapshot = channel.snapshot()
                snapshot["primary"] = False
                snapshot["disabled"] = index in disabled
                snapshot["alias"] = profile["alias"] or snapshot.get("alias", "")
                if index in disabled:
                    snapshot["status"] = "disabled"
                    snapshot["error"] = snapshot.get("error") or "已手动断开"
                channels.append(snapshot)
    for ch in channels:
        try:
            ch["external"] = get_channel_auth_config(ch["index"])["external"]
        except Exception:
            ch["external"] = False
    return channels


def split_tag_keywords(tag: Any) -> list[str]:
    """标签关键词按逗号 / 空格拆分，任一命中即可（JP,KR 等价于日本或韩国）。"""
    return [k for k in re.split(r"[\s,，;；|]+", str(tag or "").strip().lower()) if k]


def channel_tier_index(node: dict[str, Any] | None, keywords: list[str]) -> int:
    """返回节点命中的最小档位下标；完全不命中返回 -1。"""
    if not node:
        return -1
    for position, keyword in enumerate(keywords):
        if node_matches_tag(node, keyword):
            return position
    return -1


def node_matches_tag(node: dict[str, Any], tag: Any) -> bool:
    keywords = split_tag_keywords(tag)
    if not keywords:
        return True
    haystack = " ".join(str(node.get(key) or "") for key in (
        "id", "ip", "remote_host", "country", "country_short",
    )).lower()
    country_short = str(node.get("country_short") or "").strip().lower()
    country_name = str(node.get("country") or "").strip().lower()
    for keyword in keywords:
        # 两位字母视为国家代码，精确比对，避免 jp / kr 误命中 IP 或主机名片段。
        if re.fullmatch(r"[a-z]{2}", keyword):
            if country_short == keyword or country_name == keyword:
                return True
            continue
        if keyword in haystack:
            return True
    return False


def channel_prefer_key(prefer: str):
    if prefer == "score":
        return lambda n: (-parse_int(n.get("score")), parse_int(n.get("latency_ms")) or 999999)
    if prefer == "speed":
        return lambda n: (-parse_int(n.get("speed")), parse_int(n.get("latency_ms")) or 999999)
    return lambda n: (parse_int(n.get("latency_ms")) or 999999, -parse_int(n.get("score")))


def channel_node_candidates(index: int, ui_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    with lock:
        nodes = read_nodes()
    used = {active_openvpn_node_id} if active_openvpn_node_id else set()
    failed_id = ""
    with channel_state_lock:
        for other_index, other in proxy_channels.items():
            if other_index != index and other.node_id:
                used.add(other.node_id)
        channel = proxy_channels.get(index)
        # Skip the node that just failed for this channel so retries can move on.
        if channel and channel.failed_node_id and time.time() - channel.failed_at < CHANNEL_NODE_COOLDOWN_SECONDS:
            failed_id = channel.failed_node_id

    eff, profile, _independent = effective_channel_config(index, ui_cfg)

    candidates = [
        node for node in nodes
        if node.get("probe_status") == "available"
        and str(node.get("id") or "") not in used
        and str(node.get("id") or "") != failed_id
        and node_matches_tag(node, profile["node_tag"])
    ]
    candidates = apply_routing_filters(candidates, eff)
    keywords = split_tag_keywords(profile["node_tag"])
    if len(keywords) > 1 and profile.get("tag_mode") in ("chain", "prefer_first"):
        # 顺序降级：按书写顺序逐档尝试，前一档有候选就不看后面的。
        for keyword in keywords:
            tier = [node for node in candidates if node_matches_tag(node, keyword)]
            if tier:
                tier.sort(key=channel_prefer_key(profile["prefer"]))
                return tier
        return []
    candidates.sort(key=channel_prefer_key(profile["prefer"]))
    return candidates


def diagnose_empty_candidates(index: int, ui_cfg: dict[str, Any]) -> str:
    """候选为空时区分原因：策略不匹配 / 节点不可用 / 被占用 / 冷却中。"""
    with lock:
        nodes = read_nodes()

    used: set[str] = set()
    if active_openvpn_node_id:
        used.add(active_openvpn_node_id)
    failed_id = ""
    cooldown_left = 0
    with channel_state_lock:
        for other_index, other in proxy_channels.items():
            if other_index != index and other.node_id:
                used.add(other.node_id)
        channel = proxy_channels.get(index)
        if channel and channel.failed_node_id and time.time() - channel.failed_at < CHANNEL_NODE_COOLDOWN_SECONDS:
            failed_id = channel.failed_node_id
            cooldown_left = int(CHANNEL_NODE_COOLDOWN_SECONDS - (time.time() - channel.failed_at))

    eff, profile, _independent = effective_channel_config(index, ui_cfg)
    matched = [n for n in nodes if node_matches_tag(n, profile["node_tag"])]
    matched = apply_routing_filters(matched, eff)
    if not matched:
        return "当前策略下没有匹配节点，请检查国家 / IP 类型 / 标签关键词"

    available = [n for n in matched if n.get("probe_status") == "available"]
    if not available:
        return "匹配的节点暂不可用，等待节点检测"

    not_used = [n for n in available if str(n.get("id") or "") not in used]
    if not not_used:
        return "可用节点均被其他通道占用，等待释放"
    if failed_id and all(str(n.get("id") or "") == failed_id for n in not_used):
        return f"候选节点冷却中，约 {max(cooldown_left, 0)} 秒后重试"
    return "暂无可用节点，等待节点检测"


def proxy_channel_node_usage() -> dict[str, list[int]]:
    """node_id -> 正在使用它的附加代理通道序号（#2 起，含切换中）。"""
    usage: dict[str, list[int]] = {}
    with channel_state_lock:
        for index, channel in proxy_channels.items():
            node_id = channel.node_id or channel.pending_node_id
            if index > 0 and node_id:
                usage.setdefault(node_id, []).append(index)
    return usage


def stop_proxy_channel(channel: ProxyChannel, reason: str = "", keep_status: bool = False) -> None:
    listener = channel.listener
    channel.listener = None
    if channel.listener_stop_event is not None:
        channel.listener_stop_event.set()
        channel.listener_stop_event = None
    if listener is not None:
        try:
            listener.close()
        except OSError:
            pass
    channel.listener_thread = None
    cleanup_policy_routing(channel.dev, channel.route_table, channel.route_priority)
    process = channel.process
    channel.process = None
    stop_process(process)
    with channel_state_lock:
        channel.node_id = ""
        channel.ip = ""
        channel.latency_ms = 0
        channel.connected_since = 0.0
        if not keep_status:
            channel.status = "idle"
            channel.error = reason


def open_proxy_channel_tunnel(channel: ProxyChannel, node: dict[str, Any]) -> None:
    config_path = Path(str(node.get("config_file") or ""))
    if not config_path.name:
        raise RuntimeError("该节点缺少配置文件路径，无法建立独立隧道")
    CONFIG_DIR.mkdir(exist_ok=True, parents=True)
    write_private_text(config_path, node.get("config_text") or "")
    ok, message, process = run_openvpn_until_ready(
        str(config_path),
        keep_alive=True,
        route_nopull=True,
        dev=channel.dev,
    )
    if not ok or process is None:
        raise RuntimeError(message)
    channel.process = process
    if not setup_policy_routing(channel.dev, channel.route_table, channel.route_priority):
        raise RuntimeError(f"策略路由配置失败（{channel.dev}）")
    channel.listener_stop_event = threading.Event()
    bind_host = channel_bind_host(channel.index)
    channel.listener = proxy_server.open_proxy_listener(bind_host, channel.port)
    channel_activity = proxy_server.register_channel_activity(channel.port)
    channel.listener_thread = threading.Thread(
        target=proxy_server.start_proxy_server,
        args=(bind_host, channel.port, channel.listener, channel.dev, channel.listener_stop_event, channel_activity),
        name=f"proxy-channel-{channel.index}",
        daemon=True,
    )
    channel.listener_thread.start()


def mark_node_connected_via_channel(node_id: str, channel_index: int, port: int) -> None:
    """通道真正连上以后，把这个节点的探测结论改回可用。

    否则它可能带着上一轮的 ERR_OVPN_AUTH_FAILED 一直躺在「不可用」里，
    而通道其实正连着它。
    """
    if not node_id:
        return
    host = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
    with lock:
        nodes = read_nodes()
        node = next((n for n in nodes if str(n.get("id") or "") == str(node_id)), None)
        if node is None:
            return
        node.update(
            probe_status="available",
            probed_at=time.time(),
            probe_message=f"代理通道 #{channel_index + 1} 已连接该节点（http://{host}:{port}）",
        )
        write_json(NODES_FILE, sort_all_nodes(nodes))


def proxy_channel_worker(channel: ProxyChannel) -> None:
    try:
        while not service_stopping.is_set() and not channel.stop_event.is_set():
            ui_cfg = load_ui_config()
            wanted = normalize_channel_count(ui_cfg.get("proxy_channel_count"))
            if not ui_cfg.get("connection_enabled", True) or wanted <= channel.index:
                stop_proxy_channel(channel)
                channel.stop_event.wait(10)
                continue

            disabled = normalize_channel_index_list(ui_cfg.get("disabled_channel_indexes"), wanted)
            if channel.index in disabled:
                stop_proxy_channel(channel, keep_status=True)
                channel.set_status("disabled", "已手动断开")
                channel.stop_event.wait(5)
                continue

            node = None
            with channel_state_lock:
                desired_id = channel.desired_node_id
                channel.desired_node_id = ""
                channel.reconnect_requested = False
            if desired_id:
                with lock:
                    all_nodes = read_nodes()
                node = next((n for n in all_nodes if str(n.get("id") or "") == desired_id), None)
                if node is None:
                    log_to_json("WARNING", "Proxy", f"通道 {channel.index} 指定的节点 {desired_id} 已不存在，改回自动选择")

            if node is None:
                candidates = channel_node_candidates(channel.index, ui_cfg)
                if not candidates:
                    channel.set_status("idle", diagnose_empty_candidates(channel.index, ui_cfg))
                    channel.stop_event.wait(CHANNEL_RETRY_SECONDS)
                    continue
                node = candidates[0]
            node_id = str(node.get("id") or "")
            channel.set_status("connecting", "", node_id=node_id, ip="", latency_ms=0)
            log_to_json("INFO", "Proxy", f"通道 {channel.index}（端口 {channel.port} / {channel.dev}）正在连接节点 {node_id}")
            try:
                open_proxy_channel_tunnel(channel, node)
                result = check_proxy_health(proxy_port=channel.port, dev=channel.dev)
                if not result.get("ok"):
                    raise RuntimeError(str(result.get("error") or "代理出口不可用"))
                channel.set_status(
                    "online", "",
                    node_id=node_id,
                    pending_node_id="",
                    ip=str(result.get("ip") or ""),
                    latency_ms=parse_int(result.get("latency_ms")),
                )
                channel.failed_node_id = ""
                channel.failed_at = 0.0
                channel.last_healthy_at = time.time()
                channel.connected_since = time.time()
                channel.consecutive_failures = 0
                channel.alias = get_channel_profile(channel.index, ui_cfg)["alias"]
                mark_node_connected_via_channel(node_id, channel.index, channel.port)
                save_channel_last_node(channel.index, node_id)
                log_to_json(
                    "INFO",
                    "Proxy",
                    f"通道 {channel.index} 已就绪：http://{LOCAL_PROXY_HOST}:{channel.port} → 节点 {node_id}（出口 {result.get('ip') or '-'}）",
                )
            except Exception as exc:
                message = str(exc)
                stop_proxy_channel(channel)
                channel.failed_node_id = node_id
                channel.failed_at = time.time()
                channel.consecutive_failures += 1
                channel.last_healthy_at = 0.0
                channel.set_status("error", message[:300], node_id=node_id, pending_node_id="")
                log_to_json("WARNING", "Proxy", f"通道 {channel.index} 连接失败: {message}")
                channel.stop_event.wait(CHANNEL_RETRY_SECONDS)
                continue

            last_health = time.time()
            last_recheck = 0.0
            while not service_stopping.is_set() and not channel.stop_event.is_set():
                channel.stop_event.wait(10)
                if service_stopping.is_set() or channel.stop_event.is_set():
                    break
                ui_cfg = load_ui_config()
                wanted = normalize_channel_count(ui_cfg.get("proxy_channel_count"))
                if not ui_cfg.get("connection_enabled", True) or wanted <= channel.index:
                    break
                if channel.index in normalize_channel_index_list(ui_cfg.get("disabled_channel_indexes"), wanted):
                    stop_proxy_channel(channel, keep_status=True)
                    channel.set_status("disabled", "已手动断开")
                    break
                if channel.reconnect_requested:
                    channel.reconnect_requested = False
                    stop_proxy_channel(channel, keep_status=True)
                    channel.set_status("connecting", "", node_id="", ip="", latency_ms=0)
                    break
                if channel.process is None or channel.process.poll() is not None:
                    channel.failed_node_id = node_id
                    channel.failed_at = time.time()
                    channel.consecutive_failures += 1
                    channel.last_healthy_at = 0.0
                    channel.set_status("error", "隧道进程已退出，正在重连", node_id=node_id)
                    break
                if channel.listener_thread is not None and not channel.listener_thread.is_alive():
                    channel.failed_node_id = node_id
                    channel.failed_at = time.time()
                    channel.consecutive_failures += 1
                    channel.last_healthy_at = 0.0
                    channel.set_status("error", "本地代理监听线程已终止，正在重建通道", node_id=node_id)
                    break
                # 定时轮换出口：到点且通道空闲时主动换节点；有活跃连接则跳过本轮。
                rotate_minutes = int(get_channel_profile(channel.index, ui_cfg).get("rotate_interval_minutes") or 0)
                if rotate_minutes > 0 and channel.connected_since > 0:
                    elapsed = time.time() - channel.connected_since
                    if elapsed >= rotate_minutes * 60:
                        activity = proxy_server.channel_activity(channel.port)
                        recent_traffic = (activity.get("last_traffic") or 0) > 0 and (
                            time.time() - float(activity.get("last_traffic")) < ROTATE_BUSY_TRAFFIC_SECONDS
                        )
                        if int(activity.get("connected", 0)) > 0 or recent_traffic:
                            log_to_json("INFO", "Proxy", f"通道 {channel.index} 到达轮换时间但有活跃连接，跳过本轮")
                        else:
                            log_to_json("INFO", "Proxy", f"通道 {channel.index} 定时轮换出口（已在线 {int(elapsed // 60)} 分钟）")
                            channel.failed_node_id = node_id
                            channel.failed_at = time.time()
                            channel.set_status("connecting", "定时轮换出口", node_id="", pending_node_id="")
                            break
                # 优先回切：当前不在第一档且通道空闲时，若第一档已恢复可用就主动切回去。
                profile_now = get_channel_profile(channel.index, ui_cfg)
                if (
                    profile_now.get("tag_mode") == "prefer_first"
                    and profile_now.get("node_tag")
                    and time.time() - last_recheck >= CHANNEL_RECLAIM_CHECK_SECONDS
                ):
                    last_recheck = time.time()
                    keywords = split_tag_keywords(profile_now.get("node_tag"))
                    current_tier = channel_tier_index(node, keywords)
                    if current_tier > 0:
                        activity = proxy_server.channel_activity(channel.port)
                        last_traffic = float(activity.get("last_traffic") or 0)
                        busy = int(activity.get("connected", 0)) > 0 or (
                            last_traffic > 0 and time.time() - last_traffic < ROTATE_BUSY_TRAFFIC_SECONDS
                        )
                        if not busy:
                            better = channel_node_candidates(channel.index, ui_cfg)
                            if better and channel_tier_index(better[0], keywords) < current_tier:
                                log_to_json(
                                    "INFO",
                                    "Proxy",
                                    f"通道 {channel.index} 第一档（{keywords[0]}）恢复可用，空闲回切到 {better[0].get('id')}",
                                )
                                channel.failed_node_id = node_id
                                channel.failed_at = time.time()
                                channel.set_status("connecting", "第一档恢复，回切中", node_id="", pending_node_id="")
                                break
                if time.time() - last_health >= CHANNEL_HEALTH_INTERVAL_SECONDS:
                    last_health = time.time()
                    activity = proxy_server.channel_activity(channel.port)
                    idle_too_long = (
                        channel.connected_since > 0.0
                        and time.time() - channel.connected_since >= CHANNEL_STUCK_NO_TRAFFIC_SECONDS
                        and (activity.get("last_traffic") or 0.0) <= 0.0
                    )
                    result = check_proxy_health(proxy_port=channel.port, dev=channel.dev)
                    if not result.get("ok"):
                        channel.failed_node_id = node_id
                        channel.failed_at = time.time()
                        channel.consecutive_failures += 1
                        channel.last_healthy_at = 0.0
                        reason = "隧道僵死（无流量且出口不通），正在重启通道" if idle_too_long else str(result.get("error") or "出口检测失败，正在重连")
                        channel.set_status("error", reason, node_id=node_id)
                        break
                    channel.set_status(
                        "online", "",
                        node_id=node_id,
                        ip=str(result.get("ip") or ""),
                        latency_ms=parse_int(result.get("latency_ms")),
                    )
                    channel.last_healthy_at = time.time()
                    channel.consecutive_failures = 0
            stop_proxy_channel(channel, keep_status=True)
            channel.stop_event.wait(3)
    finally:
        stop_proxy_channel(channel)


def start_proxy_channels(count: int) -> int:
    count = normalize_channel_count(count)
    started = 0
    # 服务重启（改配置/升级/崩溃拉起）后，各附加通道按上次的节点自动接回，
    # 不再掉回 idle 且不监听端口；手动断开的通道由 disabled_channel_indexes 拦住。
    last_nodes = load_channel_last_nodes()
    for index in range(1, count):
        if LOCAL_PROXY_PORT + index > 65535:
            print(f"[代理通道] 端口 {LOCAL_PROXY_PORT + index} 超出范围，跳过通道 {index}", flush=True)
            continue
        with channel_state_lock:
            if index in proxy_channels:
                continue
            channel = ProxyChannel(index, LOCAL_PROXY_PORT + index)
            last_node_id = last_nodes.get(str(index), "")
            if last_node_id:
                channel.desired_node_id = last_node_id
            proxy_channels[index] = channel
        # Keep probe/test tunnels away from the device numbers channels reserve.
        with test_indexes_lock:
            active_test_indexes.add(index)
        channel.thread = threading.Thread(
            target=proxy_channel_worker,
            args=(channel,),
            name=f"proxy-channel-worker-{index}",
            daemon=True,
        )
        channel.thread.start()
        started += 1
    if started:
        print(f"[代理通道] 已启动 {started} 条附加代理通道（端口 {LOCAL_PROXY_PORT + 1} 起）", flush=True)
    return started


def apply_proxy_channel_count(count: int) -> dict[str, Any]:
    """按新条数热调整附加通道：增补缺失通道，多余通道由 worker 自行退出，Web 服务不重启。"""
    count = normalize_channel_count(count)
    with channel_state_lock:
        existing = sorted(proxy_channels.keys())
    started = start_proxy_channels(count)
    stopping = [index for index in existing if index >= count]
    message = f"代理状态条数已调整为 {count} 条"
    if started:
        message += f"，新增 {started} 条通道正在后台建立"
    if stopping:
        message += f"，正在关闭 {len(stopping)} 条多余通道"
    log_to_json("INFO", "Proxy", message)
    return {"count": count, "started": started, "stopping": stopping, "message": message}


def _require_channel_index(index: int) -> tuple[int, dict[str, Any]]:
    ui_cfg = load_ui_config()
    count = normalize_channel_count(ui_cfg.get("proxy_channel_count"))
    if index < 0 or index >= count:
        raise ValueError("该通道未启用，请先在代理设置里提高代理状态条数")
    return count, ui_cfg


def _require_extra_channel(index: int) -> tuple[int, dict[str, Any]]:
    count, ui_cfg = _require_channel_index(index)
    if index < 1:
        raise ValueError("主连接请使用顶部的断开连接按钮")
    return count, ui_cfg


def switch_channel_node(index: int, node_id: str) -> dict[str, Any]:
    count, ui_cfg = _require_extra_channel(index)
    if not str(node_id or "").strip():
        raise ValueError("节点 ID 不能为空")
    if index in normalize_channel_index_list(ui_cfg.get("disabled_channel_indexes"), count):
        raise ValueError("该通道已断开，请先重新连接再切换节点")
    with lock:
        nodes = read_nodes()
    node = next((n for n in nodes if str(n.get("id") or "") == str(node_id)), None)
    if node is None:
        raise ValueError("节点不存在或已被移除")
    if node.get("probe_status") != "available":
        raise ValueError("该节点当前不可用，请换一个")
    validate_channel_node_allowed(node, index, ui_cfg)
    if active_openvpn_node_id and active_openvpn_node_id == node_id:
        raise ValueError("该节点正被主连接使用，请换一个")
    with channel_state_lock:
        for other_index, other in proxy_channels.items():
            if other_index != index and other.node_id == node_id:
                raise ValueError(f"该节点已被代理通道 #{other_index + 1} 使用，请换一个")
        channel = proxy_channels.get(index)
        if channel is None:
            raise ValueError("该通道尚未启动，请稍后再试")
        channel.desired_node_id = node_id
        channel.pending_node_id = node_id
        channel.error = ""
        channel.status = "connecting"
        channel.reconnect_requested = True
    log_to_json("INFO", "Proxy", f"通道 {index} 收到手动切换请求：节点 {node_id}")
    return {"index": index, "node_id": node_id}


def set_channel_disabled(index: int, disabled: bool) -> dict[str, Any]:
    count, ui_cfg = _require_extra_channel(index)
    current = normalize_channel_index_list(ui_cfg.get("disabled_channel_indexes"), count)
    updated = [item for item in current if item != index]
    if disabled:
        updated.append(index)
    updated = normalize_channel_index_list(updated, count)
    ui_cfg["disabled_channel_indexes"] = updated
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        write_json(DATA_DIR / "ui_auth.json", ui_cfg)
    with channel_state_lock:
        channel = proxy_channels.get(index)
        if channel is not None:
            channel.reconnect_requested = True
            channel.pending_node_id = ""
            if disabled:
                channel.desired_node_id = ""
    log_to_json(
        "INFO",
        "Proxy",
        f"代理通道 {index} 已{'断开' if disabled else '恢复'}（由面板操作）",
    )
    return {"index": index, "disabled": disabled, "disabled_channel_indexes": updated}


def save_channel_profile(
    index: int,
    alias: Any,
    force_country: Any,
    routing_ip_type: Any,
    node_tag: Any,
    prefer: Any,
    rotate_interval: Any = 0,
    tag_mode: Any = "",
) -> dict[str, Any]:
    count, ui_cfg = _require_channel_index(index)
    ip_type = str(routing_ip_type or "").strip()
    if ip_type not in _CHANNEL_PROFILE_IP_TYPES:
        ip_type = ""
    prefer_value = str(prefer or "").strip()
    if prefer_value not in _CHANNEL_PROFILE_PREFERS:
        prefer_value = ""
    rotate_value = normalize_rotate_minutes(rotate_interval)
    tag_text = _clean_tag_text(node_tag, 64)
    mode_value = str(tag_mode or "").strip().lower()
    if mode_value not in ("any", "chain", "prefer_first"):
        mode_value = ""
    profile = {
        "alias": _clean_channel_text(alias, 20),
        "force_country": normalize_routing_country(force_country),
        "routing_ip_type": "" if ip_type == "all" else ip_type,
        "node_tag": tag_text,
        "tag_mode": mode_value if tag_text else "",
        "prefer": prefer_value,
        "rotate_interval_minutes": rotate_value,
    }
    profiles = normalize_channel_profiles(ui_cfg.get("channel_profiles"), count)
    if not any(profile.values()):
        profiles.pop(str(index), None)
    else:
        profiles[str(index)] = profile
    ui_cfg["channel_profiles"] = profiles
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        write_json(DATA_DIR / "ui_auth.json", ui_cfg)
    with channel_state_lock:
        channel = proxy_channels.get(index)
        if channel is not None:
            channel.alias = profile["alias"]
            channel.reconnect_requested = True
    if index == 0:
        eff, _profile, _ind = effective_channel_config(0, ui_cfg)
        enforce_active_node_allowed_by_routing(eff, "主通道策略已更新")
    log_to_json("INFO", "Proxy", f"通道 {index} 策略已更新：{profile}")
    return {"index": index, "profile": profiles.get(str(index), {})}


def _channel_auth_table(ui_cfg: dict[str, Any]) -> dict[str, Any]:
    raw = ui_cfg.get("channel_proxy_auth")
    return raw if isinstance(raw, dict) else {}


def _normalize_channel_index(value: Any) -> int | None:
    try:
        index = int(value)
    except (TypeError, ValueError):
        return None
    if 0 <= index < MAX_PROXY_CHANNELS:
        return index
    return None


def _parse_allow_networks(raw: Any) -> list:
    """解析通道 IP 白名单；空输入表示关闭白名单，返回空列表。"""
    if isinstance(raw, str):
        parts = re.split(r"[,\s;；，、]+", raw)
    elif isinstance(raw, list):
        parts = [str(x) for x in raw]
    else:
        parts = []
    networks: list = []
    seen: set[str] = set()
    for part in parts:
        token = part.strip()
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            raise ValueError(f"IP 白名单条目无效：{token}")
        key = str(net)
        if key not in seen:
            seen.add(key)
            networks.append(net)
    return networks


def get_channel_auth_config(index: Any) -> dict[str, Any]:
    idx = _normalize_channel_index(index)
    ui_cfg = load_ui_config()
    entry = _channel_auth_table(ui_cfg).get(str(idx)) if idx is not None else None
    if not isinstance(entry, dict):
        entry = {}
    # 兼容旧字段 enabled：旧版本把“鉴权启用”记在 enabled，新版本统一为 external（公网开放）。
    external = bool(entry.get("external", entry.get("enabled", False)))
    # 注意：通道口令只保存 PBKDF2 哈希，不再落盘明文，也不向前端回传明文。
    try:
        networks = _parse_allow_networks(entry.get("allow_ips"))
    except ValueError:
        log_to_json("WARNING", "Proxy", f"通道 #{idx + 1} IP 白名单存在无效条目，已按空名单处理")
        networks = []
    return {
        "external": external,
        "username": str(entry.get("username") or ""),
        "password_hash": str(entry.get("password_hash") or ""),
        "password_set": bool(entry.get("password_hash")),
        "allow_ips": [str(net) for net in networks],
        "networks": networks,
    }


def verify_channel_auth(index: Any, username: str, password: str) -> bool:
    auth = get_channel_auth_config(index)
    if not auth["external"]:
        # 未开放公网：外地来源一律拒绝；回环由 proxy_server 短路免密。
        return False
    if not auth["username"] or not auth["password_hash"]:
        return False
    if not secrets.compare_digest(str(username).encode("utf-8"), auth["username"].encode("utf-8")):
        return False
    return auth_store.verify_hash(auth["password_hash"], str(password or ""))


def save_channel_auth(index: Any, external: Any, username: Any, password: Any, allow_ips: Any = None) -> dict[str, Any]:
    idx = _normalize_channel_index(index)
    if idx is None:
        raise ValueError("缺少有效通道序号")
    external_flag = bool(external)
    uname = _clean_channel_text(username, 32)
    pwd = str(password or "")
    networks = _parse_allow_networks(allow_ips)
    allow_list = [str(net) for net in networks]
    ui_cfg = load_ui_config()
    table = _channel_auth_table(ui_cfg)
    existing = table.get(str(idx))
    if not isinstance(existing, dict):
        existing = {}
    existing_hash = str(existing.get("password_hash") or "")
    new_hash = existing_hash
    if external_flag:
        if not uname:
            raise ValueError("开放公网接入时账号不能为空")
        if not pwd and not existing_hash:
            raise ValueError("开放公网接入时必须设置口令")
        if pwd:
            new_hash = auth_store.hash_password(pwd)
        # 只保存哈希；清除旧版本可能残留的明文字段，不再落盘口令。
        existing.pop("password", None)
        table[str(idx)] = {
            "external": True,
            "username": uname,
            "password_hash": new_hash,
            "allow_ips": allow_list,
        }
    else:
        table.pop(str(idx), None)
    ui_cfg["channel_proxy_auth"] = table
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        write_json(DATA_DIR / "ui_auth.json", ui_cfg)
    log_to_json("INFO", "Proxy", f"通道 #{idx + 1} 公网接入已{'开放（需账号口令）' if external_flag else '关闭（仅本机回环）'}")
    return {
        "channel": idx,
        "external": external_flag,
        "username": uname,
        "password_set": external_flag and bool(new_hash),
        "allow_ips": allow_list if external_flag else [],
    }


def _channel_index_for_port(port: Any) -> int:
    """按监听端口反查所属通道序号；未知端口返回 -1。入口端口归通道，与当前出口节点无关。"""
    if port is None:
        return -1
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return -1
    if port_int == LOCAL_PROXY_PORT:
        return 0
    with channel_state_lock:
        for ch in proxy_channels.values():
            if ch.port == port_int:
                return ch.index
    if LOCAL_PROXY_PORT < port_int < LOCAL_PROXY_PORT + MAX_PROXY_CHANNELS:
        return port_int - LOCAL_PROXY_PORT
    return -1


def _proxy_auth_provider(port: Any = None) -> dict[str, Any]:
    index = _channel_index_for_port(port)
    if index < 0:
        return {"enabled": False, "username": "", "verify": lambda _u, _p: True}
    auth = get_channel_auth_config(index)
    if auth["external"]:
        networks = auth["networks"]

        def _source_allowed(ip: str | None) -> bool:
            if not networks:
                return True
            try:
                addr = ipaddress.ip_address(ip or "")
            except ValueError:
                return False
            return any(addr in net for net in networks)

        return {
            "enabled": True,
            "username": auth["username"],
            "verify": lambda u, p: verify_channel_auth(index, u, p),
            "source_allowed": _source_allowed,
        }
    # 未开放公网：拒绝外地来源；回环由 proxy_server 短路免密。
    return {"enabled": True, "username": "", "verify": lambda _u, _p: False}


def register_proxy_auth_provider() -> None:
    proxy_server.set_proxy_auth_provider(_proxy_auth_provider)


def probe_all_proxy_channels() -> list[dict[str, Any]]:
    """Probe the exit IP of every enabled proxy port (channel 0 first)."""
    ui_cfg = load_ui_config()
    count = normalize_channel_count(ui_cfg.get("proxy_channel_count"))
    disabled = normalize_channel_index_list(ui_cfg.get("disabled_channel_indexes"), count)
    indexes = [index for index in range(count) if index not in disabled]

    results: dict[int, dict[str, Any]] = {}

    def probe(index: int) -> None:
        try:
            result = check_proxy_health(proxy_port=LOCAL_PROXY_PORT + index, dev=f"tun{index}")
            results[index] = {
                "index": index,
                "port": LOCAL_PROXY_PORT + index,
                "ok": bool(result.get("ok")),
                "ip": result.get("ip", ""),
                "latency_ms": result.get("latency_ms", 0),
                "error": result.get("error", ""),
            }
        except Exception as exc:  # never let one channel break the whole probe
            results[index] = {
                "index": index,
                "port": LOCAL_PROXY_PORT + index,
                "ok": False,
                "ip": "",
                "latency_ms": 0,
                "error": str(exc),
            }

    threads = [threading.Thread(target=probe, args=(index,), daemon=True) for index in indexes]
    for thread in threads:
        thread.start()
    deadline = time.time() + 40
    for thread in threads:
        thread.join(max(0.1, deadline - time.time()))

    ordered: list[dict[str, Any]] = []
    for index in range(count):
        if index in results:
            ordered.append(results[index])
        elif index in disabled:
            ordered.append({
                "index": index,
                "port": LOCAL_PROXY_PORT + index,
                "ok": False,
                "ip": "",
                "latency_ms": 0,
                "error": "已手动断开",
                "disabled": True,
            })
    return ordered


def shutdown_proxy_channels() -> None:
    with channel_state_lock:
        channels = list(proxy_channels.values())
    for channel in channels:
        channel.stop_event.set()
    for channel in channels:
        stop_proxy_channel(channel)


def connection_ready_for_ui(state: dict[str, Any] | None = None) -> bool:
    current = get_state() if state is None else state
    return bool(
        active_openvpn_node_id
        and active_openvpn_running()
        and current.get("tunnel_ready")
        and current.get("proxy_ready")
        and current.get("proxy_ok")
        and not current.get("is_connecting")
    )

def channel_in_use_node_ids() -> set[str]:
    """正在被某条代理通道使用的节点。这些节点不能重复探测，也不能被判成不可用。

    这里故意不加 channel_state_lock：调用方可能已经持有该锁（start_proxy_channels /
    proxy_channel_worker），重复获取会死锁；读取几个属性字段本身也不需要互斥。
    """
    used: set[str] = set()
    for channel in list(proxy_channels.values()):
        status = getattr(channel, "status", "")
        if status in ("idle", "disabled"):
            continue
        node_id = getattr(channel, "node_id", "") or getattr(channel, "pending_node_id", "")
        if node_id:
            used.add(str(node_id))
    return used


def node_in_use(node: dict[str, Any], used: set[str] | None = None) -> bool:
    if not node:
        return False
    if node.get("active") and active_openvpn_running():
        return True
    pool = channel_in_use_node_ids() if used is None else used
    return str(node.get("id") or "") in pool


def sort_all_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    used = channel_in_use_node_ids()

    def display_key(node: dict[str, Any]) -> tuple:
        in_use = str(node.get("id") or "") in used
        status = "available" if (node.get("active") or in_use) else node.get("probe_status")
        rank = {"available": 0, "testing": 1, "unavailable": 3}.get(status, 2)
        country = str(node.get("country_short") or node.get("country") or "~").upper()
        return (rank, country, not in_use, parse_int(node.get("latency_ms")) or 999999, str(node.get("id") or ""))

    return sorted(nodes, key=display_key)


def enrich_stored_nodes() -> int:
    """Enrich every listed IP, then merge only metadata into the latest state."""
    with lock:
        snapshot = read_nodes()
        initial = read_json(STATE_FILE, {})
    exit_ip = vpn_utils.public_ip(initial.get("proxy_ip")) if initial.get("proxy_ok") else ""
    if exit_ip:
        snapshot.insert(0, {"ip": exit_ip})
    changed = 0
    # Publish small groups while the rest are looking up. Network I/O stays outside the state lock.
    for offset in range(0, len(snapshot), 8):
        if service_stopping.is_set():
            break
        group = snapshot[offset:offset + 8]
        vpn_utils.enrich_ip_info(group)
        by_id = {node["id"]: node for node in group if node.get("id") and node.get("ip_type")}
        with lock:
            if exit_ip and offset == 0:
                latest = read_json(STATE_FILE, {})
                info = {key: group[0][key] for key in ("ip", *IP_ENRICHMENT_FIELDS) if key in group[0]}
                if latest.get("proxy_ok") and latest.get("proxy_ip") == exit_ip and latest.get("exit_ip_info") != info:
                    set_state(exit_ip_info=info)
            if not by_id:
                continue
            current_nodes = read_nodes()
            updated = 0
            for node in current_nodes:
                incoming = by_id.get(node.get("id"))
                if not incoming or incoming.get("ip") != node.get("ip"):
                    continue
                for key in IP_ENRICHMENT_FIELDS:
                    if key in incoming and node.get(key) != incoming[key]:
                        node[key] = incoming[key]
                        updated += 1
            if updated:
                write_json(NODES_FILE, sort_all_nodes(current_nodes))
                verified_node_wakeup.set()
                changed += updated
    return changed


def ip_enrichment_loop() -> None:
    while not service_stopping.is_set():
        ip_enrichment_wakeup.clear()
        try:
            enrich_stored_nodes()
        except Exception as exc:
            log_to_json("WARNING", "Main", f"后台识别 IP 类型失败: {exc}")
        if not service_stopping.is_set():
            ip_enrichment_wakeup.wait(300)


def apply_routing_filters(
    nodes: list[dict[str, Any]],
    ui_cfg: dict[str, Any],
    include_unknown_ip_type: bool = False,
) -> list[dict[str, Any]]:
    candidates = list(nodes)
    routing_mode = ui_cfg.get("routing_mode", "auto")
    target_country = ui_cfg.get("force_country", "")

    if routing_mode == "fixed_region" and target_country:
        candidates = [
            n for n in candidates
            if country_matches(n.get("country"), target_country, n.get("country_short"))
        ]
    elif routing_mode == "favorites":
        fav_ids = set(ui_cfg.get("favorite_node_ids", []))
        candidates = [n for n in candidates if n.get("id") in fav_ids]

    routing_ip_type = ui_cfg.get("routing_ip_type", "all")
    return [n for n in candidates if matches_routing_ip_type(n, routing_ip_type, include_unknown_ip_type)]


def matches_routing_ip_type(node: dict[str, Any], mode: str, include_unknown: bool = False) -> bool:
    ip_type = node.get("ip_type")
    if include_unknown and ip_type in (None, "", "unknown"):
        return True
    if mode == "residential":
        return ip_type in {"residential", "mobile"} and node.get("ip_type_confidence") in {"medium", "high"}
    if mode == "hosting":
        return ip_type == "hosting"
    return True


def normalized_country_name(country: Any, code: Any = "") -> str:
    return vpn_utils.country_to_zh(country, code)

def split_routing_countries(value: Any) -> list[str]:
    """拆分固定国家字段：支持 "US,JP"、"美国 日本" 这类多值写法，保序去重。"""
    text = str(value or "").strip()
    if not text:
        return []
    parts = [p for p in re.split(r"[\s,，;；/|]+", text) if p]
    seen: set[str] = set()
    ordered: list[str] = []
    for part in parts:
        key = part.casefold()
        if key in seen:
            continue
        seen.add(key)
        ordered.append(part)
    return ordered


def normalize_single_routing_country(value: Any, nodes: list[dict[str, Any]] | None = None) -> str:
    target = str(value or "").strip()
    if not target:
        return ""
    upper = target.upper()
    if re.fullmatch(r"[A-Z]{2}", upper):
        return upper
    normalized_target = normalized_country_name(target).casefold()
    for node in nodes if nodes is not None else read_nodes():
        code = str(node.get("country_short") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            continue
        if normalized_country_name(node.get("country"), code).casefold() == normalized_target:
            return code
    return target


def normalize_routing_country(value: Any, nodes: list[dict[str, Any]] | None = None) -> str:
    parts = split_routing_countries(value)
    if not parts:
        return ""
    pool = nodes if nodes is not None else read_nodes()
    normalized = [normalize_single_routing_country(part, pool) for part in parts]
    return ",".join(dict.fromkeys([item for item in normalized if item]))

def country_matches(
    node_country: Any,
    target_country: Any,
    node_country_short: Any = "",
) -> bool:
    targets = split_routing_countries(target_country)
    if not targets:
        return False
    return any(country_matches_single(node_country, item, node_country_short) for item in targets)


def country_matches_single(
    node_country: Any,
    target_country: Any,
    node_country_short: Any = "",
) -> bool:
    target = str(target_country or "").strip()
    if not target:
        return False
    target_upper = target.upper()
    if re.fullmatch(r"[A-Z]{2}", target_upper):
        if str(node_country_short or "").strip().upper() == target_upper:
            return True
        return normalized_country_name(node_country, node_country_short).casefold() == normalized_country_name(target, target_upper).casefold()
    return normalized_country_name(node_country, node_country_short).casefold() == normalized_country_name(target).casefold()

def probe_priority_key(node: dict[str, Any]) -> tuple[int, int, int, int]:
    ping = parse_int(node.get("ping")) or 999999
    return (
        ping,
        -parse_int(node.get("score")),
        -parse_int(node.get("speed")),
        parse_int(node.get("sessions")),
    )

def current_fixed_node_id(ui_cfg: dict[str, Any]) -> str:
    if active_openvpn_node_id:
        return active_openvpn_node_id
    nodes = read_nodes()
    active_node = next((n for n in nodes if n.get("active") and n.get("id")), None)
    if active_node:
        return str(active_node.get("id") or "")
    return str(ui_cfg.get("fixed_node_id") or "").strip()

def validate_node_allowed_by_routing(node: dict[str, Any], ui_cfg: dict[str, Any]) -> None:
    routing_mode = ui_cfg.get("routing_mode", "auto")
    node_id = str(node.get("id") or "")

    if routing_mode == "fixed_region":
        target_country = ui_cfg.get("force_country", "")
        if target_country and not country_matches(node.get("country"), target_country, node.get("country_short")):
            raise RuntimeError(f"当前已锁定国家【{target_country}】，不能连接其他国家节点")
    elif routing_mode == "favorites":
        fav_ids = set(ui_cfg.get("favorite_node_ids", []))
        if node_id not in fav_ids:
            raise RuntimeError("当前处于仅用收藏模式，不能连接未收藏节点")

    routing_ip_type = ui_cfg.get("routing_ip_type", "all")
    if not matches_routing_ip_type(node, routing_ip_type):
        if routing_ip_type == "residential":
            raise RuntimeError("当前已锁定住宅 IP 出站，需要中高置信度的住宅或移动节点")
        raise RuntimeError("当前已锁定机房 IP 出站，不能连接非机房节点")

def enforce_active_node_allowed_by_routing(ui_cfg: dict[str, Any], reason: str = "路由规则已更新") -> str | None:
    active_id = active_openvpn_node_id
    if not active_id:
        return None

    nodes = read_nodes()
    active_node = next((item for item in nodes if item.get("id") == active_id), None)
    if not active_node:
        clear_active_connection_state(f"{reason}，当前活动节点已不在节点列表中，已断开连接")
        return "当前活动节点已不在节点列表中，已断开连接"

    try:
        validate_node_allowed_by_routing(active_node, ui_cfg)
        return None
    except Exception as exc:
        msg = f"{reason}，当前活动节点 {active_id} 不符合新规则，已断开连接: {exc}"
        print(f"[路由规则] {msg}", flush=True)
        log_to_json("WARNING", "Routing", msg)
        clear_active_connection_state(msg)

        if ui_cfg.get("connection_enabled", True) and ui_cfg.get("routing_mode") != "fixed_ip":
            threading.Thread(target=auto_switch_node, daemon=True).start()
        return msg


def enforce_channels_allowed_by_routing(ui_cfg: dict[str, Any], reason: str = "路由规则已更新") -> None:
    """全局规则变更后，按各通道生效策略重算：不合规的活动通道断开并触发重选。"""
    nodes = read_nodes()
    offenders: list[tuple[int, ProxyChannel, str, Exception]] = []
    with channel_state_lock:
        for index, channel in list(proxy_channels.items()):
            node_id = str(channel.node_id or "")
            if not node_id:
                continue
            active_node = next((item for item in nodes if item.get("id") == node_id), None)
            try:
                if active_node is None:
                    raise RuntimeError("活动节点已不在节点列表中")
                validate_channel_node_allowed(active_node, index, ui_cfg)
            except Exception as exc:
                offenders.append((index, channel, node_id, exc))
    for index, channel, node_id, exc in offenders:
        msg = f"{reason}，通道 #{index + 1} 节点 {node_id} 不符合新规则，正在重选: {exc}"
        log_to_json("WARNING", "Routing", msg)
        stop_proxy_channel(channel)
        with channel_state_lock:
            channel.desired_node_id = ""
            channel.reconnect_requested = True
        channel.set_status("error", msg[:300], node_id=node_id)


def reconnect_fixed_node_if_needed(ui_cfg: dict[str, Any]) -> bool:
    if ui_cfg.get("routing_mode") != "fixed_ip" or active_openvpn_running():
        return False
    target_id = current_fixed_node_id(ui_cfg)
    if not target_id:
        return False
    nodes = read_nodes()
    if not any(n.get("id") == target_id for n in nodes):
        return False

    print(f"[维护线程] 固定 IP 模式下 OpenVPN 未运行，正在重新拉起同一节点: {target_id}", flush=True)
    try:
        connect_node(target_id)
        return active_openvpn_running()
    except Exception as e:
        print(f"[维护线程] 重新拉起固定节点 {target_id} 失败: {e}", flush=True)
        return False

active_test_indexes = set()
test_indexes_lock = threading.Lock()

def get_free_test_index() -> int:
    # 通道占用 tun0..tun(MAX_PROXY_CHANNELS-1)，测试网卡从通道编号之后起分配，避免撞号。
    with test_indexes_lock:
        for idx in range(MAX_PROXY_CHANNELS, MAX_PROXY_CHANNELS + 80):
            if idx not in active_test_indexes:
                active_test_indexes.add(idx)
                return idx
        raise RuntimeError("没有可用的 OpenVPN 测试网卡编号，请稍后重试")

def release_test_index(idx: int) -> None:
    with test_indexes_lock:
        active_test_indexes.discard(idx)

def test_config_path(node_id: str) -> Path:
    safe_id = safe_name(node_id)
    return CONFIG_DIR / f".test_{safe_id}_{uuid.uuid4().hex}.ovpn"

def test_node_by_id(node_id: str) -> dict[str, Any]:
    results = test_multiple_nodes([node_id])
    if not results:
        raise NodeNotReady("节点已移除、已连接或正在切换")
    return next((node for node in read_nodes() if node.get("id") == node_id), results[0])

def is_systemic_probe_failure(message: Any) -> bool:
    normalized = str(message or "").lower()
    return any(
        token in normalized
        for token in (
            "err_ovpn_cmd_not_found",
            "err_ovpn_permission_denied",
            "err_ovpn_tun_not_available",
            "no such file or directory",
            "cannot open tun/tap dev",
            "cannot allocate tun",
        )
    )

def _probe_error_code(message: str) -> int | None:
    m = re.search(r"错误代码\s*(\d+)", str(message or ""))
    return int(m.group(1)) if m else None

def _probe_retryable(message: str) -> bool:
    return _probe_error_code(message) in PROBE_RETRYABLE_CODES

def probe_candidate(n_info: dict[str, Any]) -> dict[str, Any]:
    node_id = n_info["id"]
    config_text = n_info.get("config_text") or ""
    h = str(n_info.get("remote_host") or n_info.get("ip"))
    p = parse_int(n_info.get("remote_port"))

    temp_path = test_config_path(node_id)
    try:
        CONFIG_DIR.mkdir(exist_ok=True, parents=True)
        write_private_text(temp_path, config_text)
    except Exception as e:
        return {
            "id": node_id,
            "latency_ms": 0,
            "probe_status": "unavailable",
            "probe_message": f"Failed to write configuration: {e}",
            "probed_at": time.time(),
        }

    latency = vpn_utils.ping_latency_ms(h, p)
    tun_idx = None
    ok = False
    message = ""
    try:
        tun_idx = get_free_test_index()
        dev_name = f"tun{tun_idx}"
        attempts = PROBE_MAX_RETRIES + 1
        for attempt in range(attempts):
            ok, message, _ = run_openvpn_until_ready(
                str(temp_path), keep_alive=False, route_nopull=True,
                timeout=PROBE_HANDSHAKE_TIMEOUT_SECONDS, dev=dev_name,
            )
            if ok or attempt == attempts - 1 or not _probe_retryable(message):
                break
            if service_stopping.wait(PROBE_RETRY_DELAY_SECONDS):
                message = "服务正在停止"
                break
    finally:
        if tun_idx is not None:
            release_test_index(tun_idx)
        try:
            if temp_path.exists():
                temp_path.unlink()
        except Exception:
            pass

    return {
        "id": node_id,
        "ip": n_info.get("ip") or h,
        "remote_host": h,
        "remote_port": p,
        "latency_ms": latency,
        "probe_status": "available" if ok else "unavailable",
        "probe_message": message,
        "probed_at": time.time(),
    }

def test_multiple_nodes(node_ids: list[str], *, workers: int | None = None) -> list[dict[str, Any]]:
    # Only mark a row as testing when a worker is actually available for it.
    remaining = iter(dict.fromkeys(node_ids))
    results: list[dict[str, Any]] = []
    system_error = ""
    worker_count = workers or NODE_PROBE_WORKERS
    # 被代理通道占用的节点：同一份配置二次握手会被服务端拒绝（ERR_OVPN_AUTH_FAILED），
    # 探测它只会把正在工作的节点误标成不可用，所以整轮都跳过。
    in_use_ids = channel_in_use_node_ids()
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
        pending: dict[concurrent.futures.Future, str] = {}
        while True:
            if not system_error and not service_stopping.is_set():
                with lock:
                    nodes = read_nodes()
                    by_id = {n["id"]: n for n in nodes}
                    batch = []
                    while len(pending) + len(batch) < worker_count:
                        nid = next(remaining, None)
                        if nid is None:
                            break
                        node = by_id.get(nid)
                        if node is None or nid == connecting_node_id or (nid == active_openvpn_node_id and active_openvpn_running()) or nid in in_use_ids:
                            continue
                        node.update(probe_status="testing", probe_message="正在检测节点连通性…", active=False)
                        batch.append(node)
                    if batch:
                        write_json(NODES_FILE, sort_all_nodes(nodes))
                for node in batch:
                    pending[pool.submit(probe_candidate, node)] = node["id"]
            if not pending:
                break
            finished, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in finished:
                nid = pending.pop(future)
                try:
                    result = future.result()
                except Exception as exc:
                    result = dict(id=nid, probe_status="unavailable", probe_message=str(exc), latency_ms=0)
                result["probed_at"] = time.time()
                if is_systemic_probe_failure(result.get("probe_message")):
                    system_error = result["probe_message"]
                with lock:
                    nodes = read_nodes()
                    current = next((n for n in nodes if n["id"] == nid), None)
                    if current is not None and nid != connecting_node_id and nid not in in_use_ids and not (nid == active_openvpn_node_id and active_openvpn_running()):
                        current.update(result)
                        write_json(NODES_FILE, sort_all_nodes(nodes))
                results.append(result)
                if result["probe_status"] == "available":
                    verified_node_wakeup.set()
    if system_error:
        log_to_json("ERROR", "VPN", f"系统级 OpenVPN 故障，已暂停本轮检测：{system_error}")
    return results


def cancel_background_refill() -> None:
    background_refill_cancel_event.set()

def schedule_background_refill() -> bool:
    global background_refill_thread
    with background_refill_lock:
        if background_refill_thread is not None and background_refill_thread.is_alive():
            return False
        background_refill_cancel_event.clear()

        def refill_worker() -> None:
            global background_refill_thread
            try:
                for delay in (60, 120, 300):
                    if background_refill_cancel_event.wait(delay):
                        return
                    ui_cfg = load_ui_config()
                    if not ui_cfg.get("connection_enabled", True):
                        return
                    try:
                        maintain_valid_nodes(force=False)
                    except Exception as exc:
                        log_to_json("WARNING", "Main", f"后台节点补齐失败: {exc}")
                    if active_openvpn_running():
                        return
            finally:
                with background_refill_lock:
                    if background_refill_thread is threading.current_thread():
                        background_refill_thread = None

        background_refill_thread = threading.Thread(
            target=refill_worker,
            name="vpngate-node-refill",
            daemon=True,
        )
        background_refill_thread.start()
        return True

def auto_switch_node(attempt: int = 0) -> None:
    if attempt >= 3:
        print("[自动切换] 连续切换失败已达 3 次，停止切换以防止主线程死锁，将在后台重新加载节点...", flush=True)
        if schedule_background_refill():
            log_to_json("INFO", "Main", "连续自动切换失败，已启动唯一后台节点补齐任务")
        return
        
    ui_cfg = load_ui_config()
    connection_enabled = ui_cfg.get("connection_enabled", True)
    if not connection_enabled:
        print("[自动切换] 连接已禁用，不进行自动切换。", flush=True)
        return

    eff, primary_profile, _ind = effective_channel_config(0, ui_cfg)
    routing_mode = eff.get("routing_mode", "auto")
    target_country = eff.get("force_country", "")

    if routing_mode == "fixed_ip":
        print("[自动切换] 当前处于固定 IP 模式，不进行自动连接或切换。", flush=True)
        return

    # Find the next best available node
    with lock:
        nodes = read_nodes()
        channel_usage = proxy_channel_node_usage()
        candidates = [
            n for n in nodes
            if n.get("probe_status") == "available"
            and not n.get("active")
            and str(n.get("id") or "") not in channel_usage
            and node_matches_tag(n, primary_profile["node_tag"])
        ]
        candidates = apply_routing_filters(candidates, eff)

        candidates.sort(key=channel_prefer_key(primary_profile["prefer"]))
        
    if candidates:
        next_node = candidates[0]
        msg = f"当前连接已失效或代理连通性检测失败，正在自动切换至最佳备用节点: {next_node['id']}"
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("INFO", "VPN", msg)
        try:
            connect_node(next_node["id"])
        except Exception as e:
            err_msg = f"切换到备用节点 {next_node['id']} 失败: {e}，将尝试下一个..."
            print(f"[自动切换] {err_msg}", flush=True)
            log_to_json("WARNING", "VPN", err_msg)
            auto_switch_node(attempt + 1)
    else:
        msg = "没有可用的备选节点，将自动断开并清理当前连接状态，同时在后台异步获取新节点..."
        if routing_mode == "fixed_region" and target_country:
            msg = f"没有可用的【{target_country}】备选节点，已断开连接，将在后台持续尝试获取新节点..."
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("WARNING", "VPN", msg)
        clear_active_connection_state(msg)
        if schedule_background_refill():
            log_to_json("INFO", "Main", "已启动唯一后台节点补齐任务")

def recover_after_manual_connect_failure(previous_node_id: str) -> None:
    if active_openvpn_running():
        return

    if previous_node_id:
        try:
            log_to_json("WARNING", "VPN", f"手动切换失败，正在恢复原节点: {previous_node_id}")
            connect_node(previous_node_id)
            return
        except Exception as exc:
            log_to_json("ERROR", "VPN", f"恢复原节点 {previous_node_id} 失败: {exc}")

    ui_cfg = load_ui_config()
    if ui_cfg.get("connection_enabled", True) and ui_cfg.get("routing_mode") != "fixed_ip":
        auto_switch_node()

def connect_node(node_id: str, *, automatic: bool = False) -> str:
    global active_openvpn_process, active_openvpn_node_id
    global last_active_ping_time, last_active_latency
    global consecutive_proxy_failures, last_proxy_failure_node_id
    node_id = str(node_id or "").strip()
    if not node_id:
        raise ValueError("Node id is required")

    with lock:
        node = next((item for item in read_nodes() if item.get("id") == node_id), None)
        if not node or node.get("probe_status") != "available":
            raise NodeNotReady("该节点还没有通过检测，请选择已可用的节点")
        ui_cfg = load_ui_config()
        eff, _primary_profile, _ind = effective_channel_config(0, ui_cfg)
        if automatic and (not ui_cfg.get("connection_enabled", True) or active_openvpn_running()):
            raise ConnectionCancelled("连接状态已改变")
        if automatic and eff.get("routing_mode") == "fixed_ip" and eff.get("fixed_node_id") != node_id:
            raise ConnectionCancelled("固定节点已改变")
        validate_channel_node_allowed(node, 0, ui_cfg)
        used_by = proxy_channel_node_usage().get(node_id) or []
        if used_by:
            raise ValueError(f"该节点正被代理通道 #{used_by[0] + 1} 使用，请先切换该通道")
        token, cancel_event = begin_connection_attempt(node_id)
    stopped_existing = False
    previous_node_id = ""
    try:
        set_state(
            is_connecting=True,
            pending_node_id=node_id,
            active_node_latency="正在连接",
            last_check_message=f"正在初始化连接配置: {node_id}",
        )
        log_to_json("INFO", "VPN", f"开始连接节点: {node_id}")

        auth_file = DATA_DIR / "ui_auth.json"
        with lock:
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            if active_openvpn_running():
                previous_node_id = active_openvpn_node_id
            if not automatic:
                ui_cfg = load_ui_config()
                ui_cfg["connection_enabled"] = True
                write_json(auth_file, ui_cfg)

        set_state(active_node_latency="写入配置", last_check_message="正在写入 OpenVPN 节点配置文件...")
        config_path = Path(node["config_file"])
        try:
            CONFIG_DIR.mkdir(exist_ok=True, parents=True)
            write_private_text(config_path, node.get("config_text") or "")
        except Exception as e:
            raise RuntimeError(f"Failed to write configuration: {e}")

        probed_at = float(node.get("probed_at", 0) or 0)
        should_preflight = (
            SWITCH_PREFLIGHT_MAX_AGE_SECONDS > 0
            and bool(previous_node_id)
            and previous_node_id != node_id
            and time.time() - probed_at > SWITCH_PREFLIGHT_MAX_AGE_SECONDS
        )
        if should_preflight:
            set_state(active_node_latency="切换预检", last_check_message="正在保持当前连接并预检目标节点...")
            test_index = None
            try:
                test_index = get_free_test_index()
                preflight_ok, preflight_message, _ = run_openvpn_until_ready(
                    str(config_path),
                    keep_alive=False,
                    route_nopull=True,
                    timeout=PROBE_HANDSHAKE_TIMEOUT_SECONDS,
                    dev=f"tun{test_index}",
                    cancel_event=cancel_event,
                    track_pending=True,
                )
            finally:
                if test_index is not None:
                    release_test_index(test_index)
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            if not preflight_ok:
                with lock:
                    current_nodes = read_nodes()
                    failed_node = next((item for item in current_nodes if item.get("id") == node_id), None)
                    if failed_node:
                        failed_node["probe_status"] = "unavailable"
                        failed_node["probe_message"] = preflight_message
                        failed_node["probed_at"] = time.time()
                        write_json(NODES_FILE, sort_all_nodes(current_nodes))
                raise RuntimeError(f"目标节点预检失败，已保留当前连接: {preflight_message}")

        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        set_state(active_node_latency="清理连接", last_check_message="目标节点可用，正在关闭旧的 VPN 连接及网卡...")
        stop_active_openvpn()
        stopped_existing = True
        set_state(tunnel_ready=False, proxy_ready=False, proxy_ok=False)

        set_state(active_node_latency="启动核心", last_check_message="正在启动 OpenVPN Core 核心服务并建立连接...")
        ok, message, process = run_openvpn_until_ready(
            str(config_path),
            keep_alive=True,
            route_nopull=True,
            cancel_event=cancel_event,
            track_pending=True,
        )
        if not connection_attempt_is_current(token, cancel_event):
            stop_process(process)
            raise ConnectionCancelled("连接操作已取消")
        if not ok or process is None:
            try:
                if config_path.exists():
                    config_path.unlink()
            except Exception:
                pass
            with lock:
                current_nodes = read_nodes()
                for item in current_nodes:
                    item["active"] = False
                    if item.get("id") == node_id:
                        item.update(probe_status="unavailable", probe_message=message)
                write_json(NODES_FILE, sort_all_nodes(current_nodes))
            log_to_json("ERROR", "VPN", f"连接节点 {node_id} 失败: {message}")
            print(f"[连接核心失败] 无法与 VPN 节点 {node_id} 建立隧道连接！详情: {message}", flush=True)
            raise RuntimeError(message)
            
        with lock:
            if not connection_attempt_is_current(token, cancel_event):
                stop_process(process)
                raise ConnectionCancelled("连接操作已取消")
            active_openvpn_process = process
            active_openvpn_node_id = node_id
        set_state(tunnel_ready=True, proxy_ready=False)
        
        set_state(active_node_latency="配置路由", last_check_message="正在配置策略路由规则与流量转发...")
        with policy_routing_lock:
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            routing_ready = setup_policy_routing("tun0")
        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        
        last_active_ping_time = time.time()
        last_active_latency = 0
        
        set_state(active_node_latency="测试延迟", last_check_message="正在直连测试代理出口延迟与可用性...")
        try:
            ip = node.get("ip") or node.get("remote_host")
            port = parse_int(node.get("remote_port"))
            latency = vpn_utils.ping_latency_ms(ip, port)
            if latency > 0:
                last_active_latency = latency
        except Exception:
            pass
        
        set_state(last_check_message="正在测试本地代理出站联通性与出口 IP...")
        res = check_proxy_health()
        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        if not res["ok"]:
            route_note = "；策略路由配置失败" if not routing_ready else ""
            raise RuntimeError(f"VPN 隧道已建立但代理出口不可用{route_note}: {res.get('error', '未知错误')}")

        latency_str = f"{last_active_latency} ms" if last_active_latency > 0 else "检测超时"
        with lock:
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            latest_ui_cfg = load_ui_config()
            validate_node_allowed_by_routing(node, latest_ui_cfg)
            if not latest_ui_cfg.get("connection_enabled", True):
                raise ConnectionCancelled("连接已停用")
            if latest_ui_cfg.get("routing_mode") == "fixed_ip":
                latest_ui_cfg["fixed_node_id"] = node_id
            current_nodes = read_nodes()
            for item in current_nodes:
                item["active"] = item.get("id") == node_id
                if item["active"]:
                    item["probe_status"] = "available"
                    item["probed_at"] = time.time()
                    _ph = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
                    item["probe_message"] = f"主连接正在使用该节点，HTTP 代理 http://{_ph}:{LOCAL_PROXY_PORT}"
            write_json(NODES_FILE, sort_all_nodes(current_nodes))
            write_json(auth_file, latest_ui_cfg)
            consecutive_proxy_failures = 0
            last_proxy_failure_node_id = node_id
            set_state(
                active_openvpn_node_id=node_id,
                is_connecting=False,
                pending_node_id="",
                last_check_message=f"已连接节点 {node_id}",
                active_node_latency=latency_str,
                proxy_ok=True,
                tunnel_ready=True,
                proxy_ready=True,
                proxy_ip=res["ip"],
                proxy_latency_ms=res["latency_ms"],
                proxy_error="",
            )
        log_to_json("INFO", "VPN", f"节点 {node_id} 连接成功，出口网卡 tun0 已启用")
        cancel_background_refill()
        return f"已连接节点 {node_id}"
    except ConnectionCancelled:
        if stopped_existing:
            stop_active_openvpn()
        # 取消不是故障：状态文案回到中性，避免残留「正在建立连接」之类的旧描述
        set_state(is_connecting=False, pending_node_id="", active_node_latency="无活动连接", last_check_message="连接已取消")
        raise
    except Exception as exc:
        if stopped_existing or (active_openvpn_node_id == node_id and not active_openvpn_running()):
            with lock:
                current_nodes = read_nodes()
                failed_node = next((item for item in current_nodes if item.get("id") == node_id), None)
                if failed_node:
                    failed_node["probe_status"] = "unavailable"
                    failed_node["probe_message"] = str(exc)
                    failed_node["probed_at"] = time.time()
                    write_json(NODES_FILE, sort_all_nodes(current_nodes))
            clear_active_connection_state(f"连接失败: {exc}")
        else:
            set_state(is_connecting=False, pending_node_id="", last_check_message=f"连接失败: {exc}")
        raise
    finally:
        finish_connection_attempt(token, cancel_event)
        set_state(pending_node_id="")

def reset_cached_probe_results() -> str:
    """Remember a useful first candidate, but never advertise yesterday's result as live."""
    with lock:
        nodes = read_nodes()
        if not nodes:
            return ""
        preferred = min(nodes, key=lambda n: (not n.get("active"), n.get("probe_status") != "available", probe_priority_key(n)))
        for node in nodes:
            node.update(active=False, probe_status="not_checked", probed_at=0, latency_ms=0, probe_message="")
        write_json(NODES_FILE, sort_all_nodes(nodes))
        return preferred["id"]


def start_bootstrap_probe(preferred: str) -> tuple[str, threading.Thread | None]:
    cfg = load_ui_config()
    if not cfg.get("connection_enabled", True):
        return "", None
    nodes = read_nodes()
    if not nodes:
        for path in (API_CACHE_FILE, BUNDLED_SNAPSHOT_FILE):
            try:
                nodes = rows_to_candidates(parse_vpngate_rows(read_snapshot_file(path)), load_blacklist())
            except (OSError, ValueError):
                continue
            if nodes:
                break
    nodes = filter_candidates_by_discovery_countries(nodes, cfg.get("discovery_countries"))
    nodes = apply_routing_filters(nodes, cfg, include_unknown_ip_type=True)
    if cfg.get("routing_mode") == "fixed_ip":
        nodes = [n for n in nodes if n["id"] == cfg.get("fixed_node_id")]
    if not nodes:
        return "", None
    node = min(nodes, key=lambda n: (n["id"] != preferred, probe_priority_key(n)))
    with lock:
        stored = read_nodes()
        if not any(n["id"] == node["id"] for n in stored):
            write_json(NODES_FILE, sort_all_nodes([*stored, node]))
    worker = threading.Thread(target=test_multiple_nodes, args=([node["id"]],), name="first-node-probe", daemon=True)
    worker.start()
    return node["id"], worker


def connect_first_verified() -> None:
    tried: set[str] = set()
    while not service_stopping.is_set():
        with lock:
            cfg = load_ui_config()
            if not cfg.get("connection_enabled", True) or active_openvpn_running() or is_connecting:
                return
            ready = [n for n in read_nodes() if n.get("probe_status") == "available" and n["id"] not in tried]
            ready = apply_routing_filters(ready, cfg)
            if cfg.get("routing_mode") == "fixed_ip":
                ready = [n for n in ready if n["id"] == cfg.get("fixed_node_id")]
            if not ready:
                return
            nid = min(ready, key=lambda n: (parse_int(n.get("latency_ms")) or 999999, n["id"]))["id"]
        tried.add(nid)
        try:
            connect_node(nid, automatic=True)
            return
        except ConnectionCancelled:
            return
        except Exception as exc:
            log_to_json("WARNING", "VPN", f"自动连接 {nid} 失败：{exc}")


def first_connection_loop() -> None:
    while not service_stopping.is_set():
        verified_node_wakeup.wait()
        verified_node_wakeup.clear()
        try:
            connect_first_verified()
        except Exception as exc:
            log_to_json("ERROR", "VPN", f"自动连接失败：{exc}")


def maintain_valid_nodes(force: bool = False, *, startup_preference: str | None = None) -> str:
    ensure_dirs()
    if not maintenance_lock.acquire(blocking=False):
        return "节点维护任务正在运行"
    seed_id, seed_thread = "", None
    try:
        set_state(scan_phase="fetching", scan_message="正在获取订阅节点")
        if startup_preference is not None:
            seed_id, seed_thread = start_bootstrap_probe(startup_preference)
        try:
            candidates = fetch_candidates()
        except Exception as exc:
            set_state(last_fetch_at=time.time(), last_fetch_status="error", last_fetch_message=str(exc),
                      scan_phase="error", scan_message=f"订阅获取失败：{exc}")
            return "没有拉取到新节点"
        if not candidates:
            set_state(scan_phase="empty", scan_message="当前订阅范围没有候选节点")
            return "没有拉取到新节点"

        with lock:
            previous = {n["id"]: n for n in read_nodes()}
            # A connection or the independent bootstrap probe may finish while the feed is loading.
            live_id = active_openvpn_node_id if active_openvpn_running() else ""
            # 正在使用的节点（主连接 + 各附加通道）必须原样保留：新列表里没有它时，
            # 面板仍要能显示国家与地址，探测也不能把它判成不可用。
            protected = {live_id, connecting_node_id, seed_id} | channel_in_use_node_ids()
            protected.discard("")
            merged = {nid: previous[nid] for nid in protected if nid in previous}
            for node in candidates:
                nid = node["id"]
                if nid in merged:
                    continue
                old = previous.get(nid, {})
                for field in IP_ENRICHMENT_FIELDS:
                    if old.get(field) not in (None, ""):
                        node[field] = old[field]
                node.update(active=False, probe_status="not_checked", probe_message="", probed_at=0, latency_ms=0)
                merged[nid] = node
            write_json(NODES_FILE, sort_all_nodes(list(merged.values())))
            queue = sorted((n for nid, n in merged.items() if nid not in protected),
                           key=lambda n: (previous.get(n["id"], {}).get("probe_status") != "available", probe_priority_key(n)))
            set_state(scan_phase="testing", scan_message="正在后台逐个检测节点")
        ip_enrichment_wakeup.set()
        if seed_thread and NODE_PROBE_WORKERS == 1:
            seed_thread.join()
        results = test_multiple_nodes([n["id"] for n in queue],
                                      workers=max(1, NODE_PROBE_WORKERS - 1) if seed_thread and seed_thread.is_alive() else NODE_PROBE_WORKERS)
        if seed_thread:
            seed_thread.join()
        with lock:
            rows = read_nodes()
            available = sum(n.get("probe_status") == "available" for n in rows)
            checked = sum(n.get("probe_status") in ("available", "unavailable") for n in rows)
            problem = next((r["probe_message"] for r in results if is_systemic_probe_failure(r.get("probe_message"))), "")
            message = f"已检测 {checked}/{len(rows)} 个节点，{available} 个可用"
            if problem:
                message += f"。检测已暂停：{problem}"
            set_state(last_check_at=time.time(), last_check_message=message, valid_nodes=available,
                      scan_phase="paused" if problem else "complete", scan_message=message)
        verified_node_wakeup.set()
        return message
    finally:
        if seed_thread and seed_thread.is_alive():
            seed_thread.join()
        maintenance_lock.release()
        notify_node_changes()

def recheck_stale_unavailable_nodes() -> list[dict[str, Any]]:
    """低频复核：挑出冷却期之外仍判不可用的节点，小批量重新握手，复活已恢复的节点。"""
    now = time.time()
    with lock:
        stale = [
            n["id"] for n in read_nodes()
            if n.get("probe_status") == "unavailable"
            and now - float(n.get("probed_at") or 0) > UNREACHABLE_RECHECK_COOLDOWN_SECONDS
        ]
    if not stale:
        return []
    batch = stale[:UNREACHABLE_RECHECK_BATCH]
    log_to_json("INFO", "Main", f"低频复核 {len(batch)} 个不可用节点...")
    return test_multiple_nodes(batch, workers=max(1, NODE_PROBE_WORKERS // 2))

def collector_loop(startup_preference: str = "") -> None:
    global last_collector_heartbeat
    preference = startup_preference
    kill_existing_openvpn_processes()
    cleanup_stale_configs()
    while not service_stopping.is_set():
        last_collector_heartbeat = time.time()
        success = False
        try:
            print("[守护线程] 开始执行节点拉取与可用性检测周期任务...", flush=True)
            log_to_json("INFO", "Main", "开始执行节点拉取与可用性检测周期任务...")
            res = maintain_valid_nodes(startup_preference=preference)
            preference = None
            if "没有拉取到新节点" not in res:
                success = True
            log_to_json("INFO", "Main", f"周期同步与检测任务完成，结果: {res}")
            if success:
                try:
                    recheck_stale_unavailable_nodes()
                except Exception as exc:
                    log_to_json("WARNING", "Main", f"不可用节点低频复核失败: {exc}")
        except Exception as exc:
            err_msg = f"周期节点同步任务执行异常: {exc}"
            print(f"[错误] {err_msg}", flush=True)
            log_to_json("ERROR", "Main", err_msg)
            set_state(last_check_at=time.time(), last_check_message=f"check error: {exc}")
            
        if not success:
            sleep_time = min(CHECK_INTERVAL_SECONDS, 30)
        elif not active_openvpn_running() and not get_state().get("valid_nodes"):
            sleep_time = min(CHECK_INTERVAL_SECONDS, 120)
        else:
            sleep_time = CHECK_INTERVAL_SECONDS
            
        service_stopping.wait(sleep_time)

LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <link rel="icon" href="data:,">
  <title>AimiliVPN - 安全登录</title>
  <style>
    :root {
      --bg-dark: #090d16;
      --bg-surface: rgba(15, 23, 42, 0.96);
      --border-color: rgba(255, 255, 255, 0.08);
      --text-primary: #f8fafc;
      --text-secondary: #94a3b8;
      --primary: #6366f1;
      --primary-gradient: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
      --primary-hover: linear-gradient(135deg, #4f46e5 0%, #3730a3 100%);
      --success: #10b981;
      --danger: #f43f5e;
    }

    body {
      margin: 0;
      padding: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background-color: var(--bg-dark);
      background-image: 
        radial-gradient(at 0% 0%, rgba(99, 102, 241, 0.15) 0px, transparent 50%),
        radial-gradient(at 100% 0%, rgba(16, 185, 129, 0.08) 0px, transparent 50%);
      height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: hidden;
    }

    .login-container {
      width: 100%;
      max-width: 400px;
      padding: 24px;
      box-sizing: border-box;
    }

    .login-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 20px;
      padding: 40px 32px;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.3);
      text-align: center;
      transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
    }

    .brand-logo {
      width: 64px;
      height: 64px;
      background: rgba(99, 102, 241, 0.1);
      border: 1px solid rgba(99, 102, 241, 0.25);
      border-radius: 16px;
      display: flex;
      align-items: center;
      justify-content: center;
      margin: 0 auto 24px auto;
      color: var(--primary);
      position: relative;
    }

    .brand-logo::after {
      content: '';
      position: absolute;
      width: 100%;
      height: 100%;
      border-radius: 16px;
      border: 1px solid var(--success);
      opacity: 0.5;
      animation: ripple 2s infinite ease-out;
    }

    @keyframes ripple {
      0% { transform: scale(1); opacity: 0.5; }
      100% { transform: scale(1.3); opacity: 0; }
    }

    .login-title {
      font-size: 24px;
      font-weight: 700;
      color: var(--text-primary);
      margin: 0 0 8px 0;
      letter-spacing: 0.5px;
    }

    .login-subtitle {
      font-size: 14px;
      color: var(--text-secondary);
      margin: 0 0 32px 0;
    }

    .form-group {
      margin-bottom: 20px;
      text-align: left;
    }

    .form-label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-secondary);
      margin-bottom: 8px;
      margin-left: 4px;
    }

    .input-wrapper {
      position: relative;
    }

    .input-field {
      width: 100%;
      height: 48px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 0 16px;
      box-sizing: border-box;
      color: var(--text-primary);
      font-family: inherit;
      font-size: 15px;
      outline: none;
      transition: all 0.2s ease;
    }

    .input-field:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.2);
      background: rgba(15, 23, 42, 0.6);
    }

    .error-message {
      color: var(--danger);
      font-size: 13px;
      margin-top: 8px;
      min-height: 18px;
      text-align: left;
      margin-left: 4px;
      display: none;
    }

    .login-btn {
      width: 100%;
      height: 48px;
      background: var(--primary-gradient);
      border: none;
      border-radius: 10px;
      color: white;
      font-family: inherit;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.2s ease;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      box-shadow: 0 4px 12px rgba(99, 102, 241, 0.25);
    }

    .login-btn:hover {
      background: var(--primary-hover);
      transform: translateY(-1px);
      box-shadow: 0 6px 16px rgba(99, 102, 241, 0.35);
    }

    .login-btn:active {
      transform: translateY(1px);
    }

    .login-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
      transform: none !important;
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <div class="login-container">
    <div class="login-card">
      <div class="brand-logo">
        <svg xmlns="http://www.w3.org/2000/svg" width="28" height="28" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
        </svg>
      </div>
      <h2 class="login-title">AimiliVPN</h2>
      <p class="login-subtitle">请输入您的管理账号和安全密码以继续</p>
      
      <form id="login_form" onsubmit="handleLogin(event)">
        <div class="form-group">
          <label class="form-label" for="username">管理账号</label>
          <div class="input-wrapper">
            <input type="text" id="username" name="username" class="input-field" placeholder="请输入管理账号" required autocomplete="username">
          </div>
        </div>
        <div class="form-group" style="margin-top: 16px;">
          <label class="form-label" for="password">安全密码</label>
          <div class="input-wrapper">
            <input type="password" id="password" name="password" class="input-field" placeholder="请输入安全密码" required autocomplete="current-password">
          </div>
          <div id="error_text" class="error-message"></div>
        </div>
        
        <button type="submit" id="submit_btn" class="login-btn">
          <span>登录</span>
        </button>
      </form>
    </div>
  </div>

  <script>
    function fetchWithTimeout(resource, options = {}, timeoutMs = 20000) {
      if (typeof AbortController === "undefined") return fetch(resource, options);
      const controller = new AbortController();
      const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);
      return fetch(resource, Object.assign({}, options, { signal: controller.signal }))
        .then(
          response => { window.clearTimeout(timeoutId); return response; },
          error => { window.clearTimeout(timeoutId); throw error; }
        );
    }

    async function handleLogin(e) {
      e.preventDefault();
      const uname = document.getElementById("username").value.trim();
      const pwd = document.getElementById("password").value;
      const errorText = document.getElementById("error_text");
      const submitBtn = document.getElementById("submit_btn");
      
      errorText.style.display = "none";
      submitBtn.disabled = true;
      submitBtn.querySelector("span").textContent = "正在验证...";
      
      try {
        const response = await fetchWithTimeout("./api/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: uname, password: pwd })
        }, 20000);
        
        const data = await response.json();
        if (response.ok && data.ok) {
          window.location.reload();
        } else {
          errorText.textContent = data.error || "账号或密码不正确，请重新输入";
          errorText.style.display = "block";
          submitBtn.disabled = false;
          submitBtn.querySelector("span").textContent = "登录";
        }
      } catch (err) {
        errorText.textContent = err && err.name === "AbortError"
          ? "登录请求超时，请检查网络后重试"
          : "连接服务器失败，请稍后重试";
        errorText.style.display = "block";
        submitBtn.disabled = false;
        submitBtn.querySelector("span").textContent = "登录";
      }
    }
  </script>
</body>
</html>
"""

INDEX_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" href="data:,">
  <title>AimiliVPN 节点池管理系统</title>
  <style>
    :root {
      --bg-dark: #0b0f19;
      --bg-surface: rgba(22, 30, 49, 0.94);
      --bg-surface-hover: rgba(30, 41, 67, 0.85);
      --border-color: rgba(255, 255, 255, 0.08);
      --border-color-hover: rgba(99, 102, 241, 0.35);
      --text-primary: #f3f4f6;
      --text-secondary: #9ca3af;
      --primary: #6366f1;
      --primary-gradient: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
      --primary-hover: linear-gradient(135deg, #4f46e5 0%, #3730a3 100%);
      --success: #10b981;
      --success-gradient: linear-gradient(135deg, #34d399 0%, #059669 100%);
      --danger: #f43f5e;
      --danger-gradient: linear-gradient(135deg, #fb7185 0%, #e11d48 100%);
      --warning: #f59e0b;
      --warning-gradient: linear-gradient(135deg, #fbbf24 0%, #d97706 100%);
      --active-row-bg: rgba(16, 185, 129, 0.06);
      --active-row-border: rgba(16, 185, 129, 0.25);
    }

    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background-color: var(--bg-dark);
      background-image: 
        radial-gradient(at 0% 0%, rgba(99, 102, 241, 0.15) 0px, transparent 50%),
        radial-gradient(at 100% 0%, rgba(16, 185, 129, 0.08) 0px, transparent 50%),
        radial-gradient(at 50% 100%, rgba(79, 70, 229, 0.05) 0px, transparent 50%);
      color: var(--text-primary);
      min-height: 100vh;
      -webkit-font-smoothing: antialiased;
    }

    [hidden] { display: none !important; }
    body { background-image: none; }
    /* 暗色主题下把原生控件也压成深色：下拉弹层、滚动条、日期/数字控件 */
    html { color-scheme: dark; }
    * { scrollbar-width: thin; scrollbar-color: #33405a #0d1420; }
    ::-webkit-scrollbar { width: 10px; height: 10px; }
    ::-webkit-scrollbar-track { background: #0d1420; }
    ::-webkit-scrollbar-thumb { background: #2b3547; border: 2px solid #0d1420; border-radius: 8px; }
    ::-webkit-scrollbar-thumb:hover { background: #3b4863; }
    ::-webkit-scrollbar-corner { background: #0d1420; }
    button, select, input { font: inherit; }
    button, .panel-control {
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      min-height: 36px; padding: 0 12px; box-sizing: border-box; border-radius: 7px;
      border: 1px solid var(--border-color); background: #1a2435; color: var(--text-primary);
      font-size: 13px; font-weight: 600; cursor: pointer;
    }
    button:hover:not(:disabled), .panel-control:hover { background: #27344b; }
    button:disabled { color: #909bad; cursor: not-allowed; }
    :is(button, summary, a, select, input):focus-visible { outline: 2px solid #a5b4fc; outline-offset: 2px; }
    .btn-primary { background: #494dc1; color: white; }
    .btn-primary:hover:not(:disabled) { background: #555acc; }
    header { background: #101621; border-bottom: 1px solid var(--border-color); }
    .topbar, main { max-width: 1120px; margin: 0 auto; padding-inline: clamp(12px, 3.5vw, 40px); }
    .topbar { position: relative; z-index: 2; height: 64px; display: flex; align-items: center; justify-content: space-between; }
    .brand { display: flex; gap: 10px; align-items: center; }
    h1 { font-size: 20px; margin: 0; letter-spacing: -.02em; }
    .brand svg { width: 24px; color: #a5b4fc; }
    .brand span { padding-left: 12px; border-left: 1px solid #384354; font-size: 13px; color: #b1bbca; }
    main { padding-block: 24px 40px; }
    h2 { font-size: 20px; margin: 0; }
    .connection, .node-panel { background: #141c29; border: 1px solid var(--border-color); border-radius: 12px; }
    .connection {
      display: grid; grid-template-columns: minmax(140px, .9fr) minmax(150px, 1.1fr) minmax(190px, 1.2fr) auto;
      align-items: center; gap: 12px 24px; padding: 20px 24px; margin-bottom: 20px;
    }
    .eyebrow { display: block; font-size: 13px; color: #a7b3c6; margin: 0 0 6px; }
    .connection h2 { display: flex; gap: 10px; align-items: center; line-height: 1.35; }
    .connection h2::before { content: ""; width: 10px; height: 10px; flex: none; border-radius: 50%; background: #8996ab; }
    .connection[data-tone="ok"] h2::before { background: #47d4a3; }
    .connection[data-tone="busy"] h2::before { background: #f3bb62; }
    .connection[data-tone="error"] h2::before { background: #fa8395; }
    .connection-value { font-size: 14px; color: #e2e7f0; overflow-wrap: anywhere; }
    .connection .address, .node-address { font-family: ui-monospace, Consolas, monospace; font-variant-numeric: tabular-nums; }
    .connection-note { grid-column: 1/-1; margin: 0; color: #b0bfd2; font-size: 13px; overflow-wrap: anywhere; }
    .proxy-channel-list { grid-column: 1/-1; display: grid; gap: 8px; }
    /* 列宽用 minmax 让每列都能收缩；状态列不折行，超出省略，避免 860px 一带被逐字竖排 */
    .proxy-channel-list .channel-row { display: grid; grid-template-columns: minmax(118px, 148px) minmax(0, 250px) minmax(0, 178px) minmax(96px, 1fr) auto; align-items: center; gap: 8px 14px; padding: 8px 10px; border: 1px solid #253043; border-radius: 8px; background: #101828; }
    .proxy-channel-list .channel-name { font-size: 13px; color: #a7b3c6; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .channel-alias-tag { display: inline-block; margin-left: 6px; font-size: 11px; color: #c7d2fe; background: rgba(99,102,241,0.14); border-radius: 5px; padding: 1px 7px; }
    .proxy-channel-list .channel-row .connection-value { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .proxy-channel-list .channel-status { font-size: 12px; color: #8fa0b8; justify-self: start; min-width: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .proxy-channel-list .channel-row[data-tone="ok"] .channel-status { color: #47d4a3; }
    .proxy-channel-list .channel-row[data-tone="busy"] .channel-status { color: #f3bb62; }
    .proxy-channel-list .channel-row[data-tone="error"] .channel-status { color: #fa8395; }
    .proxy-channel-list .channel-row[data-tone="off"] { opacity: 0.72; }
    .proxy-channel-list .channel-exit { font-size: 12px; color: #cbd5e6; font-variant-numeric: tabular-nums; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 0; }
    .proxy-channel-list .channel-exit[data-tone="ok"] { color: #7ee0bb; }
    .proxy-channel-list .channel-actions { display: flex; gap: 8px; justify-self: end; flex: none; }
    @media (max-width: 1080px) {
      .proxy-channel-list .channel-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; }
      .proxy-channel-list .channel-name { flex: 1 1 100%; white-space: normal; overflow: visible; }
      .proxy-channel-list .channel-row .connection-value { flex: 1 1 100%; min-width: 0; white-space: normal; overflow: visible; text-overflow: clip; }
      .proxy-channel-list .channel-exit { flex: 0 0 auto; }
      .proxy-channel-list .channel-status { flex: 1 1 auto; margin-left: auto; text-align: right; white-space: normal; overflow: visible; }
      .proxy-channel-list .channel-actions { margin-left: 0; justify-self: auto; }
    }
    @media (max-width: 560px) {
      .proxy-channel-list .channel-status { flex: 1 1 100%; margin-left: 0; text-align: left; }
      .proxy-channel-list .channel-actions { margin-left: auto; }
    }
    .proxy-channel-list .channel-btn { padding: 4px 10px; font-size: 12px; border: 1px solid #33405a; border-radius: 6px; min-height: 28px; }
    .proxy-channel-list .channel-btn[disabled] { opacity: 0.5; cursor: default; }
    .channel-picker { display: grid; gap: 8px; max-height: 52vh; overflow-y: auto; }
    .channel-picker-item { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 10px 12px; text-align: left; border: 1px solid #253043; border-radius: 8px; background: #101828; color: #dbe4f3; font-size: 13px; }
    .channel-picker-item:hover { border-color: #4d5c7f; }
    .channel-picker-meta { color: #8fa0b8; font-size: 12px; font-variant-numeric: tabular-nums; }
    .channel-picker-empty { margin: 0; color: #b0bfd2; font-size: 13px; }
    .proxy-probe-list { display: grid; gap: 8px; margin-bottom: 12px; }
    .proxy-probe-row { display: grid; grid-template-columns: minmax(0, 1.5fr) 92px minmax(0, 1.4fr) 110px; align-items: center; gap: 12px; padding: 12px; border-radius: 8px; background: rgba(0, 0, 0, 0.2); font-size: 13px; color: var(--text-secondary); }
    .proxy-probe-row[data-tone="busy"] { box-shadow: inset 0 0 0 1px rgba(245, 158, 11, 0.35); }
    .proxy-probe-name { display: inline-flex; align-items: center; min-width: 0; }
    .proxy-probe-name > span:first-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .proxy-probe-badge { justify-self: start; }
    .proxy-probe-ipblock { display: inline-flex; align-items: baseline; gap: 4px; min-width: 0; white-space: nowrap; flex: none; }
    .proxy-probe-ip { font-weight: 600; color: var(--text-primary); font-variant-numeric: tabular-nums; overflow-wrap: normal; }
    .proxy-probe-row[data-tone="bad"] .proxy-probe-ip { color: var(--text-primary); }
    .proxy-probe-latency { justify-self: end; text-align: right; color: var(--text-secondary); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
    .proxy-probe-latency[data-tone="good"] { color: #47d4a3; }
    .proxy-probe-latency[data-tone="fair"] { color: #f3bb62; }
    .proxy-probe-latency[data-tone="poor"] { color: #fa8395; }
    .proxy-probe-row[data-tone="busy"] .proxy-probe-latency { color: #f59e0b; }
    @media (max-width: 760px) {
      .proxy-probe-row { grid-template-columns: minmax(0, 1fr) auto; grid-template-areas: "name badge" "ip latency"; gap: 6px 12px; }
      .proxy-probe-name { grid-area: name; }
      .proxy-probe-name > span:first-child { white-space: normal; overflow: visible; text-overflow: clip; }
      .proxy-probe-badge { grid-area: badge; justify-self: end; }
      .proxy-probe-ipblock { grid-area: ip; }
      .proxy-probe-latency { grid-area: latency; justify-self: end; }
    }
    .gateway-probe-status { margin: 10px 0 0; padding: 8px 12px; border-radius: 8px; font-size: 12px; line-height: 1.5; overflow-wrap: anywhere; border: 1px solid #253043; color: var(--text-secondary); }
    .gateway-probe-status[data-tone="ok"] { border-color: rgba(16, 185, 129, 0.3); background: rgba(16, 185, 129, 0.08); color: #34d399; }
    .gateway-probe-status[data-tone="error"] { border-color: rgba(244, 63, 94, 0.3); background: rgba(244, 63, 94, 0.08); color: #fb7185; }
    .quiet { background: transparent; color: #c5cede; }
    .node-head { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; padding: 18px 20px 8px; }
    .node-head h2 { margin-right: auto; }
    .scan { padding: 0 20px 15px; font-size: 13px; color: #b0bfd2; font-variant-numeric: tabular-nums; }
    .scan progress { display: block; width: 100%; height: 4px; margin-top: 10px; accent-color: #7d8cf5; }
    .scan p { margin: 5px 0 0; overflow-wrap: anywhere; color: #e7bd88; }
    .scan progress::-webkit-progress-bar { background: #2b3547; border-radius: 3px; }
    .scan progress::-webkit-progress-value { background: #8592f7; border-radius: 3px; }
    .scan progress { appearance: none; border: 0; background: #2b3547; border-radius: 3px; }
    .node-count { display: inline-block; margin-left: 7px; color: #a7b3c6; font-size: 14px; font-weight: 500; }
    .toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; padding: 0 20px 16px; }
    .toolbar select { height: 40px; padding: 0 12px; background: #182132; color: var(--text-primary); border: 1px solid #344054; border-radius: 7px; font-size: 14px; }
    .filter-check { display: inline-flex; gap: 7px; align-items: center; font-size: 14px; min-height: 40px; cursor: pointer; }
    .filter-check input {
      appearance: none; -webkit-appearance: none; margin: 0;
      width: 17px; height: 17px; flex: none; border-radius: 4px;
      border: 1px solid rgba(148, 163, 184, 0.7); background: rgba(255, 255, 255, 0.03);
      display: inline-flex; align-items: center; justify-content: center; cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease;
    }
    .filter-check input:checked { background: var(--primary); border-color: var(--primary); }
    .filter-check input:checked::after { content: "✓"; color: #fff; font-size: 12px; line-height: 1; }
    .filter-check:hover input { border-color: rgba(165, 180, 252, 0.8); }
    .node-panel button[aria-expanded="true"], .node-panel .has-filters { color: #c1c7ff; border-color: #666caa; }
    .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

    .country-filter {
      position: relative;
      width: 220px;
      flex: 0 0 220px;
    }

    .country-filter-button {
      width: 100%;
      height: 40px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 0 12px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      color: var(--text-primary);
      font: inherit;
      font-size: 14px;
      cursor: pointer;
    }

    .country-filter-button:hover,
    .country-filter-button[aria-expanded="true"] {
      border-color: var(--primary);
      background: rgba(15, 23, 42, 0.8);
    }

    .country-filter-button:focus-visible {
      outline: 2px solid var(--primary);
      outline-offset: 2px;
    }

    .country-filter-chevron {
      width: 16px;
      height: 16px;
      flex: 0 0 16px;
      transition: transform 0.2s ease;
    }

    .country-filter-button[aria-expanded="true"] .country-filter-chevron {
      transform: rotate(180deg);
    }

    .country-filter-panel {
      position: absolute;
      top: calc(100% + 8px);
      left: 0;
      z-index: 1000;
      width: min(320px, calc(100vw - 40px));
      max-height: 360px;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      background: rgba(15, 23, 42, 0.98);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      box-shadow: 0 18px 40px rgba(0, 0, 0, 0.45);
    }

    .country-filter-panel[hidden] {
      display: none;
    }

    .country-filter-options {
      padding: 6px;
      overflow-y: auto;
    }

    .country-option {
      position: relative;
      min-height: 40px;
      display: grid;
      grid-template-columns: 18px 26px minmax(0, 1fr) auto;
      align-items: center;
      gap: 8px;
      padding: 4px 8px;
      border-radius: 6px;
      color: var(--text-primary);
      cursor: pointer;
    }

    .country-option:hover {
      background: rgba(255, 255, 255, 0.06);
    }

    .country-option-input {
      position: absolute;
      width: 1px;
      height: 1px;
      margin: 0;
      opacity: 0;
      pointer-events: none;
    }

    .country-option-box {
      width: 18px;
      height: 18px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border: 1px solid rgba(148, 163, 184, 0.7);
      border-radius: 4px;
      background: rgba(255, 255, 255, 0.03);
      color: white;
      font-size: 12px;
      line-height: 1;
    }

    .country-option-input:checked + .country-option-box {
      border-color: var(--primary);
      background: var(--primary);
    }

    .country-option-input:checked + .country-option-box::after {
      content: "✓";
    }

    .country-option-input:focus-visible + .country-option-box {
      outline: 2px solid #a5b4fc;
      outline-offset: 2px;
    }

    .country-option-flag {
      font-size: 11px;
      font-family: ui-monospace, Consolas, monospace;
      letter-spacing: 0.04em;
      line-height: 1;
      text-align: center;
      color: #b9c6dd;
      border: 1px solid #33405a;
      border-radius: 4px;
      padding: 3px 0;
    }

    .country-option-name {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .country-option-count {
      color: var(--text-secondary);
      font-size: 12px;
      font-variant-numeric: tabular-nums;
    }

    .country-filter-footer {
      padding: 8px;
      border-top: 1px solid var(--border-color);
    }

    .country-filter-clear {
      width: 100%;
      min-height: 36px;
      border: 0;
      border-radius: 6px;
      background: transparent;
      color: #a5b4fc;
      font: inherit;
      font-size: 13px;
      cursor: pointer;
    }

    .country-filter-clear:hover,
    .country-filter-clear:focus-visible {
      background: rgba(99, 102, 241, 0.12);
      outline: none;
    }

    .node-table { width: 100%; table-layout: fixed; border-collapse: collapse; }
    .node-table th, .node-table td { text-align: left; padding: 8px 16px; border-top: 1px solid var(--border-color); }
    .node-table thead th { position: sticky; top: 0; z-index: 1; font-size: 12px; font-weight: 500; color: #a9b6c9; background: #172130; }
    .node-table th:first-child, .node-table td:first-child { padding-left: 20px; }
    .node-table th:last-child, .node-table td:last-child { text-align: right; padding-right: 20px; }
    .node-col { width: 45%; }
    .state-col { width: 20%; }
    .latency-col { width: 19%; }
    .node-table .active-row { background: #14252a; }
    .node-table .empty-row { padding-block: 30px; color: var(--text-secondary); text-align: center; font-size: 14px; }
    .node-link { display: flex; flex-direction: column; align-items: start; gap: 3px; max-width: 100%; min-height: 42px; padding: 3px 0; border: 0; background: transparent; text-align: left; }
    .node-link:hover:not(:disabled) { background: transparent; color: #c1c7ff; }
    .node-name { font-size: 15px; font-weight: 600; overflow-wrap: anywhere; }
    .node-name::after { content: "›"; margin-left: 6px; color: #939fb2; }
    .node-address { font-size: 12px; font-weight: 400; color: #a5b2c6; overflow-wrap: anywhere; }
    .switch-btn { min-width: 64px; background: #494dc1; color: white; }
    .switch-btn:hover:not(:disabled) { background: #5c60d4; }
    .switch-btn:disabled { background: transparent; border-color: #323b4c; }
    /* 节点列表操作列与代理通道行保持同一套外观 */
    td.node-actions { text-align: right; white-space: nowrap; }
    td.node-actions .switch-btn.channel-btn {
      min-width: 0; padding: 4px 10px; min-height: 28px; font-size: 12px; vertical-align: middle;
      border: 1px solid #33405a; border-radius: 6px; background: transparent; color: #c5cede;
    }
    td.node-actions .switch-btn.channel-btn:hover:not(:disabled) { background: transparent; border-color: #4d5c7f; color: #dbe4f3; }
    td.node-actions .switch-btn.channel-btn:disabled { opacity: 0.5; cursor: default; background: transparent; }
    .node-table tr[data-unavailable="1"] .node-name, .node-table tr[data-unavailable="1"] .node-address { opacity: 0.62; }
    td.node-actions .current-marker { color: #9daebf; padding-right: 0; font-size: 12px; }
    td.node-actions .current-marker[data-tone="ok"] { color: #47d4a3; }
    .current-marker { color: #9daebf; padding-right: 10px; }
    .detail-list { display: grid; grid-template-columns: auto 1fr; gap: 12px 20px; font-size: 14px; }
    .detail-list dt { color: var(--text-secondary); }
    .detail-list dd { margin: 0; overflow-wrap: anywhere; }
    .dialog-head, .dialog-actions { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .dialog-head h3 { margin: 0; font-size: 18px; }
    /* 所有弹窗统一：右上角一个 ×，底部放取消/确认 */
    .dialog-close {
      display: inline-flex; align-items: center; justify-content: center; flex: none;
      width: 30px; height: 30px; padding: 0; border: 0; border-radius: 50%;
      background: transparent; color: var(--text-secondary); cursor: pointer;
    }
    .dialog-close:hover:not(:disabled) { background: rgba(255, 255, 255, 0.07); color: var(--text-primary); }
    .dialog-close svg { width: 18px; height: 18px; }
    .dialog-foot { display: flex; gap: 10px; justify-content: flex-end; align-items: center; margin-top: 20px; }
    .dialog-foot .btn-secondary {
      height: 38px; padding: 0 18px; font-size: 13px; font-weight: 600; border-radius: 8px;
      border: 1px solid var(--border-color); background: transparent; color: var(--text-secondary); cursor: pointer;
    }
    .dialog-foot .btn-secondary:hover:not(:disabled) { background: rgba(255, 255, 255, 0.05); border-color: #4d5c7f; color: var(--text-primary); }
    .dialog-actions { justify-content: flex-end; margin-top: 20px; }
    .pagination-container { padding: 12px 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; border-top: 1px solid var(--border-color); color: #a9b6c9; font-size: 13px; }
    .page-buttons { display: flex; align-items: center; gap: 6px; }
    .badge {
      padding: 4px 10px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 1px solid transparent;
    }

    .badge-pulse {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: currentColor;
      animation: pulse 1.5s infinite;
      display: inline-block;
    }

    @keyframes pulse {
      0% { transform: scale(0.9); opacity: 1; }
      50% { transform: scale(1.6); opacity: 0.4; }
      100% { transform: scale(0.9); opacity: 1; }
    }

    @keyframes spin {
      from { transform: rotate(0deg); }
      to { transform: rotate(360deg); }
    }

    .available {
      background: rgba(16, 185, 129, 0.1);
      color: #34d399;
      border-color: rgba(16, 185, 129, 0.2);
    }

    .unavailable {
      background: rgba(244, 63, 94, 0.1);
      color: #fb7185;
      border-color: rgba(244, 63, 94, 0.2);
    }

    .not_checked {
      background: rgba(245, 158, 11, 0.1);
      color: #fbbf24;
      border-color: rgba(245, 158, 11, 0.2);
    }

    .testing {
      background: rgba(59, 130, 246, 0.12);
      color: #93c5fd;
      border-color: rgba(59, 130, 246, 0.24);
    }

    .mono {
      font-family: 'JetBrains Mono', Consolas, monospace;
      font-size: 13px;
      color: #e2e8f0;
    }

    .latency-val {
      font-weight: 600;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 12px;
    }

    .latency-good {
      background: rgba(16, 185, 129, 0.1);
      color: #34d399;
    }
    
    .latency-medium {
      background: rgba(245, 158, 11, 0.1);
      color: #fbbf24;
    }
    
    .latency-poor {
      background: rgba(244, 63, 94, 0.1);
      color: #fb7185;
    }

    .latency-estimated {
      background: rgba(148, 163, 184, 0.08);
      color: var(--text-secondary);
      border: 1px dashed rgba(148, 163, 184, 0.35);
      font-weight: 500;
    }

    .latency-source {
      margin-left: 4px;
      font-size: 10px;
      opacity: 0.8;
    }

    .latency-muted {
      background: none;
      color: var(--text-secondary);
      font-weight: 500;
      opacity: 0.65;
      padding: 2px 2px;
    }

    .latency-hint {
      margin: -4px 12px 8px;
      font-size: 12px;
      line-height: 1.5;
      color: var(--text-secondary);
      opacity: 0.85;
    }

    @media (max-width: 720px) {
      .topbar { height: 52px; }
      main { padding-block: 12px 24px; }
      .connection { grid-template-columns: minmax(0, 1fr) auto; gap: 10px 12px; padding: 14px 16px; margin-bottom: 12px; }
      .connection-state { grid-column: 1; grid-row: 1; }
      .connection-field { grid-column: 1/-1; display: flex; gap: 12px; align-items: baseline; }
      .connection-field .eyebrow { margin: 0; flex: 0 0 auto; }
      .node-head { padding: 12px 12px 6px; }
      .node-head h2 { font-size: 18px; }
      .node-head button, .topbar button, .switch-btn, .page-buttons button { min-height: 44px; }
      .scan { padding: 0 12px 12px; }
      .toolbar { display: grid; grid-template-columns: 1fr 1fr; padding: 0 12px 12px; }
      .country-filter { grid-column: 1; grid-row: 1; width: 100%; }
      .country-filter-panel { width: min(280px, calc(100vw - 68px)); }
      .node-col { width: 39%; }
      .state-col { width: 20%; }
      .latency-col { width: 22%; }
      .node-table th, .node-table td { padding: 6px 3px; }
      .node-table th:first-child, .node-table td:first-child { padding-left: 10px; }
      .node-table th:last-child, .node-table td:last-child { padding-right: 10px; }
      .node-table .badge { padding: 3px 5px; white-space: nowrap; }
      .switch-btn { min-width: 44px; padding: 0 8px; }
      .node-link { min-height: 44px; }
      .node-address { font-size: 11px; }
      .pagination-container { padding: 10px; }
      .page-buttons button { padding-inline: 8px; }
      .modal { padding: 12px !important; }
      .modal-content { width: 100% !important; padding: 16px !important; }
    }
    /* 窄屏节点表改卡片式：一行一个节点，不再横向溢出、延迟徽章也不会被拆行 */
    @media (max-width: 560px) {
      .node-table { display: block; overflow: visible; }
      .node-table thead { display: none; }
      .node-table tbody { display: block; }
      .node-table tr {
        display: grid;
        grid-template-columns: minmax(0, 1fr) auto auto;
        grid-template-areas: "node node action" "state latency action";
        align-items: center;
        column-gap: 10px;
        row-gap: 6px;
        padding: 12px 12px;
        border-top: 1px solid var(--border-color);
      }
      .node-table td { display: block; padding: 0 !important; border: 0; text-align: left; }
      .node-table td:nth-child(1) { grid-area: node; }
      .node-table td:nth-child(2) { grid-area: state; justify-self: start; }
      .node-table td:nth-child(3) { grid-area: latency; justify-self: start; }
      .node-table td.node-actions { grid-area: action; align-self: center; padding-right: 0 !important; }
      .node-table td.empty-row { grid-area: 1 / 1 / 3 / 4; text-align: center; padding-block: 26px !important; }
      .node-table .badge { white-space: nowrap; }
      .node-table .latency-val { white-space: nowrap; }
      .node-link { min-height: 0; }
    }
    /* Admin dropdown styles */
    .dropdown {
      position: relative;
      display: inline-block;
    }
    .dropdown-content {
      display: block;
      position: absolute;
      right: 0;
      margin-top: 6px;
      min-width: 140px;
      background: rgba(22, 30, 49, 0.99);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      box-shadow: 0 10px 25px rgba(0,0,0,0.5);
      z-index: 1000;
      overflow: hidden;
    }
    .dropdown-content a,
    .dropdown-content button {
      display: flex;
      align-items: center;
      gap: 8px;
      width: 100%;
      padding: 10px 16px;
      color: var(--text-primary);
      text-decoration: none;
      text-align: left;
      font-size: 13px;
      font-weight: 500;
      font-family: inherit;
      border: 0;
      background: transparent;
      box-sizing: border-box;
      cursor: pointer;
      transition: background 0.2s;
    }
    .dropdown-content a:hover,
    .dropdown-content button:hover:not(:disabled),
    .dropdown-content a:focus-visible,
    .dropdown-content button:focus-visible {
      background: rgba(255,255,255,0.08);
      outline: none;
    }
    .dropdown-content button:disabled {
      opacity: 0.55;
      cursor: wait;
    }
    .github-dropdown {
      min-width: 250px;
      padding: 6px;
    }
    .version-current {
      padding: 9px 10px 10px;
      margin-bottom: 4px;
      border-bottom: 1px solid var(--border-color);
    }
    .version-current-label {
      color: var(--text-primary);
      font-size: 13px;
      font-weight: 700;
    }
    .version-current-meta {
      margin-top: 3px;
      color: var(--text-secondary);
      font-size: 11px;
    }
    .update-check-status {
      min-height: 34px;
      margin: 6px 6px 0;
      padding: 8px 10px;
      border: 1px solid var(--border-color);
      border-radius: 6px;
      color: var(--text-secondary);
      font-size: 12px;
      line-height: 1.45;
      overflow-wrap: anywhere;
    }
    .update-check-status.available {
      border-color: rgba(245, 158, 11, 0.35);
      color: #fbbf24;
      background: rgba(245, 158, 11, 0.08);
    }
    .update-check-status.current {
      border-color: rgba(16, 185, 129, 0.3);
      color: #34d399;
      background: rgba(16, 185, 129, 0.08);
    }
    .update-check-status.error {
      border-color: rgba(244, 63, 94, 0.3);
      color: #fb7185;
      background: rgba(244, 63, 94, 0.08);
    }

    .about-actions {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      margin: 12px 6px 0;
    }
    .about-actions button.about-link-btn {
      border: 1px solid var(--border-color);
      background: rgba(255, 255, 255, 0.04);
      color: #b5bfff;
      font-size: 13px;
      padding: 6px 14px;
      border-radius: 6px;
      cursor: pointer;
    }
    .about-actions button.about-link-btn.primary {
      border-color: rgba(99, 102, 241, 0.55);
      background: var(--primary-gradient);
      color: #fff;
      font-weight: 600;
    }
    .about-actions button.about-link-btn.primary[hidden] { display: none; }
    .about-actions button.about-link-btn:disabled { opacity: 0.55; cursor: default; }
    
    /* Modal styles */
    .modal {
      display: none;
      position: fixed;
      z-index: 10000;
      left: 0;
      top: 0;
      right: 0;
      bottom: 0;
      overflow-y: auto;
      padding: 24px;
      box-sizing: border-box;
      background-color: rgba(9, 13, 22, 0.92);
      align-items: flex-start;
      justify-content: center;
    }
    .modal-content {
      background: rgba(22, 30, 49, 0.99);
      border: 1px solid var(--border-color);
      border-radius: 20px;
      width: 90%;
      max-width: 480px;
      padding: 32px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
      position: relative;
      box-sizing: border-box;
      margin: auto;
      max-height: calc(100vh - 48px);
      max-height: calc(100dvh - 48px);
      overflow-y: auto;
      animation: modalFadeIn 0.3s cubic-bezier(0.4, 0, 0.2, 1);
    }
    @keyframes modalFadeIn {
      from { transform: scale(0.95); opacity: 0; }
      to { transform: scale(1); opacity: 1; }
    }
    
    /* Inputs in settings */
    .form-group {
      margin-bottom: 20px;
      text-align: left;
    }
    .form-label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-secondary);
      margin-bottom: 8px;
      margin-left: 4px;
    }
    .input-field {
      width: 100%;
      height: 40px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 0 12px;
      box-sizing: border-box;
      color: var(--text-primary);
      font-family: inherit;
      font-size: 14px;
      outline: none;
      transition: all 0.2s ease;
    }
    .input-field:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.2);
      background: rgba(15, 23, 42, 0.6);
    }
    select option {
      background-color: #0f172a;
      color: #f8fafc;
    }
    
    /* Option Card Styles for Proxy/Routing Settings */
    /* 固定 2 列：4 张卡片正好 2×2，不会出现第 4 张单独占一行、高度还和上面不一致 */
    .option-group {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
      margin-top: 6px;
      align-items: stretch;
    }
    
    @media (min-width: 620px) {
      .option-group { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    }
    
    @media (max-width: 480px) {
      .option-group {
        grid-template-columns: 1fr;
      }
    }
    
    .option-card {
      flex-direction: column;
      align-items: flex-start;
      justify-content: flex-start;
      min-width: 0;
      min-height: 64px;
      width: 100%;
      height: 100%;
      white-space: normal;
      background: rgba(255, 255, 255, 0.02);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 12px 14px;
      cursor: pointer;
      color: var(--text-primary);
      font-family: inherit;
      text-align: left;
      transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      user-select: none;
      position: relative;
      text-align: left;
    }
    
    .option-card:hover {
      background: rgba(255, 255, 255, 0.05);
      border-color: rgba(99, 102, 241, 0.25);
      transform: translateY(-1px);
    }
    
    .option-card.active {
      background: rgba(99, 102, 241, 0.08);
      border-color: var(--primary);
      box-shadow: 0 0 12px rgba(99, 102, 241, 0.15);
    }
    
    .option-card-title {
      font-size: 13px;
      font-weight: 600;
      color: var(--text-primary);
      margin-bottom: 4px;
    }
    
    .option-card-desc {
      font-size: 11px;
      color: var(--text-secondary);
      line-height: 1.3;
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
        scroll-behavior: auto !important;
      }
    }
  </style>
</head>
<body>
<header>
  <div class="topbar">
    <div class="brand"><svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" style="width:24px; height:24px; color:#818cf8;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg><h1>AimiliVPN</h1><span>节点面板</span></div>
    <div class="dropdown" id="admin_menu">
      <button id="admin_btn" type="button" aria-expanded="false" aria-controls="admin_dropdown">管理 <span aria-hidden="true">⌄</span></button>
      <div id="admin_dropdown" class="dropdown-content" hidden>
        <button type="button" onclick="openNetworkModal()">代理路由</button>
        <button type="button" onclick="openScopeModal()">订阅范围</button>
        <button type="button" onclick="openGatewayModal()">网关自检</button>
        <button type="button" onclick="openLogsModal()">运行日志</button>
        <button type="button" onclick="openBlacklistModal()">节点黑名单</button>
        <button type="button" onclick="openCredentialsModal()">登录安全</button>
        <button type="button" onclick="showModal('about_modal');refreshUpdateStatus()">版本更新</button>
        <button type="button" onclick="logoutAdmin()">退出登录</button>
      </div>
    </div>
  </div>
</header>
<main>
  <section class="connection" id="active_node_card" aria-labelledby="connection_label">
    <div class="connection-state"><span class="eyebrow" id="connection_label">代理状态</span><h2 id="connection_status" role="status">正在读取</h2></div>
    <div class="connection-field"><span class="eyebrow">当前节点</span><span class="connection-value" id="connection_node">—</span></div>
    <div id="proxy_channel_list" class="proxy-channel-list"></div>
  </section>
  <section class="node-panel" aria-labelledby="node_list_heading">
    <div class="node-head">
      <h2 id="node_list_heading" tabindex="-1">节点列表<span class="node-count" id="node_count"></span></h2>
      <button id="filters_btn" type="button" aria-expanded="false" aria-controls="list_filters">筛选</button>
      <button class="quiet" id="refresh" type="button">更新节点</button>
    </div>
    <div class="scan">
      <label for="scan_progress" id="scan_label">正在读取节点</label>
      <progress id="scan_progress" aria-label="本轮节点检测进度" hidden></progress>
      <p id="scan_note" hidden></p>
    </div>
    <div class="toolbar" id="list_filters" role="group" aria-label="筛选当前列表" hidden>
    <div class="country-filter" id="country_filter">
      <button
        id="country_filter_button"
        class="country-filter-button"
        type="button"
        aria-expanded="false"
        aria-controls="country_filter_panel"
      >
        <span id="country_filter_label">所有国家</span>
        <svg class="country-filter-chevron" aria-hidden="true" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7" />
        </svg>
      </button>
      <div id="country_filter_panel" class="country-filter-panel" role="group" aria-label="国家筛选" hidden>
        <div id="country_filter_options" class="country-filter-options"></div>
        <div class="country-filter-footer">
          <button class="country-filter-clear" type="button" onclick="clearCountryFilter(event)">清空选择</button>
        </div>
      </div>
    </div>
      <select id="status_filter" aria-label="节点状态">
        <option value="all">全部状态</option><option value="available">可用</option><option value="testing">检测中</option><option value="not_checked">待检测</option><option value="unavailable">不可用</option>
      </select>
      <select id="ip_type_filter" aria-label="IP 类型"><option value="">全部 IP 类型</option><option value="residential">住宅 IP</option><option value="hosting">机房 IP</option></select>
      <label class="filter-check"><input id="favorites_only" type="checkbox">只看收藏</label>
      <label class="filter-check"><input id="blacklist_only" type="checkbox">只看拉黑</label>
      <button id="clear_filters" type="button" class="quiet" hidden>清除筛选</button>
    </div>
    <p class="latency-hint"><span class="latency-source">实测</span> 为本机探测值，<span class="latency-source">公示</span> 为 VPNGate 官方值；不可用、检测中的节点显示「—」。</p>
    <table class="node-table">
      <caption class="sr-only">节点列表，选择节点名称可查看详情</caption>
      <colgroup><col class="node-col"><col class="state-col"><col class="latency-col"><col></colgroup>
      <thead><tr><th scope="col">国家 / 节点</th><th scope="col">状态</th><th scope="col">延迟</th><th scope="col">操作</th></tr></thead>
      <tbody id="rows"><tr><td colspan="4" class="empty-row">正在读取节点…</td></tr></tbody>
    </table>
    <div id="pagination_container" class="pagination-container" hidden>
      <span id="page_range"></span>
      <div class="page-buttons"><button id="btn_first_page" type="button">首页</button><button id="btn_prev_page" type="button">上一页</button><span id="page_number"></span><button id="btn_next_page" type="button">下一页</button><button id="btn_last_page" type="button">尾页</button></div>
    </div>
  </section>

  <div id="node_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="node_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1">
      <div class="dialog-head"><h3 id="node_modal_title">节点详情</h3><button type="button" class="dialog-close" aria-label="关闭" onclick="hideModal('node_modal')"><svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg></button></div>
      <dl id="node_detail" class="detail-list"></dl>
      <div class="dialog-actions"><button id="detail_favorite" type="button">收藏</button><button id="detail_blacklist" type="button">拉黑节点</button><button id="detail_test" type="button">复测节点</button></div>
    </div>
  </div>
  <div id="scope_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="scope_title" aria-hidden="true">
    <form class="modal-content" id="scope_form" tabindex="-1">
      <div class="dialog-head"><h3 id="scope_title">订阅范围</h3><button type="button" class="dialog-close" aria-label="关闭" onclick="hideModal('scope_modal')"><svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg></button></div>
      <p id="scope_hint">留空获取所有国家。要限制后台获取的节点，请填写国家代码，例如 JP, KR。</p>
      <label class="form-label" for="scope_codes">订阅国家代码</label>
      <input class="input-field" id="scope_codes" aria-describedby="scope_hint" autocomplete="off" spellcheck="false">
      <p id="scope_feedback" role="status"></p>
      <div class="dialog-actions"><button class="btn-primary" id="scope_save" type="submit">保存并更新节点</button></div>
    </form>
  </div>

  <!-- Credentials Modal (网页安全设置) -->
  <div id="credentials_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="credentials_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px;">
        <h3 id="credentials_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:20px; height:20px; color: var(--primary);" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></svg>
          网页安全
        </h3>
        <button type="button" aria-label="关闭网页安全设置" onclick="closeCredentialsModal()" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>
      
      <div id="credentials_error" role="alert" style="color: var(--danger); font-size: 13px; margin-bottom: 16px; padding: 8px 12px; background: rgba(244,63,94,0.1); border: 1px solid rgba(244,63,94,0.2); border-radius: 6px; display: none;"></div>
      <div id="credentials_success" role="status" aria-live="polite" style="color: var(--success); font-size: 13px; margin-bottom: 16px; padding: 8px 12px; background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.2); border-radius: 6px; display: none;"></div>

      <form id="credentials_form" onsubmit="saveCredentials(event)">
        <div class="form-group" style="margin-bottom: 12px;">
          <label class="form-label" for="cred_username">管理账号</label>
          <input type="text" id="cred_username" class="input-field" required placeholder="请输入管理账号">
        </div>
        
        <div class="form-group" style="margin-bottom: 12px;">
          <label class="form-label" for="cred_current_password">当前密码（确认身份）</label>
          <input type="password" id="cred_current_password" class="input-field" autocomplete="current-password" placeholder="修改安全设置需重新输入当前密码">
        </div>

        <div class="form-group" style="margin-bottom: 12px;">
          <label class="form-label" for="cred_password">新安全密码</label>
          <input type="password" id="cred_password" class="input-field" autocomplete="new-password" placeholder="留空则保留当前密码">
        </div>

        <div class="form-group" style="margin-bottom: 12px;">
          <label class="form-label" for="cred_port">网页管理端口</label>
          <input type="number" id="cred_port" class="input-field" required min="1" max="65535" placeholder="8787">
        </div>
        
        <div class="form-group" style="margin-bottom: 20px;">
          <label class="form-label" for="cred_suffix">登录安全后缀 (仅字母和数字)</label>
          <input type="text" id="cred_suffix" class="input-field" required pattern="[A-Za-z0-9]+" placeholder="EJsW2EeBo9lY">
        </div>
        
        <div style="display: flex; gap: 12px; justify-content: flex-end;">
          <button type="button" onclick="closeCredentialsModal()" style="height: 40px; padding: 0 16px; font-weight: 600; border-radius: 8px; border: 1px solid var(--border-color); background: transparent; color: var(--text-secondary); cursor: pointer;">取消</button>
          <button type="submit" id="credentials_submit_btn" class="btn-primary" style="height: 40px; padding: 0 20px; font-weight: 600; border-radius: 8px;">保存修改</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Network Modal (代理及网络设置，包括出站路由) -->
  <div id="channel_node_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="channel_node_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 520px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
        <h3 id="channel_node_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary);">为代理通道选择节点</h3>
        <button type="button" aria-label="关闭节点选择" onclick="hideModal('channel_node_modal')" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>
      <p style="margin: 0 0 12px; font-size: 12px; color: var(--text-secondary); line-height: 1.5;">仅影响这一条通道：选中后该通道会用新节点重建独立隧道，其他通道与主连接不受影响。已被其他通道占用的节点不会出现在列表中。</p>
      <input id="channel_node_search" type="search" placeholder="搜索国家或 IP" autocomplete="off" oninput="renderChannelNodePicker()" style="width: 100%; box-sizing: border-box; margin-bottom: 8px; padding: 8px 10px; border-radius: 8px; border: 1px solid #253043; background: #0e1522; color: #dbe4f3; font-size: 13px;">
      <div id="channel_node_count" style="margin: 0 0 8px; font-size: 12px; color: var(--text-secondary);"></div>
      <div id="channel_node_list" class="channel-picker"></div>
    </div>
  </div>
  <div id="node_channel_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="node_channel_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 460px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
        <h3 id="node_channel_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary);">为该节点选择代理通道</h3>
        <button type="button" aria-label="关闭通道选择" onclick="hideModal('node_channel_modal')" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>
      <p id="node_channel_modal_desc" style="margin: 0 0 12px; font-size: 12px; color: var(--text-secondary); line-height: 1.5;">选一条代理通道，把该节点切过去。</p>
      <div id="node_channel_list" class="channel-picker"></div>
    </div>
  </div>
  <div id="channel_policy_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="channel_policy_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 480px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
        <h3 id="channel_policy_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary);">通道策略</h3>
        <button type="button" aria-label="关闭通道策略" onclick="hideModal('channel_policy_modal')" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>
      <div id="policy_error" role="alert" style="color: var(--danger); font-size: 13px; margin-bottom: 16px; padding: 8px 12px; background: rgba(244,63,94,0.1); border: 1px solid rgba(244,63,94,0.2); border-radius: 6px; display: none;"></div>
      <form id="policy_form" onsubmit="saveChannelProfile(event)">
        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label" for="policy_channel">作用通道</label>
          <select id="policy_channel" class="input-field"></select>
          <p id="policy_mode_hint" style="margin: 6px 0 0; font-size: 12px; color: var(--text-secondary); line-height: 1.5;"></p>
        </div>
        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label" for="policy_alias">通道别名</label>
          <input id="policy_alias" class="input-field" maxlength="20" placeholder="例如：日本-电商、泰国-社媒" autocomplete="off">
          <p style="margin: 6px 0 0; font-size: 12px; color: var(--text-secondary); line-height: 1.5;">别名只显示在面板卡片上，不影响节点选择。</p>
        </div>
        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label" for="policy_country">固定国家</label>
          <select id="policy_country" class="input-field">
            <option value="">跟随全局（不锁定）</option>
          </select>
        </div>
        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label">IP 出站类型</label>
          <input type="hidden" id="policy_ip_type" value="all">
          <div class="option-group" id="policy_ip_type_group">
            <button type="button" class="option-card active" data-value="all" aria-pressed="true" onclick="setPolicyIpType('all')">
              <div class="option-card-title">跟随全局</div><div class="option-card-desc">使用代理路由设置</div>
            </button>
            <button type="button" class="option-card" data-value="residential" aria-pressed="false" onclick="setPolicyIpType('residential')">
              <div class="option-card-title">住宅 IP</div><div class="option-card-desc">优先运营商网络</div>
            </button>
            <button type="button" class="option-card" data-value="hosting" aria-pressed="false" onclick="setPolicyIpType('hosting')">
              <div class="option-card-title">机房 IP</div><div class="option-card-desc">仅数据中心节点</div>
            </button>
          </div>
        </div>
        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label" for="policy_tag">节点标签关键词</label>
          <input id="policy_tag" class="input-field" maxlength="64" placeholder="如 JP,KR 锁定两国；多个关键词逗号分隔，任一命中" autocomplete="off">
          <p style="margin: 6px 0 0; font-size: 12px; color: var(--text-secondary); line-height: 1.5;">两位字母（JP、KR）按国家代码精确匹配，可一次填多个国家；其他关键词按 IP / 主机名包含匹配。与上方「固定国家」同时填写时需同时满足。</p>
        </div>
        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label">标签匹配方式</label>
          <div class="option-group" id="policy_tag_mode_group">
            <button type="button" class="option-card active" data-value="any" aria-pressed="true" onclick="setPolicyTagMode('any')">
              <div class="option-card-title">并集</div><div class="option-card-desc">任一命中，取延迟最优</div>
            </button>
            <button type="button" class="option-card" data-value="chain" aria-pressed="false" onclick="setPolicyTagMode('chain')">
              <div class="option-card-title">顺序降级</div><div class="option-card-desc">按书写顺序，前一档无节点才降级</div>
            </button>
            <button type="button" class="option-card" data-value="prefer_first" aria-pressed="false" onclick="setPolicyTagMode('prefer_first')">
              <div class="option-card-title">优先回切</div><div class="option-card-desc">降级后第一档恢复，空闲时自动切回</div>
            </button>
          </div>
          <p style="margin: 6px 0 0; font-size: 12px; color: var(--text-secondary); line-height: 1.5;">并集：RU,JP 表示俄或日，谁延迟低用谁。顺序降级：优先 RU，RU 无可用节点才降级到 JP。优先回切：在顺序降级基础上，RU 恢复可用且通道空闲时自动切回 RU。</p>
        </div>
        <div class="form-group" style="margin-bottom: 8px;">
          <label class="form-label" for="policy_prefer">选路优先级</label>
          <select id="policy_prefer" class="input-field">
            <option value="latency">优先低延迟</option>
            <option value="score">优先评分</option>
            <option value="speed">优先速度</option>
          </select>
        </div>
        <div class="form-group" style="margin-bottom: 8px;">
          <label class="form-label" for="policy_rotate">定时轮换出口（分钟）</label>
          <input id="policy_rotate" class="input-field" type="number" min="0" max="1440" step="5" placeholder="0 = 关闭；5 ~ 1440" autocomplete="off">
          <div class="form-hint" style="margin-top: 6px; font-size: 12px; color: var(--text-secondary);">到点且通道空闲时自动换一个出口；有活跃连接则跳过本轮。填 0 关闭轮换。</div>
        </div>
        <div class="dialog-actions" style="display: flex; gap: 12px; justify-content: flex-end; margin-top: 22px;">
          <button type="button" class="btn-secondary" onclick="hideModal('channel_policy_modal')">取消</button>
          <button type="submit" id="policy_submit_btn" class="btn-primary" style="height: 40px; padding: 0 20px; font-weight: 600; border-radius: 8px;">保存策略</button>
        </div>
      </form>
    </div>
  </div>
  <div id="network_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="network_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 480px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px;">
        <h3 id="network_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:20px; height:20px; color: var(--primary);" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" /><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" /></svg>
          代理设置
        </h3>
        <button type="button" aria-label="关闭代理设置" onclick="closeNetworkModal()" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>
      
      <div id="network_error" role="alert" style="color: var(--danger); font-size: 13px; margin-bottom: 16px; padding: 8px 12px; background: rgba(244,63,94,0.1); border: 1px solid rgba(244,63,94,0.2); border-radius: 6px; display: none;"></div>
      <div id="network_success" role="status" aria-live="polite" style="color: var(--success); font-size: 13px; margin-bottom: 16px; padding: 8px 12px; background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.2); border-radius: 6px; display: none;"></div>

      <form id="network_form" onsubmit="saveNetwork(event)">
        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label" for="net_proxy_port">HTTP/SOCKS5 代理出站端口</label>
          <input type="number" id="net_proxy_port" class="input-field" required min="1024" max="65535" placeholder="7928">
        </div>

        <div class="form-group" style="margin-bottom: 16px;">
          <label class="form-label" for="net_proxy_channel_count">代理状态条数（1-20）</label>
          <input type="number" id="net_proxy_channel_count" class="input-field" required min="1" max="20" step="1" placeholder="1">
          <p id="proxy_count_hint" style="margin: 6px 0 0; font-size: 12px; color: var(--text-secondary); line-height: 1.5;">每条状态对应一个独立代理端口和一条独立 VPN 隧道，端口从上面的基础端口顺延。例如基础端口 7928、3 条 = 7928 / 7929 / 7930，各自出口 IP 不同。修改后服务会自动重启生效。</p>
        </div>

        <div style="border-top: 1px dashed rgba(255,255,255,0.08); padding-top: 16px; margin-bottom: 16px;">
          <div class="form-group" style="margin-bottom: 16px;">
            <label class="form-label">IP 出站路由模式</label>
            <input type="hidden" id="net_routing_mode" value="auto">
            <div class="option-group" id="routing_mode_group">
              <button type="button" class="option-card active" data-value="auto" aria-pressed="true" onclick="setRoutingMode('auto')">
                <div class="option-card-title">自动配置</div>
                <div class="option-card-desc">智能切换，最稳定</div>
              </button>
              <button type="button" class="option-card" data-value="favorites" aria-pressed="false" onclick="setRoutingMode('favorites')">
                <div class="option-card-title">仅用收藏</div><div class="option-card-desc">只连接已收藏的节点</div>
              </button>
              <button type="button" class="option-card" data-value="fixed_ip" aria-pressed="false" onclick="setRoutingMode('fixed_ip')">
                <div class="option-card-title">固定 IP</div>
                <div class="option-card-desc">锁定IP，不自动切换</div>
              </button>
              <button type="button" class="option-card" data-value="fixed_region" aria-pressed="false" onclick="setRoutingMode('fixed_region')">
                <div class="option-card-title">固定地区</div>
                <div class="option-card-desc">锁定特定国家地区</div>
              </button>
            </div>
          </div>
          
          <div id="net_force_country_group" class="form-group" style="margin-bottom: 16px; display: none;">
            <label class="form-label" for="net_force_country">锁定国家地区</label>
            <select id="net_force_country" class="input-field" style="background: rgba(255, 255, 255, 0.03); border: 1px solid var(--border-color); color: var(--text-primary); outline: none; cursor: pointer; width: 100%; height: 40px; border-radius: 8px; padding: 0 12px;">
              <option value="">正在加载节点国家...</option>
            </select>
          </div>
          
          <div class="form-group" style="margin-bottom: 16px;">
            <label class="form-label">IP 出站类型过滤</label>
            <input type="hidden" id="net_routing_ip_type" value="all">
            <div class="option-group" id="routing_ip_type_group">
              <button type="button" class="option-card active" data-value="all" aria-pressed="true" onclick="setRoutingIpType('all')">
                <div class="option-card-title">所有IP</div>
                <div class="option-card-desc">机房 + 住宅</div>
              </button>
              <button type="button" class="option-card" data-value="residential" aria-pressed="false" onclick="setRoutingIpType('residential')">
                <div class="option-card-title">住宅IP</div>
                <div class="option-card-desc">静态家宽</div>
              </button>
              <button type="button" class="option-card" data-value="hosting" aria-pressed="false" onclick="setRoutingIpType('hosting')">
                <div class="option-card-title">机房IP</div>
                <div class="option-card-desc">普通机房</div>
              </button>
            </div>
          </div>
          
          <div id="net_routing_warning" style="font-size: 12px; color: var(--text-secondary); line-height: 1.4; padding: 8px 12px; background: rgba(255, 255, 255, 0.02); border: 1px solid rgba(255, 255, 255, 0.05); border-radius: 6px; margin-top: 8px;">
            ℹ️ <strong>自动配置</strong>：全自动测试并选择最佳IP。在使用过程中，如果当前连接节点没有失效，将不再更换IP；如果当前节点失效，系统将立刻秒级自动漂移到其他最快的可用节点。
          </div>
        </div>
        
        <div style="display: flex; gap: 12px; justify-content: flex-end;">
          <button type="button" onclick="closeNetworkModal()" style="height: 40px; padding: 0 16px; font-weight: 600; border-radius: 8px; border: 1px solid var(--border-color); background: transparent; color: var(--text-secondary); cursor: pointer;">取消</button>
          <button type="submit" id="network_submit_btn" class="btn-primary" style="height: 40px; padding: 0 20px; font-weight: 600; border-radius: 8px;">保存修改</button>
        </div>
      </form>
    </div>
  </div>


  <div id="about_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="about_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1">
      <div class="dialog-head"><h3 id="about_title">版本更新</h3><button type="button" class="dialog-close" aria-label="关闭" onclick="hideModal('about_modal')"><svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg></button></div>
      <div class="version-current"><strong id="current_version_label">AimiliVPN</strong><div id="deployment_mode_label" class="version-current-meta"></div></div>
      <div class="form-group" id="update_password_group" style="margin: 12px 0; display: none;">
        <label class="form-label" for="update_password">当前管理密码（升级前确认）</label>
        <input type="password" id="update_password" class="input-field" autocomplete="current-password" placeholder="重新输入当前管理密码">
      </div>
      <div class="about-actions">
        <button type="button" id="btn_check_update" class="about-link-btn">检查更新</button>
        <button type="button" id="btn_apply_update" class="about-link-btn primary" hidden>立即升级</button>
      </div>
      <div id="update_check_status" class="update-check-status" role="status" hidden></div>
    </div>
  </div>

  <!-- Gateway Modal (网关自检与代理测试) -->
  <div id="gateway_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="gateway_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 600px; width: 90%;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
        <h3 id="gateway_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:20px; height:20px; color: var(--primary);" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M19 11H5m14 0a2 2 0 012 2v6a2 2 0 01-2 2H5a2 2 0 01-2-2v-6a2 2 0 012-2m14 0V9a2 2 0 00-2-2M5 11V9a2 2 0 012-2m0 0V5a2 2 0 012-2h6a2 2 0 012 2v2M7 7h10" /></svg>
          网关设置与自检
        </h3>
        <button type="button" aria-label="关闭网关设置" onclick="closeGatewayModal()" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>

      <!-- 服务列表 -->
      <div id="gateway_services_list" style="display: flex; flex-direction: column; gap: 12px; margin-bottom: 24px;">
        <div style="text-align: center; color: var(--text-secondary); padding: 20px 0;">
          <svg style="animation: spin 1s linear infinite; width: 20px; height: 20px; display: inline-block; margin-bottom: 8px;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><circle cx="12" cy="12" r="10" stroke="currentColor" stroke-opacity="0.2" fill="none"></circle><path d="M4 12a8 8 0 018-8" stroke="currentColor" fill="none"></path></svg>
          <div>正在加载系统网关状态...</div>
        </div>
      </div>

      <!-- 分割线 -->
      <div style="border-top: 1px dashed rgba(255, 255, 255, 0.08); margin: 20px 0;"></div>

      <!-- 本地代理出口检测 -->
      <div style="background: rgba(255, 255, 255, 0.02); border: 1px solid var(--border-color); border-radius: 12px; padding: 16px;">
        <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 12px;">
          <div class="stat-icon-wrapper" style="background: rgba(99, 102, 241, 0.1); border-color: rgba(99, 102, 241, 0.2); width: 36px; height: 36px; border-radius: 8px; flex-shrink: 0;">
            <svg xmlns="http://www.w3.org/2000/svg" class="stat-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" style="color: var(--primary); width: 18px; height: 18px;"><path stroke-linecap="round" stroke-linejoin="round" d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071a10.5 10.5 0 0114.14 0M1.414 8.05a16 16 0 0121.172 0" /></svg>
          </div>
          <div>
            <h4 style="margin: 0; font-size: 14px; font-weight: 600; color: var(--text-primary);">本地代理出口检测</h4>
            <p style="margin: 2px 0 0 0; font-size: 12px; color: var(--text-secondary);">检测 HTTP/SOCKS5 代理出站连通性与 IP</p>
          </div>
        </div>
        
        <div id="proxy_probe_channels" class="proxy-probe-list"></div>
        <p id="gateway_probe_status" class="gateway-probe-status" role="status" hidden></p>

        <div class="dialog-foot" style="margin-top: 14px;">
          <button id="btn_test_proxy" class="btn-primary" style="height: 36px; padding: 0 16px; font-size: 13px;">
            <svg xmlns="http://www.w3.org/2000/svg" style="width:14px; height:14px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" /></svg> 测试全部通道</button>
        </div>
      </div>

      <div class="dialog-foot">
        <button type="button" class="btn-secondary" onclick="closeGatewayModal()">关闭</button>
      </div>
    </div>
  </div>

  <!-- Logs Modal (日志监控与分类筛选) -->
  <div id="logs_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="logs_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 800px; width: 95%;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-wrap: wrap; gap: 12px;">
        <h3 id="logs_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:20px; height:20px; color: var(--primary);" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" /></svg>
          今日运行日志
        </h3>
        
        <div style="display: flex; align-items: center; gap: 10px; margin-left: auto;">
          <label class="form-label" for="log_filter_select" style="margin: 0; font-size: 13px; color: var(--text-secondary);">日志筛选:</label>
          <select id="log_filter_select" class="input-field" style="width: 150px; height: 36px; font-size: 13px; border-radius: 8px; padding: 0 10px; background: rgba(255, 255, 255, 0.03);" onchange="filterAndRenderLogs()">
            <option value="all">全部日志</option>
            <option value="proxy">代理相关 (Proxy)</option>
            <option value="vpn">VPN 连接 (VPN)</option>
            <option value="system">系统运行 (Main/Route)</option>
          </select>
        </div>
        
        <button type="button" aria-label="关闭日志" onclick="closeLogsModal()" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>

      <!-- Terminal Log Container -->
      <div id="log_terminal_container" style="background: #050811; border: 1px solid rgba(255, 255, 255, 0.05); border-radius: 10px; height: 400px; padding: 16px; overflow-y: auto; font-family: 'JetBrains Mono', Consolas, Courier, monospace; font-size: 12px; line-height: 1.5; text-align: left; white-space: pre-wrap; word-break: break-all; color: #a5b4fc; box-shadow: inset 0 4px 20px rgba(0,0,0,0.8); position: relative; margin-bottom: 20px;">
        <div style="color: var(--text-secondary); text-align: center; margin-top: 150px;">
          暂无今日运行日志记录。
        </div>
      </div>

      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div style="display: flex; gap: 8px;">
          <button type="button" onclick="copyLogContent()" class="btn-primary" style="height: 38px; padding: 0 16px; background: rgba(255,255,255,0.05); color: var(--text-primary); border: 1px solid var(--border-color);">
            <svg xmlns="http://www.w3.org/2000/svg" style="width:14px; height:14px; margin-right: 4px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M8 5H6a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2v-1M8 5a2 2 0 002 2h2a2 2 0 002-2M8 5a2 2 0 012-2h2a2 2 0 012 2m0 0h2a2 2 0 012 2v3m2 4H10m0 0l3-3m-3 3l3 3" /></svg>
            一键复制
          </button>
          <button type="button" onclick="exportLogContent()" class="btn-primary" style="height: 38px; padding: 0 16px; background: rgba(255,255,255,0.05); color: var(--text-primary); border: 1px solid var(--border-color);">
            <svg xmlns="http://www.w3.org/2000/svg" style="width:14px; height:14px; margin-right: 4px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" /></svg>
            导出日志
          </button>
        </div>
        <button type="button" class="btn-secondary" style="height: 38px; padding: 0 18px; font-size: 13px; font-weight: 600; border-radius: 8px; border: 1px solid var(--border-color); background: transparent; color: var(--text-secondary); cursor: pointer;" onclick="closeLogsModal()">关闭</button>
      </div>
    </div>
  </div>

  <!-- Blacklist Modal (节点黑名单管理) -->
  <div id="blacklist_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="blacklist_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 720px; width: 95%;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
        <h3 id="blacklist_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:20px; height:20px; color: var(--primary);" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" /></svg>
          节点黑名单
        </h3>
        <button type="button" aria-label="关闭黑名单" onclick="closeBlacklistModal()" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>
      <p style="margin: 0 0 14px; font-size: 12px; color: var(--text-secondary);">被拉黑的节点不会被自动选路。手动拉黑长期有效；因连通性失败自动拉黑的节点，到期后会自动恢复候选。</p>
      <div id="blacklist_list" style="display: flex; flex-direction: column; gap: 10px; max-height: 420px; overflow-y: auto;"></div>
      <div class="dialog-foot" style="margin-top: 16px; display: flex; justify-content: space-between; align-items: center; gap: 12px;">
        <button id="blacklist_clear" type="button" class="btn-secondary" style="height: 38px; padding: 0 16px; font-size: 13px; border: 1px solid var(--border-color); background: transparent; color: #f87171; cursor: pointer;">清空黑名单</button>
        <button type="button" class="btn-secondary" style="height: 38px; padding: 0 18px; font-size: 13px; font-weight: 600; border-radius: 8px; border: 1px solid var(--border-color); background: transparent; color: var(--text-secondary); cursor: pointer;" onclick="closeBlacklistModal()">关闭</button>
      </div>
    </div>
  </div>

  <!-- Node Auth Modal (节点出口 Basic Auth 鉴权) -->
  <div id="channel_auth_modal" class="modal" role="dialog" aria-modal="true" aria-labelledby="channel_auth_modal_title" aria-hidden="true">
    <div class="modal-content" tabindex="-1" style="max-width: 520px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px;">
        <h3 id="channel_auth_modal_title" style="margin: 0; font-size: 18px; font-weight: 700; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:20px; height:20px; color: var(--primary);" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></svg>
          SOCKS5 访问凭据
          <span id="na_subtitle" style="font-size: 12px; font-weight: 500; color: var(--text-secondary);"></span>
        </h3>
        <button type="button" aria-label="关闭访问凭据" onclick="hideModal('channel_auth_modal')" class="dialog-close">
          <svg xmlns="http://www.w3.org/2000/svg" style="width:18px; height:18px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" /></svg>
        </button>
      </div>

      <div id="na_error" role="alert" style="color: var(--danger); font-size: 13px; margin-bottom: 14px; padding: 8px 12px; background: rgba(244,63,94,0.1); border: 1px solid rgba(244,63,94,0.2); border-radius: 6px; display: none;"></div>

      <form id="channel_auth_form" onsubmit="saveChannelAuth(event)">
        <div class="form-group" style="margin-bottom: 14px; display: flex; align-items: flex-start; gap: 10px;">
          <input type="checkbox" id="na_allow" style="width: 18px; height: 18px; margin-top: 2px; accent-color: var(--primary);">
          <div>
            <label class="form-label" for="na_allow" style="margin: 0; font-size: 14px; color: var(--text-primary);">允许公网其他设备通过 SOCKS5 接入（需账号口令）</label>
            <div class="form-hint" style="margin-top: 4px; font-size: 12px; color: var(--text-secondary);">不勾选时仅服务器本机（127.0.0.1 / ::1）可访问，外地 IP 直接拒绝；勾选后对外监听 0.0.0.0，外地必须使用下面的账号口令。凭据绑定本通道，后台切换或更换出口节点不影响入口地址与账号口令。</div>
          </div>
        </div>

        <div class="form-group" style="margin-bottom: 14px;">
          <input type="text" id="na_url" class="input-field" readonly autocomplete="off" style="flex: 1; font-family: 'JetBrains Mono', Consolas, monospace; font-size: 13px;">
        </div>

        <div style="display: flex; gap: 12px; margin-bottom: 14px;">
          <div class="form-group" style="flex: 1; margin-bottom: 0;">
            <label class="form-label" for="na_username">用户名</label>
            <input type="text" id="na_username" class="input-field" placeholder="外部接入账号" autocomplete="off" style="flex: 1;">
          </div>
          <div class="form-group" style="flex: 1; margin-bottom: 0;">
            <label class="form-label" for="na_password">口令</label>
            <div style="display: flex; gap: 8px;">
              <input type="password" id="na_password" class="input-field" placeholder="外部接入口令" autocomplete="new-password" style="flex: 1;">
              <button type="button" id="na_pw_toggle" class="btn-secondary" style="height: 40px; padding: 0 14px; font-size: 13px; white-space: nowrap;" onclick="toggleChannelAuthPasswordVisibility()">显示</button>
            </div>
          </div>
        </div>

        <div class="form-group" style="margin-bottom: 14px;">
          <label class="form-label" for="na_allow_ips">IP 白名单（可选）</label>
          <input type="text" id="na_allow_ips" class="input-field" placeholder="每行一条，或逗号分隔：203.0.113.10, 198.51.100.0/24" autocomplete="off" style="flex: 1; font-family: 'JetBrains Mono', Consolas, monospace; font-size: 13px;">
          <div class="form-hint" style="margin-top: 4px; font-size: 12px; color: var(--text-secondary);">填写允许接入的 IP 或网段（CIDR），仅放行列内来源；留空表示关闭白名单，仅靠账号口令鉴权。本机回环 127.0.0.1 / ::1 始终免密；命中白名单后仍需填写账号口令。不支持域名、国家/地区名；若前置 NAT 或反代，这里应填 NAT/反代出口 IP。</div>
        </div>

        <div style="margin-bottom: 14px;">
          <button type="button" class="btn-secondary" style="height: 40px; padding: 0 16px; font-size: 13px;" onclick="randomChannelAuthCredentials()">随机生成账号和口令</button>
        </div>

        <div id="channel_auth_hint" class="form-hint" style="margin-top: 6px; font-size: 12px; color: var(--text-secondary);">勾选「允许公网接入」后，接入地址 = 公网主机 + 本通道端口（7928 起顺延，与本机访问同一端口），端口按通道固定、重启不变；需在云安全组放行该通道端口。未勾选时仅本机回环可访问。SOCKS5 无需域名证书，连接本身不加密；凭据按通道保存，出口故障时阻断，不回落服务器直出。</div>

        <div style="display: flex; gap: 12px; justify-content: flex-end; margin-top: 22px;">
          <button type="button" class="btn-secondary" onclick="copyChannelAuthUrl()" style="height: 40px; padding: 0 16px; font-weight: 600; border-radius: 8px; border: 1px solid var(--border-color); background: rgba(255,255,255,0.05); color: var(--text-primary); cursor: pointer;">复制地址</button>
          <button type="button" onclick="hideModal('channel_auth_modal')" style="height: 40px; padding: 0 16px; font-weight: 600; border-radius: 8px; border: 1px solid var(--border-color); background: transparent; color: var(--text-secondary); cursor: pointer;">取消</button>
          <button type="submit" id="na_submit_btn" class="btn-primary" style="height: 40px; padding: 0 20px; font-weight: 600; border-radius: 8px;">保存</button>
        </div>
      </form>
    </div>
  </div>
</main>
<script>
let nodes=[], state={}, testingNodeIds = new Set();
const favoriteRequestIds = new Set();
const blacklistRequestIds = new Set();
let disconnectInFlight = false;
let currentPage = 1;
const pageSize = 50;
const listCountries = new Set();
let detailNodeId = "";
let countryFilterSignature = "";
let lastNodesSnapshotSignature = "";

const $=id=>document.getElementById(id);
const esc=s=>String(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
function fetchWithTimeout(resource, options = {}, timeoutMs = 20000) {
  if (typeof AbortController === "undefined") return fetch(resource, options);
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);
  return fetch(resource, Object.assign({}, options, { signal: controller.signal }))
    .then(
      response => { window.clearTimeout(timeoutId); return response; },
      error => { window.clearTimeout(timeoutId); throw error; }
    );
}
async function readJsonResponse(response, fallbackMessage) {
  let data = {};
  let parsed = true;
  try {
    data = await response.json();
  } catch (error) {
    parsed = false;
  }
  if (!response.ok) {
    if (!parsed) {
      // 反向代理（Cloudflare / nginx）返回的是 HTML 错误页，而不是面板的 JSON
      throw new Error(`${fallbackMessage}：反向代理返回了 HTML 错误页（HTTP ${response.status}），请检查 Cloudflare 的 SSL 模式或 nginx 的 80→443 跳转`);
    }
    throw new Error((data && data.error) || `${fallbackMessage}（HTTP ${response.status}）`);
  }
  if (!parsed) throw new Error("服务器返回了无效数据");
  return data;
}
// 反向代理偶尔会吐 400/502；GET 是幂等的，退避后重试一次通常就恢复正常。
async function fetchPanel(url, options = {}, timeoutMs = 20000) {
  const method = String(options.method || "GET").toUpperCase();
  let response = await fetchWithTimeout(url, options, timeoutMs);
  if (method === "GET" && [400, 502, 503, 504].includes(response.status)) {
    await new Promise(resolve => window.setTimeout(resolve, 400));
    response = await fetchWithTimeout(url, options, timeoutMs);
  }
  return response;
}
function formatUrlHost(hostname) {
  const host = String(hostname || "");
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

let activeModalId = "";
let modalReturnFocus = null;
let previousBodyOverflow = "";
function showModal(id, preferredFocusSelector) {
  const modal = $(id);
  if (!modal) return;
  const trigger = document.activeElement;
  modalReturnFocus = $("admin_menu").contains(trigger) ? $("admin_btn") : trigger;
  setAdminMenu(false);
  previousBodyOverflow = document.body.style.overflow;
  activeModalId = id;
  modal.style.display = "flex";
  modal.setAttribute("aria-hidden", "false");
  document.body.style.overflow = "hidden";
  window.setTimeout(() => {
    if (activeModalId !== id) return;
    const preferred = preferredFocusSelector ? modal.querySelector(preferredFocusSelector) : null;
    const first = preferred || modal.querySelector('button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])');
    const focusTarget = first || modal.querySelector(".modal-content");
    if (focusTarget) focusTarget.focus();
  }, 0);
}
function hideModal(id) {
  const modal = $(id);
  if (!modal) return;
  modal.style.display = "none";
  modal.setAttribute("aria-hidden", "true");
  if (activeModalId === id) {
    activeModalId = "";
    document.body.style.overflow = previousBodyOverflow;
    const returnTarget = modalReturnFocus;
    modalReturnFocus = null;
    const target = returnTarget && returnTarget.isConnected && !returnTarget.disabled
      ? returnTarget : $("node_list_heading");
    target.focus({preventScroll: true});
  }
}
function closeActiveModal() {
  if (activeModalId === "credentials_modal") closeCredentialsModal();
  else if (activeModalId === "network_modal") closeNetworkModal();
  else if (activeModalId === "gateway_modal") closeGatewayModal();
  else if (activeModalId === "logs_modal") closeLogsModal();
  else if (activeModalId) hideModal(activeModalId);
}
document.querySelectorAll(".modal").forEach(modal => {
  modal.addEventListener("mousedown", event => {
    if (event.target === modal && activeModalId === modal.id) closeActiveModal();
  });
});
document.addEventListener("keydown", event => {
  if (!activeModalId) return;
  const modal = $(activeModalId);
  if (!modal) return;
  if (event.key === "Escape") {
    event.preventDefault();
    closeActiveModal();
    return;
  }
  if (event.key !== "Tab") return;
  const focusable = Array.from(modal.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'));
  const visible = focusable.filter(el => el.getClientRects().length);
  if (!visible.length) {
    event.preventDefault();
    modal.querySelector(".modal-content").focus();
    return;
  }
  const first = visible[0];
  const last = visible[visible.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});
const renderedHtmlCache = new WeakMap();
function setHtmlIfChanged(element, html) {
  if (!element || renderedHtmlCache.get(element) === html) return false;
  element.innerHTML = html;
  renderedHtmlCache.set(element, html);
  return true;
}
function isPageVisible() {
  return typeof document.hidden !== "boolean" || !document.hidden;
}
const translateIpType = t => {
  const dict = {"residential": "住宅 IP", "hosting": "机房 IP", "mobile": "移动网", "unknown": "未知", "proxy": "代理 IP"};
  return dict[t] || t || "-";
};

function ipTypeLabel(node) {
  if (!node.ip_type) return "尚无结果";
  if (node.ip_type === "unknown") return "未能确认";
  if (node.ip_type === "residential") return "疑似住宅 IP";
  return translateIpType(node.ip_type);
}

let regionNamesZh = null;
// ISO 3166-1 alpha-2 → 中文名，用浏览器内置区域名表兜住英文国家名（Peru / Venezuela 等）。
function regionNameZh(code) {
  const key = String(code || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(key)) return "";
  try {
    if (!regionNamesZh && typeof Intl !== "undefined" && Intl.DisplayNames) {
      regionNamesZh = new Intl.DisplayNames(["zh-CN"], { type: "region" });
    }
    return regionNamesZh ? (regionNamesZh.of(key) || "") : "";
  } catch (err) {
    return "";
  }
}

const translateCountry = (c, code) => {
  const dict = {
    "Japan": "日本",
    "Korea Republic of": "韩国",
    "Korea": "韩国",
    "Republic of Korea": "韩国",
    "Thailand": "泰国",
    "United States": "美国",
    "United Kingdom": "英国",
    "Russian Federation": "俄罗斯",
    "Russian": "俄罗斯",
    "Viet Nam": "越南",
    "Vietnam": "越南",
    "China": "中国",
    "Taiwan": "台湾",
    "Taiwan Province of China": "台湾",
    "Hong Kong": "香港",
    "Singapore": "新加坡",
    "Malaysia": "马来西亚",
    "Indonesia": "印度尼西亚",
    "India": "印度",
    "Philippines": "菲律宾",
    "Australia": "澳大利亚",
    "New Zealand": "新西兰",
    "Canada": "加拿大",
    "Ukraine": "乌克兰",
    "France": "法国",
    "Germany": "德国",
    "Netherlands": "荷兰",
    "Sweden": "瑞典",
    "Norway": "挪威",
    "Spain": "西班牙",
    "Turkey": "土耳其",
    "South Africa": "南非",
    "Brazil": "巴西",
    "Argentina": "阿根廷",
    "Chile": "智利",
    "Mexico": "墨西哥",
    "Egypt": "埃及",
    "Romania": "罗马尼亚",
    "Poland": "波兰",
    "Kazakhstan": "哈萨克斯坦",
    "Georgia": "格鲁吉亚",
    "Mongolia": "蒙古",
    "Saudi Arabia": "沙特阿拉伯",
    "Iran": "伊朗",
    "Iraq": "伊拉克",
    "Colombia": "哥伦比亚",
    "Cambodia": "柬埔寨",
    "Ireland": "爱尔兰",
    "Italy": "意大利",
    "Switzerland": "瑞士",
    "Belgium": "比利时",
    "Austria": "奥地利",
    "Denmark": "丹麦",
    "Finland": "芬兰",
    "Portugal": "葡萄牙",
    "Greece": "希腊",
    "Czech Republic": "捷克",
    "Hungary": "匈牙利",
    "Israel": "以色列",
    "United Arab Emirates": "阿联酋",
    "UAE": "阿联酋",
    "Macao": "澳门",
    "Macau": "澳门",
    "Iceland": "冰岛",
    "Luxembourg": "卢森堡",
    "Peru": "秘鲁",
    "Venezuela": "委内瑞拉",
    "Bolivia": "玻利维亚",
    "Costa Rica": "哥斯达黎加",
    "Panama": "巴拿马",
    "Paraguay": "巴拉圭",
    "Ecuador": "厄瓜多尔",
    "Uruguay": "乌拉圭",
    "Guatemala": "危地马拉",
    "Honduras": "洪都拉斯",
    "Nicaragua": "尼加拉瓜",
    "El Salvador": "萨尔瓦多",
    "Dominican Republic": "多米尼加",
    "Puerto Rico": "波多黎各",
    "Kenya": "肯尼亚",
    "Nigeria": "尼日利亚",
    "Ghana": "加纳",
    "Tanzania": "坦桑尼亚",
    "Uganda": "乌干达",
    "Zimbabwe": "津巴布韦",
    "Zambia": "赞比亚",
    "Botswana": "博茨瓦纳",
    "Namibia": "纳米比亚",
    "Mozambique": "莫桑比克",
    "Angola": "安哥拉",
    "Senegal": "塞内加尔",
    "Cote d'Ivoire": "科特迪瓦",
    "Morocco": "摩洛哥",
    "Tunisia": "突尼斯",
    "Algeria": "阿尔及利亚",
    "Lebanon": "黎巴嫩",
    "Jordan": "约旦",
    "Kuwait": "科威特",
    "Bahrain": "巴林",
    "Qatar": "卡塔尔",
    "Oman": "阿曼",
    "Yemen": "也门",
    "Cyprus": "塞浦路斯",
    "Malta": "马耳他",
    "Montenegro": "黑山",
    "Bosnia and Herzegovina": "波黑",
    "North Macedonia": "北马其顿",
    "Belarus": "白俄罗斯",
    "Bulgaria": "保加利亚",
    "Croatia": "克罗地亚",
    "Slovenia": "斯洛文尼亚",
    "Slovakia": "斯洛伐克",
    "Serbia": "塞尔维亚",
    "Lithuania": "立陶宛",
    "Latvia": "拉脱维亚",
    "Estonia": "爱沙尼亚",
    "Moldova": "摩尔多瓦",
    "Albania": "阿尔巴尼亚",
    "Armenia": "亚美尼亚",
    "Azerbaijan": "阿塞拜疆",
    "Uzbekistan": "乌兹别克斯坦",
    "Kyrgyzstan": "吉尔吉斯斯坦",
    "Tajikistan": "塔吉克斯坦",
    "Turkmenistan": "土库曼斯坦",
    "Nepal": "尼泊尔",
    "Bangladesh": "孟加拉国",
    "Pakistan": "巴基斯坦",
    "Sri Lanka": "斯里兰卡",
    "Myanmar": "缅甸",
    "Laos": "老挝",
    "Brunei": "文莱"
  };
  const key = String(c || "").trim();
  if (dict[key]) return dict[key];
  if (key && !/[\u4e00-\u9fff]/.test(key)) {
    const zh = regionNameZh(code);
    if (zh) return zh;
  }
  return key || "-";
};

const translateStatus = s => {
  const dict = {"available": "可用", "unavailable": "不可用", "testing": "检测中", "not_checked": "待检测"};
  return dict[s] || s || "待检测";
};

function getLatencyClass(ms) {
  if (!ms) return '';
  if (ms < 50) return 'latency-good';
  if (ms < 150) return 'latency-medium';
  return 'latency-poor';
}

function countryFlag(countryShort) {
  // Windows 没有旗标字体，区域指示符会退化成 "PL"/"RU" 两字母。
  // 统一输出代码徽章，跨平台一致，也不依赖字体。
  const code = String(countryShort || "").trim().toUpperCase();
  return /^[A-Z]{2}$/.test(code) ? code : "";
}

// 节点 ID 由「国家代码_IP_端口_协议」拼成；节点已从列表消失（源站下线）时靠它还原国家。
function countryFromNodeId(nodeId) {
  const match = String(nodeId || "").trim().match(/^([A-Za-z]{2})_/);
  if (!match) return "";
  const code = match[1].toUpperCase();
  if (code === "XX") return "";
  return regionNameZh(code) || code;
}

// 节点当前实际生效的延迟：优先节点自身的实测值；已连接但节点值为 0 时，回落到所在通道的实测延迟。
function latencyForNode(node, fallbackMs) {
  const measured = Number(node && node.latency_ms) || 0;
  if (measured > 0) return measured;
  return Number(fallbackMs) || 0;
}

// 一条通道最近一次测到的延迟：nodeId -> ms（主连接取 state.proxy_latency_ms）
function channelLatencyMap() {
  const map = new Map();
  (state.proxy_channels || []).forEach(ch => {
    if (!ch || ch.disabled === true || ch.status === "disabled") return;
    const id = ch.node_id || "";
    const ms = Number(ch.latency_ms) || 0;
    if (id && ms > 0 && !map.has(id)) map.set(id, ms);
  });
  return map;
}

function fallbackLatencyForNode(node, latencyMap) {
  if (!node) return 0;
  if (node.active) return Number(state.proxy_latency_ms) || 0;
  return latencyMap ? (latencyMap.get(node.id) || 0) : 0;
}

function nodeLatencyHtml(node, fallbackMs) {
  const status = node && node.active ? "connected" : ((node && node.probe_status) || "not_checked");
  const measured = latencyForNode(node, fallbackMs);
  if (status === "connected") {
    if (measured > 0) {
      return `<span class="latency-val ${getLatencyClass(measured)}" title="该通道当前实测延迟（ICMP 探测）">${measured} ms<span class="latency-source">实测</span></span>`;
    }
    return `<span class="latency-val latency-muted" title="已连接，本轮尚未测到延迟">—</span>`;
  }
  // 不可用 / 检测中 / 待检测：不展示「漂亮」的历史延迟，避免误导选型
  if (status === "unavailable") {
    return `<span class="latency-val latency-muted" title="延迟为探测时点值，不代表可连接">—</span>`;
  }
  if (status === "testing" || status === "not_checked") {
    return `<span class="latency-val latency-muted" title="本轮尚未完成检测">—</span>`;
  }
  if (measured > 0) {
    return `<span class="latency-val ${getLatencyClass(measured)}" title="本机实测延迟（ICMP 探测）">${measured} ms<span class="latency-source">实测</span></span>`;
  }
  const estimated = Number(node && node.ping) || 0;
  if (estimated > 0) {
    return `<span class="latency-val latency-estimated" title="VPNGate 公示值，非本机探测">~${estimated} ms<span class="latency-source">公示</span></span>`;
  }
  return `<span class="latency-val latency-muted">—</span>`;
}

function updateCountryFilterLabel() {
  const label = $("country_filter_label");
  if (!label) return;
  const count = listCountries.size;
  label.textContent = count ? `已选 ${count} 个国家` : "所有国家";
}

function updateCountryFilter() {
  const countries = new Map();
  nodes.forEach(node => {
    if (!node) return;
    const code = String(node.country_short || "").trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) return;
    const current = countries.get(code) || {
      code,
      name: translateCountry(node.country, node.country_short) || code,
      count: 0,
    };
    current.count += 1;
    countries.set(code, current);
  });
  listCountries.forEach(code => {
    if (!countries.has(code)) {
      countries.set(code, { code, name: code, count: 0 });
    }
  });
  const options = Array.from(countries.values()).sort((a, b) =>
    a.name.localeCompare(b.name, "zh-CN") || a.code.localeCompare(b.code)
  );
  const signature = JSON.stringify(options);
  if (signature !== countryFilterSignature) {
    const container = $("country_filter_options");
    const focusedCode = container.contains(document.activeElement) ? document.activeElement.value : null;
    container.innerHTML = options.length
      ? options.map(item => `
          <label class="country-option">
            <input
              class="country-option-input"
              type="checkbox"
              value="${esc(item.code)}"
              ${listCountries.has(item.code) ? "checked" : ""}
              onchange="toggleListCountry(this)"
            >
            <span class="country-option-box" aria-hidden="true"></span>
            <span class="country-option-flag" aria-hidden="true">${esc(countryFlag(item.code))}</span>
            <span class="country-option-name">${esc(item.name)}</span>
            <span class="country-option-count">${item.count}</span>
          </label>
        `).join("")
      : '<div style="padding:12px; color:var(--text-secondary); font-size:13px;">暂无国家数据</div>';
    if (focusedCode) {
      const next = Array.from(container.querySelectorAll("input")).find(input => input.value === focusedCode);
      (next || $("country_filter_button")).focus({preventScroll: true});
    }
    countryFilterSignature = signature;
  }
  document.querySelectorAll(".country-option-input").forEach(input => {
    input.checked = listCountries.has(input.value);
  });
  updateCountryFilterLabel();
}

function setCountryFilterOpen(open) {
  const button = $("country_filter_button");
  const panel = $("country_filter_panel");
  if (!button || !panel) return;
  button.setAttribute("aria-expanded", open ? "true" : "false");
  panel.hidden = !open;
}

function toggleListCountry(input) {
  const code = String(input.value || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return;
  if (input.checked) listCountries.add(code);
  else listCountries.delete(code);
  currentPage = 1;
  updateCountryFilterLabel();
  render();
}

function clearCountryFilter(event) {
  if (event) event.stopPropagation();
  listCountries.clear();
  document.querySelectorAll(".country-option-input").forEach(input => {
    input.checked = false;
  });
  currentPage = 1;
  updateCountryFilterLabel();
  render();
}

function getFilteredNodes() {
  const selectedIpType = $("ip_type_filter").value;
  const selectedStatus = $("status_filter").value;
  const usedByChannel = channelNodeUsageMap();
  return nodes.filter(n => {
    if (!n) return false;
    const inUse = Boolean(n.active) || usedByChannel.has(n.id);
    const countryCode = String(n.country_short || "").trim().toUpperCase();
    if (listCountries.size && !listCountries.has(countryCode)) {
      return false;
    }
    if (selectedIpType) {
      if (selectedIpType === "residential" && !["residential", "mobile"].includes(n.ip_type)) {
        return false;
      }
      if (selectedIpType === "hosting" && n.ip_type !== "hosting") {
        return false;
      }
    }
    if (selectedStatus === "available" && n.probe_status !== "available" && !inUse) {
      return false;
    }
    if (["testing", "not_checked"].includes(selectedStatus) && (inUse || (n.probe_status || "not_checked") !== selectedStatus)) {
      return false;
    }
    // 正被某条通道使用的节点不算「不可用」，否则会出现「已连接却列在不可用里」
    if (selectedStatus === "unavailable" && (n.probe_status !== "unavailable" || inUse)) {
      return false;
    }
    const favoriteIds = Array.isArray(state.favorite_node_ids) ? state.favorite_node_ids : [];
    if ($("favorites_only").checked && !favoriteIds.includes(n.id)) {
      return false;
    }
    if ($("blacklist_only").checked && !isBlacklisted(n.id)) {
      return false;
    }
    return true;
  });
}

function blacklistMap() {
  return (state && state.blacklist) || {};
}

function isBlacklisted(id) {
  return Object.prototype.hasOwnProperty.call(blacklistMap(), id);
}

function nodeAddress(node) {
  const host = node.ip || node.remote_host;
  return host ? formatUrlHost(host) + (node.remote_port ? ":" + node.remote_port : "") : "—";
}

function setText(element, text) {
  if (element.textContent !== text) element.textContent = text;
}

function pendingChannelSwitchInfo() {
  // 任意附加通道（#2 起）正在切换时，顶部状态也要跟着变；取第一个在切换的通道。
  const list = (Array.isArray(state.proxy_channels) ? state.proxy_channels : []).filter(Boolean);
  for (const ch of list) {
    if (ch.index < 1) continue;
    if (ch.disabled === true || ch.status === "disabled") continue;
    const target = channelPendingSwitch.get(ch.index) || ch.pending_node_id || "";
    if (target && target !== "~auto") return { index: ch.index, nodeId: target };
  }
  return null;
}

function renderConnection(activeNode) {
  let title = "未连接", tone = "idle", note = "";
  const pendingSwitch = Boolean(mainSwitchPendingNodeId);
  const otherPending = pendingSwitch ? null : pendingChannelSwitchInfo();
  const tunnelNode = (pendingSwitch && nodes.find(n => n.id === mainSwitchPendingNodeId))
    || (otherPending && nodes.find(n => n.id === otherPending.nodeId))
    || activeNode || nodes.find(n => n.id === state.active_openvpn_node_id);
  if (pendingSwitch) {
    title = "正在切换节点"; tone = "busy";
    note = `正在为通道 #1（主）建立隧道并验证出口 IP，目标 ${tunnelNode ? nodeAddress(tunnelNode) : "新节点"}。`;
  } else if (otherPending) {
    title = "正在切换节点"; tone = "busy";
    note = `正在为代理通道 #${otherPending.index + 1} 切换节点，目标 ${tunnelNode ? nodeAddress(tunnelNode) : "新节点"}。`;
  } else if (state.is_connecting) {
    title = "正在连接"; tone = "busy"; note = state.last_check_message || "正在验证节点出口。";
  } else if (activeNode && state.proxy_ok) {
    title = "代理可用"; tone = "ok";
    if (state.proxy_ip && state.proxy_ip !== "-") {
      const report = state.exit_ip_info?.ip === state.proxy_ip ? state.exit_ip_info : null;
      const info = report ? [report.owner, report.asn, ipTypeLabel(report)].filter(Boolean) : [];
      note = ["实际出口 IP " + state.proxy_ip, ...info].join(" · ");
    }
  } else if (state.active_openvpn_node_id && state.proxy_ok === false) {
    title = "出口异常"; tone = "error"; note = state.proxy_error || "可在管理中的网关自检查看连通性。";
  } else if (state.connection_enabled === false) {
    title = "已断开"; note = "选择一个可用节点即可重新连接。";
  } else if (["fetching", "testing"].includes(state.scan_phase)) {
    title = "正在准备代理"; tone = "busy"; note = "首个节点通过检测后会自动连接。";
  } else if (!nodes.some(node => node.probe_status === "available")) {
    note = "等待可用节点。";
  }
  $("active_node_card").dataset.tone = tone;
  setText($("connection_status"), title);
  setText($("connection_node"), tunnelNode ? `${translateCountry(tunnelNode.country, tunnelNode.country_short)} · ${nodeAddress(tunnelNode)}` : (countryFromNodeId(state.active_openvpn_node_id) || "—"));
  renderProxyChannels();
}

function renderProxyChannels() {
  const box = $("proxy_channel_list");
  if (!box) return;
  const list = Array.isArray(state.proxy_channels) ? state.proxy_channels.filter(Boolean) : [];
  box.textContent = "";
  list.forEach(ch => {
    const disabled = ch.disabled === true || ch.status === "disabled";
    const localTarget = channelPendingSwitch.get(ch.index) || "";
    if (localTarget && (disabled || (ch.status === "online"
      && (localTarget === "~auto" || ch.node_id === localTarget)))) {
      channelPendingSwitch.delete(ch.index);
    }
    let failure = channelSwitchErrors.get(ch.index) || null;
    if (failure && failure.until < Date.now()) {
      channelSwitchErrors.delete(ch.index);
      failure = null;
    }
    const pendingTarget = disabled ? "" : (channelPendingSwitch.get(ch.index) || ch.pending_node_id || "");
    const pendingMain = ch.index === 0 && Boolean(mainSwitchPendingNodeId);
    const pendingNodeId = pendingMain ? mainSwitchPendingNodeId : pendingTarget;
    const viewStatus = (pendingMain || pendingNodeId) ? "connecting" : ch.status;
    // 所有通道共用同一套状态：可用 / 切换中 / 切换失败 / 已断开 / 待连接
    const tone = disabled ? "off"
      : (failure ? "error"
        : (viewStatus === "online" ? "ok"
          : (viewStatus === "connecting" ? "busy" : (viewStatus === "error" ? "error" : "idle"))));
    const row = document.createElement("div");
    row.className = "channel-row";
    row.dataset.tone = tone;

    const name = document.createElement("span");
    name.className = "channel-name";
    name.textContent = ch.index === 0 ? "代理通道 #1（主）" : `代理通道 #${ch.index + 1}`;
    if (ch.alias) {
      const tag = document.createElement("span");
      tag.className = "channel-alias-tag";
      tag.textContent = ch.alias;
      name.appendChild(tag);
    }

    const url = document.createElement("code");
    url.className = "connection-value address";
    const scopeLabel = ch.external ? "公网" : "本机";
    url.textContent = `${ch.url || `http://127.0.0.1:${ch.port}`}（${scopeLabel}）`;

    const exit = document.createElement("span");
    exit.className = "channel-exit";
    if (disabled) {
      exit.textContent = "出口 IP —（已断开）";
    } else if (viewStatus === "online" && !failure) {
      exit.textContent = `出口 IP ${ch.ip || "获取中"}`;
    } else if (viewStatus === "connecting") {
      exit.textContent = "出口 IP 获取中…";
    } else {
      exit.textContent = "出口 IP —";
    }
    if (!disabled && !failure && viewStatus === "online" && ch.ip) exit.dataset.tone = "ok";

    const status = document.createElement("span");
    status.className = "channel-status";
    const pendingNode = pendingNodeId ? nodes.find(n => n.id === pendingNodeId) : null;
    const pendingLabel = pendingNode ? translateCountry(pendingNode.country, pendingNode.country_short) : "";
    if (disabled) {
      status.textContent = "已手动断开";
    } else if (pendingNodeId) {
      status.textContent = `正在切换到 ${pendingLabel || "新节点"}…`;
    } else if (failure) {
      status.textContent = `切换失败：${failure.message}`;
    } else if (viewStatus === "online") {
      const node = nodes.find(n => n.id === ch.node_id);
      const label = node
        ? translateCountry(node.country, node.country_short)
        : (countryFromNodeId(ch.node_id) || "已连接");
      status.textContent = [label, ch.latency_ms ? ch.latency_ms + " ms" : ""].filter(Boolean).join(" · ");
    } else if (viewStatus === "connecting") {
      status.textContent = ch.index === 0 ? "正在建立隧道…" : "正在建立独立隧道…";
    } else if (viewStatus === "error") {
      status.textContent = `节点切换失败：${ch.error || "隧道未建立，正在重试"}`;
    } else {
      status.textContent = ch.error || "待连接";
    }

    const actions = document.createElement("span");
    actions.className = "channel-actions";

    const primary = ch.index === 0;
    const busy = channelActionInFlight === ch.index;

    const switchBtn = document.createElement("button");
    switchBtn.type = "button";
    switchBtn.className = "channel-btn quiet";
    switchBtn.textContent = "切换";
    switchBtn.disabled = disabled || busy || Boolean(pendingNodeId) || (ch.index === 0 && state.is_connecting === true);
    switchBtn.setAttribute("aria-label", `为代理通道 #${ch.index + 1} 切换节点`);
    switchBtn.addEventListener("click", () => openChannelNodePicker(ch.index));

    let policyBtn = document.createElement("button");
    policyBtn.type = "button";
    policyBtn.className = "channel-btn quiet";
    policyBtn.textContent = "策略";
    policyBtn.disabled = disabled || busy;
    policyBtn.setAttribute("aria-label", `设置代理通道 #${ch.index + 1} 策略`);
    policyBtn.addEventListener("click", () => openChannelPolicy(ch.index));

    const authBtn = document.createElement("button");
    authBtn.type = "button";
    authBtn.className = "channel-btn quiet";
    authBtn.textContent = "凭据";
    authBtn.setAttribute("aria-label", `查看代理通道 #${ch.index + 1} 接入凭据`);
    authBtn.addEventListener("click", () => openChannelAuthModal(ch.index));

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "channel-btn quiet";
    if (primary) {
      toggleBtn.textContent = ch.status === "online" || ch.status === "connecting" ? "断开连接" : "未连接";
      toggleBtn.disabled = ch.status === "idle" || busy;
      toggleBtn.setAttribute("aria-label", "断开主连接");
      toggleBtn.addEventListener("click", () => disconnectNode());
    } else {
      toggleBtn.textContent = disabled ? "重新连接" : "断开连接";
      toggleBtn.disabled = busy;
      toggleBtn.setAttribute("aria-label", `${disabled ? "重新连接" : "断开"}代理通道 #${ch.index + 1}`);
      toggleBtn.addEventListener("click", () => toggleChannelConnection(ch.index, !disabled));
    }

    actions.append(switchBtn);
    if (policyBtn) actions.append(policyBtn);
    actions.append(authBtn);
    actions.append(toggleBtn);
    row.append(name, url, exit, status, actions);
    box.appendChild(row);
  });
}

function channelUsedNodeIds(excludeIndex) {
  const used = new Set();
  if (excludeIndex !== 0 && state.active_openvpn_node_id) used.add(state.active_openvpn_node_id);
  (state.proxy_channels || []).forEach(ch => {
    if (ch && ch.index !== excludeIndex && ch.index > 0 && ch.node_id) used.add(ch.node_id);
  });
  return used;
}

function openChannelNodePicker(index) {
  channelPickerIndex = index;
  const title = $("channel_node_modal_title");
  if (title) title.textContent = index === 0 ? "为主连接（代理通道 #1）选择节点" : `为代理通道 #${index + 1} 选择节点`;
  const search = $("channel_node_search");
  if (search) search.value = "";
  renderChannelNodePicker();
  showModal("channel_node_modal", "#channel_node_list button");
}

let policyChannelIndex = 0;
let policyIpType = "";
let policyTagMode = "any";

function currentFormProfile() {
  return {
    force_country: $("policy_country") ? $("policy_country").value : "",
    routing_ip_type: policyIpType,
    node_tag: $("policy_tag") ? $("policy_tag").value : "",
    tag_mode: policyTagMode
  };
}

function setPolicyIpType(value) {
  policyIpType = value;
  document.querySelectorAll("#policy_ip_type_group .option-card").forEach(card => {
    const selected = card.getAttribute("data-value") === value;
    card.setAttribute("aria-pressed", selected ? "true" : "false");
    card.classList.toggle("active", selected);
  });
  refreshPolicyHint(currentFormProfile());
}

function setPolicyTagMode(value) {
  policyTagMode = ["any", "chain", "prefer_first"].includes(value) ? value : "any";
  document.querySelectorAll("#policy_tag_mode_group .option-card").forEach(card => {
    const selected = card.getAttribute("data-value") === policyTagMode;
    card.setAttribute("aria-pressed", selected ? "true" : "false");
    card.classList.toggle("active", selected);
  });
  refreshPolicyHint(currentFormProfile());
}

function populatePolicyCountries(selected) {
  const select = $("policy_country");
  if (!select) return;
  const countMap = {};
  nodes.forEach(n => {
    const code = String(n.country_short || "").trim().toUpperCase();
    const c = translateCountry(n.country, code);
    if (/^[A-Z]{2}$/.test(code) && c) countMap[code] = { name: c };
  });
  const countries = Object.keys(countMap).sort((a, b) => countMap[a].name.localeCompare(countMap[b].name, "zh-CN"));
  let html = '<option value="">跟随全局（不锁定）</option>';
  countries.forEach(code => {
    html += `<option value="${esc(code)}">${esc(countryFlag(code))} ${esc(countMap[code].name)}</option>`;
  });
  select.innerHTML = html;
  if (selected) select.value = selected;
}

function refreshPolicyHint(profile) {
  const hint = $("policy_mode_hint");
  if (!hint) return;
  const independent = Boolean(profile.force_country || profile.routing_ip_type || profile.node_tag);
  hint.textContent = independent
    ? "已配置独立约束：该通道不再跟随全局收藏 / 锁定地区，按下面的国家、IP 类型、标签选路。"
    : "未配置独立约束：该通道完全跟随「管理 → 代理路由」的全局设置。";
}

function applyPolicyProfileToForm(index) {
  const profiles = (state && state.channel_profiles) || {};
  const profile = profiles[String(index)] || {};
  $("policy_alias").value = profile.alias || "";
  populatePolicyCountries(profile.force_country || "");
  setPolicyIpType(profile.routing_ip_type || "");
  setPolicyTagMode(profile.tag_mode || "any");
  $("policy_tag").value = profile.node_tag || "";
  $("policy_prefer").value = profile.prefer || "latency";
  $("policy_rotate").value = profile.rotate_interval_minutes || 0;
  refreshPolicyHint(profile);
}

function openChannelPolicy(index) {
  policyChannelIndex = index;
  const select = $("policy_channel");
  if (select) {
    select.textContent = "";
    (state.proxy_channels || []).forEach(ch => {
      const opt = document.createElement("option");
      opt.value = String(ch.index);
      const label = ch.index === 0 ? "主连接（代理通道 #1）" : `代理通道 #${ch.index + 1}`;
      opt.textContent = `${label}${ch.alias ? "（" + ch.alias + "）" : ""}`;
      if (ch.index === index) opt.selected = true;
      select.appendChild(opt);
    });
    select.onchange = () => {
      applyPolicyProfileToForm(parseInt(select.value, 10) || 0);
    };
  }
  applyPolicyProfileToForm(index);
  const countrySelect = $("policy_country");
  if (countrySelect) countrySelect.onchange = () => refreshPolicyHint(currentFormProfile());
  const tagInput = $("policy_tag");
  if (tagInput) tagInput.oninput = () => refreshPolicyHint(currentFormProfile());
  $("policy_error").style.display = "none";
  showModal("channel_policy_modal", "#policy_alias");
}

async function saveChannelProfile(e) {
  e.preventDefault();
  const errorDiv = $("policy_error");
  errorDiv.style.display = "none";
  const submitBtn = $("policy_submit_btn");
  const index = parseInt(($("policy_channel") || {}).value || policyChannelIndex, 10);
  submitBtn.disabled = true;
  submitBtn.textContent = "保存中...";
  try {
    const res = await fetchWithTimeout("./api/update_channel_profile", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        index,
        alias: $("policy_alias").value,
        force_country: $("policy_country").value,
        routing_ip_type: policyIpType,
        node_tag: $("policy_tag").value,
        tag_mode: policyTagMode,
        prefer: $("policy_prefer").value,
        rotate_interval_minutes: $("policy_rotate").value,
      })
    }, 15000);
    const data = await readJsonResponse(res, "保存通道策略失败");
    if (res.ok && data.ok) {
      hideModal("channel_policy_modal");
      load();
    } else {
      errorDiv.textContent = data.error || "保存失败，请检查输入";
      errorDiv.style.display = "block";
    }
  } catch (err) {
    errorDiv.textContent = "连接服务器失败，请稍后重试";
    errorDiv.style.display = "block";
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "保存策略";
  }
}

// 「管理 → 代理路由」里选定的 IP 出站类型，通道节点选择弹窗必须遵守，否则会被服务端拒绝连接。
function currentRoutingIpType() {
  const value = state && state.routing_ip_type ? String(state.routing_ip_type) : "all";
  return value === "residential" || value === "hosting" ? value : "all";
}

function routingIpTypeLabel() {
  const mode = currentRoutingIpType();
  if (mode === "residential") return "住宅 IP";
  if (mode === "hosting") return "机房 IP";
  return "";
}

// 与服务端 matches_routing_ip_type() 保持一致：住宅需中高置信度的 residential/mobile，机房仅认 hosting。
function nodeMatchesIpType(node, mode) {
  if (mode === "all") return true;
  if (!node) return false;
  const ipType = node.ip_type;
  if (mode === "residential") {
    return (ipType === "residential" || ipType === "mobile")
      && (node.ip_type_confidence === "medium" || node.ip_type_confidence === "high");
  }
  return ipType === "hosting";
}

function nodeMatchesRoutingIpType(node) {
  return nodeMatchesIpType(node, currentRoutingIpType());
}

function nodeMatchesCountryJs(node, country) {
  const targets = String(country || "").split(/[\s,，;；/|]+/).map(s => s.trim()).filter(Boolean);
  if (!targets.length) return true;
  return targets.some(raw => {
    const target = raw.toUpperCase();
    if (/^[A-Z]{2}$/.test(target) && String(node.country_short || "").trim().toUpperCase() === target) {
      return true;
    }
    return translateCountry(node.country, node.country_short).toLowerCase() === translateCountry(target, target).toLowerCase();
  });
}

function nodeMatchesTagJs(node, tag) {
  const kws = String(tag || "").split(/[\s,，;；|]+/).map(s => s.trim().toLowerCase()).filter(Boolean);
  if (!kws.length) return true;
  const hay = [node.id, node.ip, node.remote_host, node.country, node.country_short].join(" ").toLowerCase();
  const shortCode = String(node.country_short || "").trim().toLowerCase();
  const countryName = String(node.country || "").trim().toLowerCase();
  return kws.some(kw => /^[a-z]{2}$/.test(kw)
    ? (shortCode === kw || countryName === kw)
    : hay.indexOf(kw) >= 0);
}

// 与服务端 effective_channel_config() 对齐：全局为基线，策略非空即独立，脱离全局收藏/固定地区。
function channelEffective(index) {
  const profile = (state && state.channel_profiles && state.channel_profiles[String(index)]) || {};
  const independent = Boolean(profile.force_country || profile.routing_ip_type || profile.node_tag);
  const eff = {
    routing_mode: state.routing_mode || "auto",
    force_country: state.force_country || "",
    routing_ip_type: state.routing_ip_type || "all",
    favorite_node_ids: state.favorite_node_ids || []
  };
  if (independent) {
    if (profile.force_country) {
      eff.routing_mode = "fixed_region";
      eff.force_country = profile.force_country;
    } else {
      eff.routing_mode = "auto";
      eff.force_country = "";
    }
    if (profile.routing_ip_type) eff.routing_ip_type = profile.routing_ip_type;
    eff.favorite_node_ids = [];
  }
  return { eff, profile, independent };
}

function renderChannelNodePicker() {
  const box = $("channel_node_list");
  if (!box) return;
  const index = channelPickerIndex;
  const used = channelUsedNodeIds(index);
  const searchBox = $("channel_node_search");
  const keyword = (searchBox && searchBox.value ? searchBox.value : "").trim().toLowerCase();
  const countBox = $("channel_node_count");
  const { eff, profile } = channelEffective(index);
  const ipTypeMode = eff.routing_ip_type === "residential" || eff.routing_ip_type === "hosting" ? eff.routing_ip_type : "all";
  const favorites = eff.routing_mode === "favorites" ? new Set(eff.favorite_node_ids || []) : null;
  let candidates = nodes
    .filter(n => n && n.probe_status === "available" && !used.has(n.id)
      && nodeMatchesIpType(n, ipTypeMode)
      && nodeMatchesCountryJs(n, eff.force_country)
      && (!favorites || favorites.has(n.id)));
  const tagKeywords = String(profile.node_tag || "").split(/[\s,，;；|]+/).map(s => s.trim()).filter(Boolean);
  if (tagKeywords.length) {
    if (String(profile.tag_mode || "") === "chain" || String(profile.tag_mode || "") === "prefer_first") {
      let tier = [];
      for (const kw of tagKeywords) {
        tier = candidates.filter(n => nodeMatchesTagJs(n, kw));
        if (tier.length) break;
      }
      candidates = tier;
    } else {
      candidates = candidates.filter(n => nodeMatchesTagJs(n, profile.node_tag));
    }
  }
  candidates.sort((a, b) => (parseInt(a.latency_ms, 10) || 999999) - (parseInt(b.latency_ms, 10) || 999999));
  const pool = keyword
    ? candidates.filter(n => {
        const haystack = `${translateCountry(n.country, n.country_short)} ${n.country || ""} ${n.country_short || ""} ${nodeAddress(n)}`.toLowerCase();
        return haystack.indexOf(keyword) >= 0;
      })
    : candidates;
  if (countBox) {
    const scope = ipTypeMode === "all" ? "" : `仅${routingIpTypeLabel()} · `;
    countBox.textContent = keyword
      ? `${scope}共 ${candidates.length} 个可用节点，匹配 ${pool.length} 个`
      : `${scope}共 ${candidates.length} 个可用节点（已排除被其他通道占用的节点）`;
  }
  box.textContent = "";
  if (!pool.length) {
    const empty = document.createElement("p");
    empty.className = "channel-picker-empty";
    if (keyword) {
      empty.textContent = "没有匹配的节点，换个国家或 IP 试试。";
    } else if (ipTypeMode === "all") {
      empty.textContent = "暂无可用节点（可能都在被其他通道占用或已被过滤），请稍后再试。";
    } else {
      const labelText = ipTypeMode === "residential" ? "住宅 IP" : "机房 IP";
      empty.textContent = `当前只显示${labelText}节点，暂无符合的出站节点；如需全部节点，请在通道策略或「管理 → 代理路由」把 IP 出站类型改为「全部」。`;
    }
    box.appendChild(empty);
    return;
  }
  pool.forEach(node => {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "channel-picker-item";
    const label = document.createElement("span");
    label.className = "channel-picker-label";
    label.textContent = `${translateCountry(node.country, node.country_short)} · ${nodeAddress(node)}`;
    const meta = document.createElement("span");
    meta.className = "channel-picker-meta";
    meta.textContent = node.latency_ms ? node.latency_ms + " ms" : "预估";
    item.append(label, meta);
    item.addEventListener("click", () => {
    if (index === 0) {
      hideModal("channel_node_modal");
      connectNode(node.id);
    } else {
      switchChannelNode(index, node.id);
    }
  });
    box.appendChild(item);
  });
}

let channelActionInFlight = -1;
// 主通道切换进行中时，顶部状态与通道 #1 同步显示「切换中」，直到 /api/connect 返回。
let mainSwitchPendingNodeId = "";
// 附加通道（#2 起）切换中：index -> 目标节点 ID，服务端确认生效后清除。
const channelPendingSwitch = new Map();
// 通道切换失败提示：index -> { message, until }，在通道行内直接显示红色「切换失败」
const channelSwitchErrors = new Map();
let channelPickerIndex = 0;
// 节点列表里点「切换」时，先把节点记住，再让用户选交给哪条代理通道。
let nodePickerNodeId = "";

// 该节点当前被哪条通道在用：0 = 主连接，#n = 通道序号，null = 没被占用。
function nodeOwnerChannelIndex(nodeId) {
  if (!nodeId) return null;
  const node = nodes.find(n => n.id === nodeId);
  if (node && node.active) return 0;
  const usage = channelNodeUsageMap().get(nodeId) || [];
  return usage.length ? usage[0] : null;
}

function openNodeChannelPicker(nodeId) {
  const node = nodes.find(n => n.id === nodeId);
  nodePickerNodeId = nodeId;
  const desc = $("node_channel_modal_desc");
  if (desc) {
    const label = node ? `${translateCountry(node.country, node.country_short)} · ${nodeAddress(node)}` : nodeId;
    desc.textContent = `${label}：选一条通道把该节点切过去，只有该通道会重建隧道，其他通道与主连接不受影响。`;
  }
  renderNodeChannelPicker();
  showModal("node_channel_modal", "#node_channel_list button:not([disabled])");
}

function renderNodeChannelPicker() {
  const box = $("node_channel_list");
  if (!box) return;
  box.textContent = "";
  const list = (Array.isArray(state.proxy_channels) ? state.proxy_channels : []).filter(Boolean);
  if (!list.length) {
    const empty = document.createElement("p");
    empty.className = "channel-picker-empty";
    empty.textContent = "当前没有可用的代理通道，请先在代理设置里调整通道条数。";
    box.appendChild(empty);
    return;
  }
  list.forEach(ch => {
    const disabled = ch.disabled === true || ch.status === "disabled";
    const pending = ch.index === 0 ? mainSwitchPendingNodeId : (channelPendingSwitch.get(ch.index) || ch.pending_node_id || "");
    // 节点已经被某条通道（或主连接）占用时，只有它能再次使用该节点
    const owner = nodeOwnerChannelIndex(nodePickerNodeId);
    const ownerBlocked = owner !== null && owner !== ch.index;
    const item = document.createElement("button");
    item.type = "button";
    item.className = "channel-picker-item";
    const label = document.createElement("span");
    label.className = "channel-picker-label";
    label.textContent = ch.index === 0 ? "代理通道 #1（主）" : `代理通道 #${ch.index + 1}`;
    const meta = document.createElement("span");
    meta.className = "channel-picker-meta";
    if (disabled) meta.textContent = "已手动断开";
    else if (ownerBlocked) meta.textContent = owner === 0 ? "节点被主连接占用" : `节点已被通道 #${owner + 1} 占用`;
    else if (owner === ch.index) meta.textContent = "重新连接该节点";
    else if (pending) meta.textContent = "切换中…";
    else if (ch.node_id) meta.textContent = ch.ip ? `出口 ${ch.ip}` : "已连接";
    else meta.textContent = "待连接";
    item.append(label, meta);
    item.disabled = disabled || ownerBlocked || Boolean(pending) || channelActionInFlight >= 0 || (ch.index === 0 && state.is_connecting === true);
    item.addEventListener("click", () => {
      hideModal("node_channel_modal");
      if (!nodePickerNodeId) return;
      if (ch.index === 0) connectNode(nodePickerNodeId);
      else switchChannelNode(ch.index, nodePickerNodeId);
    });
    box.appendChild(item);
  });
}

async function postChannelAction(path, payload, fallbackMessage) {
  const response = await fetchWithTimeout(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }, 30000);
  if (response.status === 401) window.location.reload();
  return readJsonResponse(response, fallbackMessage);
}

async function switchChannelNode(index, nodeId) {
  if (channelActionInFlight >= 0) return;
  channelActionInFlight = index;
  channelSwitchErrors.delete(index);
  if (index > 0) channelPendingSwitch.set(index, nodeId);
  renderProxyChannels();
  renderConnection(nodes.find(n => n.active));
  try {
    const result = await postChannelAction("./api/channel_switch", { index, id: nodeId }, "切换通道节点失败");
    if (!result.ok) {
      channelPendingSwitch.delete(index);
      channelSwitchErrors.set(index, { message: result.error || "未知错误", until: Date.now() + 30000 });
      return;
    }
    hideModal("channel_node_modal");
    await load();
  } catch (err) {
    channelPendingSwitch.delete(index);
    channelSwitchErrors.set(index, { message: err.message || "请求失败", until: Date.now() + 30000 });
  } finally {
    channelActionInFlight = -1;
    renderProxyChannels();
  }
}

async function toggleChannelConnection(index, disable) {
  if (channelActionInFlight >= 0) return;
  if (disable && !confirm(`确定要断开代理通道 #${index + 1} 吗？断开后该端口停止服务，可随时重新连接。`)) return;
  channelActionInFlight = index;
  if (disable) channelPendingSwitch.delete(index);
  else if (index > 0) channelPendingSwitch.set(index, "~auto");
  renderProxyChannels();
  try {
    const result = await postChannelAction(
      disable ? "./api/channel_disconnect" : "./api/channel_connect",
      { index },
      disable ? "断开通道失败" : "重新连接通道失败"
    );
    if (!result.ok) {
      alert("操作失败: " + (result.error || "未知错误"));
      channelPendingSwitch.delete(index);
      return;
    }
    await load();
  } catch (err) {
    alert("操作失败: " + (err.message || "未知错误"));
    channelPendingSwitch.delete(index);
  } finally {
    channelActionInFlight = -1;
    renderProxyChannels();
  }
}

function renderScan() {
  const available = nodes.filter(n => n.active || n.probe_status === "available").length;
  const failed = nodes.filter(n => !n.active && n.probe_status === "unavailable").length;
  const checked = available + failed;
  const fetching = state.scan_phase === "fetching";
  const label = fetching ? "正在获取订阅节点…" : `已检测 ${checked}/${nodes.length} · 可用 ${available} · 不可用 ${failed}`;
  setText($("scan_label"), label);
  const progress = $("scan_progress");
  progress.hidden = !fetching && (!nodes.length || checked === nodes.length);
  if (fetching) progress.removeAttribute("value");
  else { progress.max = nodes.length || 1; progress.value = checked; }
  const messages = [];
  if (["paused", "error", "empty"].includes(state.scan_phase) && state.scan_message) messages.push(state.scan_message);
  if (state.discovery_countries?.length) messages.push(`订阅范围 ${state.discovery_countries.join("、")}（管理中可更改）`);
  setText($("scan_note"), messages.join(" · "));
  $("scan_note").hidden = !messages.length;
}

function render() {
  const versionLabel = state.app_version_label || "AimiliVPN";
  setText($("current_version_label"), versionLabel);
  setText($("deployment_mode_label"), `${state.deployment_mode_label || "Python 源码"}部署 · 更新命令 ${state.update_command || "ml update"}`);
  renderConnection(nodes.find(n => n.active));
  renderScan();
  renderList();
  if (activeModalId === "node_modal") renderNodeDetail();
  if (activeModalId === "node_channel_modal") renderNodeChannelPicker();
  renderGatewayProbe();
}

function renderGatewayProbe() {
  if (gatewayProbeInFlight) return;
  const pBtn = $("btn_test_proxy");
  if (pBtn) {
    if (state.is_connecting) {
      pBtn.disabled = true;
      pBtn.style.opacity = "0.5";
      pBtn.style.cursor = "not-allowed";
    } else {
      pBtn.disabled = false;
      pBtn.style.opacity = "";
      pBtn.style.cursor = "";
    }
  }
  renderProxyProbeChannels(null, false);
}

function createNodeRow(id) {
  const row = document.createElement("tr");
  row.dataset.nodeId = id;
  row.innerHTML = `<td><button type="button" class="node-link" data-action="detail" aria-haspopup="dialog"><span class="node-name"></span><span class="node-address"></span></button></td>
    <td><span class="badge"></span></td><td></td><td class="node-actions"><button type="button" class="switch-btn channel-btn quiet" data-action="connect">切换</button><span class="current-marker" hidden>—</span></td>`;
  return row;
}

// 哪些节点正被附加代理通道（#2 起，含切中）占用：nodeId -> 通道序号数组
function channelNodeUsageMap() {
  const map = new Map();
  (state.proxy_channels || []).forEach(ch => {
    if (!ch || !ch.index || ch.disabled === true || ch.status === "disabled") return;
    const nodeId = ch.node_id || ch.pending_node_id || "";
    if (!nodeId) return;
    if (!map.has(nodeId)) map.set(nodeId, []);
    map.get(nodeId).push(ch.index);
  });
  return map;
}

function updateNodeRow(row, node, usageNodeMap, latencyMap) {
  const pending = state.is_connecting && state.pending_node_id === node.id;
  const testing = testingNodeIds.has(node.id) || node.probe_status === "testing";
  const status = pending || testing ? "testing" : node.probe_status || "not_checked";
  const country = translateCountry(node.country, node.country_short) || node.country_short;
  const address = nodeAddress(node);
  const detail = row.querySelector(".node-link");
  const badge = row.querySelector(".badge");
  const connect = row.querySelector(".switch-btn");
  const marker = row.querySelector(".current-marker");
  const channelIndexes = (usageNodeMap && usageNodeMap.get(node.id)) || [];
  const inUseByChannel = !node.active && channelIndexes.length > 0;
  const inUse = Boolean(node.active) || inUseByChannel;
  const name = (state.favorite_node_ids || []).includes(node.id) ? `${country} ★` : country;
  setText(detail.firstElementChild, name);
  setText(detail.lastElementChild, address);
  detail.setAttribute("aria-label", `查看${country}节点 ${address} 的详情`);
  row.classList.toggle("active-row", inUse);
  badge.className = "badge " + (inUse ? "available" : status);
  setText(badge, inUse ? "已连接" : pending ? "切换中" : translateStatus(status));
  setHtmlIfChanged(row.cells[2], nodeLatencyHtml(node, fallbackLatencyForNode(node, latencyMap)));
  // 不可用的行不能再点「切换」，否则会弹出选通道弹窗、最后被服务端拒绝
  const unavailable = !inUse && status === "unavailable";
  row.dataset.unavailable = unavailable ? "1" : "0";
  connect.disabled = state.is_connecting || channelActionInFlight >= 0 || unavailable;
  connect.hidden = false;
  connect.title = unavailable ? "该节点当前不可用，无法切换" : "";
  // 操作列只保留「切换」按钮，不再显示「—」和「通道 #N」标记。
  marker.hidden = true;
  setText(marker, "");
  connect.setAttribute("aria-label", unavailable ? `节点不可用，无法切换（${country} ${address}）` : `为该节点选择代理通道（${country} ${address}）`);
}

// Keep button identity across snapshots so unrelated probe results do not interrupt keyboard use.
function renderRows(page, emptyMessage) {
  const body = $("rows");
  const previous = new Map(Array.from(body.rows, row => [row.dataset.nodeId, row]));
  const focused = body.contains(document.activeElement) ? document.activeElement : null;
  const focusRow = focused?.closest("tr");
  const usageNodeMap = channelNodeUsageMap();
  const latencyMap = channelLatencyMap();
  for (const [index, node] of page.entries()) {
    const row = previous.get(node.id) || createNodeRow(node.id);
    previous.delete(node.id);
    updateNodeRow(row, node, usageNodeMap, latencyMap);
    if (row !== body.rows[index]) body.insertBefore(row, body.rows[index] || null);
  }
  if (!page.length) {
    const empty = previous.get(undefined) || body.insertRow();
    previous.delete(undefined);
    const cell = empty.cells[0] || empty.insertCell();
    cell.colSpan = 4; cell.className = "empty-row";
    setText(cell, emptyMessage);
  }
  previous.forEach(row => row.remove());
  if (focused && (document.activeElement !== focused || focused.disabled || focused.hidden)) {
    const fallback = focusRow?.isConnected ? focusRow.querySelector(".node-link") : $("node_list_heading");
    (focused.isConnected && !focused.disabled && !focused.hidden ? focused : fallback).focus({preventScroll: true});
  }
}

function renderList() {
  const shown = getFilteredNodes();
  const filterCount = Number(listCountries.size > 0) + Number($("status_filter").value !== "all")
    + Number(Boolean($("ip_type_filter").value)) + Number($("favorites_only").checked)
    + Number($("blacklist_only").checked);
  setText($("filters_btn"), filterCount ? `筛选 (${filterCount})` : "筛选");
  $("filters_btn").classList.toggle("has-filters", Boolean(filterCount));
  $("clear_filters").hidden = !filterCount;
  setText($("node_count"), filterCount ? `${shown.length} / ${nodes.length}` : String(nodes.length));
  const totalPages = Math.ceil(shown.length / pageSize) || 1;
  currentPage = Math.max(1, Math.min(currentPage, totalPages));
  const start = (currentPage - 1) * pageSize;
  const end = Math.min(start + pageSize, shown.length);
  let empty = "暂无候选节点，可尝试更新节点。";
  if (nodes.length) empty = "没有符合当前筛选的节点。";
  else if (state.scan_phase === "fetching") empty = "正在获取订阅节点…";
  renderRows(shown.slice(start, end), empty);
  $("pagination_container").hidden = totalPages <= 1;
  setText($("page_range"), `第 ${shown.length ? start + 1 : 0}–${end} 条，共 ${shown.length} 条`);
  setText($("page_number"), `${currentPage} / ${totalPages}`);
  $("btn_first_page").disabled = $("btn_prev_page").disabled = currentPage === 1;
  $("btn_last_page").disabled = $("btn_next_page").disabled = currentPage === totalPages;
}

$("rows").addEventListener("click", event => {
  const button = event.target.closest("button[data-action]");
  if (!button || button.disabled) return;
  const id = button.closest("tr").dataset.nodeId;
  if (button.dataset.action === "connect") { openNodeChannelPicker(id); return; }
  detailNodeId = id;
  renderNodeDetail();
  showModal("node_modal");
});

function renderNodeDetail() {
  const n = nodes.find(node => node.id === detailNodeId);
  const favorite = (state.favorite_node_ids || []).includes(detailNodeId);
  const blacklisted = isBlacklisted(detailNodeId);
  const busy = testingNodeIds.has(detailNodeId) || n?.probe_status === "testing";
  const detailUsage = channelNodeUsageMap().get(detailNodeId) || [];
  const detailState = n && n.active ? "已连接（主连接）"
    : detailUsage.length ? `已连接（通道 ${detailUsage.map(i => "#" + (i + 1)).join("、")}）`
      : translateStatus(busy ? "testing" : n?.probe_status);
  const detailLatency = n ? latencyForNode(n, fallbackLatencyForNode(n, channelLatencyMap())) : 0;
  const rttText = detailLatency > 0
    ? `${detailLatency} ms（当前出口探测）`
    : (n && n.probe_status === "unavailable" ? "—（节点不可用）" : "—");
  const handshakeMs = Number(n && n.handshake_ms) || 0;
  const handshakeText = handshakeMs > 0
    ? `${handshakeMs} ms（建链耗时）`
    : (n && n.active ? "—（本次连接未记录）" : "—（仅已连接节点有记录）");
  const facts = n ? [
    ["节点申报国家", translateCountry(n.country, n.country_short)], ["节点入口", nodeAddress(n)],
    ["状态", detailState],
    ["网络延迟 RTT", rttText],
    ["OpenVPN 握手", handshakeText],
    ["IP 位置", n.location], ["运营商", n.owner || n.as_name], ["ASN", n.asn], ["IP 类型", ipTypeLabel(n)],
    ["查询来源", (n.ip_type_sources || []).join("、")],
    ["查询说明", n.ip_type_reason === "last_known_metadata" ? "暂时无法查询，以上为上次的归属资料。" : ""],
    ["检测结果", n.probe_message],
  ] : [["状态", "节点已移出本轮订阅"]];
  setHtmlIfChanged($("node_detail"), facts.filter(([, value]) => value && value !== "-").map(([key, value]) => `<dt>${esc(key)}</dt><dd>${esc(value)}</dd>`).join(""));
  $("detail_favorite").disabled = !n || favoriteRequestIds.has(detailNodeId);
  $("detail_favorite").setAttribute("aria-pressed", String(favorite));
  setText($("detail_favorite"), favorite ? "取消收藏" : "收藏节点");
  $("detail_blacklist").disabled = !n || blacklistRequestIds.has(detailNodeId);
  $("detail_blacklist").setAttribute("aria-pressed", String(blacklisted));
  setText($("detail_blacklist"), blacklisted ? "解除拉黑" : "拉黑节点");
  $("detail_test").disabled = !n || busy || n.active || state.maintenance_running || state.is_connecting;
  setText($("detail_test"), busy ? "检测中…" : "复测节点");
}
$("detail_favorite").onclick = event => toggleFavorite(detailNodeId, event);
$("detail_blacklist").onclick = event => toggleBlacklist(detailNodeId, event);
$("detail_test").onclick = () => testNode(detailNodeId);

// ---- 版本检查与面板内升级 ----
let pendingUpdateVersion = "";
let updatePollTimer = null;
let updateReloadTimer = null;

function setUpdateStatus(message, kind) {
  const el = $("update_check_status");
  if (!el) return;
  el.hidden = !message;
  el.className = "update-check-status" + (kind ? " " + kind : "");
  setText(el, message || "");
}

function showApplyButton(visible) {
  const btn = $("btn_apply_update");
  if (btn) btn.hidden = !visible;
  const group = $("update_password_group");
  if (group) group.style.display = visible ? "block" : "none";
  if (!visible) {
    const input = $("update_password");
    if (input) input.value = "";
  }
}

function stopUpdatePolling() {
  if (updatePollTimer) { clearInterval(updatePollTimer); updatePollTimer = null; }
}

async function checkUpdate() {
  const btn = $("btn_check_update");
  if (btn) btn.disabled = true;
  pendingUpdateVersion = "";
  showApplyButton(false);
  setUpdateStatus("正在检查 GitHub 最新版本…", "");
  try {
    const response = await fetchPanel("./api/check_update", {}, 15000);
    const result = await readJsonResponse(response, "检查更新失败");
    if (!result.ok) {
      setUpdateStatus(result.error || "检查更新失败", "error");
      return;
    }
    if (result.has_update) {
      pendingUpdateVersion = result.latest;
      setUpdateStatus(`发现新版本 V${result.latest}（当前 V${result.current}）。点「立即升级」在面板内完成更新，服务会自动重启。`, "available");
      showApplyButton(true);
    } else {
      setUpdateStatus(`已是最新版本 V${result.current}`, "current");
    }
  } catch (error) {
    setUpdateStatus(error.message || "检查更新失败", "error");
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderUpdateProgress(status) {
  if (status.error) {
    setUpdateStatus(`${status.message || "升级失败"}：${status.error}`, "error");
    return;
  }
  setUpdateStatus(status.message || "处理中…", status.phase === "done" ? "current" : "available");
}

async function applyUpdate() {
  if (!pendingUpdateVersion) return;
  const passwordInput = $("update_password");
  const currentPassword = passwordInput ? passwordInput.value : "";
  if (!currentPassword) {
    setUpdateStatus("请先输入当前管理密码再升级。", "error");
    if (passwordInput) passwordInput.focus();
    return;
  }
  if (!window.confirm(`确认升级到 V${pendingUpdateVersion}？升级期间面板会短暂断开，账号、通道配置与节点数据不受影响。`)) return;
  const applyBtn = $("btn_apply_update");
  const checkBtn = $("btn_check_update");
  if (applyBtn) applyBtn.disabled = true;
  if (checkBtn) checkBtn.disabled = true;
  setUpdateStatus("正在启动升级…", "available");
  try {
    const response = await fetchWithTimeout("./api/apply_update", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version: pendingUpdateVersion, current_password: currentPassword })
    }, 20000);
    const result = await readJsonResponse(response, "启动升级失败");
    if (!result.ok) throw new Error(result.error || "启动升级失败");
    startUpdatePolling();
  } catch (error) {
    setUpdateStatus("升级未启动：" + (error.message || "未知错误"), "error");
    if (applyBtn) applyBtn.disabled = false;
    if (checkBtn) checkBtn.disabled = false;
  }
}

function startUpdatePolling() {
  stopUpdatePolling();
  const tick = async () => {
    try {
      const response = await fetchWithTimeout("./api/update_status", {}, 8000);
      const status = await readJsonResponse(response, "读取升级进度失败");
      renderUpdateProgress(status);
      if (status.phase === "failed") {
        stopUpdatePolling();
        const applyBtn = $("btn_apply_update");
        const checkBtn = $("btn_check_update");
        if (applyBtn) applyBtn.disabled = false;
        if (checkBtn) checkBtn.disabled = false;
        return;
      }
      if (status.phase === "done" || status.phase === "restart") {
        stopUpdatePolling();
        clearTimeout(updateReloadTimer);
        updateReloadTimer = setTimeout(() => window.location.reload(), 12000);
      }
    } catch (error) {
      // 服务重启会短暂断开：继续等，页面稍后自动刷新
      setUpdateStatus("服务正在重启，页面将在十几秒后自动刷新…", "available");
    }
  };
  tick();
  updatePollTimer = setInterval(tick, 2000);
}

$("btn_check_update").onclick = checkUpdate;
$("btn_apply_update").onclick = applyUpdate;

async function refreshUpdateStatus() {
  try {
    const response = await fetchWithTimeout("./api/update_status", {}, 8000);
    const status = await readJsonResponse(response, "读取升级状态失败");
    if (status.running) {
      renderUpdateProgress(status);
      startUpdatePolling();
      return;
    }
    if (status.phase === "failed") {
      setUpdateStatus(`${status.message || "上次升级失败"}：${status.error || ""}`.trim(), "error");
      return;
    }
    if (status.phase === "done" && status.to_version) {
      setUpdateStatus(`已在 ${new Date((status.updated_at || 0) * 1000).toLocaleString()} 升级到 V${status.to_version}`, "current");
    }
  } catch (error) {
    // 升级状态只是辅助信息，读取失败不打扰用户
  }
}

// Hook up page buttons events
$("btn_first_page").onclick = () => { currentPage = 1; render(); };
$("btn_prev_page").onclick = () => { if (currentPage > 1) { currentPage--; render(); } };
$("btn_next_page").onclick = () => {
  const shown = getFilteredNodes();
  const totalPages = Math.ceil(shown.length / pageSize) || 1;
  if (currentPage < totalPages) { currentPage++; render(); }
};
$("btn_last_page").onclick = () => {
  const shown = getFilteredNodes();
  const totalPages = Math.ceil(shown.length / pageSize) || 1;
  currentPage = totalPages;
  render();
};

async function testNode(id) {
  if (testingNodeIds.has(id)) return;
  testingNodeIds.add(id);
  render();
  
  try {
    const response = await fetchWithTimeout("./api/test_node", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id })
    }, 45000);
    const result = await readJsonResponse(response, "节点检测失败");
    if (result.ok && result.node) await load();
  } catch (e) {
    alert("节点检测失败: " + (e.message || "未知错误"));
  } finally {
    testingNodeIds.delete(id);
    render();
  }
}

async function toggleFavorite(id, event) {
  if (event) event.stopPropagation();
  if (favoriteRequestIds.has(id)) return;
  favoriteRequestIds.add(id);
  render();
  try {
    const response = await fetchWithTimeout("./api/toggle_favorite", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id })
    }, 20000);
    const result = await readJsonResponse(response, "切换收藏失败");
    if (result.ok) {
      state.favorite_node_ids = Array.isArray(result.favorite_node_ids) ? result.favorite_node_ids : [];
      render();
    }
  } catch (e) {
    console.error("切换收藏失败", e);
    alert("切换收藏失败: " + (e.message || "未知错误"));
  } finally {
    favoriteRequestIds.delete(id);
    render();
  }
}

// ---- 节点黑名单 ----
let blacklistCache = [];
let blacklistRequestInFlight = false;

async function toggleBlacklist(id, event) {
  if (event) event.stopPropagation();
  if (blacklistRequestIds.has(id)) return;
  blacklistRequestIds.add(id);
  render();
  try {
    const response = await fetchWithTimeout("./api/blacklist_toggle", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id })
    }, 20000);
    const result = await readJsonResponse(response, "拉黑操作失败");
    if (result.ok) {
      state.blacklist = result.blacklist || {};
      blacklistCache = Array.isArray(result.entries) ? result.entries : [];
      render();
      if ($("blacklist_modal").style.display === "flex") renderBlacklist();
    }
  } catch (e) {
    console.error("拉黑操作失败", e);
    alert("拉黑操作失败: " + (e.message || "未知错误"));
  } finally {
    blacklistRequestIds.delete(id);
    render();
  }
}

function openBlacklistModal() {
  showModal("blacklist_modal");
  loadBlacklist();
}

function closeBlacklistModal() {
  hideModal("blacklist_modal");
}

function _randomAuthString(chars, len) {
  const arr = new Uint32Array(len);
  if (window.crypto && crypto.getRandomValues) {
    crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < len; i++) arr[i] = Math.floor(Math.random() * 4294967296);
  }
  let out = "";
  for (let i = 0; i < len; i++) out += chars[arr[i] % chars.length];
  return out;
}

let channelAuthIndex = -1;
// 会话内未保存的草稿缓存；仅存本次打开弹窗期间的输入，刷新即失，后端不回传口令明文。
const channelAuthMemory = {};
// 后端记录的该通道是否已设置过口令（仅布尔，不含明文）。
let channelAuthPasswordSet = false;

function channelAuthChannel() {
  return (state.proxy_channels || []).find(c => c.index === channelAuthIndex) || null;
}

function channelAuthHost() {
  if ($("na_allow").checked) {
    return formatUrlHost(window.location.hostname || "127.0.0.1");
  }
  return "127.0.0.1";
}

function channelAuthUrl() {
  const ch = channelAuthChannel();
  const open = $("na_allow").checked;
  const user = $("na_username").value.trim();
  const pass = $("na_password").value;
  const cred = (open && (user || pass)) ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@` : "";
  const port = ch ? ch.port : "____";
  return `socks5://${cred}${channelAuthHost()}:${port}`;
}

function refreshChannelAuthUrl() {
  $("na_url").value = channelAuthUrl();
}

function randomChannelAuthCredentials() {
  $("na_username").value = "u" + _randomAuthString("abcdefghijklmnopqrstuvwxyz0123456789", 9);
  $("na_password").value = _randomAuthString(
    "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", 16
  );
  refreshChannelAuthUrl();
}

function toggleChannelAuthPasswordVisibility() {
  const input = $("na_password");
  const btn = $("na_pw_toggle");
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  btn.textContent = show ? "隐藏" : "显示";
}

function resetChannelAuthPasswordVisibility() {
  const input = $("na_password");
  const btn = $("na_pw_toggle");
  if (input) input.type = "text";
  if (btn) btn.textContent = "隐藏";
}

function channelAuthTitle() {
  const ch = channelAuthChannel();
  const label = channelAuthIndex === 0 ? "代理通道 #1（主）" : `代理通道 #${channelAuthIndex + 1}`;
  return ch && ch.alias ? `${label} · ${ch.alias}` : label;
}

async function openChannelAuthModal(index) {
  channelAuthIndex = Number(index) || 0;
  $("na_error").style.display = "none";
  $("na_password").value = "";
  channelAuthPasswordSet = false;
  resetChannelAuthPasswordVisibility();
  $("na_subtitle").textContent = channelAuthTitle();
  $("na_allow").checked = false;
  $("na_username").value = "";
  $("na_username").oninput = refreshChannelAuthUrl;
  $("na_password").oninput = refreshChannelAuthUrl;
  $("na_allow").onchange = refreshChannelAuthUrl;
  showModal("channel_auth_modal", "#na_username");
  refreshChannelAuthUrl();
  try {
    const res = await fetchPanel(`./api/channel_auth?channel=${encodeURIComponent(channelAuthIndex)}`, { cache: "no-store" }, 15000);
    const j = await readJsonResponse(res, "加载访问凭据失败");
    if (j && j.ok) {
      channelAuthPasswordSet = !!j.password_set;
      $("na_allow").checked = !!j.external;
      $("na_username").value = j.username || "";
      $("na_allow_ips").value = (j.allow_ips || []).join(", ");
      // 口令不回显：已设置过时留空表示沿用原口令，需要改口令时重新输入。
      const mem = channelAuthMemory[channelAuthIndex];
      if (mem) {
        if (mem.username) $("na_username").value = mem.username;
        if (mem.password) $("na_password").value = mem.password;
        if (mem.allow_ips !== undefined) $("na_allow_ips").value = mem.allow_ips;
      }
    }
  } catch (err) {
    const mem = channelAuthMemory[channelAuthIndex];
    if (mem) {
      if (mem.username) $("na_username").value = mem.username;
      if (mem.password) $("na_password").value = mem.password;
      if (mem.allow_ips !== undefined) $("na_allow_ips").value = mem.allow_ips;
    }
  }
  const pwInput = $("na_password");
  if (pwInput) pwInput.placeholder = channelAuthPasswordSet ? "留空则不修改原口令" : "外部接入口令";
  if ($("na_allow").checked && !$("na_username").value.trim()) {
    randomChannelAuthCredentials();
  }
  const authHint = $("channel_auth_hint");
  if (authHint) {
    const base = (state && state.proxy_port) || 7928;
    authHint.textContent = `勾选「允许公网接入」后，接入地址 = 公网主机 + 本通道端口（${base} 起顺延，与本机访问同一端口），端口按通道固定、重启不变；需在云安全组放行该通道端口。未勾选时仅本机回环（127.0.0.1）可访问，外地直接拒绝。SOCKS5 无需域名证书，连接本身不加密；凭据按通道保存，出口故障时阻断，不回落服务器直出。`;
  }
  refreshChannelAuthUrl();
}

async function saveChannelAuth(e) {
  e.preventDefault();
  const errorDiv = $("na_error");
  errorDiv.style.display = "none";
  const btn = $("na_submit_btn");
  const open = $("na_allow").checked;
  const memUser = $("na_username").value.trim();
  const memPass = $("na_password").value;
  if (open && !memUser) {
    errorDiv.textContent = "开放公网接入时必须填写账号";
    errorDiv.style.display = "block";
    return;
  }
  if (open && !memPass && !channelAuthPasswordSet) {
    errorDiv.textContent = "开放公网接入时必须设置口令";
    errorDiv.style.display = "block";
    return;
  }
  btn.disabled = true;
  btn.textContent = "保存中...";
  try {
    const res = await fetchWithTimeout("./api/channel_auth_save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        channel: channelAuthIndex,
        external: open,
        username: memUser,
        password: memPass,
        allow_ips: $("na_allow_ips").value
      })
    }, 15000);
    const data = await readJsonResponse(res, "保存访问凭据失败");
    if (res.ok && data.ok) {
      if (open && memUser) {
        const prev = channelAuthMemory[channelAuthIndex] || {};
        channelAuthMemory[channelAuthIndex] = {
          username: memUser,
          password: memPass || prev.password || "",
          allow_ips: $("na_allow_ips").value
        };
      } else {
        delete channelAuthMemory[channelAuthIndex];
      }
      hideModal("channel_auth_modal");
      load();
    } else {
      errorDiv.textContent = data.error || "保存失败，请检查输入";
      errorDiv.style.display = "block";
    }
  } catch (err) {
    errorDiv.textContent = "连接服务器失败，请稍后重试";
    errorDiv.style.display = "block";
  } finally {
    btn.disabled = false;
    btn.textContent = "保存";
  }
}

async function copyChannelAuthUrl() {
  const url = $("na_url").value;
  if (!url || url.includes(":____")) return;
  try {
    await navigator.clipboard.writeText(url);
  } catch (err) {
    const ta = document.createElement("textarea");
    ta.value = url;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }
}

async function loadBlacklist() {
  if (blacklistRequestInFlight) return;
  blacklistRequestInFlight = true;
  try {
    const res = await fetchPanel("./api/blacklist", { cache: "no-store" }, 20000);
    if (!res.ok) throw new Error(`黑名单请求失败（HTTP ${res.status}）`);
    const data = await res.json();
    blacklistCache = Array.isArray(data.entries) ? data.entries : [];
    renderBlacklist();
  } catch (e) {
    console.error("加载黑名单失败", e);
  } finally {
    blacklistRequestInFlight = false;
  }
}

function formatBlacklistTime(ts) {
  const stamp = Number(ts) || 0;
  return stamp ? new Date(stamp * 1000).toLocaleString() : "—";
}

function renderBlacklist() {
  const container = $("blacklist_list");
  if (!container) return;
  if (!blacklistCache.length) {
    container.innerHTML = `<div style="color: var(--text-secondary); text-align: center; padding: 40px 0;">暂无被拉黑的节点。</div>`;
    $("blacklist_clear").disabled = true;
    return;
  }
  $("blacklist_clear").disabled = false;
  container.innerHTML = blacklistCache.map(item => {
    const country = translateCountry(item.country, "") || "—";
    const address = item.ip || item.id;
    const kindTag = item.manual
      ? `<span style="color:#f87171; border:1px solid rgba(248,113,113,0.35); border-radius:6px; padding:1px 7px; font-size:11px;">手动</span>`
      : `<span style="color:#fbbf24; border:1px solid rgba(251,191,36,0.35); border-radius:6px; padding:1px 7px; font-size:11px;">自动</span>`;
    return `<div style="display:flex; align-items:center; gap:12px; background:rgba(255,255,255,0.02); border:1px solid var(--border-color); border-radius:10px; padding:12px 14px;">
      <div style="flex:1; min-width:0;">
        <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
          <span style="font-weight:600; color:var(--text-primary); font-size:13px;">${esc(country)}</span>
          <span style="color:var(--text-secondary); font-size:13px;">${esc(address)}</span>
          ${kindTag}
        </div>
        <div style="margin-top:4px; font-size:12px; color:var(--text-secondary);">${esc(item.reason || "")} · 拉黑于 ${formatBlacklistTime(item.marked_at)}</div>
      </div>
      <button type="button" class="btn-secondary" style="height:32px; padding:0 12px; font-size:12px; border:1px solid var(--border-color); background:transparent; color:var(--text-secondary); cursor:pointer;" onclick="unblacklistEntry('${esc(item.id)}')">解除</button>
    </div>`;
  }).join("");
}

async function unblacklistEntry(id) {
  await toggleBlacklist(id);
}

$("blacklist_clear").onclick = async () => {
  if (!blacklistCache.length) return;
  if (!confirm("确定清空全部黑名单吗？被自动拉黑的节点也会一并恢复候选。")) return;
  try {
    const response = await fetchWithTimeout("./api/blacklist_clear", { method: "POST" }, 20000);
    const result = await readJsonResponse(response, "清空黑名单失败");
    if (result.ok) {
      state.blacklist = {};
      blacklistCache = Array.isArray(result.entries) ? result.entries : [];
      render();
      renderBlacklist();
    }
  } catch (e) {
    console.error("清空黑名单失败", e);
    alert("清空黑名单失败: " + (e.message || "未知错误"));
  }
};

let snapshotRevision = "";
let nodesRequestPromise = null;

async function fetchNodesSnapshot(watch = false) {
  if (nodesRequestPromise) return nodesRequestPromise;
  const request = (async () => {
    const query = watch && snapshotRevision ? "?after=" + encodeURIComponent(snapshotRevision) : "";
    const response = await fetchPanel("./api/nodes" + query, { cache: "no-store" }, 20000);
    if (response.status === 401) window.location.reload();
    return readJsonResponse(response, "节点状态同步失败");
  })();
  nodesRequestPromise = request;
  try {
    return await request;
  } finally {
    if (nodesRequestPromise === request) nodesRequestPromise = null;
  }
}

function applyNodesSnapshot(data) {
  if (!data || typeof data !== "object") return false;
  if (data.unchanged) {
    if (data.revision) snapshotRevision = data.revision;
    return false;
  }
  snapshotRevision = data.revision || "";
  const nextNodes = Array.isArray(data && data.nodes) ? data.nodes : [];
  const nextState = data && data.state ? data.state : {};
  const signature = JSON.stringify([nextNodes, nextState]);
  if (signature === lastNodesSnapshotSignature) return false;

  lastNodesSnapshotSignature = signature;
  nodes = nextNodes;
  state = nextState;
  if (state.maintenance_running) refreshButtonBusy("正在检测节点…");
  else refreshButtonIdle();
  updateCountryFilter();
  render();
  return true;
}

function refreshButtonBusy(message = "正在更新…") {
  $("refresh").disabled = true;
  setText($("refresh"), message);
}
function refreshButtonIdle() {
  $("refresh").disabled = false;
  setText($("refresh"), "更新节点");
}

async function connectNode(id){
  if (state.is_connecting || testingNodeIds.has(id) || !nodes.some(n => n.id === id && n.probe_status === "available" && !n.active)) return;
  state.is_connecting = true;
  state.pending_node_id = id;
  state.active_node_latency = "正在连接";
  state.last_check_message = "正在发送连接请求...";
  mainSwitchPendingNodeId = id;
  render();
  
  try {
    const request = fetchWithTimeout("./api/connect",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({id})
    }, 180000);
    const r = await request;
    const result = await readJsonResponse(r, "连接请求失败");
    if (!result.ok) {
      if (!result.cancelled) {
        alert("连接失败: " + (result.error || "未知错误"));
      }
      state.is_connecting = false;
      state.pending_node_id = "";
      await load();
      return;
    }
  } catch(e) {
    alert("连接请求错误: " + (e.message || "未知错误"));
    state.is_connecting = false;
    state.pending_node_id = "";
    try {
      await load();
    } catch (loadError) {
      render();
    }
  } finally {
    mainSwitchPendingNodeId = "";
    render();
  }
}

async function disconnectNode(){
  if (disconnectInFlight) return;
  if (!confirm("确定要断开当前的 VPN 连接吗？")) return;
  disconnectInFlight = true;
  render();
  try {
    const response = await fetchWithTimeout("./api/disconnect", { method: "POST" }, 60000);
    const result = await readJsonResponse(response, "断开连接失败");
    if (result.ok) {
      await load();
    } else {
      alert("断开连接失败: " + (result.error || "未知错误"));
    }
  } catch (e) {
    alert("请求断开连接失败: " + (e.message || "未知错误"));
  } finally {
    disconnectInFlight = false;
    render();
  }
}





async function load(){
  const d = await fetchNodesSnapshot();
  applyNodesSnapshot(d);

}
$("country_filter_button").onclick = event => {
  event.stopPropagation();
  const isOpen = $("country_filter_button").getAttribute("aria-expanded") === "true";
  setCountryFilterOpen(!isOpen);
};
$("country_filter_panel").onclick = event => event.stopPropagation();
document.addEventListener("click", () => setCountryFilterOpen(false));
document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    const wasOpen = $("country_filter_button").getAttribute("aria-expanded") === "true";
    setCountryFilterOpen(false);
    if (wasOpen) $("country_filter_button").focus();
  }
});
for (const id of ["ip_type_filter", "status_filter", "favorites_only", "blacklist_only"]) {
  $(id).onchange = () => { currentPage = 1; renderList(); };
}
$("filters_btn").onclick = () => {
  const opening = $("list_filters").hidden;
  $("list_filters").hidden = !opening;
  $("filters_btn").setAttribute("aria-expanded", String(opening));
  if (!opening) setCountryFilterOpen(false);
};
$("clear_filters").onclick = () => {
  $("ip_type_filter").value = "";
  $("status_filter").value = "all";
  $("favorites_only").checked = false;
  $("blacklist_only").checked = false;
  clearCountryFilter();
  $("filters_btn").focus();
};

async function requestRefresh(payload) {
  const response = await fetchWithTimeout("./api/refresh_nodes", {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)
  }, 25000);
  const result = await readJsonResponse(response, "节点更新启动失败");
  if (!result.ok) throw new Error(result.error || "节点更新启动失败");
  return result;
}
$("refresh").onclick = async () => {
  refreshButtonBusy();
  try { await requestRefresh({}); await load(); }
  catch (error) { alert("更新节点失败：" + error.message); }
  finally { if (!state.maintenance_running) refreshButtonIdle(); }
};
function openScopeModal() {
  $("scope_codes").value = (state.discovery_countries || []).join(", ");
  $("scope_feedback").textContent = "";
  showModal("scope_modal", "#scope_codes");
}
$("scope_form").onsubmit = async event => {
  event.preventDefault();
  const codes = [...new Set($("scope_codes").value.trim().toUpperCase().split(/[\s,，]+/).filter(Boolean))];
  if (!codes.every(code => /^[A-Z]{2}$/.test(code))) {
    $("scope_feedback").textContent = "每个国家代码都应为两个英文字母。";
    $("scope_codes").focus();
    return;
  }
  $("scope_save").disabled = true;
  try {
    const result = await requestRefresh({discovery_countries: codes});
    $("scope_feedback").textContent = result.message || "已保存订阅范围。";
    await load();
  } catch (error) { $("scope_feedback").textContent = error.message; }
  finally { $("scope_save").disabled = false; }
};
let gatewayProbeInFlight = false;
$("btn_test_proxy").onclick = async () => {
  if (gatewayProbeInFlight) return;
  gatewayProbeInFlight = true;
  const btn = $("btn_test_proxy");
  btn.disabled = true;
  btn.innerHTML = `<span class="badge-pulse"></span>测试中...`;
  renderProxyProbeChannels(null, true);

  try {
    const response = await fetchPanel("./api/test_proxy", { method: "POST" }, 45000);
    const result = await readJsonResponse(response, "代理检测失败");
    const channels = Array.isArray(result.channels) ? result.channels : [];
    renderProxyProbeChannels(channels, false);
    const failed = channels.filter(item => item && item.ok === false);
    if (!channels.length) {
      setGatewayProbeStatus("没有可检测的代理通道", "error");
    } else if (!failed.length) {
      setGatewayProbeStatus(`${channels.length} 条通道全部正常`, "ok");
    } else {
      const first = failed[0];
      const name = first.index === 0 ? "代理通道 #1（主）" : `代理通道 #${Number(first.index) + 1}`;
      setGatewayProbeStatus(`${failed.length} 条通道异常，例如${name}：${first.error || "出口不可用"}`, "error");
    }
  } catch (e) {
    renderProxyProbeChannels(null, false);
    setGatewayProbeStatus(e.message || "代理检测失败", "error");
  } finally {
    gatewayProbeInFlight = false;
    btn.disabled = false;
    btn.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" style="width:16px; height:16px;" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" /></svg> 测试全部通道`;
  }
};

function setGatewayProbeStatus(message, tone) {
  const el = $("gateway_probe_status");
  if (!el) return;
  el.hidden = !message;
  el.textContent = message || "";
  el.dataset.tone = tone || "";
}

function channelProbeRows(probeResults, pending) {
  const channels = Array.isArray(state.proxy_channels) ? state.proxy_channels : [];
  const probeMap = {};
  (probeResults || []).forEach(item => {
    if (item && typeof item.index === "number") probeMap[item.index] = item;
  });
  return channels.map(channel => {
    const index = typeof channel.index === "number" ? channel.index : 0;
    const primary = index === 0;
    const disabled = channel.disabled === true;
    const probe = probeMap[index];
    const row = {
      index,
      port: channel.port,
      name: primary ? `代理通道 #1（主）· ${channel.port}` : `代理通道 #${index + 1} · ${channel.port}`,
      badge: "未检测",
      tone: "idle",
      ip: "出口 —",
      latency: "",
      latencyTone: "",
    };
    if (pending && !disabled) {
      row.badge = "检测中…";
      row.tone = "busy";
      row.ip = "获取中…";
      row.latency = "正在检测…";
    } else if (probe) {
      if (probe.disabled) {
        row.badge = "已断开";
        row.tone = "idle";
        row.ip = "—";
        row.latency = "已手动断开";
      } else if (probe.ok) {
        row.badge = "通过";
        row.tone = "ok";
        row.ip = probe.ip || "-";
        row.latency = `${probe.latency_ms} ms`;
        row.latencyTone = getLatencyClass(probe.latency_ms);
      } else {
        row.badge = "失败";
        row.tone = "bad";
        row.ip = "—";
        row.latency = probe.error || "连接失败";
      }
    } else if (disabled) {
      row.badge = "已断开";
      row.tone = "idle";
      row.ip = "—";
      row.latency = "已手动断开";
    } else if (channel.status === "online") {
      row.badge = "通过";
      row.tone = "ok";
      row.ip = channel.ip || "-";
      row.latency = channel.latency_ms ? `${channel.latency_ms} ms` : "";
      row.latencyTone = channel.latency_ms ? getLatencyClass(channel.latency_ms) : "";
    } else if (channel.status === "connecting" || (primary && state.is_connecting)) {
      row.badge = "检测中…";
      row.tone = "busy";
      row.ip = "获取中…";
      row.latency = "正在建立独立隧道…";
    } else if (channel.status === "error") {
      row.badge = "失败";
      row.tone = "bad";
      row.ip = "—";
      row.latency = channel.error || "连接失败";
    } else {
      row.badge = "未检测";
      row.tone = "idle";
      row.ip = "-";
      row.latency = primary ? (state.last_check_message || "") : "";
    }
    return row;
  });
}

function renderProxyProbeChannels(probeResults, pending) {
  const box = $("proxy_probe_channels");
  if (!box) return;
  const rows = channelProbeRows(probeResults, pending === true);
  box.textContent = "";
  if (!rows.length) return;
  rows.forEach(item => {
    const row = document.createElement("div");
    row.className = "proxy-probe-row";
    row.dataset.tone = item.tone;

    const nameCell = document.createElement("div");
    nameCell.className = "proxy-probe-name";
    const label = document.createElement("span");
    label.textContent = item.name;
    nameCell.append(label);

    const badge = document.createElement("span");
    badge.className = "proxy-probe-badge badge " + (item.tone === "ok" ? "available" : (item.tone === "bad" ? "unavailable" : "not_checked"));
    badge.textContent = item.badge;

    const ipBlock = document.createElement("div");
    ipBlock.className = "proxy-probe-ipblock";
    const ipLabel = document.createElement("span");
    ipLabel.textContent = "出口 IP: ";
    const ip = document.createElement("span");
    ip.className = "proxy-probe-ip mono";
    ip.textContent = item.ip;
    ipBlock.append(ipLabel, ip);

    const latency = document.createElement("span");
    latency.className = "proxy-probe-latency";
    latency.textContent = item.latency;
    if (item.latencyTone) latency.dataset.tone = item.latencyTone;
    if (item.tone === "bad") latency.title = item.latency || "";

    row.append(nameCell, badge, ipBlock, latency);
    box.appendChild(row);
  });
}

async function checkForUpdate(event) {
  if (event) event.stopPropagation();
  return;
}

function setAdminMenu(open) {
  $("admin_dropdown").hidden = !open;
  $("admin_btn").setAttribute("aria-expanded", String(open));
}
$("admin_btn").onclick = () => setAdminMenu($("admin_dropdown").hidden);
$("admin_menu").addEventListener("focusout", event => {
  if (!$("admin_menu").contains(event.relatedTarget)) setAdminMenu(false);
});
document.addEventListener("click", event => {
  if (!$("admin_menu").contains(event.target)) setAdminMenu(false);
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !$("admin_dropdown").hidden) {
    setAdminMenu(false);
    $("admin_btn").focus();
  }
});

function selectOptionCard(groupName, value) {
  if (groupName === 'routing_mode') {
    const input = $("net_routing_mode");
    if (input) input.value = value;
    
    const cards = document.querySelectorAll("#routing_mode_group .option-card");
    cards.forEach(card => {
      const selected = card.getAttribute("data-value") === value;
      card.setAttribute("aria-pressed", selected ? "true" : "false");
      if (selected) {
        card.classList.add("active");
      } else {
        card.classList.remove("active");
      }
    });
    
    handleRoutingModeChange(value);
  } else if (groupName === 'routing_ip_type') {
    const input = $("net_routing_ip_type");
    if (input) input.value = value;
    
    const cards = document.querySelectorAll("#routing_ip_type_group .option-card");
    cards.forEach(card => {
      const selected = card.getAttribute("data-value") === value;
      card.setAttribute("aria-pressed", selected ? "true" : "false");
      if (selected) {
        card.classList.add("active");
      } else {
        card.classList.remove("active");
      }
    });
  }
}

function setRoutingMode(value) {
  selectOptionCard('routing_mode', value);
}

function setRoutingIpType(value) {
  selectOptionCard('routing_ip_type', value);
}

function handleRoutingModeChange(mode) {
  const countryGroup = $("net_force_country_group");
  const warningDiv = $("net_routing_warning");
  
  countryGroup.style.display = mode === "fixed_region" ? "block" : "none";
  const explanations = {
    auto: "当前节点失效时，自动连接其他可用节点。",
    favorites: "只连接收藏的节点。所有收藏都不可用时，代理会中断。",
    fixed_region: "只连接所选国家的节点。该国节点均不可用时，代理会中断。",
    fixed_ip: "锁定当前节点。节点失效时会尝试重连同一节点。"
  };
  warningDiv.textContent = explanations[mode] || explanations.auto;
}

function populateRoutingCountries() {
  const select = $("net_force_country");
  if (!select) return;
  const countMap = {};
  nodes.forEach(n => {
    const code = String(n.country_short || "").trim().toUpperCase();
    const c = translateCountry(n.country, code);
    if (/^[A-Z]{2}$/.test(code) && c) {
      const current = countMap[code] || {name: c, count: 0};
      current.count += 1;
      countMap[code] = current;
    }
  });
  
  const countries = Object.keys(countMap).sort((a, b) => countMap[a].name.localeCompare(countMap[b].name, "zh-CN"));
  let html = '<option value="">请选择要锁定的国家...</option>';
  countries.forEach(code => {
    html += `<option value="${esc(code)}">${esc(countryFlag(code))} ${esc(countMap[code].name)} (${countMap[code].count}个节点)</option>`;
  });
  select.innerHTML = html;
  
  if (state) {
    const saved = String(state.force_country || "").trim();
    if (/^[A-Za-z]{2}$/.test(saved)) {
      select.value = saved.toUpperCase();
    } else {
      const legacy = countries.find(code => countMap[code].name === translateCountry(saved));
      select.value = legacy || "";
    }
  }
}

function openCredentialsModal() {
  $("credentials_error").style.display = "none";
  $("credentials_success").style.display = "none";
  $("credentials_form").reset();
  if (state) {
    $("cred_username").value = state.username || "";
    $("cred_current_password").value = "";
    $("cred_password").value = "";
    $("cred_port").value = state.port || 8787;
    $("cred_suffix").value = state.secret_path || "";
  }
  showModal("credentials_modal", "#cred_username");
}

function closeCredentialsModal() {
  hideModal("credentials_modal");
}

async function saveCredentials(e) {
  e.preventDefault();
  const errorDivEl = $("credentials_error");
  const successDiv = $("credentials_success");
  const submitBtn = $("credentials_submit_btn");
  
  errorDivEl.style.display = "none";
  successDiv.style.display = "none";
  
  const username = $("cred_username").value.trim();
  const password = $("cred_password").value;
  const currentPassword = $("cred_current_password").value;
  const port = parseInt($("cred_port").value);
  const suffix = $("cred_suffix").value.trim();
  
  if (state && state.password_set && !currentPassword) {
    errorDivEl.textContent = "修改安全设置需要重新输入当前管理密码";
    errorDivEl.style.display = "block";
    return;
  }
  
  if (!username || (!password && !(state && state.password_set))) {
    errorDivEl.textContent = "用户名不能为空；首次设置时密码不能为空";
    errorDivEl.style.display = "block";
    return;
  }
  
  if (isNaN(port) || port < 1 || port > 65535) {
    errorDivEl.textContent = "网页管理端口范围必须在 1 至 65535 之间";
    errorDivEl.style.display = "block";
    return;
  }
  
  if (!/^[A-Za-z0-9]+$/.test(suffix)) {
    errorDivEl.textContent = "登录安全后缀仅能由英文字母和数字组成";
    errorDivEl.style.display = "block";
    return;
  }
  
  if (state && port === state.proxy_port) {
    errorDivEl.textContent = "网页管理端口不能与代理出站端口相同";
    errorDivEl.style.display = "block";
    return;
  }
  
  submitBtn.disabled = true;
  submitBtn.textContent = "正在保存...";
  
  try {
    const res = await fetchWithTimeout("./api/update_credentials", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: username,
        password: password,
        current_password: currentPassword,
        port: port,
        secret_path: suffix
      })
    }, 25000);
    const data = await readJsonResponse(res, "保存网页安全设置失败");
    if (res.ok && data.ok) {
      if (data.restart_needed) {
        successDiv.textContent = "保存成功！网页管理端口或路径已变更，页面将在 4 秒内自动跳转...";
        successDiv.style.display = "block";
        
        const inputs = $("credentials_form").querySelectorAll("input, button");
        inputs.forEach(el => el.disabled = true);
        
        setTimeout(() => {
          const protocol = window.location.protocol;
          const host = formatUrlHost(window.location.hostname);
          window.location.href = `${protocol}//${host}:${port}/${suffix}/`;
        }, 4000);
      } else {
        successDiv.textContent = data.reauth_required ? "账号密码保存成功，请重新登录..." : "账号密码保存成功，已即时生效！";
        successDiv.style.display = "block";
        setTimeout(() => {
          if (data.reauth_required) {
            window.location.reload();
          } else {
            closeCredentialsModal();
            load();
          }
        }, 1500);
      }
    } else {
      errorDivEl.textContent = data.error || "保存失败，请检查输入";
      errorDivEl.style.display = "block";
      submitBtn.disabled = false;
      submitBtn.textContent = "保存修改";
    }
  } catch (err) {
    errorDivEl.textContent = (err && err.message) ? err.message : "连接服务器失败，请稍后重试";
    errorDivEl.style.display = "block";
    submitBtn.disabled = false;
    submitBtn.textContent = "保存修改";
  }
}

function refreshPortHints() {
  const base = parseInt($("net_proxy_port").value, 10) || 7928;
  const count = Math.max(1, parseInt($("net_proxy_channel_count").value, 10) || 1);
  const seq = [];
  for (let i = 0; i < Math.min(count, 3); i++) seq.push(base + i);
  const countHint = $("proxy_count_hint");
  if (countHint) {
    const example = count > 3 ? seq.join(" / ") + " …" : seq.join(" / ");
    countHint.textContent = `每条状态对应一个独立代理端口和一条独立 VPN 隧道，端口从上面的基础端口顺延。例如基础端口 ${base}、${count} 条 = ${example}，各自出口 IP 不同。修改后服务会自动重启生效。`;
  }
}

function openNetworkModal() {
  $("network_error").style.display = "none";
  $("network_success").style.display = "none";
  $("network_form").reset();
  $("network_submit_btn").disabled = false;
  $("network_submit_btn").textContent = "保存修改";
  
  if (state) {
    $("net_proxy_port").value = state.proxy_port || 7928;
    $("net_proxy_channel_count").value = state.proxy_channel_count || 1;
    const mode = state.routing_mode || "auto";
    const ipType = state.routing_ip_type || "all";

    selectOptionCard('routing_mode', mode);
    selectOptionCard('routing_ip_type', ipType);
  }

  $("net_proxy_port").oninput = refreshPortHints;
  $("net_proxy_channel_count").oninput = refreshPortHints;
  refreshPortHints();

  populateRoutingCountries();
  showModal("network_modal", "#net_proxy_port");
}

function closeNetworkModal() {
  hideModal("network_modal");
}

async function saveNetwork(e) {
  e.preventDefault();
  const errorDivEl = $("network_error");
  const successDiv = $("network_success");
  const submitBtn = $("network_submit_btn");
  
  errorDivEl.style.display = "none";
  successDiv.style.display = "none";
  
  const proxyPort = parseInt($("net_proxy_port").value);
  const channelCount = parseInt($("net_proxy_channel_count").value);
  const routingMode = $("net_routing_mode").value;
  const forceCountry = $("net_force_country").value;
  const routingIpType = $("net_routing_ip_type").value;
  
  if (isNaN(proxyPort) || proxyPort < 1024 || proxyPort > 65535) {
    errorDivEl.textContent = "代理出站端口范围必须在 1024 至 65535 之间";
    errorDivEl.style.display = "block";
    return;
  }

  if (isNaN(channelCount) || channelCount < 1 || channelCount > 20) {
    errorDivEl.textContent = "代理状态条数必须在 1 至 20 之间";
    errorDivEl.style.display = "block";
    return;
  }

  if (proxyPort + channelCount - 1 > 65535) {
    errorDivEl.textContent = "基础端口加上代理状态条数后超出 65535，请下调基础端口或条数";
    errorDivEl.style.display = "block";
    return;
  }

  if (state && proxyPort <= state.port && state.port <= proxyPort + channelCount - 1) {
    errorDivEl.textContent = "网页管理端口 " + state.port + " 落在代理端口区间内，请调整基础端口或条数";
    errorDivEl.style.display = "block";
    return;
  }
  
  if (routingMode === "fixed_region" && !forceCountry) {
    errorDivEl.textContent = "请选择一个要锁定的目标国家";
    errorDivEl.style.display = "block";
    return;
  }
  if (routingMode === "fixed_ip" && !(state && (state.active_openvpn_node_id || state.fixed_node_id))) {
    errorDivEl.textContent = "启用固定 IP 前，请先连接一个要锁定的节点";
    errorDivEl.style.display = "block";
    return;
  }
  
  submitBtn.disabled = true;
  submitBtn.textContent = "正在保存...";
  
  try {
    const res = await fetchWithTimeout("./api/update_settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        proxy_port: proxyPort,
        proxy_channel_count: channelCount,
        routing_mode: routingMode,
        force_country: forceCountry,
        routing_ip_type: routingIpType
      })
    }, 25000);
    const data = await readJsonResponse(res, "保存代理设置失败");
    if (res.ok && data.ok) {
      if (data.restart_needed) {
        successDiv.textContent = "保存成功！配置已更新，页面将在 4 秒内自动刷新...";
        successDiv.style.display = "block";
        
        const inputs = $("network_form").querySelectorAll("input, button");
        inputs.forEach(el => el.disabled = true);
        
        setTimeout(() => {
          window.location.reload();
        }, 4000);
      } else {
        successDiv.textContent = data.message || "配置保存成功，已即时生效！";
        successDiv.style.display = "block";
        setTimeout(() => {
          closeNetworkModal();
          load();
        }, 1500);
      }
    } else {
      errorDivEl.textContent = data.error || "保存失败，请检查输入";
      errorDivEl.style.display = "block";
      submitBtn.disabled = false;
      submitBtn.textContent = "保存修改";
    }
  } catch (err) {
    errorDivEl.textContent = (err && err.message) ? err.message : "连接服务器失败，请稍后重试";
    errorDivEl.style.display = "block";
    submitBtn.disabled = false;
    submitBtn.textContent = "保存修改";
  }
}



async function logoutAdmin() {
  try {
    const res = await fetchWithTimeout("./api/logout", { method: "POST" }, 20000);
    if (res.ok) {
      window.location.reload();
    } else {
      alert("退出登录失败，请稍后重试");
    }
  } catch (err) {
    console.error("退出登录失败", err);
    alert("退出登录失败: " + (err.message || "网络错误"));
  }
}

// One authenticated long poll per visible tab. Each completed probe wakes it immediately.
let backgroundPollInFlight = false;
let watchTimer;
async function watchNodes() {
  clearTimeout(watchTimer);
  if (backgroundPollInFlight || !isPageVisible()) return;
  backgroundPollInFlight = true;
  let delay = 500;
  try {
    const snapshot = await fetchNodesSnapshot(true);
    const unchanged = Boolean(snapshot && snapshot.unchanged);
    if (!applyNodesSnapshot(snapshot)) renderScan();
    // 服务端长轮询超时会回短包，这时可以立刻重新挂上长轮询
    if (unchanged) delay = 0;
    else if (!snapshotRevision) delay = 1000;
  } catch (error) {
    setText($("scan_note"), "无法同步节点状态，正在重试…");
    $("scan_note").hidden = false;
    if (!snapshotRevision) setText($("connection_status"), "等待面板响应");
    delay = 2000;
  } finally {
    backgroundPollInFlight = false;
    if (isPageVisible()) watchTimer = setTimeout(watchNodes, delay);
  }
}
document.addEventListener("visibilitychange", watchNodes);
watchNodes();
let gatewayPollInterval = null;
let gatewayRequestInFlight = false;

function openGatewayModal() {
  showModal("gateway_modal", "#btn_test_proxy");
  setGatewayProbeStatus("");
  loadGatewayStatus();
  renderProxyProbeChannels(null, false);
  if (gatewayPollInterval) clearInterval(gatewayPollInterval);
  gatewayPollInterval = setInterval(loadGatewayStatus, 3000);
}

function closeGatewayModal() {
  hideModal("gateway_modal");
  if (gatewayPollInterval) {
    clearInterval(gatewayPollInterval);
    gatewayPollInterval = null;
  }
}

async function loadGatewayStatus() {
  if (gatewayRequestInFlight || !isPageVisible() || $("gateway_modal").style.display !== "flex") return;
  gatewayRequestInFlight = true;
  try {
    const res = await fetchPanel("./api/gateway_status", { cache: "no-store" }, 20000);
    if (!res.ok) throw new Error(`网关状态请求失败（HTTP ${res.status}）`);
    const data = await res.json();
    if (data.ok && data.services) {
      renderGatewayServices(data.services);
    }
  } catch (e) {
    console.error("加载网关状态失败", e);
  } finally {
    gatewayRequestInFlight = false;
  }
}

function formatBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let u = -1;
  do { n /= 1024; u++; } while (n >= 1024 && u < units.length - 1);
  return n.toFixed(n >= 100 ? 0 : 1) + " " + units[u];
}

function formatUptime(sec) {
  sec = Math.max(0, Number(sec) || 0);
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60);
  if (h > 0) return `${h} 时 ${m} 分`;
  if (m > 0) return `${m} 分 ${sec % 60} 秒`;
  return `${sec} 秒`;
}

function renderGatewayServices(services) {
  const container = $("gateway_services_list");
  if (!container) return;

  let html = "";
  services.forEach(s => {
    const statusText = s.status === "running" ? "正在运行" : "已停止";
    const badgeClass = s.status === "running" ? "available" : "unavailable";
    const statusPulse = s.status === "running" ? '<span class="badge-pulse"></span>' : '';
    html += `
      <div style="background: rgba(255, 255, 255, 0.02); border: 1px solid var(--border-color); border-radius: 10px; padding: 12px 16px; display: flex; flex-direction: column; gap: 6px;">
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <strong style="font-size: 14px; color: var(--text-primary);">${esc(s.name)}</strong>
          <span class="badge ${badgeClass}">${statusPulse}${statusText}</span>
        </div>
        <div style="font-size: 12px; color: var(--text-secondary); line-height: 1.6; word-break: break-word;">${esc(s.details || "-")}</div>
        ${s.error ? `
          <div style="font-size: 12px; color: var(--danger); background: rgba(244,63,94,0.08); border: 1px solid rgba(244,63,94,0.15); border-radius: 6px; padding: 6px 10px; margin-top: 4px; line-height: 1.4;">
            ⚠️ 诊断原因: ${esc(s.error)}
          </div>
        ` : ''}
      </div>
    `;
  });
  setHtmlIfChanged(container, html);
}

let logsPollInterval = null;
let rawLogsCache = [];
let logsRequestInFlight = false;
const MAX_RENDERED_LOG_LINES = 300;

function openLogsModal() {
  showModal("logs_modal", "#log_filter_select");
  loadLogs();
  if (logsPollInterval) clearInterval(logsPollInterval);
  logsPollInterval = setInterval(loadLogs, 2500);
}

function closeLogsModal() {
  hideModal("logs_modal");
  if (logsPollInterval) {
    clearInterval(logsPollInterval);
    logsPollInterval = null;
  }
}

async function loadLogs() {
  if (logsRequestInFlight || !isPageVisible() || $("logs_modal").style.display !== "flex") return;
  logsRequestInFlight = true;
  try {
    const res = await fetchPanel("./api/logs", { cache: "no-store" }, 20000);
    if (!res.ok) throw new Error(`日志请求失败（HTTP ${res.status}）`);
    const data = await res.json();
    if (Array.isArray(data.logs)) {
      rawLogsCache = data.logs;
      filterAndRenderLogs();
    }
  } catch (e) {
    console.error("加载日志失败", e);
  } finally {
    logsRequestInFlight = false;
  }
}

function filterAndRenderLogs() {
  const filterVal = $("log_filter_select").value;
  const term = $("log_terminal_container");
  if (!term) return;
  
  let filtered = rawLogsCache;
  if (filterVal === "proxy") {
    filtered = rawLogsCache.filter(l => l.module === "Proxy");
  } else if (filterVal === "vpn") {
    filtered = rawLogsCache.filter(l => l.module === "VPN");
  } else if (filterVal === "system") {
    filtered = rawLogsCache.filter(l => !["Proxy", "VPN"].includes(l.module));
  }
  
  if (filtered.length === 0) {
    setHtmlIfChanged(term, `<div style="color: var(--text-secondary); text-align: center; margin-top: 150px;">暂无该类型日志。</div>`);
    return;
  }
  
  const linesHtml = filtered.slice(-MAX_RENDERED_LOG_LINES).map(l => {
    let color = "#a5b4fc";
    if (l.module === "Proxy") color = "#38bdf8";
    if (l.module === "VPN") color = "#34d399";
    if (l.level === "WARNING") color = "#fbbf24";
    if (l.level === "ERROR") color = "#f43f5e";
    
    return `<div style="color: ${color}; margin-bottom: 4px;">[${esc(l.timestamp)}] [${esc(l.level)}] [${esc(l.module)}] ${esc(l.message)}</div>`;
  }).join("");
  
  const isAtBottom = term.scrollHeight - term.clientHeight <= term.scrollTop + 50;
  
  const changed = setHtmlIfChanged(term, linesHtml);
  
  if (changed && isAtBottom) {
    term.scrollTop = term.scrollHeight;
  }
}

function copyLogContent() {
  const term = $("log_terminal_container");
  if (!term) return;
  
  const text = term.innerText || term.textContent;
  if (!text || text.includes("暂无今日") || text.includes("暂无该类型")) {
    alert("当前没有可供复制的日志。");
    return;
  }
  
  navigator.clipboard.writeText(text).then(() => {
    alert("日志内容已成功复制到剪贴板！");
  }).catch(err => {
    console.error("复制失败", err);
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    alert("日志内容已复制到剪贴板！");
  });
}

function exportLogContent() {
  const term = $("log_terminal_container");
  if (!term) return;
  
  const text = term.innerText || term.textContent;
  if (!text || text.includes("暂无今日") || text.includes("暂无该类型")) {
    alert("当前没有可供导出的日志。");
    return;
  }
  
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  const dateStr = new Date().toISOString().slice(0, 10);
  const filterVal = $("log_filter_select").value;
  a.download = `vpngate_log_${filterVal}_${dateStr}.txt`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
</script>
</body></html>"""

def check_proxy_health(proxy_port: int | None = None, dev: str = "tun0") -> dict[str, Any]:
    port = LOCAL_PROXY_PORT if proxy_port is None else int(proxy_port)
    # 1. 检测代理服务端口是否在监听
    is_ipv6 = ":" in LOCAL_PROXY_HOST
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    s = None
    try:
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(1.5)
        connect_host = LOCAL_PROXY_HOST
        if connect_host in ("::", "0.0.0.0", ""):
            connect_host = "::1" if is_ipv6 else "127.0.0.1"
        try:
            s.connect((connect_host, port))
        except Exception as e:
            if connect_host == "::1":
                s.close()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                s.connect(("127.0.0.1", port))
            else:
                raise e
    except Exception as e:
        diag = vpn_utils.diagnose_local_obstructions(port, host=LOCAL_PROXY_HOST)
        diag_msg = diag[1] if diag else f"端口 {port} 连接失败，原因: {e}"
        return {
            "ok": False,
            "error": f"代理服务未运行 ({diag_msg})"
        }
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

    # 2. 检测虚拟网卡 tun0 是否存在 (Linux 下)
    tun_path = Path(f"/sys/class/net/{dev}")
    if sys.platform.startswith("linux") and not tun_path.exists():
        return {
            "ok": False,
            "error": f"[错误代码 3004] [ERR_ROUTE_DEV_NOT_FOUND] VPN 虚拟网卡 ({dev}) 未启用，请确保当前已成功连接 VPN 节点"
        }

    # 3. 使用 curl 通过本地 SOCKS5 代理接口测试 IP 与实际延迟
    def _curl_check_ip(url: str) -> dict[str, Any] | None:
        proxy_hosts = []
        if LOCAL_PROXY_HOST == "::":
            proxy_hosts = ["[::1]", "127.0.0.1"]
        elif LOCAL_PROXY_HOST == "0.0.0.0":
            proxy_hosts = ["127.0.0.1"]
        elif ":" in LOCAL_PROXY_HOST:
            proxy_hosts = [f"[{LOCAL_PROXY_HOST}]", "127.0.0.1"]
        else:
            proxy_hosts = [LOCAL_PROXY_HOST]

        for p_host in proxy_hosts:
            proxy_url = f"socks5h://{p_host}:{port}"
            proxy_user, proxy_pass = proxy_server.get_proxy_credentials()
            cmd = [
                "curl", "-q", "-sS", "--noproxy", "", "--proto", "=https",
                "-w", "\n%{time_total} %{http_code}",
                "-x", proxy_url,
                url,
                "--max-time", "5"
            ]
            curl_config = None
            if proxy_user is not None and proxy_pass is not None:
                cmd.extend(["--config", "-"])
                credential = f"{proxy_user}:{proxy_pass}".replace("\\", "\\\\").replace('"', '\\"')
                if any(ord(char) < 32 or ord(char) == 127 for char in credential):
                    return None
                curl_config = f'proxy-user = "{credential}"\n'
            try:
                res = subprocess.run(cmd, input=curl_config, capture_output=True, text=True, timeout=6)
                if res.returncode == 0:
                    lines = res.stdout.strip().splitlines()
                    if len(lines) >= 2:
                        ip = lines[0].strip()
                        time_info = lines[1].strip().split()
                        if len(time_info) == 2:
                            total_time_str, http_code = time_info
                            if http_code == "200":
                                ip = vpn_utils.public_ip(ip)
                                if not ip:
                                    continue
                                latency_ms = int(float(total_time_str) * 1000)
                                return {"ok": True, "ip": ip, "latency_ms": latency_ms}
            except FileNotFoundError:
                raise RuntimeError("缺少出口检查依赖 curl")
            except (ValueError, OSError, subprocess.SubprocessError):
                pass
        return None

    try:
        result = _curl_check_ip("https://api.ipify.org")
        if result:
            return result
        result = _curl_check_ip("https://api.ip.sb/ip")
        if result:
            return result
            
        # 此时外网测试失败，检测本地代理端口是否依然能连通。若仍能连通，直接抛出出口测试失败，不调用占用诊断
        port_still_listening = False
        test_sock = None
        try:
            test_sock = socket.socket(af, socket.SOCK_STREAM)
            test_sock.settimeout(1.0)
            connect_host = LOCAL_PROXY_HOST
            if connect_host in ("::", "0.0.0.0", ""):
                connect_host = "::1" if is_ipv6 else "127.0.0.1"
            try:
                test_sock.connect((connect_host, port))
                port_still_listening = True
            except Exception:
                if connect_host == "::1":
                    test_sock.close()
                    test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    test_sock.settimeout(1.0)
                    test_sock.connect(("127.0.0.1", port))
                    port_still_listening = True
        except Exception:
            pass
        finally:
            if test_sock is not None:
                try:
                    test_sock.close()
                except Exception:
                    pass

        if not port_still_listening:
            diag = vpn_utils.diagnose_local_obstructions(port, host=LOCAL_PROXY_HOST)
            if diag:
                return {"ok": False, "error": f"出口连接测试失败 | 本机诊断结果: {diag[1]}"}
            
        return {"ok": False, "error": "出口连接测试失败 (ip.sb 和 api.ipify.org 均无法连通，可能是节点已失效或 VPS 防火墙限制了 UDP/TCP 出站端口)"}
    except Exception as e:
        return {"ok": False, "error": f"出口连接测试异常: {e}"}

def reset_proxy_failure_counter(node_id: str = "") -> None:
    global consecutive_proxy_failures, last_proxy_failure_node_id
    with lock:
        consecutive_proxy_failures = 0
        last_proxy_failure_node_id = node_id

def record_proxy_failure(node_id: str) -> int:
    global consecutive_proxy_failures, last_proxy_failure_node_id
    with lock:
        if node_id != last_proxy_failure_node_id:
            consecutive_proxy_failures = 0
            last_proxy_failure_node_id = node_id
        consecutive_proxy_failures += 1
        return consecutive_proxy_failures

def background_proxy_checker() -> None:
    global last_checker_heartbeat, is_connecting
    time.sleep(30)
    while True:
        last_checker_heartbeat = time.time()
        try:
            if is_connecting:
                time.sleep(5)
                continue

            checked_node_id = active_openvpn_node_id
            res = check_proxy_health()
            if checked_node_id != active_openvpn_node_id:
                continue
            if res["ok"]:
                reset_proxy_failure_counter(checked_node_id)
                set_state(
                    proxy_ok=True,
                    proxy_ip=res["ip"],
                    proxy_latency_ms=res["latency_ms"],
                    proxy_error=""
                )
                log_to_json("INFO", "Proxy", f"代理可用，IP: {res['ip']}, 延迟: {res['latency_ms']} ms")
            else:
                error_msg = res.get("error", "未知错误")
                failure_count = record_proxy_failure(checked_node_id) if checked_node_id else 0
                process_exited = bool(checked_node_id) and not active_openvpn_running()
                should_recover = process_exited or failure_count >= PROXY_FAILURE_THRESHOLD
                if checked_node_id:
                    print(f"[警告] {LOCAL_PROXY_PORT} 端口本地代理当前不可用！原因: {error_msg}", flush=True)
                    log_to_json(
                        "WARNING",
                        "Proxy",
                        f"代理不可用 ({failure_count}/{PROXY_FAILURE_THRESHOLD}): {error_msg}",
                    )
                display_error = error_msg
                if checked_node_id and not process_exited and not should_recover:
                    display_error = f"{error_msg}（连续失败 {failure_count}/{PROXY_FAILURE_THRESHOLD}，暂不切换）"
                set_state(
                    proxy_ok=False,
                    proxy_ip="-",
                    proxy_latency_ms=0,
                    proxy_error=display_error,
                )

                # A dead OpenVPN process is recovered immediately. Transient
                # external probe failures must cross the configured threshold.
                if checked_node_id and should_recover:
                    reset_proxy_failure_counter(checked_node_id)
                    ui_cfg = load_ui_config()
                    routing_mode = ui_cfg.get("routing_mode", "auto")
                    if routing_mode != "fixed_ip":
                        with lock:
                            nodes = read_nodes()
                            active_node = next((n for n in nodes if n.get("id") == checked_node_id), None)
                            if active_node:
                                mark_blacklisted(active_node, f"代理连通性检测失败: {error_msg}")
                                active_node["probe_status"] = "unavailable"
                                write_json(NODES_FILE, nodes)
                        auto_switch_node()
                    else:
                        print(f"[代理守护线程] 固定 IP 模式下代理不可用，正在尝试重启连接同一节点: {checked_node_id}", flush=True)
                        try:
                            connect_node(checked_node_id)
                        except Exception as e:
                            print(f"[代理守护线程] 重启固定节点失败: {e}", flush=True)
        except Exception as e:
            print(f"[错误] 代理后台检测发生异常: {e}", flush=True)
            log_to_json("ERROR", "Proxy", f"检测守护线程发生异常: {e}")
        time.sleep(30)

def active_node_pinger() -> None:
    global last_pinger_heartbeat
    while True:
        last_pinger_heartbeat = time.time()
        try:
            if active_openvpn_running() and active_openvpn_node_id:
                nodes = read_nodes()
                node = next((n for n in nodes if n.get("id") == active_openvpn_node_id), None)
                if node:
                    ip = node.get("ip") or node.get("remote_host")
                    port = parse_int(node.get("remote_port"))
                    if ip:
                        latency = vpn_utils.ping_latency_ms(ip, port)
                        if latency > 0:
                            set_state(active_node_latency=f"{latency} ms")
                        else:
                            set_state(active_node_latency="检测超时")
                    else:
                        set_state(active_node_latency="检测超时")
                else:
                    set_state(active_node_latency="检测超时")
            elif is_connecting:
                set_state(active_node_latency="测试中...")
            else:
                set_state(active_node_latency="无活动连接")
        except Exception as e:
            print(f"[ERROR] active_node_pinger error: {e}", flush=True)
        time.sleep(10)


def login_retry_after(address: str) -> int:
    """返回 0 表示现在可以尝试登录；否则返回建议的 Retry-After 秒数。

    只统计失败次数，所以正确的密码永远不会被限速挡住。
    """
    now = time.monotonic()
    with lock:
        for key in list(login_attempts):
            attempts = login_attempts[key]
            if not attempts or now - attempts[-1] >= LOGIN_WINDOW_SECONDS:
                del login_attempts[key]
        while login_global_failures and now - login_global_failures[0] >= LOGIN_WINDOW_SECONDS:
            login_global_failures.popleft()
        per_ip = login_attempts.get(address)
        if per_ip:
            while per_ip and now - per_ip[0] >= LOGIN_WINDOW_SECONDS:
                per_ip.popleft()
            if len(per_ip) >= MAX_LOGIN_FAILURES:
                return max(1, int(LOGIN_WINDOW_SECONDS - (now - per_ip[0])) + 1)
        if len(login_global_failures) >= MAX_LOGIN_FAILURES_GLOBAL:
            return max(1, int(LOGIN_WINDOW_SECONDS - (now - login_global_failures[0])) + 1)
    return 0


def record_login_failure(address: str) -> int:
    """记一次失败，返回该 IP 窗口内的失败次数。"""
    now = time.monotonic()
    with lock:
        if address not in login_attempts and len(login_attempts) >= 1024:
            oldest = min(login_attempts, key=lambda key: login_attempts[key][-1])
            login_attempts.pop(oldest, None)
        attempts = login_attempts.setdefault(address, deque())
        while attempts and now - attempts[0] >= LOGIN_WINDOW_SECONDS:
            attempts.popleft()
        attempts.append(now)
        login_global_failures.append(now)
        while len(login_global_failures) > MAX_LOGIN_FAILURES_GLOBAL * 4:
            login_global_failures.popleft()
        return len(attempts)


def clear_login_failures(address: str) -> None:
    with lock:
        login_attempts.pop(address, None)


class Handler(BaseHTTPRequestHandler):
    def uses_https(self) -> bool:
        # 服务端自身已启用 TLS 封装时，直连即为 HTTPS。
        if getattr(self.server, "tls_enabled", False):
            return True
        if not UI_TRUST_LOOPBACK_PROXY:
            return False
        address = ipaddress.ip_address(self.client_address[0])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address.is_loopback and self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def request_origin_allowed(self) -> bool:
        if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
            return False
        origin = self.headers.get("Origin")
        if origin is None:
            return True  # Non-browser clients may omit Origin.
        scheme = "https" if self.uses_https() else "http"
        try:
            source = urllib.parse.urlsplit(origin)
            host = urllib.parse.urlsplit(f"{scheme}://{self.headers.get('Host', '')}")
            default_port = 443 if scheme == "https" else 80
            return (
                source.scheme == scheme and source.hostname and source.hostname == host.hostname
                and source.username is None and not (source.path or source.query or source.fragment)
                and (source.port or default_port) == (host.port or default_port)
            )
        except ValueError:
            return False

    def version_string(self) -> str:
        # 不暴露底层 HTTP 库与 Python 版本。
        return "AimiliVPN"

    def _safe_error(self, exc: Exception) -> str:
        # 业务校验异常（ValueError）的提示面向用户，可透传；其余未预期异常
        # 只记录到后台日志，不把内部路径/堆栈/库信息回传给前端。
        if isinstance(exc, ValueError):
            return str(exc)
        log_to_json("ERROR", "Web", f"未处理的后台异常: {type(exc).__name__}: {exc}")
        return "服务器内部错误，请查看后台日志"

    # 面板是单页内联脚本，暂时只能给到 'unsafe-inline'；其余按最小可用放行。
    CONTENT_SECURITY_POLICY = (
        "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
        "form-action 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self'; manifest-src 'self'"
    )
    PERMISSIONS_POLICY = (
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
        "microphone=(), payment=(), usb=(), serial=(), midi=()"
    )

    def send_response(self, code, message=None):
        super().send_response(code, message)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", self.CONTENT_SECURITY_POLICY)
        self.send_header("Permissions-Policy", self.PERMISSIONS_POLICY)
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if self.uses_https():
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def get_secret_path(self) -> str:
        ui_cfg = load_ui_config()
        return ui_cfg["secret_path"]

    def require_current_password(self, payload: dict[str, Any]) -> bool:
        """敏感操作二次确认：校验请求体里的当前管理密码。

        返回 False 表示已经写好拒绝响应，调用方直接 return。
        """
        if not SENSITIVE_REAUTH_ENABLED:
            return True
        ui_cfg = load_ui_config()
        if not ui_cfg.get("password_hash"):
            return True  # 首次初始化、还没设密码时不做二次确认
        supplied = str(payload.get("current_password") or "")
        if not supplied:
            self.send_json({"ok": False, "error": "该操作需要重新输入当前管理密码"}, HTTPStatus.FORBIDDEN)
            return False
        if not login_pbkdf2_slots.acquire(blocking=False):
            self.send_json(
                {"ok": False, "error": "口令校验繁忙，请稍后重试"},
                HTTPStatus.TOO_MANY_REQUESTS,
                {"Retry-After": "5"},
            )
            return False
        try:
            matched = auth_store.verify_password(ui_cfg, supplied)
        finally:
            login_pbkdf2_slots.release()
        if not matched:
            log_to_json("WARNING", "Web", "敏感操作二次校验失败：当前密码不正确")
            self.send_json({"ok": False, "error": "当前管理密码不正确"}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def is_authorized(self, recent: bool = False) -> bool:
        ui_cfg = load_ui_config()
        pwd = ui_cfg.get("password_hash")
        if not pwd:
            print("[Auth] 管理后台密码为空，已拒绝访问。请检查 ui_auth.json。", flush=True)
            return False
        
        cookie_header = self.headers.get("Cookie", "")
        cookies = {}
        if cookie_header:
            for item in cookie_header.split(";"):
                item = item.strip()
                if "=" in item:
                    k, v = item.split("=", 1)
                    cookies[k.strip()] = v.strip()
        
        session_token = cookies.get("session")
        if not session_token:
            return False
            
        purge_expired_sessions()
        with lock:
            session = active_sessions.get(session_key(session_token))
            if session is None:
                return False
            exp_time, username, password_hash = session
            config = load_ui_config()
            if (username, password_hash) != (config.get("username"), config.get("password_hash")):
                active_sessions.pop(session_key(session_token), None)
                return False
            now = time.time()
            return exp_time > now and (not recent or now - (exp_time - UI_SESSION_TTL_SECONDS) < 600)

    def validate_path(self) -> str:
        secret_path = self.get_secret_path()
        request_path = urllib.parse.urlsplit(self.path).path
        if not secret_path:
            return request_path
        if request_path == f"/{secret_path}":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", f"/{secret_path}/")
            self.end_headers()
            return ""
        prefix = f"/{secret_path}/"
        if request_path.startswith(prefix):
            return "/" + request_path[len(prefix):]
        self.send_response(HTTPStatus.NOT_FOUND)
        self.end_headers()
        return ""

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[{self.log_date_time_string()}] {format % args}", flush=True)

    def send_bytes(self, body: bytes, content_type: str, status: HTTPStatus = HTTPStatus.OK, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data: Any, status: HTTPStatus = HTTPStatus.OK, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        extra = dict(headers or {})
        if len(body) > 1024 and "gzip" in self.headers.get("Accept-Encoding", "").lower():
            packed = gzip.compress(body, 6)
            if len(packed) < len(body):
                body = packed
                extra["Content-Encoding"] = "gzip"
                extra.setdefault("Vary", "Accept-Encoding")
        self.send_bytes(body, "application/json; charset=utf-8", status, extra)

    def read_request_body(self, max_bytes: int = 65536) -> bytes:
        length = parse_int(self.headers.get("Content-Length"))
        if length < 0:
            raise ValueError("Content-Length 无效")
        if length > max_bytes:
            raise ValueError(f"请求体过大，最大允许 {max_bytes} 字节")
        return self.rfile.read(length) if length > 0 else b""

    def read_json_body(self, max_bytes: int = 65536) -> dict[str, Any]:
        if self.headers.get("Content-Length", "0") != "0" and self.headers.get_content_type() != "application/json":
            raise ValueError("请求体需要 application/json")
        body = self.read_request_body(max_bytes)
        if not body:
            return {}
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("请求 JSON 必须是对象")
        return data

    def do_GET(self) -> None:
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if not self.is_authorized():
            if effective_path in ("/", "/index.html"):
                self.send_bytes(LOGIN_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            else:
                self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
                
        if effective_path in ("/", "/index.html"):
            self.send_bytes(INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif effective_path == "/api/nodes":
            global last_active_ping_time, last_active_latency, active_openvpn_node_id
            since = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("after", [""])[0]
            with node_changes:
                if since == str(node_revision) and not service_stopping.is_set():
                    if not node_watch_slots.acquire(blocking=False):
                        self.send_json({"error": "正在同步的页面较多，请稍后重试"}, HTTPStatus.TOO_MANY_REQUESTS)
                        return
                    try:
                        node_changes.wait_for(lambda: str(node_revision) != since or service_stopping.is_set(), timeout=12)
                    finally:
                        node_watch_slots.release()
                    if not self.is_authorized():
                        self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                        return
                    if str(node_revision) == since and not service_stopping.is_set():
                        # 长轮询超时但内容没变：只回一个几十字节的短包，避免每轮全量下发
                        self.send_json({"revision": since, "unchanged": True})
                        return
                revision = str(node_revision)
                nodes = read_nodes()
                connection_state = get_state()
                connection_ready = connection_ready_for_ui(connection_state)
                current_active_id = active_openvpn_node_id if connection_ready else ""

            active_node = next((n for n in nodes if n.get("id") == current_active_id), None)
            for n in nodes:
                n["active"] = n.get("id") == current_active_id
            if active_node:
                ip = active_node.get("ip") or active_node.get("remote_host")
                if ip:
                    now = time.time()
                    if now - last_active_ping_time > 15.0:
                        last_active_ping_time = now
                        def bg_ping(ip_addr: str, port: int, node_id: str) -> None:
                            global last_active_latency
                            try:
                                latency = vpn_utils.ping_latency_ms(ip_addr, port)
                                if latency > 0 and active_openvpn_node_id == node_id:
                                    last_active_latency = latency
                            except Exception:
                                pass
                        threading.Thread(
                            target=bg_ping, 
                            args=(ip, parse_int(active_node.get("remote_port")), current_active_id),
                            daemon=True
                        ).start()
                    if last_active_latency > 0:
                        active_node["latency_ms"] = last_active_latency
            stripped_nodes = []
            for n in sort_all_nodes(nodes):
                stripped = n.copy()
                if "config_text" in stripped:
                    del stripped["config_text"]
                stripped["handshake_ms"], stripped["handshake_at"] = handshake_for_node(n)
                stripped_nodes.append(stripped)
            connection_state["valid_nodes"] = sum(n.get("probe_status") == "available" for n in nodes)
            # 拉黑到期、手动解除都不经过 fetch_candidates，这里按真实列表重算，避免计数残留
            connection_state["blacklisted_nodes"] = len(load_blacklist())
            self.send_json({"nodes": stripped_nodes, "state": connection_state, "revision": revision})
        elif effective_path == "/api/check_update":
            result = update_check.check_latest_release(GITHUB_REPOSITORY, APP_VERSION)
            result["current"] = APP_VERSION
            result["repo"] = GITHUB_REPOSITORY
            self.send_json(result)
        elif effective_path == "/api/update_status":
            with web_update_lock:
                snapshot = dict(web_update_state)
            snapshot["ok"] = True
            snapshot["current"] = APP_VERSION
            snapshot["deployment_mode"] = DEPLOYMENT_MODE
            self.send_json(snapshot)
        elif effective_path.startswith("/configs/"):
            filename = urllib.parse.unquote(effective_path.removeprefix("/configs/"))
            with lock:
                nodes = read_nodes()
                node = next((n for n in nodes if Path(n.get("config_file", "")).name == filename), None)
            if node and node.get("config_text"):
                self.send_bytes(node["config_text"].encode("utf-8"), "application/x-openvpn-profile")
            else:
                self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        elif effective_path == "/api/gateway_status":
            web_ui_status = {
                "name": "Web 管理服务",
                "status": "running",
                "details": f"监听地址: {load_ui_config().get('host', UI_HOST)}:{load_ui_config().get('port', UI_PORT)}",
                "error": ""
            }
            proxy_ok = False
            proxy_err = ""
            is_ipv6 = ":" in LOCAL_PROXY_HOST
            af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
            s = None
            try:
                s = socket.socket(af, socket.SOCK_STREAM)
                s.settimeout(0.5)
                connect_host = LOCAL_PROXY_HOST
                if connect_host in ("::", "0.0.0.0", ""):
                    connect_host = "::1" if is_ipv6 else "127.0.0.1"
                try:
                    s.connect((connect_host, LOCAL_PROXY_PORT))
                    proxy_ok = True
                except Exception:
                    if connect_host == "::1":
                        s.close()
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.5)
                        s.connect(("127.0.0.1", LOCAL_PROXY_PORT))
                        proxy_ok = True
                    else:
                        raise
            except Exception as e:
                try:
                    diag = vpn_utils.diagnose_local_obstructions(LOCAL_PROXY_PORT, host=LOCAL_PROXY_HOST)
                    proxy_err = diag[1] if diag else f"本地代理网关无法连通: {e}"
                except Exception:
                    proxy_err = f"本地代理网关无法连通: {e}"
            finally:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            primary_state = get_state()
            primary_hb = _channel_heartbeat(LOCAL_PROXY_PORT, True)
            primary_parts = [f"监听: {LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}", "网卡 tun0"]
            primary_ip = str(primary_state.get("proxy_ip") or "").strip()
            if primary_state.get("proxy_ok") and primary_ip not in ("", "-"):
                primary_parts.append(f"出口 {primary_ip}")
            if primary_hb["last_at"]:
                primary_parts.append(
                    f"上次心跳 {time.strftime('%H:%M:%S', time.localtime(primary_hb['last_at']))}"
                )
            primary_parts.append("主进程运行中" if proxy_ok else "主进程未就绪")
            proxy_gateway_status = {
                "name": "本地代理网关",
                "status": "running" if proxy_ok else "stopped",
                "details": " · ".join(primary_parts),
                "error": proxy_err,
                "channel": 0,
            }
            ovpn_ok = active_openvpn_running()
            ovpn_err = ""
            ovpn_details = "未连接"
            if ovpn_ok:
                ovpn_details = f"已连接节点: {active_openvpn_node_id}"
                if sys.platform.startswith("linux"):
                    if not Path("/sys/class/net/tun0").exists():
                        ovpn_err = "[警告] 虚拟网卡 (tun0) 未启用，可能存在策略路由配置问题。"
            else:
                if active_openvpn_node_id:
                    ovpn_err = "连接已中断或 OpenVPN 核心程序异常退出。"
                    ovpn_details = f"尝试连接节点 {active_openvpn_node_id} 失败"
            openvpn_status = {
                "name": "OpenVPN 核心连接",
                "status": "running" if ovpn_ok else "stopped",
                "details": ovpn_details,
                "error": ovpn_err
            }
            proxy_services = [proxy_gateway_status]
            gateway_cfg = load_ui_config()
            extra_count = normalize_channel_count(gateway_cfg.get("proxy_channel_count"))
            extra_disabled = normalize_channel_index_list(
                gateway_cfg.get("disabled_channel_indexes"), extra_count
            )
            for extra_index in range(1, extra_count):
                channel_port = LOCAL_PROXY_PORT + extra_index
                channel_ok = False
                channel_err = ""
                with channel_state_lock:
                    channel = proxy_channels.get(extra_index)
                    chan_snapshot = channel.snapshot() if channel is not None else None
                alias = ""
                if chan_snapshot:
                    alias = str(chan_snapshot.get("alias") or "")
                channel_name = f"本地代理网关 #{extra_index + 1}" + (f"（{alias}）" if alias else "")
                if extra_index in extra_disabled:
                    channel_err = "已手动断开"
                else:
                    probe_sock = None
                    try:
                        probe_sock = socket.socket(af, socket.SOCK_STREAM)
                        probe_sock.settimeout(0.5)
                        probe_sock.connect((connect_host, channel_port))
                        channel_ok = True
                    except Exception as exc:
                        channel_err = f"端口 {channel_port} 无法连通: {exc}"
                    finally:
                        if probe_sock is not None:
                            try:
                                probe_sock.close()
                            except Exception:
                                pass
                details_parts = [f"监听: {LOCAL_PROXY_HOST}:{channel_port}", f"网卡 tun{extra_index}"]
                daemon_alive = bool(chan_snapshot and chan_snapshot.get("worker_alive"))
                listener_alive = bool(chan_snapshot and chan_snapshot.get("listener_alive"))
                if chan_snapshot:
                    if chan_snapshot.get("ip"):
                        details_parts.append(f"出口 {chan_snapshot['ip']}")
                    healthy_at = parse_int(chan_snapshot.get("last_healthy_at"))
                    if healthy_at > 0:
                        details_parts.append(f"上次心跳 {time.strftime('%H:%M:%S', time.localtime(healthy_at))}")
                    failures = parse_int(chan_snapshot.get("consecutive_failures"))
                    if failures > 0:
                        details_parts.append(f"连续失败 {failures} 次")
                    details_parts.append("守护线程运行中" if daemon_alive else "守护线程已停止")
                    if not listener_alive and channel_ok:
                        details_parts.append("监听线程异常")
                    if chan_snapshot.get("status") == "error":
                        channel_err = chan_snapshot.get("error") or channel_err
                if not daemon_alive and extra_index not in extra_disabled:
                    channel_ok = False
                    if not channel_err:
                        channel_err = "通道守护线程未运行"
                proxy_services.append({
                    "name": channel_name,
                    "status": "running" if channel_ok else "stopped",
                    "details": " · ".join(details_parts),
                    "error": channel_err,
                    "channel": extra_index,
                })
            now = time.time()
            server_uptime = now - server_start_time
            collector_ok = (last_collector_heartbeat > 0.0 and now - last_collector_heartbeat < (CHECK_INTERVAL_SECONDS * 1.5)) or (server_uptime < 15.0)
            collector_status = {
                "name": "节点同步守护线程",
                "status": "running" if collector_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_collector_heartbeat)) if last_collector_heartbeat > 0 else '等待启动'}",
                "error": "" if collector_ok else "线程可能已异常终止，导致无法在后台拉取和测速新节点。"
            }
            checker_ok = (last_checker_heartbeat > 0.0 and now - last_checker_heartbeat < 90.0) or (server_uptime < 35.0)
            checker_status = {
                "name": "出口检测守护线程",
                "status": "running" if checker_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_checker_heartbeat)) if last_checker_heartbeat > 0 else '等待启动'}",
                "error": "" if checker_ok else "线程可能已挂起或终止，导致无法实时获取代理出口状态。"
            }
            pinger_ok = (last_pinger_heartbeat > 0.0 and now - last_pinger_heartbeat < 30.0) or (server_uptime < 15.0)
            pinger_status = {
                "name": "延迟测速守护线程",
                "status": "running" if pinger_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_pinger_heartbeat)) if last_pinger_heartbeat > 0 else '等待启动'}",
                "error": "" if pinger_ok else "线程可能已中止，无法实时刷新活动节点的 Ping 延迟。"
            }
            self.send_json({
                "ok": True,
                "services": [web_ui_status, *proxy_services, openvpn_status, collector_status, checker_status, pinger_status]
            })
        elif effective_path == "/api/logs":
            logs_dir = DATA_DIR / "logs"
            date_str = time.strftime("%Y-%m-%d", time.localtime())
            log_file = logs_dir / f"{date_str}.json"
            entries: list[dict[str, Any]] = []
            if log_file.exists():
                try:
                    with lock:
                        entries = read_recent_log_entries(log_file)
                except Exception as e:
                    print(f"[API Logs] Error reading log file: {e}", flush=True)
            self.send_json({"logs": entries})
        elif effective_path == "/api/blacklist":
            try:
                self.send_json({"ok": True, "entries": blacklist_entries()})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/channel_auth":
            try:
                query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                channel_index = (query.get("channel") or [""])[0]
                auth = get_channel_auth_config(channel_index)
                self.send_json({
                    "ok": True,
                    "channel": _normalize_channel_index(channel_index),
                    "external": auth["external"],
                    "username": auth["username"],
                    "password_set": auth["password_set"],
                    "allow_ips": auth["allow_ips"],
                })
            except ValueError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        global is_connecting
        if not self.request_origin_allowed():
            self.send_json({"error": "请求来源不匹配"}, HTTPStatus.FORBIDDEN)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") or len(lengths) > 1 or any(not re.fullmatch(r"[0-9]{1,9}", v) for v in lengths):
            self.send_json({"error": "请求体格式无效"}, HTTPStatus.BAD_REQUEST)
            return
        if lengths and int(lengths[0]) and self.headers.get_content_type() != "application/json":
            self.send_json({"error": "请求体需要 application/json"}, HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
            return
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if effective_path == "/api/login":
            address = self.client_address[0]
            retry_after = login_retry_after(address)
            try:
                payload = self.read_json_body()
                input_pwd = str(payload.get("password") or "")
                input_uname = str(payload.get("username") or "")
                
                ui_cfg = load_ui_config()
                expected_uname = ui_cfg.get("username", "admin")
                
                if retry_after:
                    # 限速窗口内：不再执行 PBKDF2，也不再计数，直接告知多久后重试
                    self.send_json(
                        {"ok": False, "error": f"登录失败次数过多，请 {retry_after} 秒后再试"},
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"Retry-After": str(retry_after)},
                    )
                    return
                if not login_pbkdf2_slots.acquire(blocking=False):
                    # 并发槽耗尽：宁可拒绝也不排队堆 CPU
                    log_to_json("WARNING", "Web", f"登录校验并发已满，已拒绝来源 {address}")
                    self.send_json(
                        {"ok": False, "error": "登录请求过于频繁，请稍后重试"},
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"Retry-After": "5"},
                    )
                    return
                try:
                    password_matches = auth_store.verify_password(ui_cfg, input_pwd)
                finally:
                    login_pbkdf2_slots.release()
                username_matches = secrets.compare_digest(input_uname.encode(), str(expected_uname).encode())
                if password_matches and username_matches:
                    token = uuid.uuid4().hex
                    purge_expired_sessions()
                    clear_login_failures(address)
                    with lock:
                        active_sessions[session_key(token)] = (time.time() + UI_SESSION_TTL_SECONDS, expected_uname, ui_cfg["password_hash"])
                    save_sessions()
                    try:
                        (DATA_DIR / "ui_bootstrap.json").unlink(missing_ok=True)
                    except OSError:
                        log_to_json("WARNING", "Web", "无法删除首次登录凭据文件 ui_bootstrap.json")
                    body = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    secret_path = self.get_secret_path()
                    cookie_path = f"/{secret_path}/" if secret_path else "/"
                    secure = "; Secure" if self.uses_https() else ""
                    self.send_header("Set-Cookie", f"session={token}; Path={cookie_path}; HttpOnly; SameSite=Strict; Max-Age={UI_SESSION_TTL_SECONDS}{secure}")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    failures = record_login_failure(address)
                    if failures >= MAX_LOGIN_FAILURES:
                        wait = login_retry_after(address) or int(LOGIN_WINDOW_SECONDS)
                        self.send_json(
                            {"ok": False, "error": f"登录失败次数过多，请 {wait} 秒后再试"},
                            HTTPStatus.TOO_MANY_REQUESTS,
                            {"Retry-After": str(wait)},
                        )
                    else:
                        self.send_json(
                            {"ok": False, "error": "用户名或密码不正确，请重新输入", "attempts_left": MAX_LOGIN_FAILURES - failures},
                            HTTPStatus.FORBIDDEN,
                        )
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/logout":
            try:
                cookie_header = self.headers.get("Cookie", "")
                cookies = {}
                if cookie_header:
                    for item in cookie_header.split(";"):
                        item = item.strip()
                        if "=" in item:
                            k, v = item.split("=", 1)
                            cookies[k.strip()] = v.strip()
                session_token = cookies.get("session")
                if session_token:
                    with lock:
                        active_sessions.pop(session_key(session_token), None)
                    save_sessions()
                secret_path = self.get_secret_path()
                cookie_path = f"/{secret_path}/" if secret_path else "/"
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                secure = "; Secure" if self.uses_https() else ""
                self.send_header("Set-Cookie", f"session=; Path={cookie_path}; HttpOnly; SameSite=Strict; Max-Age=0{secure}")
                self.end_headers()
                self.wfile.write(body)
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if not self.is_authorized():
            self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        if effective_path == "/api/apply_update":
            if DEPLOYMENT_MODE == "docker":
                self.send_json(
                    {"ok": False, "error": "Docker 部署请执行 docker compose pull && docker compose up -d"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            if not self.is_authorized(recent=True):
                self.send_json({"ok": False, "error": "请重新登录后在 10 分钟内再执行在线升级"}, HTTPStatus.FORBIDDEN)
                return
            try:
                payload = self.read_json_body()
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            if not self.require_current_password(payload):
                return
            expected = str(payload.get("version") or "").strip().lstrip("vV")
            target = update_check.version_tuple(expected)
            if target is None:
                self.send_json({"ok": False, "error": "版本号格式无效，请刷新页面后重试"}, HTTPStatus.BAD_REQUEST)
                return
            current = update_check.version_tuple(APP_VERSION)
            if current is not None and target <= current:
                self.send_json(
                    {"ok": False, "error": f"目标版本 {'.'.join(map(str, target))} 不高于当前版本 {APP_VERSION}，无需升级"},
                    HTTPStatus.CONFLICT,
                )
                return
            checked = update_check.check_latest_release(GITHUB_REPOSITORY, APP_VERSION)
            latest = str(checked.get("latest") or "")
            if not checked.get("ok") or not latest:
                self.send_json(
                    {"ok": False, "error": f"无法确认最新版本：{checked.get('error') or '未知原因'}"},
                    HTTPStatus.CONFLICT,
                )
                return
            expected = latest
            if update_check.version_tuple(latest) != target:
                self.send_json(
                    {"ok": False, "error": f"版本不一致：请求 {'.'.join(map(str, target))}，最新发布为 {latest}，请刷新页面"},
                    HTTPStatus.CONFLICT,
                )
                return
            result = start_web_update(expected)
            self.send_json(result, HTTPStatus.OK if result.get("ok") else HTTPStatus.CONFLICT)
            return

        if effective_path == "/api/update_credentials":
            if not self.is_authorized(recent=True):
                self.send_json({"error": "请重新登录后在 10 分钟内修改安全设置"}, HTTPStatus.FORBIDDEN)
                return
            try:
                payload = self.read_json_body()
                if not self.require_current_password(payload):
                    return
                new_username = str(payload.get("username") or "").strip()
                new_password = str(payload.get("password") or "")
                new_port = payload.get("port")
                new_suffix = str(payload.get("secret_path") or "").strip()
                
                ui_cfg = load_ui_config()
                if not new_username or (not new_password and not ui_cfg.get("password_hash")):
                    self.send_json({"ok": False, "error": "用户名不能为空；首次设置时密码不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                
                try:
                    new_port_int = int(new_port)
                    if not (1 <= new_port_int <= 65535):
                        raise ValueError()
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "网页管理端口范围必须是 1 至 65535"}, HTTPStatus.BAD_REQUEST)
                    return

                if not new_suffix or not re.match(r"^[A-Za-z0-9]+$", new_suffix):
                    self.send_json({"ok": False, "error": "安全后缀仅能由英文字母和数字组成"}, HTTPStatus.BAD_REQUEST)
                    return

                expected_username = ui_cfg.get("username", "")
                password_changed = bool(new_password and not auth_store.verify_password(ui_cfg, new_password))
                expected_port = ui_cfg.get("port", 8787)
                expected_suffix = ui_cfg["secret_path"]

                base_proxy = parse_int(ui_cfg.get("proxy_port", 7928)) or 7928
                channel_count = normalize_channel_count(ui_cfg.get("proxy_channel_count"))
                if ports_conflict(new_port_int, base_proxy) or base_proxy <= new_port_int <= base_proxy + channel_count - 1:
                    self.send_json({"ok": False, "error": "网页管理端口不能与代理端口（含顺延端口）相同"}, HTTPStatus.BAD_REQUEST)
                    return

                ui_cfg["username"] = new_username
                if new_password:
                    auth_store.set_password(ui_cfg, new_password)
                ui_cfg["port"] = new_port_int
                ui_cfg["secret_path"] = new_suffix
                
                auth_file = DATA_DIR / "ui_auth.json"
                reauth_required = new_username != expected_username or password_changed
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)
                    if reauth_required:
                        active_sessions.clear()
                
                restart_needed = (new_port_int != expected_port or new_suffix != expected_suffix)
                if restart_needed:
                    self.send_json({"ok": True, "restart_needed": True, "reauth_required": reauth_required, "message": "配置更新成功，网页管理端口或路径已变更，将在 2 秒内重启..."})
                    
                    schedule_service_restart()
                else:
                    self.send_json({"ok": True, "restart_needed": False, "reauth_required": reauth_required, "message": "账号密码配置更新成功，已即时生效！"})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/update_settings":
            try:
                payload = self.read_json_body()
                
                new_proxy_port = payload.get("proxy_port")
                new_channel_count = payload.get("proxy_channel_count")
                routing_mode = str(payload.get("routing_mode") or "auto").strip()
                force_country = normalize_routing_country(payload.get("force_country"), read_nodes())
                routing_ip_type = str(payload.get("routing_ip_type") or "all").strip()
                
                try:
                    new_proxy_port_int = int(new_proxy_port)
                    if not (1024 <= new_proxy_port_int <= 65535):
                        raise ValueError()
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "代理出站端口范围必须是 1024 至 65535"}, HTTPStatus.BAD_REQUEST)
                    return

                if new_channel_count is None:
                    new_channel_count_int = 1
                else:
                    try:
                        new_channel_count_int = int(new_channel_count)
                    except (TypeError, ValueError):
                        new_channel_count_int = 0
                    if not (1 <= new_channel_count_int <= MAX_PROXY_CHANNELS):
                        self.send_json(
                            {"ok": False, "error": f"代理状态条数范围必须是 1 至 {MAX_PROXY_CHANNELS}"},
                            HTTPStatus.BAD_REQUEST,
                        )
                        return
                if new_proxy_port_int + new_channel_count_int - 1 > 65535:
                    self.send_json({"ok": False, "error": "基础端口加上代理状态条数后超出 65535"}, HTTPStatus.BAD_REQUEST)
                    return
                
                if routing_mode not in ("auto", "fixed_ip", "fixed_region", "favorites"):
                    self.send_json({"ok": False, "error": "无效的路由配置模式"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_region" and not force_country:
                    self.send_json({"ok": False, "error": "启用固定地区前，请先选择一个要锁定的国家"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_ip_type not in ("all", "residential", "hosting"):
                    self.send_json({"ok": False, "error": "无效的IP出站类型过滤"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                expected_proxy_port = ui_cfg.get("proxy_port", 7928)
                expected_channel_count = normalize_channel_count(ui_cfg.get("proxy_channel_count"))
                fixed_node_id = current_fixed_node_id(ui_cfg) if routing_mode == "fixed_ip" else ""
                
                if ports_conflict(ui_cfg.get("port", 8787), new_proxy_port_int):
                    self.send_json({"ok": False, "error": "代理出站端口不能与网页管理端口相同"}, HTTPStatus.BAD_REQUEST)
                    return
                web_port = parse_int(ui_cfg.get("port", 8787))
                if web_port and new_proxy_port_int <= web_port <= new_proxy_port_int + new_channel_count_int - 1:
                    self.send_json(
                        {"ok": False, "error": f"网页管理端口 {web_port} 落在代理端口区间内，请调整基础端口或条数"},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
                if routing_mode == "fixed_ip" and not fixed_node_id:
                    self.send_json({"ok": False, "error": "启用固定 IP 前，请先连接一个要锁定的节点"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg["proxy_port"] = new_proxy_port_int
                ui_cfg["proxy_channel_count"] = new_channel_count_int
                ui_cfg["disabled_channel_indexes"] = normalize_channel_index_list(
                    ui_cfg.get("disabled_channel_indexes"), new_channel_count_int
                )
                ui_cfg["routing_mode"] = routing_mode
                ui_cfg["force_country"] = force_country
                ui_cfg["routing_ip_type"] = routing_ip_type
                if routing_mode == "favorites":
                    ui_cfg["fav_fail_fallback"] = False
                if routing_mode == "fixed_ip":
                    ui_cfg["fixed_node_id"] = fixed_node_id
                
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "路由设置已更新")
                enforce_channels_allowed_by_routing(ui_cfg, "路由设置已更新")
                
                port_changed = new_proxy_port_int != expected_proxy_port
                count_changed = new_channel_count_int != expected_channel_count
                if port_changed:
                    self.send_json({"ok": True, "restart_needed": True, "message": "配置更新成功，代理出站端口变更，将在 2 秒内重启..."})

                    schedule_service_restart()
                elif count_changed:
                    try:
                        detail = apply_proxy_channel_count(new_channel_count_int)
                        message = f"配置更新成功：{detail['message']}，网页服务未中断。"
                    except Exception as exc:
                        message = f"配置已保存，但新通道启动失败：{exc}"
                        log_to_json("WARNING", "Proxy", message)
                    self.send_json({"ok": True, "restart_needed": False, "message": message})
                else:
                    message = policy_message or "配置更新成功，已即时生效！"
                    self.send_json({"ok": True, "restart_needed": False, "message": message})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/update_routing":
            try:
                payload = self.read_json_body()
                routing_mode = str(payload.get("routing_mode") or "auto").strip()
                force_country = normalize_routing_country(payload.get("force_country"), read_nodes())
                routing_ip_type = str(payload.get("routing_ip_type") or "all").strip()
                fav_fail_fallback = False
                
                if routing_mode not in ("auto", "fixed_ip", "fixed_region", "favorites"):
                    self.send_json({"ok": False, "error": "无效的路由配置模式"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_region" and not force_country:
                    self.send_json({"ok": False, "error": "启用固定地区前，请先选择一个要锁定的国家"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_ip_type not in ("all", "residential", "hosting"):
                    self.send_json({"ok": False, "error": "无效的IP出站类型过滤"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                fixed_node_id = current_fixed_node_id(ui_cfg) if routing_mode == "fixed_ip" else ""
                if routing_mode == "fixed_ip" and not fixed_node_id:
                    self.send_json({"ok": False, "error": "启用固定 IP 前，请先连接一个要锁定的节点"}, HTTPStatus.BAD_REQUEST)
                    return

                ui_cfg["routing_mode"] = routing_mode
                ui_cfg["force_country"] = force_country
                ui_cfg["routing_ip_type"] = routing_ip_type
                ui_cfg["fav_fail_fallback"] = fav_fail_fallback
                if routing_mode == "fixed_ip":
                    ui_cfg["fixed_node_id"] = fixed_node_id
                ui_cfg.pop("enable_force_country", None)
                
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "出站路由配置已更新")
                enforce_channels_allowed_by_routing(ui_cfg, "出站路由配置已更新")
                
                self.send_json({"ok": True, "message": policy_message or "出站路由配置更新成功，已即时生效！"})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/toggle_favorite":
            try:
                payload = self.read_json_body()
                node_id = str(payload.get("id") or "").strip()
                if not node_id:
                    self.send_json({"ok": False, "error": "节点 ID 不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                fav_ids = ui_cfg.get("favorite_node_ids", [])
                if not isinstance(fav_ids, list):
                    fav_ids = []
                
                if node_id in fav_ids:
                    fav_ids.remove(node_id)
                else:
                    fav_ids.append(node_id)
                
                ui_cfg["favorite_node_ids"] = fav_ids
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                policy_message = None
                if ui_cfg.get("routing_mode") == "favorites":
                    policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "收藏列表已更新")
                
                self.send_json({"ok": True, "favorite_node_ids": fav_ids, "message": policy_message or ""})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/blacklist_toggle":
            try:
                payload = self.read_json_body()
                node_id = str(payload.get("id") or "").strip()
                if not node_id:
                    self.send_json({"ok": False, "error": "节点 ID 不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                blacklist = load_blacklist()
                if node_id in blacklist:
                    unblacklist_node(node_id)
                    action = "unblocked"
                else:
                    node_meta = next((n for n in read_nodes() if str(n.get("id")) == node_id), {})
                    mark_blacklisted(node_meta or {"id": node_id}, "手动拉黑", manual=True)
                    action = "blocked"
                self.send_json({
                    "ok": True,
                    "action": action,
                    "entries": blacklist_entries(),
                    "blacklist": load_blacklist(),
                })
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/blacklist_clear":
            try:
                clear_blacklist()
                self.send_json({"ok": True, "entries": []})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/channel_auth_save":
            try:
                payload = self.read_json_body()
                channel_value = payload.get("channel")
                old = get_channel_auth_config(channel_value)
                result = save_channel_auth(
                    channel_value, payload.get("external"),
                    payload.get("username"), payload.get("password"),
                    payload.get("allow_ips")
                )
                # 公网开放状态切换会改变监听绑定地址，需要重启 listener 生效。
                restart_needed = bool(old["external"]) != bool(result["external"])
                if restart_needed:
                    schedule_service_restart()
                self.send_json({"ok": True, "restart_needed": restart_needed, **result})
            except (TypeError, ValueError) as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/check":
            try:
                self.send_json({"ok": True, "message": maintain_valid_nodes(force=True)})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/refresh_nodes":
            try:
                payload = self.read_json_body()
                if "discovery_countries" in payload:
                    discovery_countries = persist_discovery_countries(
                        payload.get("discovery_countries")
                    )
                else:
                    discovery_countries = normalize_discovery_countries(
                        load_ui_config().get("discovery_countries")
                    )
                if maintenance_lock.locked():
                    self.send_json({
                        "ok": True,
                        "message": "节点维护任务正在运行，国家范围已保存并将在下一轮生效",
                        "running": True,
                        "discovery_countries": discovery_countries,
                    })
                else:
                    threading.Thread(target=maintain_valid_nodes, args=(False,), daemon=True).start()
                    self.send_json({
                        "ok": True,
                        "message": "已在后台启动节点更新流程",
                        "running": True,
                        "discovery_countries": discovery_countries,
                    })
            except ValueError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_nodes":
            try:
                payload = self.read_json_body(max_bytes=262144)
                node_ids = payload.get("ids", [])
                if not isinstance(node_ids, list):
                    self.send_json({"ok": False, "error": "节点 ID 列表无效"}, HTTPStatus.BAD_REQUEST)
                    return
                node_ids = [str(node_id or "").strip() for node_id in node_ids]
                node_ids = [node_id for node_id in node_ids if node_id]
                if len(node_ids) > MANUAL_TEST_NODE_LIMIT:
                    self.send_json({"ok": False, "error": f"单次最多测试 {MANUAL_TEST_NODE_LIMIT} 个节点"}, HTTPStatus.BAD_REQUEST)
                    return
                if not maintenance_lock.acquire(blocking=False):
                    self.send_json({"ok": False, "error": "当前已有连接或节点维护任务正在运行，请稍后再试"}, HTTPStatus.CONFLICT)
                    return
                try:
                    tested_nodes = test_multiple_nodes(node_ids)
                    self.send_json({"ok": True, "nodes": tested_nodes})
                finally:
                    maintenance_lock.release()
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/disconnect":
            try:
                cancel_background_refill()
                with lock:
                    ui_cfg = load_ui_config()
                    ui_cfg["connection_enabled"] = False
                    write_json(DATA_DIR / "ui_auth.json", ui_cfg)
                cancel_pending_connection_attempt()
                
                clear_active_connection_state("手动断开连接")
                global last_active_ping_time, last_active_latency
                last_active_ping_time = 0.0
                last_active_latency = 0
                global consecutive_proxy_failures, last_proxy_failure_node_id
                consecutive_proxy_failures = 0
                last_proxy_failure_node_id = ""
                self.send_json({"ok": True})
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/connect":
            previous_node_id = active_openvpn_node_id if active_openvpn_running() else ""
            try:
                payload = self.read_json_body()
                self.send_json({"ok": True, "message": connect_node(str(payload.get("id") or ""))})
            except NodeNotReady as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
            except ConnectionCancelled as exc:
                self.send_json({"ok": False, "cancelled": True, "error": str(exc)}, HTTPStatus.CONFLICT)
            except RuntimeError as exc:
                if str(exc).startswith("当前已有"):
                    self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
                    return
                threading.Thread(
                    target=recover_after_manual_connect_failure,
                    args=(previous_node_id,),
                    daemon=True,
                ).start()
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            except Exception as exc:
                threading.Thread(
                    target=recover_after_manual_connect_failure,
                    args=(previous_node_id,),
                    daemon=True,
                ).start()
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path in ("/api/channel_switch", "/api/channel_disconnect", "/api/channel_connect"):
            try:
                payload = self.read_json_body()
                try:
                    index = int(payload.get("index"))
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "通道序号无效"}, HTTPStatus.BAD_REQUEST)
                    return
                if effective_path == "/api/channel_switch":
                    result = switch_channel_node(index, str(payload.get("id") or ""))
                    self.send_json({"ok": True, "channel": result, "message": "已切换该通道节点，正在重建隧道"})
                else:
                    result = set_channel_disabled(index, effective_path == "/api/channel_disconnect")
                    self.send_json({"ok": True, "channel": result, "message": "已断开该通道" if result["disabled"] else "正在重新连接该通道"})
            except ValueError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/update_channel_profile":
            try:
                payload = self.read_json_body()
                try:
                    index = int(payload.get("index"))
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "通道序号无效"}, HTTPStatus.BAD_REQUEST)
                    return
                result = save_channel_profile(
                    index,
                    payload.get("alias"),
                    payload.get("force_country"),
                    payload.get("routing_ip_type"),
                    payload.get("node_tag"),
                    payload.get("prefer"),
                    payload.get("rotate_interval_minutes"),
                    payload.get("tag_mode"),
                )
                self.send_json({"ok": True, "channel": result, "message": "通道策略已保存，将在下一次选路时生效"})
            except ValueError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_node":
            try:
                payload = self.read_json_body()
                node_id = str(payload.get("id") or "")
                if not node_id.strip():
                    self.send_json({"ok": False, "error": "节点 ID 不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                if not maintenance_lock.acquire(blocking=False):
                    self.send_json({"ok": False, "error": "当前已有连接或节点维护任务正在运行，请稍后再试"}, HTTPStatus.CONFLICT)
                    return
                try:
                    updated_node = test_node_by_id(node_id)
                    self.send_json({"ok": True, "node": updated_node})
                finally:
                    maintenance_lock.release()
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_proxy":
            try:
                self.read_request_body()
                probe_results = probe_all_proxy_channels()
                primary = probe_results[0] if probe_results else {"ok": False, "error": "没有可检测的通道"}
                if primary.get("ok"):
                    set_state(
                        proxy_ok=True,
                        tunnel_ready=active_openvpn_running(),
                        proxy_ready=active_openvpn_running(),
                        proxy_ip=primary.get("ip", "-"),
                        proxy_latency_ms=primary.get("latency_ms", 0),
                        proxy_error=""
                    )
                else:
                    set_state(
                        proxy_ok=False,
                        proxy_ready=False,
                        proxy_ip="-",
                        proxy_latency_ms=0,
                        proxy_error=primary.get("error", "未知错误")
                    )
                self.send_json({
                    "ok": bool(primary.get("ok")),
                    "ip": primary.get("ip", ""),
                    "latency_ms": primary.get("latency_ms", 0),
                    "error": primary.get("error", ""),
                    "channels": probe_results,
                })
            except Exception as exc:
                self.send_json({"ok": False, "error": self._safe_error(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

class TeeFileHandler(RotatingFileHandler):
    def handleError(self, record: LogRecord) -> None:
        # Logging to the redirected stderr here would recurse on disk errors.
        pass


class Tee:
    def __init__(self, file_path: str):
        Path(file_path).parent.mkdir(exist_ok=True, parents=True)
        self.stdout = sys.stdout
        self.file = TeeFileHandler(file_path, maxBytes=8 * 1024 * 1024, backupCount=3, encoding="utf-8")
        self.file.terminator = ""

    def write(self, data: str) -> int:
        self.stdout.write(data)
        self.file.handle(LogRecord("aimilivpn", 20, __file__, 0, "%s", (data,), None))
        return len(data)

    def flush(self) -> None:
        self.stdout.flush()
        self.file.flush()

    def isatty(self) -> bool:
        return self.stdout.isatty()

    def __getattr__(self, attr: str) -> Any:
        return getattr(self.stdout, attr)


def request_service_stop(signum=None, frame=None) -> None:
    service_stopping.set()
    ip_enrichment_wakeup.set()
    notify_node_changes()
    if service_http_server is not None:
        threading.Thread(target=service_http_server.shutdown, daemon=True).start()


def schedule_service_restart() -> None:
    timer = threading.Timer(1, request_service_stop)
    timer.daemon = True
    timer.start()


def main() -> None:
    global service_http_server, UI_HOST, UI_PORT, LOCAL_PROXY_PORT
    vpn_utils.enrichment_stop_event = service_stopping
    signal.signal(signal.SIGTERM, request_service_stop)
    signal.signal(signal.SIGINT, request_service_stop)
    ensure_dirs()
    cfg = load_ui_config()
    restored = load_sessions()
    if restored:
        log_to_json("INFO", "Web", f"已恢复 {restored} 个登录会话")
    proxy_server.get_proxy_credentials()
    register_proxy_auth_provider()
    proxy_bind = channel_bind_host(0)
    proxy_listener, LOCAL_PROXY_PORT = panel_access.bind_available(
        proxy_server.open_proxy_listener, proxy_bind, LOCAL_PROXY_PORT, exclude=(UI_PORT,)
    )
    try:
        server, UI_PORT = panel_access.bind_available(
            lambda host, port: DualStackHTTPServer((host, port), Handler), UI_HOST, UI_PORT, exclude=(LOCAL_PROXY_PORT,)
        )
        tls_enabled = False
        if UI_TLS_CERT and UI_TLS_KEY and Path(UI_TLS_CERT).is_file() and Path(UI_TLS_KEY).is_file():
            try:
                tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls_context.load_cert_chain(certfile=UI_TLS_CERT, keyfile=UI_TLS_KEY)
                server.socket = tls_context.wrap_socket(server.socket, server_side=True)
                tls_enabled = True
            except OSError as exc:
                proxy_listener.close()
                raise ValueError(f"Web 后台 TLS 证书加载失败: {exc}") from exc
        server.tls_enabled = tls_enabled
        if cfg["host"] in ("::", "::1", "") and server.address_family == socket.AF_INET:
            UI_HOST = server.server_address[0]
        if (cfg["host"], cfg["port"], cfg["proxy_port"]) != (UI_HOST, UI_PORT, LOCAL_PROXY_PORT):
            cfg.update(host=UI_HOST, port=UI_PORT, proxy_port=LOCAL_PROXY_PORT)
            write_json(DATA_DIR / "ui_auth.json", cfg)
    except BaseException:
        proxy_listener.close()
        raise
    log_file = DATA_DIR / "vpngate.log"
    tee = Tee(str(log_file))
    sys.stdout = tee
    sys.stderr = tee

    write_json(
        STATE_FILE,
        {
            "api_url": API_URL,
            "mirror_url": MIRROR_HTTPS_URL,
            "scan_phase": "fetching",
            "scan_message": "正在准备首个可用节点",
            "fetch_interval_seconds": FETCH_INTERVAL_SECONDS,
            "check_interval_seconds": CHECK_INTERVAL_SECONDS,
            "local_proxy": f"http://{'[' + LOCAL_PROXY_HOST + ']' if ':' in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
            "active_openvpn_node_id": "",
            "last_fetch_status": "starting",
            "last_fetch_source": "",
            "last_check_message": "服务已启动，正在初始化网络并获取候选 VPN 节点...",
            "is_connecting": False,
            "tunnel_ready": False,
            "proxy_ready": False,
            "proxy_ok": False,
            "pending_node_id": "",
            "active_node_latency": "正在准备",
            "blacklisted_nodes": 0,
        },
    )
    threading.Thread(target=proxy_server.start_proxy_server, args=(proxy_bind, LOCAL_PROXY_PORT, proxy_listener), daemon=True).start()
    channel_count = normalize_channel_count(cfg.get("proxy_channel_count"))
    if UI_PORT and LOCAL_PROXY_PORT <= UI_PORT < LOCAL_PROXY_PORT + channel_count:
        channel_count = max(1, UI_PORT - LOCAL_PROXY_PORT)
        print(f"[代理通道] 网页端口 {UI_PORT} 与代理端口区间冲突，本次只启用 {channel_count} 条", flush=True)
    start_proxy_channels(channel_count)
    preference = reset_cached_probe_results()
    threading.Thread(target=first_connection_loop, name="first-connection", daemon=True).start()
    threading.Thread(target=collector_loop, args=(preference,), daemon=True).start()
    threading.Thread(target=ip_enrichment_loop, daemon=True).start()
    threading.Thread(target=background_proxy_checker, daemon=True).start()
    threading.Thread(target=active_node_pinger, daemon=True).start()
    
    ui_scheme = "https" if getattr(server, "tls_enabled", False) else "http"
    print(f"UI: {ui_scheme}://{UI_HOST}:{UI_PORT}/", flush=True)
    print(f"Proxy: http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}", flush=True)
    try:
        with server:
            service_http_server = server
            if not service_stopping.is_set():
                server.serve_forever()
    finally:
        service_http_server = None
        service_stopping.set()
        verified_node_wakeup.set()
        cancel_pending_connection_attempt()
        shutdown_proxy_channels()
        stop_active_openvpn()
        with lock:
            processes = tuple(openvpn_processes)
        for process in processes:
            stop_process(process)
        tee.flush()

if __name__ == "__main__":
    main()
