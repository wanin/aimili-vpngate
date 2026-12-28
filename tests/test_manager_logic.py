from __future__ import annotations

import base64
import hashlib
import http.client
import inspect
import socket
import time
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import urllib.error
import unittest
from pathlib import Path
from unittest import mock

import proxy_server
import panel_access
import release_utils
from scripts import build_release_archives
from scripts import build_vpngate_mirror as mirror
import snapshot_utils

_import_data_dir = tempfile.TemporaryDirectory()
_original_data_dir = os.environ.get("VPNGATE_DATA_DIR")
os.environ["VPNGATE_DATA_DIR"] = _import_data_dir.name
try:
    import vpngate_manager as manager
finally:
    if _original_data_dir is None:
        os.environ.pop("VPNGATE_DATA_DIR", None)
    else:
        os.environ["VPNGATE_DATA_DIR"] = _original_data_dir


class FakeProcess:
    def __init__(self) -> None:
        self.running = True
        self.terminated = False

    def poll(self):
        return None if self.running else 0

    def terminate(self) -> None:
        self.terminated = True
        self.running = False

    def wait(self, timeout=None):
        self.running = False
        return 0

    def kill(self) -> None:
        self.running = False


def valid_snapshot_rows(rows: list[tuple[str, str, str]]) -> str:
    csv_rows = [
        "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64"
    ]
    for index, (ip, country_long, country_short) in enumerate(rows):
        config_text = (
            "client\n"
            "dev tun\n"
            "proto udp\n"
            f"remote {ip} 1194 udp\n"
            "resolv-retry infinite\n"
            "nobind\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n"
            "<cert>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</cert>\n"
            "<key>\n-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n</key>\n"
        )
        config = base64.b64encode(config_text.encode("utf-8")).decode("ascii")
        csv_rows.append(
            f"vpn{index}.example,{ip},100,20,1000,{country_long},{country_short},1,{config}"
        )
    return "\n".join(csv_rows) + "\n"


def valid_snapshot(ip: str = "198.51.100.10") -> str:
    return valid_snapshot_rows([(ip, "Japan", "JP")])


class ManagerLogicTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.path_patches = [
            mock.patch.object(manager, "DATA_DIR", root),
            mock.patch.object(manager, "CONFIG_DIR", root / "configs"),
            mock.patch.object(manager, "NODES_FILE", root / "nodes.json"),
            mock.patch.object(manager, "STATE_FILE", root / "state.json"),
            mock.patch.object(manager, "AUTH_FILE", root / "auth.txt"),
            mock.patch.object(manager, "BLACKLIST_FILE", root / "blacklist.json"),
            mock.patch.object(manager, "API_CACHE_FILE", root / "api_snapshot.csv"),
            mock.patch.object(manager, "API_CACHE_META_FILE", root / "api_snapshot.meta.json"),
            mock.patch.object(manager, "BUNDLED_SNAPSHOT_FILE", root / "bundled_snapshot.csv"),
            mock.patch.object(manager.vpn_utils, "DATA_DIR", root),
            mock.patch.object(manager.vpn_utils, "IP_CACHE_FILE", root / "ip_cache.json"),
            mock.patch.dict(os.environ, {"VPNGATE_IP_BATCH_URL": "https://batch.example.test"}),
            mock.patch.object(manager.vpn_utils, "provider_cooldowns", {}),
            mock.patch.object(manager.vpn_utils, "asn_categories", {}),
            mock.patch.object(manager, "API_HTTP_URL", ""),
            mock.patch.object(manager, "MIRROR_HTTP_URL", ""),
            # 累积池默认开启，单测里关掉，避免取源用例依赖外网并按 IP 并集改变候选顺序。
            mock.patch.object(manager, "POOL_ENABLED", False),
            mock.patch.object(manager.vpn_utils, "diagnose_api_failure", return_value=(0, "offline fixture")),
        ]
        for patcher in self.path_patches:
            patcher.start()
        manager.ensure_dirs()
        manager.active_openvpn_process = None
        manager.pending_openvpn_process = None
        manager.active_openvpn_node_id = ""
        manager.active_connection_cancel_event = None
        manager.is_connecting = False
        manager.connecting_node_id = ""
        manager.verified_node_wakeup.clear()
        manager.consecutive_proxy_failures = 0
        manager.last_proxy_failure_node_id = ""
        manager.background_refill_thread = None
        manager.background_refill_cancel_event.clear()
        manager.active_sessions.clear()
        manager.login_attempts.clear()
        manager.login_global_failures.clear()

    def tearDown(self) -> None:
        if manager.connection_attempt_lock.locked():
            manager.connection_attempt_lock.release()
        for channel in list(manager.proxy_channels.values()):
            channel.stop_event.set()
        manager.proxy_channels.clear()
        with manager.test_indexes_lock:
            for index in range(1, manager.MAX_PROXY_CHANNELS):
                manager.active_test_indexes.discard(index)
        manager.background_refill_cancel_event.set()
        manager.background_refill_thread = None
        for patcher in reversed(self.path_patches):
            patcher.stop()
        self.temp_dir.cleanup()

    def write_nodes(self, count: int) -> list[dict]:
        nodes = []
        for index in range(count):
            node_id = f"node-{index}"
            nodes.append(
                {
                    "id": node_id,
                    "ip": f"192.0.2.{index + 1}",
                    "remote_host": f"192.0.2.{index + 1}",
                    "remote_port": 1194,
                    "ping": index + 1,
                    "score": 1000 - index,
                    "config_text": "client\nremote 192.0.2.1 1194 udp\n",
                    "config_file": str(manager.CONFIG_DIR / f"{node_id}.ovpn"),
                    "probe_status": "not_checked",
                    "probed_at": 0,
                    "active": False,
                }
            )
        manager.write_json(manager.NODES_FILE, nodes)
        return nodes

    def test_node_probe_covers_the_whole_pool(self) -> None:
        nodes = self.write_nodes(12)
        calls = []

        def fake_openvpn(config_file, **kwargs):
            calls.append(config_file)
            return True, "ready", None

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager.vpn_utils, "enrich_ip_info"),
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=fake_openvpn),
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
        ):
            results = manager.test_multiple_nodes(
                [node["id"] for node in nodes],
            )

        self.assertEqual(12, len(calls))
        self.assertEqual(12, len(results))
        stored = manager.read_nodes()
        self.assertEqual(12, sum(node.get("probe_status") == "available" for node in stored))
        self.assertEqual(0, sum(node.get("probe_status") == "not_checked" for node in stored))

    def test_ip_classification_separates_proxy_use_from_network_type(self) -> None:
        residential, residential_reason = manager.vpn_utils.classify_ip_type(
            {
                "isp": "Sony Network Communications Inc.",
                "org": "Sony Network Communications Inc.",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        )
        softether, softether_reason = manager.vpn_utils.classify_ip_type(
            {
                "isp": "SoftEther",
                "org": "SoftEther Corporation",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        )
        hosting, hosting_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": True, "hosting": True, "mobile": False}
        )
        mobile, mobile_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": False, "hosting": False, "mobile": True}
        )
        unknown, unknown_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": True, "hosting": False, "mobile": False}
        )

        self.assertEqual(("unknown", "network_type_unconfirmed"), (residential, residential_reason))
        self.assertEqual(("hosting", "proxy_provider_datacenter"), (softether, softether_reason))
        self.assertEqual(("hosting", "hosting_flag"), (hosting, hosting_reason))
        self.assertEqual(("mobile", "mobile_flag"), (mobile, mobile_reason))
        self.assertEqual(("unknown", "missing_provider_data"), (unknown, unknown_reason))
        self.assertEqual("low", manager.vpn_utils.classification_confidence(unknown_reason))

    def test_ip_enrichment_reclassifies_legacy_cache_and_keeps_proxy_quality(self) -> None:
        ip = "118.240.250.95"
        manager.vpn_utils.IP_CACHE_FILE.write_text(
            json.dumps(
                {
                    ip: {
                        "ip_type": "hosting",
                        "quality": "proxy",
                        "cached_at": 9999999999,
                        "classification_version": 1,
                    }
                }
            ),
            encoding="utf-8",
        )
        api_result = [
            {
                "status": "success",
                "query": ip,
                "country": "Japan",
                "regionName": "Tokyo",
                "city": "Tokyo",
                "isp": "Sony Network Communications Inc.",
                "org": "Sony Network Communications Inc.",
                "as": "AS2527 Sony Network Communications Inc.",
                "asname": "Sony Network Communications Inc.",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        ]
        response = mock.MagicMock()
        response.read.return_value = json.dumps(api_result).encode("utf-8")
        response.__enter__.return_value = response
        node = {"id": "sony", "ip": ip}

        with (mock.patch.object(manager.vpn_utils.urllib.request, "urlopen", return_value=response) as urlopen_mock,
              mock.patch.object(manager.vpn_utils, "query_public_ip", return_value={}),
              mock.patch.object(manager.vpn_utils, "asn_category", return_value="isp")):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("residential", node["ip_type"])
        self.assertEqual("proxy", node["quality"])
        self.assertTrue(node["is_proxy"])
        self.assertFalse(node["is_hosting"])
        urlopen_mock.assert_called_once()
        cache = json.loads(manager.vpn_utils.IP_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual(manager.vpn_utils.IP_CLASSIFICATION_VERSION, cache[ip]["classification_version"])

    def test_ambiguous_datacenter_uses_secondary_source_and_geo_country(self) -> None:
        ip = "219.100.37.98"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Chiyoda",
            "isp": "SoftEther",
            "org": "SoftEther Corporation",
            "as": "AS36599 SoftEther",
            "asname": "SOFTETHER",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        secondary = mock.MagicMock()
        secondary.read.return_value = json.dumps({"ip": ip, "risk": {"is_datacenter": True, "is_vpn": True}}).encode("utf-8")
        secondary.__enter__.return_value = secondary
        node = {"id": "softether", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, secondary],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("hosting", node["ip_type"])
        self.assertEqual("high", node["ip_type_confidence"])
        self.assertEqual("datacenter", node["quality"])
        self.assertTrue(node["is_hosting"])
        self.assertEqual(["自定义批量接口", "ipquery.io"], node["ip_type_sources"])
        self.assertEqual("JP", node["geo_country_short"])

    def test_unverified_datacenter_conflict_becomes_unknown(self) -> None:
        ip = "9.9.9.9"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Tokyo",
            "isp": "Example VPS",
            "org": "Example VPS Hosting",
            "as": "AS64500 Example",
            "asname": "EXAMPLE",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        node = {"id": "ambiguous", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, TimeoutError("primary unavailable"), TimeoutError("secondary unavailable"), TimeoutError("ASN unavailable")],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("unknown", node["ip_type"])
        self.assertEqual("low", node["ip_type_confidence"])
        strict = manager.apply_routing_filters([node], {"routing_mode": "auto", "routing_ip_type": "residential"})
        self.assertEqual([], strict)

    def test_missing_provider_data_uses_secondary_source_or_stays_unknown(self) -> None:
        ip = "8.8.4.4"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Tokyo",
            "isp": "",
            "org": "",
            "as": "",
            "asname": "",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        node = {"id": "missing-provider", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, TimeoutError("primary unavailable"), TimeoutError("secondary unavailable"), TimeoutError("ASN unavailable")],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("unknown", node["ip_type"])
        self.assertEqual("provider_data_unverified", node["ip_type_reason"])
        self.assertEqual("low", node["ip_type_confidence"])
        strict = manager.apply_routing_filters(
            [node],
            {"routing_mode": "auto", "routing_ip_type": "residential"},
        )
        self.assertEqual([], strict)

    def test_ipquery_live_schema_deduplication_and_cache(self) -> None:
        ipv6 = "2606:4700:4700::1111"
        payload = {"ip": ipv6, "isp": {"org": "Cloudflare", "asn": "AS13335"},
                   "location": {"country_code": "US"}, "risk": {"is_datacenter": True}}
        nodes = [{"ip": ipv6}, {"ip": "2606:4700:4700:0:0:0:0:1111"}, {"ip": "192.168.1.1"}]
        with mock.patch.dict(os.environ, {"VPNGATE_IP_BATCH_URL": ""}), mock.patch.object(
            manager.vpn_utils, "provider_json", return_value=payload
        ) as provider:
            manager.vpn_utils.enrich_ip_info(nodes)
            manager.vpn_utils.enrich_ip_info(nodes)
        provider.assert_called_once()
        self.assertEqual(f"https://api.ipquery.io/{ipv6}?format=json", provider.call_args.args[0].full_url)
        self.assertEqual(["hosting", "hosting", None], [n.get("ip_type") for n in nodes])
        self.assertEqual("AS13335", nodes[1]["asn"])
        self.assertEqual(["ipquery.io"], nodes[1]["ip_type_sources"])

    def test_anonymous_flat_ipapi_and_public_asn_category(self) -> None:
        ip = "82.66.115.249"
        responses = [{"ip": "8.8.8.8", "isp": {"org": "Wrong address"}},
                     {"ip": ip, "company": "Free SAS", "asn": "AS12322 Free SAS", "country": "France"},
                     {"asn": 12322, "metadata": {"category": "isp"}}]
        with mock.patch.dict(os.environ, {"VPNGATE_IP_BATCH_URL": ""}), mock.patch.object(
            manager.vpn_utils, "provider_json", side_effect=responses
        ) as provider:
            node = {"ip": ip}
            manager.vpn_utils.enrich_ip_info([node])
        self.assertIn("/12322/aggregated.json", provider.call_args.args[0].full_url)
        self.assertEqual(("Free SAS", "法国", "residential", "medium"),
                         (node["owner"], node["location"], node["ip_type"], node["ip_type_confidence"]))
        self.assertEqual(["ipapi.is", "ipverse/as-ip-blocks"], node["ip_type_sources"])

    def test_anonymous_api_respects_rate_limit_and_keeps_unknown(self) -> None:
        utils = manager.vpn_utils
        url = "https://api.ipapi.is/?q=8.8.8.8"
        error = utils.urllib.error.HTTPError(url, 429, "limited", {"Retry-After": "600"}, None)
        with mock.patch.object(utils.urllib.request, "urlopen", side_effect=error) as request:
            for _ in range(2):
                self.assertIsNone(utils.provider_json(utils.urllib.request.Request(url)))
        request.assert_called_once()
        report = utils.parse_ip_report("8.8.8.8", {"ip": "8.8.8.8", "company": "Example"}, "ipapi.is")
        self.assertEqual("unknown", report["ip_type"])
        self.assertEqual({}, utils.parse_ip_report("8.8.8.8", {"ip": "1.1.1.1", "company": "Other"}, "ipapi.is"))

    def test_exit_metadata_is_bound_to_the_measured_ip(self) -> None:
        manager.set_state(proxy_ok=True, proxy_ip="8.8.8.8")
        def change_exit_while_looking_up(nodes):
            self.assertEqual("8.8.8.8", nodes[0]["ip"])
            nodes[0].update(owner="Google", ip_type="hosting")
            manager.set_state(proxy_ok=True, proxy_ip="1.1.1.1")
        with mock.patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=change_exit_while_looking_up):
            manager.enrich_stored_nodes()
        self.assertNotIn("exit_ip_info", manager.get_state())
        with mock.patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=lambda rows: rows[0].update(owner="Cloudflare")):
            manager.enrich_stored_nodes()
        self.assertEqual("Cloudflare", manager.get_state()["exit_ip_info"]["owner"])
        manager.set_state(proxy_ok=False)
        self.assertNotIn("exit_ip_info", manager.get_state())

    def test_strict_residential_filter_requires_medium_or_high_confidence(self) -> None:
        nodes = [
            {"id": "low", "ip_type": "residential", "ip_type_confidence": "low"},
            {"id": "medium", "ip_type": "residential", "ip_type_confidence": "medium"},
            {"id": "mobile", "ip_type": "mobile", "ip_type_confidence": "high"},
            {"id": "hosting", "ip_type": "hosting", "ip_type_confidence": "high"},
        ]

        strict = manager.apply_routing_filters(
            nodes,
            {"routing_mode": "auto", "routing_ip_type": "residential"},
        )

        self.assertEqual(["medium", "mobile"], [node["id"] for node in strict])

    def test_background_ip_enrichment_merges_metadata_without_replacing_status(self) -> None:
        nodes = self.write_nodes(2)
        nodes[0]["probe_status"] = "available"
        manager.write_json(manager.NODES_FILE, nodes)

        def fake_enrich(items):
            for item in items:
                item["ip_type"] = "residential"
                item["quality"] = "proxy"
                item["owner"] = "Consumer ISP"
                item["is_proxy"] = True

        with mock.patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=fake_enrich):
            changed = manager.enrich_stored_nodes()

        stored = manager.read_nodes()
        self.assertGreater(changed, 0)
        self.assertEqual("available", next(node for node in stored if node["id"] == "node-0")["probe_status"])
        self.assertTrue(all(node["ip_type"] == "residential" for node in stored))

    def test_source_deadline_still_tries_official_http(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl=True, deadline_seconds=None):
            if url == manager.API_HTTPS_URL:
                raise manager.SourceDeadlineExceeded("slow official source")
            if url == manager.API_HTTP_URL:
                return csv_text
            raise AssertionError(f"unexpected source: {url}")

        with (
            mock.patch.object(manager, "API_HTTP_URL", "http://official.example.test/"),
            mock.patch.object(manager, "MIRROR_HTTPS_URL", ""),
            mock.patch.object(manager, "fetch_api_text_with_deadline", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [manager.API_HTTPS_URL, "http://official.example.test/"],
            [call.args[0] for call in fetch_mock.call_args_list],
        )

    def test_pool_source_keeps_only_live_verified_unblocked_nodes(self) -> None:
        def ovpn_config(ip: str) -> str:
            return (
                "client\n"
                "dev tun\n"
                "proto udp\n"
                f"remote {ip} 1194 udp\n"
                "resolv-retry infinite\n"
                "nobind\n"
                "<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n"
                "<cert>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</cert>\n"
                "<key>\n-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n</key>\n"
            )

        def pool_entry(ip: str, present: bool, status: str, path: str) -> dict:
            return {
                "hostname": f"vpn{ip.replace('.', '-')}.example",
                "ip": ip,
                "country_name": "Japan",
                "country_code": "JP",
                "score": 100,
                "ping_ms": 20,
                "speed_bps": 1000,
                "num_vpn_sessions": 1,
                "present_in_latest_source": present,
                "vpn_probe": {"status": status},
                "config": {"path": f"pool/{path}"},
            }

        servers_doc = {
            "servers": [
                pool_entry("198.51.100.41", True, "verified", "a/cfg.json"),
                pool_entry("198.51.100.42", False, "verified", "b/cfg.json"),
                pool_entry("198.51.100.43", True, "offline", "c/cfg.json"),
                pool_entry("198.51.100.44", True, "verified", "d/cfg.json"),
            ]
        }
        blocked_id = manager.safe_name("JP_198.51.100.44_1194_udp")
        blacklist = {blocked_id: {"until": 0, "reason": "fixture"}}

        configs = {
            f"{manager.POOL_BASE_URL}/a/cfg.json": "198.51.100.41",
            f"{manager.POOL_BASE_URL}/d/cfg.json": "198.51.100.44",
        }

        def fake_fetch(url, verify_ssl=True, deadline_seconds=None):
            if url == f"{manager.POOL_BASE_URL}/servers.json":
                return json.dumps(servers_doc)
            ip = configs.get(url)
            if ip:
                payload = base64.b64encode(ovpn_config(ip).encode("utf-8")).decode("ascii")
                return json.dumps({"openvpn_config_base64": payload})
            raise AssertionError(f"unexpected pool url: {url}")

        with (
            mock.patch.object(manager, "POOL_ENABLED", True),
            mock.patch.object(manager, "POOL_FALLBACK_BASE_URLS", []),
            mock.patch.object(manager, "fetch_api_text_with_deadline", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes, total = manager.fetch_pool_candidates(blacklist)

        self.assertEqual(1, total)
        self.assertEqual(["198.51.100.41"], [node["ip"] for node in nodes])
        self.assertIn("remote 198.51.100.41 1194 udp", nodes[0]["config_text"])
        self.assertEqual(
            [
                f"{manager.POOL_BASE_URL}/servers.json",
                f"{manager.POOL_BASE_URL}/a/cfg.json",
                f"{manager.POOL_BASE_URL}/d/cfg.json",
            ],
            [call.args[0] for call in fetch_mock.call_args_list],
        )

    def test_pool_source_falls_back_to_next_mirror(self) -> None:
        fallback = "https://fb.example.test/pool"
        config_text = (
            "client\n"
            "dev tun\n"
            "proto udp\n"
            "remote 198.51.100.51 1194 udp\n"
            "resolv-retry infinite\n"
            "nobind\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n"
            "<cert>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</cert>\n"
            "<key>\n-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n</key>\n"
        )
        servers_doc = {
            "servers": [
                {
                    "hostname": "vpn51.example",
                    "ip": "198.51.100.51",
                    "country_name": "Japan",
                    "country_code": "JP",
                    "present_in_latest_source": True,
                    "vpn_probe": {"status": "verified"},
                    "config": {"path": "pool/a/cfg.json"},
                }
            ]
        }

        def fake_fetch(url, verify_ssl=True, deadline_seconds=None):
            if url.startswith(f"{manager.POOL_BASE_URL}/"):
                raise TimeoutError("primary mirror throttled")
            if url == f"{fallback}/servers.json":
                return json.dumps(servers_doc)
            if url == f"{fallback}/a/cfg.json":
                payload = base64.b64encode(config_text.encode("utf-8")).decode("ascii")
                return json.dumps({"openvpn_config_base64": payload})
            raise AssertionError(f"unexpected pool url: {url}")

        with (
            mock.patch.object(manager, "POOL_ENABLED", True),
            mock.patch.object(manager, "POOL_FALLBACK_BASE_URLS", [fallback]),
            mock.patch.object(manager, "fetch_api_text_with_deadline", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes, total = manager.fetch_pool_candidates({})

        self.assertEqual(1, total)
        self.assertEqual("198.51.100.51", nodes[0]["ip"])
        self.assertEqual(
            [
                f"{manager.POOL_BASE_URL}/servers.json",
                f"{fallback}/servers.json",
                f"{fallback}/a/cfg.json",
            ],
            [call.args[0] for call in fetch_mock.call_args_list],
        )

    def test_probe_failure_preserves_existing_ip_metadata(self) -> None:
        nodes = self.write_nodes(1)
        nodes[0].update(
            {
                "owner": "Existing ISP",
                "location": "日本 东京",
                "ip_type": "residential",
                "ip_type_confidence": "medium",
            }
        )
        manager.write_json(manager.NODES_FILE, nodes)

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=0),
            mock.patch.object(manager, "run_openvpn_until_ready", return_value=(False, "offline", None)),
        ):
            manager.test_multiple_nodes([nodes[0]["id"]])

        stored = manager.read_nodes()[0]
        self.assertEqual("unavailable", stored["probe_status"])
        self.assertEqual("Existing ISP", stored["owner"])
        self.assertEqual("日本 东京", stored["location"])
        self.assertEqual("residential", stored["ip_type"])
        self.assertEqual("medium", stored["ip_type_confidence"])

    def test_country_matching_accepts_iso_and_legacy_name(self) -> None:
        node = {"country": "日本", "country_short": "JP"}
        self.assertTrue(manager.country_matches(node["country"], "JP", node["country_short"]))
        self.assertTrue(manager.country_matches(node["country"], "日本", node["country_short"]))
        self.assertFalse(manager.country_matches(node["country"], "KR", node["country_short"]))
        self.assertEqual("JP", manager.normalize_routing_country("日本", [node]))

    def test_web_and_proxy_ports_must_be_distinct(self) -> None:
        self.assertTrue(manager.ports_conflict(8787, "8787"))
        self.assertFalse(manager.ports_conflict(8787, 7928))

    def test_ui_connection_requires_tunnel_and_proxy_readiness(self) -> None:
        manager.active_openvpn_node_id = "node-1"
        manager.active_openvpn_process = FakeProcess()
        base_state = {"is_connecting": False, "tunnel_ready": True, "proxy_ready": False, "proxy_ok": False}
        self.assertFalse(manager.connection_ready_for_ui(base_state))
        ready_state = {**base_state, "proxy_ready": True, "proxy_ok": True}
        self.assertTrue(manager.connection_ready_for_ui(ready_state))

    def test_manual_disconnect_state_clears_all_readiness_flags(self) -> None:
        nodes = self.write_nodes(1)
        nodes[0]["active"] = True
        manager.write_json(manager.NODES_FILE, nodes)
        manager.set_state(
            is_connecting=True,
            tunnel_ready=True,
            proxy_ready=True,
            proxy_ok=True,
            proxy_ip="198.51.100.20",
        )

        with mock.patch.object(manager, "stop_active_openvpn") as stop_mock:
            manager.clear_active_connection_state("手动断开连接")

        stop_mock.assert_called_once_with()
        state = manager.get_state()
        self.assertFalse(state["is_connecting"])
        self.assertFalse(state["tunnel_ready"])
        self.assertFalse(state["proxy_ready"])
        self.assertFalse(state["proxy_ok"])
        self.assertEqual("-", state["proxy_ip"])
        self.assertFalse(any(node.get("active") for node in manager.read_nodes()))

    def test_ui_auth_json_is_written_private(self) -> None:
        auth_file = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(auth_file, {"username": "test", "password": "secret"})
        if os.name != "nt":
            self.assertEqual(0o600, stat.S_IMODE(auth_file.stat().st_mode))

    def test_source_deadline_limits_total_fetch_time(self) -> None:
        def slow_fetch(url, verify_ssl=True):
            threading.Event().wait(0.1)
            return valid_snapshot()

        with mock.patch.object(manager, "fetch_api_text", side_effect=slow_fetch):
            started = manager.time.monotonic()
            with self.assertRaises(manager.SourceDeadlineExceeded):
                manager.fetch_api_text_with_deadline(
                    manager.API_HTTPS_URL,
                    deadline_seconds=0.01,
                )

        self.assertLess(manager.time.monotonic() - started, 0.08)

    def test_node_probe_stops_after_systemic_openvpn_failure(self) -> None:
        nodes = self.write_nodes(12)

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "[ERR_OVPN_TUN_NOT_AVAILABLE] missing TUN", None),
            ) as openvpn_mock,
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
            mock.patch.object(manager, "log_to_json"),
        ):
            results = manager.test_multiple_nodes(
                [node["id"] for node in nodes],
            )

        self.assertEqual(5, openvpn_mock.call_count)
        self.assertEqual(5, len(results))
        stored = manager.read_nodes()
        self.assertEqual(5, sum(node.get("probe_status") == "unavailable" for node in stored))
        self.assertEqual(7, sum(node.get("probe_status") == "not_checked" for node in stored))

    def test_maintenance_does_not_start_second_batch_after_systemic_failure(self) -> None:
        candidates = self.write_nodes(12)

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=candidates),
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "[ERR_OVPN_CMD_NOT_FOUND] openvpn missing", None),
            ) as openvpn_mock,
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
            mock.patch.object(manager, "log_to_json"),
        ):
            result = manager.maintain_valid_nodes()

        self.assertEqual(5, openvpn_mock.call_count)
        self.assertIn("已检测 5/12", result)
        self.assertIn("检测已暂停", result)

    def test_cancel_pending_connection_stops_handshake_process(self) -> None:
        process = FakeProcess()
        event = threading.Event()
        manager.pending_openvpn_process = process
        manager.active_connection_cancel_event = event
        manager.is_connecting = True
        previous_epoch = manager.connection_epoch

        manager.cancel_pending_connection_attempt()

        self.assertTrue(event.is_set())
        self.assertTrue(process.terminated)
        self.assertIsNone(manager.pending_openvpn_process)
        self.assertFalse(manager.is_connecting)
        self.assertEqual(previous_epoch + 1, manager.connection_epoch)

    def test_proxy_failures_reset_when_node_changes(self) -> None:
        self.assertEqual(1, manager.record_proxy_failure("node-a"))
        self.assertEqual(2, manager.record_proxy_failure("node-a"))
        self.assertEqual(1, manager.record_proxy_failure("node-b"))
        manager.reset_proxy_failure_counter("node-b")
        self.assertEqual(1, manager.record_proxy_failure("node-b"))

    def test_failed_switch_preflight_keeps_current_connection(self) -> None:
        nodes = self.write_nodes(2)
        nodes[0]["active"] = True
        nodes[1]["probe_status"] = "available"
        manager.write_json(manager.NODES_FILE, nodes)
        current_process = FakeProcess()
        manager.active_openvpn_process = current_process
        manager.active_openvpn_node_id = nodes[0]["id"]

        with (
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "preflight failed", None),
            ),
            mock.patch.object(manager, "log_to_json"),
        ):
            with self.assertRaisesRegex(RuntimeError, "已保留当前连接"):
                manager.connect_node(nodes[1]["id"])

        self.assertIs(manager.active_openvpn_process, current_process)
        self.assertEqual(nodes[0]["id"], manager.active_openvpn_node_id)
        self.assertTrue(current_process.running)
        stored = {node["id"]: node for node in manager.read_nodes()}
        self.assertEqual("unavailable", stored[nodes[1]["id"]]["probe_status"])

    def test_proxy_failure_does_not_report_connection_success(self) -> None:
        nodes = self.write_nodes(1)
        nodes[0]["probe_status"] = "available"
        manager.write_json(manager.NODES_FILE, nodes)
        process = FakeProcess()

        with (
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(True, "ready", process),
            ),
            mock.patch.object(manager, "setup_policy_routing", return_value=False),
            mock.patch.object(manager, "cleanup_policy_routing"),
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager, "check_proxy_health", return_value={"ok": False, "error": "no route"}),
            mock.patch.object(manager, "log_to_json"),
        ):
            with self.assertRaisesRegex(RuntimeError, "代理出口不可用"):
                manager.connect_node(nodes[0]["id"])

        self.assertFalse(process.running)
        self.assertIsNone(manager.active_openvpn_process)
        self.assertEqual("", manager.active_openvpn_node_id)
        stored = manager.read_nodes()
        self.assertEqual("unavailable", stored[0]["probe_status"])

    def test_manual_failure_recovery_prefers_previous_node(self) -> None:
        with (
            mock.patch.object(manager, "active_openvpn_running", return_value=False),
            mock.patch.object(manager, "connect_node", return_value="connected") as connect_mock,
            mock.patch.object(manager, "log_to_json"),
            mock.patch.object(manager, "auto_switch_node") as auto_switch_mock,
        ):
            manager.recover_after_manual_connect_failure("old-node")

        connect_mock.assert_called_once_with("old-node")
        auto_switch_mock.assert_not_called()

    def test_auto_switch_exhaustion_schedules_background_refill(self) -> None:
        with (
            mock.patch.object(manager, "schedule_background_refill", return_value=True) as schedule_mock,
            mock.patch.object(manager, "log_to_json") as log_mock,
        ):
            manager.auto_switch_node(attempt=3)

        schedule_mock.assert_called_once_with()
        log_mock.assert_called_once_with("INFO", "Main", "连续自动切换失败，已启动唯一后台节点补齐任务")

    def test_physical_interface_detection_is_cached(self) -> None:
        original_cache = manager.vpn_utils.physical_interface_cache
        manager.vpn_utils.physical_interface_cache = (None, 0.0)
        try:
            with mock.patch.object(
                manager.vpn_utils,
                "_detect_physical_interface",
                return_value="eth0",
            ) as detect_mock:
                self.assertEqual("eth0", manager.vpn_utils.get_physical_interface())
                self.assertEqual("eth0", manager.vpn_utils.get_physical_interface())
            detect_mock.assert_called_once_with()
        finally:
            manager.vpn_utils.physical_interface_cache = original_cache

    def test_forced_refresh_keeps_healthy_active_connection(self) -> None:
        process = FakeProcess()
        manager.active_openvpn_process = process
        manager.active_openvpn_node_id = "active-node"

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=[]),
            mock.patch.object(manager, "stop_active_openvpn") as stop_mock,
            mock.patch.object(manager, "log_to_json"),
        ):
            result = manager.maintain_valid_nodes(force=True)

        self.assertEqual("没有拉取到新节点", result)
        self.assertTrue(process.running)
        stop_mock.assert_not_called()

    def test_fetch_timeout_skips_insecure_https_retry(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl):
            if url.startswith("https://"):
                raise TimeoutError("timed out")
            return csv_text

        with (
            mock.patch.object(manager, "API_HTTP_URL", "http://official.example.test/"),
            mock.patch.object(manager, "MIRROR_HTTPS_URL", ""),
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "set_state"),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [mock.call(manager.API_HTTPS_URL, True), mock.call("http://official.example.test/", True)],
            fetch_mock.call_args_list,
        )

    def test_discovery_countries_are_normalized_and_persisted(self) -> None:
        countries = manager.persist_discovery_countries(["jp", "US", "JP", "bad", ""])

        self.assertEqual(["JP", "US"], countries)
        self.assertEqual(["JP", "US"], manager.load_ui_config()["discovery_countries"])
        self.assertEqual(["JP", "US"], manager.get_state()["discovery_countries"])

    def test_fetch_filters_country_after_source_is_accepted(self) -> None:
        csv_text = valid_snapshot_rows(
            [
                ("198.51.100.60", "Japan", "JP"),
                ("198.51.100.61", "United States", "US"),
            ]
        )
        manager.persist_discovery_countries(["JP"])

        with (
            mock.patch.object(manager, "fetch_api_text", return_value=csv_text) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(["JP"], [node["country_short"] for node in nodes])
        # 主源成功后会用其余节点源做并集补充，因此抓取不止一次；第一次必须是主源。
        self.assertEqual(manager.API_HTTPS_URL, fetch_mock.call_args_list[0].args[0])
        self.assertEqual(csv_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertIn("成功获取 2 个", manager.get_state()["last_fetch_message"])
        self.assertIn("保留 1 个", manager.get_state()["last_fetch_message"])

    def test_empty_country_result_does_not_fall_through_to_next_source(self) -> None:
        csv_text = valid_snapshot_rows(
            [
                ("198.51.100.70", "Japan", "JP"),
                ("198.51.100.71", "United States", "US"),
            ]
        )
        manager.persist_discovery_countries(["DE"])

        with (
            mock.patch.object(manager, "fetch_api_text", return_value=csv_text) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual([], nodes)
        # 主源成功后会用其余节点源做并集补充，因此抓取不止一次；第一次必须是主源。
        self.assertEqual(manager.API_HTTPS_URL, fetch_mock.call_args_list[0].args[0])
        state = manager.get_state()
        self.assertEqual("ok", state["last_fetch_status"])
        self.assertEqual("official_https", state["last_fetch_source"])
        self.assertIn("保留 0 个", state["last_fetch_message"])

    def test_fetch_unions_second_source_by_ip(self) -> None:
        """第二个视角的节点按 IP 并入主列表：VPNGate 按请求方地址下发不同子集。"""
        primary = valid_snapshot_rows([("198.51.100.80", "Japan", "JP")])
        extra = valid_snapshot_rows(
            [
                ("198.51.100.81", "Japan", "JP"),
                ("198.51.100.82", "Korea", "KR"),
            ]
        )

        def fake_fetch(url, verify=True, deadline=None):
            return extra if "github.io" in url else primary

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(
            ["198.51.100.80", "198.51.100.81", "198.51.100.82"],
            [node["ip"] for node in nodes],
        )
        message = manager.get_state()["last_fetch_message"]
        self.assertIn("成功获取 1 个", message)
        self.assertIn("并集补充", message)
        self.assertIn("合计 3 个", message)

    def test_node_table_contains_latency_country_panel_and_test_action(self) -> None:
        self.assertIn('<th scope="col">延迟</th>', manager.INDEX_HTML)
        self.assertIn('colspan="4"', manager.INDEX_HTML)
        self.assertIn('class="country-option-input"', manager.INDEX_HTML)
        self.assertIn('id="detail_test"', manager.INDEX_HTML)
        self.assertIn('id="favorites_only"', manager.INDEX_HTML)
        self.assertIn('await requestRefresh({})', manager.INDEX_HTML)

    def test_web_dashboard_has_browser_freeze_safeguards(self) -> None:
        self.assertNotIn("backdrop-filter", manager.LOGIN_HTML)
        self.assertNotIn("backdrop-filter", manager.INDEX_HTML)
        self.assertNotIn("background-attachment: fixed", manager.INDEX_HTML)
        self.assertIn("@media (prefers-reduced-motion: reduce)", manager.LOGIN_HTML)
        self.assertIn("@media (prefers-reduced-motion: reduce)", manager.INDEX_HTML)
        self.assertIn("const pageSize = 50;", manager.INDEX_HTML)
        self.assertIn('id="pagination_container"', manager.INDEX_HTML)
        self.assertIn('$("pagination_container").hidden = totalPages <= 1;', manager.INDEX_HTML)
        self.assertIn("const MAX_RENDERED_LOG_LINES = 300;", manager.INDEX_HTML)
        self.assertIn("nodesRequestPromise", manager.INDEX_HTML)
        self.assertIn("backgroundPollInFlight", manager.INDEX_HTML)
        self.assertIn('let lastNodesSnapshotSignature = "";', manager.INDEX_HTML)
        self.assertIn("if (signature === lastNodesSnapshotSignature) return false;", manager.INDEX_HTML)
        self.assertIn('typeof document.hidden !== "boolean" || !document.hidden', manager.INDEX_HTML)
        self.assertEqual(500, manager.WEB_LOG_MAX_ENTRIES)

    def test_web_dashboard_has_cross_browser_interaction_safeguards(self) -> None:
        self.assertNotIn("fonts.googleapis.com", manager.LOGIN_HTML)
        self.assertNotIn("fonts.googleapis.com", manager.INDEX_HTML)
        self.assertIn('const pwd = document.getElementById("password").value;', manager.LOGIN_HTML)
        self.assertIn('const password = $("cred_password").value;', manager.INDEX_HTML)
        self.assertIn("function fetchWithTimeout", manager.LOGIN_HTML)
        self.assertIn("function fetchWithTimeout", manager.INDEX_HTML)
        self.assertNotIn("await fetch(", manager.INDEX_HTML)
        self.assertIn('role="dialog" aria-modal="true"', manager.INDEX_HTML)
        self.assertIn('aria-label="关闭网页安全设置"', manager.INDEX_HTML)
        self.assertIn('class="option-card active" data-value="auto" aria-pressed="true"', manager.INDEX_HTML)
        self.assertNotIn('class="vps-recommend-tab"', manager.INDEX_HTML)
        self.assertIn('formatUrlHost(window.location.hostname)', manager.INDEX_HTML)
        self.assertIn('id="connection_status" role="status"', manager.INDEX_HTML)
        self.assertIn('id="connection_node"', manager.INDEX_HTML)
        self.assertNotIn('id="local_proxy"', manager.INDEX_HTML)
        self.assertIn('id="node_list_heading"', manager.INDEX_HTML)

    def test_dashboard_javascript_is_valid(self) -> None:
        if not shutil.which("node"):
            self.skipTest("Node.js is not installed; JavaScript syntax check skipped")
        scripts = re.findall(r"<script>(.*?)</script>", manager.INDEX_HTML, re.DOTALL)
        self.assertTrue(scripts)
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as handle:
            handle.write("\n".join(scripts))
            script_path = handle.name
        try:
            result = subprocess.run(
                ["node", "--check", script_path],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
        finally:
            Path(script_path).unlink(missing_ok=True)

    def test_random_password_uses_cryptographic_randomness(self) -> None:
        with mock.patch.object(manager.secrets, "choice", side_effect=list("aA0aA0aA0aA0")) as choice:
            password = manager.generate_random_password()

        self.assertEqual("aA0aA0aA0aA0", password)
        self.assertEqual(12, choice.call_count)

    def test_expired_sessions_are_removed(self) -> None:
        manager.active_sessions.update({"expired": (99.0, "test", "hash"), "active": (101.0, "test", "hash")})

        removed = manager.purge_expired_sessions(now=100.0)

        self.assertEqual(1, removed)
        self.assertEqual({"active": (101.0, "test", "hash")}, manager.active_sessions)

    def test_web_log_reader_only_returns_recent_valid_entries(self) -> None:
        log_file = manager.DATA_DIR / "logs" / "current.json"
        log_file.parent.mkdir(parents=True)
        with log_file.open("w", encoding="utf-8") as f:
            for index in range(520):
                f.write(json.dumps({"index": index}) + "\n")
            f.write("not-json\n")

        entries = manager.read_recent_log_entries(log_file)

        self.assertEqual(500, len(entries))
        self.assertEqual(20, entries[0]["index"])
        self.assertEqual(519, entries[-1]["index"])

    def test_web_update_controls_only_expose_stable_main_channel(self) -> None:
        version = (manager.ROOT_DIR / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(version, manager.APP_VERSION)
        self.assertEqual(f"V{version} 正式版", manager.APP_VERSION_LABEL)
        # 版本页只保留「检查更新 / 立即升级」，外链与推广区已移除
        self.assertIn('id="btn_check_update"', manager.INDEX_HTML)
        self.assertIn('id="btn_apply_update"', manager.INDEX_HTML)
        self.assertIn("/api/check_update", manager.INDEX_HTML)
        self.assertIn("/api/apply_update", manager.INDEX_HTML)
        self.assertNotIn("btn_save_github_token", manager.INDEX_HTML)
        self.assertNotIn("项目源码", manager.INDEX_HTML)
        self.assertNotIn("正式版下载", manager.INDEX_HTML)
        self.assertNotIn("t.me/arestemple", manager.INDEX_HTML)
        self.assertNotIn("项目支持与 VPS 推荐", manager.INDEX_HTML)
        self.assertNotIn("GitHub 只读 Token", manager.INDEX_HTML)
        self.assertNotIn("/tree/bate", manager.INDEX_HTML)
        self.assertNotIn(">测试版<", manager.INDEX_HTML)
        self.assertIn('id="deployment_mode_label"', manager.INDEX_HTML)
        self.assertNotIn("更新通道 main", manager.INDEX_HTML)

    def test_menu_labels_renamed_and_dead_css_removed(self) -> None:
        html = manager.INDEX_HTML
        for label in ("代理路由", "登录安全", "版本更新"):
            self.assertIn(f">{label}</button>", html)
        for old in ("代理与路由", "登录与安全", "版本与帮助"):
            self.assertNotIn(old, html)
        for dead in ("vps-links", "vps-item", "vps-btn", "vps-tag", "forum-link", "about-links", "project-links"):
            self.assertNotIn(dead, html)

    def test_latency_badges_and_detail_rows(self) -> None:
        # A2：实测 / 公示 双口径角标
        self.assertIn('<span class="latency-source">实测</span>', manager.INDEX_HTML)
        self.assertIn('<span class="latency-source">公示</span>', manager.INDEX_HTML)
        self.assertIn("非本机探测", manager.INDEX_HTML)
        # A3：详情页拆「网络延迟 RTT / OpenVPN 握手」
        self.assertIn('["网络延迟 RTT", rttText]', manager.INDEX_HTML)
        self.assertIn('["OpenVPN 握手", handshakeText]', manager.INDEX_HTML)

    def test_update_check_module(self) -> None:
        import update_check

        self.assertEqual((2, 2, 1), update_check.version_tuple("2.2.1"))
        self.assertEqual((2, 2, 1), update_check.version_tuple("v2.2.1"))
        self.assertIsNone(update_check.version_tuple("main"))
        self.assertIsNone(update_check.version_tuple("2.2"))

    def test_update_check_rejects_bad_repo(self) -> None:
        import update_check

        result = update_check.check_latest_release("not a repo", "2.2.1")
        self.assertFalse(result["ok"])
        self.assertEqual("bad_repo", result["reason"])

    def test_update_check_uses_public_repo_without_token(self) -> None:
        """公开仓库即可，代码里不再有 Token 通路。"""
        import inspect

        import update_check

        self.assertNotIn("Authorization", inspect.getsource(update_check))
        self.assertFalse(hasattr(manager, "load_github_settings"))
        self.assertFalse(hasattr(manager, "GITHUB_SETTINGS_FILE"))
        self.assertNotIn("/api/github_token", manager.INDEX_HTML)
        self.assertIn("本功能不需要 Token", update_check.PRIVATE_REPO_HINT)

    def test_update_check_requires_no_token_argument(self) -> None:
        import inspect

        import update_check

        for func in (update_check.check_latest_release, update_check.list_release_assets, update_check.download_asset):
            params = list(inspect.signature(func).parameters)
            self.assertNotIn("token", params)

    def test_web_update_covers_all_shipped_modules(self) -> None:
        import update_check
        import web_update

        for name in ("web_update.py", "update_check.py", "vpngate_manager.py", "panel_access.py"):
            self.assertIn(name, web_update.UPDATE_FILES)
        # 发行包、Docker 镜像、安装脚本都必须带上两个新模块
        self.assertIn("web_update.py", build_release_archives.RELEASE_FILES)
        self.assertIn("update_check.py", build_release_archives.RELEASE_FILES)
        dockerfile = (manager.ROOT_DIR / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("web_update.py", dockerfile)
        self.assertIn("update_check.py", dockerfile)
        install_text = (manager.ROOT_DIR / "install.sh").read_text(encoding="utf-8")
        self.assertIn("web_update.py", install_text)
        self.assertIn("/api/update_status", manager.INDEX_HTML)
        self.assertIn("/api/apply_update", manager.INDEX_HTML)
        self.assertTrue(hasattr(update_check, "download_asset"))
        self.assertTrue(hasattr(update_check, "verify_checksums"))

    def test_web_update_rejects_unsafe_archive(self) -> None:
        import io
        import tarfile
        import web_update

        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            archive = tmp / "bad.tar.gz"
            with tarfile.open(archive, "w:gz") as handle:
                info = tarfile.TarInfo("../evil.py")
                info.size = 1
                handle.addfile(info, io.BytesIO(b"x"))
            with self.assertRaises(web_update.UpdateError):
                web_update.extract_archive(archive, tmp / "out")
            self.assertFalse((tmp / "evil.py").exists())

    def test_checksums_verification(self) -> None:
        import update_check

        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            payload = tmp / "aimilivpn-v9.9.9-linux-source.tar.gz"
            payload.write_bytes(b"hello")
            digest = hashlib.sha256(b"hello").hexdigest()
            checksums = tmp / "sha256sums.txt"
            checksums.write_text(f"{digest}  {payload.name}\n", encoding="utf-8")
            ok, error = update_check.verify_checksums(checksums, payload.name, update_check.sha256_file(payload))
            self.assertTrue(ok, error)
            ok, _ = update_check.verify_checksums(checksums, payload.name, "0" * 64)
            self.assertFalse(ok)
            ok, _ = update_check.verify_checksums(checksums, "other.tar.gz", digest)
            self.assertFalse(ok)

    def test_installer_updates_only_from_verified_release(self) -> None:
        install_text = (manager.ROOT_DIR / "install.sh").read_text(encoding="utf-8")
        self.assertIn("release_utils.resolve_release(tag)", install_text)
        self.assertIn("release_utils.install_release(release)", install_text)
        self.assertNotIn("git clone", install_text)
        self.assertNotIn("git fetch", install_text)
        self.assertNotIn("raw.githubusercontent.com", install_text)

    def test_both_quick_install_commands_have_versioned_release_assets(self) -> None:
        root = manager.ROOT_DIR
        readme = (root / "README.md").read_text(encoding="utf-8")
        version = manager.APP_VERSION
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch)
            build_release_archives.build_installers(root, output, version)
            for name in ("install-source.sh", "install-docker.sh"):
                menu = (output / "install.sh").read_text(encoding="utf-8")
                self.assertIn(hashlib.sha256((output / name).read_bytes()).hexdigest(), menu)
                self.assertIn("releases/latest/download/install.sh -o aimili.sh", readme)
                self.assertNotIn(b"\r", (output / name).read_bytes())
            source = (output / "install-source.sh").read_text(encoding="utf-8")
            docker = (output / "install-docker.sh").read_text(encoding="utf-8")
            self.assertIn(f"\nbootstrap_release=v{version}\n", source)
            self.assertIn(f"image: ghcr.io/wanin/aimili-vpngate:{version}\n", docker)
            self.assertNotIn("    build:", docker)
            self.assertNotIn("@COMPOSE_YAML@", docker)

    def test_real_listener_skips_busy_ports_and_keeps_selected_port(self) -> None:
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            initial_port = occupied.getsockname()[1]
            listener, selected = panel_access.bind_available(proxy_server.open_proxy_listener, "127.0.0.1", initial_port)
            with listener:
                self.assertNotEqual(selected, initial_port)
                with socket.create_connection(("127.0.0.1", selected), timeout=1):
                    pass

    def test_display_preserves_loopback_and_formats_public_ipv6(self) -> None:
        with mock.patch.dict(os.environ, {"AIMILIVPN_PUBLIC_HOST": "[2001:db8::1]"}):
            self.assertEqual(panel_access.public_host("127.0.0.1"), "127.0.0.1")
            self.assertEqual(panel_access.public_host("::"), "2001:db8::1")

    def test_release_package_verification_precedes_install(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            archive = build_release_archives.build_archive(manager.ROOT_DIR, root / "dist")
            manifest = (root / "dist" / "sha256sums.txt").read_bytes()
            archive_bytes = archive.read_bytes()

            def local_download(url, limit):
                return manifest if url.endswith("/sha256sums.txt") else archive_bytes

            with mock.patch.object(release_utils, "_download", side_effect=local_download):
                release = release_utils.resolve_release("v" + manager.APP_VERSION)
                (root / "staged").mkdir()
                staged = release_utils.stage_release(release, root / "staged")
                self.assertTrue((staged / "install.sh").is_file())
                self.assertEqual(manager.APP_VERSION, (staged / "VERSION").read_text().strip())
                with self.assertRaisesRegex(ValueError, "校验清单"):
                    release_utils.resolve_release("v99.0.0")
            with mock.patch.object(release_utils, "_download", return_value=archive_bytes + b"changed"), mock.patch.object(release_utils.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    release_utils.install_release(release)
                run.assert_not_called()

    def test_installer_uses_secure_credentials_and_current_version(self) -> None:
        install_text = (manager.ROOT_DIR / "install.sh").read_text(encoding="utf-8")

        self.assertNotIn("random.choices", install_text)
        self.assertIn("secrets.choice", install_text)
        self.assertIn('get_app_version()', install_text)
        self.assertNotIn("管理终端 v2.0", install_text)
        self.assertIn("getpass(", install_text)
        self.assertIn('panel_access.py" health', install_text)
        self.assertIn("service_status", install_text)
        self.assertIn('chmod 600 "$AUTH_FILE"', install_text)
        self.assertIn("AIMILIVPN_NONINTERACTIVE", install_text)
        self.assertNotIn('["ip", "rule", "del", "table", "100"]', install_text)
        self.assertIn('/etc/sysctl.d/99-aimilivpn.conf', install_text)
        self.assertNotIn('http://[::1]:${PROXY_PORT}', install_text)

    def test_openvpn_command_requires_server_certificate_usage(self) -> None:
        with mock.patch.object(manager, "get_openvpn_version", return_value=2.5):
            command = manager.openvpn_command("node.ovpn", route_nopull=True)
        index = command.index("--remote-cert-tls")
        self.assertEqual("server", command[index + 1])

    def test_release_workflow_uses_full_patch_version(self) -> None:
        workflow_text = (manager.ROOT_DIR / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

        self.assertNotIn("default:", workflow_text)
        self.assertIn("AimiliVPN V$(tr -d '\\r\\n' < VERSION) 正式版", workflow_text)
        self.assertNotIn("cut -d. -f1,2 VERSION", workflow_text)

    def test_fetch_uses_github_mirror_after_official_sources(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl):
            if url == manager.MIRROR_HTTPS_URL:
                return csv_text
            raise TimeoutError("blocked")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
            mock.patch.object(manager, "read_mirror_freshness", return_value=(0.0, "")),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [manager.API_HTTPS_URL, manager.MIRROR_HTTPS_URL],
            [call.args[0] for call in fetch_mock.call_args_list],
        )
        self.assertEqual(csv_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual("github_pages_https", manager.get_state()["last_fetch_source"])

    def test_http_source_does_not_replace_trusted_cache(self) -> None:
        cached_text = valid_snapshot("198.51.100.20")
        http_text = valid_snapshot("198.51.100.21")
        manager.API_CACHE_FILE.write_text(cached_text, encoding="utf-8")

        def fake_fetch(url, verify_ssl):
            if url == manager.API_HTTP_URL:
                return http_text
            raise TimeoutError("TLS unavailable")

        with (
            mock.patch.object(manager, "API_HTTP_URL", "http://official.example.test/"),
            mock.patch.object(manager, "MIRROR_HTTPS_URL", ""),
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.21", nodes[0]["ip"])
        self.assertEqual(cached_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))

    def test_fetch_falls_back_to_local_cache(self) -> None:
        cached_text = valid_snapshot("198.51.100.30")
        manager.API_CACHE_FILE.write_text(cached_text, encoding="utf-8")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=TimeoutError("all blocked")),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.30", nodes[0]["ip"])
        self.assertEqual("local_cache", manager.get_state()["last_fetch_source"])

    def test_fallback_channels_supply_nodes_when_direct_blocked(self) -> None:
        """直连官方/镜像全超时后，经在线通道出口兜底补拉官方与镜像视角。"""
        official = valid_snapshot_rows([("198.51.100.51", "Japan", "JP")])
        mirror = valid_snapshot_rows([("198.51.100.52", "Korea", "KR")])

        def fake_via_proxy(url, ptype, host, port, verify=True, timeout=None):
            return mirror if "github.io" in url else official

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=TimeoutError("direct blocked")),
            mock.patch.object(manager, "channel_proxy_ports", return_value=[7929]),
            mock.patch.object(manager, "fetch_api_text_via_proxy", side_effect=fake_via_proxy),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(
            ["198.51.100.51", "198.51.100.52"],
            [node["ip"] for node in nodes],
        )
        state = manager.get_state()
        self.assertEqual("channel_fallback", state["last_fetch_source"])
        self.assertIn("通道兜底", state["last_fetch_message"])

    def test_bundled_snapshot_seeds_local_cache(self) -> None:
        bundled_text = valid_snapshot("198.51.100.40")
        manager.BUNDLED_SNAPSHOT_FILE.write_text(bundled_text, encoding="utf-8")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=TimeoutError("all blocked")),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.40", nodes[0]["ip"])
        self.assertEqual(bundled_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual("bundled_initial", manager.get_state()["last_fetch_source"])

    def test_snapshot_rejects_executable_openvpn_directive(self) -> None:
        unsafe_config = (
            "client\ndev tun\nproto udp\nremote 198.51.100.50 1194 udp\n"
            "script-security 2\nup /tmp/payload\n"
            "<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"
        )
        encoded = base64.b64encode(unsafe_config.encode("utf-8")).decode("ascii")
        csv_text = (
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64\n"
            f"vpn.example,198.51.100.50,100,20,1000,Japan,JP,1,{encoded}\n"
        )

        with self.assertRaisesRegex(ValueError, "no valid nodes"):
            snapshot_utils.parse_and_validate_snapshot(csv_text)


    def test_profile_is_canonical_and_invalid_lines_are_rejected_before_launch(self) -> None:
        raw = snapshot_utils.decode_config(snapshot_utils.parse_and_validate_snapshot(valid_snapshot())[0]["OpenVPN_ConfigData_Base64"])
        normalized = snapshot_utils.validate_openvpn_config(raw.replace("\n", "\r\n"))
        self.assertEqual(normalized, snapshot_utils.validate_openvpn_config(normalized))
        self.assertNotIn("\r", normalized)
        profile = manager.CONFIG_DIR / "test.ovpn"
        # Use a harmless comment to exercise each invalid line-ending spelling.
        for separator in ("\r", "\x0b", "\u2028"):
            with self.subTest(separator=repr(separator)), mock.patch.object(manager.subprocess, "Popen") as start:
                profile.write_bytes(("# note" + separator + "continued\n" + raw).encode("utf-8"))
                ok, message, _ = manager.run_openvpn_until_ready(str(profile), False, True)
                self.assertFalse(ok)
                self.assertIn("ERR_OVPN_CONFIG_INVALID", message)
                start.assert_not_called()

    def test_mirror_metadata_must_match_the_snapshot(self) -> None:
        csv_text = valid_snapshot()
        generated = time.time() - 3000
        meta = {"sha256": hashlib.sha256(csv_text.encode()).hexdigest(), "byte_count": len(csv_text.encode()), "generated_at": generated}
        with mock.patch.object(manager, "fetch_api_text_with_deadline", return_value=json.dumps(meta)):
            self.assertEqual(generated, manager.read_mirror_freshness(csv_text)[0])
            with self.assertRaisesRegex(ValueError, "不一致"):
                manager.read_mirror_freshness(csv_text + "\n")

    def test_feed_refresh_keeps_nodes_used_by_extra_channels(self) -> None:
        nodes = self.write_nodes(2)
        channel = manager.ProxyChannel(1, 7929)
        channel.node_id = "node-1"
        channel.status = "online"
        manager.proxy_channels[1] = channel
        try:
            # 新一轮订阅里没有 node-1（源站下线），但在用节点必须留着，否则面板只能显示原始 ID
            with (
                mock.patch.object(manager, "fetch_candidates", return_value=[dict(nodes[0])]),
                mock.patch.object(manager, "test_multiple_nodes", return_value=[]),
            ):
                manager.maintain_valid_nodes(force=True)
            kept = {n["id"] for n in manager.read_nodes()}
            self.assertIn("node-1", kept)
        finally:
            manager.proxy_channels.clear()

    def test_channel_status_falls_back_to_country_from_node_id(self) -> None:
        # 节点已从列表消失时，前端用 node_id 前缀（KR_/JP_/…）还原国家，不再直接显示 ID
        self.assertIn("function countryFromNodeId(nodeId)", manager.INDEX_HTML)
        self.assertIn(": (countryFromNodeId(ch.node_id) || \"已连接\");", manager.INDEX_HTML)
        self.assertNotIn(': (ch.node_id || "已连接");', manager.INDEX_HTML)

    def test_strict_residential_metadata_survives_periodic_refresh(self) -> None:
        candidate = self.write_nodes(1)[0]
        enriched = dict(candidate, ip_type="residential", ip_type_confidence="high", ip_type_sources=["test"], geo_country_short="JP")
        manager.write_json(manager.NODES_FILE, [enriched])
        config = {"routing_ip_type": "residential", "connection_enabled": False}
        with (
            mock.patch.object(manager, "fetch_candidates", return_value=[dict(candidate)]),
            mock.patch.object(manager, "load_ui_config", return_value={**config, "secret_path": "test-path"}),
            mock.patch.object(manager, "test_multiple_nodes", return_value=[]),
        ):
            manager.maintain_valid_nodes(force=True)
        stored = manager.read_nodes()[0]
        self.assertEqual(["test"], stored["ip_type_sources"])
        self.assertEqual("JP", stored["geo_country_short"])
        self.assertEqual([stored], manager.apply_routing_filters([stored], config))
        with self.assertRaises(RuntimeError):
            manager.validate_node_allowed_by_routing(dict(stored, ip_type_confidence="low"), config)

    def test_first_verified_connects_while_later_probes_are_still_pending(self) -> None:
        nodes = self.write_nodes(4)
        hold = threading.Event()
        def probe(n):
            if n["id"] != "node-0":
                if not hold.wait(5):
                    raise AssertionError("unreleased test probe")
            return {"id": n["id"], "probe_status": "available", "latency_ms": 5}
        with (
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 2),
            mock.patch.object(manager, "fetch_candidates", return_value=nodes),
            mock.patch.object(manager, "probe_candidate", side_effect=probe),
            mock.patch.object(manager, "connect_node") as connect,
        ):
            thread = threading.Thread(target=manager.maintain_valid_nodes)
            thread.start()
            try:
                self.assertTrue(manager.verified_node_wakeup.wait(3))
                self.assertTrue(manager.maintenance_lock.locked())
                self.assertFalse(manager.is_connecting)
                manager.connect_first_verified()
                connect.assert_called_once_with("node-0", automatic=True)
                self.assertEqual("available", next(n for n in manager.read_nodes() if n["id"] == "node-0")["probe_status"])
            finally:
                hold.set()
                thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(4, manager.get_state()["valid_nodes"])

    def test_switch_rejects_unverified_before_touching_existing_tunnel(self) -> None:
        nodes = self.write_nodes(2)
        manager.active_openvpn_process = FakeProcess()
        manager.active_openvpn_node_id = "node-0"
        for state in ("testing", "not_checked", "unavailable"):
            nodes[1]["probe_status"] = state
            manager.write_json(manager.NODES_FILE, nodes)
            with self.assertRaises(manager.NodeNotReady):
                manager.connect_node("node-1")
            self.assertTrue(manager.active_openvpn_running())
            self.assertFalse(manager.is_connecting)

    def test_display_sort_orders_all_rows_before_pagination(self) -> None:
        rows = [dict(id=str(i), country_short=country, probe_status=status, latency_ms=latency)
                for i, (country, status, latency) in enumerate([
                    ("AU", "unavailable", 2), ("AU", "not_checked", 1), ("US", "available", 1),
                    ("JP", "available", 100), ("KR", "testing", 3), ("JP", "available", 5)])]
        self.assertEqual(["5", "3", "2", "4", "1", "0"], [n["id"] for n in manager.sort_all_nodes(rows)])

    def test_channel_used_node_is_not_treated_as_unavailable(self) -> None:
        """通道正在使用的节点，即使探测写着 unavailable，也要排在最前、且不参与探测。"""
        rows = self.write_nodes(3)
        rows[2]["probe_status"] = "unavailable"
        rows[2]["probe_message"] = "[错误代码 2005] [ERR_OVPN_AUTH_FAILED]"
        manager.write_json(manager.NODES_FILE, rows)

        class StubChannel:
            index = 2
            status = "online"
            node_id = "node-2"
            pending_node_id = ""
            stop_event = threading.Event()

        manager.proxy_channels[2] = StubChannel()
        ordered = manager.sort_all_nodes(list(rows))
        self.assertEqual("node-2", ordered[0]["id"])

        probed = []
        with mock.patch.object(manager, "probe_candidate",
                               side_effect=lambda n: probed.append(n["id"]) or dict(id=n["id"], probe_status="unavailable")):
            manager.test_multiple_nodes(["node-0", "node-1", "node-2"], workers=1)
        self.assertNotIn("node-2", probed)
        stored = {n["id"]: n for n in manager.read_nodes()}
        self.assertEqual("unavailable", stored["node-2"]["probe_status"])
        self.assertEqual("[错误代码 2005] [ERR_OVPN_AUTH_FAILED]", stored["node-2"]["probe_message"])

    def test_channel_connect_marks_node_available_and_localized(self) -> None:
        rows = self.write_nodes(1)
        rows[0].update(probe_status="unavailable", probe_message="[错误代码 2005] [ERR_OVPN_AUTH_FAILED]")
        manager.write_json(manager.NODES_FILE, rows)
        manager.mark_node_connected_via_channel("node-0", 2, 7930)
        stored = manager.read_nodes()[0]
        self.assertEqual("available", stored["probe_status"])
        self.assertIn("代理通道 #3", stored["probe_message"])
        self.assertIn("http://", stored["probe_message"])

    def test_dashboard_copy_has_no_english_probe_message(self) -> None:
        source = Path(manager.__file__).read_text(encoding="utf-8")
        self.assertNotIn("Active node. HTTP proxy:", source)
        self.assertIn("主连接正在使用该节点", source)
        self.assertNotIn('return f"Connected {node_id}"', source)


    def test_seed_and_fresh_feed_probe_same_candidate_only_once(self) -> None:
        rows = self.write_nodes(3)
        rows[2].update(active=True, probe_status="available")
        manager.write_json(manager.NODES_FILE, rows)
        preferred = manager.reset_cached_probe_results()
        self.assertEqual("node-2", preferred)
        self.assertTrue(all(n["probe_status"] == "not_checked" and not n["active"] for n in manager.read_nodes()))
        with (mock.patch.object(manager, "fetch_candidates", return_value=rows),
              mock.patch.object(manager, "probe_candidate", side_effect=lambda n: dict(id=n["id"], probe_status="available")) as probe):
            manager.maintain_valid_nodes(startup_preference=preferred)
        self.assertCountEqual([c.args[0]["id"] for c in probe.call_args_list], [n["id"] for n in rows])

    def test_dashboard_update_wakes_and_switches_only_completed_rows_during_scan(self) -> None:
        rows = self.write_nodes(2)
        cfg = manager.load_ui_config()
        manager.active_sessions[manager.session_key("browser")] = (time.time() + 60, cfg["username"], cfg["password_hash"])
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            runner = threading.Thread(target=server.serve_forever, daemon=True)
            runner.start()
            def request(method, endpoint, body=None):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                try:
                    conn.request(method, f"/{cfg['secret_path']}/api/{endpoint}", body,
                                 {"Cookie": "session=browser", "Content-Type": "application/json"})
                    res = conn.getresponse()
                    return res.status, json.loads(res.read())
                finally:
                    conn.close()
            try:
                with manager.maintenance_lock:
                    code, initial = request("GET", "nodes")
                    self.assertEqual(200, code)
                    asleep = threading.Event()
                    original_wait = manager.node_changes.wait_for
                    def observe_wait(*args, **kwargs):
                        asleep.set()
                        return original_wait(*args, **kwargs)
                    updated = []
                    with mock.patch.object(manager.node_changes, "wait_for", side_effect=observe_wait):
                        watcher = threading.Thread(target=lambda: updated.append(request("GET", "nodes?after=" + initial["revision"])))
                        watcher.start()
                        self.assertTrue(asleep.wait(2))
                        rows[1]["probe_status"] = "available"
                        manager.write_json(manager.NODES_FILE, rows)
                        watcher.join(2)
                    code, change = updated[0]
                    self.assertEqual(200, code)
                    self.assertNotEqual(initial["revision"], change["revision"])
                    self.assertEqual("node-1", change["nodes"][0]["id"])
                    self.assertNotIn("config_text", change["nodes"][0])
                    self.assertEqual(409, request("POST", "connect", json.dumps({"id": "node-0"}))[0])
                    with (mock.patch.object(manager, "run_openvpn_until_ready", return_value=(True, "ready", FakeProcess())),
                          mock.patch.object(manager, "setup_policy_routing", return_value=True),
                          mock.patch.object(manager, "cleanup_policy_routing"),
                          mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=5),
                          mock.patch.object(manager, "check_proxy_health", return_value={"ok": True, "ip": "192.0.2.2", "latency_ms": 5})):
                        self.assertEqual(200, request("POST", "connect", json.dumps({"id": "node-1"}))[0])
                    self.assertEqual("node-1", manager.active_openvpn_node_id)
            finally:
                server.shutdown()
                runner.join(2)

    def test_new_results_do_not_override_disconnect_or_a_healthy_connection(self) -> None:
        rows = self.write_nodes(1)
        rows[0]["probe_status"] = "available"
        manager.write_json(manager.NODES_FILE, rows)
        with mock.patch.object(manager, "connect_node") as connect:
            with mock.patch.object(manager, "active_openvpn_running", return_value=True):
                manager.connect_first_verified()
            with mock.patch.object(manager, "load_ui_config", return_value={"connection_enabled": False}):
                manager.connect_first_verified()
            connect.assert_not_called()

    def test_web_login_migrates_password_and_uses_current_origin(self) -> None:
        auth_path = manager.DATA_DIR / "ui_auth.json"
        cfg = manager.load_ui_config()
        legacy = {**cfg, "username": "tester", "password": "Audit-Pass-42"}
        legacy.pop("password_hash")
        manager.write_json(auth_path, legacy)
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            port = server.server_address[1]
            path = f"/{cfg['secret_path']}/api/login"
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                data = json.dumps({"username": "tester", "password": "Audit-Pass-42"})
                conn.request("POST", path, data, {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"})
                response = conn.getresponse()
                self.assertEqual(200, response.status)
                self.assertIn("SameSite=Strict", response.getheader("Set-Cookie"))
                self.assertEqual("DENY", response.getheader("X-Frame-Options"))
                cookie = response.getheader("Set-Cookie").split(";", 1)[0]
                response.read()
                conn.request("POST", path, data, {"Origin": "http://127.0.0.1:8081", "Content-Type": "application/json"})
                response = conn.getresponse()
                self.assertEqual(403, response.status)
                response.read()
                conn.request("POST", path, data, {"Content-Type": "text/plain"})
                response = conn.getresponse()
                self.assertEqual(415, response.status)
                response.read()
                nodes_path = f"/{cfg['secret_path']}/api/nodes"
                conn.request("GET", nodes_path, headers={"Cookie": cookie})
                response = conn.getresponse()
                self.assertEqual(200, response.status)
                response.read()
                changed = manager.load_ui_config()
                manager.auth_store.set_password(changed, "Changed-Audit-Pass-43")
                manager.write_json(auth_path, changed)
                conn.request("GET", nodes_path, headers={"Cookie": cookie})
                response = conn.getresponse()
                self.assertEqual(401, response.status)
                response.read()
            finally:
                conn.close()
                server.shutdown()
                worker.join(2)
        stored = json.loads(auth_path.read_text(encoding="utf-8"))
        self.assertNotIn("password", stored)
        self.assertTrue(stored["password_hash"].startswith("pbkdf2-sha256$"))
        self.assertFalse((manager.DATA_DIR / "ui_bootstrap.json").exists())

    def test_login_lockout_skips_password_hashing(self) -> None:
        auth_path = manager.DATA_DIR / "ui_auth.json"
        cfg = manager.load_ui_config()
        manager.auth_store.set_password(cfg, "Audit-Pass-42")
        cfg["username"] = "tester"
        manager.write_json(auth_path, cfg)
        wrong = json.dumps({"username": "tester", "password": "nope"})
        right = json.dumps({"username": "tester", "password": "Audit-Pass-42"})
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            port = server.server_address[1]
            path = f"/{cfg['secret_path']}/api/login"
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            headers = {"Content-Type": "application/json"}
            try:
                statuses = []
                for _ in range(manager.MAX_LOGIN_FAILURES):
                    conn.request("POST", path, wrong, headers)
                    response = conn.getresponse()
                    statuses.append(response.status)
                    response.read()
                # 前 9 次是普通失败，第 10 次触顶后立刻转为 429
                self.assertEqual([403] * (manager.MAX_LOGIN_FAILURES - 1) + [429], statuses)
                self.assertTrue(manager.login_attempts)

                # 限速窗口内：连正确密码也直接 429，且完全不再调用 PBKDF2
                with mock.patch.object(manager.auth_store, "verify_password", wraps=manager.auth_store.verify_password) as verify_mock:
                    conn.request("POST", path, right, headers)
                    blocked = conn.getresponse()
                    self.assertEqual(429, blocked.status)
                    self.assertIsNotNone(blocked.getheader("Retry-After"))
                    blocked.read()
                    verify_mock.assert_not_called()

                # 失败窗口过去后，正确密码照常可以登录
                with manager.lock:
                    manager.login_attempts.clear()
                    manager.login_global_failures.clear()
                conn.request("POST", path, right, headers)
                allowed = conn.getresponse()
                self.assertEqual(200, allowed.status)
                self.assertIn("SameSite=Strict", allowed.getheader("Set-Cookie"))
                allowed.read()
                self.assertFalse(manager.login_attempts)
            finally:
                conn.close()
                server.shutdown()
                worker.join(2)

    def test_sessions_survive_service_restart(self) -> None:
        cfg = manager.load_ui_config()
        manager.auth_store.set_password(cfg, "Audit-Pass-42")
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        keep_token = "keep-token-in-browser"
        stale_token = "stale-token-in-browser"
        manager.active_sessions[manager.session_key(keep_token)] = (time.time() + 3600, cfg["username"], cfg["password_hash"])
        manager.active_sessions[manager.session_key(stale_token)] = (time.time() - 10, cfg["username"], cfg["password_hash"])
        manager.save_sessions()
        stored_path = manager.DATA_DIR / "ui_sessions.json"
        self.assertTrue(stored_path.exists())
        # 落盘的键必须是摘要：文件泄露也不能直接拿去冒充会话
        stored_keys = set(json.loads(stored_path.read_text(encoding="utf-8")))
        self.assertIn(manager.session_key(keep_token), stored_keys)
        self.assertNotIn(keep_token, stored_keys)

        manager.active_sessions.clear()
        restored = manager.load_sessions()
        self.assertEqual(1, restored)
        self.assertIn(manager.session_key(keep_token), manager.active_sessions)
        self.assertNotIn(manager.session_key(stale_token), manager.active_sessions)

        # 改过密码后，旧会话不能再被恢复
        changed = manager.load_ui_config()
        manager.auth_store.set_password(changed, "Changed-Pass-43")
        manager.write_json(manager.DATA_DIR / "ui_auth.json", changed)
        manager.active_sessions.clear()
        self.assertEqual(0, manager.load_sessions())
        self.assertEqual({}, manager.active_sessions)

    def test_node_poll_answers_unchanged_with_small_body(self) -> None:
        self.write_nodes(3)
        cfg = manager.load_ui_config()
        manager.auth_store.set_password(cfg, "Audit-Pass-42")
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            port = server.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                data = json.dumps({"username": cfg["username"], "password": "Audit-Pass-42"})
                conn.request("POST", f"/{cfg['secret_path']}/api/login", data, {"Content-Type": "application/json"})
                response = conn.getresponse()
                response.read()
                self.assertEqual(200, response.status)
                cookie = response.getheader("Set-Cookie").split(";", 1)[0]

                nodes_path = f"/{cfg['secret_path']}/api/nodes"
                conn.request("GET", nodes_path, headers={"Cookie": cookie})
                response = conn.getresponse()
                full = json.loads(response.read().decode("utf-8"))
                self.assertTrue(full.get("nodes"))

                with mock.patch.object(manager.node_changes, "wait_for", return_value=False):
                    conn.request("GET", f"{nodes_path}?after={full['revision']}", headers={"Cookie": cookie})
                    response = conn.getresponse()
                    raw = response.read().decode("utf-8")
                self.assertEqual(200, response.status)
                body = json.loads(raw)
                self.assertTrue(body.get("unchanged"))
                self.assertEqual(full["revision"], body["revision"])
                self.assertNotIn("nodes", body)
                self.assertLess(len(raw), 200)
            finally:
                conn.close()
                server.shutdown()
                worker.join(2)

    def test_apply_update_rejects_empty_or_older_version(self) -> None:
        cfg = manager.load_ui_config()
        manager.auth_store.set_password(cfg, "Audit-Pass-42")
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            port = server.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                data = json.dumps({"username": cfg["username"], "password": "Audit-Pass-42"})
                conn.request("POST", f"/{cfg['secret_path']}/api/login", data, {"Content-Type": "application/json"})
                response = conn.getresponse()
                response.read()
                self.assertEqual(200, response.status)
                cookie = response.getheader("Set-Cookie").split(";", 1)[0]
                path = f"/{cfg['secret_path']}/api/apply_update"
                with mock.patch.object(manager, "start_web_update") as start_mock:
                    # 没有当前密码、或密码不对，一律 403，升级不会被启动
                    for payload in ({"version": "9.9.9"}, {"version": "9.9.9", "current_password": "wrong"}):
                        conn.request("POST", path, json.dumps(payload), {"Content-Type": "application/json", "Cookie": cookie})
                        response = conn.getresponse()
                        response.read()
                        self.assertEqual(403, response.status, payload)
                    for payload in (
                        {"version": "", "current_password": "Audit-Pass-42"},
                        {"version": "not-a-version", "current_password": "Audit-Pass-42"},
                    ):
                        conn.request("POST", path, json.dumps(payload), {"Content-Type": "application/json", "Cookie": cookie})
                        response = conn.getresponse()
                        response.read()
                        self.assertEqual(400, response.status, payload)
                    conn.request("POST", path, json.dumps({"version": "0.0.1", "current_password": "Audit-Pass-42"}), {"Content-Type": "application/json", "Cookie": cookie})
                    response = conn.getresponse()
                    response.read()
                    self.assertEqual(409, response.status)
                    start_mock.assert_not_called()
            finally:
                conn.close()
                server.shutdown()
                worker.join(2)

    def test_proxy_channel_state_expands_ports_from_base(self) -> None:
        cfg = manager.load_ui_config()
        cfg["proxy_port"] = 7928
        cfg["proxy_channel_count"] = 3
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)

        state = manager.get_state()

        self.assertEqual(3, state["proxy_channel_count"])
        self.assertEqual([7928, 7929, 7930], [channel["port"] for channel in state["proxy_channels"]])
        self.assertEqual(["tun0", "tun1", "tun2"], [channel["dev"] for channel in state["proxy_channels"]])
        self.assertEqual([0, 1, 2], [channel["index"] for channel in state["proxy_channels"]])
        self.assertTrue(state["proxy_channels"][0]["primary"])
        self.assertFalse(state["proxy_channels"][1]["primary"])

    def test_proxy_channel_count_is_bounded(self) -> None:
        cfg = manager.load_ui_config()
        cfg["proxy_channel_count"] = 99
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        self.assertEqual(manager.MAX_PROXY_CHANNELS, manager.load_ui_config()["proxy_channel_count"])

        cfg = manager.load_ui_config()
        cfg["proxy_channel_count"] = 0
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        self.assertEqual(1, manager.load_ui_config()["proxy_channel_count"])

    def test_channel_count_change_applies_without_service_restart(self) -> None:
        with mock.patch.object(manager, "start_proxy_channels", return_value=2) as start_mock:
            result = manager.apply_proxy_channel_count(4)

        start_mock.assert_called_once_with(4)
        self.assertEqual(4, result["count"])
        self.assertEqual(2, result["started"])
        self.assertIn("4 条", result["message"])

    def test_channel_candidates_skip_primary_and_cooled_down_node(self) -> None:
        nodes = self.write_nodes(3)
        for node in nodes:
            node["probe_status"] = "available"
            node["latency_ms"] = 10
        manager.write_json(manager.NODES_FILE, nodes)
        manager.active_openvpn_node_id = "node-0"
        channel = manager.ProxyChannel(1, 7929)
        channel.failed_node_id = "node-1"
        channel.failed_at = time.time()
        manager.proxy_channels[1] = channel
        try:
            candidates = manager.channel_node_candidates(1, manager.load_ui_config())
        finally:
            manager.proxy_channels.clear()

        self.assertEqual(["node-2"], [node["id"] for node in candidates])

    def test_channel_url_follows_base_port(self) -> None:
        self.assertTrue(manager.channel_proxy_url(3).endswith(f":{manager.LOCAL_PROXY_PORT + 3}"))

    def test_disabled_channel_indexes_are_normalized(self) -> None:
        self.assertEqual([1, 3], manager.normalize_channel_index_list([3, "1", 3, 0, 9, "x"], 5))
        self.assertEqual([], manager.normalize_channel_index_list("bad", 5))
        # Channels outside the configured range are dropped.
        self.assertEqual([1], manager.normalize_channel_index_list([1, 2, 3], 2))

    def test_channel_state_marks_disabled_channel(self) -> None:
        cfg = manager.load_ui_config()
        cfg["proxy_port"] = 7928
        cfg["proxy_channel_count"] = 3
        cfg["disabled_channel_indexes"] = [2]
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)

        state = manager.get_state()

        self.assertEqual([2], state["disabled_channel_indexes"])
        self.assertFalse(state["proxy_channels"][1]["disabled"])
        self.assertTrue(state["proxy_channels"][2]["disabled"])
        self.assertEqual("disabled", state["proxy_channels"][2]["status"])

    def test_set_channel_disabled_persists_and_switch_rejects_it(self) -> None:
        cfg = manager.load_ui_config()
        cfg["proxy_channel_count"] = 3
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        nodes = self.write_nodes(2)
        for node in nodes:
            node["probe_status"] = "available"
        manager.write_json(manager.NODES_FILE, nodes)
        manager.proxy_channels[1] = manager.ProxyChannel(1, 7929)
        try:
            manager.switch_channel_node(1, "node-1")
            self.assertEqual("node-1", manager.proxy_channels[1].desired_node_id)
            self.assertTrue(manager.proxy_channels[1].reconnect_requested)

            result = manager.set_channel_disabled(1, True)
            self.assertEqual([1], result["disabled_channel_indexes"])
            self.assertEqual([1], manager.load_ui_config()["disabled_channel_indexes"])
            self.assertEqual("", manager.proxy_channels[1].desired_node_id)

            with self.assertRaises(ValueError):
                manager.switch_channel_node(1, "node-0")

            manager.set_channel_disabled(1, False)
            self.assertEqual([], manager.load_ui_config()["disabled_channel_indexes"])
        finally:
            manager.proxy_channels.clear()

    def test_switch_channel_node_validations(self) -> None:
        cfg = manager.load_ui_config()
        cfg["proxy_channel_count"] = 3
        cfg["disabled_channel_indexes"] = []
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        nodes = self.write_nodes(3)
        for node in nodes:
            node["probe_status"] = "available"
        nodes[2]["probe_status"] = "unavailable"
        manager.write_json(manager.NODES_FILE, nodes)
        manager.active_openvpn_node_id = "node-0"
        manager.proxy_channels[1] = manager.ProxyChannel(1, 7929)
        manager.proxy_channels[2] = manager.ProxyChannel(2, 7930)
        manager.proxy_channels[2].node_id = "node-1"
        try:
            with self.assertRaises(ValueError):
                manager.switch_channel_node(0, "node-1")
            with self.assertRaises(ValueError):
                manager.switch_channel_node(5, "node-1")
            with self.assertRaises(ValueError):
                manager.switch_channel_node(1, "node-0")  # used by primary
            with self.assertRaises(ValueError):
                manager.switch_channel_node(1, "node-2")  # unavailable
            with self.assertRaises(ValueError):
                manager.switch_channel_node(1, "missing")
        finally:
            manager.active_openvpn_node_id = ""
            manager.proxy_channels.clear()

    def test_channel_tunnel_starts_listener_on_its_own_device(self) -> None:
        node = self.write_nodes(1)[0]
        Path(node["config_file"]).write_text(node["config_text"], encoding="utf-8")

        class FakeProcess:
            def poll(self) -> None:
                return None

            def terminate(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                return 0

            def kill(self) -> None:
                pass

        channel = manager.ProxyChannel(1, 0)
        with (
            mock.patch.object(manager, "run_openvpn_until_ready", return_value=(True, "ok", FakeProcess())),
            mock.patch.object(manager, "setup_policy_routing", return_value=True),
            mock.patch.object(manager, "cleanup_policy_routing"),
            mock.patch.object(manager.proxy_server, "start_proxy_server"),
        ):
            manager.open_proxy_channel_tunnel(channel, node)
            self.assertIsNotNone(channel.listener)
            self.assertGreater(channel.listener.getsockname()[1], 0)
            self.assertEqual("tun1", channel.dev)
            self.assertEqual(manager.POLICY_ROUTE_TABLE + 1, channel.route_table)
            manager.stop_proxy_channel(channel)

        self.assertIsNone(channel.listener)
        self.assertEqual("idle", channel.status)

    def test_start_proxy_channels_reserves_device_indexes(self) -> None:
        with mock.patch.object(manager, "proxy_channel_worker", return_value=None):
            started = manager.start_proxy_channels(3)

        self.assertEqual(2, started)
        self.assertEqual({1, 2}, set(manager.proxy_channels))
        self.assertEqual("tun2", manager.proxy_channels[2].dev)
        with manager.test_indexes_lock:
            self.assertTrue({1, 2}.issubset(manager.active_test_indexes))
        free_index = manager.get_free_test_index()
        try:
            self.assertNotIn(free_index, (1, 2))
        finally:
            manager.release_test_index(free_index)


class CountryLocalizationTests(unittest.TestCase):
    def test_country_to_zh_prefers_iso_code(self) -> None:
        utils = manager.vpn_utils
        self.assertEqual("秘鲁", utils.country_to_zh("Peru", "PE"))
        self.assertEqual("秘鲁", utils.country_to_zh("", "PE"))
        self.assertEqual("委内瑞拉", utils.country_to_zh("Venezuela", ""))
        self.assertEqual("美国", utils.country_to_zh("United States", "US"))
        self.assertEqual("韩国", utils.country_to_zh("Korea Republic of", "KR"))
        self.assertEqual("美国", utils.country_to_zh("美国", "US"))

    def test_localize_location_replaces_country_segment(self) -> None:
        utils = manager.vpn_utils
        self.assertEqual("美国 · Georgia · Atlanta", utils.localize_location("United States · Georgia · Atlanta", "US"))
        self.assertEqual("秘鲁 · Lima", utils.localize_location("Peru  Lima", "PE"))
        self.assertEqual("日本 · 东京", utils.localize_location("日本 · 东京", "JP"))

    def test_row_to_node_uses_iso_code_for_chinese_name(self) -> None:
        node = manager.row_to_node({"IP": "1.2.3.4", "CountryShort": "PE", "CountryLong": "Peru"}, "remote 1.2.3.4 443")
        self.assertEqual("秘鲁", node["country"])


class ProxyServerConcurrencyTests(unittest.TestCase):
    def test_dns_failure_never_uses_the_system_resolver(self) -> None:
        with (
            mock.patch.object(proxy_server, "resolve_dns_over_tun0", return_value=None),
            mock.patch.object(proxy_server.socket, "getaddrinfo") as system_resolve,
        ):
            with self.assertRaisesRegex(OSError, "tun0"):
                proxy_server.create_connection(("example.test", 443))
        system_resolve.assert_not_called()

    def test_proxy_relay_preserves_half_closed_directions(self) -> None:
        client, proxy_left = socket.socketpair()
        proxy_right, server = socket.socketpair()
        with client, server, proxy_left, proxy_right:
            for sock in (client, server, proxy_left, proxy_right):
                sock.settimeout(2)
            thread = threading.Thread(target=proxy_server.relay, args=(proxy_left, proxy_right), daemon=True)
            thread.start()
            client.sendall(b"request")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(b"request", server.recv(32))
            self.assertEqual(b"", server.recv(32))
            server.sendall(b"response")
            server.shutdown(socket.SHUT_WR)
            self.assertEqual(b"response", client.recv(32))
            self.assertEqual(b"", client.recv(32))
            thread.join(2)
            self.assertFalse(thread.is_alive())

    def test_socks5_rejects_client_without_no_auth_method(self) -> None:
        class Client:
            def __init__(self):
                self.incoming = bytearray(b"\x01\x02")
                self.sent = bytearray()
                self.closed = False

            def recv(self, size):
                chunk = self.incoming[:size]
                del self.incoming[:size]
                return bytes(chunk)

            def sendall(self, data):
                self.sent.extend(data)

            def close(self):
                self.closed = True

        client = Client()
        with mock.patch.object(proxy_server, "proxy_auth_enabled", return_value=False):
            proxy_server.socks5_client(client, b"\x05")

        self.assertEqual(b"\x05\xff", bytes(client.sent))
        self.assertTrue(client.closed)

    def test_each_proxy_worker_keeps_its_accepted_socket(self) -> None:
        class Client:
            def __init__(self, name):
                self.name = name

            def close(self):
                pass

        class FakeServer:
            def __init__(self):
                self.items = [(Client("first"), ("first", 1)), (Client("second"), ("second", 2))]

            def setsockopt(self, *args):
                pass

            def bind(self, *args):
                pass

            def listen(self, *args):
                pass

            def accept(self):
                if self.items:
                    return self.items.pop(0)
                raise KeyboardInterrupt()

        class DeferredThread:
            targets = []

            def __init__(self, target, daemon=True):
                self.target = target
                self.targets.append(target)

            def start(self):
                pass

        seen = []
        semaphore = mock.Mock()
        semaphore.acquire.return_value = True
        with (
            mock.patch.object(proxy_server.socket, "socket", return_value=FakeServer()),
            mock.patch.object(proxy_server.threading, "Thread", DeferredThread),
            mock.patch.object(
                proxy_server,
                "proxy_client",
                side_effect=lambda client, address, dev="tun0", activity=None, port=None: seen.append((client.name, address[0])),
            ),
            mock.patch.object(proxy_server, "proxy_connection_sem", semaphore),
        ):
            with self.assertRaises(KeyboardInterrupt):
                proxy_server.start_proxy_server("127.0.0.1", 7928)
            for target in DeferredThread.targets:
                target()

        self.assertEqual([("first", "first"), ("second", "second")], seen)


class UiRegressionTests(unittest.TestCase):
    """V2.2.5 前端回归：断点、弹窗结构、暗色控件、国旗代码。"""

    def test_channel_row_uses_minmax_and_wider_breakpoint(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn("grid-template-columns: minmax(118px, 148px)", html)
        self.assertNotIn("142px 190px 178px", html)
        self.assertIn("@media (max-width: 1080px)", html)
        # 状态列不再逐字折行
        self.assertIn(".proxy-channel-list .channel-status", html)
        self.assertIn("text-overflow: ellipsis", html)

    def test_gateway_modal_has_single_close_button_and_balanced_markup(self) -> None:
        html = manager.INDEX_HTML
        start = html.index('<div id="gateway_modal"')
        end = html.index('<div id="logs_modal"')
        block = html[start:end]
        self.assertEqual(1, block.count('class="dialog-close"'))
        self.assertNotIn('>关闭</button>\n      </div>\n    </div>\n  </div>\n  <div id="logs_modal"', block)
        # 底部关闭按钮必须在 modal-content 里：出现后仍要有两个 </div> 收尾
        self.assertIn('class="btn-secondary" onclick="closeGatewayModal()"', block)
        self.assertEqual(block.count("<div"), block.count("</div>"))

    def test_every_modal_uses_the_same_close_button(self) -> None:
        html = manager.INDEX_HTML
        self.assertNotIn('onclick="hideModal(\'about_modal\')">关闭</button>', html)
        self.assertGreaterEqual(html.count('class="dialog-close"'), 9)
        self.assertIn(".dialog-close {", html)

    def test_dark_native_controls_and_flag_codes(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn("appearance: none", html)          # 自绘复选框
        self.assertIn("scrollbar-color", html)           # 深色滚动条
        self.assertIn("color-scheme: dark", html)
        self.assertNotIn("127397", html)                 # 不再拼区域指示符 emoji
        self.assertIn("return /^[A-Z]{2}$/.test(code) ? code : \"\";", html)

    def test_option_group_is_two_by_two(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn("grid-template-columns: repeat(2, minmax(0, 1fr))", html)
        self.assertNotIn("repeat(auto-fit, minmax(110px, 1fr))", html)

    def test_test_proxy_reports_failure_and_retries_proxy_errors(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn('id="gateway_probe_status"', html)
        self.assertIn("setGatewayProbeStatus(e.message", html)
        self.assertIn("async function fetchPanel(", html)
        self.assertIn("[400, 502, 503, 504]", html)

    def test_update_check_error_not_double_prefixed(self) -> None:
        html = manager.INDEX_HTML
        self.assertNotIn('setUpdateStatus("检查更新失败：" +', html)
        self.assertIn("反向代理返回了 HTML 错误页", html)

    def test_unavailable_rows_cannot_switch(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn('const unavailable = !inUse && status === "unavailable";', html)
        self.assertIn("channelActionInFlight >= 0 || unavailable", html)
        self.assertIn("usedByChannel.has(n.id)", html)

    def test_mobile_node_table_turns_into_cards(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn("grid-template-areas: \"node node action\" \"state latency action\";", html)
        self.assertIn("@media (max-width: 560px)", html)

    def test_uses_https_recognizes_server_tls(self) -> None:
        class _FakeServer:
            tls_enabled = False
        handler = manager.Handler.__new__(manager.Handler)
        handler.server = _FakeServer()
        self.assertFalse(handler.uses_https())
        handler.server.tls_enabled = True
        self.assertTrue(handler.uses_https())


class ChannelProfileTests(unittest.TestCase):
    def test_profiles_normalize_and_whitelist(self) -> None:
        raw = {
            "1": {"alias": "日本-电商★", "force_country": "JP", "routing_ip_type": "residential", "node_tag": "japan", "prefer": "score"},
            "2": {"alias": "x", "force_country": "JP", "routing_ip_type": "bogus", "node_tag": "", "prefer": "bogus"},
            "0": {"alias": "主通道", "force_country": "KR"},
            "9": {"alias": "超出条数不应保留"},
        }
        profiles = manager.normalize_channel_profiles(raw, 3)
        self.assertIn("1", profiles)
        p1 = profiles["1"]
        self.assertEqual("日本-电商", p1["alias"])
        self.assertEqual("JP", p1["force_country"])
        self.assertEqual("residential", p1["routing_ip_type"])
        self.assertEqual("japan", p1["node_tag"])
        self.assertEqual("score", p1["prefer"])
        self.assertEqual("", profiles["2"]["routing_ip_type"])
        self.assertEqual("", profiles["2"]["prefer"])
        self.assertIn("0", profiles)
        self.assertEqual("主通道", profiles["0"]["alias"])
        self.assertNotIn("9", profiles)

    def test_get_profile_defaults(self) -> None:
        prof = manager.get_channel_profile(3, {})
        self.assertEqual("", prof["alias"])
        self.assertEqual("", prof["force_country"])
        self.assertEqual("", prof["routing_ip_type"])
        self.assertEqual("", prof["node_tag"])
        self.assertEqual("", prof["prefer"])
        self.assertEqual(0, prof["rotate_interval_minutes"])

    def test_rotate_interval_normalization(self) -> None:
        self.assertEqual(0, manager.normalize_rotate_minutes(0))
        self.assertEqual(0, manager.normalize_rotate_minutes(-7))
        self.assertEqual(0, manager.normalize_rotate_minutes("abc"))
        self.assertEqual(0, manager.normalize_rotate_minutes(None))
        self.assertEqual(5, manager.normalize_rotate_minutes(2))
        self.assertEqual(1440, manager.normalize_rotate_minutes(99999))
        self.assertEqual(30, manager.normalize_rotate_minutes("30"))
        raw = {"1": {"rotate_interval_minutes": "25"}}
        profiles = manager.normalize_channel_profiles(raw, 3)
        self.assertEqual(25, profiles["1"]["rotate_interval_minutes"])
        raw2 = {"1": {"rotate_interval_minutes": 4}}
        self.assertEqual(5, manager.normalize_channel_profiles(raw2, 3)["1"]["rotate_interval_minutes"])

    def test_manual_blacklist_persists_until_removed(self) -> None:
        node = {"id": "JP_1.2.3.4_1194_tcp", "ip": "1.2.3.4", "country": "Japan"}
        manager.mark_blacklisted(node, "手动拉黑", manual=True)
        self.assertIn("JP_1.2.3.4_1194_tcp", manager.load_blacklist())
        entries = manager.blacklist_entries()
        self.assertEqual(1, len(entries))
        self.assertTrue(entries[0]["manual"])
        self.assertEqual(0, entries[0]["until"])

        manager.unblacklist_node("JP_1.2.3.4_1194_tcp")
        self.assertNotIn("JP_1.2.3.4_1194_tcp", manager.load_blacklist())
        self.assertEqual([], manager.blacklist_entries())

    def test_auto_blacklist_entry_expires(self) -> None:
        node = {"id": "KR_5.6.7.8_995_udp", "ip": "5.6.7.8", "country": "Korea"}
        manager.mark_blacklisted(node, "代理连通性检测失败", manual=False)
        self.assertIn("KR_5.6.7.8_995_udp", manager.load_blacklist())
        # 把到期时间拨到过去，重新加载应被自动剔除。
        bl = manager.load_blacklist()
        bl["KR_5.6.7.8_995_udp"]["until"] = 1.0
        manager.write_json(manager.BLACKLIST_FILE, bl)
        self.assertNotIn("KR_5.6.7.8_995_udp", manager.load_blacklist())

    def test_update_credentials_requires_current_password(self) -> None:
        cfg = manager.load_ui_config()
        manager.auth_store.set_password(cfg, "Audit-Pass-42")
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            port = server.server_address[1]
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
            try:
                data = json.dumps({"username": cfg["username"], "password": "Audit-Pass-42"})
                conn.request("POST", f"/{cfg['secret_path']}/api/login", data, {"Content-Type": "application/json"})
                response = conn.getresponse()
                response.read()
                cookie = response.getheader("Set-Cookie").split(";", 1)[0]
                path = f"/{cfg['secret_path']}/api/update_credentials"
                payload = {"username": cfg["username"], "port": cfg["port"], "secret_path": cfg["secret_path"]}
                headers = {"Content-Type": "application/json", "Cookie": cookie}
                for body in (payload, {**payload, "current_password": "wrong"}):
                    conn.request("POST", path, json.dumps(body), headers)
                    response = conn.getresponse()
                    response.read()
                    self.assertEqual(403, response.status, body)
                # 被拒绝的请求不能改动任何凭据
                self.assertTrue(manager.auth_store.verify_password(manager.load_ui_config(), "Audit-Pass-42"))
            finally:
                conn.close()
                server.shutdown()
                worker.join(2)

    def test_security_headers_cover_csp_and_permissions_policy(self) -> None:
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            port = server.server_address[1]
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                cfg = manager.load_ui_config()
                conn.request("GET", f"/{cfg['secret_path']}/")
                response = conn.getresponse()
                response.read()
                csp = response.getheader("Content-Security-Policy")
                self.assertTrue(csp)
                self.assertIn("default-src 'self'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertIn("object-src 'none'", csp)
                self.assertIn("camera=()", response.getheader("Permissions-Policy"))
                self.assertEqual("same-origin", response.getheader("Cross-Origin-Opener-Policy"))
                self.assertEqual("same-origin", response.getheader("Cross-Origin-Resource-Policy"))
            finally:
                conn.close()
                server.shutdown()
                worker.join(2)

    def test_nodes_api_recomputes_blacklisted_count(self) -> None:
        cfg = manager.load_ui_config()
        manager.auth_store.set_password(cfg, "Audit-Pass-42")
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        manager.write_json(manager.NODES_FILE, [{"id": "node-0", "ip": "192.0.2.1", "remote_port": 1194, "probe_status": "available", "active": False}])
        manager.clear_blacklist()
        manager.set_state(blacklisted_nodes=7)  # 故意留一个过期计数
        with manager.DualStackHTTPServer(("127.0.0.1", 0), manager.Handler) as server:
            port = server.server_address[1]
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                data = json.dumps({"username": cfg["username"], "password": "Audit-Pass-42"})
                conn.request("POST", f"/{cfg['secret_path']}/api/login", data, {"Content-Type": "application/json"})
                response = conn.getresponse()
                response.read()
                cookie = response.getheader("Set-Cookie").split(";", 1)[0]
                conn.request("GET", f"/{cfg['secret_path']}/api/nodes", headers={"Cookie": cookie})
                response = conn.getresponse()
                body = json.loads(response.read().decode("utf-8"))
                self.assertEqual(0, body["state"]["blacklisted_nodes"])
            finally:
                conn.close()
                server.shutdown()
                worker.join(2)

    def test_metric_alerts_use_relative_timestamps(self) -> None:
        manager.mark_blacklisted({"id": "A_1.1.1.1_tcp", "ip": "1.1.1.1"}, "手动拉黑", manual=True)
        manager.mark_blacklisted({"id": "B_2.2.2.2_tcp", "ip": "2.2.2.2"}, "失败", manual=False)
        self.assertEqual(2, len(manager.load_blacklist()))
        manager.clear_blacklist()
        self.assertEqual({}, manager.load_blacklist())
        self.assertEqual([], manager.blacklist_entries())

    def test_node_tag_match(self) -> None:
        node = {"id": "KR_1", "ip": "1.2.3.4", "country": "Korea", "country_short": "KR"}
        self.assertTrue(manager.node_matches_tag(node, "kr"))
        self.assertTrue(manager.node_matches_tag(node, "1.2.3.4"))
        self.assertFalse(manager.node_matches_tag(node, "jp"))

    def test_effective_config_inherits_global_when_profile_empty(self) -> None:
        ui_cfg = {
            "routing_mode": "favorites",
            "force_country": "KR",
            "routing_ip_type": "hosting",
            "favorite_node_ids": ["node-a"],
            "fixed_node_id": "node-a",
            "channel_profiles": {},
        }
        eff, _prof, independent = manager.effective_channel_config(1, ui_cfg)
        self.assertFalse(independent)
        self.assertEqual(eff["routing_mode"], "favorites")
        self.assertEqual(eff["force_country"], "KR")
        self.assertEqual(eff["routing_ip_type"], "hosting")
        self.assertEqual(eff["favorite_node_ids"], ["node-a"])

    def test_effective_config_independent_country_detaches_global_favorites(self) -> None:
        ui_cfg = {
            "routing_mode": "favorites",
            "force_country": "KR",
            "routing_ip_type": "hosting",
            "favorite_node_ids": ["node-a"],
            "fixed_node_id": "node-a",
            "channel_profiles": {
                "2": {"alias": "", "force_country": "JP", "routing_ip_type": "", "node_tag": "", "prefer": ""}
            },
        }
        eff, _prof, independent = manager.effective_channel_config(2, ui_cfg)
        self.assertTrue(independent)
        self.assertEqual(eff["routing_mode"], "fixed_region")
        self.assertEqual(eff["force_country"], "JP")
        self.assertEqual(eff["favorite_node_ids"], [])
        self.assertNotIn("fixed_node_id", eff)

    def test_effective_config_ip_only_resets_region_to_auto(self) -> None:
        ui_cfg = {
            "routing_mode": "fixed_region",
            "force_country": "KR",
            "routing_ip_type": "all",
            "channel_profiles": {
                "1": {"alias": "", "force_country": "", "routing_ip_type": "residential", "node_tag": "", "prefer": ""}
            },
        }
        eff, _prof, independent = manager.effective_channel_config(1, ui_cfg)
        self.assertTrue(independent)
        self.assertEqual(eff["routing_mode"], "auto")
        self.assertEqual(eff["force_country"], "")
        self.assertEqual(eff["routing_ip_type"], "residential")

    def test_channel_validation_rejects_wrong_country_tag_and_non_favorite(self) -> None:
        kr_node = {"id": "KR_1", "ip": "1.2.3.4", "country": "Korea", "country_short": "KR", "ip_type": "hosting"}
        jp_node = {"id": "JP_1", "ip": "5.6.7.8", "country": "Japan", "country_short": "JP", "ip_type": "hosting"}

        region_cfg = {"channel_profiles": {"1": {"force_country": "JP", "routing_ip_type": "", "node_tag": "", "prefer": ""}}}
        with self.assertRaises(RuntimeError):
            manager.validate_channel_node_allowed(kr_node, 1, region_cfg)
        manager.validate_channel_node_allowed(jp_node, 1, region_cfg)

        tag_cfg = {"channel_profiles": {"1": {"force_country": "", "routing_ip_type": "", "node_tag": "jp", "prefer": ""}}}
        with self.assertRaises(RuntimeError):
            manager.validate_channel_node_allowed(kr_node, 1, tag_cfg)

        fav_cfg = {"routing_mode": "favorites", "favorite_node_ids": ["JP_1"], "channel_profiles": {}}
        manager.validate_channel_node_allowed(jp_node, 1, fav_cfg)
        with self.assertRaises(RuntimeError):
            manager.validate_channel_node_allowed(kr_node, 1, fav_cfg)

    def test_activity_registry_isolated_by_port(self) -> None:
        a = proxy_server.register_channel_activity(7941)
        a["last_traffic"] = 123.0
        self.assertEqual(123.0, proxy_server.channel_activity(7941)["last_traffic"])
        self.assertEqual(0.0, proxy_server.channel_activity(7942)["last_traffic"])

    def test_policy_modal_markup(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn('id="channel_policy_modal"', html)
        self.assertIn("saveChannelProfile", html)
        self.assertIn("channel-alias-tag", html)
        self.assertIn("./api/update_channel_profile", html)


class ProxyAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.patchers = [
            mock.patch.object(manager, "DATA_DIR", Path(self.temp_dir.name)),
        ]
        for patcher in self.patchers:
            patcher.start()
        manager.ensure_dirs()
        self._saved_active_node = manager.active_openvpn_node_id

    def tearDown(self) -> None:
        manager.active_openvpn_node_id = self._saved_active_node
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.temp_dir.cleanup()

    def test_save_open_requires_username_and_password(self) -> None:
        with self.assertRaises(ValueError):
            manager.save_channel_auth(0, True, "", "secret")
        with self.assertRaises(ValueError):
            manager.save_channel_auth(0, True, "user1", "")

    def test_verify_roundtrip_and_closed_rejects_external(self) -> None:
        manager.save_channel_auth(0, True, "user1", "S3cret!pass")
        self.assertTrue(manager.verify_channel_auth(0, "user1", "S3cret!pass"))
        self.assertFalse(manager.verify_channel_auth(0, "user1", "wrong"))
        self.assertFalse(manager.verify_channel_auth(0, "other", "S3cret!pass"))
        # 未开放公网的通道，外地一律拒绝（回环由 proxy_server 短路）。
        self.assertFalse(manager.verify_channel_auth(5, "anyone", "anything"))

        # 关闭公网后不校验任何凭据，外地来源被拒。
        manager.save_channel_auth(0, False, "user1", "")
        self.assertFalse(manager.verify_channel_auth(0, "anyone", "anything"))

    def test_channel_password_not_stored_in_plaintext(self) -> None:
        manager.save_channel_auth(0, True, "user1", "S3cret!pass")
        cfg = json.loads((manager.DATA_DIR / "ui_auth.json").read_text(encoding="utf-8"))
        entry = cfg["channel_proxy_auth"]["0"]
        self.assertNotIn("password", entry)
        self.assertTrue(entry.get("password_hash"))
        # 回读配置不返回明文字段。
        auth = manager.get_channel_auth_config(0)
        self.assertNotIn("password", auth)
        self.assertTrue(auth["password_set"])
        # 留空口令再次保存应沿用原哈希，校验仍通过，且不落明文。
        manager.save_channel_auth(0, True, "user1", "")
        self.assertTrue(manager.verify_channel_auth(0, "user1", "S3cret!pass"))
        cfg2 = json.loads((manager.DATA_DIR / "ui_auth.json").read_text(encoding="utf-8"))
        self.assertNotIn("password", cfg2["channel_proxy_auth"]["0"])

    def test_provider_integration_with_proxy_server(self) -> None:
        port = manager.LOCAL_PROXY_PORT
        manager.save_channel_auth(0, True, "proxyuser", "proxy-pass-123")
        proxy_server.set_proxy_auth_provider(manager._proxy_auth_provider)
        try:
            self.assertTrue(proxy_server.proxy_auth_enabled(port))
            self.assertTrue(proxy_server.check_credentials("proxyuser", "proxy-pass-123", "203.0.113.9", port))
            self.assertFalse(proxy_server.check_credentials("proxyuser", "nope", "203.0.113.9", port))
            manager.save_channel_auth(0, False, "proxyuser", "")
            # 未开放公网：仍标记需要鉴权，外地来源被兜底拒绝。
            self.assertTrue(proxy_server.proxy_auth_enabled(port))
            self.assertFalse(proxy_server.check_credentials(None, None, "203.0.113.9", port))
        finally:
            proxy_server.set_proxy_auth_provider(None)

    def test_loopback_source_bypasses_proxy_auth(self) -> None:
        port = manager.LOCAL_PROXY_PORT
        manager.save_channel_auth(0, True, "proxyuser", "proxy-pass-123")
        proxy_server.set_proxy_auth_provider(manager._proxy_auth_provider)
        try:
            self.assertTrue(proxy_server.proxy_auth_enabled(port))
            # 回环地址免账号密码直连。
            self.assertTrue(proxy_server.check_credentials(None, None, "127.0.0.1", port))
            self.assertTrue(proxy_server.check_credentials(None, None, "::1", port))
            self.assertTrue(proxy_server.proxy_auth_required("127.0.0.1", port) is False)
            self.assertTrue(proxy_server.proxy_auth_required("::1", port) is False)
            # 外地 IP 仍需校验凭据。
            self.assertFalse(proxy_server.check_credentials(None, None, "203.0.113.9", port))
            self.assertTrue(proxy_server.proxy_auth_required("203.0.113.9", port))
            self.assertTrue(proxy_server.check_credentials("proxyuser", "proxy-pass-123", "203.0.113.9", port))
        finally:
            proxy_server.set_proxy_auth_provider(None)

    def test_allowlist_allows_listed_and_blocks_other(self) -> None:
        port = manager.LOCAL_PROXY_PORT
        manager.save_channel_auth(0, True, "proxyuser", "proxy-pass-123", "203.0.113.10, 198.51.100.0/24")
        proxy_server.set_proxy_auth_provider(manager._proxy_auth_provider)
        try:
            # 列内 IP 命中白名单，仍需账号口令；口令正确放行。
            self.assertTrue(proxy_server.check_credentials("proxyuser", "proxy-pass-123", "203.0.113.10", port))
            self.assertTrue(proxy_server.check_credentials("proxyuser", "proxy-pass-123", "198.51.100.7", port))
            # 列外 IP 直接拒绝，即使口令正确。
            self.assertFalse(proxy_server.check_credentials("proxyuser", "proxy-pass-123", "203.0.113.99", port))
            # 回环始终免密。
            self.assertTrue(proxy_server.check_credentials(None, None, "127.0.0.1", port))
        finally:
            proxy_server.set_proxy_auth_provider(None)

    def test_empty_allowlist_disables_source_restriction(self) -> None:
        port = manager.LOCAL_PROXY_PORT
        manager.save_channel_auth(0, True, "proxyuser", "proxy-pass-123", "")
        proxy_server.set_proxy_auth_provider(manager._proxy_auth_provider)
        try:
            self.assertTrue(proxy_server.check_credentials("proxyuser", "proxy-pass-123", "203.0.113.9", port))
            self.assertFalse(proxy_server.check_credentials("proxyuser", "nope", "203.0.113.9", port))
        finally:
            proxy_server.set_proxy_auth_provider(None)

    def test_invalid_allowlist_entry_rejected(self) -> None:
        with self.assertRaises(ValueError):
            manager.save_channel_auth(0, True, "user1", "secret", "not-an-ip")
        with self.assertRaises(ValueError):
            manager.save_channel_auth(0, True, "user1", "secret", "203.0.113.10/33")

    def test_allowlist_persisted_and_returned(self) -> None:
        manager.save_channel_auth(0, True, "user1", "secret", ["203.0.113.10", "198.51.100.0/24"])
        auth = manager.get_channel_auth_config(0)
        self.assertEqual(auth["allow_ips"], ["203.0.113.10/32", "198.51.100.0/24"])

    def test_channel_index_looks_up_by_local_port(self) -> None:
        ch = manager.ProxyChannel(1, manager.LOCAL_PROXY_PORT + 1)
        manager.proxy_channels[1] = ch
        try:
            self.assertEqual(manager._channel_index_for_port(manager.LOCAL_PROXY_PORT + 1), 1)
            self.assertEqual(manager._channel_index_for_port(manager.LOCAL_PROXY_PORT), 0)
            self.assertEqual(manager._channel_index_for_port(59999), -1)
        finally:
            manager.proxy_channels.clear()

    def test_bind_host_follows_channel_external(self) -> None:
        manager.save_channel_auth(0, False, "", "")
        self.assertEqual(manager.channel_bind_host(0), manager.LOCAL_PROXY_HOST)
        manager.save_channel_auth(0, True, "user1", "S3cret!pass")
        self.assertEqual(manager.channel_bind_host(0), "0.0.0.0")

    def test_closed_channel_rejects_external_but_allows_loopback(self) -> None:
        port = manager.LOCAL_PROXY_PORT
        # 未开放公网的通道：外地被拒，回环仍免密。
        proxy_server.set_proxy_auth_provider(manager._proxy_auth_provider)
        try:
            self.assertTrue(proxy_server.proxy_auth_required("203.0.113.9", port))
            self.assertFalse(proxy_server.check_credentials(None, None, "203.0.113.9", port))
            self.assertTrue(proxy_server.check_credentials(None, None, "127.0.0.1", port))
        finally:
            proxy_server.set_proxy_auth_provider(None)

    def test_get_only_endpoints_live_in_do_get(self) -> None:
        get_src = inspect.getsource(manager.Handler.do_GET)
        post_src = inspect.getsource(manager.Handler.do_POST)
        self.assertIn('effective_path == "/api/blacklist"', get_src)
        self.assertIn('effective_path == "/api/channel_auth"', get_src)
        self.assertNotIn('effective_path == "/api/blacklist"', post_src)
        self.assertNotIn('effective_path == "/api/channel_auth"', post_src)

    def test_channel_auth_modal_markup(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn('id="channel_auth_modal"', html)
        self.assertIn("randomChannelAuthCredentials", html)
        self.assertIn("toggleChannelAuthPasswordVisibility", html)
        self.assertIn('id="na_pw_toggle"', html)
        self.assertIn('id="na_allow_ips"', html)
        self.assertIn("./api/channel_auth_save", html)
        # 旧的全局公网总开关已下放到通道级；高位外网端口已移除。
        self.assertNotIn('id="net_proxy_external"', html)
        self.assertNotIn("external_port", html)
        # 接入地址主机取面板访问地址（公网 IP/域名）。
        self.assertIn("channelAuthHost", html)
        self.assertIn("formatUrlHost(window.location.hostname", html)
        # 旧的节点详情凭据入口与节点级端点已移除。
        self.assertNotIn('id="detail_auth"', html)
        self.assertNotIn("./api/node_auth", html)


class GatewayDiagnosticsTest(unittest.TestCase):
    """网关自检：通道心跳与网卡信息（原流量统计已下线）。"""

    def setUp(self) -> None:
        self.port = 47921
        proxy_server._activity_by_port.pop(self.port, None)

    def tearDown(self) -> None:
        proxy_server._activity_by_port.pop(self.port, None)

    def test_activity_keeps_liveness_without_byte_counters(self) -> None:
        activity = proxy_server.register_channel_activity(self.port)
        activity["connected"] = 1
        activity["last_conn"] = 1000.0

        snap = proxy_server.channel_activity(self.port)
        self.assertEqual(snap["connected"], 1)
        self.assertGreater(snap["started_at"], 0)
        for removed in ("total_conn", "rx_bytes", "tx_bytes"):
            self.assertNotIn(removed, snap)
        self.assertFalse(hasattr(proxy_server, "reset_channel_traffic"))

    def test_heartbeat_shape_for_primary_channel(self) -> None:
        proxy_server.register_channel_activity(self.port)
        heartbeat = manager._channel_heartbeat(self.port, True)
        for key in ("last_at", "age_seconds", "check_interval_seconds", "online"):
            self.assertIn(key, heartbeat)
        self.assertEqual(heartbeat["check_interval_seconds"], manager.CHECK_INTERVAL_SECONDS)
        self.assertEqual(heartbeat["online"], 0)

    def test_heartbeat_prefers_channel_health_time(self) -> None:
        proxy_server._activity_by_port.pop(self.port, None)
        heartbeat = manager._channel_heartbeat(self.port, False, healthy_at=12345.0)
        self.assertEqual(heartbeat["last_at"], 12345)
        self.assertEqual(heartbeat["check_interval_seconds"], 0)

    def test_nic_payload_contains_tunnel_and_uplink(self) -> None:
        nic = manager._channel_nic("tun0")
        self.assertEqual(set(nic), {"tunnel", "uplink"})
        self.assertEqual(nic["tunnel"]["name"], "tun0")
        for dev in (nic["tunnel"], nic["uplink"]):
            for key in ("name", "ip", "state", "mtu"):
                self.assertIn(key, dev)

    def test_net_dev_info_missing_interface_is_empty(self) -> None:
        info = manager._net_dev_info("")
        self.assertEqual(info["name"], "")
        self.assertEqual(info["ip"], "")
        self.assertEqual(info["mtu"], 0)

    def test_gateway_status_has_no_traffic_stats(self) -> None:
        self.assertFalse(hasattr(manager, "_channel_traffic_stats"))
        self.assertNotIn("channel_traffic_reset", manager.INDEX_HTML)

    def test_gateway_card_is_single_detail_line(self) -> None:
        # 网关自检卡片只保留「名称 + 状态徽章 + 一行详情」，不再有独立的心跳/网卡两行。
        for removed in ("formatHeartbeat", "formatNic", "心跳：", "网卡：", "巡检周期", "在线 "):
            self.assertNotIn(removed, manager.INDEX_HTML)


class WebErrorSanitizeTest(unittest.TestCase):
    def _handler(self):
        return manager.Handler.__new__(manager.Handler)

    def test_value_error_message_passthrough(self) -> None:
        h = self._handler()
        self.assertEqual(h._safe_error(ValueError("端口被占用")), "端口被占用")

    def test_internal_error_masked(self) -> None:
        h = self._handler()
        message = h._safe_error(OSError("打开 /etc/secrets/xxx 失败"))
        self.assertNotIn("/etc/secrets", message)
        self.assertNotIn("xxx", message)
        self.assertIn("内部错误", message)

    def test_version_string_hides_runtime(self) -> None:
        h = self._handler()
        label = h.version_string()
        self.assertNotIn("Python", label)
        self.assertNotIn("BaseHTTP", label)


def _http_error(code: int, retry_after: int | None = None) -> urllib.error.HTTPError:
    headers = http.client.HTTPMessage()
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return urllib.error.HTTPError("http://mirror", code, "msg", headers, None)


class MirrorFetchRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sleep_patch = mock.patch.object(mirror.time, "sleep")
        self.sleep = self.sleep_patch.start()
        self.addCleanup(self.sleep_patch.stop)

    def test_retryable_status_and_network_errors(self) -> None:
        self.assertTrue(mirror._is_retryable(_http_error(429)))
        self.assertTrue(mirror._is_retryable(_http_error(503)))
        self.assertFalse(mirror._is_retryable(_http_error(404)))
        self.assertFalse(mirror._is_retryable(_http_error(403)))
        self.assertTrue(mirror._is_retryable(urllib.error.URLError("dns")))
        self.assertTrue(mirror._is_retryable(socket.timeout()))

    def test_retries_transient_failure_then_succeeds(self) -> None:
        calls = {"n": 0}

        def fake(url: str, timeout: int) -> str:
            calls["n"] += 1
            if calls["n"] == 1:
                raise _http_error(503)
            return "OK"

        with mock.patch.object(mirror, "fetch_snapshot", side_effect=fake) as fetch:
            result = mirror.fetch_snapshot_with_retry("u", 20)
        self.assertEqual(result, "OK")
        self.assertEqual(fetch.call_count, 2)
        self.sleep.assert_called_once_with(5)

    def test_non_retryable_fails_immediately(self) -> None:
        with mock.patch.object(mirror, "fetch_snapshot", side_effect=_http_error(404)) as fetch:
            with self.assertRaises(urllib.error.HTTPError):
                mirror.fetch_snapshot_with_retry("u", 20)
        self.assertEqual(fetch.call_count, 1)
        self.sleep.assert_not_called()

    def test_exhausts_retries_on_retryable_failure(self) -> None:
        with mock.patch.object(mirror, "fetch_snapshot", side_effect=_http_error(503)) as fetch:
            with self.assertRaises(urllib.error.HTTPError):
                mirror.fetch_snapshot_with_retry("u", 20, attempts=3)
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)
        self.sleep.assert_any_call(5)
        self.sleep.assert_any_call(10)

    def test_retry_after_header_honored(self) -> None:
        with mock.patch.object(mirror, "fetch_snapshot", side_effect=_http_error(429, 12)) as fetch:
            with self.assertRaises(urllib.error.HTTPError):
                mirror.fetch_snapshot_with_retry("u", 20, attempts=2)
        self.assertEqual(fetch.call_count, 2)
        self.sleep.assert_any_call(12)


if __name__ == "__main__":
    unittest.main()
