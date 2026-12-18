#!/usr/bin/env python3
import base64
import copy
import ipaddress
import json
import os
import random
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FutureTimeoutError
from datetime import datetime
from threading import Lock
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# --- Таймауты и лимиты ---
TIMEOUT_PER_URL = float(os.environ.get("TIMEOUT_PER_URL", "6"))
MAX_TCP_PING_MS = float(os.environ.get("MAX_TCP_PING_MS", "1800"))
TCP_PING_TIMEOUT = float(os.environ.get("TCP_PING_TIMEOUT", "1.5"))
SPEEDTEST_TIMEOUT = float(os.environ.get("SPEEDTEST_TIMEOUT", "7"))

LTE_TIMEOUT_PER_URL = float(os.environ.get("LTE_TIMEOUT_PER_URL", "15"))
LTE_MAX_TCP_PING_MS = float(os.environ.get("LTE_MAX_TCP_PING_MS", "12000"))
LTE_TCP_PING_TIMEOUT = float(os.environ.get("LTE_TCP_PING_TIMEOUT", "2.5"))
LTE_SPEEDTEST_TIMEOUT = float(os.environ.get("LTE_SPEEDTEST_TIMEOUT", "16"))

STAGE_FETCH_DEADLINE = float(os.environ.get("STAGE_FETCH_DEADLINE", "90"))
STAGE_PING_DEADLINE = float(os.environ.get("STAGE_PING_DEADLINE", "120"))
STAGE_XRAY_DEADLINE = float(os.environ.get("STAGE_XRAY_DEADLINE", "420"))
STAGE_SPEED_DEADLINE = float(os.environ.get("STAGE_SPEED_DEADLINE", "240"))
MAX_XRAY_CANDIDATES = int(os.environ.get("MAX_XRAY_CANDIDATES", "350"))
MAX_SPEED_CANDIDATES = int(os.environ.get("MAX_SPEED_CANDIDATES", "80"))

OPERATOR_FILES = {
    "MTS": os.environ.get("MTS_CIDR_FILE", "mts_cidr.txt"),
    "Beeline": os.environ.get("BEELINE_CIDR_FILE", "beeline_cidr.txt"),
    "MegafonYota": os.environ.get("MEGAFON_CIDR_FILE", "megafon_cidr.txt"),
    "Tele2": os.environ.get("TELE2_CIDR_FILE", "tele2_cidr.txt"),
}

MIN_SPEED_NORMAL = float(os.environ.get("MIN_SPEED_NORMAL", "0.5"))
MIN_SPEED_OPERATOR = float(os.environ.get("MIN_SPEED_OPERATOR", "0.0"))

SOURCES_LIST_URL = os.environ.get(
    "SOURCES_LIST_URL",
    "https://raw.githubusercontent.com/bobrinaw/vlessforu/main/lol",
).strip()
FETCH_PROXY = os.environ.get("FETCH_PROXY", "").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
REPO_OWNER = os.environ.get("REPO_OWNER", "bobrinaw").strip()
REPO_NAME = os.environ.get("REPO_NAME", "vlessforu").strip()
BRANCH = os.environ.get("BRANCH", "main").strip()

# Только 4 выходных файла (без safe_* дублей)
OUTPUT_FILE = os.environ.get("OUTPUT_FILE", "working_configs.txt").strip()
HAPP_JSON_FILE = os.environ.get("HAPP_JSON_FILE", "happ_servers.json").strip()
WL_OUTPUT_FILE = os.environ.get("WL_OUTPUT_FILE", "working_wl_configs.txt").strip()
HAPP_WL_JSON_FILE = os.environ.get("HAPP_WL_JSON_FILE", "happ_wl_servers.json").strip()
LTE_FILE = os.environ.get("LTE_FILE", "lte").strip()

UPDATE_INTERVAL = int(os.environ.get("UPDATE_INTERVAL", "7200"))
SPEEDTEST_INTERVAL = int(os.environ.get("SPEEDTEST_INTERVAL", "3600"))
RUN_ONCE = os.environ.get("RUN_ONCE", "1").strip() == "1"

TEST_URLS = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
    "https://1.1.1.1/cdn-cgi/trace",
]
SPEEDTEST_URLS = [
    "https://speed.cloudflare.com/__down?bytes=2000000",
    "https://raw.githubusercontent.com/BitDoctor/speed-test-file/refs/heads/master/5mb.txt",
]
BLOCKED_COUNTRIES = {"JP", "VN", "AF", "IR", "TM", "CN", "KR"}
MIN_SUCCESS = int(os.environ.get("MIN_SUCCESS", "1"))

PING_WORKERS = int(os.environ.get("PING_WORKERS", "64"))
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "16"))
FETCH_WORKERS = int(os.environ.get("FETCH_WORKERS", "12"))
SPEEDTEST_WORKERS = int(os.environ.get("SPEEDTEST_WORKERS", "6"))
XRAY_STARTUP_TIMEOUT = float(os.environ.get("XRAY_STARTUP_TIMEOUT", "2.5"))
BLACKLIST_AGE_LIMIT = int(os.environ.get("BLACKLIST_AGE_LIMIT", str(2 * 3600)))

PANEL_TITLE = os.environ.get("PANEL_TITLE", "Tg: Vlessforu ❤️ FREE").strip()
TG_BOT_LINK = os.environ.get("TG_BOT_LINK", "https://t.me/Vlessforu/95").strip()
WEBPAGE_LINK = os.environ.get("WEBPAGE_LINK", "https://t.me/Vlessforu").strip()
EXPIRE_TIMESTAMP = int(datetime(6767, 9, 11).timestamp())
TOTAL_BYTES = 67 * 1024**4

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BLACKLIST_FILE = os.path.join(BASE_DIR, "blacklist_local.txt")
CIDR_WHITELIST_FILE = os.environ.get("CIDR_WHITELIST_FILE", "cidr_whitelist.txt")
IP_WHITELIST_FILE = os.environ.get("IP_WHITELIST_FILE", "ips_whitelist.txt")
IP_BLACKLIST_FILE = os.environ.get("IP_BLACKLIST_FILE", "ip_blacklist.txt")
DOMAIN_WHITELIST_FILE = os.environ.get("DOMAIN_WHITELIST_FILE", "white_domens.txt")
DOMAIN_BLACKLIST_FILE = os.environ.get("DOMAIN_BLACKLIST_FILE", "blacklist_domains.txt")
WS_PATCH_BLOCKLIST_FILE = os.environ.get("WS_PATCH_BLOCKLIST_FILE", "ws_patch_blocklist.txt")
YT_CIDR_FILE = os.environ.get("YT_CIDR_FILE", "yt_cidr.txt")
STATIC_HWID = "9dcd98947a040627"

_happ_routing_config = {
    "Name": "Tg: VlessForu  ",
    "GlobalProxy": "true",
    "UseChunkFiles": "true",
    "RemoteDns": "94.140.14.14",
    "DomesticDns": "77.88.8.8",
    "RemoteDNSType": "DoH",
    "RemoteDNSDomain": "https://dns.adguard-dns.com/dns-query",
    "RemoteDNSIP": "8.8.8.8",
    "DomesticDNSType": "DoH",
    "DomesticDNSDomain": "https://77.88.8.8/dns-query",
    "DomesticDNSIP": "77.88.8.8",
    "Geoipurl": "https://sub.vlessfo.ru/vlessforu/geoip.dat",
    "Geositeurl": "https://sub.vlessfo.ru/vlessforu/geosite.dat",
    "LastUpdated": "1786492800",
    "DnsHosts": {"lkfl2.nalog.ru": "213.24.64.175", "lknpd.nalog.ru": "213.24.64.181"},
    "RouteOrder": "block-proxy-direct",
    "DirectSites": [
        "geosite:private",
        "geosite:category-ru",
        "protocol:bittorrent",
        "domain:gosuslugi.ru",
        "domain:yandex.ru",
        "domain:ozon.ru",
        "domain:vk.com",
        "domain:wildberries.ru",
    ],
    "DirectIp": ["geoip:private", "89.208.85.188"],
    "ProxySites": ["geosite:telegram", "domain:vlessfo.ru"],
    "ProxyIp": [],
    "BlockSites": [],
    "BlockIp": [],
    "DomainStrategy": "IPIfNonMatch",
    "FakeDNS": "true",
}

HAPP_THEME_BASE64 = (
    "eyJiYWNrZ3JvdW5kR3JhZGllbnRSb3RhdGlvbkFuZ2xlIjo0NS4wLCJzZXJ2ZXJSb3dCYWNrZ3JvdW5kQ29sb3IiOiIjMUQyQTIwRkYiLCJzdWJzSGVhZGVyQ29sb3IiOiIjMjUzQTI3RkYiLCJwcm9maWxlV2ViUGFnZUljb25Db2xvciI6IiMwMEI4OTRGRiIsInNlbGVjdGVkU2VydmVyUm93Q29sb3IiOiIjMkE0QTMwRkYiLCJkaXNjbG9zdXJlU3ViSGVhZGVyVGV4dENvbG9yIjoiI0Q0RENEQ0ZGIiwiYnV0dG9uVGV4dENvbG9yIjoiI0ZGRkZGRkZGIiwiYnV0dG9uVGltZXJDb2xvciI6IiMwMEI4OTRGRiIsInN1YnNjcmlwdGlvbkluZm9CYWNrZ3JvdW5kQ29sb3IiOiIjMjQyQTI2RkYiLCJiYWNrZ3JvdW5kQ29sb3JzIjpbIiMwQTBBMEEiLCIjMEYwRjBGIiwiIzE0MTQxNCIsIiMxQTFBMUEiLCIjMUYxRjFGIiwiIzI0MjQyNCIsIiMyQTJBMkEiXSwiZGlzY2xvc3VyZUhlYWRlclRleHRDb2xvciI6IiNFOEU4RThGRiIsImJhY2tncm91bmRHcmFkaWVudENvbG9ySW50ZW5zaXR5IjoxLjAsImFkZGl0aW9uYWxPcHRpb25zQnV0dG9uQ29sb3IiOiIjMDBCODk0RkYiLCJidXR0b25JbWFnZVR5cGUiOiJsaWdodCIsInNlcnZlclJvd1N1YlRpdGxlVGV4dENvbG9yIjoiI0E4QjhCOEZGIiwic3VwcG9ydEljb25Db2xvciI6IiMwMEI4OTRGRiIsInRvcEJhckJ1dHRvbnNDb2xvciI6IiNENEQ4RENGQiIsInN1YnNjcmlwdGlvblRyYWZmaWNCYWNrZ3JvdW5kQ29sb3IiOiIjMkE0QTMwRkYiLCJzdWJIZWFkZXJCdXR0b25Db2xvciI6IiMwMEI4OTRGRiIsImJ1dHRvbkNvbG9yIjoiIzJBNEEzMEZGIiwicG93ZXJJY29uQ29sb3IiOiIjMDBCODk0RkYiLCJzdWJzY3JpcHRpb25JbmZvVGV4dENvbG9yIjoiI0Q0RENEQ0ZGIiwic2VydmVyUm93VGl0bGVUZXh0Q29sb3IiOiIjRThFOEU4RkYiLCJiYWNrZ3JvdW5kSW1hZ2VUeXBlIjoic3lzdGVtIiwiZWxsaXBzZUNvbG9ycyI6WyIjMDBCODk0RkYiLCIjMjNDOTVGRkYiLCIjNTBEMzBGRkYiLCIjOERBODhGRkYiXSwic2VydmVyUm93Q2hldnJvbkNvbG9yIjoiIzAwQjg5NEZGIn0="
)

blacklist_dict: dict[tuple[str, int], int] = {}
blacklist_lock = Lock()
lte_fail_counts: dict[str, int] = {}
country_cache: dict[str, tuple[str, str]] = {}
dns_cache: dict[str, Optional[str]] = {}
WHITE_CIDR_LIST: list[Any] = []
WHITE_IP_SET: set[str] = set()
STATIC_IP_BLACKLIST: list[Any] = []
WHITE_DOMAINS: set[str] = set()
BLACK_DOMAINS: set[str] = set()
WS_PATCH_BLOCKLIST: set[str] = set()
YT_CIDR_LIST: list[Any] = []
OPERATORS_CIDR: dict[str, list[Any]] = {op: [] for op in OPERATOR_FILES}
current_sources: list[str] = []
sources_lock = Lock()
_black_regex = None
_white_regexes: list[tuple[str, Any]] = []
_xray_bin_cache: Optional[str] = None
_start_mono = time.monotonic()

_session = requests.Session()
_session.headers.update(
    {
        "User-Agent": "Happ/4.1.0/Android/17860741775021899510",
        "X-Device-Locale": "ru",
        "X-Hwid": STATIC_HWID,
        "X-Device-Os": "Android",
        "X-Ver-Os": "16",
        "X-Device-Model": "Samsung",
        "Connection": "close",
    }
)
_retry_strategy = Retry(total=1, backoff_factor=0.2, status_forcelist=[429, 500, 502, 503])
_adapter = HTTPAdapter(max_retries=_retry_strategy, pool_connections=25, pool_maxsize=25)
_session.mount("http://", _adapter)
_session.mount("https://", _adapter)


def log(msg: str) -> None:
    elapsed = int(time.monotonic() - _start_mono)
    print(f"[{datetime.now().strftime('%H:%M:%S')} +{elapsed}s] {msg}", flush=True)


def find_xray_binary() -> Optional[str]:
    global _xray_bin_cache
    if _xray_bin_cache:
        return _xray_bin_cache
    candidates = [
        os.environ.get("XRAY_BIN", "").strip(),
        shutil.which("xray") or "",
        os.path.join(BASE_DIR, "xray"),
        os.path.join(os.getcwd(), "xray"),
        "/usr/local/bin/xray",
        "/usr/bin/xray",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            _xray_bin_cache = c
            return c
    return None


def resolve_host(host: Optional[str], timeout: float = 1.5) -> Optional[str]:
    if not host:
        return None
    clean_h = host.strip().strip("[]")
    try:
        ipaddress.ip_address(clean_h)
        return clean_h
    except ValueError:
        pass
    if clean_h in dns_cache:
        return dns_cache[clean_h]
    result: list[Optional[str]] = [None]

    def _target() -> None:
        try:
            result[0] = socket.gethostbyname(clean_h)
        except OSError:
            result[0] = None

    th = subprocess.threading.Thread(target=_target, daemon=True) if hasattr(subprocess, "threading") else None
    if th is None:
        import threading
        th = threading.Thread(target=_target, daemon=True)
    th.start()
    th.join(timeout=timeout)
    dns_cache[clean_h] = result[0]
    return result[0]


def country_code_to_flag(code: str) -> str:
    if not code or len(code) != 2 or not code.isalpha() or code.upper() in ("XX", "EU"):
        return "🇪🇺"
    c = code.upper()
    return chr(ord(c[0]) + 0x1F1A5) + chr(ord(c[1]) + 0x1F1A5)


def get_country(host: str) -> tuple[str, str]:
    ip = resolve_host(host) or host
    if not ip:
        return ("Европа", "EU")
    if ip in country_cache:
        return country_cache[ip]
    providers = [
        f"http://ip-api.com/json/{ip}?fields=status,country,countryCode",
        f"https://ipwho.is/{ip}",
    ]
    random.shuffle(providers)
    for url in providers:
        try:
            r = requests.get(url, timeout=2.5)
            if r.status_code == 200:
                d = r.json()
                code = str(d.get("countryCode") or d.get("country_code") or "").upper()
                name = str(d.get("country") or code or "Европа")
                if code:
                    country_cache[ip] = (name, code)
                    return country_cache[ip]
        except Exception:
            continue
    country_cache[ip] = ("Европа", "EU")
    return country_cache[ip]


def prefetch_countries_batch(hosts: list[str]) -> None:
    uniq = list(dict.fromkeys(h for h in hosts if h))
    if not uniq:
        return
    log(f"Определение локаций ({len(uniq)} серверов)...")
    with ThreadPoolExecutor(max_workers=20) as ex:
        futs = [ex.submit(get_country, h) for h in uniq]
        for fut in as_completed(futs, timeout=25):
            try:
                fut.result(timeout=3)
            except Exception:
                pass


def _load_cidr_file(path: str) -> list[Any]:
    out = []
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    try:
                        out.append(ipaddress.ip_network(s, strict=False))
                    except ValueError:
                        pass
    return out


def load_white_lists() -> None:
    global WHITE_CIDR_LIST, WHITE_IP_SET
    WHITE_CIDR_LIST = _load_cidr_file(CIDR_WHITELIST_FILE)
    WHITE_IP_SET.clear()
    if os.path.exists(IP_WHITELIST_FILE):
        with open(IP_WHITELIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    try:
                        ipaddress.ip_address(s)
                        WHITE_IP_SET.add(s)
                    except ValueError:
                        pass
    for op, filename in OPERATOR_FILES.items():
        OPERATORS_CIDR[op] = _load_cidr_file(filename)


def load_ip_blacklist() -> None:
    global STATIC_IP_BLACKLIST
    STATIC_IP_BLACKLIST = _load_cidr_file(IP_BLACKLIST_FILE)


def load_domain_lists() -> None:
    global WHITE_DOMAINS, BLACK_DOMAINS, _black_regex, _white_regexes
    WHITE_DOMAINS.clear()
    BLACK_DOMAINS.clear()
    _black_regex = None
    _white_regexes = []
    for path, target in ((DOMAIN_WHITELIST_FILE, WHITE_DOMAINS), (DOMAIN_BLACKLIST_FILE, BLACK_DOMAINS)):
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip().lower()
                    if s and not s.startswith("#"):
                        target.add(s)


def load_ws_patch_blocklist() -> None:
    global WS_PATCH_BLOCKLIST
    WS_PATCH_BLOCKLIST.clear()
    if os.path.exists(WS_PATCH_BLOCKLIST_FILE):
        with open(WS_PATCH_BLOCKLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    WS_PATCH_BLOCKLIST.add(s)


def load_yt_list() -> None:
    global YT_CIDR_LIST
    YT_CIDR_LIST = _load_cidr_file(YT_CIDR_FILE)


def _host_to_ip_obj(host: str) -> Optional[Any]:
    if not host:
        return None
    resolved = resolve_host(host)
    if not resolved:
        return None
    try:
        return ipaddress.ip_address(resolved)
    except ValueError:
        return None


def is_ip_blacklisted(host: str) -> bool:
    ip = _host_to_ip_obj(host)
    return bool(ip and any(ip in net for net in STATIC_IP_BLACKLIST))


def get_matched_white_domain(line: str) -> Optional[str]:
    global _white_regexes
    if not WHITE_DOMAINS:
        return None
    if not _white_regexes:
        for domain in sorted(WHITE_DOMAINS, key=len, reverse=True):
            pat = re.compile(r"(?<![a-zA-Z0-9-])" + re.escape(domain) + r"(?![a-zA-Z0-9-])", re.IGNORECASE)
            _white_regexes.append((domain, pat))
    for domain, pat in _white_regexes:
        if pat.search(line):
            return domain
    return None


def is_domain_blacklisted(line: str) -> bool:
    global _black_regex
    if not BLACK_DOMAINS:
        return False
    if _black_regex is None:
        sorted_domains = sorted(BLACK_DOMAINS, key=len, reverse=True)
        pat = r"(?<![a-zA-Z0-9-])(?:" + "|".join(map(re.escape, sorted_domains)) + r")(?![a-zA-Z0-9-])"
        _black_regex = re.compile(pat, re.IGNORECASE)
    return bool(_black_regex.search(line))


def clean_config_line(line: str) -> str:
    return (line or "").split("#", 1)[0].strip().rstrip(",").strip()


def extract_host_port(line: str) -> Optional[tuple[str, int]]:
    s = clean_config_line(line)
    if not s or len(s) > 8192:
        return None
    try:
        if s.lower().startswith("vmess://"):
            b64 = s[8:] + "=" * (-len(s[8:]) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            add = str(data.get("add", "")).strip().strip("[]")
            port = int(data.get("port", 443) or 443)
            return (add, port) if add and 1 <= port <= 65535 else None
        p = urlparse(s)
        if p.scheme.lower() in ("vless", "trojan") and p.hostname:
            port = int(p.port or 443)
            return (p.hostname.strip("[]"), port) if 1 <= port <= 65535 else None
    except Exception:
        return None
    return None


def get_config_operator(line: str) -> list[str]:
    hp = extract_host_port(line)
    if not hp:
        return []
    ip = _host_to_ip_obj(hp[0])
    if not ip:
        return []
    return [op for op, cidr_list in OPERATORS_CIDR.items() if any(ip in net for net in cidr_list)]


def is_white_ip(host: str) -> bool:
    if not host:
        return False
    if host in WHITE_IP_SET:
        return True
    ip = _host_to_ip_obj(host)
    return bool(ip and any(ip in net for net in WHITE_CIDR_LIST))


def is_white_config(line: str) -> bool:
    low = line.lower()
    if any(k in low for k in ("mobile", "cidr", "lte", "4g", "white", "белый", "белые")):
        return True
    if get_matched_white_domain(line) or get_config_operator(line):
        return True
    hp = extract_host_port(line)
    return bool(hp and is_white_ip(hp[0]))


def is_yt_config(line: str) -> bool:
    hp = extract_host_port(line)
    if not hp:
        return False
    ip = _host_to_ip_obj(hp[0])
    return bool(ip and any(ip in net for net in YT_CIDR_LIST))


def is_config_allowed(line: str) -> bool:
    s = clean_config_line(line)
    network, security, path = "tcp", "none", ""
    try:
        if s.lower().startswith("vmess://"):
            b64 = s[8:] + "=" * (-len(s[8:]) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            network = str(data.get("net", "tcp")).lower()
            security = "tls" if str(data.get("tls", "")).lower() in ("tls", "1", "true") else "none"
            path = str(data.get("path", ""))
        else:
            p = urlparse(s)
            q = parse_qs(p.query)
            network = (q.get("type", ["tcp"])[0] or "tcp").lower()
            security = (q.get("security", ["tls" if p.scheme.lower() == "trojan" else "none"])[0] or "none").lower()
            path = q.get("path", [""])[0]
    except Exception:
        return False
    if path and path in WS_PATCH_BLOCKLIST:
        return False
    return security in ("tls", "reality") or network == "grpc"


def _build_stream_settings(query: dict, fallback_host: str) -> dict[str, Any]:
    network = (query.get("type", ["tcp"])[0] or "tcp").lower()
    security = (query.get("security", ["none"])[0] or "none").lower()
    sni = (query.get("sni", [query.get("host", [fallback_host])[0]])[0] or fallback_host).strip()
    fp = (query.get("fp", ["chrome"])[0] or "chrome").strip()
    stream: dict[str, Any] = {"network": network}
    if security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "fingerprint": fp,
            "serverName": sni,
            "publicKey": (query.get("pbk", [""])[0] or "").strip(),
            "shortId": (query.get("sid", [""])[0] or "").strip(),
            "spiderX": (query.get("spx", ["/"])[0] or "/").strip(),
        }
    elif security == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": sni, "fingerprint": fp, "allowInsecure": False}
    if network == "ws":
        stream["wsSettings"] = {
            "path": (query.get("path", ["/"])[0] or "/").strip(),
            "headers": {"Host": (query.get("host", [sni])[0] or sni).strip()},
        }
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": (query.get("serviceName", [""])[0] or "").strip(),
            "multiMode": (query.get("mode", [""])[0] == "multi"),
        }
    elif network in ("h2", "http"):
        stream["network"] = "http"
        stream["httpSettings"] = {
            "path": (query.get("path", ["/"])[0] or "/").strip(),
            "host": [(query.get("host", [sni])[0] or sni).strip()],
        }
    elif network == "xhttp":
        xh: dict[str, Any] = {
            "path": (query.get("path", ["/"])[0] or "/").strip(),
            "host": (query.get("host", [sni])[0] or sni).strip(),
        }
        if "mode" in query:
            xh["mode"] = query["mode"][0]
        if "extra" in query:
            try:
                xh["extra"] = json.loads(unquote(query["extra"][0]))
            except Exception:
                pass
        stream["xhttpSettings"] = xh
    return stream


def _line_to_outbound(line: str, tag: str = "proxy") -> Optional[dict[str, Any]]:
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    try:
        if low.startswith("vless://"):
            p = urlparse(cleaned)
            q = parse_qs(p.query)
            host = (p.hostname or "").strip().strip("[]")
            user: dict[str, Any] = {"id": unquote(p.username or ""), "encryption": (q.get("encryption", ["none"])[0] or "none")}
            if flow := (q.get("flow", [""])[0] or "").strip():
                user["flow"] = flow
            return {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": int(p.port or 443), "users": [user]}]},
                "streamSettings": _build_stream_settings(q, host),
            }
        if low.startswith("vmess://"):
            b64 = cleaned[8:] + "=" * (-len(cleaned[8:]) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            net = str(data.get("net", "tcp") or "tcp").lower()
            host = str(data.get("add", "")).strip().strip("[]")
            sni = str(data.get("sni") or data.get("host") or host)
            stream: dict[str, Any] = {"network": net}
            if str(data.get("tls", "")).lower() in ("tls", "1", "true"):
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": sni, "fingerprint": "chrome", "allowInsecure": False}
            if net == "ws":
                stream["wsSettings"] = {"path": str(data.get("path") or "/"), "headers": {"Host": str(data.get("host") or sni)}}
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": str(data.get("path") or "")}
            elif net == "xhttp":
                stream["xhttpSettings"] = {"path": str(data.get("path") or "/"), "host": str(data.get("host") or sni)}
            return {
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": host,
                            "port": int(data.get("port", 443) or 443),
                            "users": [{"id": data.get("id"), "alterId": int(data.get("aid", 0) or 0), "security": "auto"}],
                        }
                    ]
                },
                "streamSettings": stream,
            }
        if low.startswith("trojan://"):
            p = urlparse(cleaned)
            q = parse_qs(p.query)
            if "security" not in q:
                q["security"] = ["tls"]
            host = (p.hostname or "").strip().strip("[]")
            return {
                "tag": tag,
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": int(p.port or 443), "password": unquote(p.username or "")}]},
                "streamSettings": _build_stream_settings(q, host),
            }
    except Exception:
        return None
    return None


def tcp_ping(host: str, port: int, is_lte: bool = False) -> Optional[float]:
    ip = resolve_host(host)
    if not ip:
        return None
    timeout = LTE_TCP_PING_TIMEOUT if is_lte else TCP_PING_TIMEOUT
    try:
        start = time.perf_counter()
        with socket.create_connection((ip, port), timeout=timeout):
            return (time.perf_counter() - start) * 1000.0
    except OSError:
        return None


def get_free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, proc: Optional[subprocess.Popen] = None, timeout: float = XRAY_STARTUP_TIMEOUT) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.06)
    return False


def _spawn_xray_http(outbound: dict[str, Any], http_port: int) -> tuple[Optional[subprocess.Popen], Optional[str]]:
    xray_bin = find_xray_binary()
    if not xray_bin:
        return None, None
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": http_port, "protocol": "http"}],
        "outbounds": [{**outbound, "tag": "proxy"}, {"protocol": "freedom", "tag": "direct"}],
    }
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(config, f)
            path = f.name
        proc = subprocess.Popen(
            [xray_bin, "run", "-config", path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=os.setsid,
        )
        return proc, path
    except OSError:
        return None, None


def _stop_xray(proc: Optional[subprocess.Popen], path: Optional[str]) -> None:
    if proc:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def is_blacklisted(host: str, port: int) -> bool:
    with blacklist_lock:
        ts = blacklist_dict.get((host, port))
        if ts is None:
            return False
        if int(time.time()) - ts > BLACKLIST_AGE_LIMIT:
            del blacklist_dict[(host, port)]
            return False
        return True


def add_to_blacklist_local(host: str, port: int) -> None:
    key = (host, port)
    with blacklist_lock:
        if key in blacklist_dict:
            return
        blacklist_dict[key] = int(time.time())
    try:
        with open(BLACKLIST_FILE, "a", encoding="utf-8") as f:
            f.write(f"{host}:{port}:{int(time.time())}\n")
    except OSError:
        pass


def load_blacklist() -> None:
    global blacklist_dict
    blacklist_dict = {}
    if not os.path.exists(BLACKLIST_FILE):
        return
    now = int(time.time())
    try:
        with open(BLACKLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().rsplit(":", 2)
                if len(parts) != 3:
                    continue
                h, p_s, ts_s = parts
                try:
                    p, ts = int(p_s), int(ts_s)
                except ValueError:
                    continue
                if now - ts <= BLACKLIST_AGE_LIMIT:
                    blacklist_dict[(h, p)] = ts
    except OSError:
        pass


def quick_reachability_check(line: str) -> Optional[str]:
    original = line.strip()
    hp = extract_host_port(original)
    if not hp:
        return None
    host, port = hp
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or port == 0:
        return None
    if is_ip_blacklisted(host) or is_blacklisted(host, port):
        return None
    is_lte = is_white_config(original)
    ping = tcp_ping(host, port, is_lte=is_lte)
    max_ping = LTE_MAX_TCP_PING_MS if is_lte else MAX_TCP_PING_MS
    if ping is None or ping > max_ping:
        if not is_lte:
            add_to_blacklist_local(host, port)
        return None
    return original


def test_single_config(line: str, is_from_lte_file: bool = False) -> Optional[tuple[str, float, str]]:
    original = line.strip()
    hp = extract_host_port(original)
    if not hp:
        return None
    host, port = hp
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or port == 0 or is_ip_blacklisted(host):
        return None
    if not is_from_lte_file and is_blacklisted(host, port):
        return None
    outbound = _line_to_outbound(original, "proxy")
    if not outbound:
        return None
    http_port = get_free_port()
    proc, cfg = _spawn_xray_http(outbound, http_port)
    if not proc:
        return None
    try:
        if not wait_for_port(http_port, proc):
            if not is_from_lte_file:
                add_to_blacklist_local(host, port)
            return None
        proxies = {"http": f"http://127.0.0.1:{http_port}", "https": f"http://127.0.0.1:{http_port}"}
        is_lte = is_from_lte_file or is_white_config(original)
        req_timeout = LTE_TIMEOUT_PER_URL if is_lte else TIMEOUT_PER_URL
        lats = []
        for url in TEST_URLS:
            t0 = time.perf_counter()
            try:
                r = requests.get(url, proxies=proxies, timeout=req_timeout, allow_redirects=True)
                if 200 <= r.status_code < 400:
                    lats.append((time.perf_counter() - t0) * 1000.0)
                    if len(lats) >= MIN_SUCCESS:
                        return original, statistics.mean(lats), host
            except requests.RequestException:
                continue
        if not is_from_lte_file:
            add_to_blacklist_local(host, port)
        return None
    finally:
        _stop_xray(proc, cfg)


def measure_speed_multi(line: str) -> float:
    outbound = _line_to_outbound(line, "proxy")
    if not outbound:
        return 0.0
    http_port = get_free_port()
    proc, cfg = _spawn_xray_http(outbound, http_port)
    if not proc:
        return 0.0
    try:
        if not wait_for_port(http_port, proc):
            return 0.0
        proxies = {"http": f"http://127.0.0.1:{http_port}", "https": f"http://127.0.0.1:{http_port}"}
        speeds = []
        is_lte = is_white_config(line)
        max_elapsed = LTE_SPEEDTEST_TIMEOUT if is_lte else SPEEDTEST_TIMEOUT
        for url in SPEEDTEST_URLS:
            try:
                with requests.get(url, proxies=proxies, timeout=6, stream=True) as r:
                    if r.status_code != 200:
                        continue
                    downloaded = 0
                    start = time.perf_counter()
                    for chunk in r.iter_content(chunk_size=32768):
                        if chunk:
                            downloaded += len(chunk)
                        elapsed = time.perf_counter() - start
                        if elapsed > 0.2 and downloaded >= 32768:
                            speeds.append((downloaded / (1024 * 1024) * 8) / elapsed)
                        if elapsed >= max_elapsed:
                            break
            except requests.RequestException:
                continue
        return statistics.median(speeds) if speeds else 0.0
    finally:
        _stop_xray(proc, cfg)


def fetch_configs_from_source(url: str) -> list[str]:
    proxies = {"http": FETCH_PROXY, "https": FETCH_PROXY} if FETCH_PROXY else None
    text = ""
    try:
        r = _session.get(url, timeout=(4, 10), proxies=proxies)
        if r.status_code == 200 and r.text:
            text = r.text[: 5 * 1024 * 1024].strip()
    except requests.RequestException:
        return []
    if not text:
        return []
    found = list(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", text))
    compact = "".join(text.split())
    if len(compact) > 20:
        padded = compact + "=" * (-len(compact) % 4)
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = dec(padded).decode("utf-8", errors="ignore")
                found.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", decoded))
            except Exception:
                pass
    return list(dict.fromkeys(x.strip() for x in found))


def get_sources() -> list[str]:
    global current_sources
    with sources_lock:
        proxies = {"http": FETCH_PROXY, "https": FETCH_PROXY} if FETCH_PROXY else None
        try:
            resp = _session.get(SOURCES_LIST_URL, timeout=12, proxies=proxies)
            if resp.status_code == 200:
                lines = []
                for line in resp.text.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    for part in s.split():
                        if part and not part.startswith("#"):
                            lines.append(part)
                if lines:
                    current_sources = list(dict.fromkeys(lines))
                    log(f"Загружено {len(current_sources)} источников.")
        except requests.RequestException:
            pass
        if not current_sources:
            log("Ошибка: список источников пуст.")
            sys.exit(1)
        return current_sources.copy()


def _atomic_write(path: str, content: str) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp, path)


def upload_to_github_with_retry(content: str, file_path: str) -> bool:
    if not GITHUB_TOKEN:
        return False
    url = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/contents/{file_path}"
    headers = {"Authorization": f"token {GITHUB_TOKEN}"}
    try:
        r = _session.get(url, headers=headers, timeout=12)
        sha = r.json().get("sha") if r.status_code == 200 else None
        payload: dict[str, Any] = {
            "message": f"Update {datetime.now().isoformat()}",
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "branch": BRANCH,
        }
        if sha:
            payload["sha"] = sha
        put = _session.put(url, headers=headers, json=payload, timeout=20)
        if put.status_code in (200, 201):
            log(f"GitHub обновлён: {file_path}")
            return True
    except requests.RequestException:
        pass
    return False


def build_happ_json(items: list[tuple[str, float, float, str, str, list[str]]], is_wl: bool) -> str:
    servers = []
    for line, speed, lat_ms, country, code, ops in items:
        ob = _line_to_outbound(line, "proxy")
        if not ob:
            continue
        hp = extract_host_port(line) or ("", 443)
        flag = country_code_to_flag("EU" if ops else code)
        op_str = "Все операторы" if len(ops) == len(OPERATOR_FILES) else " ".join(ops)
        remarks = (
            f"LTE {op_str} {flag} | {lat_ms:.0f}ms | {speed:.1f}Mbps"
            if op_str
            else f"{'WL ' if is_wl else ''}{country} {flag} | {lat_ms:.0f}ms | {speed:.1f}Mbps"
        )
        servers.append(
            {
                "remarks": remarks,
                "protocol": ob["protocol"],
                "address": hp[0],
                "port": hp[1],
                "latency_ms": round(lat_ms, 1),
                "speed_mbps": round(speed, 2),
                "outbound": ob,
            }
        )
    return json.dumps(
        {
            "profile-title": PANEL_TITLE + (" WL" if is_wl else ""),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "servers_count": len(servers),
            "servers": servers,
        },
        ensure_ascii=False,
        indent=2,
    )


def build_txt_subscription(items: list[tuple[str, float, float, str, str, list[str]]], is_wl: bool) -> str:
    routing_b64 = base64.b64encode(json.dumps(_happ_routing_config, separators=(",", ":")).encode("utf-8")).decode("ascii")
    out = [
        f"#profile-title: {PANEL_TITLE}{' WL' if is_wl else ''}",
        f"#color-profile: {HAPP_THEME_BASE64}",
        "#profile-update-interval: 1",
        f"#subscription-userinfo: upload=0; download=0; total={TOTAL_BYTES}; expire={EXPIRE_TIMESTAMP}",
        f"#announce: 🔥 Серверов: {len(items)} | Обновлено: {datetime.now().strftime('%d.%m.%Y %H:%M')}",
        f"#support-url: {TG_BOT_LINK}",
        f"#profile-web-page-url: {WEBPAGE_LINK}",
    ]
    for line, speed, lat_ms, country, code, ops in items:
        flag = country_code_to_flag("EU" if ops else code)
        op_str = "Все операторы" if len(ops) == len(OPERATOR_FILES) else " ".join(ops)
        yt_tag = "YT " if is_yt_config(line) else ""
        title = (
            f"LTE {yt_tag}{op_str} {flag} {speed:.1f}Mbps"
            if op_str
            else f"{yt_tag}{'WL ' if is_wl else ''}{country} {flag} {speed:.1f}Mbps"
        )
        out.append(f"{clean_config_line(line)}#{urllib.parse.quote(title, safe='')}")
    out.append("")
    out.append(f"happ://routing/onadd/{routing_b64}")
    return "\n".join(out) + "\n"


def _collect_futures_with_deadline(futures: dict, deadline_sec: float, label: str) -> list:
    done = []
    try:
        for fut in as_completed(futures, timeout=deadline_sec):
            try:
                done.append((futures[fut], fut.result(timeout=1.0)))
            except Exception:
                pass
    except FutureTimeoutError:
        log(f"[{label}] Достигнут лимит {deadline_sec:.0f}s, продолжаем с готовыми результатами.")
    return done


def run_full_update() -> list[tuple[str, float]]:
    log("Полное обновление...")
    lte_configs: list[str] = []
    if LTE_FILE and os.path.exists(LTE_FILE):
        with open(LTE_FILE, "r", encoding="utf-8", errors="ignore") as f:
            lte_configs = [l.strip() for l in f if l.strip() and not l.startswith("#") and is_config_allowed(l)]
    lte_set = set(lte_configs)

    sources = get_sources()
    raw: list[str] = list(lte_configs)
    ex_fetch = ThreadPoolExecutor(max_workers=FETCH_WORKERS)
    f_fetch = {ex_fetch.submit(fetch_configs_from_source, u): u for u in sources}
    for _src, got in _collect_futures_with_deadline(f_fetch, STAGE_FETCH_DEADLINE, "fetch"):
        if got:
            raw.extend(got)
    ex_fetch.shutdown(wait=False, cancel_futures=True)

    unique: dict[tuple[str, int], str] = {}
    for cfg in raw:
        hp = extract_host_port(cfg)
        if hp and hp not in unique and not is_domain_blacklisted(cfg) and is_config_allowed(cfg):
            unique[hp] = cfg

    configs = list(unique.values())
    log(f"Уникальных конфигов после фильтрации: {len(configs)}")

    alive = list(lte_set)
    to_ping = [c for c in configs if c not in lte_set]
    ex_ping = ThreadPoolExecutor(max_workers=PING_WORKERS)
    f_ping = {ex_ping.submit(quick_reachability_check, c): c for c in to_ping}
    for _c, res in _collect_futures_with_deadline(f_ping, STAGE_PING_DEADLINE, "ping"):
        if res:
            alive.append(res)
    ex_ping.shutdown(wait=False, cancel_futures=True)

    xray_pool = alive[:MAX_XRAY_CANDIDATES]
    log(f"Фаза Xray: {len(xray_pool)}/{len(alive)} конфигов...")
    working: list[tuple[str, float]] = []
    ex_xray = ThreadPoolExecutor(max_workers=MAX_WORKERS)
    f_xray = {ex_xray.submit(test_single_config, c, c in lte_set): c for c in xray_pool}
    for c, res in _collect_futures_with_deadline(f_xray, STAGE_XRAY_DEADLINE, "xray"):
        if res:
            working.append((res[0], res[1]))
            if c in lte_set:
                lte_fail_counts[c] = 0
        elif c in lte_set:
            lte_fail_counts[c] = lte_fail_counts.get(c, 0) + 1
    ex_xray.shutdown(wait=False, cancel_futures=True)

    log(f"Рабочих после Xray: {len(working)}")
    return working


def refresh_speed_and_publish(working_pairs: list[tuple[str, float]], is_quick_update: bool = False) -> list[tuple[str, float]]:
    if not working_pairs:
        return []
    limit = 40 if is_quick_update else MAX_SPEED_CANDIDATES
    pairs = working_pairs[:limit]
    lines_to_test = [l for l, _ in pairs]
    lat_map = dict(working_pairs)

    speeds: dict[str, float] = {}
    ex_spd = ThreadPoolExecutor(max_workers=SPEEDTEST_WORKERS)
    f_spd = {ex_spd.submit(measure_speed_multi, l): l for l in lines_to_test}
    for l, spd in _collect_futures_with_deadline(f_spd, STAGE_SPEED_DEADLINE, "speed"):
        speeds[l] = float(spd or 0.0)
    ex_spd.shutdown(wait=False, cancel_futures=True)

    hosts = [hp[0] for l in lines_to_test if (hp := extract_host_port(l))]
    prefetch_countries_batch(hosts)

    cb_items, wl_items, new_lte = [], [], []
    for l in lines_to_test:
        hp = extract_host_port(l)
        if not hp:
            continue
        country, code = get_country(hp[0])
        if code in BLOCKED_COUNTRIES:
            continue
        ops = get_config_operator(l)
        spd = speeds.get(l, 0.0)
        lat = lat_map.get(l, 1500.0)
        is_wl = bool(ops) or is_white_config(l)
        if spd < (MIN_SPEED_OPERATOR if is_wl else MIN_SPEED_NORMAL):
            continue
        entry = (l, spd, lat, country, code, ops)
        if is_wl:
            wl_items.append(entry)
            if ops:
                new_lte.append(l)
        else:
            cb_items.append(entry)

    cb_items.sort(key=lambda x: (-x[1], x[2]))
    wl_items.sort(key=lambda x: (-len(x[5]), -x[1], x[2]))

    cb_txt = build_txt_subscription(cb_items, is_wl=False)
    wl_txt = build_txt_subscription(wl_items, is_wl=True)
    cb_json = build_happ_json(cb_items, is_wl=False)
    wl_json = build_happ_json(wl_items, is_wl=True)

    _atomic_write(OUTPUT_FILE, cb_txt)
    _atomic_write(HAPP_JSON_FILE, cb_json)
    _atomic_write(WL_OUTPUT_FILE, wl_txt)
    _atomic_write(HAPP_WL_JSON_FILE, wl_json)

    if new_lte:
        _atomic_write(LTE_FILE, "\n".join(dict.fromkeys(new_lte)) + "\n")

    upload_to_github_with_retry(cb_txt, OUTPUT_FILE)
    upload_to_github_with_retry(wl_txt, WL_OUTPUT_FILE)
    upload_to_github_with_retry(cb_json, HAPP_JSON_FILE)
    upload_to_github_with_retry(wl_json, HAPP_WL_JSON_FILE)

    log(f"Сохранено: ЧБ={len(cb_items)}, БС/WL={len(wl_items)}")
    return [(x[0], x[2]) for x in (cb_items + wl_items)]


def main_loop() -> None:
    if not find_xray_binary():
        log("Ошибка: xray не найден в PATH / рядом со скриптом.")
        sys.exit(1)
    load_blacklist()
    load_white_lists()
    load_domain_lists()
    load_yt_list()
    load_ip_blacklist()
    load_ws_patch_blocklist()

    current = run_full_update()
    if current:
        current = refresh_speed_and_publish(current, is_quick_update=False)
    if RUN_ONCE:
        log("RUN_ONCE=1 — завершение.")
        return

    last_full = last_speed = time.time()
    while True:
        now = time.time()
        if now - last_full >= UPDATE_INTERVAL:
            current = run_full_update()
            if current:
                current = refresh_speed_and_publish(current, is_quick_update=False)
            last_full = last_speed = now
        elif now - last_speed >= SPEEDTEST_INTERVAL and current:
            current = refresh_speed_and_publish(current, is_quick_update=True)
            last_speed = now
        time.sleep(30)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    main_loop()
