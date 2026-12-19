#!/usr/bin/env python3
import base64
import copy
import datetime
import io
import json
import os
import random
import re
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import tempfile
import time
import urllib.parse
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from typing import Any, Optional

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- Источники и публикация ---
SOURCES_LIST_URL = os.getenv(
    "SOURCES_LIST_URL",
    "https://raw.githubusercontent.com/qw1ls/vlessqwils/refs/heads/main/sources.txt",
).strip()
SOURCES_FILE = os.getenv("SOURCES_FILE", "sources.txt").strip()
WHITELIST_URL = os.getenv("WHITELIST_URL", "").strip()
FETCH_PROXY = os.getenv("FETCH_PROXY", "").strip()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPOSITORY = os.getenv("GITHUB_REPOSITORY", "").strip()
BRANCH = os.getenv("BRANCH", "main").strip()
UPLOAD_VIA_API = os.getenv("UPLOAD_VIA_API", "0").strip() == "1"

SUB_TITLE = os.getenv("SUB_TITLE", "Pockompozop JSON t.me/qw1lsVPN").strip()
SUB_DESC = os.getenv(
    "SUB_DESC",
    "t.me/qw1lsVPN | время обновления | JSON конфигурации нужны для скрытия сервера от РКН макс не работает! | SNI - рабочие РФ сайты",
).strip()

WORKING_OUTPUT = os.getenv("OUTPUT_FILE", "working_configs.txt").strip()
SAFE_OUTPUT = os.getenv("SAFE_OUTPUT_FILE", "safe_configs.txt").strip()
HAPP_JSON_FILE = os.getenv("HAPP_JSON_FILE", "happ_servers.json").strip()
SAFE_JSON_FILE = os.getenv("SAFE_JSON_FILE", "safe_servers.json").strip()

MAX_PER_COUNTRY = int(os.getenv("MAX_PER_COUNTRY", "20"))
SECURITY_WORKERS = int(os.getenv("SECURITY_WORKERS", "14"))
SECURITY_TIMEOUT = float(os.getenv("SECURITY_TIMEOUT", "4.0"))
MAX_SAFE_LATENCY_MS = float(os.getenv("MAX_SAFE_LATENCY_MS", "2600.0"))
BLACKLIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "blacklist_local.txt")
BLACKLIST_AGE_LIMIT = int(os.getenv("BLACKLIST_AGE_LIMIT", str(45 * 60)))

# --- 3 региона РФ ---
RU_REGION_ENDPOINTS: list[tuple[str, str]] = [
    ("MSK", "https://www.mos.ru/"),
    ("SPB", "https://www.gov.spb.ru/"),
    ("EKB", "https://www.rzd.ru/"),
]
MIN_RU_REGIONS_OK = int(os.getenv("MIN_RU_REGIONS_OK", "2"))
RU_REGION_CHECK_TIMEOUT = float(os.getenv("RU_REGION_CHECK_TIMEOUT", "4.0"))

# --- SNI пул РФ ---
RU_SNI_CANDIDATES = [
    d.strip()
    for d in os.getenv(
        "RU_SNI_CANDIDATES",
        "gosuslugi.ru,yandex.ru,ozon.ru,vk.com,sberbank.ru,tbank.ru,wildberries.ru,avito.ru,rutube.ru,kinopoisk.ru,dzen.ru,mail.ru,rzd.ru,mos.ru,dns-shop.ru",
    ).split(",")
    if d.strip()
]
REALITY_SNI_EXPAND = os.getenv("REALITY_SNI_EXPAND", "1").strip() == "1"
REALITY_SNI_TOP_N = int(os.getenv("REALITY_SNI_TOP_N", "3"))
RU_SNI_PROBE_TIMEOUT = float(os.getenv("RU_SNI_PROBE_TIMEOUT", "3.0"))
REALITY_SNI_CHECK_TIMEOUT = float(os.getenv("REALITY_SNI_CHECK_TIMEOUT", "3.5"))

TAG_HANDLE = "@qw1lsVPN"
EU_FLAG = "🇪🇺"
MOBILE_WL_FLAG = "📱"
SAFE_BADGE = "🛡️ безопасный"
DISCLAIMER_SUFFIX = "автор не гарантирует ПОЛНОЙ безопасности!"

WHITE_TEST_DOMAINS = [
    "www.youtube.com",
    "discord.com",
    "web.telegram.org",
    "www.google.com",
]
WHITE_THRESHOLD = int(os.getenv("WHITE_THRESHOLD", "2"))
WHITE_DOMAIN_TIMEOUT = float(os.getenv("WHITE_DOMAIN_TIMEOUT", "4.0"))

TIMEOUT_PER_URL = float(os.getenv("TIMEOUT_PER_URL", "4.0"))
POP_APP_TIMEOUT = float(os.getenv("POP_APP_TIMEOUT", "4.5"))
TSPU_CHECK_TIMEOUT = float(os.getenv("TSPU_CHECK_TIMEOUT", "4.5"))
MAX_TSPU_LATENCY_MS = float(os.getenv("MAX_TSPU_LATENCY_MS", "3500.0"))
FIFTH_CHECK_TIMEOUT = float(os.getenv("FIFTH_CHECK_TIMEOUT", "4.0"))
MAX_PROBE_LATENCY_MS = float(os.getenv("MAX_PROBE_LATENCY_MS", "3200.0"))

MAX_TCP_PING_MS = float(os.getenv("MAX_TCP_PING_MS", "650"))
WHITE_MAX_TCP_PING_MS = float(os.getenv("WHITE_MAX_TCP_PING_MS", "1400"))
TCP_PING_TIMEOUT = max(MAX_TCP_PING_MS, WHITE_MAX_TCP_PING_MS) / 1000.0
SPEEDTEST_TIMEOUT = float(os.getenv("SPEEDTEST_TIMEOUT", "5.0"))
MIN_SPEED_MBPS = float(os.getenv("MIN_SPEED_MBPS", "1.5"))
WHITE_MIN_SPEED_MBPS = float(os.getenv("WHITE_MIN_SPEED_MBPS", "0.8"))
MAX_SANE_SPEED_MBPS = float(os.getenv("MAX_SANE_SPEED_MBPS", "1000.0"))
MIN_TRANSFER_BYTES = int(os.getenv("MIN_TRANSFER_BYTES", "262144"))
MIN_POP_APP_HITS = int(os.getenv("MIN_POP_APP_HITS", "3"))
MIN_TSPU_HITS = int(os.getenv("MIN_TSPU_HITS", "3"))
MIN_FIFTH_HITS = int(os.getenv("MIN_FIFTH_HITS", "2"))

PING_WORKERS = int(os.getenv("PING_WORKERS", "100"))
MAX_WORKERS = int(os.getenv("MAX_WORKERS", "28"))
THIRD_CHECK_WORKERS = int(os.getenv("THIRD_CHECK_WORKERS", "20"))
FOURTH_CHECK_WORKERS = int(os.getenv("FOURTH_CHECK_WORKERS", "16"))
FIFTH_CHECK_WORKERS = int(os.getenv("FIFTH_CHECK_WORKERS", "14"))
FETCH_WORKERS = int(os.getenv("FETCH_WORKERS", "10"))
XRAY_STARTUP_TIMEOUT = 2.5

MAX_CANDIDATES = int(os.getenv("MAX_CANDIDATES", "0"))
MAX_RUN_SECONDS = int(os.getenv("MAX_RUN_SECONDS", "1500"))

BASE_TEST_URLS = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
]

POP_APP_CHECKS = [
    ("Cloudflare", "https://cp.cloudflare.com/generate_204", 204, None),
    ("TikTok", "https://www.tiktok.com", 200, "tiktok"),
    ("YouTube", "https://www.youtube.com/generate_204", 204, None),
    ("Telegram", "https://telegram.org", 200, "telegram"),
    ("Instagram", "https://www.instagram.com", 200, "instagram"),
    ("Discord", "https://discord.com", 200, "discord"),
]

TSPU_CHECKS = [
    ("YouTube", "https://www.youtube.com/generate_204", 204, None),
    ("Discord", "https://discord.com", 200, "discord"),
    ("Telegram", "https://t.me/s/durov", 200, "telegram"),
    ("Cloudflare Trace", "https://1.1.1.1/cdn-cgi/trace", 200, "loc="),
]

FIFTH_STEP_CHECKS = [
    ("Cloudflare Trace", "https://cloudflare.com/cdn-cgi/trace", 200, "uag="),
    ("Google Generate204", "https://connectivitycheck.gstatic.com/generate_204", 204, None),
    ("GitHub", "https://github.com", 200, "github"),
]

DEFAULT_WHITELIST_DOMAINS: list[str] = [
    "gosuslugi.ru", "esia.gosuslugi.ru", "nalog.gov.ru", "nalog.ru", "mos.ru",
    "sberbank.ru", "online.sberbank.ru", "tbank.ru", "alfabank.ru", "vtb.ru",
    "yandex.ru", "ya.ru", "mail.ru", "vk.com", "vk.ru", "ok.ru", "dzen.ru",
    "rutube.ru", "kinopoisk.ru", "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru",
    "dns-shop.ru", "rzd.ru", "aeroflot.ru", "pochta.ru", "cdek.ru", "max.ru",
    "habr.com", "vc.ru", "rbc.ru", "ria.ru", "tass.ru", "gismeteo.ru", "2gis.ru",
]

BLOCK_MARKERS = (
    "заблокирован",
    "доступ ограничен",
    "ограничен по решению",
    "ресурс заблокирован",
    "antizapret",
    "roskomsvoboda",
    "rkn.gov.ru",
    "eais.rkn",
    "страница заблокирована",
)

SPEEDTEST_URLS = [
    "https://speed.cloudflare.com/__down?bytes=5000000",
    "https://raw.githubusercontent.com/BitDoctor/speed-test-file/refs/heads/master/5mb.txt",
]
BLOCKED_COUNTRIES = {"JP", "VN", "AF", "IR", "TM", "CN", "KR"}

XRAY_BASE_TEMPLATE: dict[str, Any] = {
    "dns": {
        "tag": "dns_inbound",
        "hosts": {
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            "common.dot.dns.yandex.net": ["77.88.8.8", "77.88.8.1"],
        },
        "servers": [
            "https://one.one.one.one/dns-query",
            "https://dns.google/dns-query",
            {
                "address": "https://common.dot.dns.yandex.net/dns-query",
                "domains": ["geosite:category-ru", "regexp:\\.ru$", "geosite:private"],
            },
        ],
        "disableCache": False,
        "queryStrategy": "UseIPv4",
        "disableFallback": False,
    },
    "log": {"loglevel": "none"},
    "stats": {},
    "policy": {
        "levels": {"8": {"connIdle": 300, "handshake": 4, "uplinkOnly": 2, "downlinkOnly": 2}},
        "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
    },
    "routing": {
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {"port": "53", "type": "field", "network": "udp", "outboundTag": "dns-out"},
            {"type": "field", "domain": ["domain:oneme.ru", "domain:max.ru"], "outboundTag": "block"},
            {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
            {"ip": ["geoip:private", "geoip:ru"], "outboundTag": "direct"},
            {"domain": ["geosite:private", "geosite:category-ru", "regexp:.*\\.ru$"], "outboundTag": "direct"},
        ],
    },
    "inbounds": [
        {
            "tag": "socks",
            "port": 10808,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": True, "auth": "noauth"},
            "sniffing": {"enabled": True, "routeOnly": False, "destOverride": ["http", "tls", "quic"]},
        },
        {
            "tag": "http",
            "port": 10809,
            "listen": "127.0.0.1",
            "protocol": "http",
            "settings": {"allowTransparent": False},
            "sniffing": {"enabled": True, "routeOnly": False, "destOverride": ["http", "tls", "quic"]},
        },
    ],
    "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
        {"tag": "block", "protocol": "blackhole"},
        {"tag": "dns-out", "protocol": "dns"},
    ],
}

XRAY_MOBILE_WHITELIST_TEMPLATE: dict[str, Any] = {
    "dns": {
        "tag": "dns_inbound",
        "hosts": {
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            "common.dot.dns.yandex.net": ["77.88.8.8", "77.88.8.1"],
        },
        "queryStrategy": "UseIPv4",
        "disableCache": False,
        "disableFallback": False,
        "servers": [
            "https://common.dot.dns.yandex.net/dns-query",
            "https://one.one.one.one/dns-query",
            "https://dns.google/dns-query",
        ],
    },
    "inbounds": [
        {
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": {"accounts": [{"pass": "7k7LC4mor5H9", "user": "happ-socks"}], "auth": "password", "udp": True, "userLevel": 8},
            "sniffing": {"destOverride": ["http", "tls", "quic"], "enabled": True},
            "tag": "socks",
        },
        {
            "listen": "127.0.0.1",
            "port": 10809,
            "protocol": "http",
            "settings": {"allowTransparent": False, "userLevel": 8},
            "sniffing": {"destOverride": ["http", "tls", "quic"], "enabled": True},
            "tag": "http",
        },
    ],
    "log": {"loglevel": "warning"},
    "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
        {"tag": "block", "protocol": "blackhole"},
        {"tag": "dns-out", "protocol": "dns"},
    ],
    "remarks": "",
    "routing": {
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {"network": "udp", "outboundTag": "dns-out", "port": "53"},
            {"ip": ["geoip:private", "geoip:ru"], "outboundTag": "direct"},
            {"domain": ["geosite:private", "geosite:category-ru", "regexp:.*\\.ru$"], "outboundTag": "direct"},
        ],
    },
    "stats": {},
}

blacklist_dict: dict[tuple[str, int], int] = {}
blacklist_lock = Lock()
country_cache: dict[str, tuple[str, str]] = {}
country_lock = Lock()
dns_cache: dict[str, Optional[str]] = {}
xray_bin_cache: Optional[str] = None
active_sni_pool: list[str] = []

_session = requests.Session()
_session.headers.update({"User-Agent": "Mozilla/5.0", "Connection": "close"})
_retry = Retry(total=1, backoff_factor=0.2, status_forcelist=[429, 500, 502, 503])
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=40, pool_maxsize=40)
_session.mount("http://", _adapter)
_session.mount("https://", _adapter)


def log(msg: str) -> None:
    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def _atomic_write(path: str, content: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp, path)


def _is_valid_uuid(val: str) -> bool:
    try:
        u = uuid.UUID((val or "").strip())
        return str(u) == (val or "").strip().lower()
    except Exception:
        return False


def _is_valid_domain(val: str) -> bool:
    d = (val or "").strip().lower().lstrip(".")
    return 4 <= len(d) <= 253 and "." in d and not re.search(r"[\s/\\:?#@!$&*()+=\[\]{}|<>\"']", d)


def find_xray_binary() -> Optional[str]:
    global xray_bin_cache
    if xray_bin_cache is not None:
        return xray_bin_cache or None
    for c in [
        os.environ.get("XRAY_BIN", "").strip(),
        shutil.which("xray") or "",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "xray"),
        os.path.join(os.getcwd(), "xray"),
    ]:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            xray_bin_cache = c
            return c
    xray_bin_cache = ""
    return None


def resolve_host(host: str) -> Optional[str]:
    if not host:
        return None
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    if host in dns_cache:
        return dns_cache[host]
    try:
        ip = socket.gethostbyname(host)
        dns_cache[host] = ip
        return ip
    except socket.gaierror:
        dns_cache[host] = None
        return None


def is_ipv4_literal(value: str) -> bool:
    try:
        socket.inet_aton(value)
        return True
    except OSError:
        return False


def is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        packed = socket.inet_aton(ip_str)
        b0, b1 = packed[0], packed[1]
        return b0 in (0, 10, 127) or b0 >= 224 or (b0 == 172 and 16 <= b1 <= 31) or (b0 == 192 and b1 == 168)
    except OSError:
        return False


def country_code_to_flag(code: str) -> str:
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    c = code.upper()
    return chr(ord(c[0]) + 0x1F1A5) + chr(ord(c[1]) + 0x1F1A5)


def get_country_by_ip_or_host(target: str) -> tuple[str, str]:
    ip = resolve_host(target) or target
    if not ip:
        return "Unknown", ""
    with country_lock:
        if ip in country_cache:
            return country_cache[ip]
    providers = [
        f"http://ip-api.com/json/{ip}?fields=status,country,countryCode",
        f"https://ipwho.is/{ip}",
        f"https://freeipapi.com/api/json/{ip}",
        f"https://api.country.is/{ip}",
        f"http://api.db-ip.com/v2/free/{ip}",
    ]
    random.shuffle(providers)
    for url in providers:
        try:
            r = requests.get(url, timeout=2.5)
            if r.status_code == 200:
                d = r.json()
                code = str(d.get("countryCode") or d.get("country_code") or d.get("country") or "").upper()
                name = str(d.get("country") or d.get("countryName") or code or "Unknown")
                if len(code) == 2 and code.isalpha():
                    res = (name, code)
                    with country_lock:
                        country_cache[ip] = res
                    return res
        except Exception:
            continue
    res = ("Unknown", "")
    with country_lock:
        country_cache[ip] = res
    return res


def load_blacklist() -> None:
    blacklist_dict.clear()
    if not os.path.exists(BLACKLIST_FILE):
        return
    now = int(time.time())
    with open(BLACKLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.strip().rsplit(":", 2)
            if len(parts) == 3:
                try:
                    h, p, ts = parts[0], int(parts[1]), int(parts[2])
                    if now - ts <= BLACKLIST_AGE_LIMIT:
                        blacklist_dict[(h, p)] = ts
                except ValueError:
                    pass


def purge_and_save_blacklist() -> None:
    now = int(time.time())
    with blacklist_lock:
        expired = [k for k, ts in blacklist_dict.items() if now - ts > BLACKLIST_AGE_LIMIT]
        for k in expired:
            del blacklist_dict[k]
        snapshot = dict(blacklist_dict)
    _atomic_write(BLACKLIST_FILE, "".join(f"{h}:{p}:{ts}\n" for (h, p), ts in sorted(snapshot.items())))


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
    with blacklist_lock:
        blacklist_dict.setdefault((host, port), int(time.time()))


def clean_config_line(line: str) -> str:
    return re.split(r"[#\s]", line.strip(), maxsplit=1)[0].strip()


def _valid_port(port: int) -> bool:
    return 1 <= port <= 65535


def extract_host_port(line: str) -> Optional[tuple[str, int]]:
    cleaned = clean_config_line(line)
    if not cleaned or len(cleaned) > 8192:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan") and p.hostname:
            port = int(p.port or 443)
            return (p.hostname.lower().strip("[]"), port) if _valid_port(port) else None
        if p.scheme == "vmess":
            b64 = cleaned[8:] + "=" * (-len(cleaned[8:]) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            add = str(data.get("add", "")).strip().strip("[]").lower()
            port = int(data.get("port", 443))
            return (add, port) if add and _valid_port(port) else None
    except Exception:
        return None
    return None


def extract_address_port_id(line: str) -> Optional[tuple[str, int, str]]:
    cleaned = clean_config_line(line)
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan"):
            host = (p.hostname or "").strip().strip("[]").lower()
            port = int(p.port or 443)
            ident = urllib.parse.unquote(p.username or "").strip()
            if not host or not _valid_port(port) or not ident:
                return None
            if p.scheme == "vless" and not _is_valid_uuid(ident):
                return None
            return host, port, ident
        if p.scheme == "vmess":
            b64 = cleaned[8:] + "=" * (-len(cleaned[8:]) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            host = str(data.get("add", "")).strip().strip("[]").lower()
            port = int(data.get("port", 443))
            ident = str(data.get("id", "")).strip()
            return (host, port, ident) if host and _valid_port(port) and _is_valid_uuid(ident) else None
    except Exception:
        return None
    return None


def dedup_key(line: str) -> Optional[str]:
    api = extract_address_port_id(line)
    return f"{api[0]}:{api[1]}:{api[2]}" if api else clean_config_line(line)


def is_vless_reality(line: str) -> bool:
    cleaned = clean_config_line(line)
    if not cleaned.lower().startswith("vless://"):
        return False
    p = urllib.parse.urlparse(cleaned)
    q = urllib.parse.parse_qs(p.query)
    return (q.get("security", [""])[0] or "").lower() == "reality" and len((q.get("pbk", [""])[0] or "")) >= 16


def replace_reality_sni(line: str, new_sni: str) -> Optional[str]:
    if not is_vless_reality(line):
        return None
    p = urllib.parse.urlparse(clean_config_line(line))
    params = [(k, new_sni if k == "sni" else v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)]
    if not any(k == "sni" for k, _ in params):
        params.append(("sni", new_sni))
    return urllib.parse.urlunparse((p.scheme, p.netloc, p.path, p.params, urllib.parse.urlencode(params), ""))


def _build_stream_settings(query: dict, fallback_host: str) -> dict[str, Any]:
    network = (query.get("type", ["tcp"])[0] or "tcp").lower()
    security = (query.get("security", ["none"])[0] or "none").lower()
    sni = (query.get("sni", query.get("host", [fallback_host]))[0] or fallback_host).strip()
    fp = (query.get("fp", ["chrome"])[0] or "chrome").strip()
    stream: dict[str, Any] = {"network": network}
    if security == "reality" and (query.get("pbk", [""])[0] or "").strip():
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "fingerprint": fp,
            "serverName": sni,
            "publicKey": query["pbk"][0].strip(),
            "shortId": (query.get("sid", [""])[0] or "").strip(),
        }
    elif security in ("tls", "reality"):
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": sni, "fingerprint": fp, "allowInsecure": True}
    return stream


def _line_to_outbound(line: str, tag: str = "proxy") -> Optional[dict[str, Any]]:
    cleaned = clean_config_line(line)
    try:
        p = urllib.parse.urlparse(cleaned)
        host = (p.hostname or "").strip().strip("[]")
        port = int(p.port or 443)
        if p.scheme == "vless" and host and _valid_port(port):
            uid = urllib.parse.unquote(p.username or "").strip()
            q = urllib.parse.parse_qs(p.query)
            return {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "encryption": "none"}]}]},
                "streamSettings": _build_stream_settings(q, host),
            }
        if p.scheme == "trojan" and host and _valid_port(port):
            pwd = urllib.parse.unquote(p.username or "").strip()
            q = urllib.parse.parse_qs(p.query)
            q.setdefault("security", ["tls"])
            return {
                "tag": tag,
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": pwd}]},
                "streamSettings": _build_stream_settings(q, host),
            }
        if p.scheme == "vmess":
            b64 = cleaned[8:] + "=" * (-len(cleaned[8:]) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            host = str(data.get("add", "")).strip().strip("[]")
            port = int(data.get("port", 443))
            uid = str(data.get("id", "")).strip()
            if host and _valid_port(port) and uid:
                return {
                    "tag": tag,
                    "protocol": "vmess",
                    "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "alterId": 0, "security": "auto"}]}]},
                    "streamSettings": {"network": str(data.get("net", "tcp")).lower()},
                }
    except Exception:
        return None
    return None


def build_mobile_whitelist_xray_config(line: str, outbound: dict[str, Any], remarks: str, sni_pool: list[str], strict_tls: bool = False) -> dict[str, Any]:
    cfg = copy.deepcopy(XRAY_MOBILE_WHITELIST_TEMPLATE)
    cfg["remarks"] = remarks
    active_sni = sni_pool[0] if sni_pool else "gosuslugi.ru"
    proxy_out = copy.deepcopy(outbound)
    proxy_out["tag"] = "proxy"
    stream = proxy_out.setdefault("streamSettings", {})
    if strict_tls and stream.get("security") == "tls":
        stream.setdefault("tlsSettings", {})["allowInsecure"] = False
    if stream.get("security") == "tls":
        stream.setdefault("tlsSettings", {})["serverName"] = active_sni
    cfg["outbounds"] = [proxy_out] + cfg["outbounds"]
    return cfg


def build_full_xray_config(line: str, outbound: dict[str, Any], remarks: str, is_white: bool, sni_pool: list[str], strict_tls: bool = False) -> dict[str, Any]:
    if is_white:
        return build_mobile_whitelist_xray_config(line, outbound, remarks, sni_pool, strict_tls=strict_tls)
    cfg = copy.deepcopy(XRAY_BASE_TEMPLATE)
    cfg["remarks"] = remarks
    proxy_out = copy.deepcopy(outbound)
    proxy_out["tag"] = "proxy"
    if strict_tls and (proxy_out.get("streamSettings") or {}).get("security") == "tls":
        (proxy_out["streamSettings"].setdefault("tlsSettings", {}))["allowInsecure"] = False
    cfg["outbounds"] = [proxy_out] + cfg["outbounds"]
    return cfg


def _validate_built_xray_json(cfg: dict[str, Any]) -> bool:
    proxy = next((o for o in (cfg.get("outbounds") or []) if isinstance(o, dict) and o.get("tag") == "proxy"), None)
    if not proxy:
        return False
    sec = ((proxy.get("streamSettings") or {}).get("security") or "").lower()
    return sec in ("tls", "reality")


def probe_single_ru_sni(domain: str, timeout: float = RU_SNI_PROBE_TIMEOUT) -> Optional[tuple[str, float]]:
    clean = domain.strip().lower().lstrip(".")
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        t0 = time.perf_counter()
        with socket.create_connection((clean, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=clean) as tls_sock:
                if tls_sock.version() != "TLSv1.3" or tls_sock.selected_alpn_protocol() not in ("h2", "http/1.1"):
                    return None
        tls_ms = (time.perf_counter() - t0) * 1000.0
        r = requests.head(f"https://{clean}/", timeout=timeout, allow_redirects=True)
        return (clean, round(tls_ms, 1)) if r.status_code < 500 else None
    except Exception:
        return None


def select_working_ru_sni_pool() -> list[str]:
    if not REALITY_SNI_EXPAND or not RU_SNI_CANDIDATES:
        return []
    working: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=min(12, len(RU_SNI_CANDIDATES))) as ex:
        for fut in as_completed([ex.submit(probe_single_ru_sni, d) for d in RU_SNI_CANDIDATES]):
            res = fut.result()
            if res:
                working.append(res)
    working.sort(key=lambda x: x[1])
    return [d for d, _ in working[:REALITY_SNI_TOP_N]] or RU_SNI_CANDIDATES[:REALITY_SNI_TOP_N]


def tcp_ping(host: str, port: int, timeout_s: Optional[float] = None) -> Optional[float]:
    try:
        t0 = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout_s or TCP_PING_TIMEOUT):
            return (time.perf_counter() - t0) * 1000.0
    except OSError:
        return None


def get_free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = XRAY_STARTUP_TIMEOUT, proc: Optional[subprocess.Popen] = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.08)
    return False


def _spawn_xray(outbound: dict[str, Any], http_port: int):
    xray_bin = find_xray_binary()
    if not xray_bin:
        return None, None
    cfg = {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": http_port, "protocol": "http"}],
        "outbounds": [{**outbound, "tag": "proxy"}, {"protocol": "freedom", "tag": "direct"}],
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(cfg, f)
        path = f.name
    proc = subprocess.Popen([xray_bin, "run", "-config", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=os.setsid)
    return proc, path


def _stop_xray(proc, path) -> None:
    if proc:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            proc.wait(timeout=1.0)
        except Exception:
            pass
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def check_three_ru_regions(http_port: int) -> tuple[int, dict[str, Optional[float]]]:
    proxies = {"http": f"http://127.0.0.1:{http_port}", "https": f"http://127.0.0.1:{http_port}"}
    out: dict[str, Optional[float]] = {}
    ok = 0
    for code, url in RU_REGION_ENDPOINTS:
        t0 = time.perf_counter()
        try:
            r = requests.get(url, proxies=proxies, timeout=RU_REGION_CHECK_TIMEOUT, allow_redirects=True, verify=False)
            if 200 <= r.status_code < 400:
                ok += 1
                out[code] = round((time.perf_counter() - t0) * 1000.0, 1)
                continue
        except requests.RequestException:
            pass
        out[code] = None
    return ok, out


def _probe_url(url: str, timeout: float, expected_status=None, body_marker=None, proxies=None, latency_out=None) -> bool:
    t0 = time.perf_counter()
    r = requests.get(url, proxies=proxies, timeout=timeout, allow_redirects=True, verify=False)
    ms = (time.perf_counter() - t0) * 1000.0
    if expected_status is not None and r.status_code != expected_status:
        return False
    if expected_status is None and not (200 <= r.status_code < 400):
        return False
    if r.status_code != 204:
        txt = (r.text or "")[:32768].lower()
        if len(txt.strip()) < 16 or any(b in txt for b in BLOCK_MARKERS):
            return False
        if body_marker and body_marker.lower() not in txt:
            return False
    if latency_out is not None:
        latency_out.append(ms)
    return True


def quick_reachability_check(item: tuple[str, bool]) -> Optional[tuple[str, bool]]:
    line, is_white = item
    hp = extract_host_port(line)
    if not hp:
        return None
    host, port = hp
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or is_blacklisted(host, port):
        return None
    limit_ms = WHITE_MAX_TCP_PING_MS if is_white else MAX_TCP_PING_MS
    ping = tcp_ping(host, port, timeout_s=limit_ms / 1000.0)
    if ping is None or ping > limit_ms:
        add_to_blacklist_local(host, port)
        return None
    return line.strip(), is_white


def test_and_measure_config(item: tuple[str, bool], started_at: float):
    line, is_white = item
    if (time.monotonic() - started_at) >= MAX_RUN_SECONDS:
        return None
    hp = extract_host_port(line)
    if not hp or is_blacklisted(*hp):
        return None
    outbound = _line_to_outbound(line)
    if not outbound:
        return None
    port = get_free_port()
    proc, cfg = _spawn_xray(outbound, port)
    if not proc:
        return None
    try:
        if not wait_for_port(port, proc=proc):
            add_to_blacklist_local(*hp)
            return None
        proxies = {"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}
        if not any(_probe_url(u, TIMEOUT_PER_URL, proxies=proxies) for u in BASE_TEST_URLS):
            add_to_blacklist_local(*hp)
            return None
        speeds = []
        for u in SPEEDTEST_URLS:
            try:
                with requests.get(u, proxies=proxies, timeout=SPEEDTEST_TIMEOUT, stream=True) as r:
                    if r.status_code != 200:
                        continue
                    dl, t0 = 0, time.perf_counter()
                    for ch in r.iter_content(32768):
                        if ch:
                            dl += len(ch)
                        if (time.perf_counter() - t0) >= SPEEDTEST_TIMEOUT or dl >= 4 * 1024 * 1024:
                            break
                    dt = time.perf_counter() - t0
                    if dl >= MIN_TRANSFER_BYTES and dt >= 0.25:
                        mbps = (dl * 8.0) / (dt * 1_000_000.0)
                        if (WHITE_MIN_SPEED_MBPS if is_white else MIN_SPEED_MBPS) <= mbps <= MAX_SANE_SPEED_MBPS:
                            speeds.append(mbps)
            except requests.RequestException:
                continue
        return (line.strip(), round(statistics.median(speeds), 1), is_white) if speeds else None
    finally:
        _stop_xray(proc, cfg)


def _extract_links_recursive(text: str, out: list[str], depth: int = 0) -> None:
    if not text or depth > 2:
        return
    out.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", text, flags=re.IGNORECASE))
    compact = "".join(text.split())
    if len(compact) > 20:
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = dec(compact + "=" * (-len(compact) % 4)).decode("utf-8", errors="ignore")
                if decoded and decoded != text:
                    _extract_links_recursive(decoded, out, depth + 1)
            except Exception:
                pass


def fetch_configs_from_source(url: str) -> list[str]:
    proxies = {"http": FETCH_PROXY, "https": FETCH_PROXY} if FETCH_PROXY else None
    try:
        r = _session.get(url, timeout=(4, 10), proxies=proxies)
        if r.status_code != 200:
            return []
        found: list[str] = []
        _extract_links_recursive(r.text, found)
        return list(dict.fromkeys(x.strip() for x in found))
    except requests.RequestException:
        return []


def get_sources() -> list[tuple[str, bool]]:
    entries: list[tuple[str, bool]] = []
    raw_text = ""
    if SOURCES_LIST_URL:
        try:
            resp = _session.get(SOURCES_LIST_URL, timeout=12)
            resp.raise_for_status()
            raw_text = resp.text
        except requests.RequestException:
            pass
    if not raw_text and SOURCES_FILE and os.path.exists(SOURCES_FILE):
        with open(SOURCES_FILE, "r", encoding="utf-8", errors="ignore") as f:
            raw_text = f.read()
    is_white = False
    for line in raw_text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            if "white" in s.lower():
                is_white = True
            continue
        for part in s.split():
            if part.startswith(("http://", "https://")):
                entries.append((part.strip(), is_white))
    return entries


def save_happ_country_json(located_items: list[tuple[float, str, str, str, bool, Optional[str], int, dict]], sni_pool: list[str], file_path: str = HAPP_JSON_FILE) -> tuple[int, int]:
    by_country: dict[str, list[tuple[float, str, str, str, bool, Optional[str], int, dict]]] = {}
    for item in located_items:
        by_country.setdefault(item[1].strip() or "Unknown", []).append(item)
    profiles: list[dict[str, Any]] = []
    for country in sorted(by_country.keys(), key=lambda s: (-len(by_country[s]), s.lower())):
        items = sorted(by_country[country], key=lambda x: x[0], reverse=True)[:MAX_PER_COUNTRY]
        for idx, (spd, c_name, c_code, line, is_w, sni_tag, reg_ok, reg_map) in enumerate(items, 1):
            outbound = _line_to_outbound(line, tag="proxy")
            if not outbound:
                continue
            flag = country_code_to_flag(c_code)
            remarks = f"{flag} {c_name.lower()} #{idx:02d} | RU:{reg_ok}/3 | {spd:.1f} Mbps | {TAG_HANDLE}"
            cfg = build_full_xray_config(line, outbound, remarks, is_w, sni_pool, strict_tls=False)
            cfg["meta"] = {"country": c_name, "country_code": c_code, "speed_mbps": spd, "ru_regions_ok": reg_ok, "ru_regions": reg_map}
            profiles.append(cfg)
    _atomic_write(file_path, json.dumps(profiles, ensure_ascii=False, indent=2))
    return len(by_country), len(profiles)


def save_safe_servers_json(safe_items: list[tuple[float, str, str, str, bool, Optional[str], int, dict, dict]], file_path: str = SAFE_JSON_FILE) -> int:
    seen: set[tuple[str, int, str]] = set()
    profiles: list[dict[str, Any]] = []
    for idx, (spd, c_name, c_code, line, is_w, sni_tag, reg_ok, reg_map, full_cfg) in enumerate(safe_items, 1):
        api_id = extract_address_port_id(line)
        if not api_id or api_id in seen:
            continue
        seen.add(api_id)
        cfg_copy = copy.deepcopy(full_cfg)
        cfg_copy["remarks"] = f"{SAFE_BADGE} #{idx:02d} | RU:{reg_ok}/3 | {spd:.1f} Mbps | {TAG_HANDLE}"
        cfg_copy["meta"] = {"country": c_name, "country_code": c_code, "speed_mbps": spd, "ru_regions_ok": reg_ok, "ru_regions": reg_map}
        if _validate_built_xray_json(cfg_copy):
            profiles.append(cfg_copy)
    _atomic_write(file_path, json.dumps(profiles, ensure_ascii=False, indent=2))
    return len(profiles)


def upload_to_github_with_retry(content: str, file_path: str) -> bool:
    if not (UPLOAD_VIA_API and GITHUB_TOKEN and GITHUB_REPOSITORY):
        return False
    url = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/contents/{file_path}"
    headers = {"Authorization": f"Bearer {GITHUB_TOKEN}"}
    try:
        r = _session.get(url, headers=headers, timeout=15)
        sha = r.json().get("sha") if r.status_code == 200 else None
        payload: dict[str, Any] = {
            "message": f"Update {file_path} ({datetime.datetime.now().isoformat()})",
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "branch": BRANCH,
        }
        if sha:
            payload["sha"] = sha
        put = _session.put(url, headers=headers, json=payload, timeout=25)
        return put.status_code in (200, 201)
    except requests.RequestException:
        return False


def main() -> None:
    global active_sni_pool
    started_at = time.monotonic()
    active_sni_pool = select_working_ru_sni_pool()
    xray_bin = find_xray_binary()
    log(f"Xray: {xray_bin or 'НЕ НАЙДЕН'} | SNI: {', '.join(active_sni_pool)}")
    load_blacklist()

    raw_entries: list[tuple[str, bool]] = []
    sources = get_sources()
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        futs = {ex.submit(fetch_configs_from_source, u): w for u, w in sources}
        for fut in as_completed(futs):
            w = futs[fut]
            for c in fut.result() or []:
                raw_entries.append((c, w))

    unique: dict[str, tuple[str, bool]] = {}
    for c, w in raw_entries:
        k = dedup_key(c)
        if k and k not in unique:
            unique[k] = (c, w)
    configs = list(unique.values())
    if MAX_CANDIDATES > 0:
        configs = configs[:MAX_CANDIDATES]
    log(f"Уникальных конфигов: {len(configs)}")

    alive = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        for fut in as_completed([ex.submit(quick_reachability_check, it) for it in configs]):
            res = fut.result()
            if res:
                alive.append(res)
    log(f"После TCP-пинга: {len(alive)}")

    measured = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        for fut in as_completed([ex.submit(test_and_measure_config, it, started_at) for it in alive]):
            res = fut.result()
            if res:
                measured.append(res)
    log(f"После Xray+скорости: {len(measured)}")

    located_all: list[tuple[float, str, str, str, bool, Optional[str], int, dict]] = []
    safe_all: list[tuple[float, str, str, str, bool, Optional[str], int, dict, dict]] = []
    plain_lines: list[str] = []
    safe_lines: list[str] = []

    for line, spd, is_w in sorted(measured, key=lambda x: x[1], reverse=True):
        hp = extract_host_port(line) or ("Unknown", 443)
        country, code = get_country_by_ip_or_host(hp[0])
        if code in BLOCKED_COUNTRIES:
            continue
        outbound = _line_to_outbound(line, tag="proxy")
        if not outbound:
            continue
        port = get_free_port()
        proc, cfg = _spawn_xray(outbound, port)
        reg_ok, reg_map = 0, {}
        if proc and wait_for_port(port, proc=proc):
            reg_ok, reg_map = check_three_ru_regions(port)
        _stop_xray(proc, cfg)
        if reg_ok < MIN_RU_REGIONS_OK:
            continue

        sni_tag = active_sni_pool[0] if (is_vless_reality(line) and active_sni_pool) else None
        entry = (spd, country, code, line, is_w, sni_tag, reg_ok, reg_map)
        located_all.append(entry)

        flag = country_code_to_flag(code)
        label = f"{flag} {country} | RU:{reg_ok}/3 | {spd:.1f} Mbps | {TAG_HANDLE}"
        plain_lines.append(f"{clean_config_line(line)}#{urllib.parse.quote(label, safe='')}")

        full_cfg = build_full_xray_config(line, outbound, label, is_w, active_sni_pool, strict_tls=True)
        if _validate_built_xray_json(full_cfg):
            safe_all.append((*entry, full_cfg))
            safe_lines.append(f"{clean_config_line(line)}#{urllib.parse.quote(SAFE_BADGE + ' | ' + label, safe='')}")

    purge_and_save_blacklist()
    groups_cnt, nodes_cnt = save_happ_country_json(located_all, active_sni_pool, HAPP_JSON_FILE)
    safe_cnt = save_safe_servers_json(safe_all, SAFE_JSON_FILE)

    now_msk = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=3)
    header = [
        "#profile-web-page-url: https://github.com/qw1ls/vlessqwils",
        "#support-url: https://t.me/qw1lsVPN",
        "#profile-update-interval: 2",
        f"#profile-title: {SUB_TITLE}",
        f"#announce: {SUB_DESC} | {now_msk.strftime('%d.%m.%Y %H:%M')} МСК | серверов: {len(plain_lines)} | {DISCLAIMER_SUFFIX}",
    ]
    plain_text = "\n".join(header + plain_lines) + ("\n" if plain_lines else "")
    _atomic_write(WORKING_OUTPUT, plain_text)
    upload_to_github_with_retry(plain_text, WORKING_OUTPUT)

    if safe_lines:
        safe_text = "\n".join(header + safe_lines) + "\n"
        _atomic_write(SAFE_OUTPUT, safe_text)
        upload_to_github_with_retry(safe_text, SAFE_OUTPUT)

    log(f"Готово: TXT={len(plain_lines)}, JSON={nodes_cnt} ({groups_cnt} стран), SAFE_JSON={safe_cnt}")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: exit(0))
    main()
