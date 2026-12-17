#!/usr/bin/env python3
import asyncio
import base64
import copy
import datetime
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from typing import Any, Optional

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SOURCES_FILE = os.getenv("SOURCES_FILE", "sources.txt").strip()
SOURCES_LIST_URL = os.getenv(
    "SOURCES_LIST_URL",
    "https://raw.githubusercontent.com/qw1ls/Xqwil/refs/heads/main/sources.txt",
).strip()

TG_LINK_SHORT = os.getenv("TG_LINK_SHORT", "t.me/qw1lsVPN").strip()
TG_URL = os.getenv("TG_URL", "https://t.me/qw1lsVPN").strip()
SITE_URL = os.getenv("SITE_URL", "https://github.com/qw1ls/Xqwil").strip()
SUB_TITLE = os.getenv("SUB_TITLE", "Xqwil - @qw1lsVPN").strip()
SUB_DESC_TEMPLATE = os.getenv(
    "SUB_DESC_TEMPLATE",
    "последнее обновление - {time} | серверов - {count} | подписывайтесь в тг! - {tg_short}",
).strip()
SERVER_BRAND = os.getenv("SERVER_BRAND", "Xqwil").strip() or "Xqwil"

# Только 4 нужных выходных файла (без safe_* дублей)
WORKING_OUTPUT = os.getenv("OUTPUT_FILE", "working_configs.txt").strip()
HAPP_JSON_FILE = os.getenv("HAPP_JSON_FILE", "happ_servers.json").strip()
WL_WORKING_OUTPUT = os.getenv("WL_OUTPUT_FILE", "working_wl_configs.txt").strip()
HAPP_WL_JSON_FILE = os.getenv("HAPP_WL_JSON_FILE", "happ_wl_servers.json").strip()

MAX_PER_COUNTRY = int(os.getenv("MAX_PER_COUNTRY", "20"))
BLACKLIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "blacklist_local.txt")
BLACKLIST_AGE_LIMIT = int(os.getenv("BLACKLIST_AGE_LIMIT", str(30 * 60)))
EU_FLAG = "🇪🇺"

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
RU_SNI_PROBE_TIMEOUT = float(os.getenv("RU_SNI_PROBE_TIMEOUT", "2.2"))
REALITY_SNI_CHECK_TIMEOUT = float(os.getenv("REALITY_SNI_CHECK_TIMEOUT", "2.2"))

# Шаг 1: Асинхронный TCP prefilter (идея из v2rayChecker.py)
TCP_CHECK_TIMEOUT = float(os.getenv("TCP_CHECK_TIMEOUT", "2.2"))
TCP_CONCURRENCY = int(os.getenv("TCP_CONCURRENCY", "250"))
TCP_RETRIES = int(os.getenv("TCP_RETRIES", "1"))
TCP_RESOLVE_TIMEOUT = float(os.getenv("TCP_RESOLVE_TIMEOUT", "3.0"))
MAX_TCP_PING_MS = float(os.getenv("MAX_TCP_PING_MS", "1400.0"))
MAX_TCP_CANDIDATES = int(os.getenv("MAX_TCP_CANDIDATES", "2000"))

# Шаг 2: Проверка в 3 регионах РФ через check-host.net
RU_3REG_POLL_TIMEOUT = float(os.getenv("RU_3REG_POLL_TIMEOUT", "5.5"))
RU_3REG_MIN_OK = int(os.getenv("RU_3REG_MIN_OK", "1"))
MAX_RU_PING_MS = float(os.getenv("MAX_RU_PING_MS", "1500.0"))
WHITE_MAX_RU_PING_MS = float(os.getenv("WHITE_MAX_RU_PING_MS", "2000.0"))
RU_3REG_WORKERS = int(os.getenv("RU_3REG_WORKERS", "8"))
MAX_RU_3REG_CANDIDATES = int(os.getenv("MAX_RU_3REG_CANDIDATES", "400"))

# Шаг 3: Xray-проверка и замер скорости
TIMEOUT_PER_URL = float(os.getenv("TIMEOUT_PER_URL", "2.2"))
POP_APP_TIMEOUT = float(os.getenv("POP_APP_TIMEOUT", "2.4"))
TSPU_CHECK_TIMEOUT = float(os.getenv("TSPU_CHECK_TIMEOUT", "2.4"))
MAX_TSPU_LATENCY_MS = float(os.getenv("MAX_TSPU_LATENCY_MS", "2800.0"))
MAX_PROBE_LATENCY_MS = float(os.getenv("MAX_PROBE_LATENCY_MS", "2600.0"))

SPEEDTEST_TIMEOUT = float(os.getenv("SPEEDTEST_TIMEOUT", "3.0"))
MIN_SPEED_MBPS = float(os.getenv("MIN_SPEED_MBPS", "1.0"))
WHITE_MIN_SPEED_MBPS = float(os.getenv("WHITE_MIN_SPEED_MBPS", "0.6"))
MAX_SANE_SPEED_MBPS = float(os.getenv("MAX_SANE_SPEED_MBPS", "1000.0"))
MIN_TRANSFER_BYTES = int(os.getenv("MIN_TRANSFER_BYTES", "131072"))
MIN_POP_APP_HITS = int(os.getenv("MIN_POP_APP_HITS", "3"))
MIN_TSPU_HITS = int(os.getenv("MIN_TSPU_HITS", "2"))

MAX_WORKERS = int(os.getenv("MAX_WORKERS", "24"))
FETCH_WORKERS = int(os.getenv("FETCH_WORKERS", "16"))
XRAY_STARTUP_TIMEOUT = float(os.getenv("XRAY_STARTUP_TIMEOUT", "1.5"))

MAX_CANDIDATES = int(os.getenv("MAX_CANDIDATES", "0"))
MAX_XRAY_STAGE_CANDIDATES = int(os.getenv("MAX_XRAY_STAGE_CANDIDATES", "260"))
MAX_SPEED_CANDIDATES = int(os.getenv("MAX_SPEED_CANDIDATES", "60"))

MAX_RUN_SECONDS = int(os.getenv("MAX_RUN_SECONDS", "1500"))
AUTO_SELECT_TOP_N = int(os.getenv("AUTO_SELECT_TOP_N", "25"))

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
    "https://speed.cloudflare.com/__down?bytes=2000000",
    "https://raw.githubusercontent.com/BitDoctor/speed-test-file/refs/heads/master/5mb.txt",
]
BLOCKED_COUNTRIES = {"JP", "VN", "AF", "IR", "TM", "CN", "KR"}

COUNTRY_RU_NAMES: dict[str, str] = {
    "DE": "Германия", "NL": "Нидерланды", "US": "США", "GB": "Великобритания",
    "UK": "Великобритания", "FR": "Франция", "FI": "Финляндия", "SE": "Швеция",
    "PL": "Польша", "LT": "Литва", "LV": "Латвия", "EE": "Эстония",
    "CH": "Швейцария", "AT": "Австрия", "CZ": "Чехия", "IT": "Италия",
    "ES": "Испания", "CA": "Канада", "SG": "Сингапур", "TR": "Турция",
    "KZ": "Казахстан", "AE": "ОАЭ", "RU": "Россия", "UA": "Украина",
    "NO": "Норвегия", "DK": "Дания", "IE": "Ирландия", "BE": "Бельгия",
    "BG": "Болгария", "RO": "Румыния", "MD": "Молдова", "GE": "Грузия",
    "AM": "Армения", "AZ": "Азербайджан", "BY": "Беларусь", "HK": "Гонконг",
    "IN": "Индия", "BR": "Бразилия", "AU": "Австралия",
}

XRAY_BASE_TEMPLATE: dict = {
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
    "routing": {
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {"port": "53", "type": "field", "network": "udp", "outboundTag": "dns-out"},
            {"ip": ["geoip:private", "geoip:ru"], "type": "field", "outboundTag": "direct"},
            {"domain": ["geosite:private", "geosite:category-ru", "regexp:.*\\.ru$"], "type": "field", "outboundTag": "direct"},
        ],
    },
    "inbounds": [
        {"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True, "auth": "noauth"}},
        {"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http", "settings": {"allowTransparent": False}},
    ],
    "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
        {"tag": "block", "protocol": "blackhole"},
        {"tag": "dns-out", "protocol": "dns"},
    ],
}

XRAY_MOBILE_WHITELIST_TEMPLATE: dict = {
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
            "tag": "socks",
        },
        {"listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": {"allowTransparent": False, "userLevel": 8}, "tag": "http"},
        {"listen": "127.0.0.1", "port": 11111, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}, "tag": "metrics_in"},
    ],
    "log": {"loglevel": "warning"},
    "metrics": {"tag": "metrics_out"},
    "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
        {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}},
        {"tag": "dns-out", "protocol": "dns"},
        {"tag": "metrics_out", "protocol": "freedom"},
    ],
    "remarks": "",
    "routing": {
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {"inboundTag": ["metrics_in"], "outboundTag": "metrics_out"},
            {"network": "udp", "outboundTag": "dns-out", "port": "53"},
            {"ip": ["geoip:private", "geoip:ru"], "outboundTag": "direct"},
            {"domain": ["geosite:private", "geosite:category-ru", "regexp:.*\\.ru$"], "outboundTag": "direct"},
        ],
    },
    "stats": {},
}

blacklist_dict: dict[tuple[str, int], int] = {}
blacklist_lock = Lock()
country_cache: dict[str, tuple[str, str, str]] = {}
country_lock = Lock()
dns_cache: dict[str, Optional[str]] = {}
dns_lock = Lock()
diag_lock = Lock()
diag_shown = 0
xray_bin_cache: Optional[str] = None
active_sni_pool: list[str] = []

_session = requests.Session()
_session.headers.update(
    {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "*/*",
        "Connection": "close",
    }
)
_retry = Retry(total=1, backoff_factor=0.1, status_forcelist=[429, 500, 502, 503])
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=40, pool_maxsize=40)
_session.mount("http://", _adapter)
_session.mount("https://", _adapter)


def log(msg: str) -> None:
    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def log_diag(msg: str) -> None:
    global diag_shown
    with diag_lock:
        if diag_shown < 12:
            diag_shown += 1
            log(f"[DIAG] {msg}")


def time_left(deadline_monotonic: float) -> bool:
    return time.monotonic() < deadline_monotonic


def format_server_label(flag: str, country_name: str, latency_ms: float) -> str:
    ms_int = max(1, int(round(latency_ms)))
    clean_country = (country_name or "Европа").strip()
    clean_flag = (flag or EU_FLAG).strip()
    return f"{clean_flag} {clean_country} | {SERVER_BRAND} | {ms_int} ms"


def build_subscription_description(server_count: int) -> str:
    now_str = datetime.datetime.now().strftime("%H:%M")
    return SUB_DESC_TEMPLATE.format(
        time=now_str,
        count=server_count,
        tg=TG_URL,
        tg_short=TG_LINK_SHORT,
        site=SITE_URL,
        brand=SERVER_BRAND,
    )


def apply_label_to_uri(line: str, label: str) -> str:
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    if low.startswith("vmess://"):
        b64 = cleaned[8:].strip()
        b64 += "=" * (-len(b64) % 4)
        try:
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            if isinstance(data, dict):
                data["ps"] = label
                encoded = base64.b64encode(
                    json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return f"vmess://{encoded}"
        except Exception:
            pass
    base_part = cleaned.split("#", 1)[0]
    return f"{base_part}#{urllib.parse.quote(label, safe='')}"


def _valid_port(port: int) -> bool:
    return isinstance(port, int) and 1 <= port <= 65535


def is_ipv4_literal(value: str) -> bool:
    try:
        socket.inet_aton(value.strip().strip("[]"))
        return True
    except OSError:
        return False


def is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip().strip("[]"))
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_link_local
    except ValueError:
        return False


def clean_config_line(line: str) -> str:
    s = (line or "").strip()
    if s.startswith("```") and s.endswith("```"):
        s = s.strip("`").strip()
    return s.rstrip(",").strip()


def extract_host_port(line: str) -> Optional[tuple[str, int]]:
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    if low.startswith("vmess://"):
        b64 = cleaned[8:]
        b64 += "=" * (-len(b64) % 4)
        try:
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            host = str(data.get("add", "")).strip().strip("[]")
            port = int(data.get("port", 0))
            if host and _valid_port(port):
                return host, port
        except Exception:
            return None
        return None
    try:
        parsed = urllib.parse.urlparse(cleaned)
        host = (parsed.hostname or "").strip().strip("[]")
        port = parsed.port
        if host and port and _valid_port(int(port)):
            return host, int(port)
    except Exception:
        pass
    return None


def extract_address_port_id(line: str) -> Optional[tuple[str, int, str]]:
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    if low.startswith("vmess://"):
        b64 = cleaned[8:]
        b64 += "=" * (-len(b64) % 4)
        try:
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            host = str(data.get("add", "")).strip().lower()
            port = int(data.get("port", 0))
            uid = str(data.get("id", "")).strip()
            if host and _valid_port(port) and uid:
                return host, port, uid
        except Exception:
            return None
        return None
    try:
        parsed = urllib.parse.urlparse(cleaned)
        host = (parsed.hostname or "").strip().lower()
        port = parsed.port
        ident = urllib.parse.unquote(parsed.username or "").strip()
        if host and port and _valid_port(int(port)) and ident:
            return host, int(port), ident
    except Exception:
        pass
    return None


def canonical_proxy_key(line: str) -> str:
    """Канонический ключ (игнорирует тег #... и порядок query-параметров)."""
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    if low.startswith("vmess://"):
        b64 = cleaned[8:]
        b64 += "=" * (-len(b64) % 4)
        try:
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            if isinstance(data, dict):
                data.pop("ps", None)
                return "vmess:" + json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            pass
    try:
        p = urllib.parse.urlsplit(cleaned)
        q_pairs = sorted((k.lower(), v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=False))
        return json.dumps(
            {
                "s": p.scheme.lower(),
                "u": urllib.parse.unquote(p.username or ""),
                "h": (p.hostname or "").lower(),
                "p": p.port or 0,
                "path": p.path,
                "q": q_pairs,
            },
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
    except Exception:
        return cleaned.split("#", 1)[0]


def is_vless_reality(line: str) -> bool:
    cleaned = clean_config_line(line)
    if not cleaned.lower().startswith("vless://"):
        return False
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(cleaned).query)
        return (q.get("security", [""])[0] or "").strip().lower() == "reality"
    except Exception:
        return False


def replace_reality_sni(line: str, new_sni: str) -> Optional[str]:
    cleaned = clean_config_line(line)
    if not cleaned.lower().startswith("vless://") or not new_sni:
        return None
    try:
        parsed = urllib.parse.urlparse(cleaned)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        q["sni"] = [new_sni]
        return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(q, doseq=True)))
    except Exception:
        return None


def probe_single_ru_sni(domain: str, timeout: float = RU_SNI_PROBE_TIMEOUT) -> Optional[tuple[str, float]]:
    clean_domain = domain.strip().lower().lstrip(".")
    if not clean_domain:
        return None
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        t0 = time.perf_counter()
        with socket.create_connection((clean_domain, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=clean_domain) as tls_sock:
                if tls_sock.version() != "TLSv1.3":
                    return None
                if tls_sock.selected_alpn_protocol() not in ("h2", "http/1.1"):
                    return None
        tls_ms = (time.perf_counter() - t0) * 1000.0
        resp = requests.head(
            f"https://{clean_domain}/",
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0"},
        )
        final_low = (resp.url or "").lower()
        if any(bad in final_low for bad in ("zapret", "blocked", "censored", "rkn", "captive")):
            return None
        if resp.status_code >= 500:
            return None
        return clean_domain, round(tls_ms, 1)
    except Exception:
        return None


def select_working_ru_sni_pool() -> list[str]:
    if not REALITY_SNI_EXPAND or not RU_SNI_CANDIDATES:
        return []
    log(f"Проверка {len(RU_SNI_CANDIDATES)} RU-сайтов для SNI (TLS 1.3 + H2)...")
    working: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=min(12, len(RU_SNI_CANDIDATES))) as ex:
        for fut in as_completed([ex.submit(probe_single_ru_sni, d) for d in RU_SNI_CANDIDATES]):
            try:
                res = fut.result()
                if res:
                    working.append(res)
            except Exception:
                continue
    working.sort(key=lambda x: x[1])
    selected = [dom for dom, _ in working[:REALITY_SNI_TOP_N]] or RU_SNI_CANDIDATES[:REALITY_SNI_TOP_N]
    log(f"Выбранные SNI ({len(selected)}): {', '.join(selected)}")
    return selected


def find_xray_binary() -> Optional[str]:
    global xray_bin_cache
    if xray_bin_cache is not None:
        return xray_bin_cache or None
    candidates = [
        os.environ.get("XRAY_BIN", "").strip(),
        shutil.which("xray") or "",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "xray"),
        os.path.join(os.getcwd(), "xray"),
        "/usr/local/bin/xray",
        "/usr/bin/xray",
    ]
    for c in candidates:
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
    with dns_lock:
        if host in dns_cache:
            return dns_cache[host]
    try:
        ip = socket.gethostbyname(host)
        with dns_lock:
            dns_cache[host] = ip
        return ip
    except socket.gaierror:
        with dns_lock:
            dns_cache[host] = None
        return None


def get_country_by_ip_or_host(ip_or_host: str) -> tuple[str, str, str]:
    key = (ip_or_host or "").strip()
    if not key:
        return ("Европа", EU_FLAG, "EU")
    with country_lock:
        if key in country_cache:
            return country_cache[key]
    ip = resolve_host(key)
    if not ip:
        res = ("Европа", EU_FLAG, "EU")
        with country_lock:
            country_cache[key] = res
        return res
    code = "EU"
    raw_country = "Европа"
    try:
        r = _session.get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode", timeout=2.0)
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                code = str(data.get("countryCode") or "EU").upper()
                raw_country = str(data.get("country") or code)
    except Exception:
        pass
    ru_name = COUNTRY_RU_NAMES.get(code, raw_country if code not in ("XX", "EU") else "Европа")
    flag = EU_FLAG if code in ("XX", "EU") else "".join(chr(127397 + ord(ch)) for ch in code if "A" <= ch <= "Z") or EU_FLAG
    res = (ru_name, flag, code)
    with country_lock:
        country_cache[key] = res
    return res


def load_blacklist() -> None:
    now = int(time.time())
    if not os.path.exists(BLACKLIST_FILE):
        return
    try:
        with open(BLACKLIST_FILE, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 3:
                    host, port_s, ts_s = parts[0], parts[1], parts[2]
                    ts = int(ts_s)
                    if now - ts <= BLACKLIST_AGE_LIMIT:
                        blacklist_dict[(host, int(port_s))] = ts
    except Exception:
        pass


def save_blacklist() -> None:
    now = int(time.time())
    try:
        with blacklist_lock:
            active = {k: v for k, v in blacklist_dict.items() if now - v <= BLACKLIST_AGE_LIMIT}
            blacklist_dict.clear()
            blacklist_dict.update(active)
            with open(BLACKLIST_FILE, "w", encoding="utf-8") as f:
                for (host, port), ts in sorted(active.items()):
                    f.write(f"{host} {port} {ts}\n")
    except Exception:
        pass


def is_blacklisted(host: str, port: int) -> bool:
    now = int(time.time())
    with blacklist_lock:
        ts = blacklist_dict.get((host, port))
        if ts is None:
            return False
        if now - ts > BLACKLIST_AGE_LIMIT:
            del blacklist_dict[(host, port)]
            return False
        return True


def mark_blacklisted(host: str, port: int) -> None:
    with blacklist_lock:
        blacklist_dict[(host, port)] = int(time.time())


def _build_stream_settings(query: dict[str, list[str]], fallback_sni: str) -> dict[str, Any]:
    net = (query.get("type", ["tcp"])[0] or "tcp").strip().lower()
    sec = (query.get("security", ["none"])[0] or "none").strip().lower()
    sni = (query.get("sni", [""])[0] or "").strip()
    host_hdr = (query.get("host", [""])[0] or "").strip()
    fp = (query.get("fp", ["chrome"])[0] or "chrome").strip()
    path = (query.get("path", ["/"])[0] or "/").strip()
    service_name = (query.get("serviceName", [""])[0] or "").strip()
    pbk = (query.get("pbk", [""])[0] or "").strip()
    sid = (query.get("sid", [""])[0] or "").strip()
    spx = (query.get("spx", ["/"])[0] or "/").strip()
    alpn_raw = (query.get("alpn", [""])[0] or "").strip()
    alpn = [x.strip() for x in alpn_raw.split(",") if x.strip()] if alpn_raw else []

    stream: dict[str, Any] = {"network": net, "security": sec}
    if sec == "tls":
        tls_cfg: dict[str, Any] = {"serverName": sni or host_hdr or fallback_sni, "fingerprint": fp or "chrome", "allowInsecure": False}
        if alpn:
            tls_cfg["alpn"] = alpn
        stream["tlsSettings"] = tls_cfg
    elif sec == "reality":
        stream["realitySettings"] = {
            "serverName": sni or fallback_sni,
            "fingerprint": fp or "chrome",
            "publicKey": pbk,
            "shortId": sid,
            "spiderX": spx or "/",
        }

    if net == "ws":
        stream["wsSettings"] = {"path": path or "/", "headers": {"Host": host_hdr or sni or fallback_sni}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": service_name or path.lstrip("/"), "multiMode": False}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path or "/", "host": host_hdr or sni or fallback_sni}
    elif net == "xhttp":
        xh_cfg: dict[str, Any] = {"path": path or "/"}
        if host_hdr or sni:
            xh_cfg["host"] = host_hdr or sni
        stream["xhttpSettings"] = xh_cfg
    elif net == "http":
        http_cfg: dict[str, Any] = {"path": path or "/"}
        if host_hdr or sni:
            http_cfg["host"] = [host_hdr or sni]
        stream["httpSettings"] = http_cfg
    return stream


def _line_to_outbound(line: str, tag: str = "proxy") -> Optional[dict]:
    cleaned = clean_config_line(line)
    try:
        if cleaned.startswith("vless://"):
            p = urllib.parse.urlparse(cleaned)
            host, port, uid = (p.hostname or "").strip().strip("[]"), int(p.port or 443), urllib.parse.unquote(p.username or "").strip()
            if not host or not _valid_port(port) or not uid:
                return None
            q = urllib.parse.parse_qs(p.query)
            user_obj: dict[str, Any] = {"id": uid, "encryption": (q.get("encryption", ["none"])[0] or "none").strip()}
            flow = (q.get("flow", [""])[0] or "").strip()
            if flow:
                user_obj["flow"] = flow
            return {"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]}, "streamSettings": _build_stream_settings(q, host)}
        if cleaned.startswith("vmess://"):
            b64 = cleaned[8:].strip()
            b64 += "=" * (-len(b64) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            if not isinstance(data, dict):
                return None
            host, port, uid, aid = str(data.get("add", "")).strip().strip("[]"), int(data.get("port", 0)), str(data.get("id", "")).strip(), int(data.get("aid", 0) or 0)
            if not host or not _valid_port(port) or not uid:
                return None
            net = str(data.get("net", "tcp") or "tcp").strip().lower()
            tls_flag = str(data.get("tls", "")).strip().lower() in ("tls", "1", "true", "yes")
            sni, h_host, path = str(data.get("sni") or "").strip(), str(data.get("host") or "").strip(), str(data.get("path") or "/").strip() or "/"
            stream: dict[str, Any] = {"network": net, "security": "tls" if tls_flag else "none"}
            if tls_flag:
                stream["tlsSettings"] = {"serverName": sni or h_host or host, "fingerprint": "chrome", "allowInsecure": False}
            if net == "ws":
                stream["wsSettings"] = {"path": path, "headers": {"Host": h_host or sni or host}}
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": path, "multiMode": False}
            elif net == "http":
                stream["httpSettings"] = {"path": path, **({"host": [h_host]} if h_host else {})}
            elif net == "xhttp":
                stream["xhttpSettings"] = {"path": path, **({"host": h_host} if h_host else {})}
            return {"tag": tag, "protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "alterId": aid, "security": "auto"}]}]}, "streamSettings": stream}
        if cleaned.startswith("trojan://"):
            p = urllib.parse.urlparse(cleaned)
            host, port, password = (p.hostname or "").strip().strip("[]"), int(p.port or 443), urllib.parse.unquote(p.username or "").strip()
            if not host or not _valid_port(port) or not password:
                return None
            q = urllib.parse.parse_qs(p.query)
            if "security" not in q:
                q["security"] = ["tls"]
            stream = _build_stream_settings(q, host)
            if stream.get("security") == "none":
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": host, "fingerprint": "chrome", "allowInsecure": False}
            return {"tag": tag, "protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": password}]}, "streamSettings": stream}
    except Exception:
        pass
    return None


def _try_decode_b64_text(text: str) -> str:
    compact = re.sub(r"\s+", "", text.strip())
    if len(compact) < 12 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return ""
    padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = dec(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            continue
    return ""


def extract_uris_from_text(text: str) -> list[str]:
    if not text:
        return []
    blobs = [text]
    decoded = _try_decode_b64_text(text)
    if decoded:
        blobs.append(decoded)
    found: list[str] = []
    for blob in blobs:
        for line in blob.splitlines():
            item = line.strip().strip('"').strip("'").rstrip(",")
            if item.startswith(("vless://", "vmess://", "trojan://")):
                found.append(item)
        if not found:
            for m in re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", blob):
                found.append(m.strip().rstrip(","))
    return found


def _load_sources_from_file_or_url() -> tuple[list[str], list[str]]:
    raw_text = ""
    if SOURCES_FILE and os.path.exists(SOURCES_FILE):
        try:
            with open(SOURCES_FILE, "r", encoding="utf-8", errors="ignore") as f:
                raw_text = f.read()
        except Exception:
            raw_text = ""
    if not raw_text.strip() and SOURCES_LIST_URL:
        try:
            r = _session.get(SOURCES_LIST_URL, timeout=12.0)
            if r.status_code == 200 and r.text:
                raw_text = r.text
        except Exception:
            raw_text = ""
    if not raw_text.strip():
        return [], []
    cb_urls, bs_urls, in_wl = [], [], False
    for line in raw_text.splitlines():
        s = line.strip()
        if not s:
            continue
        norm = re.sub(r"\s+", " ", s.lower()).lstrip("#").strip()
        if norm in ("white list", "whitelist", "white_list", "bs", "бс") or norm.startswith("white list"):
            in_wl = True
            continue
        if s.startswith("#"):
            continue
        m = re.search(r"https?://[^\s#\"'<>]+", s)
        if m:
            u = m.group(0).rstrip(",")
            (bs_urls if in_wl else cb_urls).append(u)
    return list(dict.fromkeys(cb_urls)), list(dict.fromkeys(bs_urls))


def _fetch_uris_from_url(url: str) -> tuple[str, list[str]]:
    try:
        r = _session.get(url, timeout=TIMEOUT_PER_URL + 2.0)
        if r.status_code != 200 or not r.text:
            return url, []
        return url, extract_uris_from_text(r.text)
    except Exception:
        return url, []


def _dedup_raw_lines(lines: list[str]) -> list[str]:
    seen_keys: set[str] = set()
    out: list[str] = []
    for raw in lines:
        c = clean_config_line(raw)
        if not c or not extract_address_port_id(c):
            continue
        k = canonical_proxy_key(c)
        if k not in seen_keys:
            seen_keys.add(k)
            out.append(c)
    return out


# =========================================================================
# ШАГ 1: Асинхронный TCP prefilter (подход из v2rayChecker.py)
# =========================================================================
async def _async_resolve(host: str, cache: dict[str, asyncio.Task]) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    if host not in cache:
        loop = asyncio.get_running_loop()

        async def _do():
            try:
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(host, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM),
                    timeout=TCP_RESOLVE_TIMEOUT,
                )
                return list(dict.fromkeys(i[4][0] for i in infos))[:2]
            except Exception:
                return []

        cache[host] = asyncio.ensure_future(_do())
    return await cache[host]


async def _async_tcp_connect(ip: str, port: int, timeout: float) -> tuple[Optional[float], str]:
    t0 = time.perf_counter()
    writer = None
    try:
        _r, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        return (time.perf_counter() - t0) * 1000.0, "ok"
    except asyncio.TimeoutError:
        return None, "timeout"
    except ConnectionRefusedError:
        return None, "refused"
    except OSError:
        return None, "unreachable"
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def _async_tcp_filter(lines: list[str], max_ping_ms: float) -> list[tuple[float, str]]:
    probe_items: list[tuple[str, str, int]] = []
    for line in lines:
        hp = extract_host_port(line)
        if not hp:
            continue
        host, port = hp
        if is_blacklisted(host, port) or is_private_or_loopback_ip(host):
            continue
        probe_items.append((line, host, port))

    if not probe_items:
        return []

    dns_tasks: dict[str, asyncio.Task] = {}
    results: list[tuple[float, str]] = []
    it = iter(probe_items)

    async def worker():
        for line, host, port in it:
            ips = await _async_resolve(host, dns_tasks)
            if not ips:
                continue
            for attempt in range(TCP_RETRIES + 1):
                retryable = False
                for ip in ips:
                    if is_private_or_loopback_ip(ip):
                        continue
                    ms, reason = await _async_tcp_connect(ip, port, TCP_CHECK_TIMEOUT)
                    if ms is not None:
                        if ms <= max_ping_ms:
                            results.append((ms, line))
                        retryable = False
                        break
                    if reason == "timeout":
                        retryable = True
                if not retryable:
                    break

    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _l, _c: None)
    workers = [asyncio.ensure_future(worker()) for _ in range(min(TCP_CONCURRENCY, len(probe_items)))]
    await asyncio.gather(*workers)
    for t in dns_tasks.values():
        if not t.done():
            t.cancel()
    results.sort(key=lambda x: x[0])
    return results


def tcp_prefilter_lines(lines: list[str], max_ping_ms: float) -> list[tuple[float, str]]:
    try:
        return asyncio.run(_async_tcp_filter(lines, max_ping_ms))
    except Exception:
        return []


# =========================================================================
# ШАГ 2: Проверка в 3 регионах РФ
# =========================================================================
def resolve_three_ru_regions() -> list[tuple[str, str]]:
    try:
        resp = _session.get("https://check-host.net/nodes/hosts", timeout=6.0)
        if resp.status_code != 200:
            return []
        nodes_map = resp.json().get("nodes", {})
        ru_list = [
            (str(meta["location"][2]).strip(), str(nid).strip())
            for nid, meta in nodes_map.items()
            if len(meta.get("location") or []) >= 3 and str(meta["location"][0]).strip().lower() == "ru"
        ]
        picked, used_ids, used_cities = [], set(), set()
        for city, nid in ru_list:
            low = city.lower()
            if any(k in low for k in ("moscow", "moskva", "podmoskov")):
                picked.append((f"Москва ({city})", nid))
                used_ids.add(nid)
                used_cities.add(low)
                break
        for city, nid in ru_list:
            low = city.lower()
            if nid not in used_ids and any(k in low for k in ("petersburg", "spb", "saint")):
                picked.append((f"СПб ({city})", nid))
                used_ids.add(nid)
                used_cities.add(low)
                break
        for city, nid in ru_list:
            low = city.lower()
            if len(picked) >= 3:
                break
            if nid not in used_ids and low not in used_cities:
                picked.append((f"РФ ({city})", nid))
                used_ids.add(nid)
                used_cities.add(low)
        return picked[:3]
    except Exception:
        return []


def check_host_3_ru_regions(
    line: str,
    tcp_ms: float,
    ru_regions: list[tuple[str, str]],
    max_ru_ping_ms: float,
    deadline_monotonic: float,
) -> Optional[float]:
    if not time_left(deadline_monotonic):
        return None
    if not ru_regions:
        return tcp_ms
    hp = extract_host_port(line)
    if not hp:
        return None
    target_host = resolve_host(hp[0]) or hp[0]
    port = hp[1]
    node_ids = [nid for _, nid in ru_regions]
    needed_ok = min(RU_3REG_MIN_OK, len(node_ids))
    try:
        params = [("host", f"{target_host}:{port}")] + [("node", nid) for nid in node_ids]
        req = _session.get("https://check-host.net/check-tcp", params=params, headers={"Accept": "application/json"}, timeout=4.5)
        if req.status_code != 200:
            return tcp_ms
        req_id = req.json().get("request_id")
        if not req_id:
            return tcp_ms
        deadline = min(time.time() + RU_3REG_POLL_TIMEOUT, deadline_monotonic)
        while time.time() < deadline:
            time.sleep(0.9)
            poll = _session.get(f"https://check-host.net/check-result/{req_id}", headers={"Accept": "application/json"}, timeout=4.5)
            if poll.status_code != 200:
                continue
            data = poll.json()
            if all(data.get(nid) is not None for nid in node_ids):
                ok_times = []
                for _, nid in ru_regions:
                    arr = data.get(nid)
                    if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                        first = arr[0]
                        if "error" not in first and "time" in first:
                            t_ms = float(first["time"]) * 1000.0
                            if t_ms <= max_ru_ping_ms:
                                ok_times.append(t_ms)
                return (sum(ok_times) / len(ok_times)) if len(ok_times) >= needed_ok else None
        return None
    except Exception:
        return tcp_ms


# =========================================================================
# ШАГ 3: Xray-проверка, скорость и сборка Happ JSON
# =========================================================================
def _extract_server_sni(line: str, outbound: dict, sni_pool: list[str]) -> str:
    if sni_pool:
        return sni_pool[0]
    stream = outbound.get("streamSettings") or {}
    sec = stream.get("security")
    if sec == "reality":
        sn = (stream.get("realitySettings") or {}).get("serverName")
        if sn and not is_ipv4_literal(sn):
            return sn
    if sec == "tls":
        sn = (stream.get("tlsSettings") or {}).get("serverName")
        if sn and not is_ipv4_literal(sn):
            return sn
    hp = extract_host_port(line)
    if hp and not is_ipv4_literal(hp[0]):
        return hp[0]
    return "gosuslugi.ru"


def build_mobile_whitelist_xray_config(line: str, outbound: dict, remarks: str, sni_pool: list[str]) -> dict:
    cfg = copy.deepcopy(XRAY_MOBILE_WHITELIST_TEMPLATE)
    cfg["remarks"] = remarks
    hp = extract_host_port(line)
    address, port = (hp[0], hp[1]) if hp else ("127.0.0.1", 443)
    active_sni = _extract_server_sni(line, outbound, sni_pool)

    proto = outbound.get("protocol", "vless")
    vnext = (outbound.get("settings") or {}).get("vnext") or []
    servers_list = (outbound.get("settings") or {}).get("servers") or []

    if proto == "vless" and vnext:
        u0 = (vnext[0].get("users") or [{}])[0]
        user_entry: dict[str, Any] = {"id": u0.get("id", ""), "encryption": u0.get("encryption", "none"), "level": 8}
        if u0.get("flow"):
            user_entry["flow"] = u0["flow"]
        mobile_outbound: dict[str, Any] = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": address, "port": port, "users": [user_entry]}]}}
    elif proto == "vmess" and vnext:
        u0 = (vnext[0].get("users") or [{}])[0]
        mobile_outbound = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {"vnext": [{"address": address, "port": port, "users": [{"id": u0.get("id", ""), "alterId": int(u0.get("alterId", 0) or 0), "security": u0.get("security", "auto"), "level": 8}]}]},
        }
    elif proto == "trojan" and servers_list:
        s0 = servers_list[0]
        mobile_outbound = {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": address, "port": port, "password": s0.get("password", ""), "level": 8}]}}
    else:
        mobile_outbound = copy.deepcopy(outbound)
        mobile_outbound["tag"] = "proxy"

    orig_stream = outbound.get("streamSettings") or {}
    orig_net = orig_stream.get("network")
    orig_path = "/library/digest/"
    if orig_net in ("ws", "httpupgrade", "xhttp", "http"):
        orig_path = (orig_stream.get(f"{orig_net}Settings") or {}).get("path") or orig_path
    if not orig_path.startswith("/"):
        orig_path = "/" + orig_path

    if orig_stream.get("security") == "reality":
        r_cfg = orig_stream.get("realitySettings") or {}
        r_sni = active_sni or (r_cfg.get("serverName") or "")
        mobile_outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "serverName": r_sni,
                "fingerprint": r_cfg.get("fingerprint") or "chrome",
                "publicKey": r_cfg.get("publicKey") or "",
                "shortId": r_cfg.get("shortId") or "",
                "spiderX": r_cfg.get("spiderX") or "/",
            },
            "xhttpSettings": {"mode": "packet-up", "host": r_sni, "path": orig_path},
        }
    else:
        mobile_outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"serverName": active_sni, "alpn": ["h2", "http/1.1"], "fingerprint": "chrome", "allowInsecure": False},
            "xhttpSettings": {"mode": "packet-up", "host": active_sni, "path": orig_path},
        }

    cfg["outbounds"] = [mobile_outbound] + cfg["outbounds"]
    return cfg


def build_full_xray_config(line: str, outbound: dict, remarks: str, is_white: bool, sni_pool: list[str]) -> dict:
    if is_white:
        return build_mobile_whitelist_xray_config(line, outbound, remarks, sni_pool)
    cfg = copy.deepcopy(XRAY_BASE_TEMPLATE)
    cfg["remarks"] = remarks
    proxy_out = copy.deepcopy(outbound)
    proxy_out["tag"] = "proxy"
    cfg["outbounds"] = [proxy_out] + cfg["outbounds"]
    return cfg


def get_free_port() -> int:
    with socket.socket() as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = XRAY_STARTUP_TIMEOUT, proc: Optional[subprocess.Popen] = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.12)
                s.connect(("127.0.0.1", port))
                return True
        except OSError:
            time.sleep(0.04)
    return False


def _spawn_xray(outbound: dict, http_port: int):
    xray_bin = find_xray_binary()
    if not xray_bin:
        log_diag("xray binary not found in PATH or standard folders")
        return None, None
    config = {
        "inbounds": [{"listen": "127.0.0.1", "port": http_port, "protocol": "http"}],
        "outbounds": [{**outbound, "tag": "proxy"}, {"protocol": "freedom", "tag": "direct"}],
        "log": {"loglevel": "none"},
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
    except OSError as exc:
        log_diag(f"failed to spawn xray ({xray_bin}): {exc}")
        return None, None


def _stop_xray(proc, path) -> None:
    if proc:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=0.4)
        except subprocess.TimeoutExpired:
            pass
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def _probe_url(url: str, timeout: float, expected_status: Optional[int], body_marker: Optional[str], proxies: dict[str, str], latency_out: list[float]) -> bool:
    t0 = time.perf_counter()
    r = requests.get(url, proxies=proxies, timeout=timeout, allow_redirects=True, verify=True)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if expected_status is not None and r.status_code != expected_status:
        return False
    if expected_status is None and not (200 <= r.status_code < 400):
        return False
    if any(bad in (r.url or "").lower() for bad in ("zapret", "blocked", "censored", "rkn", "captive")):
        return False
    if r.status_code != 204:
        body_text = r.text or ""
        if len(body_text.strip()) < 16:
            return False
        sample = body_text[:32768].lower()
        if any(bad in sample for bad in BLOCK_MARKERS):
            return False
        if body_marker and body_marker.lower() not in sample:
            return False
    latency_out.append(elapsed_ms)
    return True


def _probe_urls_with_proxies(
    proxies: dict[str, str],
    checks: list[tuple[str, str, Optional[int], Optional[str]]],
    timeout: float,
    min_hits: int,
    deadline_monotonic: float,
    max_latency_ms: Optional[float] = None,
    fast_any_hit: bool = False,
) -> tuple[bool, float]:
    hits = 0
    lats: list[float] = []
    for _, url, exp_st, marker in checks:
        if not time_left(deadline_monotonic):
            break
        try:
            if _probe_url(url, timeout, exp_st, marker, proxies, lats):
                hits += 1
                if fast_any_hit and hits >= min_hits:
                    if max_latency_ms is None or (lats and max(lats) <= max_latency_ms):
                        return True, (sum(lats) / len(lats)) if lats else 0.0
        except requests.RequestException:
            continue
    if hits < min_hits:
        return False, 0.0
    avg_lat = (sum(lats) / len(lats)) if lats else 0.0
    if max_latency_ms is not None and lats and max(lats) > max_latency_ms:
        return False, avg_lat
    return True, avg_lat


def _detect_exit_ip(proxies: dict[str, str]) -> Optional[str]:
    for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            r = requests.get(ip_url, proxies=proxies, timeout=1.8)
            cand = (r.text or "").strip()
            if r.status_code == 200 and cand and len(cand) <= 64:
                return cand
        except requests.RequestException:
            continue
    return None


def evaluate_config_session(line: str, deadline_monotonic: float, check_pop: bool = True, check_tspu: bool = True, detect_loc: bool = True) -> Optional[dict[str, Any]]:
    if not time_left(deadline_monotonic):
        return None
    outbound = _line_to_outbound(line)
    if not outbound:
        return None
    http_port = get_free_port()
    proc, cfg_path = _spawn_xray(outbound, http_port)
    if not proc:
        return None
    try:
        if not wait_for_port(http_port, proc=proc):
            return None
        proxies = {"http": f"http://127.0.0.1:{http_port}", "https": f"http://127.0.0.1:{http_port}"}
        ok_base, base_lat = _probe_urls_with_proxies(proxies, [(u, u, 204, None) for u in BASE_TEST_URLS], TIMEOUT_PER_URL, 1, deadline_monotonic, MAX_PROBE_LATENCY_MS, fast_any_hit=True)
        if not ok_base:
            return None
        if check_pop:
            ok_pop, pop_lat = _probe_urls_with_proxies(proxies, POP_APP_CHECKS, POP_APP_TIMEOUT, MIN_POP_APP_HITS, deadline_monotonic, MAX_PROBE_LATENCY_MS)
            if not ok_pop:
                return None
            if pop_lat > 0:
                base_lat = (base_lat + pop_lat) / 2.0
        if check_tspu:
            ok_tspu, tspu_lat = _probe_urls_with_proxies(proxies, TSPU_CHECKS, TSPU_CHECK_TIMEOUT, MIN_TSPU_HITS, deadline_monotonic, MAX_TSPU_LATENCY_MS)
            if not ok_tspu:
                return None
            if tspu_lat > 0:
                base_lat = (base_lat + tspu_lat) / 2.0
        country_name, country_flag, country_code = ("Европа", EU_FLAG, "EU")
        if detect_loc:
            hp = extract_host_port(line)
            exit_ip = _detect_exit_ip(proxies)
            country_name, country_flag, country_code = get_country_by_ip_or_host(exit_ip or (hp[0] if hp else ""))
        return {"ok": True, "latency_ms": base_lat, "country_name": country_name, "country_flag": country_flag, "country_code": country_code}
    except Exception:
        return None
    finally:
        _stop_xray(proc, cfg_path)


def measure_speed_via_proxy(line: str, min_speed_mbps: float, deadline_monotonic: float) -> float:
    if not time_left(deadline_monotonic):
        return 0.0
    outbound = _line_to_outbound(line)
    if not outbound:
        return 0.0
    http_port = get_free_port()
    proc, cfg_path = _spawn_xray(outbound, http_port)
    if not proc:
        return 0.0
    try:
        if not wait_for_port(http_port, proc=proc):
            return 0.0
        proxies = {"http": f"http://127.0.0.1:{http_port}", "https": f"http://127.0.0.1:{http_port}"}
        best_mbps = 0.0
        for st_url in SPEEDTEST_URLS:
            if not time_left(deadline_monotonic):
                break
            try:
                t0 = time.perf_counter()
                total_bytes = 0
                with requests.get(st_url, proxies=proxies, timeout=SPEEDTEST_TIMEOUT, stream=True, verify=True) as r:
                    if r.status_code != 200:
                        continue
                    for chunk in r.iter_content(chunk_size=65536):
                        if chunk:
                            total_bytes += len(chunk)
                        if (time.perf_counter() - t0) >= SPEEDTEST_TIMEOUT:
                            break
                elapsed = max(time.perf_counter() - t0, 0.05)
                if total_bytes >= MIN_TRANSFER_BYTES:
                    mbps = (total_bytes * 8.0) / (elapsed * 1_000_000.0)
                    if 0.0 < mbps <= MAX_SANE_SPEED_MBPS and mbps > best_mbps:
                        best_mbps = round(mbps, 2)
                if best_mbps >= min_speed_mbps:
                    break
            except requests.RequestException:
                continue
        return best_mbps if best_mbps >= min_speed_mbps else 0.0
    except Exception:
        return 0.0
    finally:
        _stop_xray(proc, cfg_path)


def expand_reality_with_sni_pool(located_items: list[dict[str, Any]], sni_pool: list[str], deadline_monotonic: float) -> list[dict[str, Any]]:
    base_list = [dict(x, sni_tag=None) for x in located_items]
    if not REALITY_SNI_EXPAND or not sni_pool or not time_left(deadline_monotonic):
        return base_list
    variants = []
    for item in located_items[:25]:
        if not is_vless_reality(item["line"]):
            continue
        for sni in sni_pool:
            var_line = replace_reality_sni(item["line"], sni)
            if var_line and var_line != clean_config_line(item["line"]):
                variants.append((item, var_line, sni))
    if not variants:
        return base_list
    verified = set()
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, 14)) as ex:
        fut_map = {
            ex.submit(evaluate_config_session, vline, time.monotonic() + REALITY_SNI_CHECK_TIMEOUT + 1.5, False, False, False): vline
            for _, vline, _ in variants
        }
        for fut in as_completed(fut_map):
            if not time_left(deadline_monotonic):
                break
            try:
                res = fut.result()
                if res and res.get("ok"):
                    verified.add(fut_map[fut])
            except Exception:
                continue
    out = list(base_list)
    for item, vline, sni in variants:
        if vline in verified:
            clone = dict(item)
            clone["line"] = vline
            clone["sni_tag"] = sni
            out.append(clone)
    return out


def _build_autoselect_entry(items: list[dict[str, Any]], is_white: bool) -> Optional[dict]:
    base_cfg = copy.deepcopy(XRAY_MOBILE_WHITELIST_TEMPLATE if is_white else XRAY_BASE_TEMPLATE)
    server_outbounds, tags = [], []
    for idx, item in enumerate(items[:AUTO_SELECT_TOP_N], start=1):
        tag = f"srv-{idx:02d}"
        ob = _line_to_outbound(item["line"], tag=tag)
        if not ob:
            continue
        if is_white:
            full_m = build_mobile_whitelist_xray_config(item["line"], ob, tag, active_sni_pool)
            m_proxy = next((o for o in (full_m.get("outbounds") or []) if o.get("tag") == "proxy"), None)
            if m_proxy:
                m_proxy["tag"] = tag
                server_outbounds.append(m_proxy)
                tags.append(tag)
                continue
        server_outbounds.append(ob)
        tags.append(tag)
    if not server_outbounds:
        return None
    avg_ms = sum(x["latency_ms"] for x in items[:AUTO_SELECT_TOP_N]) / len(items[:AUTO_SELECT_TOP_N])
    base_cfg["remarks"] = format_server_label("⚡", "Автовыбор", avg_ms)
    base_cfg["outbounds"] = [{"tag": "auto-select", "protocol": "freedom", "settings": {}}, *server_outbounds, *(base_cfg.get("outbounds") or [])]
    base_cfg["observatory"] = {"subjectSelector": tags, "probeURL": "https://www.gstatic.com/generate_204", "probeInterval": "30s", "enableConcurrency": True}
    routing = base_cfg.get("routing") or {}
    routing["balancers"] = list(routing.get("balancers") or []) + [{"tag": "auto-balancer", "selector": ["srv-"], "strategy": {"type": "leastPing"}}]
    routing["rules"] = [{"type": "field", "network": "tcp,udp", "balancerTag": "auto-balancer"}] + list(routing.get("rules") or [])
    base_cfg["routing"] = routing
    return base_cfg


def _build_happ_json_payload(items: list[dict[str, Any]], is_white: bool) -> dict[str, Any]:
    servers = []
    auto_entry = _build_autoselect_entry(items, is_white=is_white)
    if auto_entry is not None:
        servers.append(auto_entry)
    for item in items:
        ob = _line_to_outbound(item["line"], tag="proxy")
        if not ob:
            continue
        remarks = format_server_label(item["country_flag"], item["country_name"], item["latency_ms"])
        servers.append(build_full_xray_config(item["line"], ob, remarks, is_white, active_sni_pool))
    return {
        "profile-title": SUB_TITLE,
        "profile-description": build_subscription_description(len(servers)),
        "support-url": TG_URL,
        "profile-web-page-url": SITE_URL,
        "telegram": TG_LINK_SHORT,
        "website": SITE_URL,
        "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "servers_count": len(servers),
        "servers": servers,
    }


def _run_pipeline_for_mode(
    mode_tag: str,
    urls: list[str],
    ru_regions: list[tuple[str, str]],
    max_ru_ping_ms: float,
    min_speed_mbps: float,
    is_white: bool,
    deadline_monotonic: float,
) -> list[dict[str, Any]]:
    log(f"=== Режим [{mode_tag}] | источников: {len(urls)} ===")
    if not urls or not time_left(deadline_monotonic):
        return []

    raw_uris, ok_sources = [], 0
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        for fut in as_completed([ex.submit(_fetch_uris_from_url, u) for u in urls]):
            if not time_left(deadline_monotonic):
                break
            try:
                src_url, got = fut.result()
                if got:
                    ok_sources += 1
                    raw_uris.extend(got)
                    log(f"  [{mode_tag}] +{len(got)} из {src_url}")
            except Exception:
                continue

    dedup_uris = _dedup_raw_lines(raw_uris)
    if MAX_CANDIDATES > 0:
        dedup_uris = dedup_uris[:MAX_CANDIDATES]
    log(f"[{mode_tag}] Источников ответило: {ok_sources}/{len(urls)}, уникальных конфигов: {len(dedup_uris)}")

    # Шаг 1: Асинхронный TCP prefilter
    tcp_pool = dedup_uris[:MAX_TCP_CANDIDATES] if MAX_TCP_CANDIDATES > 0 else dedup_uris
    tcp_alive = tcp_prefilter_lines(tcp_pool, MAX_TCP_PING_MS)
    log(f"[{mode_tag}] Шаг 1 (TCP prefilter): прошли {len(tcp_alive)}/{len(tcp_pool)}")

    # Шаг 2: 3 региона РФ
    ru_pool = tcp_alive[:MAX_RU_3REG_CANDIDATES] if MAX_RU_3REG_CANDIDATES > 0 else tcp_alive
    ru_alive = []
    if ru_pool:
        with ThreadPoolExecutor(max_workers=RU_3REG_WORKERS) as ex:
            fmap = {
                ex.submit(check_host_3_ru_regions, line, tcp_ms, ru_regions, max_ru_ping_ms, deadline_monotonic): line
                for tcp_ms, line in ru_pool
            }
            for fut in as_completed(fmap):
                if not time_left(deadline_monotonic):
                    break
                try:
                    ru_ms = fut.result()
                    if ru_ms is not None:
                        ru_alive.append((ru_ms, fmap[fut]))
                except Exception:
                    continue
    ru_alive.sort(key=lambda x: x[0])
    xray_pool = ru_alive[:MAX_XRAY_STAGE_CANDIDATES] if MAX_XRAY_STAGE_CANDIDATES > 0 else ru_alive
    log(f"[{mode_tag}] Шаг 2 (3 региона РФ): прошли {len(ru_alive)}, в Xray взято {len(xray_pool)}")

    # Шаг 3: Xray-проверка (65% оставшегося времени), затем скорость (35%)
    budget = max(30.0, deadline_monotonic - time.monotonic())
    xray_deadline = time.monotonic() + (budget * 0.65)
    located = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        fmap = {ex.submit(evaluate_config_session, line, xray_deadline, True, True, True): (ru_ms, line) for ru_ms, line in xray_pool}
        for fut in as_completed(fmap):
            if not time_left(xray_deadline):
                break
            ru_ms, line = fmap[fut]
            try:
                info = fut.result()
                if info and info.get("ok"):
                    c_code = str(info.get("country_code") or "EU")
                    if c_code not in BLOCKED_COUNTRIES:
                        located.append(
                            {
                                "line": line,
                                "speed": 0.0,
                                "latency_ms": ru_ms if ru_ms > 0 else float(info.get("latency_ms") or 100.0),
                                "country_name": str(info.get("country_name") or "Европа"),
                                "country_flag": str(info.get("country_flag") or EU_FLAG),
                                "country_code": c_code,
                                "is_white": is_white,
                                "sni_tag": None,
                            }
                        )
                else:
                    hp = extract_host_port(line)
                    if hp:
                        mark_blacklisted(hp[0], hp[1])
            except Exception:
                continue

    located.sort(key=lambda x: x["latency_ms"])
    expanded = expand_reality_with_sni_pool(located, active_sni_pool, xray_deadline)
    if MAX_SPEED_CANDIDATES > 0 and len(expanded) > MAX_SPEED_CANDIDATES:
        expanded = expanded[:MAX_SPEED_CANDIDATES]
    log(f"[{mode_tag}] Шаг 3 (Xray): прошли {len(expanded)}")

    speed_checked = []
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, 14)) as ex:
        fmap = {ex.submit(measure_speed_via_proxy, item["line"], min_speed_mbps, deadline_monotonic): item for item in expanded}
        for fut in as_completed(fmap):
            if not time_left(deadline_monotonic):
                break
            try:
                spd = fut.result()
                if spd > 0.0:
                    speed_checked.append(dict(fmap[fut], speed=spd))
            except Exception:
                continue

    speed_checked.sort(key=lambda x: (-x["speed"], x["latency_ms"]))
    final_items = speed_checked[:MAX_PER_COUNTRY]
    log(f"[{mode_tag}] Итого готовых серверов: {len(final_items)}")
    return final_items


def _write_text_subscription(path: str, items: list[dict[str, Any]]) -> None:
    lines = [
        f"#profile-title: {SUB_TITLE}",
        f"#profile-description: {build_subscription_description(len(items))}",
        f"#support-url: {TG_URL}",
        f"#profile-web-page-url: {SITE_URL}",
    ] + [apply_label_to_uri(x["line"], format_server_label(x["country_flag"], x["country_name"], x["latency_ms"])) for x in items]
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def _write_json(path: str, payload: Any) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def main() -> None:
    started_at = time.monotonic()
    overall_deadline = started_at + MAX_RUN_SECONDS
    load_blacklist()

    global active_sni_pool
    active_sni_pool = select_working_ru_sni_pool()

    ru_regions = resolve_three_ru_regions()
    log(f"Узлы РФ ({len(ru_regions)}): {[lbl for lbl, _ in ru_regions]}")

    cb_urls, bs_urls = _load_sources_from_file_or_url()
    cb_deadline = started_at + (MAX_RUN_SECONDS * 0.55)

    cb_items = _run_pipeline_for_mode("ЧБ", cb_urls, ru_regions, MAX_RU_PING_MS, MIN_SPEED_MBPS, False, cb_deadline)
    bs_items = _run_pipeline_for_mode("БС", bs_urls, ru_regions, WHITE_MAX_RU_PING_MS, WHITE_MIN_SPEED_MBPS, True, overall_deadline)

    _write_json(HAPP_JSON_FILE, _build_happ_json_payload(cb_items, is_white=False))
    _write_text_subscription(WORKING_OUTPUT, cb_items)
    _write_json(HAPP_WL_JSON_FILE, _build_happ_json_payload(bs_items, is_white=True))
    _write_text_subscription(WL_WORKING_OUTPUT, bs_items)

    save_blacklist()
    log("Готово.")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(0)))
    main()
