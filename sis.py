#!/usr/bin/env python3
import argparse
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
from typing import Optional

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SOURCES_LIST_URL = os.getenv(
    "SOURCES_LIST_URL",
    "https://raw.githubusercontent.com/qw1ls/vlessqwils/refs/heads/main/sources.txt",
)
WHITELIST_URL = os.getenv("WHITELIST_URL", "").strip()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPOSITORY = os.getenv("GITHUB_REPOSITORY", "").strip()
BRANCH = os.getenv("BRANCH", "main").strip()
UPLOAD_VIA_API = os.getenv("UPLOAD_VIA_API", "0").strip().lower() in ("1", "true", "yes")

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
BLACKLIST_AGE_LIMIT = int(os.getenv("BLACKLIST_AGE_LIMIT", str(45 * 60)))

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
XRAY_STARTUP_TIMEOUT = float(os.getenv("XRAY_STARTUP_TIMEOUT", "2.5"))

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
    "yandex.ru", "ya.ru", "mail.ru", "vk.com", "vk.ru", "dzen.ru",
    "rutube.ru", "kinopoisk.ru", "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru",
    "dns-shop.ru", "rzd.ru", "max.ru", "vkvideo.ru", "2gis.ru", "habr.com",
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
        "queryStrategy": "UseIPv4",
    },
    "log": {"loglevel": "none"},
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

XRAY_MOBILE_WHITELIST_TEMPLATE: dict = {
    "dns": copy.deepcopy(XRAY_BASE_TEMPLATE["dns"]),
    "inbounds": [
        {
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": {
                "accounts": [{"pass": "7k7LC4mor5H9", "user": "happ-socks"}],
                "auth": "password",
                "udp": True,
                "userLevel": 8,
            },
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
        {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}},
        {"tag": "dns-out", "protocol": "dns"},
    ],
    "remarks": "",
    "routing": copy.deepcopy(XRAY_BASE_TEMPLATE["routing"]),
}

blacklist_dict: dict[tuple[str, int], int] = {}
blacklist_lock = Lock()
country_cache: dict[str, tuple[str, str]] = {}
country_lock = Lock()
dns_cache: dict[str, Optional[str]] = {}
diag_lock = Lock()
diag_shown = 0
xray_bin_cache: Optional[str] = None
active_sni_pool: list[str] = []

_session = requests.Session()
_session.headers.update(
    {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Connection": "close",
    }
)
_retry = Retry(total=1, backoff_factor=0.2, status_forcelist=[429, 500, 502, 503])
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


def _is_valid_uuid(val: str) -> bool:
    if not val or not isinstance(val, str):
        return False
    try:
        u = uuid.UUID(val.strip())
        return str(u) == val.strip().lower()
    except (ValueError, AttributeError):
        return False


def _is_valid_domain(val: str) -> bool:
    if not val or not isinstance(val, str):
        return False
    d = val.strip().lower().lstrip(".")
    if len(d) < 4 or len(d) > 253 or "." not in d:
        return False
    return not re.search(r"[\s/\\:?#@!$&*()+=\[\]{}|<>\"']", d)


def _valid_port(port: int) -> bool:
    return 1 <= port <= 65535


def _safe_int_port(val, default: int = 443) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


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
        if b0 in (0, 10, 127) or b0 >= 224:
            return True
        if b0 == 172 and 16 <= b1 <= 31:
            return True
        if b0 == 192 and b1 == 168:
            return True
        if b0 == 100 and 64 <= b1 <= 127:
            return True
        if b0 == 169 and b1 == 254:
            return True
        return False
    except OSError:
        return False


def resolve_host(host: str) -> Optional[str]:
    if not host:
        return None
    if is_ipv4_literal(host):
        return host
    if host in dns_cache:
        return dns_cache[host]
    try:
        ip = socket.gethostbyname(host)
        dns_cache[host] = ip
        return ip
    except socket.gaierror:
        dns_cache[host] = None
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

        resp = _session.head(
            f"https://{clean_domain}/",
            timeout=(timeout, timeout),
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
    log(f"Предварительная проверка {len(RU_SNI_CANDIDATES)} RU-сайтов для SNI (TLS 1.3 + H2)...")
    working: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=min(12, len(RU_SNI_CANDIDATES))) as ex:
        fut_map = {ex.submit(probe_single_ru_sni, d): d for d in RU_SNI_CANDIDATES}
        for fut in as_completed(fut_map):
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                working.append(res)
    working.sort(key=lambda x: x[1])
    for dom, ms in working:
        log(f"  [SNI OK] {dom} -> TLS 1.3 за {ms:.1f} мс")
    selected = [dom for dom, _ in working[:REALITY_SNI_TOP_N]] or RU_SNI_CANDIDATES[:REALITY_SNI_TOP_N]
    log(f"Пул SNI ({len(selected)} шт.): {', '.join(selected)}")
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


def time_left(started_at: float) -> bool:
    return (time.monotonic() - started_at) < MAX_RUN_SECONDS


def load_whitelist_domains() -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()
    for d in DEFAULT_WHITELIST_DOMAINS:
        clean = d.strip().lower().lstrip(".")
        if clean and clean not in seen:
            seen.add(clean)
            domains.append(clean)
    if WHITELIST_URL:
        try:
            r = _session.get(WHITELIST_URL, timeout=(4, 10))
            if r.status_code == 200:
                for line in r.text.splitlines():
                    clean = line.strip().lower().lstrip(".")
                    if not clean or clean.startswith("#"):
                        continue
                    dom = clean.split()[0]
                    if "." in dom and dom not in seen:
                        seen.add(dom)
                        domains.append(dom)
        except Exception:
            pass
    return domains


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
        (f"http://ip-api.com/json/{ip}?fields=status,country,countryCode", lambda d: (d.get("country", "Unknown"), d.get("countryCode", "").upper()) if d.get("status") == "success" else None),
        (f"https://ipwho.is/{ip}", lambda d: (d.get("country", "Unknown"), d.get("country_code", "").upper()) if d.get("country_code") else None),
        (f"https://freeipapi.com/api/json/{ip}", lambda d: (d.get("countryName", "Unknown"), d.get("countryCode", "").upper()) if d.get("countryCode") else None),
    ]
    random.shuffle(providers)
    for url, parser in providers:
        try:
            r = _session.get(url, timeout=(2.0, 3.0))
            if r.status_code == 200:
                res = parser(r.json())
                if res and res[1]:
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
    global blacklist_dict
    blacklist_dict = {}
    if not os.path.exists(BLACKLIST_FILE):
        return
    now = int(time.time())
    try:
        with open(BLACKLIST_FILE, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().rsplit(":", 2)
                if len(parts) != 3:
                    continue
                h, p, ts = parts
                try:
                    p_int, ts_int = int(p), int(ts)
                except ValueError:
                    continue
                if now - ts_int <= BLACKLIST_AGE_LIMIT:
                    blacklist_dict[(h, p_int)] = ts_int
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
    with blacklist_lock:
        blacklist_dict.setdefault((host, port), int(time.time()))


def save_blacklist() -> None:
    now = int(time.time())
    with blacklist_lock:
        snapshot = {k: ts for k, ts in blacklist_dict.items() if now - ts <= BLACKLIST_AGE_LIMIT}
    try:
        with open(BLACKLIST_FILE, "w", encoding="utf-8") as f:
            for (h, p), ts in sorted(snapshot.items()):
                f.write(f"{h}:{p}:{ts}\n")
    except OSError:
        pass


def clean_config_line(line: str) -> str:
    return re.split(r"[#\s]", line.strip(), maxsplit=1)[0].strip()


def _decode_vmess(cleaned: str) -> Optional[dict]:
    b64 = cleaned[8:]
    if not b64:
        return None
    b64 += "=" * (-len(b64) % 4)
    data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
    return data if isinstance(data, dict) else None


def extract_host_port(line: str) -> Optional[tuple[str, int]]:
    cleaned = clean_config_line(line)
    if not cleaned or len(cleaned) > 8192:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan") and p.hostname:
            port = _safe_int_port(p.port, 443)
            return (p.hostname.lower().strip("[]"), port) if _valid_port(port) else None
        if p.scheme == "vmess":
            data = _decode_vmess(cleaned)
            if not data:
                return None
            host = str(data.get("add", "")).strip().strip("[]").lower()
            port = _safe_int_port(data.get("port"), 443)
            return (host, port) if host and _valid_port(port) else None
    except Exception:
        return None
    return None


def extract_address_port_id(line: str) -> Optional[tuple[str, int, str]]:
    cleaned = clean_config_line(line)
    if not cleaned or len(cleaned) > 8192:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan"):
            host = (p.hostname or "").strip().strip("[]").lower()
            port = _safe_int_port(p.port, 443)
            ident = urllib.parse.unquote(p.username or "").strip()
            if not host or not _valid_port(port) or not ident:
                return None
            if p.scheme == "vless" and not _is_valid_uuid(ident):
                return None
            if p.scheme == "trojan" and len(ident) < 6:
                return None
            return host, port, ident
        if p.scheme == "vmess":
            data = _decode_vmess(cleaned)
            if not data:
                return None
            host = str(data.get("add", "")).strip().strip("[]").lower()
            port = _safe_int_port(data.get("port"), 443)
            ident = str(data.get("id", "")).strip()
            if not host or not _valid_port(port) or not _is_valid_uuid(ident):
                return None
            return host, port, ident
    except Exception:
        return None
    return None


def dedup_key(line: str) -> Optional[str]:
    cleaned = clean_config_line(line)
    if not cleaned:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan") and p.hostname:
            qs = urllib.parse.parse_qs(p.query, keep_blank_values=False)
            norm_q = "&".join(f"{k}={','.join(sorted(v))}" for k, v in sorted(qs.items()))
            return f"{p.scheme}|{p.username}|{p.hostname.lower()}|{_safe_int_port(p.port, 443)}|{norm_q}"
        if p.scheme == "vmess":
            data = _decode_vmess(cleaned)
            if data:
                add = str(data.get("add", "")).lower()
                port = _safe_int_port(data.get("port"), 443)
                uid = str(data.get("id", ""))
                net = str(data.get("net", "tcp"))
                sni = str(data.get("sni") or data.get("host") or "")
                if add and uid:
                    return f"vmess|{uid}|{add}|{port}|{net}|{sni}"
    except Exception:
        pass
    return cleaned


def is_vless_reality(line: str) -> bool:
    cleaned = clean_config_line(line)
    if not cleaned.lower().startswith("vless://"):
        return False
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(cleaned).query)
        sec = (q.get("security", [""])[0] or "").strip().lower()
        pbk = (q.get("pbk", [""])[0] or "").strip()
        return sec == "reality" and len(pbk) >= 16
    except Exception:
        return False


def replace_reality_sni(line: str, new_sni: str) -> Optional[str]:
    cleaned = clean_config_line(line)
    if not is_vless_reality(cleaned) or not new_sni:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        params = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
        updated: list[tuple[str, str]] = []
        has_sni = False
        for k, v in params:
            if k == "sni":
                updated.append(("sni", new_sni))
                has_sni = True
            elif k == "host" and not v:
                updated.append(("host", new_sni))
            else:
                updated.append((k, v))
        if not has_sni:
            updated.append(("sni", new_sni))
        return urllib.parse.urlunparse((p.scheme, p.netloc, p.path, p.params, urllib.parse.urlencode(updated), ""))
    except Exception:
        return None


def _normalize_network(raw_net: str) -> str:
    n = (raw_net or "tcp").strip().lower()
    mapping = {
        "websocket": "ws",
        "ws": "ws",
        "httpupgrade": "httpupgrade",
        "grpc": "grpc",
        "gun": "grpc",
        "h2": "http",
        "http": "http",
        "xhttp": "xhttp",
        "splithttp": "xhttp",
    }
    return mapping.get(n, "tcp")


def _build_stream_settings(query: dict, fallback_host: str, allow_insecure_tls: bool = True) -> dict:
    network = _normalize_network(query.get("type", ["tcp"])[0] or "tcp")
    security = (query.get("security", ["none"])[0] or "none").strip().lower()
    sni = (query.get("sni", query.get("host", [fallback_host]))[0] or fallback_host).strip()
    fp = (query.get("fp", ["chrome"])[0] or "chrome").strip()
    pbk = (query.get("pbk", [""])[0] or "").strip()
    sid = (query.get("sid", [""])[0] or "").strip()
    spx = (query.get("spx", [""])[0] or "").strip()
    path = urllib.parse.unquote((query.get("path", ["/"])[0] or "/").strip()) or "/"
    host_hdr = urllib.parse.unquote((query.get("host", [sni])[0] or sni).strip())

    stream: dict = {"network": network}
    if security == "reality" and pbk:
        stream["security"] = "reality"
        cfg = {"fingerprint": fp or "chrome", "serverName": sni or fallback_host, "publicKey": pbk, "shortId": sid}
        if spx:
            cfg["spiderX"] = spx
        stream["realitySettings"] = cfg
    elif security in ("tls", "reality"):
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": sni or fallback_host,
            "fingerprint": fp or "chrome",
            "allowInsecure": allow_insecure_tls,
        }
    else:
        stream["security"] = "none"

    if network == "ws":
        stream["wsSettings"] = {"path": path, **({"headers": {"Host": host_hdr}} if host_hdr else {})}
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path, **({"host": host_hdr} if host_hdr else {})}
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": (query.get("serviceName", [""])[0] or "").strip(),
            "multiMode": (query.get("mode", [""])[0] or "").lower() == "multi",
        }
    elif network == "http":
        stream["httpSettings"] = {"path": path, **({"host": [host_hdr]} if host_hdr else {})}
    elif network == "xhttp":
        xh = {"path": path, **({"host": host_hdr} if host_hdr else {})}
        mode = (query.get("mode", [""])[0] or "").strip()
        if mode:
            xh["mode"] = mode
        stream["xhttpSettings"] = xh
    return stream


def _line_to_outbound(line: str, tag: str = "proxy", allow_insecure_tls: bool = True) -> Optional[dict]:
    cleaned = clean_config_line(line)
    try:
        if cleaned.startswith("vless://"):
            p = urllib.parse.urlparse(cleaned)
            host, port = (p.hostname or "").strip().strip("[]"), _safe_int_port(p.port, 443)
            uid = urllib.parse.unquote(p.username or "").strip()
            if not host or not _valid_port(port) or not uid:
                return None
            q = urllib.parse.parse_qs(p.query)
            stream = _build_stream_settings(q, host, allow_insecure_tls=allow_insecure_tls)
            user: dict = {"id": uid, "encryption": "none"}
            flow = (q.get("flow", [""])[0] or "").strip()
            if flow and stream.get("security") in ("tls", "reality") and stream.get("network") == "tcp":
                user["flow"] = flow
            return {"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}, "streamSettings": stream}

        if cleaned.startswith("vmess://"):
            data = _decode_vmess(cleaned)
            if not data:
                return None
            host, port = str(data.get("add", "")).strip().strip("[]"), _safe_int_port(data.get("port"), 443)
            uid = str(data.get("id", "")).strip()
            if not host or not _valid_port(port) or not uid:
                return None
            net = _normalize_network(str(data.get("net", "tcp")))
            sni = str(data.get("sni") or data.get("host") or host).strip()
            path = str(data.get("path") or "/").strip() or "/"
            h_host = str(data.get("host") or sni).strip()
            fp = str(data.get("fp") or "chrome").strip()
            aid = int(data.get("aid", 0) or 0)
            tls_flag = str(data.get("tls", "")).strip().lower()
            stream: dict = {"network": net}
            if tls_flag in ("tls", "1", "true"):
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": sni, "fingerprint": fp or "chrome", "allowInsecure": allow_insecure_tls}
            else:
                stream["security"] = "none"
            if net == "ws":
                stream["wsSettings"] = {"path": path, **({"headers": {"Host": h_host}} if h_host else {})}
            elif net == "httpupgrade":
                stream["httpupgradeSettings"] = {"path": path, **({"host": h_host} if h_host else {})}
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": path, "multiMode": False}
            elif net == "http":
                stream["httpSettings"] = {"path": path, **({"host": [h_host]} if h_host else {})}
            elif net == "xhttp":
                stream["xhttpSettings"] = {"path": path, **({"host": h_host} if h_host else {})}
            return {"tag": tag, "protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "alterId": aid, "security": "auto"}]}]}, "streamSettings": stream}

        if cleaned.startswith("trojan://"):
            p = urllib.parse.urlparse(cleaned)
            host, port = (p.hostname or "").strip().strip("[]"), _safe_int_port(p.port, 443)
            password = urllib.parse.unquote(p.username or "").strip()
            if not host or not _valid_port(port) or not password:
                return None
            q = urllib.parse.parse_qs(p.query)
            q.setdefault("security", ["tls"])
            stream = _build_stream_settings(q, host, allow_insecure_tls=allow_insecure_tls)
            if stream.get("security") == "none":
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": host, "fingerprint": "chrome", "allowInsecure": allow_insecure_tls}
            return {"tag": tag, "protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": password}]}, "streamSettings": stream}
    except Exception:
        return None
    return None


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
    return hp[0] if hp and not is_ipv4_literal(hp[0]) else "gosuslugi.ru"


def build_mobile_whitelist_xray_config(
    line: str,
    outbound: dict,
    remarks: str,
    sni_pool: list[str],
    strict_tls: bool = False,
) -> dict:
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
        mobile_outbound: dict = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": address, "port": port, "users": [{"id": u0.get("id", ""), "encryption": u0.get("encryption", "none"), "level": 8}]}]},
        }
    elif proto == "vmess" and vnext:
        u0 = (vnext[0].get("users") or [{}])[0]
        mobile_outbound = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {"vnext": [{"address": address, "port": port, "users": [{"id": u0.get("id", ""), "alterId": int(u0.get("alterId", 0) or 0), "security": u0.get("security", "auto"), "level": 8}]}]},
        }
    elif proto == "trojan" and servers_list:
        s0 = servers_list[0]
        mobile_outbound = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {"servers": [{"address": address, "port": port, "password": s0.get("password", ""), "level": 8}]},
        }
    else:
        mobile_outbound = copy.deepcopy(outbound)
        mobile_outbound["tag"] = "proxy"

    orig_stream = outbound.get("streamSettings") or {}
    orig_net = orig_stream.get("network")
    orig_path = "/library/digest/"
    for key in ("wsSettings", "httpupgradeSettings", "xhttpSettings", "httpSettings"):
        if orig_net == key.replace("Settings", ""):
            orig_path = (orig_stream.get(key) or {}).get("path") or orig_path
    if not orig_path.startswith("/"):
        orig_path = "/" + orig_path

    if strict_tls and orig_stream.get("security") == "reality":
        r_cfg = orig_stream.get("realitySettings") or {}
        r_sni = r_cfg.get("serverName") or active_sni
        mobile_outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "serverName": r_sni,
                "fingerprint": r_cfg.get("fingerprint") or "firefox",
                "publicKey": r_cfg.get("publicKey") or "",
                "shortId": r_cfg.get("shortId") or "",
                "spiderX": r_cfg.get("spiderX") or "",
            },
            "xhttpSettings": {"mode": "packet-up", "host": r_sni, "path": orig_path},
        }
    else:
        mobile_outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": active_sni,
                "alpn": ["h2", "http/1.1"],
                "fingerprint": "firefox",
                "allowInsecure": False,
            },
            "xhttpSettings": {"mode": "packet-up", "host": active_sni, "path": orig_path},
        }

    cfg["outbounds"] = [mobile_outbound] + cfg["outbounds"]
    return cfg


def build_full_xray_config(
    line: str,
    outbound: dict,
    remarks: str,
    is_white: bool,
    sni_pool: list[str],
    strict_tls: bool = False,
) -> dict:
    if is_white:
        return build_mobile_whitelist_xray_config(line, outbound, remarks, sni_pool, strict_tls=strict_tls)
    cfg = copy.deepcopy(XRAY_BASE_TEMPLATE)
    cfg["remarks"] = remarks
    proxy_out = copy.deepcopy(outbound)
    proxy_out["tag"] = "proxy"
    if strict_tls and (proxy_out.get("streamSettings") or {}).get("security") == "tls":
        tls_s = (proxy_out.get("streamSettings") or {}).setdefault("tlsSettings", {})
        tls_s["allowInsecure"] = False
    cfg["outbounds"] = [proxy_out] + cfg["outbounds"]
    return cfg


def tcp_ping(host: str, port: int, timeout_s: Optional[float] = None) -> Optional[float]:
    try:
        start = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_s if timeout_s is not None else TCP_PING_TIMEOUT)
            sock.connect((host, port))
            return (time.perf_counter() - start) * 1000.0
    except OSError:
        return None


def get_free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = XRAY_STARTUP_TIMEOUT, proc: Optional[subprocess.Popen] = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                s.connect(("127.0.0.1", port))
                return True
        except OSError:
            time.sleep(0.08)
    return False


def _spawn_xray_config(cfg: dict, http_port: int):
    xray_bin = find_xray_binary()
    if not xray_bin:
        log_diag("xray binary not found in PATH or standard folders")
        return None, None, None

    cfg_copy = copy.deepcopy(cfg)
    cfg_copy.pop("metrics", None)
    cfg_copy["log"] = {"loglevel": "error"}
    cfg_copy["inbounds"] = [{"listen": "127.0.0.1", "port": http_port, "protocol": "http"}]
    outbounds = [ob for ob in (cfg_copy.get("outbounds") or []) if ob.get("tag") != "metrics_out"]
    if not any(ob.get("tag") == "direct" for ob in outbounds):
        outbounds.append({"protocol": "freedom", "tag": "direct"})
    cfg_copy["outbounds"] = outbounds

    path = None
    err_path = None
    err_handle = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(cfg_copy, f)
            path = f.name
        err_file = tempfile.NamedTemporaryFile(mode="w+", suffix=".log", delete=False, encoding="utf-8")
        err_path = err_file.name
        err_file.close()
        err_handle = open(err_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [xray_bin, "run", "-config", path],
            stdout=subprocess.DEVNULL,
            stderr=err_handle,
            preexec_fn=os.setsid,
        )
        return proc, path, err_path
    except OSError as exc:
        log_diag(f"failed to spawn xray ({xray_bin}): {exc}")
        return None, path, err_path
    finally:
        if err_handle is not None:
            try:
                err_handle.close()
            except OSError:
                pass


def _spawn_xray(outbound: dict, http_port: int):
    return _spawn_xray_config(
        {
            "outbounds": [{**outbound, "tag": "proxy"}, {"protocol": "freedom", "tag": "direct"}],
        },
        http_port,
    )


def _stop_xray(proc, path, err_path: Optional[str] = None) -> None:
    if proc:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            pass
    for p in (path, err_path):
        if p and os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass


def _read_err_snippet(err_path: Optional[str]) -> str:
    if not err_path or not os.path.exists(err_path):
        return ""
    try:
        with open(err_path, "r", encoding="utf-8", errors="ignore") as f:
            return " | ".join(line.strip() for line in f.readlines() if line.strip())[:240]
    except OSError:
        return ""


def _proxy_session(http_port: int) -> requests.Session:
    s = requests.Session()
    s.trust_env = False
    s.proxies = {"http": f"http://127.0.0.1:{http_port}", "https": f"http://127.0.0.1:{http_port}"}
    return s


def check_white_domains_via_proxy(http_port: int, timeout: float = WHITE_DOMAIN_TIMEOUT) -> bool:
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0", "Accept": "*/*"}
    success = 0
    total = len(WHITE_TEST_DOMAINS)
    with _proxy_session(http_port) as s:
        for idx, domain in enumerate(WHITE_TEST_DOMAINS):
            if success >= WHITE_THRESHOLD:
                return True
            if success + (total - idx) < WHITE_THRESHOLD:
                return False
            try:
                resp = s.get(f"https://{domain}/", timeout=(timeout, timeout), allow_redirects=True, verify=False, headers=headers)
                if resp.status_code < 600:
                    success += 1
            except Exception:
                continue
    return success >= WHITE_THRESHOLD


def detect_exit_location(line: str) -> tuple[str, str]:
    hp = extract_host_port(line)
    fallback_host = hp[0] if hp else ""
    outbound = _line_to_outbound(line)
    if not outbound:
        return get_country_by_ip_or_host(fallback_host)

    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return get_country_by_ip_or_host(fallback_host)

    exit_ip: Optional[str] = None
    try:
        if wait_for_port(http_port, proc=proc):
            with _proxy_session(http_port) as s:
                for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
                    try:
                        r = s.get(ip_url, timeout=(2.5, 3.0))
                        cand = (r.text or "").strip()
                        if r.status_code == 200 and cand and len(cand) <= 64:
                            exit_ip = cand
                            break
                    except requests.RequestException:
                        continue
    finally:
        _stop_xray(proc, cfg, err_path)

    if exit_ip:
        loc = get_country_by_ip_or_host(exit_ip)
        if loc[1]:
            return loc
    return get_country_by_ip_or_host(fallback_host)


def _probe_url(
    session: requests.Session,
    url: str,
    timeout: float,
    expected_status: Optional[int] = None,
    body_marker: Optional[str] = None,
    latency_out: Optional[list[float]] = None,
    verify_ssl: bool = False,
) -> bool:
    t0 = time.perf_counter()
    r = session.get(url, timeout=(timeout, timeout), allow_redirects=True, verify=verify_ssl)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if expected_status is not None and r.status_code != expected_status:
        return False
    if expected_status is None and not (200 <= r.status_code < 400):
        return False

    final_url_low = (r.url or "").lower()
    if any(bad in final_url_low for bad in ("zapret", "blocked", "censored", "rkn", "captive")):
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

    if latency_out is not None:
        latency_out.append(elapsed_ms)
    return True


def _verify_reality_sni_variant(variant_line: str) -> bool:
    outbound = _line_to_outbound(variant_line)
    if not outbound:
        return False
    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return False
    try:
        if not wait_for_port(http_port, proc=proc):
            return False
        with _proxy_session(http_port) as s:
            for url in BASE_TEST_URLS:
                try:
                    if _probe_url(s, url, REALITY_SNI_CHECK_TIMEOUT):
                        return True
                except requests.RequestException:
                    continue
        return False
    except Exception:
        return False
    finally:
        _stop_xray(proc, cfg, err_path)


def expand_reality_with_sni_pool(
    located_items: list[tuple[float, str, str, str, bool]],
    sni_pool: list[str],
    started_at: float,
) -> list[tuple[float, str, str, str, bool, Optional[str]]]:
    base_list = [(spd, c_name, c_code, line, is_w, None) for spd, c_name, c_code, line, is_w in located_items]
    if not REALITY_SNI_EXPAND or not sni_pool:
        return base_list

    candidate_variants = []
    for spd, c_name, c_code, line, is_w in located_items:
        if not is_vless_reality(line):
            continue
        for sni in sni_pool:
            var_line = replace_reality_sni(line, sni)
            if var_line and var_line != clean_config_line(line):
                candidate_variants.append((spd, c_name, c_code, var_line, is_w, sni))

    if not candidate_variants or not time_left(started_at):
        return base_list

    verified_lines: set[str] = set()
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, 24)) as ex:
        fut_map = {ex.submit(_verify_reality_sni_variant, var_line): var_line for _, _, _, var_line, _, _ in candidate_variants if time_left(started_at)}
        for fut in as_completed(fut_map):
            try:
                if fut.result():
                    verified_lines.add(fut_map[fut])
            except Exception:
                continue

    if not verified_lines:
        return base_list
    return base_list + [item for item in candidate_variants if item[3] in verified_lines]


def _passes_strict_security_config(line: str) -> bool:
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    api_id_port = extract_address_port_id(cleaned)
    if not api_id_port:
        return False
    host, port, ident = api_id_port
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or not _valid_port(port) or not ident:
        return False
    try:
        if low.startswith("vless://"):
            if not _is_valid_uuid(ident):
                return False
            q = urllib.parse.parse_qs(urllib.parse.urlparse(cleaned).query)
            sec = (q.get("security", [""])[0] or "").strip().lower()
            sni = (q.get("sni", [""])[0] or "").strip()
            pbk = (q.get("pbk", [""])[0] or "").strip()
            if (q.get("allowInsecure", ["0"])[0] or "0").strip().lower() in ("1", "true"):
                return False
            if sec == "reality":
                return len(pbk) >= 20 and _is_valid_domain(sni) and not is_ipv4_literal(sni)
            return sec == "tls" and _is_valid_domain(sni) and not is_ipv4_literal(sni)
        if low.startswith("trojan://"):
            p = urllib.parse.urlparse(cleaned)
            q = urllib.parse.parse_qs(p.query)
            sec = (q.get("security", ["tls"])[0] or "tls").strip().lower()
            sni = (q.get("sni", [p.hostname or ""])[0] or "").strip()
            return sec == "tls" and (q.get("allowInsecure", ["0"])[0] or "0").strip().lower() not in ("1", "true") and _is_valid_domain(sni) and not is_ipv4_literal(sni)
        if low.startswith("vmess://"):
            data = _decode_vmess(cleaned)
            if not data or not _is_valid_uuid(ident):
                return False
            tls_flag = str(data.get("tls", "")).strip().lower()
            aid = int(data.get("aid", 0) or 0)
            sni = str(data.get("sni") or data.get("host") or "").strip()
            return tls_flag in ("tls", "1", "true") and aid <= 4 and _is_valid_domain(sni) and not is_ipv4_literal(sni)
    except Exception:
        return False
    return False


def _validate_built_xray_json(cfg: dict) -> bool:
    if not isinstance(cfg, dict):
        return False
    outbounds = cfg.get("outbounds")
    if not isinstance(outbounds, list):
        return False
    proxy = next((o for o in outbounds if isinstance(o, dict) and o.get("tag") == "proxy"), None)
    if not proxy:
        return False
    proto = proxy.get("protocol")
    settings = proxy.get("settings") or {}
    stream = proxy.get("streamSettings") or {}
    sec = (stream.get("security") or "").strip().lower()
    if sec not in ("tls", "reality"):
        return False
    if proto in ("vless", "vmess"):
        vnext = settings.get("vnext") or []
        if not vnext:
            return False
        n0 = vnext[0]
        host, port = str(n0.get("address") or "").strip().lower(), int(n0.get("port") or 0)
        users = n0.get("users") or []
        if not users or not _is_valid_uuid(str(users[0].get("id") or "").strip()):
            return False
    elif proto == "trojan":
        servers = settings.get("servers") or []
        if not servers:
            return False
        s0 = servers[0]
        host, port = str(s0.get("address") or "").strip().lower(), int(s0.get("port") or 0)
        if len(str(s0.get("password") or "").strip()) < 6:
            return False
    else:
        return False
    if not host or host in ("0.0.0.0", "127.0.0.1", "localhost") or not _valid_port(port):
        return False
    if sec == "reality":
        r_cfg = stream.get("realitySettings") or {}
        return len(str(r_cfg.get("publicKey") or "").strip()) >= 20 and _is_valid_domain(str(r_cfg.get("serverName") or ""))
    t_cfg = stream.get("tlsSettings") or {}
    return not bool(t_cfg.get("allowInsecure")) and _is_valid_domain(str(t_cfg.get("serverName") or ""))


def security_check_item(item, started_at: float):
    spd, c_name, c_code, line, is_w, sni_tag = item
    if not time_left(started_at) or c_code in BLOCKED_COUNTRIES or not _passes_strict_security_config(line):
        return None
    api_id_port = extract_address_port_id(line)
    if not api_id_port:
        return None
    host, port, _ = api_id_port
    if is_blacklisted(host, port):
        return None
    ip = resolve_host(host)
    if ip and is_private_or_loopback_ip(ip):
        return None
    if tcp_ping(host, port, timeout_s=min(SECURITY_TIMEOUT, 3.0)) is None:
        return None
    outbound = _line_to_outbound(line, allow_insecure_tls=False)
    if not outbound:
        return None
    full_cfg = build_full_xray_config(
        line=line,
        outbound=outbound,
        remarks=f"{SAFE_BADGE} | {c_name} | {spd:.1f} Mbps | {TAG_HANDLE}",
        is_white=is_w,
        sni_pool=active_sni_pool,
        strict_tls=True,
    )
    if not _validate_built_xray_json(full_cfg):
        return None
    http_port = get_free_port()
    proc, cfg_path, err_path = _spawn_xray_config(full_cfg, http_port)
    if not proc:
        return None
    try:
        if not wait_for_port(http_port, proc=proc):
            return None
        with _proxy_session(http_port) as s:
            exit_ip = ""
            for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
                try:
                    r_ip = s.get(ip_url, timeout=(SECURITY_TIMEOUT, SECURITY_TIMEOUT), verify=True)
                    cand = (r_ip.text or "").strip()
                    if r_ip.status_code == 200 and is_ipv4_literal(cand):
                        exit_ip = cand
                        break
                except requests.RequestException:
                    continue
            if not exit_ip or is_private_or_loopback_ip(exit_ip):
                return None
            if get_country_by_ip_or_host(exit_ip)[1] in BLOCKED_COUNTRIES:
                return None
            latencies: list[float] = []
            hits = 0
            for url, exp_status, marker in [
                ("https://www.google.com/generate_204", 204, None),
                ("https://cp.cloudflare.com/generate_204", 204, None),
                ("https://cloudflare.com/cdn-cgi/trace", 200, "uag="),
            ]:
                try:
                    if _probe_url(s, url, SECURITY_TIMEOUT, exp_status, marker, latencies, verify_ssl=True):
                        hits += 1
                except requests.RequestException:
                    continue
            if hits < 2 or not latencies or max(latencies) > MAX_SAFE_LATENCY_MS:
                return None
        return spd, c_name, c_code, line, is_w, sni_tag, full_cfg
    except Exception:
        return None
    finally:
        _stop_xray(proc, cfg_path, err_path)


def _run_xray_url_checks(
    line: str,
    checks: list[tuple[str, str, Optional[int], Optional[str]]],
    timeout: float,
    min_hits: int,
    started_at: float,
    max_latency_ms: Optional[float] = None,
    require_white_domains: bool = False,
) -> bool:
    if not time_left(started_at):
        return False
    hp = extract_host_port(line)
    if not hp or is_blacklisted(*hp):
        return False
    host, port = hp
    outbound = _line_to_outbound(line)
    if not outbound:
        return False
    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return False
    try:
        if not wait_for_port(http_port, proc=proc):
            add_to_blacklist_local(host, port)
            return False
        if require_white_domains and not check_white_domains_via_proxy(http_port):
            return False
        hits = 0
        with _proxy_session(http_port) as s:
            for _, url, exp_status, marker in checks:
                if not time_left(started_at):
                    break
                try:
                    latencies: list[float] = []
                    if not _probe_url(s, url, timeout, exp_status, marker, latencies):
                        continue
                    if max_latency_ms is not None and latencies and latencies[0] > max_latency_ms:
                        continue
                    hits += 1
                except requests.RequestException:
                    continue
        if hits < min_hits:
            add_to_blacklist_local(host, port)
            return False
        return True
    except Exception:
        add_to_blacklist_local(host, port)
        return False
    finally:
        _stop_xray(proc, cfg, err_path)


def quick_reachability_check(item: tuple[str, bool]) -> Optional[tuple[str, bool]]:
    line, is_white = item
    original = line.strip()
    hp = extract_host_port(original)
    if not hp:
        return None
    host, port = hp
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or port == 0 or is_blacklisted(host, port):
        return None
    limit_ms = WHITE_MAX_TCP_PING_MS if is_white else MAX_TCP_PING_MS
    ping = tcp_ping(host, port, timeout_s=limit_ms / 1000.0)
    if ping is None or ping > limit_ms:
        add_to_blacklist_local(host, port)
        return None
    return original, is_white


def test_and_measure_config(item: tuple[str, bool], started_at: float) -> Optional[tuple[str, float, bool]]:
    line, is_white = item
    if not time_left(started_at):
        return None
    original = line.strip()
    hp = extract_host_port(original)
    if not hp or is_blacklisted(*hp):
        return None
    host, port = hp
    outbound = _line_to_outbound(original)
    if not outbound:
        log_diag(f"outbound parse failed for {host}:{port}")
        return None
    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return None
    try:
        if not wait_for_port(http_port, proc=proc):
            log_diag(f"xray not ready for {host}:{port} {_read_err_snippet(err_path)}")
            add_to_blacklist_local(host, port)
            return None
        if is_white and not check_white_domains_via_proxy(http_port):
            return None
        with _proxy_session(http_port) as s:
            probe_ok = False
            for url in BASE_TEST_URLS:
                try:
                    if _probe_url(s, url, TIMEOUT_PER_URL):
                        probe_ok = True
                        break
                except requests.RequestException:
                    continue
            if not probe_ok:
                add_to_blacklist_local(host, port)
                return None

            min_spd = WHITE_MIN_SPEED_MBPS if is_white else MIN_SPEED_MBPS
            speeds: list[float] = []
            for url in SPEEDTEST_URLS:
                if not time_left(started_at):
                    break
                try:
                    with s.get(url, timeout=(SPEEDTEST_TIMEOUT, SPEEDTEST_TIMEOUT), stream=True) as r:
                        if r.status_code != 200:
                            continue
                        downloaded = 0
                        start = time.perf_counter()
                        for chunk in r.iter_content(chunk_size=32768):
                            if not chunk:
                                break
                            downloaded += len(chunk)
                            if (time.perf_counter() - start) >= SPEEDTEST_TIMEOUT or downloaded >= 4 * 1024 * 1024:
                                break
                        elapsed = time.perf_counter() - start
                        if downloaded >= MIN_TRANSFER_BYTES and elapsed >= 0.25:
                            mbps = (downloaded * 8.0) / (elapsed * 1_000_000.0)
                            if min_spd <= mbps <= MAX_SANE_SPEED_MBPS:
                                speeds.append(mbps)
                except requests.RequestException:
                    continue
            if not speeds:
                add_to_blacklist_local(host, port)
                return None
            return original, round(statistics.median(speeds), 1), is_white
    except Exception:
        add_to_blacklist_local(host, port)
        return None
    finally:
        _stop_xray(proc, cfg, err_path)


def pop_apps_check(item, started_at: float):
    line, spd, is_white = item
    return item if _run_xray_url_checks(line, POP_APP_CHECKS, POP_APP_TIMEOUT, MIN_POP_APP_HITS, started_at, require_white_domains=is_white) else None


def tspu_bypass_check_4th_step(item, started_at: float):
    line, spd, is_white = item
    return item if _run_xray_url_checks(line, TSPU_CHECKS, TSPU_CHECK_TIMEOUT, MIN_TSPU_HITS, started_at, max_latency_ms=MAX_TSPU_LATENCY_MS, require_white_domains=is_white) else None


def fifth_step_stability_check(item, started_at: float):
    line, spd, is_white = item
    return item if _run_xray_url_checks(line, FIFTH_STEP_CHECKS, FIFTH_CHECK_TIMEOUT, MIN_FIFTH_HITS, started_at, max_latency_ms=MAX_PROBE_LATENCY_MS, require_white_domains=is_white) else None


def _extract_configs_from_bytes(raw: bytes, url_hint: str = "") -> list[str]:
    found: list[str] = []
    if raw[:2] == b"PK" or url_hint.lower().endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                for name in zf.namelist():
                    if not name.endswith("/"):
                        txt = zf.read(name).decode("utf-8", errors="ignore")
                        found.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", txt))
        except Exception:
            pass
    text = raw.decode("utf-8", errors="ignore").strip()
    if not text:
        return found
    found.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", text))
    try:
        clean_b64 = "".join(text.split())
        padded = clean_b64 + "=" * (-len(clean_b64) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
        found.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", decoded))
    except Exception:
        pass
    return found


def fetch_configs_from_source(url: str) -> list[str]:
    try:
        with _session.get(url, timeout=(4, 10), stream=True) as r:
            if r.status_code != 200:
                return []
            chunks, downloaded, t0 = [], 0, time.time()
            for chunk in r.iter_content(chunk_size=65536):
                if chunk:
                    chunks.append(chunk)
                    downloaded += len(chunk)
                if downloaded > 10 * 1024 * 1024 or (time.time() - t0) > 15:
                    break
            raw = b"".join(chunks)
    except requests.RequestException:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for line in _extract_configs_from_bytes(raw, url):
        line = line.strip()
        if line and line not in seen:
            seen.add(line)
            out.append(line)
    return out


def get_sources() -> list[tuple[str, bool]]:
    resp = _session.get(SOURCES_LIST_URL, timeout=(5, 12))
    resp.raise_for_status()
    entries: list[tuple[str, bool]] = []
    is_white_section = False
    for raw_line in resp.text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if "white list" in line.lower() or "whitelist" in line.lower():
                is_white_section = True
            continue
        for part in line.split():
            if not part.startswith("#"):
                entries.append((part.strip(), is_white_section))
    return entries


def fetch_all_configs_dedup() -> list[tuple[str, bool]]:
    all_cfgs: list[tuple[str, bool]] = []
    source_list = get_sources()
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        futures = {ex.submit(fetch_configs_from_source, src): (src, is_w) for src, is_w in source_list}
        for fut in as_completed(futures):
            src, is_w = futures[fut]
            try:
                cfgs = fut.result()
            except Exception:
                cfgs = []
            log(f"{src}{' [WHITE]' if is_w else ''} -> {len(cfgs)} конфигов")
            all_cfgs.extend((c, is_w) for c in cfgs)

    unique_by_api_id: dict[tuple[str, int, str], tuple[str, bool]] = {}
    unique_by_key: dict[str, tuple[str, bool]] = {}
    for cfg, is_w in all_cfgs:
        api_id = extract_address_port_id(cfg)
        dkey = dedup_key(cfg)
        if not api_id or not dkey:
            continue
        if api_id in unique_by_api_id:
            if is_w and not unique_by_api_id[api_id][1]:
                unique_by_api_id[api_id] = (unique_by_api_id[api_id][0], True)
            continue
        if dkey in unique_by_key:
            if is_w and not unique_by_key[dkey][1]:
                unique_by_key[dkey] = (unique_by_key[dkey][0], True)
            continue
        unique_by_api_id[api_id] = (cfg, is_w)
        unique_by_key[dkey] = (cfg, is_w)
    return list(unique_by_key.values())


def rename_config_with_label(line: str, label: str) -> str:
    cleaned = clean_config_line(line)
    if cleaned.lower().startswith("vmess://"):
        data = _decode_vmess(cleaned)
        if data is not None:
            data["ps"] = label
            new_b64 = base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8")).decode("utf-8")
            return f"vmess://{new_b64}"
    return f"{cleaned}#{urllib.parse.quote(label, safe='')}"


def format_server_label(idx: int, spd: float, country_display: str, is_white: bool, is_safe: bool = False, sni_tag: Optional[str] = None) -> str:
    sni_part = f" | SNI: {sni_tag}" if sni_tag else ""
    if is_safe:
        wl_part = f"{MOBILE_WL_FLAG} LTE/5G white list | " if is_white else ""
        return f"{SAFE_BADGE} | {wl_part}{country_display}{sni_part} | {spd:.1f} Mbps | {TAG_HANDLE}"
    if is_white:
        return f"{EU_FLAG} {MOBILE_WL_FLAG} LTE/5G white list | {country_display}{sni_part} | {spd:.1f} Mbps | {TAG_HANDLE}"
    return f"{'⚡ ' if idx < 3 else ''}{country_display}{sni_part} | {spd:.1f} Mbps | {TAG_HANDLE}"


def _format_updated_desc(sni_pool: list[str]) -> str:
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    now_msk = now_utc + datetime.timedelta(hours=3)
    time_str = f"{now_msk.strftime('%H:%M')} МСК ({now_utc.strftime('%H:%M')} UTC) {now_msk.strftime('%d.%m.%Y')}"
    sni_list_str = ", ".join(sni_pool) if sni_pool else "gosuslugi.ru, yandex.ru, ozon.ru"
    desc = SUB_DESC.replace("время обновления", time_str).replace("рабочие РФ сайты", sni_list_str)
    return desc if time_str in desc else f"{desc} | {time_str}"


def save_happ_country_json(located_items, sni_pool: list[str], file_path: str = HAPP_JSON_FILE) -> tuple[int, int]:
    by_country: dict[str, list] = {}
    for item in located_items:
        by_country.setdefault(item[1].strip() or "Unknown", []).append(item)
    profiles: list[dict] = []
    groups = 0
    for country_name in sorted(by_country.keys(), key=lambda s: (-len(by_country[s]), s.lower())):
        items = sorted(by_country[country_name], key=lambda x: x[0], reverse=True)[:MAX_PER_COUNTRY]
        if not items:
            continue
        groups += 1
        flag = country_code_to_flag(items[0][2])
        for idx, (spd, c_name, c_code, line, is_w, sni_tag) in enumerate(items, 1):
            outbound = _line_to_outbound(line, tag="proxy")
            if not outbound:
                continue
            sni_suffix = f" | SNI: {sni_tag}" if sni_tag else ""
            wl_prefix = f"{MOBILE_WL_FLAG} LTE/5G white list " if is_w else ""
            remarks = f"{flag} {wl_prefix}{c_name.lower()} #{idx:02d}{sni_suffix} | {spd:.1f} Mbps | {TAG_HANDLE}"
            profiles.append(build_full_xray_config(line, outbound, remarks, is_w, sni_pool, strict_tls=False))
    os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(profiles, f, ensure_ascii=False, indent=2)
    return groups, len(profiles)


def save_safe_servers_json(safe_items, file_path: str = SAFE_JSON_FILE) -> int:
    seen: set[tuple[str, int, str]] = set()
    profiles: list[dict] = []
    for idx, (spd, c_name, c_code, line, is_w, sni_tag, full_cfg) in enumerate(safe_items, 1):
        api_id = extract_address_port_id(line)
        if not api_id or api_id in seen:
            continue
        seen.add(api_id)
        flag = country_code_to_flag(c_code)
        sni_suffix = f" | SNI: {sni_tag}" if sni_tag else ""
        wl_part = f"{MOBILE_WL_FLAG} LTE/5G white list | " if is_w else ""
        cfg_copy = copy.deepcopy(full_cfg)
        cfg_copy["remarks"] = f"{SAFE_BADGE} #{idx:02d} | {wl_part}{flag} {c_name.lower()}{sni_suffix} | {spd:.1f} Mbps | {TAG_HANDLE}"
        if _validate_built_xray_json(cfg_copy):
            profiles.append(cfg_copy)
    os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(profiles, f, ensure_ascii=False, indent=2)
    return len(profiles)


def upload_to_github_with_retry(content: str, file_path: str) -> bool:
    if not UPLOAD_VIA_API or not GITHUB_TOKEN or not GITHUB_REPOSITORY:
        return False
    url = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/contents/{file_path}"
    headers = {"Authorization": f"Bearer {GITHUB_TOKEN}"}
    try:
        r = _session.get(url, headers=headers, timeout=(5, 15))
        sha = r.json().get("sha") if r.status_code == 200 else None
        payload = {
            "message": f"Update {file_path} ({datetime.datetime.now().isoformat()})",
            "content": base64.b64encode(content.encode("utf-8")).decode("utf-8"),
            "branch": BRANCH,
        }
        if sha:
            payload["sha"] = sha
        put = _session.put(url, headers=headers, json=payload, timeout=(5, 25))
        if put.status_code in (200, 201):
            log(f"{file_path} обновлён через GitHub API")
            return True
    except requests.RequestException:
        pass
    return False


def build_subscription_header(server_count: int, sni_pool: list[str], safe_mode: bool = False) -> list[str]:
    desc_text = _format_updated_desc(sni_pool)
    title_text = f"{SUB_TITLE} SAFE" if safe_mode else SUB_TITLE
    return [
        "#profile-web-page-url: https://github.com/qw1ls/vlessqwils",
        "#support-url: https://t.me/qw1lsVPN",
        "#profile-update-interval: 2",
        f"#profile-title: {title_text}",
        f"#announce: {desc_text} | серверов: {server_count} | {DISCLAIMER_SUFFIX}",
    ]


def main() -> None:
    global active_sni_pool, MAX_CANDIDATES
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--max-candidates", type=int, default=MAX_CANDIDATES)
    args, _ = parser.parse_known_args()
    MAX_CANDIDATES = args.max_candidates

    started_at = time.monotonic()
    active_sni_pool = select_working_ru_sni_pool()
    xray_bin = find_xray_binary()
    log(f"Xray бинарник: {xray_bin or 'НЕ НАЙДЕН'}")

    load_blacklist()
    whitelist_domains = load_whitelist_domains()
    log(f"Чёрный список: {len(blacklist_dict)} | Белый список доменов: {len(whitelist_domains)}")

    configs = fetch_all_configs_dedup()
    random.shuffle(configs)
    if MAX_CANDIDATES > 0 and len(configs) > MAX_CANDIDATES:
        configs = configs[:MAX_CANDIDATES]
    log(f"Проверяем уникальных конфигов: {len(configs)}")

    alive: list[tuple[str, bool]] = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        for fut in as_completed([ex.submit(quick_reachability_check, item) for item in configs]):
            res = fut.result()
            if res:
                alive.append(res)
    log(f"Шаг 1/5 (TCP): живых {len(alive)}/{len(configs)}")

    measured: list[tuple[str, float, bool]] = []
    if time_left(started_at) and alive:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            for fut in as_completed([ex.submit(test_and_measure_config, item, started_at) for item in alive]):
                res = fut.result()
                if res:
                    measured.append(res)
    log(f"Шаг 2/5 (Xray+скорость): прошло {len(measured)}")
    if not measured:
        save_blacklist()
        return

    def run_stage(stage_name: str, items, fn, workers: int):
        if not time_left(started_at) or not items:
            return []
        out = []
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for fut in as_completed([ex.submit(fn, it, started_at) for it in items]):
                res = fut.result()
                if res:
                    out.append(res)
        log(f"{stage_name}: прошло {len(out)}/{len(items)}")
        return out

    checked_apps = run_stage("Шаг 3/5 (сервисы)", measured, pop_apps_check, THIRD_CHECK_WORKERS)
    checked_tspu = run_stage("Шаг 4/5 (ТСПУ)", checked_apps, tspu_bypass_check_4th_step, FOURTH_CHECK_WORKERS)
    checked = run_stage("Шаг 5/5 (стабильность)", checked_tspu, fifth_step_stability_check, FIFTH_CHECK_WORKERS)
    save_blacklist()
    if not checked:
        return

    located_base = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        fut_map = {ex.submit(detect_exit_location, line): (line, spd, is_w) for line, spd, is_w in checked if time_left(started_at)}
        for fut in as_completed(fut_map):
            line, spd, is_w = fut_map[fut]
            c_name, c_code = fut.result()
            if c_code in BLOCKED_COUNTRIES:
                continue
            located_base.append((spd, (c_name or "Unknown").strip(), (c_code or "").strip().upper(), line, is_w))

    located = expand_reality_with_sni_pool(located_base, active_sni_pool, started_at)
    regular_located = sorted([x for x in located if not x[4]], key=lambda x: x[0], reverse=True)
    white_located = sorted([x for x in located if x[4]], key=lambda x: x[0], reverse=True)

    final_configs = [
        rename_config_with_label(line, format_server_label(idx, spd, f"{country_code_to_flag(c_code)} {c_name}".strip(), False, False, sni_tag))
        for idx, (spd, c_name, c_code, line, _, sni_tag) in enumerate(regular_located)
    ] + [
        rename_config_with_label(line, format_server_label(0, spd, f"{country_code_to_flag(c_code)} {c_name}".strip(), True, False, sni_tag))
        for spd, c_name, c_code, line, _, sni_tag in white_located
    ]
    if not final_configs:
        return

    groups_cnt, nodes_cnt = save_happ_country_json(located, active_sni_pool, HAPP_JSON_FILE)
    log(f"Happ JSON: групп {groups_cnt}, серверов {nodes_cnt}")

    plain_text = "\n".join(build_subscription_header(len(final_configs), active_sni_pool, safe_mode=False) + final_configs) + "\n"
    with open(WORKING_OUTPUT, "w", encoding="utf-8") as f:
        f.write(plain_text)
    upload_to_github_with_retry(plain_text, WORKING_OUTPUT)

    safe_located = []
    seen_safe: set[tuple[str, int, str]] = set()
    safe_lock = Lock()
    with ThreadPoolExecutor(max_workers=SECURITY_WORKERS) as ex:
        for fut in as_completed([ex.submit(security_check_item, it, started_at) for it in located]):
            res = fut.result()
            if not res:
                continue
            api_id = extract_address_port_id(res[3])
            if not api_id:
                continue
            with safe_lock:
                if api_id not in seen_safe:
                    seen_safe.add(api_id)
                    safe_located.append(res)

    safe_located.sort(key=lambda x: (x[4], -x[0]))
    safe_json_cnt = save_safe_servers_json(safe_located, SAFE_JSON_FILE)
    log(f"Safe JSON: {safe_json_cnt}")

    safe_regular = sorted([x for x in safe_located if not x[4]], key=lambda x: x[0], reverse=True)
    safe_white = sorted([x for x in safe_located if x[4]], key=lambda x: x[0], reverse=True)
    safe_configs = [
        rename_config_with_label(line, format_server_label(idx, spd, f"{country_code_to_flag(c_code)} {c_name}".strip(), False, True, sni_tag))
        for idx, (spd, c_name, c_code, line, _, sni_tag, _) in enumerate(safe_regular)
    ] + [
        rename_config_with_label(line, format_server_label(0, spd, f"{country_code_to_flag(c_code)} {c_name}".strip(), True, True, sni_tag))
        for spd, c_name, c_code, line, _, sni_tag, _ in safe_white
    ]
    if safe_configs:
        safe_text = "\n".join(build_subscription_header(len(safe_configs), active_sni_pool, safe_mode=True) + safe_configs) + "\n"
        with open(SAFE_OUTPUT, "w", encoding="utf-8") as f:
            f.write(safe_text)
        upload_to_github_with_retry(safe_text, SAFE_OUTPUT)

    log(f"Готово за {time.monotonic() - started_at:.1f}с. Итого: {len(final_configs)}, safe: {len(safe_configs)}")


if __name__ == "__main__":
    main()
