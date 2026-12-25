#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Xqwil VPN checker v3

Запуск (Termux или ПК):  python checker.py

Публичные файлы:
  output/  — black.txt, white.txt, lte.txt, all.txt (+ *_base64.txt), report.json
  config/  — clash/blackList.clash, clash/whiteList.clash, blackList.json, whiteList.json
Служебные файлы: work/ (не публикуются, в .gitignore)

Шаги:
  1. TCP-проверка сервера
  2. xray -test конфига и реальный трафик через xray
  3. доступ к популярным заблокированным сервисам через тот же туннель
"""
from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import ipaddress
import json
import os
import re
import shutil
import time
import urllib.parse
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import httpx

# ------------------------------------------------------------ настройки

SOURCES_URL = os.environ.get(
    "SOURCES_URL",
    "https://raw.githubusercontent.com/qw1ls/Xqwil/refs/heads/main/sources.txt")
XRAY_BIN = os.environ.get("XRAY_BIN", "xray")
OUT_DIR = Path(os.environ.get("OUT_DIR", "output"))
CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", "config"))
WORK_DIR = Path(os.environ.get("WORK_DIR", "work"))
DATA_DIR = Path("data")

TCP_CONC = int(os.environ.get("TCP_CONC", 120))
TEST_CONC = int(os.environ.get("TEST_CONC", 3))
XRAY_PROCS = int(os.environ.get("XRAY_PROCS", 2))
SNI_VARIANTS = int(os.environ.get("SNI_VARIANTS", 0))
FRAGMENT = os.environ.get("FRAGMENT", "1") == "1"
TG_LINK = os.environ.get("TG_LINK", "").strip()     # пока пусто — в описании не выводится

AUTHOR = "@Xqw1l"
SITE_LINK = "https://github.com/qw1ls/Xqwil/tree/main"

TCP_TIMEOUT = 3.0
XRAY_TIMEOUT = 8.0
BATCH_SIZE = 40
PORT_BASE = 20000
PORT_STRIDE = 300
SERVICES_MIN = 0.5
LATENCY_URL = "https://www.gstatic.com/generate_204"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
MSK = timezone(timedelta(hours=3))

BLOCKED_SERVICES = [
    "https://www.youtube.com/",
    "https://www.instagram.com/",
    "https://www.facebook.com/",
    "https://x.com/",
    "https://discord.com/api/v9/gateway",
    "https://web.telegram.org/",
    "https://www.linkedin.com/",
    "https://chatgpt.com/",
]

SS_SAFE = {"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
           "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
           "2022-blake3-chacha20-poly1305"}

DEFAULT_DIRECT = [
    "yandex.ru", "ya.ru", "yandex.net", "yastatic.net", "yandex.com",
    "vk.com", "vk.ru", "vkuser.net", "vk-cdn.net", "mail.ru", "ok.ru",
    "dzen.ru", "rutube.ru", "kinopoisk.ru", "gosuslugi.ru", "nalog.gov.ru",
    "mos.ru", "sberbank.ru", "sber.ru", "tbank.ru", "tinkoff.ru",
    "alfabank.ru", "vtb.ru", "gazprombank.ru", "ozon.ru", "wildberries.ru",
    "wb.ru", "avito.ru", "hh.ru", "dns-shop.ru", "mvideo.ru", "eldorado.ru",
    "lamoda.ru", "2gis.ru", "rbc.ru", "ria.ru", "lenta.ru", "gazeta.ru",
    "kommersant.ru", "tass.ru", "rzd.ru", "aeroflot.ru", "pochta.ru",
    "cdek.ru", "megafon.ru", "mts.ru", "beeline.ru", "tele2.ru",
    "rostelecom.ru", "kaspersky.ru", "1c.ru",
]

DEFAULT_SNI = [
    "ya.ru", "yandex.ru", "vk.com", "ok.ru", "mail.ru", "gosuslugi.ru",
    "sberbank.ru", "ozon.ru", "wildberries.ru", "avito.ru", "rbc.ru",
    "kinopoisk.ru", "rutube.ru", "dzen.ru", "tbank.ru",
]

RU_NAMES = {
    "DE": "Германия", "NL": "Нидерланды", "FI": "Финляндия", "US": "США",
    "GB": "Великобритания", "FR": "Франция", "SE": "Швеция", "PL": "Польша",
    "TR": "Турция", "JP": "Япония", "SG": "Сингапур", "HK": "Гонконг",
    "KZ": "Казахстан", "RU": "Россия", "CA": "Канада", "LV": "Латвия",
    "EE": "Эстония", "LT": "Литва", "AT": "Австрия", "CH": "Швейцария",
    "CZ": "Чехия", "IT": "Италия", "ES": "Испания", "UA": "Украина",
    "IN": "Индия", "KR": "Южная Корея", "AE": "ОАЭ", "BG": "Болгария",
    "MD": "Молдова", "RO": "Румыния", "IE": "Ирландия", "NO": "Норвегия",
    "DK": "Дания", "BR": "Бразилия", "AU": "Австралия", "TW": "Тайвань",
    "TH": "Таиланд", "MY": "Малайзия", "ID": "Индонезия", "VN": "Вьетнам",
    "IL": "Израиль", "GE": "Грузия", "AM": "Армения", "BY": "Беларусь",
}

KIND_TEXT = {
    "black": "блеклист для легких блокировок!",
    "white": "вайтлист для серьезных блокировок!",
    "lte": "белый список для LTE/5G",
    "all": "все рабочие серверы",
}

FRAGMENT_OUT = {"tag": "fragment", "protocol": "freedom",
                "settings": {"fragment": {"packets": "tlshello",
                                          "length": "100-200", "interval": "10-20"}}}

AD_RE = re.compile(r"(?:tg[-_]){2,}|t\.me|@|\s", re.I)
HOST_RE = re.compile(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
LINK_RE = re.compile(r"^(vless|vmess|trojan|ss)://\S+", re.I)


def log(msg: str) -> None:
    print(f"[{datetime.now(MSK).strftime('%H:%M:%S')}] {msg}", flush=True)


# ------------------------------------------------------------ очистка и парсинг

def b64decode_any(data: str) -> str:
    s = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def clean_host(v) -> str:
    v = str(v or "").strip().lower()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    v = re.sub(r"\s+", "", v).strip("[]").strip(".")
    if v.count(":") == 1:
        v = v.split(":", 1)[0]
    return v


def clean_path(v) -> str:
    v = re.sub(r"\s+", "", str(v or "").split("#", 1)[0])
    if not v:
        return ""
    return v if v.startswith("/") else "/" + v


def clean_params(q: dict) -> dict:
    """Убирает пустые параметры (fp=, sni=), теги '#' и пробелы в host/path/sni."""
    out = {}
    for k, v in q.items():
        if v is None:
            continue
        v = str(v).strip()
        if not v:
            continue
        if k in ("host", "sni"):
            v = clean_host(v)
        elif k == "path":
            v = clean_path(v)
        elif k == "serviceName":
            v = re.sub(r"\s+", "", v).split("#", 1)[0].strip("/")
        else:
            v = re.sub(r"\s+", "", v).split("#", 1)[0]
        if v:
            out[k] = v
    return out


def spec_vless(link: str) -> dict:
    u = urllib.parse.urlsplit(link)
    q = clean_params(dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    q.setdefault("encryption", "none")
    return {"proto": "vless", "host": clean_host(u.hostname), "port": int(u.port or 0),
            "cred": urllib.parse.unquote(u.username or ""), "q": q,
            "remark": urllib.parse.unquote(u.fragment)}


def spec_trojan(link: str) -> dict:
    u = urllib.parse.urlsplit(link)
    q = clean_params(dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    return {"proto": "trojan", "host": clean_host(u.hostname), "port": int(u.port or 0),
            "cred": urllib.parse.unquote(u.username or ""), "q": q,
            "remark": urllib.parse.unquote(u.fragment)}


def spec_vmess(link: str) -> dict:
    d = json.loads(b64decode_any(link[len("vmess://"):]))
    path = str(d.get("path") or "")
    tls = str(d.get("tls") or "").lower() == "tls"
    q = clean_params({
        "type": d.get("net") or "tcp",
        "host": d.get("host"),
        "path": path,
        "serviceName": path.lstrip("/"),
        "security": "tls" if tls else "none",
        "sni": d.get("sni"),
        "fp": d.get("fp"),
        "alpn": d.get("alpn"),
    })
    return {"proto": "vmess", "host": clean_host(d["add"]), "port": int(d["port"]),
            "cred": str(d["id"]), "aid": int(d.get("aid") or 0),
            "scy": d.get("scy") or "auto", "q": q,
            "remark": str(d.get("ps") or "")}


def spec_ss(link: str) -> dict:
    body, _, frag = link[len("ss://"):].partition("#")
    body = body.split("?", 1)[0]
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = b64decode_any(userinfo)
    else:
        userinfo, hostport = b64decode_any(body).rsplit("@", 1)
    method, password = userinfo.split(":", 1)
    host, port_s = hostport.rsplit(":", 1)
    return {"proto": "ss", "host": clean_host(host), "port": int(port_s),
            "cred": urllib.parse.unquote(password), "method": method.lower(), "q": {},
            "remark": urllib.parse.unquote(frag)}


SPEC_PARSERS = {"vless": spec_vless, "vmess": spec_vmess,
                "trojan": spec_trojan, "ss": spec_ss}


def parse_link(link: str) -> Optional[dict]:
    proto = link.split("://", 1)[0].lower()
    fn = SPEC_PARSERS.get(proto)
    if fn is None:
        return None
    try:
        return fn(link.strip())
    except Exception:
        return None


def valid_host(h: str) -> bool:
    if not h or len(h) > 253 or AD_RE.search(h):
        return False
    try:
        ip = ipaddress.ip_address(h)
        return not (ip.is_private or ip.is_loopback or ip.is_unspecified
                    or ip.is_multicast or ip.is_reserved or ip.is_link_local)
    except ValueError:
        return bool(HOST_RE.fullmatch(h))


def valid_spec(s: dict) -> bool:
    """Отбрасывает пустые, рекламные и небезопасные конфиги."""
    if not valid_host(s["host"]) or not (1 <= s["port"] <= 65535) or not s["cred"]:
        return False
    q = s.get("q", {})
    if q.get("allowInsecure") in ("1", "true"):
        return False
    if s["proto"] in ("vless", "trojan") and q.get("security") not in ("tls", "reality"):
        return False
    if s["proto"] == "vmess" and q.get("security") != "tls":
        return False
    if s["proto"] == "ss" and s.get("method") not in SS_SAFE:
        return False
    return True


# ------------------------------------------------------------ сборка xray outbound

def stream_settings(q: dict, host: str, fragment: bool = True) -> dict:
    net = (q.get("type") or "tcp").lower()
    net = {"raw": "tcp", "splithttp": "xhttp", "http": "h2"}.get(net, net)
    sec = q.get("security") if q.get("security") in ("tls", "reality") else "none"
    path = q.get("path") or "/"
    s: dict = {"network": net, "security": sec}

    if net == "ws":
        s["wsSettings"] = {"path": path,
                           "headers": {"Host": q["host"]} if q.get("host") else {}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName", ""),
                             "multiMode": q.get("mode") == "multi"}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": path, "host": q.get("host", ""),
                              "mode": q.get("mode") or "auto"}
    elif net == "h2":
        s["httpSettings"] = {"path": path, "host": [q["host"]] if q.get("host") else []}

    if sec == "tls":
        tls = {"serverName": q.get("sni") or q.get("host") or host,
               "fingerprint": q.get("fp") or "chrome"}
        alpn = [a for a in q.get("alpn", "").split(",") if a]
        if alpn:
            tls["alpn"] = alpn
        s["tlsSettings"] = tls
    elif sec == "reality":
        s["realitySettings"] = {"serverName": q.get("sni") or host,
                                "fingerprint": q.get("fp") or "chrome",
                                "publicKey": q.get("pbk", ""),
                                "shortId": q.get("sid", ""),
                                "spiderX": q.get("spx") or "/"}

    if fragment and sec != "none":
        s["sockopt"] = {"dialerProxy": "fragment",
                        "tcpKeepAliveIdle": 300, "tcpKeepAliveInterval": 60}
    return s


def build_outbound(spec: dict, tag: str = "proxy", fragment: bool = True) -> dict:
    p, host, port = spec["proto"], spec["host"], spec["port"]
    q, cred = spec.get("q", {}), spec["cred"]
    if p == "vless":
        user = {"id": cred, "encryption": q.get("encryption", "none")}
        if q.get("flow"):
            user["flow"] = q["flow"]
        return {"tag": tag, "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                "streamSettings": stream_settings(q, host, fragment)}
    if p == "vmess":
        user = {"id": cred, "alterId": spec.get("aid", 0), "security": spec.get("scy", "auto")}
        return {"tag": tag, "protocol": "vmess",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                "streamSettings": stream_settings(q, host, fragment)}
    if p == "trojan":
        return {"tag": tag, "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": cred}]},
                "streamSettings": stream_settings(q, host, fragment)}
    if p == "ss":
        return {"tag": tag, "protocol": "shadowsocks",
                "settings": {"servers": [{"address": host, "port": port,
                                          "method": spec["method"], "password": cred}]}}
    raise ValueError(p)


def render_link(spec: dict, name: str) -> str:
    p, host, port = spec["proto"], spec["host"], spec["port"]
    q, cred = spec.get("q", {}), spec["cred"]
    hostp = f"[{host}]" if ":" in host else host
    frag = urllib.parse.quote(name)
    if p in ("vless", "trojan"):
        base = f"{p}://{urllib.parse.quote(cred, safe='')}@{hostp}:{port}"
        qs = urllib.parse.urlencode({k: v for k, v in q.items() if v})
        return f"{base}?{qs}#{frag}" if qs else f"{base}#{frag}"
    if p == "vmess":
        d = {"v": "2", "ps": name, "add": host, "port": str(port), "id": cred,
             "aid": str(spec.get("aid", 0)), "scy": spec.get("scy", "auto"),
             "net": q.get("type", "tcp"), "type": "none", "host": q.get("host", ""),
             "path": q.get("path") or q.get("serviceName", ""), "tls": "tls",
             "sni": q.get("sni", ""), "fp": q.get("fp", ""), "alpn": q.get("alpn", "")}
        d = {k: v for k, v in d.items() if v not in ("", None)}
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    if p == "ss":
        ui = base64.urlsafe_b64encode(f"{spec['method']}:{cred}".encode()).decode().rstrip("=")
        return f"ss://{ui}@{hostp}:{port}#{frag}"
    raise ValueError(p)


def make_key(spec: dict) -> str:
    raw = json.dumps(build_outbound(spec, "k", False), sort_keys=True).encode()
    return hashlib.sha1(raw).hexdigest()[:16]


@dataclass
class Node:
    spec: dict
    category: str
    key: str = ""
    tcp_ms: Optional[float] = None
    xray_ms: Optional[float] = None
    svc_ok: int = 0
    svc_total: int = 0
    cc: str = ""
    country: str = ""

    @property
    def host(self) -> str:
        return self.spec["host"]

    @property
    def port(self) -> int:
        return self.spec["port"]

    def outbound(self, tag: str = "proxy") -> dict:
        return build_outbound(self.spec, tag, FRAGMENT)


# ------------------------------------------------------------ источники и сбор

def parse_sources(text: str) -> list[tuple[str, str]]:
    """До '# white list' — black, после — white, после '# lte' или '# 5g' — lte."""
    mode, out, seen = "black", [], set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            low = line.lower()
            if "lte" in low or "5g" in low:
                mode = "lte"
            elif "white" in low or "бел" in low:
                mode = "white"
            elif "black" in low or "чер" in low:
                mode = "black"
            continue
        if not re.match(r"https?://", line, re.I) or line in seen:
            continue
        seen.add(line)
        out.append((line, mode))
    return out


def extract_links(text: str) -> list[str]:
    t = text.strip()
    if not re.search(r"(vless|vmess|trojan|ss)://", t[:3000], re.I):
        with suppress(Exception):
            t = b64decode_any(t)
    return [ln.strip() for ln in t.splitlines() if LINK_RE.match(ln.strip())]


async def load_text(src: str) -> str:
    if Path(src).exists():
        return Path(src).read_text(encoding="utf-8")
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=30,
                                 follow_redirects=True) as c:
        r = await c.get(src)
        r.raise_for_status()
        return r.text


async def fetch(client: httpx.AsyncClient, url: str) -> str:
    for attempt in range(3):
        try:
            r = await client.get(url)
            r.raise_for_status()
            return r.text
        except Exception as e:
            log(f"  ! {url[:70]} попытка {attempt + 1}: {type(e).__name__}")
            await asyncio.sleep(2 * (attempt + 1))
    return ""


async def collect() -> tuple[list[Node], Counter]:
    sources = parse_sources(await load_text(SOURCES_URL))
    stats: Counter = Counter()
    stats["sources"] = len(sources)
    log(f"Источников: {len(sources)}")

    sem = asyncio.Semaphore(10)
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=40,
                                 follow_redirects=True) as client:
        async def get(url: str, cat: str):
            async with sem:
                return cat, await fetch(client, url)
        fetched = await asyncio.gather(*(get(u, c) for u, c in sources))

    rank = {"white": 0, "lte": 1, "black": 2}
    fetched.sort(key=lambda x: rank[x[0]])     # белые источники имеют приоритет при дублях

    seen_exact: set[str] = set()
    seen_ep: set[tuple] = set()
    nodes: list[Node] = []
    for cat, body in fetched:
        for link in extract_links(body):
            stats["links"] += 1
            spec = parse_link(link)
            if spec is None:
                stats["bad"] += 1
                continue
            if not valid_spec(spec):
                stats["rejected"] += 1
                continue
            ep = (spec["proto"], spec["host"], spec["port"], spec["cred"])
            if ep in seen_ep:
                stats["dup"] += 1
                continue
            node = Node(spec=spec, category=cat, key=make_key(spec))
            if node.key in seen_exact:
                stats["dup"] += 1
                continue
            seen_ep.add(ep)
            seen_exact.add(node.key)
            nodes.append(node)
    stats["unique"] = len(nodes)
    log(f"Ссылок: {stats['links']}, отброшено: {stats['rejected'] + stats['bad']}, "
        f"дублей: {stats['dup']}, уникальных: {len(nodes)}")
    return nodes, stats


def load_list(path: Path, default: list[str]) -> list[str]:
    extra = []
    if path.exists():
        extra = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.startswith("#")]
    return list(dict.fromkeys(default + extra))


def make_sni_variants(nodes: list[Node], snis: list[str], per: int) -> list[Node]:
    out, i = [], 0
    for n in nodes:
        if n.spec.get("q", {}).get("security") not in ("tls", "reality"):
            continue
        for _ in range(per):
            spec = copy.deepcopy(n.spec)
            spec["q"]["sni"] = snis[i % len(snis)]
            i += 1
            out.append(Node(spec=spec, category=n.category, key=make_key(spec)))
    return out


# ------------------------------------------------------------ шаг 1: TCP

async def tcp_check(host: str, port: int) -> Optional[float]:
    t0 = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), TCP_TIMEOUT)
    except Exception:
        return None
    w.close()
    with suppress(Exception):
        await w.wait_closed()
    return (time.perf_counter() - t0) * 1000


# ------------------------------------------------------------ шаг 2: xray

async def xray_test(cfg: dict, name: str) -> bool:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    path = WORK_DIR / f"{name}.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            XRAY_BIN, "run", "-test", "-c", str(path),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        rc = await asyncio.wait_for(proc.wait(), 20)
        return rc == 0
    except Exception:
        if proc is not None:
            with suppress(Exception):
                proc.kill()
        return False
    finally:
        path.unlink(missing_ok=True)


async def validate(nodes: list[Node]) -> list[Node]:
    sem = asyncio.Semaphore(TEST_CONC)

    async def chk(i: int, n: Node) -> bool:
        async with sem:
            try:
                cfg = {"log": {"loglevel": "none"},
                       "outbounds": [n.outbound("proxy"), FRAGMENT_OUT]}
            except Exception:
                return False
            return await xray_test(cfg, f"t{i}")

    res = await asyncio.gather(*(chk(i, n) for i, n in enumerate(nodes)))
    return [n for n, ok in zip(nodes, res) if ok]


async def wait_port(port: int, timeout: float = 8.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            _, w = await asyncio.open_connection("127.0.0.1", port)
            w.close()
            with suppress(Exception):
                await w.wait_closed()
            return True
        except OSError:
            await asyncio.sleep(0.2)
    return False


async def probe(n: Node, port: int) -> None:
    proxy = f"socks5://127.0.0.1:{port}"
    async with httpx.AsyncClient(proxy=proxy, timeout=XRAY_TIMEOUT,
                                 headers={"User-Agent": UA}) as c:
        t0 = time.perf_counter()
        try:
            r = await c.get(LATENCY_URL)
            if r.status_code >= 500:
                return
            n.xray_ms = (time.perf_counter() - t0) * 1000
        except Exception:
            return

        async def one(u: str) -> bool:
            try:
                r = await c.get(u)
                return r.status_code < 500
            except Exception:
                return False

        res = await asyncio.gather(*(one(u) for u in BLOCKED_SERVICES))
        n.svc_ok, n.svc_total = sum(res), len(res)


async def run_batch(nodes: list[Node], slot: int) -> None:
    base = PORT_BASE + slot * PORT_STRIDE
    ports = [base + i for i in range(len(nodes))]
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": f"in{i}", "listen": "127.0.0.1", "port": p, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}
                     for i, p in enumerate(ports)],
        "outbounds": [FRAGMENT_OUT] + [n.outbound(f"out{i}") for i, n in enumerate(nodes)],
        "routing": {"rules": [{"type": "field", "inboundTag": [f"in{i}"],
                               "outboundTag": f"out{i}"} for i in range(len(nodes))]},
    }
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    path = WORK_DIR / f"batch{slot}.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = await asyncio.create_subprocess_exec(
        XRAY_BIN, "run", "-c", str(path),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    try:
        ready = await asyncio.gather(*(wait_port(p) for p in ports))
        await asyncio.gather(*(probe(n, p) for n, p, ok in zip(nodes, ports, ready) if ok))
    finally:
        with suppress(ProcessLookupError):
            proc.kill()
        with suppress(Exception):
            await proc.wait()
        path.unlink(missing_ok=True)


async def run_all(nodes: list[Node]) -> None:
    if not nodes:
        return
    batches = [nodes[i:i + BATCH_SIZE] for i in range(0, len(nodes), BATCH_SIZE)]
    queue: asyncio.Queue[int] = asyncio.Queue()
    for s in range(XRAY_PROCS):
        queue.put_nowait(s)
    done = 0

    async def run(batch: list[Node]):
        nonlocal done
        slot = await queue.get()
        try:
            await run_batch(batch, slot)
        except Exception as e:
            log(f"  батч: {type(e).__name__}: {e}")
        finally:
            queue.put_nowait(slot)
            done += 1
            if done % 10 == 0 or done == len(batches):
                log(f"Шаги 2-3: батчей {done}/{len(batches)}")

    await asyncio.gather(*(run(b) for b in batches))


# ------------------------------------------------------------ геолокация и имена

async def geolocate(hosts: list[str]) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    hosts = sorted(set(hosts))
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": UA}) as c:
        for i in range(0, len(hosts), 100):
            chunk = hosts[i:i + 100]
            payload = [{"query": h, "fields": "status,countryCode,country,query"} for h in chunk]
            try:
                r = await c.post("http://ip-api.com/batch", json=payload)
                for it in r.json():
                    if it.get("status") == "success":
                        result[it["query"]] = (it.get("countryCode", ""), it.get("country", ""))
            except Exception as e:
                log(f"geo ошибка: {type(e).__name__}")
            await asyncio.sleep(4.5)
    return result


def flag(cc: str) -> str:
    cc = (cc or "").upper()
    if len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc)
    return "🌐"


def country_ru(cc: str, en: str) -> str:
    return RU_NAMES.get(cc, en or "Неизвестно")


def make_names(nodes: list[Node]) -> list[tuple[str, Node]]:
    """Формат: '🇩🇪 Германия | 24 ms | Xqwil'. При совпадении добавляется номер."""
    used: Counter = Counter()
    out = []
    for n in nodes:
        base = f"{flag(n.cc)} {country_ru(n.cc, n.country)} | {round(n.xray_ms or 0)} ms | Xqwil"
        used[base] += 1
        out.append((base if used[base] == 1 else f"{base} ({used[base]})", n))
    return out


def description(count: int, kind: str) -> str:
    now = datetime.now(MSK).strftime("%H:%M %d.%m.%Y")
    head = [AUTHOR, f"серверов = {count}", f"последнее обновление = {now}"]
    tail = [f"сайт = {SITE_LINK}"] + ([f"тг = {TG_LINK}"] if TG_LINK else [])
    if kind == "white":
        return " | ".join(head + tail + [KIND_TEXT[kind]])
    return " | ".join(head + [KIND_TEXT[kind]] + tail)


# ------------------------------------------------------------ выходные файлы

def write_plain(name: str, title: str, kind: str, items: list[tuple[str, Node]]) -> None:
    links = [render_link(n.spec, nm) for nm, n in items]
    text = "\n".join([f"#profile-title: {title}", f"# {description(len(items), kind)}"]
                     + links) + "\n"
    (OUT_DIR / f"{name}.txt").write_text(text, encoding="utf-8")
    (OUT_DIR / f"{name}_base64.txt").write_text(
        base64.b64encode(text.encode("utf-8")).decode(), encoding="utf-8")


def clash_proxy(n: Node, name: str) -> Optional[dict]:
    s, q = n.spec, n.spec.get("q", {})
    sec = q.get("security")
    net = {"raw": "tcp", "splithttp": "xhttp"}.get((q.get("type") or "tcp").lower(),
                                                    (q.get("type") or "tcp").lower())
    base = {"name": name, "server": n.host, "port": n.port, "udp": True}
    if n.spec["proto"] == "ss":
        return {**base, "type": "ss", "cipher": n.spec["method"], "password": n.spec["cred"]}
    if net not in ("tcp", "ws", "grpc", "h2"):
        return None                       # xhttp и другие типы Clash не поддерживает
    sni = q.get("sni") or q.get("host") or n.host
    fp = q.get("fp") or "chrome"
    p = n.spec["proto"]
    d = dict(base)
    if p == "vless":
        d.update({"type": "vless", "uuid": n.spec["cred"], "network": net,
                  "tls": sec in ("tls", "reality"), "servername": sni,
                  "client-fingerprint": fp, "skip-cert-verify": False})
        if q.get("flow"):
            d["flow"] = q["flow"]
        if sec == "reality":
            d["reality-opts"] = {"public-key": q.get("pbk", ""), "short-id": q.get("sid", "")}
    elif p == "vmess":
        d.update({"type": "vmess", "uuid": n.spec["cred"], "alterId": n.spec.get("aid", 0),
                  "cipher": n.spec.get("scy", "auto"), "network": net, "tls": True,
                  "servername": sni, "client-fingerprint": fp, "skip-cert-verify": False})
    elif p == "trojan":
        d.update({"type": "trojan", "password": n.spec["cred"], "network": net,
                  "sni": sni, "client-fingerprint": fp, "skip-cert-verify": False})
    else:
        return None
    if net == "ws":
        d["ws-opts"] = {"path": q.get("path") or "/", "headers": {"Host": q.get("host") or sni}}
    if net == "grpc":
        d["grpc-opts"] = {"grpc-service-name": q.get("serviceName", "")}
    if net == "h2":
        d["h2-opts"] = {"path": q.get("path") or "/", "host": [q.get("host") or sni]}
    return d


def clash_yaml(title: str, desc: str, items: list[tuple[str, Node]], direct: list[str]) -> str:
    proxies, names = [], []
    for nm, n in items:
        d = clash_proxy(n, nm)
        if d:
            proxies.append(d)
            names.append(nm)
    lines = [f"# {title}", f"# {desc}", "proxies:"]
    lines += [f"  - {json.dumps(p, ensure_ascii=False)}" for p in proxies]
    group_names = (["AUTO"] if names else []) + names + ["DIRECT"]
    lines.append("proxy-groups:")
    lines.append("  - " + json.dumps({"name": "PROXY", "type": "select",
                                      "proxies": group_names}, ensure_ascii=False))
    if names:
        lines.append("  - " + json.dumps({"name": "AUTO", "type": "url-test", "proxies": names,
                                          "url": LATENCY_URL, "interval": 300,
                                          "tolerance": 50}, ensure_ascii=False))
    rules = ["GEOSITE,category-ads-all,REJECT"]
    rules += [f"DOMAIN-SUFFIX,{d},DIRECT" for d in direct]
    rules += ["GEOSITE,category-ru,DIRECT", "GEOIP,RU,DIRECT", "GEOIP,LAN,DIRECT",
              "MATCH,PROXY"]
    lines.append("rules:")
    lines += [f"  - {json.dumps(r)}" for r in rules]
    return "\n".join(lines) + "\n"


def happ_config(n: Node, name: str, direct: list[str]) -> dict:
    rules = [
        {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
        {"type": "field", "domain": ["geosite:category-ru"] + [f"domain:{d}" for d in direct],
         "outboundTag": "direct"},
        {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
        {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
    ]
    return {
        "remarks": name,
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https://1.1.1.1/dns-query",
                            {"address": "77.88.8.8", "domains": ["geosite:category-ru"]}],
                "queryStrategy": "UseIPv4"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": 10809, "protocol": "http",
             "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
        ],
        "outbounds": [
            n.outbound("proxy"),
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            FRAGMENT_OUT,
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
    }


def write_all(nodes: list[Node], stats: Counter) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (CONFIG_DIR / "clash").mkdir(parents=True, exist_ok=True)
    direct = load_list(DATA_DIR / "ru_direct.txt", DEFAULT_DIRECT)

    named = make_names(sorted(nodes, key=lambda n: n.xray_ms or 1e9))
    black = [(nm, n) for nm, n in named if n.category == "black"]
    white = [(nm, n) for nm, n in named if n.category == "white"]
    lte = [(nm, n) for nm, n in named if n.category == "lte"]

    write_plain("all", "Xqwil - ALL", "all", named)
    write_plain("black", "Xqwil - BLACK", "black", black)
    write_plain("white", "Xqwil - WHITE", "white", white)
    write_plain("lte", "Xqwil - LTE", "lte", lte)

    (CONFIG_DIR / "clash" / "blackList.clash").write_text(
        clash_yaml("Xqwil - BLACK", description(len(black), "black"), black, direct),
        encoding="utf-8")
    (CONFIG_DIR / "clash" / "whiteList.clash").write_text(
        clash_yaml("Xqwil - WHITE", description(len(white), "white"), white, direct),
        encoding="utf-8")
    (CONFIG_DIR / "blackList.json").write_text(
        json.dumps([happ_config(n, nm, direct) for nm, n in black], ensure_ascii=False, indent=1),
        encoding="utf-8")
    (CONFIG_DIR / "whiteList.json").write_text(
        json.dumps([happ_config(n, nm, direct) for nm, n in white], ensure_ascii=False, indent=1),
        encoding="utf-8")

    report = {
        "updated": datetime.now(MSK).strftime("%Y-%m-%d %H:%M MSK"),
        "stats": dict(stats),
        "counts": {"all": len(named), "black": len(black),
                   "white": len(white), "lte": len(lte)},
        "by_country": dict(Counter(country_ru(n.cc, n.country) for _, n in named)),
    }
    (OUT_DIR / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                         encoding="utf-8")


# ------------------------------------------------------------ конвейер

async def pipeline() -> None:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    nodes, stats = await collect()

    if SNI_VARIANTS > 0:
        extra = make_sni_variants(nodes, load_list(DATA_DIR / "ru_sni.txt", DEFAULT_SNI),
                                  SNI_VARIANTS)
        nodes += extra
        stats["sni_variants"] = len(extra)
        log(f"SNI-варианты: {len(extra)}")

    sem = asyncio.Semaphore(TCP_CONC)

    async def tcp(n: Node):
        async with sem:
            n.tcp_ms = await tcp_check(n.host, n.port)

    await asyncio.gather(*(tcp(n) for n in nodes))
    s1 = [n for n in nodes if n.tcp_ms is not None]
    stats["tcp_ok"] = len(s1)
    log(f"Шаг 1 (TCP): прошли {len(s1)} из {len(nodes)}")

    s1 = await validate(s1)
    stats["xray_config_ok"] = len(s1)
    log(f"xray принял конфиг: {len(s1)}")

    await run_all(s1)
    s2 = [n for n in s1 if n.xray_ms is not None]
    stats["xray_ok"] = len(s2)
    log(f"Шаг 2 (xray): прошли {len(s2)}")

    s3 = [n for n in s2 if n.svc_total and n.svc_ok / n.svc_total >= SERVICES_MIN]
    stats["services_ok"] = len(s3)
    log(f"Шаг 3 (сервисы >= {SERVICES_MIN:.0%}): прошли {len(s3)}")

    geo = await geolocate([n.host for n in s3])
    for n in s3:
        n.cc, n.country = geo.get(n.host, ("", ""))

    write_all(s3, stats)
    shutil.rmtree(WORK_DIR, ignore_errors=True)
    log(f"Готово: {len(s3)} серверов")


def main() -> None:
    if not (shutil.which(XRAY_BIN) or Path(XRAY_BIN).exists()):
        raise SystemExit(f"xray не найден: {XRAY_BIN}")
    asyncio.run(pipeline())


if __name__ == "__main__":
    main()
