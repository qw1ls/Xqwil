#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Xqwil VPN checker v1.1

Этапы:
  check  — сбор подписок, очистка ссылок, фильтр VMess без TLS, дедупликация,
           TCP (шаг 1), проверка конфига через xray -test, реальный Xray (шаг 2),
           доступ к заблокированным сервисам (шаг 3), геолокация, SNI-варианты
  region — повторная проверка alive.json из региона РФ (шаг 4)
  final  — отбор по регионам, переименование, запись txt / base64 / json
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import glob
import hashlib
import json
import os
import re
import shutil
import sys
import time
import urllib.parse
from collections import Counter
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

import httpx

DEFAULT_SOURCES_URL = "https://raw.githubusercontent.com/qw1ls/Xqwil/refs/heads/main/sources.txt"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

LATENCY_URL = "https://www.gstatic.com/generate_204"
TCP_CONCURRENCY = 400
TCP_TIMEOUT = 3.0
XRAY_TIMEOUT = 8.0
SERVICE_TIMEOUT = 8.0
BATCH_SIZE = 40          # конфигов в одном процессе xray
PORT_STRIDE = 300        # диапазон портов на один слот (BATCH_SIZE < PORT_STRIDE)
DIRECT_FILE = "data/ru_direct.txt"
SNI_FILE = "data/ru_sni.txt"

# Шаг 3: сервисы, которые в РФ заблокированы или ограничены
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

# Стартовый список российских доменов, которые идут напрямую (расширьте в data/ru_direct.txt до ~300)
DEFAULT_RU_DIRECT = [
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

# Крупные российские сайты для подмены SNI (проверяются реальным подключением)
DEFAULT_RU_SNI = [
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


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ============================================================ модель узла

@dataclass
class Node:
    spec: dict
    category: str            # white | lte | black
    key: str
    sni_variant: bool = False
    tcp_ms: Optional[float] = None
    xray_ms: Optional[float] = None
    services_ok: int = 0
    services_total: int = 0
    country_code: str = ""
    country: str = ""

    @property
    def host(self) -> str:
        return self.spec["host"]

    @property
    def port(self) -> int:
        return self.spec["port"]

    def outbound(self) -> dict:
        return build_outbound(self.spec)


def node_key(spec: dict) -> str:
    raw = json.dumps(build_outbound(spec), sort_keys=True).encode()
    return hashlib.sha1(raw).hexdigest()[:16]


# ============================================================ очистка параметров

def b64decode_any(data: str) -> str:
    s = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def clean_host(value) -> str:
    v = str(value or "").strip()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v, flags=re.I)
    v = v.split("/", 1)[0].split("#", 1)[0].split("?", 1)[0]
    v = re.sub(r"\s+", "", v).strip("[]").strip(".").lower()
    if v.count(":") == 1:          # host:port -> host
        v = v.split(":", 1)[0]
    return v


def clean_path(value) -> str:
    v = str(value or "").split("#", 1)[0].strip()
    v = re.sub(r"\s+", "", v)
    if not v:
        return ""
    return v if v.startswith("/") else "/" + v


def clean_params(q: dict) -> dict:
    """Убирает пустые значения, теги, пробелы и мусор в host/path/sni."""
    out: dict = {}
    for k, v in q.items():
        if v is None:
            continue
        v = str(v).strip()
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


# ============================================================ парсеры ссылок -> spec

def spec_vless(link: str) -> dict:
    u = urllib.parse.urlsplit(link)
    q = clean_params(dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    q.setdefault("encryption", "none")
    return {"proto": "vless", "host": clean_host(u.hostname), "port": int(u.port),
            "cred": urllib.parse.unquote(u.username or ""), "q": q,
            "remark": urllib.parse.unquote(u.fragment).strip()}


def spec_trojan(link: str) -> dict:
    u = urllib.parse.urlsplit(link)
    q = clean_params(dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    q.setdefault("security", "tls")
    return {"proto": "trojan", "host": clean_host(u.hostname), "port": int(u.port),
            "cred": urllib.parse.unquote(u.username or ""), "q": q,
            "remark": urllib.parse.unquote(u.fragment).strip()}


def spec_vmess(link: str) -> dict:
    d = json.loads(b64decode_any(link[len("vmess://"):]))
    tls = str(d.get("tls") or "").lower() == "tls"
    path = str(d.get("path") or "")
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
            "remark": str(d.get("ps") or "").strip()}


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
            "cred": urllib.parse.unquote(password), "method": method, "q": {},
            "remark": urllib.parse.unquote(frag).strip()}


SPEC_PARSERS = {"vless": spec_vless, "vmess": spec_vmess,
                "trojan": spec_trojan, "ss": spec_ss}


def parse_link(link: str) -> Optional[dict]:
    link = link.strip()
    if "://" not in link:
        return None
    fn = SPEC_PARSERS.get(link.split("://", 1)[0].lower())
    if fn is None:
        return None
    try:
        spec = fn(link)
    except Exception:
        return None
    if not spec["host"] or not spec["port"] or not spec["cred"]:
        return None
    return spec


# ============================================================ сборка outbound / ссылок

def build_stream(q: dict, host: str) -> dict:
    net = (q.get("type") or "tcp").lower()
    net = {"raw": "tcp", "splithttp": "xhttp", "http": "h2"}.get(net, net)
    security = (q.get("security") or "none").lower()
    security = security if security in ("tls", "reality") else "none"
    s: dict = {"network": net, "security": security}

    if net == "ws":
        s["wsSettings"] = {"path": q.get("path") or "/",
                           "headers": {"Host": q["host"]} if q.get("host") else {}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName") or q.get("path", "").lstrip("/"),
                             "multiMode": q.get("mode") == "multi"}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": q.get("path") or "/", "host": q.get("host", ""),
                              "mode": q.get("mode") or "auto"}
    elif net == "h2":
        s["httpSettings"] = {"path": q.get("path") or "/",
                             "host": [q["host"]] if q.get("host") else []}

    if security == "tls":
        tls = {"serverName": q.get("sni") or q.get("host") or host,
               "allowInsecure": q.get("allowInsecure") in ("1", "true"),
               "fingerprint": q.get("fp") or "chrome"}
        if q.get("alpn"):
            tls["alpn"] = [a for a in q["alpn"].split(",") if a]
        s["tlsSettings"] = tls
    elif security == "reality":
        s["realitySettings"] = {"serverName": q.get("sni") or host,
                                "fingerprint": q.get("fp") or "chrome",
                                "publicKey": q.get("pbk", ""),
                                "shortId": q.get("sid", ""),
                                "spiderX": q.get("spx") or "/"}
    return s


def build_outbound(spec: dict) -> dict:
    p, host, port, q = spec["proto"], spec["host"], spec["port"], spec.get("q", {})
    if p == "vless":
        user = {"id": spec["cred"], "encryption": q.get("encryption") or "none"}
        if q.get("flow"):
            user["flow"] = q["flow"]
        return {"protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                "streamSettings": build_stream(q, host)}
    if p == "vmess":
        user = {"id": spec["cred"], "alterId": spec.get("aid", 0),
                "security": spec.get("scy", "auto")}
        return {"protocol": "vmess",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                "streamSettings": build_stream(q, host)}
    if p == "trojan":
        return {"protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": spec["cred"]}]},
                "streamSettings": build_stream(q, host)}
    if p == "ss":
        return {"protocol": "shadowsocks",
                "settings": {"servers": [{"address": host, "port": port,
                                          "method": spec["method"], "password": spec["cred"]}]}}
    raise ValueError(f"unknown protocol {p}")


def render_link(spec: dict, remark: str) -> str:
    p, host, port, q = spec["proto"], spec["host"], spec["port"], spec.get("q", {})
    hostp = f"[{host}]" if ":" in host else host
    name = urllib.parse.quote(remark)
    if p in ("vless", "trojan"):
        base = f"{p}://{urllib.parse.quote(spec['cred'], safe='')}@{hostp}:{port}"
        qs = urllib.parse.urlencode(q)
        return f"{base}?{qs}#{name}" if qs else f"{base}#{name}"
    if p == "vmess":
        d = {"v": "2", "ps": remark, "add": host, "port": str(port),
             "id": spec["cred"], "aid": str(spec.get("aid", 0)),
             "scy": spec.get("scy", "auto"), "net": q.get("type", "tcp"), "type": "none",
             "host": q.get("host", ""),
             "path": q.get("path") or q.get("serviceName", ""),
             "tls": "tls" if q.get("security") == "tls" else "",
             "sni": q.get("sni", ""), "fp": q.get("fp", ""), "alpn": q.get("alpn", "")}
        d = {k: v for k, v in d.items() if v not in ("", None)}
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    if p == "ss":
        ui = base64.urlsafe_b64encode(f"{spec['method']}:{spec['cred']}".encode()).decode().rstrip("=")
        return f"ss://{ui}@{hostp}:{port}#{name}"
    raise ValueError(p)


# ============================================================ источники и сбор

def read_list(path: str, default: list[str]) -> list[str]:
    p = Path(path)
    if p.exists():
        items = [l.strip() for l in p.read_text(encoding="utf-8").splitlines()]
        items = [i for i in items if i and not i.startswith("#")]
        if items:
            return items
    return list(default)


def parse_sources(text: str) -> list[tuple[str, str]]:
    """Возвращает (url, category). Маркеры в sources.txt:
    до '# white list' — black; после '# white list' — white; после '# lte' или '# 5g' — lte."""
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


async def load_sources(src: str) -> str:
    if os.path.exists(src):
        return Path(src).read_text(encoding="utf-8")
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=30,
                                 follow_redirects=True) as c:
        r = await c.get(src)
        r.raise_for_status()
        return r.text


async def fetch_subscription(client: httpx.AsyncClient, url: str) -> str:
    for attempt in range(3):
        try:
            r = await client.get(url)
            r.raise_for_status()
            return r.text
        except Exception as e:
            log(f"  ! {url[:70]} попытка {attempt + 1}: {type(e).__name__}")
            await asyncio.sleep(2 * (attempt + 1))
    return ""


def extract_links(text: str) -> list[str]:
    text = text.strip()
    if not re.search(r"(vless|vmess|trojan|ss)://", text[:3000]):
        with suppress(Exception):
            text = b64decode_any(text)
    return [l.strip() for l in text.splitlines()
            if re.match(r"^(vless|vmess|trojan|ss)://\S+", l.strip())]


async def collect(args) -> tuple[list[Node], Counter]:
    sources = parse_sources(await load_sources(args.sources))
    log(f"Источников: {len(sources)} "
        f"(black={sum(c == 'black' for _, c in sources)}, "
        f"white={sum(c == 'white' for _, c in sources)}, "
        f"lte={sum(c == 'lte' for _, c in sources)})")

    sem = asyncio.Semaphore(12)
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=40,
                                 follow_redirects=True) as client:
        async def get(url: str, cat: str):
            async with sem:
                return cat, await fetch_subscription(client, url)

        fetched = await asyncio.gather(*(get(u, c) for u, c in sources))

    rank = {"white": 0, "lte": 1, "black": 2}
    fetched.sort(key=lambda x: rank.get(x[0], 9))  # white первым, чтобы дубли сохраняли категорию

    stats: Counter = Counter()
    exact: set[str] = set()
    endpoints: set[tuple] = set()
    nodes: list[Node] = []

    for cat, text in fetched:
        for link in extract_links(text):
            stats["links"] += 1
            spec = parse_link(link)
            if spec is None:
                stats["bad"] += 1
                continue
            if spec["proto"] == "vmess" and spec["q"].get("security") != "tls":
                stats["vmess_no_tls"] += 1
                continue
            node = Node(spec=spec, category=cat, key=node_key(spec))
            if node.key in exact:
                stats["dup_exact"] += 1
                continue
            ep = (spec["proto"], spec["host"], spec["port"], spec["cred"])
            if args.dedup and ep in endpoints:
                stats["dup_endpoint"] += 1
                continue
            exact.add(node.key)
            endpoints.add(ep)
            nodes.append(node)

    stats["unique"] = len(nodes)
    return nodes, stats


def make_sni_variants(nodes: list[Node], sni_list: list[str], per_node: int) -> list[Node]:
    out: list[Node] = []
    i = 0
    for n in nodes:
        if n.spec.get("q", {}).get("security") not in ("tls", "reality"):
            continue
        for _ in range(per_node):
            spec = copy.deepcopy(n.spec)
            spec["q"]["sni"] = sni_list[i % len(sni_list)]
            i += 1
            out.append(Node(spec=spec, category=n.category, key=node_key(spec), sni_variant=True))
    return out


# ============================================================ шаг 1: TCP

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


# ============================================================ xray: валидация и запуск

async def xray_test(xray_bin: str, cfg: dict, workdir: Path, name: str) -> bool:
    """Проверка конфига без запуска сервера: xray run -test."""
    path = workdir / f"test_{name}.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            xray_bin, "run", "-test", "-c", str(path),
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


async def validate_configs(nodes: list[Node], args, workdir: Path) -> list[Node]:
    sem = asyncio.Semaphore(args.test_workers)

    async def check(n: Node) -> bool:
        async with sem:
            try:
                cfg = {"log": {"loglevel": "none"},
                       "outbounds": [{**n.outbound(), "tag": "proxy"}]}
            except Exception:
                return False
            return await xray_test(args.xray_bin, cfg, workdir, n.key)

    results = await asyncio.gather(*(check(n) for n in nodes))
    return [n for n, ok in zip(nodes, results) if ok]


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


async def probe_node(n: Node, port: int, timeout_svc: float) -> None:
    proxy = f"socks5://127.0.0.1:{port}"
    async with httpx.AsyncClient(proxy=proxy, timeout=timeout_svc,
                                 headers={"User-Agent": UA}) as c:
        # Шаг 2: реальный трафик через xray
        t0 = time.perf_counter()
        try:
            r = await c.get(LATENCY_URL, timeout=XRAY_TIMEOUT)
            if r.status_code >= 500:
                return
            n.xray_ms = (time.perf_counter() - t0) * 1000
        except Exception:
            return

        # Шаг 3: заблокированные сервисы через тот же туннель
        async def one(u: str) -> bool:
            try:
                r = await c.get(u)
                return r.status_code < 500
            except Exception:
                return False

        res = await asyncio.gather(*(one(u) for u in BLOCKED_SERVICES))
        n.services_ok = sum(res)
        n.services_total = len(res)


async def run_xray_batch(nodes: list[Node], slot: int, args, workdir: Path) -> None:
    base = args.port_base + slot * PORT_STRIDE
    ports = [base + i for i in range(len(nodes))]
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": f"in{i}", "listen": "127.0.0.1", "port": p, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}
                     for i, p in enumerate(ports)],
        "outbounds": [{**n.outbound(), "tag": f"out{i}"} for i, n in enumerate(nodes)],
        "routing": {"domainStrategy": "AsIs",
                    "rules": [{"type": "field", "inboundTag": [f"in{i}"],
                               "outboundTag": f"out{i}"} for i in range(len(nodes))]},
    }
    path = workdir / f"batch_{slot}.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = await asyncio.create_subprocess_exec(
        args.xray_bin, "run", "-c", str(path),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    try:
        ready = await asyncio.gather(*(wait_port(p) for p in ports))
        if not all(ready):
            log(f"  слот {slot}: xray не поднял все порты, батч пропущен")
            return
        await asyncio.gather(*(probe_node(n, p, SERVICE_TIMEOUT) for n, p in zip(nodes, ports)))
    finally:
        with suppress(ProcessLookupError):
            proc.kill()
        with suppress(Exception):
            await proc.wait()
        path.unlink(missing_ok=True)


async def run_all(nodes: list[Node], args, workdir: Path, title: str) -> None:
    if not nodes:
        return
    queue: asyncio.Queue[int] = asyncio.Queue()
    for s in range(args.procs):
        queue.put_nowait(s)
    batches = [nodes[i:i + BATCH_SIZE] for i in range(0, len(nodes), BATCH_SIZE)]
    done = 0

    async def run(batch: list[Node]):
        nonlocal done
        slot = await queue.get()
        try:
            await run_xray_batch(batch, slot, args, workdir)
        except Exception as e:
            log(f"  батч ошибка: {type(e).__name__}: {e}")
        finally:
            queue.put_nowait(slot)
            done += 1
            if done % 20 == 0 or done == len(batches):
                log(f"{title}: батчей {done}/{len(batches)}")

    await asyncio.gather(*(run(b) for b in batches))


def services_passed(n: Node, min_ratio: float) -> bool:
    return bool(n.services_total) and n.services_ok / n.services_total >= min_ratio


# ============================================================ геолокация и имена

async def geolocate(hosts: list[str]) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    hosts = sorted(set(h for h in hosts if h))
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": UA}) as c:
        for i in range(0, len(hosts), 100):
            chunk = hosts[i:i + 100]
            payload = [{"query": h, "fields": "status,country,countryCode,query"} for h in chunk]
            try:
                r = await c.post("http://ip-api.com/batch", json=payload)
                for item in r.json():
                    if item.get("status") == "success":
                        result[item["query"]] = (item.get("countryCode", ""), item.get("country", ""))
            except Exception as e:
                log(f"geo ошибка: {type(e).__name__}")
            await asyncio.sleep(4.5)  # лимит ip-api batch
    return result


def flag(cc: str) -> str:
    cc = (cc or "").upper()
    if len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc)
    return "🌐"


def country_ru(cc: str, en: str) -> str:
    return RU_NAMES.get(cc, en or "Неизвестно")


def build_client_config(n: Node, name: str, direct_domains: list[str]) -> dict:
    """Полный клиентский конфиг Xray: российские домены напрямую, остальное через прокси."""
    return {
        "remarks": name,
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https://1.1.1.1/dns-query", "8.8.8.8"]},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": 10809, "protocol": "http",
             "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
        ],
        "outbounds": [
            {**n.outbound(), "tag": "proxy"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
                {"type": "field", "domain": [f"domain:{d}" for d in direct_domains],
                 "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
            ],
        },
    }


# ============================================================ этапы

async def stage_check(args) -> None:
    out = Path(args.out)
    workdir = out / ".tmp"
    workdir.mkdir(parents=True, exist_ok=True)

    nodes, stats = await collect(args)
    log(f"Ссылок: {stats['links']}, уникальных: {stats['unique']}, "
        f"VMess без TLS отброшено: {stats['vmess_no_tls']}, "
        f"дублей: {stats['dup_exact'] + stats['dup_endpoint']}")

    if args.sni_variants > 0:
        variants = make_sni_variants(nodes, read_list(SNI_FILE, DEFAULT_RU_SNI), args.sni_variants)
        nodes.extend(variants)
        stats["sni_variants"] = len(variants)
        log(f"SNI-варианты: {len(variants)}")
    log(f"Всего к проверке: {len(nodes)}")

    # Шаг 1: TCP по всем серверам
    sem = asyncio.Semaphore(TCP_CONCURRENCY)

    async def tcp(n: Node):
        async with sem:
            n.tcp_ms = await tcp_check(n.host, n.port)

    await asyncio.gather(*(tcp(n) for n in nodes))
    s1 = [n for n in nodes if n.tcp_ms is not None]
    log(f"Шаг 1 (TCP): прошли {len(s1)} из {len(nodes)}")

    s1 = await validate_configs(s1, args, workdir)
    log(f"Конфиг принят xray: {len(s1)}")

    # Шаги 2-3: реальный xray и блокируемые сервисы
    await run_all(s1, args, workdir, "Шаги 2-3")
    s2 = [n for n in s1 if n.xray_ms is not None]
    s3 = [n for n in s2 if services_passed(n, args.services_min_ratio)]
    log(f"Шаг 2 (Xray): прошли {len(s2)}; шаг 3 (сервисы >= {args.services_min_ratio:.0%}): {len(s3)}")

    geo = await geolocate([n.host for n in s3])
    for n in s3:
        n.country_code, n.country = geo.get(n.host, ("", ""))

    stats.update({"tcp_ok": len(s1), "xray_ok": len(s2), "services_ok": len(s3)})
    data = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "stats": dict(stats),
        "nodes": [asdict(n) for n in s3],
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "alive.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    shutil.rmtree(workdir, ignore_errors=True)
    log("alive.json сохранён")


async def stage_region(args) -> None:
    out = Path(args.out)
    data = json.loads((out / "alive.json").read_text(encoding="utf-8"))
    nodes = [Node(**d) for d in data["nodes"]]
    for n in nodes:
        n.xray_ms, n.services_ok, n.services_total = None, 0, 0
    workdir = out / ".tmp"
    workdir.mkdir(parents=True, exist_ok=True)
    log(f"Шаг 4, регион '{args.probe}': конфигов {len(nodes)}")

    valid = await validate_configs(nodes, args, workdir)
    await run_all(valid, args, workdir, f"Шаг 4 ({args.probe})")

    results = {}
    for n in nodes:
        ok = n.xray_ms is not None and services_passed(n, args.services_min_ratio)
        results[n.key] = {"ok": bool(ok),
                          "xray_ms": round(n.xray_ms, 1) if n.xray_ms else None,
                          "services_ok": n.services_ok,
                          "services_total": n.services_total}
    (out / f"region_{args.probe}.json").write_text(
        json.dumps({"probe": args.probe, "results": results}, ensure_ascii=False), encoding="utf-8")
    shutil.rmtree(workdir, ignore_errors=True)
    log(f"Регион '{args.probe}': ok={sum(r['ok'] for r in results.values())}")


def write_outputs(nodes: list[Node], out: Path, direct_domains: list[str]) -> None:
    json_dir = out / "json"
    json_dir.mkdir(parents=True, exist_ok=True)
    nodes = sorted(nodes, key=lambda n: n.xray_ms or 1e9)

    buckets = {"all": [], "white": [], "black": [], "lte": []}
    json_buckets = {"all": [], "white": [], "black": [], "lte": []}
    for n in nodes:
        name = (f"{flag(n.country_code)} {country_ru(n.country_code, n.country)} | "
                f"{round(n.xray_ms or 0)} ms | Xqwil")
        link = render_link(n.spec, name)
        buckets["all"].append(link)
        buckets[n.category].append(link)
        try:
            cfg = build_client_config(n, name, direct_domains)
        except Exception:
            continue
        json_buckets["all"].append(cfg)
        json_buckets[n.category].append(cfg)

    for bucket, lines in buckets.items():
        text = "\n".join(lines) + ("\n" if lines else "")
        (out / f"{bucket}.txt").write_text(text, encoding="utf-8")
        (out / f"{bucket}_base64.txt").write_text(
            base64.b64encode(text.encode("utf-8")).decode(), encoding="utf-8")

    for bucket, cfgs in json_buckets.items():
        (json_dir / f"{bucket}.json").write_text(
            json.dumps(cfgs, ensure_ascii=False), encoding="utf-8")


def stage_final(args) -> None:
    out = Path(args.out)
    data = json.loads((out / "alive.json").read_text(encoding="utf-8"))
    nodes = [Node(**d) for d in data["nodes"]]

    files = sorted(glob.glob(str(Path(args.regions_dir) / "region_*.json")))
    if files:
        probes = [json.loads(Path(f).read_text(encoding="utf-8")) for f in files]
        need = min(args.region_min_ok, len(probes))
        before = len(nodes)
        nodes = [n for n in nodes
                 if sum(1 for p in probes if p["results"].get(n.key, {}).get("ok")) >= need]
        log(f"Шаг 4 ({len(probes)} регион(а), нужно >= {need}): {before} -> {len(nodes)}")
    else:
        log("Региональные результаты не найдены, шаг 4 пропущен")

    direct = read_list(DIRECT_FILE, DEFAULT_RU_DIRECT)
    write_outputs(nodes, out, direct)

    report = {
        "updated": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "alive_stats": data.get("stats", {}),
        "total": len(nodes),
        "by_category": dict(Counter(n.category for n in nodes)),
        "by_country": dict(Counter(country_ru(n.country_code, n.country) for n in nodes)),
        "regions_used": len(files),
    }
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                     encoding="utf-8")
    log(f"Готово: {len(nodes)} конфигов")


def main() -> None:
    p = argparse.ArgumentParser(description="Xqwil VPN checker v2")
    p.add_argument("--stage", choices=["check", "region", "final"], default="check")
    p.add_argument("--out", default="output")
    p.add_argument("--sources", default=os.environ.get("SOURCES_URL", DEFAULT_SOURCES_URL))
    p.add_argument("--xray-bin", default=os.environ.get("XRAY_BIN", "xray"))
    p.add_argument("--procs", type=int, default=int(os.environ.get("XRAY_PROCS", 4)),
                   help="параллельных процессов xray")
    p.add_argument("--port-base", type=int, default=20000)
    p.add_argument("--test-workers", type=int, default=8)
    p.add_argument("--services-min-ratio", type=float, default=0.5)
    p.add_argument("--sni-variants", type=int, default=int(os.environ.get("SNI_VARIANTS", 1)),
                   help="сколько SNI-вариантов создавать для TLS/Reality (0 = выключить)")
    p.add_argument("--dedup", action=argparse.BooleanOptionalAction, default=True,
                   help="удалять дубли по host+port+учётка")
    p.add_argument("--probe", default="", help="регион: msk, spb ...")
    p.add_argument("--regions-dir", default="output")
    p.add_argument("--region-min-ok", type=int, default=1, help="сколько регионов должны пройти")
    args = p.parse_args()

    if args.stage in ("check", "region"):
        if not (shutil.which(args.xray_bin) or os.path.exists(args.xray_bin)):
            sys.exit(f"xray не найден: {args.xray_bin}")

    if args.stage == "check":
        import asyncio as _a
        _a.run(stage_check(args))
    elif args.stage == "region":
        if not args.probe:
            sys.exit("для --stage region нужен --probe")
        import asyncio as _a
        _a.run(stage_region(args))
    else:
        stage_final(args)


if __name__ == "__main__":
    main()
