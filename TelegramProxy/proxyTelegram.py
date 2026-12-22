#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Xqwil Telegram MTProto proxy checker v2

Этапы:
  check  — сбор источников, отсев мусора и рекламных записей, дедупликация,
           TCP (шаг 1), MTProto-рукопожатие 2 из 3 (шаг 2), дедупликация по адресу
  region — повторная проверка alive.json из региона РФ (шаг 3)
  final  — отбор по регионам, переименование, запись списков
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import glob
import hashlib
import hmac
import html
import ipaddress
import json
import os
import random
import re
import secrets
import statistics
import struct
import time
import urllib.parse
from collections import Counter
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

import httpx
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DEFAULT_SOURCES_URL = ("https://raw.githubusercontent.com/qw1ls/Xqwil/"
                       "refs/heads/main/TelegramProxy/proxySources.txt")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

TCP_CONCURRENCY = 300
TCP_TIMEOUT = 3.0
HS_CONCURRENCY = 150
HS_TIMEOUT = 6.0
HS_ATTEMPTS = 3          # попыток рукопожатия на прокси
HS_MIN_OK = 2            # сколько должно пройти из HS_ATTEMPTS

URL_RE = re.compile(r"(?:tg://proxy|https?://t\.me/proxy)\?[^\s\"'<>)\]]+", re.I)
PLAIN_RE = re.compile(
    r"(?<![\w.-])((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)"
    r":(\d{2,5}):((?:dd|ee)[0-9a-fA-F]{32,}|[0-9a-fA-F]{32})(?![0-9a-fA-F])",
    re.I,
)
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# Рекламный мусор вида TG-TG-TG-..., t.me-ссылки и адреса с @ в поле сервера
AD_HOST_RE = re.compile(r"(?:tg[-_]){2,}|t\.me|@", re.I)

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


# ============================================================ модель

@dataclass
class Proxy:
    server: str
    port: int
    secret: str                       # нормализованный hex
    tcp_ms: Optional[float] = None
    hs_ms: Optional[float] = None     # медиана успешных рукопожатий
    hs_ok: int = 0
    hs_total: int = 0
    country_code: str = ""
    country: str = ""

    @property
    def key(self) -> str:
        return hashlib.sha1(f"{self.server}:{self.port}:{self.secret}".encode()).hexdigest()[:16]

    @property
    def endpoint(self) -> str:
        return f"{self.server}:{self.port}"

    @property
    def kind(self) -> str:
        if self.secret.startswith("ee"):
            return "faketls"
        if self.secret.startswith("dd") and len(self.secret) == 34:
            return "dd"
        return "plain"

    @property
    def key_bytes(self) -> bytes:
        if self.kind == "faketls":
            return bytes.fromhex(self.secret[2:34])
        if self.kind == "dd":
            return bytes.fromhex(self.secret[2:])
        return bytes.fromhex(self.secret)

    @property
    def domain(self) -> str:
        if self.kind != "faketls":
            return ""
        return bytes.fromhex(self.secret[34:]).decode("utf-8", errors="ignore")

    def link(self) -> str:
        return f"tg://proxy?server={self.server}&port={self.port}&secret={self.secret}"


def load_proxies(items: list[dict]) -> list[Proxy]:
    fields = set(Proxy.__dataclass_fields__)
    out = []
    for d in items:
        p = Proxy(**{k: v for k, v in d.items() if k in fields})
        p.hs_ok, p.hs_total, p.hs_ms = 0, 0, None
        out.append(p)
    return out


# ============================================================ парсинг и очистка

def b64decode_any(data: str) -> str:
    s = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def valid_server(s: str) -> bool:
    if not s or len(s) > 253 or AD_HOST_RE.search(s):
        return False
    try:
        ip = ipaddress.ip_address(s)
        return not (ip.is_unspecified or ip.is_loopback or ip.is_multicast
                    or ip.is_private or ip.is_reserved)
    except ValueError:
        return bool(HOST_RE.match(s))


def normalize_secret(raw: str) -> Optional[str]:
    s = urllib.parse.unquote(str(raw)).strip().strip("/")
    if not re.fullmatch(r"[0-9a-fA-F]+", s):
        with suppress(Exception):
            t = s.replace("-", "+").replace("_", "/")
            t += "=" * (-len(t) % 4)
            s = base64.b64decode(t).hex()
    s = s.lower()
    if len(s) == 32:
        return s
    if len(s) == 34 and s.startswith("dd"):
        return s
    if s.startswith("ee") and len(s) > 34:
        with suppress(Exception):
            bytes.fromhex(s[34:]).decode("ascii")
            return s
    return None


def make_proxy(server, port, secret_raw) -> Optional[Proxy]:
    server = str(server or "").strip().strip("[]").lower().rstrip(".")
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    if not (1 <= port <= 65535) or not valid_server(server):
        return None
    secret = normalize_secret(secret_raw)
    # секрет из одного-двух символов (000..., abab...) — заглушка, а не рабочий прокси
    if not secret or len(set(secret)) < 5:
        return None
    return Proxy(server=server, port=port, secret=secret)


def parse_text(text: str) -> tuple[list[Proxy], int]:
    text = html.unescape(text)
    raw: list[tuple] = []
    for m in URL_RE.finditer(text):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(m.group(0)).query)
        if "server" in q and "port" in q and "secret" in q:
            raw.append((q["server"][0], q["port"][0], q["secret"][0]))
    for m in PLAIN_RE.finditer(text):
        raw.append((m.group(1), m.group(2), m.group(3)))
    found = [p for p in (make_proxy(*r) for r in raw) if p]
    return found, len(raw)


def parse_body(text: str) -> tuple[list[Proxy], int]:
    found, raw = parse_text(text)
    t = text.strip()
    if t and not found and re.fullmatch(r"[A-Za-z0-9+/=_\-\s]+", t):
        with suppress(Exception):
            found, raw = parse_text(b64decode_any(t))
    return found, raw


def parse_sources(text: str) -> list[str]:
    seen, out = set(), []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].strip()
        if not re.match(r"https?://", line, re.I) or line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


async def load_sources(src: str) -> str:
    if os.path.exists(src):
        return Path(src).read_text(encoding="utf-8")
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=30,
                                 follow_redirects=True) as c:
        r = await c.get(src)
        r.raise_for_status()
        return r.text


async def fetch_text(client: httpx.AsyncClient, url: str) -> str:
    for attempt in range(3):
        try:
            r = await client.get(url)
            r.raise_for_status()
            return r.text
        except Exception as e:
            log(f"  ! {url[:70]} попытка {attempt + 1}: {type(e).__name__}")
            await asyncio.sleep(2 * (attempt + 1))
    return ""


async def collect(args) -> tuple[list[Proxy], Counter]:
    urls = parse_sources(await load_sources(args.sources))
    log(f"Источников: {len(urls)}")
    sem = asyncio.Semaphore(10)
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=40,
                                 follow_redirects=True) as client:
        async def get(u: str):
            async with sem:
                return await fetch_text(client, u)
        fetched = await asyncio.gather(*(get(u) for u in urls))

    stats: Counter = Counter()
    unique: dict[str, Proxy] = {}
    for text in fetched:
        found, raw = parse_body(text)
        stats["raw"] += raw
        stats["valid"] += len(found)
        for p in found:
            if p.key in unique:
                stats["dup_exact"] += 1
            else:
                unique[p.key] = p
    stats["invalid_or_ads"] = stats["raw"] - stats["valid"]
    stats["unique"] = len(unique)
    log(f"Записей: {stats['raw']}, мусор/реклама: {stats['invalid_or_ads']}, "
        f"уникальных: {stats['unique']}")
    return list(unique.values()), stats


def dedupe_endpoints(items: list[Proxy]) -> list[Proxy]:
    """Один сервер и порт — один секрет. Оставляем самый быстрый вариант."""
    best: dict[str, Proxy] = {}
    for p in items:
        cur = best.get(p.endpoint)
        if cur is None or (p.hs_ms or 1e9) < (cur.hs_ms or 1e9):
            best[p.endpoint] = p
    return list(best.values())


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


# ============================================================ шаг 2: MTProto

def build_faketls_hello(key: bytes, domain: str) -> tuple[bytes, bytes]:
    name = domain.encode()
    sni_list = struct.pack(">H", len(name) + 3) + b"\x00" + struct.pack(">H", len(name)) + name
    sni = b"\x00\x00" + struct.pack(">H", len(sni_list)) + sni_list
    supported_versions = b"\x00\x2b\x00\x03\x02\x03\x04"
    exts = sni + supported_versions
    ciphers = bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035")
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x20" + secrets.token_bytes(32)
            + struct.pack(">H", len(ciphers)) + ciphers + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rec = bytearray(b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs)
    digest = hmac.new(key, bytes(rec), hashlib.sha256).digest()
    ts = struct.pack("<I", int(time.time()))
    rnd = digest[:28] + bytes(a ^ b for a, b in zip(digest[28:], ts))
    rec[11:43] = rnd
    return bytes(rec), rnd


def build_mtproto_init(key: bytes, dc: int = 2) -> bytes:
    while True:
        init = bytearray(secrets.token_bytes(64))
        if init[0] == 0xEF:
            continue
        if bytes(init[:4]) in (b"POST", b"GET ", b"HEAD", b"\xee\xee\xee\xee", b"\xdd\xdd\xdd\xdd"):
            continue
        if init[4:8] == b"\x00\x00\x00\x00":
            continue
        break
    init[56:60] = b"\xef\xef\xef\xef"
    init[60:62] = struct.pack("<h", dc)
    enc_key = hashlib.sha256(bytes(init[8:40]) + key).digest()
    enc_iv = bytes(init[40:56])
    encryptor = Cipher(algorithms.AES(enc_key), modes.CTR(enc_iv)).encryptor()
    encrypted = encryptor.update(bytes(init))
    return bytes(init[:56]) + encrypted[56:64]


async def handshake_once(p: Proxy, timeout: float) -> Optional[float]:
    """Возвращает время рукопожатия в мс или None, если прокси не ответил корректно."""
    writer = None
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(p.server, p.port), timeout)

        if p.kind == "faketls":
            hello, client_random = build_faketls_hello(p.key_bytes, p.domain)
            writer.write(hello)
            await writer.drain()
            head = await asyncio.wait_for(reader.readexactly(5), timeout)
            if head[:3] != b"\x16\x03\x03":
                return None
            ln = int.from_bytes(head[3:5], "big")
            if not 38 <= ln <= 16384:
                return None
            body = await asyncio.wait_for(reader.readexactly(ln), timeout)
            if body[0] != 2:
                return None
            zeroed = head + body[:6] + b"\x00" * 32 + body[38:]
            expected = hmac.new(p.key_bytes, client_random + zeroed, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, body[6:38]):
                return None
            return (time.perf_counter() - t0) * 1000

        # plain / dd: обфусцированный init; закрытие соединения = секрет не принят
        writer.write(build_mtproto_init(p.key_bytes))
        await writer.drain()
        try:
            data = await asyncio.wait_for(reader.read(1), 2.5)
        except asyncio.TimeoutError:
            return (time.perf_counter() - t0) * 1000
        return (time.perf_counter() - t0) * 1000 if data else None
    except Exception:
        return None
    finally:
        if writer is not None:
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()


async def handshake_series(p: Proxy, timeout: float, attempts: int, min_ok: int) -> None:
    times: list[float] = []
    for i in range(attempts):
        ms = await handshake_once(p, timeout)
        p.hs_total += 1
        if ms is not None:
            p.hs_ok += 1
            times.append(ms)
        if i < attempts - 1:
            await asyncio.sleep(0.7)
    p.hs_ms = round(statistics.median(times), 1) if p.hs_ok >= min_ok else None


def passed(p: Proxy) -> bool:
    return p.hs_ms is not None and p.hs_ok >= HS_MIN_OK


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
            await asyncio.sleep(4.5)
    return result


def flag(cc: str) -> str:
    cc = (cc or "").upper()
    if len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc)
    return "🌐"


def country_ru(cc: str, en: str) -> str:
    return RU_NAMES.get(cc, en or "Неизвестно")


# ============================================================ этапы

async def stage_check(args) -> None:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    proxies, stats = await collect(args)
    random.shuffle(proxies)
    if args.max_proxies:
        proxies = proxies[:args.max_proxies]
    log(f"К проверке: {len(proxies)}")

    sem = asyncio.Semaphore(TCP_CONCURRENCY)

    async def tcp(p: Proxy):
        async with sem:
            p.tcp_ms = await tcp_check(p.server, p.port)

    await asyncio.gather(*(tcp(p) for p in proxies))
    s1 = [p for p in proxies if p.tcp_ms is not None]
    log(f"Шаг 1 (TCP): прошли {len(s1)} из {len(proxies)}")

    sem2 = asyncio.Semaphore(HS_CONCURRENCY)

    async def hs(p: Proxy):
        async with sem2:
            await handshake_series(p, HS_TIMEOUT, HS_ATTEMPTS, HS_MIN_OK)

    await asyncio.gather(*(hs(p) for p in s1))
    s2 = [p for p in s1 if passed(p)]
    log(f"Шаг 2 (MTProto, {HS_MIN_OK} из {HS_ATTEMPTS}): прошли {len(s2)}")

    s3 = dedupe_endpoints(s2)
    log(f"После дедупликации по адресу: {len(s3)}")

    geo = await geolocate([p.server for p in s3])
    for p in s3:
        p.country_code, p.country = geo.get(p.server, ("", ""))

    stats.update({"checked": len(proxies), "tcp_ok": len(s1),
                  "handshake_ok": len(s2), "alive": len(s3)})
    data = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "stats": dict(stats),
        "nodes": [asdict(p) for p in s3],
    }
    (out / "alive.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    log("alive.json сохранён")


async def stage_region(args) -> None:
    out = Path(args.out)
    data = json.loads((out / "alive.json").read_text(encoding="utf-8"))
    proxies = load_proxies(data["nodes"])
    log(f"Шаг 3, регион '{args.probe}': прокси {len(proxies)}")

    sem = asyncio.Semaphore(HS_CONCURRENCY)

    async def probe(p: Proxy):
        async with sem:
            await handshake_series(p, HS_TIMEOUT, HS_ATTEMPTS, HS_MIN_OK)

    await asyncio.gather(*(probe(p) for p in proxies))
    results = {p.key: {"ok": passed(p), "ms": p.hs_ms, "hs_ok": p.hs_ok} for p in proxies}
    (out / f"region_{args.probe}.json").write_text(
        json.dumps({"probe": args.probe, "results": results}, ensure_ascii=False),
        encoding="utf-8")
    log(f"Регион '{args.probe}': ok={sum(r['ok'] for r in results.values())}")


def stage_final(args) -> None:
    out = Path(args.out)
    data = json.loads((out / "alive.json").read_text(encoding="utf-8"))
    proxies = load_proxies(data["nodes"])

    files = sorted(glob.glob(str(Path(args.regions_dir) / "region_*.json")))
    if files:
        probes = [json.loads(Path(f).read_text(encoding="utf-8")) for f in files]
        need = min(args.region_min_ok, len(probes))
        before = len(proxies)
        proxies = [p for p in proxies
                   if sum(1 for pr in probes if pr["results"].get(p.key, {}).get("ok")) >= need]
        log(f"Шаг 3 ({len(probes)} регион(а), нужно >= {need}): {before} -> {len(proxies)}")
    else:
        log("Региональные результаты не найдены, шаг 3 пропущен")

    proxies = dedupe_endpoints(proxies)
    proxies.sort(key=lambda p: p.hs_ms or 1e9)

    links, named = [], []
    for p in proxies:
        name = (f"{flag(p.country_code)} {country_ru(p.country_code, p.country)} | "
                f"{round(p.hs_ms or 0)} ms | Xqwil")
        links.append(p.link())
        named.append(f"{name}\n{p.link()}")

    (out / "all.txt").write_text("\n".join(links) + ("\n" if links else ""), encoding="utf-8")
    (out / "all_named.txt").write_text("\n\n".join(named) + ("\n" if named else ""),
                                       encoding="utf-8")
    report = {
        "updated": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "alive_stats": data.get("stats", {}),
        "total": len(proxies),
        "by_country": dict(Counter(country_ru(p.country_code, p.country) for p in proxies)),
        "regions_used": len(files),
    }
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                     encoding="utf-8")
    log(f"Готово: {len(proxies)} прокси")


def main() -> None:
    p = argparse.ArgumentParser(description="Xqwil Telegram proxy checker v2")
    p.add_argument("--stage", choices=["check", "region", "final"], default="check")
    p.add_argument("--out", default="output_tg")
    p.add_argument("--sources", default=os.environ.get("SOURCES_URL", DEFAULT_SOURCES_URL))
    p.add_argument("--max-proxies", type=int, default=int(os.environ.get("MAX_PROXIES", 0)),
                   help="0 = проверять все")
    p.add_argument("--probe", default="", help="регион: msk, spb")
    p.add_argument("--regions-dir", default="output_tg")
    p.add_argument("--region-min-ok", type=int, default=1, help="сколько регионов должны пройти")
    args = p.parse_args()

    if args.stage == "check":
        asyncio.run(stage_check(args))
    elif args.stage == "region":
        if not args.probe:
            raise SystemExit("для --stage region нужен --probe")
        asyncio.run(stage_region(args))
    else:
        stage_final(args)


if __name__ == "__main__":
    main()
