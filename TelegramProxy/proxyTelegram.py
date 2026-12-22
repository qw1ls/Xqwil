#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Xqwil Telegram MTProto proxy checker v1.0

Этапы:
  1. TCP: порт открыт, замер задержки
  2. MTProto-рукопожатие:
       FakeTLS (ee...): ClientHello подписан секретом, проверяется HMAC в ServerHello
       plain / dd:      обфусцированный init, соединение не должно закрываться
  3. Стабильность: рукопожатие повторяется через 1 сек и должно пройти снова
  4. Регион РФ (self-hosted раннеры): --stage region --probe msk|spb
  final: отбор, геолокация, запись списков
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import glob
import hashlib
import hmac
import html
import json
import os
import random
import re
import secrets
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
HS_TIMEOUT = 5.0

URL_RE = re.compile(r"(?:tg://proxy|https?://t\.me/proxy)\?[^\s\"'<>)\]]+", re.I)
PLAIN_RE = re.compile(
    r"(?<![\w.-])((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)"
    r":(\d{2,5}):((?:dd|ee)[0-9a-fA-F]{32,}|[0-9a-fA-F]{32})(?![0-9a-fA-F])",
    re.I,
)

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
    secret: str                      # нормализованный hex
    tcp_ms: Optional[float] = None
    handshake: bool = False
    stable: bool = False
    country_code: str = ""
    country: str = ""

    @property
    def key(self) -> str:
        raw = f"{self.server}:{self.port}:{self.secret}".encode()
        return hashlib.sha1(raw).hexdigest()[:16]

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


# ============================================================ парсинг

def b64decode_any(data: str) -> str:
    s = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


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
    if not server or not (1 <= port <= 65535):
        return None
    secret = normalize_secret(secret_raw)
    if not secret:
        return None
    return Proxy(server=server, port=port, secret=secret)


def parse_text(text: str) -> list[Proxy]:
    text = html.unescape(text)
    found: list[Proxy] = []
    for m in URL_RE.finditer(text):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(m.group(0)).query)
        if all(k in q for k in ("server", "port", "secret")):
            p = make_proxy(q["server"][0], q["port"][0], q["secret"][0])
            if p:
                found.append(p)
    for m in PLAIN_RE.finditer(text):
        p = make_proxy(m.group(1), m.group(2), m.group(3))
        if p:
            found.append(p)
    return found


def parse_body(text: str) -> list[Proxy]:
    found = parse_text(text)
    if not found and text.strip() and re.fullmatch(r"[A-Za-z0-9+/=_\-\s]+", text.strip()):
        with suppress(Exception):
            found = parse_text(b64decode_any(text))
    return found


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
                return u, await fetch_text(client, u)
        fetched = await asyncio.gather(*(get(u) for u in urls))

    stats: Counter = Counter()
    unique: dict[str, Proxy] = {}
    for url, text in fetched:
        found = parse_body(text)
        stats["found"] += len(found)
        stats["sources_ok"] += bool(found)
        for p in found:
            unique.setdefault(p.key, p)
    stats["unique"] = len(unique)
    log(f"Найдено: {stats['found']}, уникальных: {stats['unique']}")
    return list(unique.values()), stats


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


async def handshake_once(p: Proxy, timeout: float) -> bool:
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(p.server, p.port), timeout)

        if p.kind == "faketls":
            hello, client_random = build_faketls_hello(p.key_bytes, p.domain)
            writer.write(hello)
            await writer.drain()
            head = await asyncio.wait_for(reader.readexactly(5), timeout)
            if head[:3] != b"\x16\x03\x03":
                return False
            ln = int.from_bytes(head[3:5], "big")
            if not 38 <= ln <= 16384:
                return False
            body = await asyncio.wait_for(reader.readexactly(ln), timeout)
            if body[0] != 2:
                return False
            zeroed = head + body[:6] + b"\x00" * 32 + body[38:]
            expected = hmac.new(p.key_bytes, client_random + zeroed, hashlib.sha256).digest()
            return hmac.compare_digest(expected, body[6:38])

        writer.write(build_mtproto_init(p.key_bytes))
        await writer.drain()
        try:
            data = await asyncio.wait_for(reader.read(1), 2.5)
            return data != b""
        except asyncio.TimeoutError:
            return True
    except Exception:
        return False
    finally:
        if writer is not None:
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()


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
            p.handshake = await handshake_once(p, HS_TIMEOUT)

    await asyncio.gather(*(hs(p) for p in s1))
    s2 = [p for p in s1 if p.handshake]
    log(f"Шаг 2 (MTProto): прошли {len(s2)}")

    async def stable(p: Proxy):
        async with sem2:
            await asyncio.sleep(1)
            p.stable = await handshake_once(p, HS_TIMEOUT)

    await asyncio.gather(*(stable(p) for p in s2))
    s3 = [p for p in s2 if p.stable]
    log(f"Шаг 3 (стабильность): прошли {len(s3)}")

    geo = await geolocate([p.server for p in s3])
    for p in s3:
        p.country_code, p.country = geo.get(p.server, ("", ""))

    stats.update({"checked": len(proxies), "tcp_ok": len(s1),
                  "handshake_ok": len(s2), "stable_ok": len(s3)})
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
    proxies = [Proxy(**{k: v for k, v in d.items()
                        if k in Proxy.__dataclass_fields__}) for d in data["nodes"]]
    log(f"Шаг 4, регион '{args.probe}': прокси {len(proxies)}")

    sem = asyncio.Semaphore(HS_CONCURRENCY)
    results: dict[str, dict] = {}

    async def probe(p: Proxy):
        async with sem:
            ok = await handshake_once(p, HS_TIMEOUT)
            results[p.key] = {"ok": ok}

    await asyncio.gather(*(probe(p) for p in proxies))
    (out / f"region_{args.probe}.json").write_text(
        json.dumps({"probe": args.probe, "results": results}, ensure_ascii=False),
        encoding="utf-8")
    log(f"Регион '{args.probe}': ok={sum(r['ok'] for r in results.values())}")


def stage_final(args) -> None:
    out = Path(args.out)
    data = json.loads((out / "alive.json").read_text(encoding="utf-8"))
    proxies = [Proxy(**{k: v for k, v in d.items()
                        if k in Proxy.__dataclass_fields__}) for d in data["nodes"]]

    files = sorted(glob.glob(str(Path(args.regions_dir) / "region_*.json")))
    if files:
        probes = [json.loads(Path(f).read_text(encoding="utf-8")) for f in files]
        need = min(args.region_min_ok, len(probes))
        before = len(proxies)
        proxies = [p for p in proxies
                   if sum(1 for pr in probes if pr["results"].get(p.key, {}).get("ok")) >= need]
        log(f"Шаг 4 ({len(probes)} регион(а), нужно >= {need}): {before} -> {len(proxies)}")
    else:
        log("Региональные результаты не найдены, шаг 4 пропущен")

    proxies.sort(key=lambda p: p.tcp_ms or 1e9)

    links, named, items = [], [], []
    for p in proxies:
        name = (f"{flag(p.country_code)} {country_ru(p.country_code, p.country)} | "
                f"{round(p.tcp_ms or 0)} ms | Xqwil")
        links.append(p.link())
        named.append(f"{name}\n{p.link()}")
        items.append({"name": name, "link": p.link(), "kind": p.kind,
                      "country": country_ru(p.country_code, p.country),
                      "tcp_ms": round(p.tcp_ms or 0, 1)})

    (out / "all.txt").write_text("\n".join(links) + ("\n" if links else ""), encoding="utf-8")
    (out / "all_named.txt").write_text("\n\n".join(named) + ("\n" if named else ""), encoding="utf-8")
    (out / "proxies.json").write_text(json.dumps(items, ensure_ascii=False, indent=2),
                                      encoding="utf-8")

    report = {
        "updated": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "alive_stats": data.get("stats", {}),
        "total": len(proxies),
        "by_kind": dict(Counter(p.kind for p in proxies)),
        "by_country": dict(Counter(country_ru(p.country_code, p.country) for p in proxies)),
        "regions_used": len(files),
    }
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                     encoding="utf-8")
    log(f"Готово: {len(proxies)} прокси")


def main() -> None:
    p = argparse.ArgumentParser(description="Xqwil Telegram proxy checker")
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
