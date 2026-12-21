#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Xqwil VPN checker

Этапы:
  1. TCP-проверка: открыт ли порт сервера
  2. Xray-проверка: реальный xray-core, трафик идёт через конфиг
  3. Доступ к популярным заблокированным в РФ сервисам через каждый рабочий конфиг
  4. Проверка из 2 регионов РФ (self-hosted раннеры: --stage region --probe NAME)
  final: отбор по региональным результатам, переименование и запись подписок

Формат имени: "<флаг> <страна> | <пинг> ms | Xqwil"
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import glob
import hashlib
import json
import os
import random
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

TCP_CONCURRENCY = 300
TCP_TIMEOUT = 3.0
XRAY_TIMEOUT = 8.0
SERVICE_TIMEOUT = 8.0
PROXY_TEST_URL = "https://www.gstatic.com/generate_204"

# Шаг 3: популярные сервисы, которые в РФ заблокированы или ограничены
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


@dataclass
class Node:
    link: str
    protocol: str
    host: str
    port: int
    category: str
    outbound: dict
    key: str
    remark: str = ""
    tcp_ms: Optional[float] = None
    xray_ms: Optional[float] = None
    services_ok: int = 0
    services_total: int = 0
    country_code: str = ""
    country: str = ""


# ---------------------------------------------------------------- парсинг ссылок

def b64decode_any(data: str) -> str:
    s = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def build_stream(q: dict) -> dict:
    net = (q.get("type") or "tcp").lower()
    if net == "raw":
        net = "tcp"
    security = (q.get("security") or "none").lower()
    stream: dict = {"network": net}

    if net == "ws":
        headers = {"Host": q["host"]} if q.get("host") else {}
        stream["wsSettings"] = {"path": q.get("path") or "/", "headers": headers}
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": q.get("serviceName") or "",
            "multiMode": q.get("mode") == "multi",
        }
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {
            "path": q.get("path") or "/",
            "host": q.get("host") or "",
            "mode": q.get("mode") or "auto",
        }
    elif net in ("h2", "http"):
        stream["network"] = "h2"
        stream["httpSettings"] = {
            "path": q.get("path") or "/",
            "host": [q["host"]] if q.get("host") else [],
        }

    if security == "tls":
        tls = {
            "serverName": q.get("sni") or q.get("host") or "",
            "allowInsecure": q.get("allowInsecure") in ("1", "true"),
            "fingerprint": q.get("fp") or "chrome",
        }
        if q.get("alpn"):
            tls["alpn"] = [a for a in q["alpn"].split(",") if a]
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": q.get("sni") or "",
            "fingerprint": q.get("fp") or "chrome",
            "publicKey": q.get("pbk") or "",
            "shortId": q.get("sid") or "",
            "spiderX": q.get("spx") or "/",
        }
    else:
        stream["security"] = "none"
    return stream


def parse_vless(link: str):
    u = urllib.parse.urlsplit(link)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    user = {"id": urllib.parse.unquote(u.username or ""),
            "encryption": q.get("encryption") or "none"}
    if q.get("flow"):
        user["flow"] = q["flow"]
    outbound = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]},
        "streamSettings": build_stream(q),
    }
    return outbound, u.hostname, u.port, urllib.parse.unquote(u.fragment)


def parse_vmess(link: str):
    data = json.loads(b64decode_any(link[len("vmess://"):]))
    q = {
        "type": data.get("net") or "tcp",
        "host": data.get("host") or "",
        "path": data.get("path") or "/",
        "security": "tls" if data.get("tls") == "tls" else "none",
        "sni": data.get("sni") or "",
        "fp": data.get("fp") or "",
        "alpn": data.get("alpn") or "",
        "serviceName": data.get("path") or "",
    }
    user = {"id": data["id"], "alterId": int(data.get("aid") or 0),
            "security": data.get("scy") or "auto"}
    host, port = data["add"], int(data["port"])
    outbound = {
        "protocol": "vmess",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": build_stream(q),
    }
    return outbound, host, port, data.get("ps") or ""


def parse_trojan(link: str):
    u = urllib.parse.urlsplit(link)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    q.setdefault("security", "tls")
    server = {"address": u.hostname, "port": u.port,
              "password": urllib.parse.unquote(u.username or "")}
    outbound = {"protocol": "trojan", "settings": {"servers": [server]},
                "streamSettings": build_stream(q)}
    return outbound, u.hostname, u.port, urllib.parse.unquote(u.fragment)


def parse_ss(link: str):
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
    host = host.strip("[]")
    server = {"address": host, "port": int(port_s), "method": method,
              "password": urllib.parse.unquote(password)}
    outbound = {"protocol": "shadowsocks", "settings": {"servers": [server]}}
    return outbound, host, int(port_s), urllib.parse.unquote(frag)


PARSERS = {"vless": parse_vless, "vmess": parse_vmess,
           "trojan": parse_trojan, "ss": parse_ss}


def parse_link(link: str):
    link = link.strip()
    if "://" not in link:
        return None
    proto = link.split("://", 1)[0].lower()
    parser = PARSERS.get(proto)
    if parser is None:
        return None
    try:
        outbound, host, port, remark = parser(link)
    except Exception:
        return None
    if not host or not port:
        return None
    return proto, host, int(port), outbound, remark


def extract_links(text: str) -> list[str]:
    text = text.strip()
    if not re.search(r"(vless|vmess|trojan|ss)://", text[:2000]):
        with suppress(Exception):
            text = b64decode_any(text)
    return [line.strip() for line in text.splitlines()
            if re.match(r"^(vless|vmess|trojan|ss)://\S+", line.strip())]


def parse_sources(text: str) -> tuple[list[str], list[str]]:
    black, white, seen = [], [], set()
    mode = "black"
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            if "white" in line.lower() or "бел" in line.lower():
                mode = "white"
            continue
        if not line.lower().startswith(("http://", "https://")) or line in seen:
            continue
        seen.add(line)
        (white if mode == "white" else black).append(line)
    return black, white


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
            log(f"  ! {url[:80]} попытка {attempt + 1}: {type(e).__name__}")
            await asyncio.sleep(2 * (attempt + 1))
    return ""


# ---------------------------------------------------------------- шаг 1: TCP

async def tcp_check(host: str, port: int) -> Optional[float]:
    t0 = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), TCP_TIMEOUT)
    except Exception:
        return None
    writer.close()
    with suppress(Exception):
        await writer.wait_closed()
    return (time.perf_counter() - t0) * 1000


# ---------------------------------------------------------------- шаги 2-3: xray

async def wait_port(port: int, timeout: float = 6.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            _, w = await asyncio.open_connection("127.0.0.1", port)
            w.close()
            with suppress(Exception):
                await w.wait_closed()
            return True
        except OSError:
            await asyncio.sleep(0.15)
    return False


async def http_latency(proxy: Optional[str], url: str, timeout: float) -> Optional[float]:
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(proxy=proxy, timeout=timeout,
                                     headers={"User-Agent": UA}) as c:
            r = await c.get(url)
            if r.status_code < 500:  # любой ответ сервера = канал работает
                return (time.perf_counter() - t0) * 1000
    except Exception:
        pass
    return None


async def check_through_xray(node: Node, port: int, xray_bin: str, workdir: Path):
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{**node.outbound, "tag": "proxy"},
                      {"protocol": "freedom", "tag": "direct"}],
    }
    cfg_path = workdir / f"cfg_{port}.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = await asyncio.create_subprocess_exec(
        xray_bin, "run", "-c", str(cfg_path),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    try:
        if not await wait_port(port):
            return None, 0, 0
        proxy = f"socks5://127.0.0.1:{port}"
        # Шаг 2: xray-проверка
        xray_ms = await http_latency(proxy, PROXY_TEST_URL, XRAY_TIMEOUT)
        if xray_ms is None:
            return None, 0, 0
        # Шаг 3: заблокированные сервисы через этот же конфиг
        results = await asyncio.gather(
            *(http_latency(proxy, u, SERVICE_TIMEOUT) for u in BLOCKED_SERVICES))
        return xray_ms, sum(r is not None for r in results), len(results)
    finally:
        with suppress(ProcessLookupError):
            if proc.returncode is None:
                proc.kill()
        with suppress(Exception):
            await proc.wait()
        cfg_path.unlink(missing_ok=True)


async def run_xray_stage(nodes: list[Node], args, workdir: Path) -> None:
    queue: asyncio.Queue[int] = asyncio.Queue()
    for i in range(args.workers):
        queue.put_nowait(args.base_port + i)

    async def worker(n: Node):
        port = await queue.get()
        try:
            n.xray_ms, n.services_ok, n.services_total = await check_through_xray(
                n, port, args.xray_bin, workdir)
        except Exception as e:
            log(f"  xray ошибка {n.host}: {type(e).__name__}")
        finally:
            queue.put_nowait(port)

    await asyncio.gather(*(worker(n) for n in nodes))


def services_passed(n: Node, min_ratio: float) -> bool:
    return bool(n.services_total) and n.services_ok / n.services_total >= min_ratio


# ---------------------------------------------------------------- геолокация

async def geolocate(hosts: list[str]) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    hosts = sorted(set(hosts))
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": UA}) as c:
        for i in range(0, len(hosts), 100):
            chunk = hosts[i:i + 100]
            payload = [{"query": h, "fields": "status,country,countryCode,query"} for h in chunk]
            try:
                r = await c.post("http://ip-api.com/batch", json=payload)
                for item in r.json():
                    if item.get("status") == "success":
                        result[item["query"]] = (item.get("countryCode", ""),
                                                 item.get("country", ""))
            except Exception as e:
                log(f"geo ошибка: {type(e).__name__}")
            await asyncio.sleep(4)  # лимит batch-запросов ip-api
    return result


def flag(cc: str) -> str:
    cc = (cc or "").upper()
    if len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc)
    return "🌐"


def country_ru(cc: str, en: str) -> str:
    return RU_NAMES.get(cc, en or "Неизвестно")


# ---------------------------------------------------------------- переименование

def rename_link(n: Node, name: str) -> str:
    if n.protocol == "vmess":
        data = json.loads(b64decode_any(n.link[len("vmess://"):]))
        data["ps"] = name
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        return "vmess://" + base64.b64encode(raw).decode()
    base = n.link.split("#", 1)[0]
    return f"{base}#{urllib.parse.quote(name)}"


# ---------------------------------------------------------------- этапы пайплайна

async def stage_check(args) -> None:
    out = Path(args.out)
    workdir = out / ".tmp"
    workdir.mkdir(parents=True, exist_ok=True)

    sources_text = await load_sources(args.sources)
    black_urls, white_urls = parse_sources(sources_text)
    log(f"Источники: black={len(black_urls)}, white={len(white_urls)}")

    sem = asyncio.Semaphore(10)
    async with httpx.AsyncClient(headers={"User-Agent": UA}, timeout=30,
                                 follow_redirects=True) as client:
        async def get(url: str, cat: str):
            async with sem:
                return cat, await fetch_subscription(client, url)

        fetched = await asyncio.gather(
            *[get(u, "black") for u in black_urls],
            *[get(u, "white") for u in white_urls],
        )

    nodes: dict[str, Node] = {}
    total_links = 0
    for cat, text in fetched:
        for link in extract_links(text):
            total_links += 1
            parsed = parse_link(link)
            if not parsed:
                continue
            proto, host, port, outbound, remark = parsed
            key = hashlib.sha1(json.dumps(outbound, sort_keys=True).encode()).hexdigest()[:16]
            if key in nodes:
                if cat == "white":
                    nodes[key].category = "white"
                continue
            nodes[key] = Node(
                link=link if proto == "vmess" else link.split("#", 1)[0],
                protocol=proto, host=host, port=port, category=cat,
                outbound=outbound, key=key, remark=remark)
    log(f"Ссылок: {total_links}, уникальных конфигов: {len(nodes)}")

    white = [n for n in nodes.values() if n.category == "white"]
    black = [n for n in nodes.values() if n.category == "black"]
    random.shuffle(white)
    random.shuffle(black)
    all_nodes = (white + black)[:args.max_nodes] if args.max_nodes else white + black
    log(f"Проверяем: {len(all_nodes)}")

    # Шаг 1: TCP
    sem = asyncio.Semaphore(TCP_CONCURRENCY)

    async def tcp(n: Node):
        async with sem:
            n.tcp_ms = await tcp_check(n.host, n.port)

    await asyncio.gather(*(tcp(n) for n in all_nodes))
    stage1 = [n for n in all_nodes if n.tcp_ms is not None]
    log(f"Шаг 1 (TCP): прошли {len(stage1)} из {len(all_nodes)}")

    # Шаг 2 (xray) и шаг 3 (блок-сервисы)
    await run_xray_stage(stage1, args, workdir)
    stage2 = [n for n in stage1 if n.xray_ms is not None]
    log(f"Шаг 2 (Xray): прошли {len(stage2)}")
    stage3 = [n for n in stage2 if services_passed(n, args.services_min_ratio)]
    log(f"Шаг 3 (сервисы >= {args.services_min_ratio:.0%}): прошли {len(stage3)}")

    geo = await geolocate([n.host for n in stage3])
    for n in stage3:
        n.country_code, n.country = geo.get(n.host, ("", ""))

    data = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "stats": {"total_links": total_links, "unique": len(nodes),
                  "checked": len(all_nodes), "tcp_ok": len(stage1),
                  "xray_ok": len(stage2), "services_ok": len(stage3)},
        "nodes": [asdict(n) for n in stage3],
    }
    (out / "alive.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    shutil.rmtree(workdir, ignore_errors=True)
    log("alive.json сохранён")


async def stage_region(args) -> None:
    out = Path(args.out)
    data = json.loads((out / "alive.json").read_text(encoding="utf-8"))
    nodes = [Node(**d) for d in data["nodes"]]
    workdir = out / ".tmp"
    workdir.mkdir(parents=True, exist_ok=True)
    log(f"Шаг 4, регион '{args.probe}': проверяем {len(nodes)} конфигов")

    await run_xray_stage(nodes, args, workdir)

    results = {}
    for n in nodes:
        ok = n.xray_ms is not None and services_passed(n, args.services_min_ratio)
        results[n.key] = {"ok": bool(ok),
                          "xray_ms": round(n.xray_ms, 1) if n.xray_ms else None,
                          "services_ok": n.services_ok,
                          "services_total": n.services_total}
    payload = {"probe": args.probe, "results": results}
    (out / f"region_{args.probe}.json").write_text(json.dumps(payload, ensure_ascii=False),
                                                   encoding="utf-8")
    shutil.rmtree(workdir, ignore_errors=True)
    log(f"Регион '{args.probe}': ok={sum(r['ok'] for r in results.values())}")


def write_outputs(nodes: list[Node], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    nodes = sorted(nodes, key=lambda n: n.xray_ms or 1e9)
    buckets: dict[str, list[str]] = {"all": [], "white": [], "black": []}
    for n in nodes:
        label = (f"{flag(n.country_code)} {country_ru(n.country_code, n.country)} | "
                 f"{round(n.xray_ms or 0)} ms | Xqwil")
        link = rename_link(n, label)
        buckets["all"].append(link)
        buckets[n.category].append(link)

    for bucket, lines in buckets.items():
        text = "\n".join(lines) + ("\n" if lines else "")
        (out / f"{bucket}.txt").write_text(text, encoding="utf-8")
        (out / f"{bucket}_base64.txt").write_text(
            base64.b64encode(text.encode("utf-8")).decode(), encoding="utf-8")

    report = {
        "updated": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "total": len(nodes),
        "white": len(buckets["white"]),
        "black": len(buckets["black"]),
        "by_country": dict(Counter(country_ru(n.country_code, n.country) for n in nodes)),
    }
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                     encoding="utf-8")


def stage_final(args) -> None:
    out = Path(args.out)
    data = json.loads((out / "alive.json").read_text(encoding="utf-8"))
    nodes = [Node(**d) for d in data["nodes"]]

    region_files = sorted(glob.glob(str(Path(args.regions_dir) / "region_*.json")))
    if region_files:
        probes = [json.loads(Path(f).read_text(encoding="utf-8")) for f in region_files]
        need = min(args.region_min_ok, len(probes))

        def passed(key: str) -> bool:
            return sum(1 for p in probes if p["results"].get(key, {}).get("ok")) >= need

        before = len(nodes)
        nodes = [n for n in nodes if passed(n.key)]
        log(f"Шаг 4 ({len(probes)} регион(а), нужно >= {need}): {before} -> {len(nodes)}")
    else:
        log("Региональные результаты не найдены, шаг 4 пропущен")

    write_outputs(nodes, out)
    log(f"Готово: всего {len(nodes)} конфигов")


def main() -> None:
    p = argparse.ArgumentParser(description="Xqwil VPN checker")
    p.add_argument("--stage", choices=["check", "region", "final"], default="check")
    p.add_argument("--out", default="output")
    p.add_argument("--sources", default=os.environ.get("SOURCES_URL", DEFAULT_SOURCES_URL))
    p.add_argument("--xray-bin", default=os.environ.get("XRAY_BIN", "xray"))
    p.add_argument("--workers", type=int, default=int(os.environ.get("XRAY_WORKERS", 20)))
    p.add_argument("--base-port", type=int, default=20000)
    p.add_argument("--max-nodes", type=int, default=int(os.environ.get("MAX_NODES", 1500)))
    p.add_argument("--services-min-ratio", type=float, default=0.5)
    p.add_argument("--probe", default="", help="имя региона: msk, spb ...")
    p.add_argument("--regions-dir", default="output")
    p.add_argument("--region-min-ok", type=int, default=1,
                   help="сколько регионов должны пройти (из 2)")
    args = p.parse_args()

    if args.stage in ("check", "region"):
        if not (shutil.which(args.xray_bin) or os.path.exists(args.xray_bin)):
            sys.exit(f"xray не найден: {args.xray_bin}")
    if args.stage == "check":
        asyncio.run(stage_check(args))
    elif args.stage == "region":
        if not args.probe:
            sys.exit("для --stage region нужен --probe")
        asyncio.run(stage_region(args))
    else:
        stage_final(args)


if __name__ == "__main__":
    main()
