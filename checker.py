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

SOURCES_FILE = os.getenv("SOURCES_FILE", "sources.txt").strip()
SOURCES_LIST_URL = os.getenv(
    "SOURCES_LIST_URL",
    "https://raw.githubusercontent.com/qw1ls/vlessqwils/refs/heads/main/sources.txt",
)
WHITELIST_URL = os.getenv("WHITELIST_URL", "").strip()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPOSITORY = os.getenv("GITHUB_REPOSITORY", "").strip()
BRANCH = os.getenv("BRANCH", "main").strip()

SUB_TITLE = os.getenv("SUB_TITLE", "Pockompozop JSON t.me/qw1lsVPN").strip()
SUB_DESC = os.getenv(
    "SUB_DESC",
    "t.me/qw1lsVPN | время обновления | JSON конфигурации нужны для скрытия сервера от РКН макс не работает! | SNI - рабочие РФ сайты",
).strip()

WORKING_OUTPUT = os.getenv("OUTPUT_FILE", "working_configs.txt").strip()
SAFE_OUTPUT = os.getenv("SAFE_OUTPUT_FILE", "safe_configs.txt").strip()
HAPP_JSON_FILE = os.getenv("HAPP_JSON_FILE", "happ_servers.json").strip()
SAFE_JSON_FILE = os.getenv("SAFE_JSON_FILE", "safe_servers.json").strip()

WL_WORKING_OUTPUT = os.getenv("WL_OUTPUT_FILE", "working_wl_configs.txt").strip()
WL_SAFE_OUTPUT = os.getenv("WL_SAFE_OUTPUT_FILE", "safe_wl_configs.txt").strip()
HAPP_WL_JSON_FILE = os.getenv("HAPP_WL_JSON_FILE", "happ_wl_servers.json").strip()
SAFE_WL_JSON_FILE = os.getenv("SAFE_WL_JSON_FILE", "safe_wl_servers.json").strip()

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
RU_3REG_POLL_TIMEOUT = float(os.getenv("RU_3REG_POLL_TIMEOUT", "10.0"))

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
FIFTH_CHECK_WORKERS = int(os.getenv("FIFTH_CHECK_WORKERS", "3"))
FETCH_WORKERS = int(os.getenv("FETCH_WORKERS", "14"))
XRAY_STARTUP_TIMEOUT = 2.5

MAX_CANDIDATES = int(os.getenv("MAX_CANDIDATES", "0"))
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

FIFTH_STEP_CHECKS = [
    ("Cloudflare Trace", "https://cloudflare.com/cdn-cgi/trace", 200, "uag="),
    ("Google Generate204", "https://connectivitycheck.gstatic.com/generate_204", 204, None),
    ("GitHub", "https://github.com", 200, "github"),
]

DEFAULT_WHITELIST_DOMAINS: list[str] = [
    "gosuslugi.ru", "esia.gosuslugi.ru", "nalog.gov.ru", "nalog.ru", "mos.ru",
    "sberbank.ru", "online.sberbank.ru", "tbank.ru", "alfabank.ru", "vtb.ru",
    "raiffeisen.ru", "gazprombank.ru", "psbank.ru", "sovcombank.ru", "open.ru",
    "pochtabank.ru", "mkb.ru", "unicreditbank.ru", "otkritie.ru", "bcs.ru",
    "yandex.ru", "ya.ru", "mail.ru", "vk.com", "vk.ru", "ok.ru", "dzen.ru",
    "rutube.ru", "kinopoisk.ru", "music.yandex.ru", "disk.yandex.ru", "cloud.mail.ru",
    "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru", "lamoda.ru", "dns-shop.ru",
    "citilink.ru", "mvideo.ru", "eldorado.ru", "megamarket.ru", "kufar.by",
    "hh.ru", "superjob.ru", "rabota.ru", "cian.ru", "domclick.ru",
    "rzd.ru", "aeroflot.ru", "s7.ru", "pobeda.aero", "tutu.ru", "aviasales.ru",
    "pochta.ru", "cdek.ru", "boxberry.ru", "dellin.ru", "pecom.ru",
    "max.ru", "vkvideo.ru", "2gis.ru", "gismeteo.ru", "rp5.ru",
    "rbc.ru", "ria.ru", "tass.ru", "kommersant.ru", "vedomosti.ru",
    "lenta.ru", "gazeta.ru", "iz.ru", "fontanka.ru", "e1.ru",
    "habr.com", "vc.ru", "dtf.ru", "pikabu.ru", "ixbt.com", "3dnews.ru",
    "overclockers.ru", "cnews.ru", "banki.ru", "sravni.ru", "moex.com",
    "cbr.ru", "kremlin.ru", "government.ru", "duma.gov.ru", "mvd.ru",
    "edu.gov.ru", "minzdrav.gov.ru", "rospotrebnadzor.ru", "fssp.gov.ru", "gibdd.ru",
    "kion.ru", "wink.ru", "ivi.ru", "premier.one", "start.ru",
    "litres.ru", "mybook.ru", "chip-dip.ru", "vseinstrumenti.ru", "petrovich.ru",
    "leroymerlin.ru", "lemanapro.ru", "hoff.ru", "kari.com", "sportmaster.ru",
    "apteka.ru", "eapteka.ru", "zdravcity.ru", "rigla.ru", "invitro.ru",
    "gemotest.ru", "helix.ru", "nspd.gov.ru", "rosreestr.gov.ru", "egrn.ru",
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
            "lkfl2.nalog.ru": "213.24.64.175",
            "lknpd.nalog.ru": "213.24.64.181",
            "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            "common.dot.dns.yandex.net": ["77.88.8.8", "77.88.8.1"],
        },
        "servers": [
            "https://one.one.one.one/dns-query",
            "https://dns.google/dns-query",
            {
                "address": "https://common.dot.dns.yandex.net/dns-query",
                "domains": [
                    "geosite:category-ru",
                    "regexp:\\.ru$",
                    "regexp:\\.su$",
                    "regexp:\\.xn--p1ai$",
                    "regexp:\\.xn--p1acf$",
                    "regexp:\\.xn--p1ag$",
                    "geosite:private",
                ],
            },
        ],
        "disableCache": False,
        "queryStrategy": "UseIPv4",
        "disableFallback": False,
    },
    "log": {"loglevel": "none"},
    "stats": {},
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "handshake": 4,
                "uplinkOnly": 2,
                "downlinkOnly": 2,
            }
        },
        "system": {
            "statsOutboundUplink": True,
            "statsOutboundDownlink": True,
        },
    },
    "routing": {
        "rules": [
            {
                "port": "53",
                "type": "field",
                "network": "udp",
                "outboundTag": "dns-out",
            },
            {
                "type": "field",
                "domain": ["domain:one.one", "domain:dns.google"],
                "outboundTag": "proxy",
            },
            {
                "ip": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"],
                "type": "field",
                "outboundTag": "proxy",
            },
            {
                "type": "field",
                "domain": ["domain:yandex.net"],
                "outboundTag": "direct",
            },
            {
                "ip": ["77.88.8.8", "77.88.8.1"],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": ["domain:oneme.ru", "domain:max.ru"],
                "outboundTag": "block",
            },
            {
                "type": "field",
                "domain": [
                    "domain:t-bank-app.ru",
                    "domain:tbank.ru",
                    "domain:tinkoff.ru",
                    "domain:sberbank.ru",
                    "domain:vtb.ru",
                    "domain:otpbank.ru",
                    "domain:alfabank.ru",
                ],
                "outboundTag": "direct",
            },
            {
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10",
                    "ff00::/8",
                    "87.240.128.0/18",
                    "93.186.224.0/20",
                    "95.163.32.0/19",
                    "185.32.248.0/22",
                ],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": [
                    "domain:local",
                    "domain:localhost",
                    "domain:vk.ru",
                    "domain:vkuser.net",
                    "domain:vk-analytics.ru",
                    "domain:vk.com",
                    "domain:userapi.com",
                    "domain:vkuserphoto.ru",
                    "domain:okcdn.ru",
                    "domain:avito.ru",
                    "domain:uxfeedback.ru",
                    "domain:vtb.ru",
                    "domain:gosuslugi.ru",
                    "domain:gov.ru",
                    "domain:nlhfd1.icloud-content.com",
                    "domain:hc-avto.ru",
                    "domain:drive2.ru",
                    "domain:ozonru.me",
                    "domain:voskhod.ru",
                    "domain:avito.st",
                    "domain:yandexadexchange.net",
                    "domain:api.oneme.ru",
                    "domain:sdk-api.apptracer.ru",
                    "domain:tracker-api.vk-analytics.ru",
                    "domain:i.oneme.ru",
                    "domain:ipv4-internet.yandex.net",
                    "domain:iitrust.ru",
                    "domain:2gis.com",
                    "domain:img.hhcdn.ru",
                    "domain:ozon.ru",
                    "domain:ozonusercontent.com",
                    "domain:ozone.ru",
                    "domain:dns-shop.ru",
                    "domain:kinopoisk.ru",
                    "domain:yandex.com",
                    "domain:yandex.ru",
                    "domain:yandex.net",
                    "domain:yandex.st",
                    "domain:vk.me",
                    "domain:mail.ru",
                    "domain:paywb.com",
                    "domain:wb.ru",
                    "domain:wbbasket.ru",
                    "domain:wildberries.ru",
                    "domain:geobasket.ru",
                    "domain:icmp0.ru",
                    "domain:rtbcdn.ru",
                    "domain:rutube.ru",
                    "domain:yastatic.net",
                    "domain:skcrtxr.com",
                    "domain:weborama.fr",
                    "domain:weborama-tech.ru",
                    "domain:hh.ru",
                    "domain:yadro.ru",
                    "domain:vkuseraudio.ru",
                    "domain:2gis.ru",
                    "domain:vkusvill.ru",
                    "domain:5ka.ru",
                    "domain:emex.ru",
                    "domain:megamarket.tech",
                    "domain:lemanapro.ru",
                    "domain:lamoda.ru",
                    "domain:lmcdn.ru",
                    "domain:megamarket.ru",
                    "domain:5ka-cdn.x5static.net",
                    "domain:x5media.ru",
                    "domain:x5.ru",
                    "domain:magnit.ru",
                    "domain:chizhik.club",
                    "domain:vkuseraudio.net",
                    "domain:static-storage.net",
                    "domain:naydex.net",
                    "domain:samokat.ru",
                    "domain:servicepipe.ru",
                    "domain:tochka.com",
                    "domain:gismeteo.ru",
                    "domain:gismeteo.st",
                    "domain:auto.ru",
                    "domain:bmwclub.ru",
                    "domain:cdn-tinkoff.ru",
                    "domain:alfabank.ru",
                    "domain:nspk.ru",
                    "domain:tinkoffinsurance.ru",
                    "domain:detmir.ru",
                    "domain:elpts.ru",
                    "domain:ok.ru",
                    "domain:kdl.ru",
                    "domain:ostrovok.ru",
                    "domain:fastrovok.net",
                    "domain:edna.ru",
                    "domain:aeroflot.ru",
                    "domain:online-express.ru",
                    "domain:r-express.ru",
                    "domain:rzd.ru",
                    "domain:flypobeda.ru",
                    "domain:pushkinmuseum.art",
                    "domain:mxat.ru",
                    "domain:drom.ru",
                    "domain:flavii.ru",
                    "domain:tevas.team",
                    "domain:lecar.ru",
                    "domain:vseinstrumenti.ru",
                    "domain:servicepipe.tech",
                    "domain:krraero.ru",
                    "domain:rostics.ru",
                    "domain:citydrive.ru",
                    "domain:kuper.ru",
                    "domain:farpost.ru",
                    "domain:amediateka.ru",
                    "domain:tutu.ru",
                    "domain:opti-24.ru",
                    "domain:dom.ru",
                    "domain:cdek.ru",
                    "domain:tinkoff.ru",
                    "domain:t-static.ru",
                    "domain:tencent.mm",
                    "domain:dixy.ru",
                    "domain:yandex-net.ru",
                    "domain:xn--80ajghhoc2aj1c8b.xn--p1ai",
                    "domain:serving-sys.ru",
                    "domain:dzen.ru",
                    "domain:imgsmail.ru",
                    "domain:nalog.ru",
                    "domain:sputnik.ru",
                    "domain:mosenergosbyt.ru",
                    "domain:spb.ru",
                    "domain:mos.ru",
                    "domain:mcs-school.ru",
                    "domain:mts.ru",
                    "domain:ivi.ru",
                    "domain:av.ru",
                    "domain:pochta.ru",
                    "domain:leknsk.ru",
                    "domain:avtodor-tr.ru",
                    "domain:avto.ru",
                    "domain:trudvsem.ru",
                    "domain:rambler.ru",
                    "domain:sbrf.ru",
                    "domain:efin.ru",
                    "domain:wheely.mobi",
                    "domain:wheely.app",
                    "domain:rdgw.fiverok.ru",
                    "domain:oneme.ru",
                    "domain:trace-flow.ru",
                    "domain:adriver.ru",
                    "domain:rustore.ru",
                    "domain:dbankcloud.ru",
                    "domain:ya.ru",
                    "domain:max.ru",
                    "domain:bk6bba-resources.ru",
                    "domain:glopro.ru",
                    "domain:rn-card.ru",
                    "domain:licard.com",
                    "domain:mvideo.ru",
                    "domain:photo.auto.ru",
                    "domain:genotek.ru",
                    "domain:click.ru",
                    "domain:gu-st.ru",
                    "domain:sberazs.ru",
                    "domain:webim.ru",
                    "domain:trbcdn.net",
                    "domain:otpbank.ru",
                ],
                "outboundTag": "direct",
            },
            {
                "ip": ["185.73.194.0/24", "185.73.195.0/24"],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "protocol": ["bittorrent"],
                "outboundTag": "direct",
            },
            {
                "port": "22",
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": [
                    "avito.st",
                    "geosite:category-ru",
                    "regexp:.*\\.ru$",
                    "regexp:.*\\.xn--p1ai$",
                    "regexp:.*\\.xn--p1acf$",
                    "regexp:.*\\.xn--p1ag$",
                ],
                "outboundTag": "direct",
            },
            {
                "ip": ["geoip:private"],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": ["geosite:private"],
                "outboundTag": "direct",
            },
            {
                "ip": ["geoip:ru"],
                "type": "field",
                "outboundTag": "direct",
            },
        ],
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
    },
    "inbounds": [
        {
            "tag": "socks",
            "port": 10808,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": True, "auth": "noauth"},
            "sniffing": {
                "enabled": True,
                "routeOnly": False,
                "destOverride": ["http", "tls", "quic"],
            },
        },
        {
            "tag": "http",
            "port": 10809,
            "listen": "127.0.0.1",
            "protocol": "http",
            "settings": {"allowTransparent": False},
            "sniffing": {
                "enabled": True,
                "routeOnly": False,
                "destOverride": ["http", "tls", "quic"],
            },
        },
    ],
    "outbounds": [
        {
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"domainStrategy": "UseIPv4"},
        },
        {
            "tag": "block",
            "protocol": "blackhole",
        },
        {
            "tag": "dns-out",
            "protocol": "dns",
        },
    ],
}

XRAY_MOBILE_WHITELIST_TEMPLATE: dict = {
    "dns": {
        "tag": "dns_inbound",
        "hosts": {
            "domain:googleapis.cn": "googleapis.com",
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
            {
                "address": "1.1.1.1",
                "domains": [],
                "port": 53,
            },
            {
                "address": "8.8.8.8",
                "domains": [],
                "port": 53,
            },
        ],
    },
    "inbounds": [
        {
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": {
                "accounts": [
                    {
                        "pass": "7k7LC4mor5H9",
                        "user": "happ-socks",
                    }
                ],
                "auth": "password",
                "udp": True,
                "userLevel": 8,
            },
            "sniffing": {
                "destOverride": ["http", "tls", "quic"],
                "enabled": True,
            },
            "tag": "socks",
        },
        {
            "listen": "127.0.0.1",
            "port": 10809,
            "protocol": "http",
            "settings": {
                "allowTransparent": False,
                "userLevel": 8,
            },
            "sniffing": {
                "destOverride": ["http", "tls", "quic"],
                "enabled": True,
            },
            "tag": "http",
        },
        {
            "listen": "127.0.0.1",
            "port": 11111,
            "protocol": "dokodemo-door",
            "settings": {
                "address": "127.0.0.1",
            },
            "tag": "metrics_in",
        },
    ],
    "log": {
        "loglevel": "warning",
    },
    "metrics": {
        "tag": "metrics_out",
    },
    "outbounds": [
        {
            "tag": "direct",
            "protocol": "freedom",
            "settings": {
                "domainStrategy": "UseIPv4",
            },
        },
        {
            "tag": "block",
            "protocol": "blackhole",
            "settings": {
                "response": {
                    "type": "http",
                },
            },
        },
        {
            "tag": "dns-out",
            "protocol": "dns",
        },
        {
            "tag": "metrics_out",
            "protocol": "freedom",
        },
    ],
    "policy": {
        "levels": {
            "0": {
                "statsUserDownlink": True,
                "statsUserUplink": True,
            },
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
            },
        },
        "system": {
            "statsInboundDownlink": True,
            "statsInboundUplink": True,
            "statsOutboundDownlink": True,
            "statsOutboundUplink": True,
        },
    },
    "remarks": "",
    "routing": {
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {
                "inboundTag": ["metrics_in"],
                "outboundTag": "metrics_out",
            },
            {
                "inboundTag": ["socks"],
                "outboundTag": "proxy",
                "port": "53",
            },
            {
                "network": "udp",
                "outboundTag": "dns-out",
                "port": "53",
            },
            {
                "ip": ["77.88.8.8", "77.88.8.1", "8.8.8.8"],
                "outboundTag": "direct",
                "port": "53",
            },
            {
                "ip": ["geoip:private", "geoip:ru"],
                "outboundTag": "direct",
            },
            {
                "domain": [
                    "geosite:private",
                    "geosite:category-ru",
                    "regexp:.*\\.ru$",
                ],
                "outboundTag": "direct",
            },
        ],
    },
    "stats": {},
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


def _valid_port(port: int) -> bool:
    return isinstance(port, int) and 1 <= port <= 65535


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
    if re.search(r"[\s/\\:?#@!$&*()+=\[\]{}|<>\"']", d):
        return False
    return True


def is_ipv4_literal(value: str) -> bool:
    try:
        socket.inet_aton(value.strip().strip("[]"))
        return True
    except OSError:
        return False


def is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        ip_clean = ip_str.strip().strip("[]")
        socket.inet_aton(ip_clean)
        parts = [int(x) for x in ip_clean.split(".")]
        if parts[0] in (0, 10, 127):
            return True
        if parts[0] == 169 and parts[1] == 254:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 100 and 64 <= parts[1] <= 127:
            return True
        if parts[0] >= 224:
            return True
        return False
    except Exception:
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


def is_vless_reality(line: str) -> bool:
    cleaned = clean_config_line(line)
    if not cleaned.lower().startswith("vless://"):
        return False
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(cleaned).query)
        sec = (q.get("security", [""])[0] or "").strip().lower()
        return sec == "reality"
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
        new_query = urllib.parse.urlencode(q, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))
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
                alpn = tls_sock.selected_alpn_protocol()
                if alpn not in ("h2", "http/1.1"):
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

    selected = [dom for dom, _ in working[:REALITY_SNI_TOP_N]]
    if not selected:
        selected = RU_SNI_CANDIDATES[:REALITY_SNI_TOP_N]
        log(f"Не удалось подтвердить TLS 1.3 ни у одного кандидата, берём запасной пул: {', '.join(selected)}")
    else:
        log(f"Отобраны лучшие RU-сайты для SNI ({len(selected)} шт.): {', '.join(selected)}")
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


def get_country_by_ip_or_host(ip_or_host: str) -> tuple[str, str]:
    key = (ip_or_host or "").strip()
    if not key:
        return ("Unknown", EU_FLAG)
    with country_lock:
        if key in country_cache:
            return country_cache[key]

    ip = resolve_host(key)
    if not ip:
        res = ("Unknown", EU_FLAG)
        with country_lock:
            country_cache[key] = res
        return res

    code = "XX"
    name = "Unknown"
    try:
        r = _session.get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode", timeout=2.5)
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                code = str(data.get("countryCode") or "XX").upper()
                name = str(data.get("country") or code)
    except Exception:
        pass

    if code == "XX":
        try:
            r = _session.get(f"https://ipwho.is/{ip}", timeout=2.5)
            if r.status_code == 200:
                data = r.json()
                if data.get("success"):
                    code = str(data.get("country_code") or "XX").upper()
                    name = str(data.get("country") or code)
        except Exception:
            pass

    flag = EU_FLAG if code in ("XX", "EU") else "".join(
        chr(127397 + ord(ch)) for ch in code if "A" <= ch <= "Z"
    ) or EU_FLAG
    res = (name, flag)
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

    stream: dict[str, Any] = {
        "network": net,
        "security": sec,
    }
    if sec == "tls":
        tls_cfg: dict[str, Any] = {
            "serverName": sni or host_hdr or fallback_sni,
            "fingerprint": fp or "chrome",
            "allowInsecure": False,
        }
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
        stream["wsSettings"] = {
            "path": path or "/",
            "headers": {"Host": host_hdr or sni or fallback_sni},
        }
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": service_name or path.lstrip("/"),
            "multiMode": False,
        }
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": path or "/",
            "host": host_hdr or sni or fallback_sni,
        }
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


def parse_vless_to_outbound(line: str, tag: str) -> Optional[dict]:
    p = urllib.parse.urlparse(line)
    host = (p.hostname or "").strip().strip("[]")
    port = int(p.port or 443)
    uid = urllib.parse.unquote(p.username or "").strip()
    if not host or not _valid_port(port) or not uid:
        return None
    query = urllib.parse.parse_qs(p.query)
    enc = (query.get("encryption", ["none"])[0] or "none").strip()
    flow = (query.get("flow", [""])[0] or "").strip()
    user_obj: dict[str, Any] = {"id": uid, "encryption": enc}
    if flow:
        user_obj["flow"] = flow
    stream = _build_stream_settings(query, host)
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [user_obj],
                }
            ]
        },
        "streamSettings": stream,
    }


def parse_vmess_to_outbound(line: str, tag: str) -> Optional[dict]:
    b64 = line[8:].strip()
    b64 += "=" * (-len(b64) % 4)
    data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
    if not isinstance(data, dict):
        return None
    host = str(data.get("add", "")).strip().strip("[]")
    port = int(data.get("port", 0))
    uid = str(data.get("id", "")).strip()
    aid = int(data.get("aid", 0) or 0)
    if not host or not _valid_port(port) or not uid:
        return None
    net = str(data.get("net", "tcp") or "tcp").strip().lower()
    tls_flag = str(data.get("tls", "")).strip().lower() in ("tls", "1", "true", "yes")
    sni = str(data.get("sni") or "").strip()
    h_host = str(data.get("host") or "").strip()
    path = str(data.get("path") or "/").strip() or "/"

    stream: dict[str, Any] = {
        "network": net,
        "security": "tls" if tls_flag else "none",
    }
    if tls_flag:
        stream["tlsSettings"] = {
            "serverName": sni or h_host or host,
            "fingerprint": "chrome",
            "allowInsecure": False,
        }
    if net == "ws":
        stream["wsSettings"] = {
            "path": path,
            "headers": {"Host": h_host or sni or host},
        }
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": path, "multiMode": False}
    elif net == "http":
        http_cfg: dict = {"path": path}
        if h_host:
            http_cfg["host"] = [h_host]
        stream["httpSettings"] = http_cfg
    elif net == "xhttp":
        xh_cfg: dict = {"path": path}
        if h_host:
            xh_cfg["host"] = h_host
        stream["xhttpSettings"] = xh_cfg

    return {
        "tag": tag,
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [
                        {
                            "id": uid,
                            "alterId": aid,
                            "security": "auto",
                        }
                    ],
                }
            ]
        },
        "streamSettings": stream,
    }


def parse_trojan_to_outbound(line: str, tag: str) -> Optional[dict]:
    p = urllib.parse.urlparse(line)
    host = (p.hostname or "").strip().strip("[]")
    port = int(p.port or 443)
    password = urllib.parse.unquote(p.username or "").strip()
    if not host or not _valid_port(port) or not password:
        return None

    query = urllib.parse.parse_qs(p.query)
    if "security" not in query:
        query["security"] = ["tls"]
    stream = _build_stream_settings(query, host)
    if stream.get("security") == "none":
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": host,
            "fingerprint": "chrome",
            "allowInsecure": True,
        }

    return {
        "tag": tag,
        "protocol": "trojan",
        "settings": {
            "servers": [
                {
                    "address": host,
                    "port": port,
                    "password": password,
                }
            ]
        },
        "streamSettings": stream,
    }


def _line_to_outbound(line: str, tag: str = "proxy") -> Optional[dict]:
    cleaned = clean_config_line(line)
    try:
        if cleaned.startswith("vless://"):
            return parse_vless_to_outbound(cleaned, tag)
        if cleaned.startswith("vmess://"):
            return parse_vmess_to_outbound(cleaned, tag)
        if cleaned.startswith("trojan://"):
            return parse_trojan_to_outbound(cleaned, tag)
    except Exception:
        pass
    return None


def _extract_server_sni_and_host(line: str, outbound: dict, sni_pool: list[str]) -> str:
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


def build_mobile_whitelist_xray_config(
    line: str,
    outbound: dict,
    remarks: str,
    sni_pool: list[str],
    strict_tls: bool = False,
) -> dict:
    """
    Собирает полный Xray-конфиг для white list сервера по мобильному LTE/5G профилю
    (xhttp + packet-up, socks с happ-socks, http на 10809, metrics на 11111).
    """
    cfg = copy.deepcopy(XRAY_MOBILE_WHITELIST_TEMPLATE)
    cfg["remarks"] = remarks

    hp = extract_host_port(line)
    address = hp[0] if hp else "127.0.0.1"
    port = hp[1] if hp else 443
    active_sni = _extract_server_sni_and_host(line, outbound, sni_pool)

    proto = outbound.get("protocol", "vless")
    vnext = (outbound.get("settings") or {}).get("vnext") or []
    servers_list = (outbound.get("settings") or {}).get("servers") or []

    if proto == "vless" and vnext:
        u0 = (vnext[0].get("users") or [{}])[0]
        uid = u0.get("id", "")
        enc = u0.get("encryption", "none")
        mobile_outbound: dict = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": address,
                        "port": port,
                        "users": [
                            {
                                "id": uid,
                                "encryption": enc,
                                "level": 8,
                            }
                        ],
                    }
                ]
            },
        }
    elif proto == "vmess" and vnext:
        u0 = (vnext[0].get("users") or [{}])[0]
        mobile_outbound = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": address,
                        "port": port,
                        "users": [
                            {
                                "id": u0.get("id", ""),
                                "alterId": int(u0.get("alterId", 0) or 0),
                                "security": u0.get("security", "auto"),
                                "level": 8,
                            }
                        ],
                    }
                ]
            },
        }
    elif proto == "trojan" and servers_list:
        s0 = servers_list[0]
        mobile_outbound = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": address,
                        "port": port,
                        "password": s0.get("password", ""),
                        "level": 8,
                    }
                ]
            },
        }
    else:
        mobile_outbound = copy.deepcopy(outbound)
        mobile_outbound["tag"] = "proxy"

    orig_stream = outbound.get("streamSettings") or {}
    orig_net = orig_stream.get("network")
    orig_path = "/library/digest/"
    if orig_net == "ws":
        orig_path = (orig_stream.get("wsSettings") or {}).get("path") or orig_path
    elif orig_net == "httpupgrade":
        orig_path = (orig_stream.get("httpupgradeSettings") or {}).get("path") or orig_path
    elif orig_net == "xhttp":
        orig_path = (orig_stream.get("xhttpSettings") or {}).get("path") or orig_path
    elif orig_net == "http":
        orig_path = (orig_stream.get("httpSettings") or {}).get("path") or orig_path
    if not orig_path.startswith("/"):
        orig_path = "/" + orig_path

    orig_sec = orig_stream.get("security")
    if strict_tls and orig_sec == "reality":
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
            "xhttpSettings": {
                "mode": "packet-up",
                "host": r_sni,
                "path": orig_path,
                "scMaxConcurrentPosts": 10,
                "scMaxEachPostBytes": 1000000,
                "scMinPostsIntervalMs": 30,
            },
        }
    else:
        mobile_outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": active_sni,
                "alpn": ["h2", "http/1.1"],
                "fingerprint": "firefox",
                "publicKey": "",
                "shortId": "",
                "show": False,
                "spiderX": "",
                "allowInsecure": False,
            },
            "xhttpSettings": {
                "mode": "packet-up",
                "host": active_sni,
                "path": orig_path,
                "scMaxConcurrentPosts": 10,
                "scMaxEachPostBytes": 1000000,
                "scMinPostsIntervalMs": 30,
                "extra": {
                    "headers": {
                        "Accept": "application/octet-stream,*/*;q=0.8",
                        "Accept-Language": "ru,en;q=0.8",
                        "Cache-Control": "no-store,no-cache",
                        "Origin": f"https://{active_sni}",
                        "Referer": f"https://{active_sni}/notes/",
                        "Sec-Fetch-Dest": "empty",
                        "Sec-Fetch-Mode": "cors",
                        "Sec-Fetch-Site": "same-origin",
                        "User-Agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/131.0.0.0 Safari/537.36"
                        ),
                    },
                    "scMaxBufferedPosts": 100,
                    "scMaxEachPostBytes": "1536-1536",
                    "scMinPostsIntervalMs": "60-75",
                    "scStreamUpServerSecs": "75-210",
                    "seqKey": "part",
                    "seqPlacement": "query",
                    "sessionIDKey": "sid",
                    "sessionIDLength": "26-30",
                    "sessionIDPlacement": "query",
                    "sessionIDTable": "abcdefghijkmnpqrstuvwxyz23456789",
                    "sessionKey": "sid",
                    "sessionPlacement": "query",
                    "uplinkChunkSize": "2048-2048",
                    "uplinkDataKey": "x_data",
                    "uplinkDataPlacement": "cookie",
                    "uplinkHTTPMethod": "GET",
                    "xPaddingBytes": "128-256",
                    "xPaddingHeader": "X-Padding",
                    "xPaddingKey": "x_padding",
                    "xPaddingObfsMode": True,
                    "xPaddingPlacement": "cookie",
                },
            },
        }

    mobile_outbound["mux"] = {
        "enabled": False,
        "concurrency": -1,
        "xudpConcurrency": 8,
        "xudpProxyUDP443": "",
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
        return build_mobile_whitelist_xray_config(
            line=line,
            outbound=outbound,
            remarks=remarks,
            sni_pool=sni_pool,
            strict_tls=strict_tls,
        )

    cfg = copy.deepcopy(XRAY_BASE_TEMPLATE)
    cfg["remarks"] = remarks
    proxy_out = copy.deepcopy(outbound)
    proxy_out["tag"] = "proxy"
    if strict_tls and (proxy_out.get("streamSettings") or {}).get("security") == "tls":
        tls_s = (proxy_out.get("streamSettings") or {}).get("tlsSettings") or {}
        tls_s["allowInsecure"] = False
        (proxy_out.get("streamSettings") or {})["tlsSettings"] = tls_s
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
        s.bind(("", 0))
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


def _spawn_xray_from_full_config(full_cfg: dict, http_port: int):
    xray_bin = find_xray_binary()
    if not xray_bin:
        log_diag("xray binary not found in PATH or standard folders")
        return None, None, None

    cfg = copy.deepcopy(full_cfg)
    cfg["log"] = {"loglevel": "error"}
    cfg["inbounds"] = [
        {
            "listen": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
        }
    ]
    filtered_outbounds = [ob for ob in (cfg.get("outbounds") or []) if ob.get("tag") != "metrics_out"]
    if not any(ob.get("tag") == "direct" for ob in filtered_outbounds):
        filtered_outbounds.append({"protocol": "freedom", "tag": "direct"})
    cfg["outbounds"] = filtered_outbounds

    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(cfg, f)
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
        err_handle.close()
        return proc, path, err_path
    except OSError as exc:
        log_diag(f"failed to spawn xray ({xray_bin}): {exc}")
        return None, None, None


def _spawn_xray(outbound: dict, http_port: int):
    xray_bin = find_xray_binary()
    if not xray_bin:
        log_diag("xray binary not found in PATH or standard folders")
        return None, None, None

    config = {
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
            }
        ],
        "outbounds": [
            {**outbound, "tag": "proxy"},
            {"protocol": "freedom", "tag": "direct"},
        ],
        "log": {"loglevel": "error"},
    }
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(config, f)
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
        err_handle.close()
        return proc, path, err_path
    except OSError as exc:
        log_diag(f"failed to spawn xray ({xray_bin}): {exc}")
        return None, None, None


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


def check_white_domains_via_proxy(http_port: int, timeout: float = WHITE_DOMAIN_TIMEOUT) -> bool:
    proxies = {
        "http": f"http://127.0.0.1:{http_port}",
        "https": f"http://127.0.0.1:{http_port}",
    }
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,*/*",
    }
    success = 0
    total = len(WHITE_TEST_DOMAINS)
    for idx, domain in enumerate(WHITE_TEST_DOMAINS):
        if success >= WHITE_THRESHOLD:
            return True
        if success + (total - idx) < WHITE_THRESHOLD:
            return False
        try:
            resp = requests.get(
                f"https://{domain}/",
                proxies=proxies,
                timeout=timeout,
                allow_redirects=True,
                verify=False,
                headers=headers,
            )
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
            http_proxies = {
                "http": f"http://127.0.0.1:{http_port}",
                "https": f"http://127.0.0.1:{http_port}",
            }
            for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
                try:
                    r = requests.get(ip_url, proxies=http_proxies, timeout=3.0)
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
    url: str,
    timeout: float,
    expected_status: Optional[int] = None,
    body_marker: Optional[str] = None,
    proxies: Optional[dict[str, str]] = None,
    latency_out: Optional[list[float]] = None,
    verify_ssl: bool = False,
) -> bool:
    t0 = time.perf_counter()
    r = requests.get(url, proxies=proxies, timeout=timeout, allow_redirects=True, verify=verify_ssl)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if expected_status is not None:
        if r.status_code != expected_status:
            return False
    else:
        if not (200 <= r.status_code < 400):
            return False

    final_url_low = (r.url or "").lower()
    if any(bad in final_url_low for bad in ("zapret", "blocked", "censored", "rkn", "captive")):
        return False

    if r.status_code != 204:
        body_text = r.text or ""
        if len(body_text.strip()) < 16:
            return False
        text_sample = body_text[:32768].lower()
        if any(bad in text_sample for bad in BLOCK_MARKERS):
            return False
        if body_marker and body_marker.lower() not in text_sample:
            return False

    if latency_out is not None:
        latency_out.append(elapsed_ms)
    return True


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
    outbound = _line_to_outbound(line)
    if not outbound:
        return False

    http_port = get_free_port()
    proc, cfg_path, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return False

    try:
        if not wait_for_port(http_port, proc=proc):
            return False
        proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }
        if require_white_domains and not check_white_domains_via_proxy(http_port):
            return False

        hits = 0
        lats: list[float] = []
        for _, url, exp_st, marker in checks:
            if not time_left(started_at):
                break
            try:
                if _probe_url(url, timeout, expected_status=exp_st, body_marker=marker, proxies=proxies, latency_out=lats):
                    hits += 1
            except requests.RequestException:
                continue

        if hits < min_hits:
            return False
        if max_latency_ms is not None and lats and max(lats) > max_latency_ms:
            return False
        return True
    except Exception:
        return False
    finally:
        _stop_xray(proc, cfg_path, err_path)


def measure_speed_via_proxy(line: str, min_speed_mbps: float, started_at: float) -> float:
    if not time_left(started_at):
        return 0.0
    outbound = _line_to_outbound(line)
    if not outbound:
        return 0.0

    http_port = get_free_port()
    proc, cfg_path, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return 0.0

    try:
        if not wait_for_port(http_port, proc=proc):
            return 0.0
        proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }
        best_mbps = 0.0
        for st_url in SPEEDTEST_URLS:
            if not time_left(started_at):
                break
            try:
                t0 = time.perf_counter()
                total_bytes = 0
                with requests.get(st_url, proxies=proxies, timeout=SPEEDTEST_TIMEOUT, stream=True, verify=False) as r:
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
            except requests.RequestException:
                continue
        return best_mbps if best_mbps >= min_speed_mbps else 0.0
    except Exception:
        return 0.0
    finally:
        _stop_xray(proc, cfg_path, err_path)


def resolve_three_ru_regions() -> list[tuple[str, str]]:
    """
    5-й шаг — 3 региона РФ:
    1) Московская область / Москва
    2) Санкт-Петербург
    3) Третий регион РФ
    """
    try:
        resp = _session.get("https://check-host.net/nodes/hosts", timeout=8.0)
        if resp.status_code != 200:
            return []
        nodes_map = resp.json().get("nodes", {})
        ru_list: list[tuple[str, str]] = []
        for nid, meta in nodes_map.items():
            loc = meta.get("location") or []
            if len(loc) >= 3 and str(loc[0]).strip().lower() == "ru":
                city = str(loc[2]).strip()
                ru_list.append((city, str(nid).strip()))

        picked: list[tuple[str, str]] = []
        used_cities: set[str] = set()

        for city, nid in ru_list:
            low = city.lower()
            if any(k in low for k in ("moscow", "moskva", "moscow oblast", "podmoskov")):
                picked.append((f"МО/Москва ({city})", nid))
                used_cities.add(city)
                break

        for city, nid in ru_list:
            low = city.lower()
            if city not in used_cities and any(k in low for k in ("petersburg", "spb", "saint")):
                picked.append((f"СПб ({city})", nid))
                used_cities.add(city)
                break

        for city, nid in ru_list:
            if len(picked) >= 3:
                break
            if city not in used_cities:
                picked.append((f"Регион РФ ({city})", nid))
                used_cities.add(city)

        existing = {nid for _, nid in picked}
        for city, nid in ru_list:
            if len(picked) >= 3:
                break
            if nid not in existing:
                picked.append((f"РФ ({city})", nid))
                existing.add(nid)

        return picked[:3]
    except Exception:
        return []


def fifth_step_check_3_ru_regions(
    item: tuple[float, str, str, str, bool, Optional[str]],
    ru_regions: list[tuple[str, str]],
    started_at: float,
) -> Optional[tuple[float, str, str, str, bool, Optional[str]]]:
    """
    5-й шаг: проверяет доступность узла из 3 регионов РФ.
    Если хотя бы 1 из 3 регионов не ответил — сервер убирается (возвращает None).
    """
    if not time_left(started_at) or len(ru_regions) < 3:
        return None

    spd, c_name, c_code, line, is_w, sni_tag = item
    hp = extract_host_port(line)
    if not hp:
        return None
    target_host = resolve_host(hp[0]) or hp[0]
    port = hp[1]
    node_ids = [nid for _, nid in ru_regions]

    try:
        params: list[tuple[str, str]] = [("host", f"{target_host}:{port}")]
        for nid in node_ids:
            params.append(("node", nid))

        req = _session.get(
            "https://check-host.net/check-tcp",
            params=params,
            headers={"Accept": "application/json"},
            timeout=6.0,
        )
        if req.status_code != 200:
            return None
        req_id = req.json().get("request_id")
        if not req_id:
            return None

        deadline = time.time() + RU_3REG_POLL_TIMEOUT
        while time.time() < deadline:
            time.sleep(1.5)
            poll = _session.get(
                f"https://check-host.net/check-result/{req_id}",
                headers={"Accept": "application/json"},
                timeout=6.0,
            )
            if poll.status_code != 200:
                continue
            data = poll.json()
            if all(data.get(nid) is not None for nid in node_ids):
                for _, nid in ru_regions:
                    arr = data.get(nid)
                    if not isinstance(arr, list) or not arr:
                        return None
                    first = arr[0]
                    if not isinstance(first, dict) or "error" in first or "time" not in first:
                        return None
                return item
        return None
    except Exception:
        return None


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
        http_proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }
        for url in BASE_TEST_URLS:
            try:
                if _probe_url(url, REALITY_SNI_CHECK_TIMEOUT, proxies=http_proxies):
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

    candidate_variants: list[tuple[float, str, str, str, bool, str]] = []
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
        fut_map = {
            ex.submit(_verify_reality_sni_variant, var_line): var_line
            for _, _, _, var_line, _, _ in candidate_variants
            if time_left(started_at)
        }
        for fut in as_completed(fut_map):
            var_line = fut_map[fut]
            try:
                if fut.result():
                    verified_lines.add(var_line)
            except Exception:
                continue

    if not verified_lines:
        return base_list

    result = list(base_list)
    for spd, c_name, c_code, var_line, is_w, sni in candidate_variants:
        if var_line in verified_lines:
            result.append((spd, c_name, c_code, var_line, is_w, sni))
    return result


def _passes_strict_security_config(line: str) -> bool:
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    api_id_port = extract_address_port_id(cleaned)
    if not api_id_port:
        return False
    host, port, ident = api_id_port
    if not host or host in ("0.0.0.0", "127.0.0.1", "localhost") or not _valid_port(port) or not ident:
        return False

    try:
        if low.startswith("vless://"):
            if not _is_valid_uuid(ident):
                return False
            p = urllib.parse.urlparse(cleaned)
            q = urllib.parse.parse_qs(p.query)
            sec = (q.get("security", [""])[0] or "").strip().lower()
            sni = (q.get("sni", [""])[0] or "").strip()
            pbk = (q.get("pbk", [""])[0] or "").strip()
            allow_ins = (q.get("allowInsecure", ["0"])[0] or "0").strip().lower()
            if allow_ins in ("1", "true"):
                return False
            if sec == "reality":
                return len(pbk) >= 20 and _is_valid_domain(sni) and not is_ipv4_literal(sni)
            if sec == "tls":
                return _is_valid_domain(sni) and not is_ipv4_literal(sni)
            return False

        if low.startswith("trojan://"):
            if len(ident) < 6:
                return False
            p = urllib.parse.urlparse(cleaned)
            q = urllib.parse.parse_qs(p.query)
            sec = (q.get("security", ["tls"])[0] or "tls").strip().lower()
            allow_ins = (q.get("allowInsecure", ["0"])[0] or "0").strip().lower()
            sni = (q.get("sni", [p.hostname or ""])[0] or "").strip()
            return (
                sec == "tls"
                and allow_ins not in ("1", "true")
                and _is_valid_domain(sni)
                and not is_ipv4_literal(sni)
            )

        if low.startswith("vmess://"):
            if not _is_valid_uuid(ident):
                return False
            b64 = cleaned[8:]
            b64 += "=" * (-len(b64) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            if not isinstance(data, dict):
                return False
            tls_flag = str(data.get("tls", "")).strip().lower()
            aid = int(data.get("aid", 0) or 0)
            sni = str(data.get("sni") or data.get("host") or "").strip()
            return (
                tls_flag in ("tls", "1", "true")
                and aid <= 4
                and _is_valid_domain(sni)
                and not is_ipv4_literal(sni)
            )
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

    host = ""
    port = 0
    ident = ""

    if proto in ("vless", "vmess"):
        vnext = settings.get("vnext") or []
        if not vnext or not isinstance(vnext, list):
            return False
        n0 = vnext[0]
        host = str(n0.get("address") or "").strip().lower()
        port = int(n0.get("port") or 0)
        users = n0.get("users") or []
        if not users:
            return False
        ident = str(users[0].get("id") or "").strip()
        if not _is_valid_uuid(ident):
            return False
    elif proto == "trojan":
        servers = settings.get("servers") or []
        if not servers or not isinstance(servers, list):
            return False
        s0 = servers[0]
        host = str(s0.get("address") or "").strip().lower()
        port = int(s0.get("port") or 0)
        ident = str(s0.get("password") or "").strip()
        if len(ident) < 6:
            return False
    else:
        return False

    if not host or host in ("0.0.0.0", "127.0.0.1", "localhost") or not _valid_port(port):
        return False

    if sec == "reality":
        r_cfg = stream.get("realitySettings") or {}
        pbk = str(r_cfg.get("publicKey") or "").strip()
        sni = str(r_cfg.get("serverName") or "").strip()
        if len(pbk) < 20 or not _is_valid_domain(sni) or is_ipv4_literal(sni):
            return False
    elif sec == "tls":
        t_cfg = stream.get("tlsSettings") or {}
        if bool(t_cfg.get("allowInsecure")):
            return False
        sni = str(t_cfg.get("serverName") or "").strip()
        if not _is_valid_domain(sni) or is_ipv4_literal(sni):
            return False

    return True


def security_check_item(
    item: tuple[float, str, str, str, bool, Optional[str]],
    started_at: float,
) -> Optional[tuple[float, str, str, str, bool, Optional[str], dict]]:
    spd, c_name, c_code, line, is_w, sni_tag = item
    if not time_left(started_at):
        return None
    if c_code in BLOCKED_COUNTRIES:
        return None
    if not _passes_strict_security_config(line):
        return None

    api_id_port = extract_address_port_id(line)
    if not api_id_port:
        return None
    host, port, _ = api_id_port
    if is_blacklisted(host, port):
        return None

    resolved_ip = resolve_host(host)
    if resolved_ip and is_private_or_loopback_ip(resolved_ip):
        return None

    if tcp_ping(host, port, timeout_s=min(SECURITY_TIMEOUT, 3.0)) is None:
        return None

    outbound = _line_to_outbound(line)
    if not outbound:
        return None

    preview_remarks = f"{SAFE_BADGE} | {c_name} | {spd:.1f} Mbps | {TAG_HANDLE}"
    full_cfg = build_full_xray_config(
        line=line,
        outbound=outbound,
        remarks=preview_remarks,
        is_white=is_w,
        sni_pool=active_sni_pool,
        strict_tls=True,
    )
    if not _validate_built_xray_json(full_cfg):
        return None

    http_port = get_free_port()
    proc, cfg_path, err_path = _spawn_xray_from_full_config(full_cfg, http_port)
    if not proc:
        return None

    try:
        if not wait_for_port(http_port, proc=proc):
            return None

        http_proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }

        exit_ip = ""
        for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            try:
                r_ip = requests.get(ip_url, proxies=http_proxies, timeout=SECURITY_TIMEOUT, verify=False)
                cand = (r_ip.text or "").strip()
                if r_ip.status_code == 200 and is_ipv4_literal(cand):
                    exit_ip = cand
                    break
            except requests.RequestException:
                continue

        if not exit_ip or is_private_or_loopback_ip(exit_ip):
            return None

        _, exit_code = get_country_by_ip_or_host(exit_ip)
        if exit_code in BLOCKED_COUNTRIES:
            return None

        latencies: list[float] = []
        checks = [
            ("https://www.google.com/generate_204", 204, None),
            ("https://cp.cloudflare.com/generate_204", 204, None),
            ("https://cloudflare.com/cdn-cgi/trace", 200, "uag="),
        ]
        hits = 0
        for url, exp_status, marker in checks:
            try:
                if _probe_url(
                    url,
                    SECURITY_TIMEOUT,
                    expected_status=exp_status,
                    body_marker=marker,
                    proxies=http_proxies,
                    latency_out=latencies,
                    verify_ssl=False,
                ):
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


def _load_sources_from_file_or_url() -> tuple[list[str], list[str]]:
    """
    Читает sources.txt (или SOURCES_LIST_URL):
    до '#white list' -> ЧБ (чёрные списки / общий поток)
    после '#white list' -> БС (white list)
    """
    lines: list[str] = []
    if SOURCES_FILE and os.path.exists(SOURCES_FILE):
        try:
            with open(SOURCES_FILE, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.read().splitlines()
        except Exception:
            lines = []
    if not lines and SOURCES_LIST_URL:
        try:
            r = _session.get(SOURCES_LIST_URL, timeout=12.0)
            if r.status_code == 200 and r.text:
                lines = r.text.splitlines()
        except Exception:
            lines = []

    cb_urls: list[str] = []
    bs_urls: list[str] = []
    wl_mode = False
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        norm = re.sub(r"\s+", " ", s.lower())
        if norm in ("#white list", "#whitelist", "#white_list", "#bs", "#бс") or norm.startswith("#white list"):
            wl_mode = True
            continue
        if s.startswith("#"):
            continue
        if s.startswith(("http://", "https://")):
            if wl_mode:
                bs_urls.append(s)
            else:
                cb_urls.append(s)

    def _dedup(seq: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for x in seq:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    return _dedup(cb_urls), _dedup(bs_urls)


def _fetch_uris_from_url(url: str) -> list[str]:
    try:
        r = _session.get(url, timeout=TIMEOUT_PER_URL + 3.0)
        if r.status_code != 200 or not r.text:
            return []
        return extract_uris_from_text(r.text)
    except Exception:
        return []


def _dedup_raw_lines(lines: list[str]) -> list[str]:
    seen_keys: set[str] = set()
    out: list[str] = []
    for raw in lines:
        c = clean_config_line(raw)
        if not _line_to_outbound(c):
            continue
        api_id_port = extract_address_port_id(c)
        if not api_id_port:
            continue
        host, port, ident = api_id_port
        key = f"{host.lower()}:{port}:{ident}"
        if key not in seen_keys:
            seen_keys.add(key)
            out.append(c)
    return out


def _build_autoselect_entry(
    items: list[tuple[float, str, str, str, bool, Optional[str]]],
    is_white: bool,
    mode_tag: str,
) -> Optional[dict]:
    """
    Создаёт самый первый элемент (индекс 0) в JSON-списке для Happ:
    автовыбор (`leastPing`) по всем серверам данной версии (ЧБ или БС).
    """
    base_cfg = copy.deepcopy(XRAY_MOBILE_WHITELIST_TEMPLATE if is_white else XRAY_BASE_TEMPLATE)
    server_outbounds: list[dict] = []
    tags: list[str] = []

    for idx, (_, _, _, line, _, _) in enumerate(items[:AUTO_SELECT_TOP_N], start=1):
        tag = f"srv-{idx:02d}"
        ob = _line_to_outbound(line, tag=tag)
        if not ob:
            continue
        if is_white:
            full_m = build_mobile_whitelist_xray_config(
                line=line,
                outbound=ob,
                remarks=tag,
                sni_pool=active_sni_pool,
                strict_tls=False,
            )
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

    base_cfg["remarks"] = f"⚡ Автовыбор (все серверы) [{mode_tag}] | {TAG_HANDLE}"
    existing_outbounds = base_cfg.get("outbounds") or []
    base_cfg["outbounds"] = [
        {"tag": "auto-select", "protocol": "freedom", "settings": {}},
        *server_outbounds,
        *existing_outbounds,
    ]
    base_cfg["observatory"] = {
        "subjectSelector": tags,
        "probeURL": "https://www.gstatic.com/generate_204",
        "probeInterval": "30s",
        "enableConcurrency": True,
    }
    routing = base_cfg.get("routing") or {}
    balancers = list(routing.get("balancers") or [])
    balancers.append(
        {
            "tag": "auto-balancer",
            "selector": ["srv-"],
            "strategy": {"type": "leastPing"},
        }
    )
    routing["balancers"] = balancers
    rules = list(routing.get("rules") or [])
    rules.insert(
        0,
        {
            "type": "field",
            "network": "tcp,udp",
            "balancerTag": "auto-balancer",
        },
    )
    routing["rules"] = rules
    base_cfg["routing"] = routing
    return base_cfg


def _build_happ_json_list(
    items: list[tuple[float, str, str, str, bool, Optional[str]]],
    is_white: bool,
    mode_tag: str,
    strict_tls: bool = False,
) -> list[dict]:
    """
    Собирает список Xray JSON-профилей для Happ:
    индекс 0 — автовыбор по всем серверам, далее — каждый сервер по порядку.
    """
    result: list[dict] = []
    auto_entry = _build_autoselect_entry(items, is_white=is_white, mode_tag=mode_tag)
    if auto_entry is not None:
        result.append(auto_entry)

    for idx, (spd, c_name, c_code, line, is_w, sni_tag) in enumerate(items, start=1):
        ob = _line_to_outbound(line, tag="proxy")
        if not ob:
            continue
        sni_part = f" | SNI:{sni_tag}" if sni_tag else ""
        safe_part = f" {SAFE_BADGE}" if strict_tls else ""
        wl_part = f" {MOBILE_WL_FLAG}" if is_w else ""
        remarks = (
            f"{idx}. {c_name} ({c_code}) | {spd:.1f} Mbps{sni_part}{safe_part}{wl_part} "
            f"[{mode_tag}] | {TAG_HANDLE} | {DISCLAIMER_SUFFIX}"
        )
        cfg = build_full_xray_config(
            line=line,
            outbound=ob,
            remarks=remarks,
            is_white=is_w,
            sni_pool=active_sni_pool,
            strict_tls=strict_tls,
        )
        result.append(cfg)

    return result


def _run_pipeline_for_mode(
    mode_tag: str,
    urls: list[str],
    ru_regions: list[tuple[str, str]],
    max_tcp_ms: float,
    min_speed_mbps: float,
    is_white: bool,
    started_at: float,
) -> tuple[list[tuple[float, str, str, str, bool, Optional[str]]], list[tuple[float, str, str, str, bool, Optional[str]]]]:
    log(f"=== Режим [{mode_tag}] | источников: {len(urls)} ===")
    if not urls or not time_left(started_at):
        return [], []

    raw_uris: list[str] = []
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        futs = [ex.submit(_fetch_uris_from_url, u) for u in urls]
        for fut in as_completed(futs):
            if not time_left(started_at):
                break
            try:
                raw_uris.extend(fut.result())
            except Exception:
                continue

    dedup_uris = _dedup_raw_lines(raw_uris)
    if MAX_CANDIDATES > 0:
        dedup_uris = dedup_uris[:MAX_CANDIDATES]
    log(f"[{mode_tag}] Уникальных конфигов после дедупликации: {len(dedup_uris)}")

    # Шаг 1: TCP-пинг
    tcp_alive: list[tuple[float, str]] = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        fmap = {}
        for line in dedup_uris:
            hp = extract_host_port(line)
            if not hp:
                continue
            host, port = hp
            if is_blacklisted(host, port):
                continue
            ip = resolve_host(host)
            if not ip or is_private_or_loopback_ip(ip):
                continue
            fmap[ex.submit(tcp_ping, ip, port, min(TCP_PING_TIMEOUT, max_tcp_ms / 1000.0))] = line

        for fut in as_completed(fmap):
            if not time_left(started_at):
                break
            line = fmap[fut]
            try:
                rtt = fut.result()
                if rtt is not None and rtt <= max_tcp_ms:
                    tcp_alive.append((rtt, line))
                else:
                    hp = extract_host_port(line)
                    if hp:
                        mark_blacklisted(hp[0], hp[1])
            except Exception:
                continue
    log(f"[{mode_tag}] Прошли TCP-пинг: {len(tcp_alive)}")

    # Шаг 2: Базовая проверка через Xray
    xray_ok: list[tuple[float, str]] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        fmap = {
            ex.submit(
                _run_xray_url_checks,
                line,
                [(u, u, 204, None) for u in BASE_TEST_URLS],
                TIMEOUT_PER_URL,
                1,
                started_at,
                MAX_PROBE_LATENCY_MS,
                is_white,
            ): (rtt, line)
            for rtt, line in tcp_alive
        }
        for fut in as_completed(fmap):
            if not time_left(started_at):
                break
            rtt, line = fmap[fut]
            try:
                if fut.result():
                    xray_ok.append((rtt, line))
            except Exception:
                continue
    log(f"[{mode_tag}] Прошли базовую Xray-проверку: {len(xray_ok)}")

    # Шаг 3: Проверка популярных сервисов
    pop_ok: list[tuple[float, str]] = []
    with ThreadPoolExecutor(max_workers=THIRD_CHECK_WORKERS) as ex:
        fmap = {
            ex.submit(
                _run_xray_url_checks,
                line,
                POP_APP_CHECKS,
                POP_APP_TIMEOUT,
                MIN_POP_APP_HITS,
                started_at,
                MAX_PROBE_LATENCY_MS,
                False,
            ): (rtt, line)
            for rtt, line in xray_ok
        }
        for fut in as_completed(fmap):
            if not time_left(started_at):
                break
            rtt, line = fmap[fut]
            try:
                if fut.result():
                    pop_ok.append((rtt, line))
            except Exception:
                continue
    log(f"[{mode_tag}] Прошли проверку популярных сервисов: {len(pop_ok)}")

    # Шаг 4: Проверка устойчивости (TSPU_CHECKS) + геолокация + расширение RU SNI
    located: list[tuple[float, str, str, str, bool]] = []
    with ThreadPoolExecutor(max_workers=FOURTH_CHECK_WORKERS) as ex:
        fmap = {
            ex.submit(
                _run_xray_url_checks,
                line,
                TSPU_CHECKS,
                TSPU_CHECK_TIMEOUT,
                MIN_TSPU_HITS,
                started_at,
                MAX_TSPU_LATENCY_MS,
                False,
            ): (rtt, line)
            for rtt, line in pop_ok
        }
        for fut in as_completed(fmap):
            if not time_left(started_at):
                break
            rtt, line = fmap[fut]
            try:
                if fut.result():
                    c_name, c_code = detect_exit_location(line)
                    if c_code not in BLOCKED_COUNTRIES:
                        located.append((rtt, c_name, c_code, line, is_white))
            except Exception:
                continue
    log(f"[{mode_tag}] Прошли 4-й шаг и геолокацию: {len(located)}")

    expanded = expand_reality_with_sni_pool(located, active_sni_pool, started_at)

    # Шаг 5: Строгая проверка доступности из 3 регионов РФ (если хотя бы 1 не отвечает — сервер убирается)
    fifth_passed: list[tuple[float, str, str, str, bool, Optional[str]]] = []
    if len(ru_regions) >= 3:
        with ThreadPoolExecutor(max_workers=FIFTH_CHECK_WORKERS) as ex:
            fmap = {
                ex.submit(fifth_step_check_3_ru_regions, item, ru_regions, started_at): item
                for item in expanded
            }
            for fut in as_completed(fmap):
                if not time_left(started_at):
                    break
                time.sleep(0.35)
                try:
                    res = fut.result()
                    if res is not None:
                        fifth_passed.append(res)
                except Exception:
                    continue
    else:
        log(f"[{mode_tag}] Не получено 3 узла РФ для 5-го шага, используем пул после 4-го шага.")
        fifth_passed = expanded

    log(f"[{mode_tag}] Прошли 5-й шаг (3 региона РФ): {len(fifth_passed)}")

    # Замер скорости и сбор итогового списка
    speed_checked: list[tuple[float, str, str, str, bool, Optional[str]]] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        fmap = {
            ex.submit(measure_speed_via_proxy, item[3], min_speed_mbps, started_at): item
            for item in fifth_passed
        }
        for fut in as_completed(fmap):
            if not time_left(started_at):
                break
            _, c_name, c_code, line, is_w, sni_tag = fmap[fut]
            try:
                spd = fut.result()
                if spd > 0.0:
                    speed_checked.append((spd, c_name, c_code, line, is_w, sni_tag))
            except Exception:
                continue

    speed_checked.sort(key=lambda x: x[0], reverse=True)
    final_all = speed_checked[:MAX_PER_COUNTRY]

    # Строгая проверка безопасности (SECURITY_WORKERS)
    safe_candidates: list[tuple[float, str, str, str, bool, Optional[str]]] = []
    with ThreadPoolExecutor(max_workers=SECURITY_WORKERS) as ex:
        fmap = {ex.submit(security_check_item, item, started_at): item for item in final_all}
        for fut in as_completed(fmap):
            if not time_left(started_at):
                break
            try:
                sec_res = fut.result()
                if sec_res is not None:
                    spd, c_name, c_code, line, is_w, sni_tag, _ = sec_res
                    safe_candidates.append((spd, c_name, c_code, line, is_w, sni_tag))
            except Exception:
                continue

    safe_candidates.sort(key=lambda x: x[0], reverse=True)
    final_safe = safe_candidates[:MAX_PER_COUNTRY]
    log(f"[{mode_tag}] Итого: all={len(final_all)}, safe={len(final_safe)}")
    return final_all, final_safe


def _write_text(path: str, lines: list[str]) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    os.replace(tmp, path)


def _write_json(path: str, payload: Any) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def main() -> None:
    started_at = time.monotonic()
    load_blacklist()

    global active_sni_pool
    active_sni_pool = select_working_ru_sni_pool()

    ru_regions = resolve_three_ru_regions()
    log(f"3 региона РФ для 5-го шага: {[lbl for lbl, _ in ru_regions]}")

    cb_urls, bs_urls = _load_sources_from_file_or_url()

    # ЧБ (до #white list в sources.txt)
    cb_all, cb_safe = _run_pipeline_for_mode(
        mode_tag="ЧБ",
        urls=cb_urls,
        ru_regions=ru_regions,
        max_tcp_ms=MAX_TCP_PING_MS,
        min_speed_mbps=MIN_SPEED_MBPS,
        is_white=False,
        started_at=started_at,
    )

    # БС / white list (после #white list в sources.txt)
    bs_all, bs_safe = _run_pipeline_for_mode(
        mode_tag="БС",
        urls=bs_urls,
        ru_regions=ru_regions,
        max_tcp_ms=WHITE_MAX_TCP_PING_MS,
        min_speed_mbps=WHITE_MIN_SPEED_MBPS,
        is_white=True,
        started_at=started_at,
    )

    # Запись ЧБ: 1-м пунктом автовыбор по всем серверам ЧБ
    _write_json(HAPP_JSON_FILE, _build_happ_json_list(cb_all, is_white=False, mode_tag="ЧБ", strict_tls=False))
    _write_json(SAFE_JSON_FILE, _build_happ_json_list(cb_safe, is_white=False, mode_tag="ЧБ-SAFE", strict_tls=True))
    _write_text(WORKING_OUTPUT, [x[3] for x in cb_all])
    _write_text(SAFE_OUTPUT, [x[3] for x in cb_safe])

    # Запись БС / white list: 1-м пунктом автовыбор по всем серверам БС
    _write_json(HAPP_WL_JSON_FILE, _build_happ_json_list(bs_all, is_white=True, mode_tag="БС", strict_tls=False))
    _write_json(SAFE_WL_JSON_FILE, _build_happ_json_list(bs_safe, is_white=True, mode_tag="БС-SAFE", strict_tls=True))
    _write_text(WL_WORKING_OUTPUT, [x[3] for x in bs_all])
    _write_text(WL_SAFE_OUTPUT, [x[3] for x in bs_safe])

    save_blacklist()
    log("Работа чекера полностью завершена.")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(0)))
    main()
