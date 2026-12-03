#!/usr/bin/env python3
"""torrent-watch — слой 2 защиты от торрентов (только наблюдение, без банов).

Два источника срабатываний:
  xray — в access-логе Xray строка `[... -> TORRENT]` (Xray распознал рукопожатие BitTorrent);
  ufw  — ядро отбросило исходящий пакет с подписью BitTorrent/DHT (слой 3, правила NFLOG
         group NFLOG_GROUP с префиксом `sg-tg:<подпись>` в /etc/ufw/before.rules; старые правила
         LOG в /dev/kmsg тоже понимаем). Пользователя ищем по адресу назначения:
         Xray пишет `accepted udp:<DST>:<PORT> ... email: <id>` при открытии сессии, а первый пакет
         DHT-сессии и есть отброшенный запрос. Совпадение ищется в окне INDEX_TTL секунд.

NFLOG отдаёт начало пакета, из него берём тип и цель (журнал ядра при этом не растёт):
  kind=dht     get_peers / announce_peer / find_node — поиск раздающих; info_hash из запроса;
  kind=tracker HTTP-анонс на трекер (info_hash=, peer_id=) — домен из Host и info_hash;
  kind=peer    рукопожатие BitTorrent (скачивание) — info_hash из рукопожатия.
info_hash идентифицирует торрент (magnet:?xt=urn:btih:<hash>).

Access-лог Xray ищется по шаблонам TORRENT_WATCH_GLOB (через пробел, первый найденный):
  /var/lib/*/xray-access.log       — каталог данных pg-node, смонтированный с хоста;
  /proc/*/root/tmp/xray-access.log — /tmp внутри контейнера ноды (так пишет модуль по умолчанию:
                                     /tmp есть в контейнере при любом --name установки pg-node).
Метрики (textfile node exporter):

  spaceguard_torrent_events_total{node,user,inbound,ip,via}        счётчик срабатываний
  spaceguard_torrent_last_event_seconds{node,user,inbound,ip,via}  unix-время последнего
  spaceguard_torrent_unattributed_total{node,sig}                  ufw-дропы без найденного пользователя
  spaceguard_torrent_watch_up{node}                                1 — лог найден и читается
  spaceguard_torrent_detail_total{node,user,kind,tracker,info_hash}        что именно (user="-" —
  spaceguard_torrent_detail_last_seconds{node,user,kind,tracker,info_hash}  не определён); ≤ DETAILS_MAX рядов
  spaceguard_torrent_target_total{node,user,kind,proto,dst,port,host}      куда: адрес назначения (dst),
  spaceguard_torrent_target_last_seconds{node,user,kind,proto,dst,port,host}  порт и домен host, если он
                                                                           известен (Host трекера или
                                                                           домен из access-лога Xray); ≤ TARGETS_MAX рядов

Куда идут алерты (можно оба способа сразу):
  - Prometheus: метрики выше читает ваш алертер (Alertmanager, свой бот);
  - Telegram напрямую с ноды: заданы TORRENT_WATCH_TG_TOKEN и TORRENT_WATCH_TG_CHAT — агент сам шлёт
    сообщение «пользователь X качает торрент», не чаще раза в TORRENT_WATCH_TG_COOLDOWN секунд на
    пользователя. С нод, где Telegram заблокирован, укажите прокси-зеркало в TORRENT_WATCH_TG_API.

Имя ноды в метриках и алертах: TORRENT_WATCH_NODE, иначе имя каталога /var/lib/<node> или hostname.
Лог агент сам обнуляет, дочитав до конца, когда он больше MAX_BYTES (Xray пишет с O_APPEND).
Ставится скриптом node/torrent-guard.sh (unit torrent-guard-watch), подробности — README.md.
Только stdlib, Python 3.8+.
"""
from __future__ import annotations

import glob
import json
import os
import re
import socket
import struct
import time
import urllib.parse
import urllib.request
from collections import OrderedDict
from urllib.parse import unquote_to_bytes

LOG_GLOB = os.environ.get("TORRENT_WATCH_GLOB",
                          "/var/lib/*/xray-access.log /proc/*/root/tmp/xray-access.log")
FIND_EVERY = 10          # как часто искать access-лог, пока он не найден
OUT = os.environ.get("TORRENT_WATCH_OUT", "/var/lib/prometheus/node-exporter/spaceguard_torrent.prom")
KMSG = os.environ.get("TORRENT_WATCH_KMSG", "/dev/kmsg")
MAX_BYTES = int(os.environ.get("TORRENT_WATCH_MAX_BYTES", str(32 * 1024 * 1024)))
FLUSH_EVERY = 15
SERIES_TTL = 86400
INDEX_TTL = 600          # сколько помнить открытые Xray-сессии для сопоставления с ufw-дропами
INDEX_MAX = 300_000
PENDING_TTL = 30         # дроп может прийти раньше, чем мы дочитали строку access-лога
TAG = os.environ.get("TORRENT_WATCH_TAG", "TORRENT")
KMSG_PREFIX = "sg-tg:"
NFLOG_GROUP = int(os.environ.get("TORRENT_WATCH_NFLOG_GROUP", "7"))  # = NFLOG_GROUP в torrent-guard.sh
NODE_NAME = os.environ.get("TORRENT_WATCH_NODE", "").strip()
# Алерты в Telegram прямо с ноды (необязательно; пустой токен — выключено)
TG_TOKEN = os.environ.get("TORRENT_WATCH_TG_TOKEN", "").strip()
TG_CHAT = os.environ.get("TORRENT_WATCH_TG_CHAT", "").strip()
TG_API = os.environ.get("TORRENT_WATCH_TG_API", "https://api.telegram.org").rstrip("/")
TG_COOLDOWN = int(os.environ.get("TORRENT_WATCH_TG_COOLDOWN", "3600"))
# RU-прокладка: DHT/трекер шифрованы до зарубежной ноды, там пакет виден как «служебный пользователь прокладки».
# Агент прокладки берёт у Prometheus «цели» (dst:port) срабатываний этой ноды-выхода и ищет их в своём access-логе —
# так находится настоящий клиент. Включается, когда заданы оба параметра (пишет scripts/ops/bridge.py).
BRIDGE_PROM = os.environ.get("TORRENT_WATCH_BRIDGE_PROM", "").strip().rstrip("/")
BRIDGE_USERS = frozenset(u.strip() for u in os.environ.get("TORRENT_WATCH_BRIDGE_USERS", "").split(",") if u.strip())
BRIDGE_EVERY = int(os.environ.get("TORRENT_WATCH_BRIDGE_EVERY", "20"))
BRIDGE_RETRY = 180       # сколько ждать появления сессии в access-логе, прежде чем считать срабатывание неопознанным
DETAILS_TTL = 6 * 3600
DETAILS_MAX = 300
TARGETS_MAX = 300
SIG_KIND = {"bt": "peer", "announce": "dht", "getpeers": "dht", "findnode": "dht", "ping": "dht",
            "infohash": "tracker", "peerid": "tracker", "udpconnect": "tracker",
            "dhtget": "dht", "dhtput": "dht", "dhtsample": "dht", "dhtreply": "dht",
            "utpdata": "peer", "utpext": "peer", "lsd": "dht"}
_HOST_RE = re.compile(rb"\r\nHost:\s*([A-Za-z0-9.\-]{1,100})", re.I)
_HASH_Q_RE = re.compile(rb"[?&]info_hash=([^&\s]+)")

_ADDR = r"(\[[0-9a-fA-F:.]+\]|[0-9.]+|[^\s:]+)"
ACCEPT_RE = re.compile(
    r"from (?:tcp:|udp:)?" + _ADDR + r":\d+ accepted (tcp|udp):(\S+):(\d+) "
    r"\[(\S+) (?:->|>>) (\S+)\](?: email: (\S+))?"
)
KMSG_RE = re.compile(r"sg-tg:(\S+) .*?DST=(\S+) .*?PROTO=(TCP|UDP)(?: .*?DPT=(\d+))?")


def find_log(patterns: str = LOG_GLOB):
    """Путь к access-логу Xray по первому сработавшему шаблону, иначе None."""
    for pattern in patterns.split():
        paths = sorted(glob.glob(pattern))
        if paths:
            return paths[0]
    return None


def node_name_for(path: str) -> str:
    """Имя ноды для метрик: TORRENT_WATCH_NODE, иначе каталог /var/lib/<node>, иначе hostname."""
    if NODE_NAME:
        return NODE_NAME
    parent = os.path.basename(os.path.dirname(path))
    return socket.gethostname() if parent == "tmp" else parent


def parse_accept(line: str):
    """(client_ip, proto, dst, port, inbound, outbound, user) для строки `accepted`, иначе None."""
    m = ACCEPT_RE.search(line)
    if not m:
        return None
    client, proto, dst, port, inbound, outbound, user = m.groups()
    return client.strip("[]"), proto, dst.strip("[]"), port, inbound, outbound, user or "-"


def is_ip(value: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, value)
            return True
        except (OSError, ValueError):
            continue
    return False


def parse_line(line: str):
    """(ip, inbound, user) для строки с outbound TAG, иначе None (совместимость с тестами)."""
    a = parse_accept(line)
    if not a or a[5] != TAG:
        return None
    return a[0], a[4], a[6]


def parse_kmsg(record: str):
    """(sig, proto, dst, port) из записи ядра с префиксом sg-tg:, иначе None."""
    if KMSG_PREFIX not in record:
        return None
    m = KMSG_RE.search(record)
    if not m:
        return None
    sig, dst, proto, port = m.groups()
    return sig, proto.lower(), dst, port or ""


def parse_ip(data: bytes):
    """(proto, dst, port, l4_payload) из IPv4/IPv6-пакета (TCP/UDP), иначе None."""
    try:
        ver = data[0] >> 4
        if ver == 4:
            ihl = (data[0] & 15) * 4
            proto, dst, l4 = data[9], socket.inet_ntop(socket.AF_INET, data[16:20]), data[ihl:]
        elif ver == 6:  # extension headers не разбираем — для UDP/TCP их обычно нет
            proto, dst, l4 = data[6], socket.inet_ntop(socket.AF_INET6, data[24:40]), data[40:]
        else:
            return None
        if proto == 6:
            return "tcp", dst, str(struct.unpack("!H", l4[2:4])[0]), l4[(l4[12] >> 4) * 4:]
        if proto == 17:
            return "udp", dst, str(struct.unpack("!H", l4[2:4])[0]), l4[8:]
    except (IndexError, struct.error, ValueError, OSError):
        return None
    return None


def classify(sig: str, body: bytes) -> tuple[str, str, str]:
    """(kind, tracker, info_hash) по подписи и началу полезной нагрузки."""
    kind, tracker, ih = SIG_KIND.get(sig, "other"), "", b""
    if sig == "udpconnect":
        # BEP 15 connect содержит только magic/action/transaction_id, без info_hash и домена.
        return kind, "", ""
    if kind == "peer":
        i = body.find(b"\x13BitTorrent protocol")
        if i >= 0:
            ih = body[i + 28:i + 48]
    elif kind == "dht":
        i = body.find(b"9:info_hash20:")
        if i >= 0:
            ih = body[i + 14:i + 34]
    elif kind == "tracker":
        m = _HOST_RE.search(body)
        tracker = m.group(1).decode("ascii").lower() if m else ""
        m = _HASH_Q_RE.search(body)
        if m:
            ih = unquote_to_bytes(m.group(1))
    return kind, tracker, ih.hex() if len(ih) == 20 else ""


def _nla(data: bytes):
    """Атрибуты netlink: {type: bytes}."""
    out, off = {}, 0
    while off + 4 <= len(data):
        ln, typ = struct.unpack_from("=HH", data, off)
        if ln < 4:
            break
        out[typ & 0x3FFF] = data[off + 4:off + ln]
        off += (ln + 3) & ~3
    return out


def parse_nflog(msg: bytes):
    """(sig, proto, dst, port, kind, tracker, info_hash) из NFULNL_MSG_PACKET, иначе None."""
    attrs = _nla(msg[4:])  # после nfgenmsg
    prefix = attrs.get(10, b"").split(b"\0")[0].decode("ascii", "replace")  # NFULA_PREFIX
    if not prefix.startswith(KMSG_PREFIX):
        return None
    sig = prefix[len(KMSG_PREFIX):].strip()
    ip = parse_ip(attrs.get(9, b""))  # NFULA_PAYLOAD
    if not ip:
        return None
    proto, dst, port, body = ip
    return (sig, proto, dst, port) + classify(sig, body)


class Nflog:
    """Подписка на NFLOG group через netlink (NETLINK_NETFILTER, подсистема ULOG)."""

    def __init__(self, group: int = NFLOG_GROUP):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
        self.sock.bind((0, 0))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self._config(group, struct.pack("=HHB3x", 5, 1, 1))                  # CMD BIND
        self._config(group, struct.pack("=HH", 10, 2) + struct.pack("!IBB2x", 1024, 2, 0))  # MODE COPY_PACKET
        self.sock.setblocking(False)

    def _config(self, group: int, attr: bytes) -> None:
        body = struct.pack("!BBH", socket.AF_UNSPEC, 0, group) + attr
        hdr = struct.pack("=IHHII", 16 + len(body), (4 << 8) | 1, 1, 0, 0)  # ULOG CONFIG, NLM_F_REQUEST
        self.sock.send(hdr + body)

    def packets(self, limit: int = 2000) -> list:
        out = []
        for _ in range(limit):
            try:
                data = self.sock.recv(65536)
            except BlockingIOError:
                break
            except OSError:  # ENOBUFS — переполнение буфера, часть записей потеряна
                continue
            off = 0
            while off + 16 <= len(data):
                ln, typ = struct.unpack_from("=IH", data, off)
                if ln < 16:
                    break
                if typ == (4 << 8):  # ULOG PACKET
                    p = parse_nflog(data[off + 16:off + ln])
                    if p:
                        out.append(p)
                off += (ln + 3) & ~3
        return out


def _esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render(node: str, series: dict, up: bool, unattributed: dict | None = None,
           details: dict | None = None, targets: dict | None = None) -> str:
    n = _esc(node)
    out = ["# HELP spaceguard_torrent_events_total Torrent hits attributed to a user (via=xray|ufw|bridge).",
           "# TYPE spaceguard_torrent_events_total counter"]
    last = ["# HELP spaceguard_torrent_last_event_seconds Unix time of the last torrent hit.",
            "# TYPE spaceguard_torrent_last_event_seconds gauge"]
    for key, (count, ts) in sorted(series.items()):
        user, inbound, ip = key[:3]
        via = key[3] if len(key) > 3 else "xray"
        labels = (f'node="{n}",user="{_esc(user)}",inbound="{_esc(inbound)}",'
                  f'ip="{_esc(ip)}",via="{_esc(via)}"')
        out.append(f"spaceguard_torrent_events_total{{{labels}}} {count}")
        last.append(f"spaceguard_torrent_last_event_seconds{{{labels}}} {int(ts)}")
    out += last
    out += ["# TYPE spaceguard_torrent_unattributed_total counter"]
    for sig, count in sorted((unattributed or {}).items()):
        out.append(f'spaceguard_torrent_unattributed_total{{node="{n}",sig="{_esc(sig)}"}} {count}')
    out += ["# HELP spaceguard_torrent_detail_total Torrent hits by kind (dht|tracker|peer) and target.",
            "# TYPE spaceguard_torrent_detail_total counter"]
    dlast = ["# TYPE spaceguard_torrent_detail_last_seconds gauge"]
    for (user, kind, tracker, ih), (count, ts) in sorted((details or {}).items()):
        labels = (f'node="{n}",user="{_esc(user)}",kind="{_esc(kind)}",tracker="{_esc(tracker)}",'
                  f'info_hash="{_esc(ih)}"')
        out.append(f"spaceguard_torrent_detail_total{{{labels}}} {count}")
        dlast.append(f"spaceguard_torrent_detail_last_seconds{{{labels}}} {int(ts)}")
    out += dlast
    out += ["# HELP spaceguard_torrent_target_total Torrent hits by destination (dst, port, domain if known).",
            "# TYPE spaceguard_torrent_target_total counter"]
    tlast = ["# TYPE spaceguard_torrent_target_last_seconds gauge"]
    for (user, kind, proto, dst, port, host), (count, ts) in sorted((targets or {}).items()):
        labels = (f'node="{n}",user="{_esc(user)}",kind="{_esc(kind)}",proto="{_esc(proto)}",'
                  f'dst="{_esc(dst)}",port="{_esc(port)}",host="{_esc(host)}"')
        out.append(f"spaceguard_torrent_target_total{{{labels}}} {count}")
        tlast.append(f"spaceguard_torrent_target_last_seconds{{{labels}}} {int(ts)}")
    out += tlast
    out += ["# TYPE spaceguard_torrent_watch_up gauge",
            f'spaceguard_torrent_watch_up{{node="{n}"}} {1 if up else 0}']
    return "\n".join(out) + "\n"


def write_atomic(path: str, text: str) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


class Follower:
    def __init__(self, path: str):
        self.path = path
        self.fh = open(path, "rb")
        self.fh.seek(0, os.SEEK_END)  # история до старта не нужна
        self.ino = os.fstat(self.fh.fileno()).st_ino
        self.buf = b""

    def _reopen(self) -> None:
        self.fh.close()
        self.fh = open(self.path, "rb")
        self.ino = os.fstat(self.fh.fileno()).st_ino
        self.buf = b""

    def read_lines(self) -> list[bytes]:
        st = os.stat(self.path)
        if st.st_ino != self.ino:
            self._reopen()
        elif st.st_size < self.fh.tell():  # обнулили (мы или кто-то ещё)
            self.fh.seek(0)
            self.buf = b""
        data = self.fh.read()
        if not data:
            return []
        data = self.buf + data
        lines = data.split(b"\n")
        self.buf = lines.pop()
        return lines

    def maybe_truncate(self) -> None:
        if self.fh.tell() >= MAX_BYTES and not self.buf and os.stat(self.path).st_size == self.fh.tell():
            os.truncate(self.path, 0)
            self.fh.seek(0)


class Kmsg:
    """Неблокирующее чтение /dev/kmsg с конца (одна запись на read)."""

    def __init__(self, path: str = KMSG):
        self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        os.lseek(self.fd, 0, os.SEEK_END)

    def records(self, limit: int = 5000) -> list[str]:
        out = []
        for _ in range(limit):
            try:
                raw = os.read(self.fd, 8192)
            except BlockingIOError:
                break
            except BrokenPipeError:  # записи перезаписаны — пропускаем
                continue
            if not raw:
                break
            out.append(raw.decode("utf-8", "replace"))
        return out


class Watch:
    """Состояние агента без ввода-вывода — удобно тестировать."""

    def __init__(self):
        self.series: dict[tuple, list] = {}
        self.index: OrderedDict[str, tuple] = OrderedDict()  # "udp|dst|port" -> (user, inbound, ip, ts)
        self.pending: list[tuple] = []                       # (key, sig, ts, detail)
        self.unattributed: dict[str, int] = {}
        self.details: OrderedDict[tuple, list] = OrderedDict()  # (user, kind, tracker, hash) -> [n, ts]
        self.targets: OrderedDict[tuple, list] = OrderedDict()  # (user, kind, proto, dst, port, host) -> [n, ts]
        self.bridge_seen: dict[tuple, int] = {}                 # (node, kind, proto, dst, port) -> последний total выхода
        self.bridge_pending: list[tuple] = []                   # (key, n, last_ts) — ждут сессию в access-логе

    def hit(self, user, inbound, ip, via, now):
        item = self.series.setdefault((user, inbound, ip, via), [0, now])
        item[0] += 1
        item[1] = now

    def detail(self, user, detail, now):
        key = (user,) + tuple(detail)
        item = self.details.setdefault(key, [0, now])
        item[0] += 1
        item[1] = now
        self.details.move_to_end(key)
        while len(self.details) > DETAILS_MAX:
            self.details.popitem(last=False)

    def target(self, user, kind, proto, dst, port, host, now):
        key = (user, kind, proto, dst, str(port), host)
        item = self.targets.setdefault(key, [0, now])
        item[0] += 1
        item[1] = now
        self.targets.move_to_end(key)
        while len(self.targets) > TARGETS_MAX:
            self.targets.popitem(last=False)

    def access_line(self, line: str, now: float) -> None:
        a = parse_accept(line)
        if not a:
            return
        client, proto, dst, port, inbound, outbound, user = a
        if outbound == TAG:
            self.hit(user, inbound, client, "xray", now)
            self.detail(user, ("peer", "", ""), now)
            self.target(user, "peer", proto, dst, port, "" if is_ip(dst) else dst, now)
            return
        key = f"{proto}|{dst}|{port}"
        self.index[key] = (user, inbound, client, now)
        self.index.move_to_end(key)
        if len(self.index) > INDEX_MAX:
            self.index.popitem(last=False)

    def drop(self, sig: str, proto: str, dst: str, port: str, now: float, detail: tuple | None = None) -> None:
        detail = detail or (SIG_KIND.get(sig, "other"), "", "")
        self.pending.append((f"{proto}|{dst}|{port}", sig, now, detail))

    def resolve(self, now: float) -> None:
        keep = []
        for key, sig, ts, detail in self.pending:
            found = self.index.get(key)
            if found and now - found[3] <= INDEX_TTL:
                user, inbound, client, _ = found
                self.hit(user, inbound, client, "ufw", now)
                self.detail(user, detail, now)
                self.target(user, detail[0], *self._split(key), detail[1] if len(detail) > 1 else "", now)
            elif now - ts < PENDING_TTL:
                keep.append((key, sig, ts, detail))
            else:
                self.unattributed[sig] = self.unattributed.get(sig, 0) + 1
                self.detail("-", detail, now)
                self.target("-", detail[0], *self._split(key), detail[1] if len(detail) > 1 else "", now)
        self.pending = keep

    def bridge_events(self, rows: list[tuple], now: float) -> None:
        """Срабатывания зарубежной ноды → настоящий клиент по access-логу прокладки.

        rows: (node, kind, proto, dst, port, total, last_ts) по рядам spaceguard_torrent_target_* служебного
        пользователя прокладки (и «-» — Hysteria2 без email). Новые срабатывания = прирост total."""
        for node, kind, proto, dst, port, total, last in rows:
            key = (node, kind, proto, dst, port)
            prev = self.bridge_seen.get(key)
            if prev is None:
                prev = total if now - last > BRIDGE_RETRY else 0  # старьё на старте не засчитываем
            self.bridge_seen[key] = total
            if total > prev:
                self.bridge_pending.append((key, total - prev, last))
        keep = []
        for key, n, last in self.bridge_pending:
            _, kind, proto, dst, port = key
            found = self.index.get(f"{proto}|{dst}|{port}")
            if found:
                user, inbound, client, _ = found
                for _ in range(n):
                    self.hit(user, inbound, client, "bridge", now)
                    self.detail(user, (kind, "", ""), now)
                    self.target(user, kind, proto, dst, port, "", now)
            elif now - last < BRIDGE_RETRY:
                keep.append((key, n, last))
            else:
                self.unattributed["bridge"] = self.unattributed.get("bridge", 0) + n
        self.bridge_pending = keep
        while len(self.bridge_seen) > TARGETS_MAX * 4:
            self.bridge_seen.pop(next(iter(self.bridge_seen)))

    @staticmethod
    def _split(key: str) -> tuple[str, str, str]:
        """"proto|dst|port" → (proto, dst, port); dst может содержать «|» только теоретически."""
        proto, rest = key.split("|", 1)
        dst, port = rest.rsplit("|", 1)
        return proto, dst, port

    def expire(self, now: float) -> None:
        while self.index:
            key, val = next(iter(self.index.items()))
            if now - val[3] <= INDEX_TTL:
                break
            self.index.popitem(last=False)
        for key in [k for k, (_, ts) in self.series.items() if now - ts > SERIES_TTL]:
            del self.series[key]
        for key in [k for k, (_, ts) in self.details.items() if now - ts > DETAILS_TTL]:
            del self.details[key]
        for key in [k for k, (_, ts) in self.targets.items() if now - ts > DETAILS_TTL]:
            del self.targets[key]


# ------------------------------------------------------------------ Telegram (необязательно)

KIND_TEXT = {"dht": "DHT-поиск раздающих", "tracker": "запрос к трекеру",
             "peer": "скачивание (обмен с пирами)", "other": "другое"}


def _html(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Notifier:
    """Решает, о ком писать в Telegram. Без ввода-вывода: send() вызывает main.

    Пишем о пользователе, если его счётчик вырос с прошлой проверки и с прошлого алерта
    о нём прошло не меньше cooldown секунд. Пользователь "-" (не определён) не алертится —
    это видно в метрике spaceguard_torrent_unattributed_total."""

    def __init__(self, cooldown: int = TG_COOLDOWN):
        self.cooldown = cooldown
        self.seen: dict[str, int] = {}     # user -> сумма срабатываний на прошлой проверке
        self.sent: dict[str, float] = {}   # user -> время последнего алерта

    def due(self, node: str, series: dict, details: dict, now: float) -> list[str]:
        totals: dict[str, int] = {}
        for key, (count, _) in series.items():
            totals[key[0]] = totals.get(key[0], 0) + count
        out = []
        for user, total in sorted(totals.items()):
            grown = total - self.seen.get(user, 0)
            if user == "-" or grown <= 0:
                continue
            if user in self.sent and now - self.sent[user] < self.cooldown:
                continue
            self.sent[user] = now
            out.append(format_tg(node, user, series, details))
        # счётчики могли обнулиться по TTL — запоминаем текущие, а не максимум
        self.seen = totals
        return out


def format_tg(node: str, user: str, series: dict, details: dict) -> str:
    """Текст алерта (HTML): кто, где, чем пойман, что именно качал."""
    inbounds, ips, vias, hits = set(), set(), set(), 0
    for key, (count, _) in series.items():
        if key[0] != user:
            continue
        inbounds.add(key[1]); ips.add(key[2]); vias.add(key[3] if len(key) > 3 else "xray")
        hits += count
    kinds, trackers, hashes = {}, {}, {}
    for (u, kind, tracker, ih), (count, _) in details.items():
        if u != user:
            continue
        kinds[kind] = kinds.get(kind, 0) + count
        if tracker:
            trackers[tracker] = trackers.get(tracker, 0) + count
        if ih:
            hashes[ih] = hashes.get(ih, 0) + count
    top = lambda d: sorted(d, key=lambda k: -d[k])[:5]
    lines = [
        "🧲 <b>Торрент на ноде</b>",
        f"Пользователь: <code>{_html(user)}</code>",
        f"Нода: <code>{_html(node)}</code>",
        f"Вход: {_html(', '.join(sorted(inbounds)))}",
        f"IP: {_html(', '.join(sorted(ips)))}",
        f"Срабатываний: <b>{hits}</b> (через {_html(', '.join(sorted(vias)))})",
    ]
    if kinds:
        lines.append("Что: " + ", ".join(f"{KIND_TEXT.get(k, k)} ×{kinds[k]}" for k in top(kinds)))
    if trackers:
        lines.append("Трекеры: " + _html(", ".join(top(trackers))))
    if hashes:
        lines.append("Торренты: " + ", ".join(f"<code>{h}</code>" for h in top(hashes)))
    return "\n".join(lines)


def send_tg(text: str) -> None:
    """Отправить сообщение; ошибки только печатаем — агент не должен падать из-за Telegram."""
    data = urllib.parse.urlencode({"chat_id": TG_CHAT, "text": text, "parse_mode": "HTML",
                                   "disable_web_page_preview": "true"}).encode()
    try:
        urllib.request.urlopen(f"{TG_API}/bot{TG_TOKEN}/sendMessage", data=data, timeout=10).read()
    except Exception as exc:  # noqa: BLE001 — сеть, 4xx/5xx Telegram
        print(f"telegram send failed: {type(exc).__name__}", flush=True)


def fetch_bridge_rows(own_node: str) -> list[tuple]:
    """Ряды spaceguard_torrent_target_* зарубежных нод для служебного пользователя прокладки из Prometheus."""
    users = "|".join(sorted(BRIDGE_USERS | {"-"}))  # «-»: Hysteria2 без email
    def query(metric: str) -> dict:
        q = urllib.parse.quote(f'{metric}{{user=~"{users}"}}')
        with urllib.request.urlopen(f"{BRIDGE_PROM}/api/v1/query?query={q}", timeout=8) as r:
            data = json.load(r)
        out = {}
        for s in data.get("data", {}).get("result", []):
            m = s["metric"]
            node = m.get("node") or m.get("node_name") or ""
            if not node or node == own_node:
                continue
            k = (node, m.get("kind", ""), m.get("proto", ""), m.get("dst", ""), m.get("port", ""))
            out[k] = out.get(k, 0) + float(s["value"][1])
        return out
    totals, lasts = query("spaceguard_torrent_target_total"), query("spaceguard_torrent_target_last_seconds")
    return [k + (int(totals[k]), lasts.get(k, 0.0)) for k in totals if lasts.get(k)]


def main() -> None:
    w = Watch()
    follower: Follower | None = None
    try:
        kmsg: Kmsg | None = Kmsg()
    except OSError:
        kmsg = None
    try:
        nflog: Nflog | None = Nflog()
    except OSError as exc:
        print(f"nflog group {NFLOG_GROUP} unavailable: {exc}", flush=True)
        nflog = None
    node = NODE_NAME or "unknown"
    notifier = Notifier() if TG_TOKEN and TG_CHAT else None
    last_flush = 0.0
    last_find = 0.0
    last_bridge = 0.0
    while True:
        now = time.time()
        if follower is None and now - last_find >= FIND_EVERY:
            last_find = now
            path = find_log()
            if path:
                try:
                    follower = Follower(path)
                    node = node_name_for(path)
                except OSError:  # процесс Xray как раз перезапускается
                    follower = None
        if follower is not None:
            try:
                for raw in follower.read_lines():
                    if b" accepted " in raw:
                        w.access_line(raw.decode("utf-8", "replace"), now)
                follower.maybe_truncate()
            except OSError:  # файл удалён или Xray перезапущен (путь /proc/<pid>/... исчез)
                follower = None
        if kmsg is not None:
            for rec in kmsg.records():
                d = parse_kmsg(rec)
                if d:
                    w.drop(*d, now)
        if nflog is not None:
            for sig, proto, dst, port, *detail in nflog.packets():
                w.drop(sig, proto, dst, port, now, tuple(detail))
        w.resolve(now)
        if BRIDGE_PROM and BRIDGE_USERS and now - last_bridge >= BRIDGE_EVERY:
            last_bridge = now
            try:
                w.bridge_events(fetch_bridge_rows(node), now)
            except (OSError, ValueError, KeyError) as exc:  # Prometheus недоступен — повторим через BRIDGE_EVERY
                print(f"bridge: prometheus query failed: {type(exc).__name__}", flush=True)
        if now - last_flush >= FLUSH_EVERY:
            w.expire(now)
            try:
                write_atomic(OUT, render(node, w.series, follower is not None, w.unattributed, w.details, w.targets))
            except OSError:
                pass
            if notifier is not None:
                for text in notifier.due(node, w.series, w.details, now):
                    send_tg(text)
            last_flush = now
        time.sleep(1)


if __name__ == "__main__":
    main()
