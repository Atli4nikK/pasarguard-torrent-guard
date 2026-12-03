"""Проверяет настоящие правила ядра пакетами только в контейнере с --network none.

Скрипт отказывается работать при наличии сетевых интерфейсов, кроме loopback.
Не запускает агент/алерты и не использует настройки, ключи или трафик реальных нод.
"""
import errno
import json
import os
from pathlib import Path
import shlex
import socket
import struct
import subprocess
import tempfile


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise AssertionError(f"{args[0]} failed: {result.stderr}")
    return result.stdout


def counters():
    counts = {}
    for line in command("iptables-save", "-c", "-t", "filter").splitlines():
        if "-A TORRENT_GUARD " not in line or "-j DROP" not in line:
            continue
        fields = shlex.split(line)
        key = fields[fields.index("--comment") + 1].removeprefix("sg-tg:")
        counts[key] = int(fields[0][1:].split(":")[0])
    return counts


def bencode(value):
    if isinstance(value, bytes):
        return str(len(value)).encode() + b":" + value
    if isinstance(value, int):
        return b"i" + str(value).encode() + b"e"
    if isinstance(value, list):
        return b"l" + b"".join(bencode(v) for v in value) + b"e"
    return b"d" + b"".join(bencode(k) + bencode(v) for k, v in value.items()) + b"e"


def udp_packet(body, port, options=b"", fragment=0):
    udp = struct.pack("!HHHH", 40000, port, len(body) + 8, 0) + body
    header = struct.pack("!BBHHHBBH4s4s", 0x45 + len(options) // 4, 0,
                         20 + len(options) + len(udp), 1, fragment, 64, 17, 0,
                         socket.inet_aton("127.0.0.1"), socket.inet_aton("127.0.0.1"))
    return header + options + udp


def send(body, protocol, expected, options=b"", fragment=0):
    before = counters()
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(.2)
        with socket.socket(socket.AF_INET, kind) as sender:
            sender.settimeout(1)
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            if protocol == "tcp":
                receiver.listen(1)
                sender.connect(receiver.getsockname())
                peer, _ = receiver.accept()
                peer.settimeout(.2)
            else:
                peer = receiver
            try:
                if options or fragment:
                    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as raw:
                        raw.sendto(udp_packet(body, receiver.getsockname()[1], options, fragment), receiver.getsockname())
                elif protocol == "udp":
                    sender.sendto(body, receiver.getsockname())
                else:
                    sender.sendall(body)
            except OSError as error:
                if error.errno != errno.EPERM or expected is None:
                    raise
            try:
                received = peer.recv(4096)
            except socket.timeout:
                received = None
            finally:
                if peer is not receiver:
                    peer.close()
    after = counters()
    changed = {key for key, count in after.items() if count > before.get(key, 0)}
    if expected is None:
        assert not changed, changed
        if not fragment:
            assert received == body, (protocol, body[:24], received)
    else:
        assert changed == {expected}, (expected, changed)
        assert received is None, "Blocked packet was delivered"


def main():
    if (os.environ.get("TORRENT_GUARD_SANDBOX") != "1" or not Path("/.dockerenv").exists()
            or set(os.listdir("/sys/class/net")) != {"lo"}):
        raise SystemExit("Run only in Docker with --network none; no host firewall changes allowed")
    # Заглушка systemd запускает только наш firewall.sh, внутри этого контейнера.
    systemctl = Path("/usr/local/bin/systemctl")
    systemctl.write_text("#!/bin/sh\ncase \"$1\" in\n restart) exec bash /usr/local/lib/torrent-guard/firewall.sh;;\n is-active) exit 3;;\n *) exit 0;;\nesac\n")
    systemctl.chmod(0o755)
    module = str(Path(__file__).resolve().parents[1] / "node/torrent-guard.sh")
    command("iptables", "-N", "FOREIGN_TEST")
    command("iptables", "-A", "FOREIGN_TEST", "-p", "tcp", "--dport", "9", "-j", "ACCEPT")
    command("iptables", "-A", "OUTPUT", "-j", "FOREIGN_TEST")
    foreign = command("iptables", "-S", "FOREIGN_TEST")
    for _ in range(2):
        command("bash", module, "install", "--no-agent")
        assert command("iptables", "-S", "FOREIGN_TEST") == foreign
    assert command("iptables", "-S", "OUTPUT").count("-j TORRENT_GUARD") == 1
    assert len(counters()) == 15
    # Отказ зависимостей при перезагрузке не очищает уже работающую цепочку.
    saved = command("iptables", "-S", "TORRENT_GUARD")
    with tempfile.TemporaryDirectory() as td:
        stub = Path(td) / "iptables-restore"
        stub.write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n")
        stub.chmod(0o755)
        result = subprocess.run(["bash", "/usr/local/lib/torrent-guard/firewall.sh"],
                                env=dict(os.environ, PATH=td + ":" + os.environ["PATH"]), capture_output=True)
        assert result.returncode != 0
        assert command("iptables", "-S", "TORRENT_GUARD") == saved
    cases = 0
    def check(*args, **kwargs):
        nonlocal cases
        send(*args, **kwargs)
        cases += 1

    connect = struct.pack("!QII", 0x41727101980, 0, 0x12345678)
    for body, options in [(connect, b""), (connect, b""), (connect + b"extension", b""),
                          (connect, b"\x01" * 4), (connect, b"\x01" * 40)]:
        check(body, "udp", "udpconnect", options=options)
    for query, key, extra in [(b"ping", "ping", {}), (b"find_node", "findnode", {b"target": b"T" * 20}),
                              (b"get_peers", "getpeers", {b"info_hash": b"H" * 20}),
                              (b"announce_peer", "announce", {b"info_hash": b"H" * 20, b"port": 6881, b"token": b"token"})]:
        args = {b"id": b"N" * 20, **extra}
        for root in [{b"a": args, b"q": query, b"t": b"aa", b"y": b"q"},
                     {b"y": b"q", b"t": b"aa", b"q": query, b"a": args}]:
            check(bencode(root), "udp", key)
        check(bencode(root), "udp", key, options=b"\x01" * 4)
    handshake = b"\x13BitTorrent protocol" + b"\0" * 8 + b"H" * 20 + b"P" * 20
    check(handshake, "tcp", "bt")
    check(b"GET /announce?info_hash=hash&peer_id=peer HTTP/1.1\r\nHost: tracker.example.org\r\n\r\n", "tcp", "infohash")
    negatives = [
        connect[:12], b"prefix" + connect, struct.pack("!QII", 0x41727101980, 1, 123),
        struct.pack("!QII", 0x1020304050607080, 2, 123),
        b"get_peers find_node announce_peer BitTorrent protocol",
        bencode({b"message": b"get_peers find_node"}),
        bencode({b"q": b"find_node", b"y": b"q", b"t": b"a", b"a": {b"other": b"value"}}),
        bencode({b"a": {b"id": b"N" * 20}, b"q": b"get_peers", b"t": b"a", b"y": b"q"}),
        # STUN, TURN ChannelData, DTLS, RTP, QUIC и DNS-подобные датаграммы.
        struct.pack("!HHI12s", 1, 0, 0x2112A442, b"T" * 12),
        struct.pack("!HH", 0x4100, 20) + b"\0" * 20,
        b"\x16\xfe\xfd" + b"\0" * 24,
        struct.pack("!BBHII", 0x80, 96, 1, 123, 456) + b"media",
        b"\xc0\0\0\0\1" + b"get_peers" + b"\0" * 80,
        b"\x12\x34\x01\x00" + b"\0" * 8 + b"\x09find_node\x07example\0\0\1\0\1",
        b"\xff\xff\xff\xffTSource Engine Query\0", b"info_hash=unrelated&peer_id=value",
    ]
    for body in negatives:
        check(body, "udp", None)
    check(b"HTTP/1.1 200 OK\r\n\r\nA guide: BitTorrent protocol find_node get_peers", "tcp", None)
    check(bencode({b"a": {b"id": b"N" * 20}, b"q": b"ping", b"t": b"a", b"y": b"q"}), "tcp", None)
    check(connect, "tcp", None)
    check(connect, "udp", None, fragment=1)
    for query, key, extra in [
        (b"get", "dhtget", {b"target": b"T" * 20}),
        (b"put", "dhtput", {b"token": b"token", b"v": b"value"}),
        (b"sample_infohashes", "dhtsample", {b"target": b"T" * 20}),
    ]:
        message = {b"a": {b"id": b"N" * 20, **extra}, b"q": query, b"t": b"aa", b"y": b"q"}
        check(bencode(message), "udp", key)
        check(bencode(message), "udp", key, options=b"\x01" * 40)
        # Нужные признаки после первых 300 байт: допустимое дополнительное поле.
        check(bencode({b"padding": b"x" * 500, **message}), "udp", key)
        check(bencode({b"a": {b"id": b"N" * 20}, b"q": query, b"t": b"aa", b"y": b"q"}), "udp", None)
        check(bencode(message), "tcp", None)
    response = {b"r": {b"id": b"N" * 20, b"nodes": b""}, b"t": b"aa", b"y": b"r"}
    check(bencode(response), "udp", "dhtreply")
    check(bencode({b"y": b"r", b"t": b"aa", b"r": {b"id": b"N" * 20}}), "udp", "dhtreply")
    check(bencode({b"r": {b"other": b"x"}, b"t": b"aa", b"y": b"r"}), "udp", None)
    check(bencode(response), "udp", None, fragment=1)
    for extension, suffix, key in [(0, b"", "utpdata"), (2, b"\x00\x08" + b"\x00" * 8, "utpext")]:
        header = bytes([0x01, extension]) + b"\x12\x34" + b"\x00" * 16
        data = header + suffix + handshake
        check(data, "udp", key)
        check(data, "udp", key, options=b"\x01" * 40)
        check(data, "udp", None, fragment=1)
        check(data[:len(header)+len(suffix)+19], "udp", None)
        check(bytes([0x11]) + data[1:], "udp", None)
        check(header + suffix + b"x" + handshake, "udp", None)
        check(header + suffix + b"\x13BitTorrent protocoX", "udp", None)
    check(b"\x01\x02\x12\x34" + b"\x00" * 16 + b"\x00\x07" + b"\x00" * 8 + handshake, "udp", None)
    lsd = b"BT-SEARCH * HTTP/1.1\r\nHost: 127.0.0.1:6771\r\nPort: 6881\r\nInfohash: " + b"A" * 40 + b"\r\n\r\n"
    check(lsd, "udp", "lsd")
    check(lsd, "udp", "lsd", options=b"\x01" * 4)
    check(lsd.replace(b"Port: ", b"Other: "), "udp", None)
    check(b"prefix" + lsd, "udp", None)
    check(lsd, "tcp", None)
    check(b"M-SEARCH * HTTP/1.1\r\nHost: 127.0.0.1:1900\r\nST: ssdp:all\r\n\r\n", "udp", None)
    assert command("iptables", "-S", "FOREIGN_TEST") == foreign
    print(json.dumps({"passed": True, "packet_cases": cases, "rules": 15,
                      "idempotent_install": True, "foreign_rules_preserved": True,
                      "failed_reload_preserves_chain": True}))


if __name__ == "__main__":
    main()
