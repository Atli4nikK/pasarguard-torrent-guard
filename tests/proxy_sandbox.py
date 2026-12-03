"""Сравнивает Xray без/с guard через SOCKS → VLESS → контролируемый echo.

Только одноразовый Docker, без конфигов/ключей production и без агента/алертов.
BLOCKED подтверждается маршрутом TORRENT либо счётчиком DROP, не одним timeout.
По умолчанию network none и локальный DNS. --real-dns требует Docker bridge и
проверяет настоящий UDP DNS 8.8.8.8; firewall ограничен UID тестового сервера.
"""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

from firewall_sandbox import bencode, counters

SERVER_UID = 65534
CLIENT_UID = 65533
TEST_ID = '00000000-0000-4000-8000-000000000001'


def command(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True, timeout=30)


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def receive(sock, size):
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError('SOCKS closed before completing its reply')
        data += chunk
    return data


def socks_reply(sock):
    header = receive(sock, 4)
    assert header[:2] == b'\x05\x00', header
    if header[3] == 1:
        address = socket.inet_ntoa(receive(sock, 4))
    elif header[3] == 4:
        address = socket.inet_ntop(socket.AF_INET6, receive(sock, 16))
    else:
        address = receive(sock, receive(sock, 1)[0]).decode()
    return address, struct.unpack('!H', receive(sock, 2))[0]


def socks_open(socks_port, udp, address, target_port):
    sock = socket.create_connection(('127.0.0.1', socks_port), timeout=3)
    sock.settimeout(3)
    sock.sendall(b'\x05\x01\x00')
    assert receive(sock, 2) == b'\x05\x00'
    sock.sendall(bytes([5, 3 if udp else 1, 0, 1]) + socket.inet_aton(address) + struct.pack('!H', target_port))
    relay = socks_reply(sock)
    return sock, relay


class Receiver:
    """Знает, дошла ли полезная нагрузка до назначения, даже без ответа клиенту."""
    def __init__(self, udp, body, dns=False):
        self.udp, self.body, self.dns = udp, body, dns
        self.received = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(4)
        self.port = self.sock.getsockname()[1]
        if not udp:
            self.sock.listen(1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            if self.udp:
                data, peer = self.sock.recvfrom(8192)
                self.received = data
                response = data
                if self.dns:
                    response = (data[:2] + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + data[12:]
                                + b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04' + bytes([203, 0, 113, 1]))
                self.sock.sendto(response, peer)
            else:
                peer, _ = self.sock.accept()
                with peer:
                    peer.settimeout(3)
                    data = receive(peer, len(self.body))
                    self.received = data
                    peer.sendall(data)
        except OSError:
            pass

    def close(self):
        self.sock.close()
        self.thread.join(timeout=.1)


def probe(socks_port, udp, body, receiver, remote_dns=False):
    address, target_port = ('8.8.8.8', 53) if remote_dns else ('127.0.0.1', receiver.port)
    control, relay = socks_open(socks_port, udp, address if not udp else '0.0.0.0', target_port if not udp else 0)
    with control:
        if not udp:
            control.sendall(body)
            try:
                return receive(control, len(body)), target_port
            except OSError:
                return None, target_port
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.settimeout(2)
            relay = ('127.0.0.1' if relay[0] == '0.0.0.0' else relay[0], relay[1])
            sender.sendto(b'\x00\x00\x00\x01' + socket.inet_aton(address) + struct.pack('!H', target_port) + body, relay)
            try:
                reply = sender.recv(8192)
                assert reply[:4] == b'\x00\x00\x00\x01', reply[:4]
                return reply[10:], target_port
            except socket.timeout:
                return None, target_port


def run_case(label, socks_port, udp, body, access, guarded, expect_block, dns=False, real_dns=False):
    receiver = None if real_dns else Receiver(udp, body, dns)
    offset = access.stat().st_size if access.exists() else 0
    before = counters() if guarded else {}
    try:
        reply, target_port = probe(socks_port, udp, body, receiver, real_dns)
        time.sleep(.1)
        after = counters() if guarded else {}
        drops = sorted(k for k, v in after.items() if v > before.get(k, 0))
        log = access.read_text()[offset:] if access.exists() else ''
        routed_block = any('TORRENT' in line and f':{target_port}' in line for line in log.splitlines())
        if expect_block:
            assert reply is None, (label, 'payload was returned')
            assert receiver.received is None, (label, 'payload reached receiver')
            assert drops or routed_block, (label, 'timeout is not proof of blocking', log)
            status, cause = 'ЗАБЛОКИРОВАН', 'firewall:' + ','.join(drops) if drops else 'Xray:TORRENT'
        else:
            if dns:
                assert reply and reply[:2] == body[:2] and reply[2] & 0x80 and not reply[3] & 0x0F, (label, reply)
            else:
                assert reply == body and receiver.received == body, (label, reply)
            assert not drops and not routed_block, (label, drops, log)
            status, cause = 'прошёл', 'received'
        print(f'  {label:<29} {status}', flush=True)
        return {'test': label, 'status': status, 'cause': cause}
    finally:
        if receiver:
            receiver.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--xray', default='/xray')
    parser.add_argument('--real-dns', action='store_true')
    args = parser.parse_args()
    interfaces = set(os.listdir('/sys/class/net'))
    expected = {'lo', 'eth0'} if args.real_dns else {'lo'}
    if os.environ.get('TORRENT_GUARD_PROXY_SANDBOX') != '1' or not Path('/.dockerenv').exists() or interfaces != expected:
        raise SystemExit('Use a disposable Docker: network none, or bridge with --real-dns; never host network')
    assert '26.11.9' in command(args.xray, 'version').splitlines()[0]
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        root.chmod(0o777)  # Только одноразовый контейнер: два непривилегированных процесса пишут свои логи.
        access = root / 'server-access.log'
        server_port, socks_port = port(), port()
        while socks_port == server_port:
            socks_port = port()
        server = {'log': {'access': str(access), 'error': str(root/'server-error.log'), 'loglevel': 'warning'},
                  'inbounds': [{'listen': '127.0.0.1', 'port': server_port, 'protocol': 'vless',
                                'tag': 'vless-in', 'settings': {'clients': [{'id': TEST_ID}], 'decryption': 'none'},
                                'sniffing': {'enabled': True, 'destOverride': ['http', 'tls', 'quic'], 'routeOnly': True}}],
                  'outbounds': [{'tag': 'DIRECT', 'protocol': 'freedom',
                                 'settings': {'finalRules': [{'action': 'allow', 'ip': ['127.0.0.1/32']}]}},
                                {'tag': 'TORRENT', 'protocol': 'blackhole'}],
                  'routing': {'rules': [{'type': 'field', 'protocol': ['bittorrent'], 'outboundTag': 'TORRENT'}]}}
        client = {'log': {'loglevel': 'debug', 'error': str(root/'client-error.log'), 'access': str(root/'client-access.log')},
                  'inbounds': [{'listen': '127.0.0.1', 'port': socks_port, 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': True}}],
                  'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': server_port,
                                 'users': [{'id': TEST_ID, 'encryption': 'none'}]}]}}]}
        processes = []
        try:
            for name, cfg, uid in [('server', server, SERVER_UID), ('client', client, CLIENT_UID)]:
                path = root / (name+'.json')
                path.write_text(json.dumps(cfg))
                path.chmod(0o644)
                process = subprocess.Popen([args.xray, 'run', '-config', str(path)], user=uid, group=uid,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                processes.append(process)
            for _ in range(50):
                assert all(p.poll() is None for p in processes), 'Xray startup failed'
                try:
                    with socket.create_connection(('127.0.0.1', socks_port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise AssertionError('SOCKS is not ready')
            dns = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
            handshake = b'\x13BitTorrent protocol' + b'\x00'*8 + b'H'*20 + b'P'*20
            utp = struct.pack('!BBHIIIHH', 0x41, 0, 1234, 1, 0, 65535, 37, 0)
            dht = bencode({b'a': {b'id': b'N'*20}, b'q': b'ping', b't': b'aa', b'y': b'q'})
            tracker = struct.pack('!QII', 0x41727101980, 0, 1234)
            for guarded in (False, True):
                title = 'Официальный Xray + torrent-guard' if guarded else 'Официальный Xray без torrent-guard'
                print('\n'+title, flush=True)
                if guarded:
                    script = Path(__file__).resolve().parents[1] / 'node/torrent-guard.sh'
                    rules = command('bash', str(script), 'rules')
                    subprocess.run(['iptables-restore', '--noflush'], input='*filter\n:TORRENT_GUARD - [0:0]\n'+rules+'COMMIT\n', text=True, check=True)
                    command('iptables', '-I', 'OUTPUT', '1', '-m', 'owner', '--uid-owner', str(SERVER_UID), '-j', 'TORRENT_GUARD')
                cases = [('контроль UDP (до)', True, b'control-udp-before', False),
                         ('контроль TCP (до)', False, b'control-tcp-before', False),
                         ('контроль DNS 8.8.8.8' if args.real_dns else 'контроль DNS (локальный)', True, dns, False),
                         ('BT TCP handshake', False, handshake, True), ('BT uTP SYN (UDP)', True, utp, True),
                         ('BT DHT ping (UDP)', True, dht, guarded), ('BT UDP tracker connect', True, tracker, guarded),
                         ('контроль UDP (после)', True, b'control-udp-after', False),
                         ('контроль TCP (после)', False, b'control-tcp-after', False)]
                results[title] = [run_case(label, socks_port, udp, body, access, guarded, block,
                                          dns='DNS' in label, real_dns=args.real_dns and 'DNS' in label)
                                  for label, udp, body, block in cases]
            print('\n'+json.dumps({'passed': True, 'transport': 'SOCKS -> VLESS/TCP -> receiver',
                                   'real_dns': args.real_dns, 'results': results}, ensure_ascii=False), flush=True)
        except BaseException:
            for name in ('client-error.log', 'server-error.log', 'server-access.log'):
                path = root / name
                if path.exists():
                    print(name + '\n' + path.read_text()[-5000:], flush=True)
            raise
        finally:
            for process in reversed(processes):
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == '__main__':
    main()
