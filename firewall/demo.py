"""Deterministic binary fixtures and a loopback-only application gate."""
from ipaddress import IPv4Address
import socket
from struct import pack, unpack

from .core import Packet


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(unpack(f"!{len(data)//2}H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def fixture(proto, src="192.0.2.10", dst="198.51.100.7", sport=51000, dport=443):
    addresses = socket.inet_aton(src) + socket.inet_aton(dst)
    if proto == 6:
        body = pack("!HHIIBBHHH", sport, dport, 1, 0, 80, 2, 8192, 0, 0)
        check = checksum(addresses + pack("!BBH", 0, proto, len(body)) + body)
        body = body[:16] + pack("!H", check) + body[18:]
    elif proto == 17:
        body = pack("!HHHH", sport, dport, 8, 0)
    elif proto == 1:
        body = pack("!BBHHH", 8, 0, 0, 1, 1)
        body = body[:2] + pack("!H", checksum(body)) + body[4:]
    else:
        body = b""
    header = pack("!BBHHHBBH", 69, 0, 20 + len(body), 1, 0, 64, proto, 0) + addresses
    return header[:10] + pack("!H", checksum(header)) + header[12:] + body


def demo(engine):
    samples = [fixture(6), fixture(6, src="192.0.2.99"), fixture(6, dport=23),
               fixture(17, dst="198.51.100.53", dport=53), fixture(17, dport=53),
               fixture(1), fixture(1), fixture(1)]
    for i, raw in enumerate(samples):
        engine.process(raw, i / 100)


def loopback(engine):
    host = "127.0.0.1"
    results = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((host, 0))
        client.settimeout(0.35)
        for port in (39001, 39002):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gate:
                gate.bind((host, port))
                gate.settimeout(1)
                client.sendto(b"probe", (host, port))
                data, peer = gate.recvfrom(64)
                if peer != client.getsockname() or data != b"probe":
                    raise RuntimeError("Посторонняя датаграмма")
                packet = Packet(IPv4Address(peer[0]), IPv4Address(host), "UDP", peer[1], port)
                if engine.evaluate(packet) == "allow":
                    gate.sendto(b"ACK", peer)
                try:
                    data, sender = client.recvfrom(64)
                    if (data, sender) != (b"ACK", (host, port)):
                        raise RuntimeError("Неожиданный ответ")
                    result = "ACK"
                except socket.timeout:
                    result = "TIMEOUT"
                results.append(result)
                print(f"  Клиент UDP/{port}: {result}")
    return results
