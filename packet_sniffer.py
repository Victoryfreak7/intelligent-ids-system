"""Packet capture and traffic simulation utilities for the IDS pipeline."""

from __future__ import annotations

import ipaddress
import os
import random
import time
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Deque, Dict, Iterable, Iterator, List, Optional


try:
    from scapy.all import ICMP, IP, TCP, UDP, sniff  # type: ignore
except Exception:  # pragma: no cover - Scapy may be unavailable in some environments.
    ICMP = IP = TCP = UDP = sniff = None


PROTOCOLS = ("TCP", "UDP", "ICMP")


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    length: int
    src_port: int = 0
    dst_port: int = 0
    syn: int = 0
    ack: int = 0
    fin: int = 0
    rst: int = 0
    ttl: int = 64

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _rand_private_ip() -> str:
    network = random.choice(
        [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        ]
    )
    host = random.randint(10, network.num_addresses - 2)
    return str(network[host])


def _rand_public_ip() -> str:
    return ".".join(str(random.randint(1, 223)) for _ in range(4))


def _build_simulated_packet(protocol: str, profile: str) -> PacketRecord:
    now = time.time()
    src_ip = _rand_private_ip() if profile != "external" else _rand_public_ip()
    dst_ip = _rand_public_ip() if profile != "internal" else _rand_private_ip()
    src_port = random.randint(1024, 65535)
    dst_port = random.choice([22, 53, 80, 123, 443, 445, 3306, random.randint(1000, 9000)])

    length = random.randint(64, 1514)
    syn = ack = fin = rst = 0
    if protocol == "TCP":
        syn = 1 if profile in {"scan", "bruteforce"} and random.random() < 0.8 else random.randint(0, 1)
        ack = 1 if random.random() < 0.7 else 0
        fin = 1 if random.random() < 0.05 else 0
        rst = 1 if profile == "scan" and random.random() < 0.2 else 0
    elif protocol == "ICMP":
        src_port = 0
        dst_port = 0

    return PacketRecord(
        timestamp=now,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        length=length,
        src_port=src_port,
        dst_port=dst_port,
        syn=syn,
        ack=ack,
        fin=fin,
        rst=rst,
        ttl=random.randint(32, 255),
    )


def _build_normal_packet(common_sources: List[str], common_dests: List[str]) -> PacketRecord:
    protocol = random.choices(PROTOCOLS, weights=[0.82, 0.13, 0.05], k=1)[0]
    src_ip = random.choice(common_sources)
    dst_ip = random.choice(common_dests)
    if protocol == "TCP":
        dst_port = random.choices([53, 80, 443, 445, 3389], weights=[1, 5, 6, 2, 1], k=1)[0]
        syn = 1 if random.random() < 0.08 else 0
        ack = 1 if random.random() < 0.9 else 0
        fin = 1 if random.random() < 0.04 else 0
        rst = 0
    elif protocol == "UDP":
        dst_port = random.choice([53, 123, 500, 5353])
        syn = ack = fin = rst = 0
    else:
        dst_port = 0
        syn = ack = fin = rst = 0

    return PacketRecord(
        timestamp=time.time(),
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        length=random.randint(60, 1100),
        src_port=random.randint(1024, 65535),
        dst_port=dst_port,
        syn=syn,
        ack=ack,
        fin=fin,
        rst=rst,
        ttl=random.randint(48, 128),
    )


def simulate_stream(
    profile: str = "normal",
    packet_rate: float = 8.0,
    duration_seconds: Optional[int] = None,
) -> Iterator[Dict[str, object]]:
    """Yield synthetic packet records for demo and testing.

    Profiles:
    - normal: balanced traffic
    - scan: many destination ports from one source
    - bruteforce: repeated TCP SYN attempts to a single destination
    - ddos: spike in volume and repeated sources to a single destination
    - external: random internet-style traffic
    - internal: mostly internal traffic
    """

    start = time.time()
    interval = 1.0 / max(packet_rate, 0.1)
    target_ip = _rand_private_ip()
    common_sources = [_rand_private_ip() for _ in range(5)]
    common_dests = [_rand_private_ip() for _ in range(6)]
    scan_src = _rand_public_ip()
    brute_src = _rand_public_ip()
    ddos_dests = [_rand_private_ip()]
    ddos_sources = [_rand_public_ip() for _ in range(18)]
    while True:
        if duration_seconds is not None and time.time() - start >= duration_seconds:
            break

        if profile == "scan":
            protocol = "TCP"
        elif profile == "bruteforce":
            protocol = "TCP"
        elif profile == "ddos":
            protocol = random.choice(["TCP", "UDP"])
        else:
            protocol = random.choices(PROTOCOLS, weights=[0.7, 0.2, 0.1], k=1)[0]

        if profile == "normal":
            packet = _build_normal_packet(common_sources, common_dests)
        else:
            packet = _build_simulated_packet(protocol, profile)

        if profile == "scan":
            packet.src_ip = _rand_public_ip()
            packet.dst_ip = target_ip
            packet.dst_port = random.randint(1, 1024)
            packet.syn = 1
            packet.ack = 0
            packet.length = random.randint(40, 90)
        elif profile == "bruteforce":
            packet.src_ip = _rand_public_ip()
            packet.dst_ip = target_ip
            packet.dst_port = 22
            packet.syn = 1
            packet.ack = 0
            packet.length = random.randint(60, 110)
        elif profile == "ddos":
            packet.dst_ip = target_ip
            packet.src_ip = random.choice(ddos_sources)
            packet.dst_port = random.choice([80, 443])
            packet.length = random.randint(1100, 1514)
        elif profile != "normal":
            if random.random() < 0.8:
                packet.src_ip = _rand_private_ip()
                packet.dst_ip = _rand_private_ip()
            if random.random() < 0.2:
                packet.dst_port = random.choice([53, 80, 443, 123])

        yield packet.to_dict()
        time.sleep(interval)


def generate_packet_batch(profile: str = "normal", count: int = 64) -> List[Dict[str, object]]:
    """Fast in-memory packet generation for training and dashboard simulation."""

    batch: List[Dict[str, object]] = []
    target_ip = _rand_private_ip()
    common_sources = [_rand_private_ip() for _ in range(5)]
    common_dests = [_rand_private_ip() for _ in range(6)]
    scan_src = _rand_public_ip()
    brute_src = _rand_public_ip()
    ddos_dests = [_rand_private_ip()]
    ddos_sources = [_rand_public_ip() for _ in range(18)]
    for _ in range(count):
        if profile == "normal":
            packet = _build_normal_packet(common_sources, common_dests)
        else:
            protocol = random.choices(PROTOCOLS, weights=[0.7, 0.2, 0.1], k=1)[0]
            packet = _build_simulated_packet(protocol, profile)

        if profile == "scan":
            packet.src_ip = scan_src
            packet.dst_ip = target_ip
            packet.dst_port = random.randint(1, 1024)
            packet.syn = 1
            packet.ack = 0
            packet.length = random.randint(40, 90)
        elif profile == "bruteforce":
            packet.src_ip = brute_src
            packet.dst_ip = target_ip
            packet.dst_port = 22
            packet.syn = 1
            packet.ack = 0
            packet.length = random.randint(60, 110)
        elif profile == "ddos":
            packet.dst_ip = target_ip
            packet.src_ip = random.choice(ddos_sources)
            packet.dst_port = random.choice([80, 443])
            packet.length = random.randint(1100, 1514)
        elif profile != "normal":
            if random.random() < 0.8:
                packet.src_ip = _rand_private_ip()
                packet.dst_ip = _rand_private_ip()

        batch.append(packet.to_dict())
    return batch


def sniff_live_packets(
    interface: Optional[str] = None,
    count: int = 0,
    timeout: Optional[int] = None,
) -> List[Dict[str, object]]:
    """Capture live packets with Scapy.

    Root/admin privileges are typically required for promiscuous capture.
    """

    if sniff is None or IP is None:
        raise RuntimeError("Scapy is not available in this environment.")

    captured: List[Dict[str, object]] = []

    def _handler(packet):
        if IP not in packet:
            return
        ip_layer = packet[IP]
        protocol = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "ICMP" if packet.haslayer(ICMP) else "OTHER"
        src_port = int(packet.sport) if hasattr(packet, "sport") else 0
        dst_port = int(packet.dport) if hasattr(packet, "dport") else 0
        syn = int(packet[TCP].flags.S) if packet.haslayer(TCP) else 0
        ack = int(packet[TCP].flags.A) if packet.haslayer(TCP) else 0
        fin = int(packet[TCP].flags.F) if packet.haslayer(TCP) else 0
        rst = int(packet[TCP].flags.R) if packet.haslayer(TCP) else 0

        captured.append(
            PacketRecord(
                timestamp=time.time(),
                src_ip=str(ip_layer.src),
                dst_ip=str(ip_layer.dst),
                protocol=protocol,
                length=len(packet),
                src_port=src_port,
                dst_port=dst_port,
                syn=syn,
                ack=ack,
                fin=fin,
                rst=rst,
                ttl=int(getattr(ip_layer, "ttl", 64)),
            ).to_dict()
        )

    sniff(
        iface=interface,
        prn=_handler,
        store=False,
        count=count,
        timeout=timeout,
    )
    return captured


def stream_packets(
    mode: Optional[str] = None,
    interface: Optional[str] = None,
    profile: str = "normal",
    packet_rate: float = 8.0,
) -> Iterator[Dict[str, object]]:
    """Choose live capture when requested, otherwise fall back to simulation."""

    mode = mode or os.getenv("IDS_CAPTURE_MODE", "simulated")
    if mode == "live":
        for packet in sniff_live_packets(interface=interface):
            yield packet
        return

    yield from simulate_stream(profile=profile, packet_rate=packet_rate)


def batch_packets(generator: Iterable[Dict[str, object]], batch_size: int = 50) -> Iterator[List[Dict[str, object]]]:
    """Group packet records into fixed-size batches."""

    window: Deque[Dict[str, object]] = deque()
    for packet in generator:
        window.append(packet)
        if len(window) >= batch_size:
            yield list(window)
            window.clear()
