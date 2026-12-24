import math
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, Generator, Iterable, List


PROTOCOL_MAP = {"TCP": 6, "UDP": 17, "ICMP": 1}
COMMON_PORTS = [22, 53, 80, 123, 443, 8080]


@dataclass
class SyntheticPacket:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    syn: int = 0
    ack: int = 0
    fin: int = 0
    scenario: str = "normal"

    def to_dict(self) -> Dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "protocol_number": PROTOCOL_MAP[self.protocol],
            "length": self.length,
            "syn": self.syn,
            "ack": self.ack,
            "fin": self.fin,
            "scenario": self.scenario,
        }


class TrafficSimulator:
    def __init__(self, seed: int = 42) -> None:
        self.random = random.Random(seed)
        self.internal_ips = [f"10.0.0.{i}" for i in range(10, 40)]
        self.external_ips = [f"172.16.1.{i}" for i in range(2, 60)]
        self.server_ips = ["10.0.1.10", "10.0.1.20", "10.0.1.30"]

    def baseline_packets(self, duration_seconds: int = 600) -> List[Dict]:
        start = datetime.now(timezone.utc) - timedelta(seconds=duration_seconds)
        packets: List[Dict] = []
        for offset in range(duration_seconds):
            packets.extend(packet.to_dict() for packet in self._normal_second(start + timedelta(seconds=offset)))
        return packets

    def live_stream(self) -> Generator[List[Dict], None, None]:
        current = datetime.now(timezone.utc)
        tick = 0
        while True:
            scenario = self._scenario_for_tick(tick)
            if scenario == "normal":
                packets = self._normal_second(current)
            elif scenario == "port_scan":
                packets = self._port_scan_second(current)
            elif scenario == "brute_force":
                packets = self._bruteforce_second(current)
            else:
                packets = self._ddos_second(current)
            yield [packet.to_dict() for packet in packets]
            current += timedelta(seconds=1)
            tick += 1

    def _scenario_for_tick(self, tick: int) -> str:
        cycle = tick % 60
        if cycle in range(0, 35):
            return "normal"
        if cycle in range(35, 45):
            return "port_scan"
        if cycle in range(45, 53):
            return "brute_force"
        return "ddos"

    def _normal_second(self, timestamp: datetime) -> List[SyntheticPacket]:
        packets: List[SyntheticPacket] = []
        count = self.random.randint(12, 25)
        for _ in range(count):
            src = self.random.choice(self.internal_ips)
            dst = self.random.choice(self.server_ips + self.external_ips[:8])
            protocol = self.random.choices(["TCP", "UDP", "ICMP"], weights=[0.7, 0.2, 0.1])[0]
            dst_port = self.random.choice(COMMON_PORTS) if protocol != "ICMP" else 0
            src_port = self.random.randint(1024, 65535) if protocol != "ICMP" else 0
            length = int(max(60, self.random.gauss(700, 150)))
            syn = 1 if protocol == "TCP" and self.random.random() < 0.12 else 0
            ack = 1 if protocol == "TCP" and self.random.random() < 0.7 else 0
            fin = 1 if protocol == "TCP" and self.random.random() < 0.08 else 0
            packets.append(
                SyntheticPacket(
                    timestamp=timestamp + timedelta(milliseconds=self.random.randint(0, 999)),
                    src_ip=src,
                    dst_ip=dst,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    length=length,
                    syn=syn,
                    ack=ack,
                    fin=fin,
                )
            )
        return packets

    def _port_scan_second(self, timestamp: datetime) -> List[SyntheticPacket]:
        packets = self._normal_second(timestamp)
        attacker = self.random.choice(self.external_ips)
        target = self.random.choice(self.server_ips)
        for port in range(20, 80):
            packets.append(
                SyntheticPacket(
                    timestamp=timestamp + timedelta(milliseconds=port * 5 % 1000),
                    src_ip=attacker,
                    dst_ip=target,
                    src_port=self.random.randint(20000, 65000),
                    dst_port=port,
                    protocol="TCP",
                    length=72,
                    syn=1,
                    ack=0,
                    fin=0,
                    scenario="port_scan",
                )
            )
        return packets

    def _bruteforce_second(self, timestamp: datetime) -> List[SyntheticPacket]:
        packets = self._normal_second(timestamp)
        attacker = self.random.choice(self.external_ips)
        target = self.server_ips[0]
        for attempt in range(35):
            packets.append(
                SyntheticPacket(
                    timestamp=timestamp + timedelta(milliseconds=(attempt * 17) % 1000),
                    src_ip=attacker,
                    dst_ip=target,
                    src_port=self.random.randint(1024, 65535),
                    dst_port=22,
                    protocol="TCP",
                    length=110,
                    syn=1 if attempt % 3 == 0 else 0,
                    ack=1 if attempt % 3 != 0 else 0,
                    fin=0,
                    scenario="brute_force",
                )
            )
        return packets

    def _ddos_second(self, timestamp: datetime) -> List[SyntheticPacket]:
        packets = []
        target = self.server_ips[1]
        for i in range(220):
            src = self.random.choice(self.external_ips)
            packets.append(
                SyntheticPacket(
                    timestamp=timestamp + timedelta(milliseconds=i % 1000),
                    src_ip=src,
                    dst_ip=target,
                    src_port=self.random.randint(1024, 65535),
                    dst_port=443,
                    protocol="TCP",
                    length=int(60 + abs(math.sin(i)) * 40),
                    syn=1,
                    ack=0,
                    fin=0,
                    scenario="ddos",
                )
            )
        return packets
