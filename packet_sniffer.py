from __future__ import annotations

import argparse
from typing import Callable, Dict, Generator, Iterable, List, Optional

from ids.simulator import TrafficSimulator

try:
    from scapy.all import IP, TCP, UDP, ICMP, PcapReader, sniff
except Exception:  # pragma: no cover
    IP = TCP = UDP = ICMP = PcapReader = sniff = None


PacketBatchHandler = Callable[[List[Dict]], None]


class PacketSniffer:
    def __init__(self, interface: Optional[str] = None, batch_size: int = 50) -> None:
        self.interface = interface
        self.batch_size = batch_size
        self.simulator = TrafficSimulator()

    def stream_live(self, packet_handler: PacketBatchHandler, packet_count: int = 0) -> None:
        if sniff is None:
            raise RuntimeError("Scapy is not installed. Install requirements or use simulation mode.")

        buffer: List[Dict] = []

        def on_packet(packet) -> None:
            normalized = self._normalize_scapy_packet(packet)
            if normalized is None:
                return
            buffer.append(normalized)
            if len(buffer) >= self.batch_size:
                packet_handler(buffer.copy())
                buffer.clear()

        sniff(iface=self.interface, prn=on_packet, store=False, count=packet_count, promisc=True)
        if buffer:
            packet_handler(buffer)

    def stream_pcap(self, pcap_path: str) -> Generator[List[Dict], None, None]:
        if PcapReader is None:
            raise RuntimeError("Scapy is not installed. Install requirements or use simulation mode.")
        batch: List[Dict] = []
        with PcapReader(pcap_path) as reader:
            for packet in reader:
                normalized = self._normalize_scapy_packet(packet)
                if normalized is None:
                    continue
                batch.append(normalized)
                if len(batch) >= self.batch_size:
                    yield batch.copy()
                    batch.clear()
        if batch:
            yield batch

    def stream_simulated(self) -> Generator[List[Dict], None, None]:
        yield from self.simulator.live_stream()

    def _normalize_scapy_packet(self, packet) -> Optional[Dict]:
        if IP is None or IP not in packet:
            return None
        ip_layer = packet[IP]
        protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else "OTHER"
        if protocol == "OTHER":
            return None
        transport = packet[TCP] if TCP in packet else packet[UDP] if UDP in packet else None
        flags = packet[TCP].flags if TCP in packet else 0
        return {
            "timestamp": packet.time,
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "src_port": int(getattr(transport, "sport", 0)) if transport else 0,
            "dst_port": int(getattr(transport, "dport", 0)) if transport else 0,
            "protocol": protocol,
            "protocol_number": int(ip_layer.proto),
            "length": len(packet),
            "syn": int(bool(flags & 0x02)) if TCP in packet else 0,
            "ack": int(bool(flags & 0x10)) if TCP in packet else 0,
            "fin": int(bool(flags & 0x01)) if TCP in packet else 0,
            "scenario": "live_capture",
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Packet capture for the Intelligent IDS.")
    parser.add_argument("--mode", choices=["simulate", "pcap", "live"], default="simulate")
    parser.add_argument("--pcap", help="PCAP file path for replay mode")
    parser.add_argument("--interface", help="Interface for live capture mode")
    args = parser.parse_args()

    sniffer = PacketSniffer(interface=args.interface)
    if args.mode == "simulate":
        for batch in sniffer.stream_simulated():
            print(batch[:2])
            break
    elif args.mode == "pcap":
        if not args.pcap:
            raise SystemExit("--pcap is required for pcap mode")
        for batch in sniffer.stream_pcap(args.pcap):
            print(batch[:2])
            break
    else:
        sniffer.stream_live(lambda packets: print(packets[:2]), packet_count=10)


if __name__ == "__main__":
    main()
