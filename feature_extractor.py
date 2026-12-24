from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler

from ids.config import FLOW_TIMEOUT_SECONDS, MODEL_BUNDLE, TRAINING_CSV


class FlowFeatureExtractor:
    feature_columns = [
        "flow_duration",
        "packets_per_sec",
        "bytes_per_sec",
        "iat_mean",
        "iat_std",
        "packet_length_mean",
        "packet_length_variance",
        "syn_ratio",
        "ack_ratio",
        "fin_ratio",
        "unique_dst_ports",
        "src_host_fanout",
        "dst_host_fanin",
        "protocol_tcp",
        "protocol_udp",
        "protocol_icmp",
    ]

    def __init__(self, flow_timeout: int = FLOW_TIMEOUT_SECONDS) -> None:
        self.flow_timeout = flow_timeout

    def packets_to_flows(self, packets: List[Dict]) -> pd.DataFrame:
        grouped: Dict[Tuple, List[Dict]] = defaultdict(list)
        for packet in packets:
            normalized = packet.copy()
            normalized["timestamp"] = self._parse_ts(packet["timestamp"])
            bucket = int(normalized["timestamp"].timestamp() // self.flow_timeout)
            key = (
                normalized["src_ip"],
                normalized["dst_ip"],
                normalized["protocol"],
                normalized.get("scenario", "unknown"),
                bucket,
            )
            grouped[key].append(normalized)

        source_to_dsts: Dict[str, set] = defaultdict(set)
        dst_to_srcs: Dict[str, set] = defaultdict(set)
        for packet in packets:
            source_to_dsts[packet["src_ip"]].add(packet["dst_ip"])
            dst_to_srcs[packet["dst_ip"]].add(packet["src_ip"])

        flow_rows: List[Dict] = []
        for (src_ip, dst_ip, protocol, scenario, _bucket), flow_packets in grouped.items():
            flow_packets = sorted(flow_packets, key=lambda row: row["timestamp"])
            timestamps = [row["timestamp"].timestamp() for row in flow_packets]
            lengths = [row["length"] for row in flow_packets]
            iats = np.diff(timestamps) if len(timestamps) > 1 else np.array([0.0])
            duration = max(timestamps[-1] - timestamps[0], 1.0)
            packet_count = len(flow_packets)
            byte_count = sum(lengths)

            flow_rows.append(
                {
                    "timestamp": flow_packets[-1]["timestamp"].isoformat(),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": protocol,
                    "scenario": scenario,
                    "dst_port": int(flow_packets[-1]["dst_port"]),
                    "flow_duration": duration,
                    "packets_per_sec": packet_count / duration,
                    "bytes_per_sec": byte_count / duration,
                    "iat_mean": float(np.mean(iats)),
                    "iat_std": float(np.std(iats)),
                    "packet_length_mean": float(np.mean(lengths)),
                    "packet_length_variance": float(np.var(lengths)),
                    "syn_ratio": sum(row["syn"] for row in flow_packets) / packet_count,
                    "ack_ratio": sum(row["ack"] for row in flow_packets) / packet_count,
                    "fin_ratio": sum(row["fin"] for row in flow_packets) / packet_count,
                    "unique_dst_ports": len({row["dst_port"] for row in flow_packets}),
                    "src_host_fanout": len(source_to_dsts[src_ip]),
                    "dst_host_fanin": len(dst_to_srcs[dst_ip]),
                    "protocol_tcp": 1 if protocol == "TCP" else 0,
                    "protocol_udp": 1 if protocol == "UDP" else 0,
                    "protocol_icmp": 1 if protocol == "ICMP" else 0,
                }
            )

        return pd.DataFrame(flow_rows)

    def fit_scaler(self, df: pd.DataFrame) -> MinMaxScaler:
        scaler = MinMaxScaler()
        scaler.fit(df[self.feature_columns])
        return scaler

    def transform(self, df: pd.DataFrame, scaler: MinMaxScaler) -> np.ndarray:
        return scaler.transform(df[self.feature_columns])

    def save_scaler(self, scaler: MinMaxScaler, path: str) -> None:
        joblib.dump(scaler, path)

    @staticmethod
    def _parse_ts(value) -> datetime:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, tz=timezone.utc)
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Transform packet logs into behavioral flow features.")
    parser.add_argument("--input", default=str(TRAINING_CSV), help="Input CSV path of packets or flows")
    parser.add_argument("--output", default=str(TRAINING_CSV), help="Output CSV path for extracted flows")
    args = parser.parse_args()
    frame = pd.read_csv(args.input)
    extractor = FlowFeatureExtractor()
    flows = extractor.packets_to_flows(frame.to_dict(orient="records"))
    flows.to_csv(args.output, index=False)
    print(f"Saved {len(flows)} flows to {args.output}")


if __name__ == "__main__":
    main()
