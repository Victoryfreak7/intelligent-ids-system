"""Feature engineering for flow-based behavioral intrusion detection."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Iterable, List, Tuple

import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler


FEATURE_COLUMNS = [
    "flow_duration",
    "packets_per_sec",
    "bytes_per_sec",
    "iat_mean",
    "iat_std",
    "protocol_tcp",
    "protocol_udp",
    "protocol_icmp",
    "syn_count",
    "ack_count",
    "fin_count",
    "packet_length_variance",
    "src_ip_count",
    "dst_ip_count",
    "dst_port_count",
    "unique_ports_per_src",
    "unique_srcs_per_dst",
    "unique_dsts_per_src",
]


def _protocol_one_hot(protocol: str) -> Tuple[int, int, int]:
    protocol = (protocol or "").upper()
    return int(protocol == "TCP"), int(protocol == "UDP"), int(protocol == "ICMP")


def aggregate_flows(packet_records: Iterable[Dict[str, object]], window_seconds: float = 10.0) -> pd.DataFrame:
    """Aggregate packets into behavioral flows.

    We use a practical SOC-friendly approximation: packets are grouped by
    source, destination, destination port, and protocol in a rolling time window.
    """

    packets = pd.DataFrame(list(packet_records))
    if packets.empty:
        return pd.DataFrame(columns=FEATURE_COLUMNS)

    packets["timestamp"] = pd.to_numeric(packets["timestamp"], errors="coerce")
    packets = packets.dropna(subset=["timestamp", "src_ip", "dst_ip", "protocol"])
    if packets.empty:
        return pd.DataFrame(columns=FEATURE_COLUMNS)

    packets = packets.sort_values("timestamp")
    packets["time_bucket"] = (packets["timestamp"] // window_seconds).astype(int)
    packets["flow_key"] = (
        packets["src_ip"].astype(str)
        + "|"
        + packets["dst_ip"].astype(str)
        + "|"
        + packets["protocol"].astype(str)
        + "|"
        + packets["time_bucket"].astype(str)
    )

    rows: List[Dict[str, float]] = []
    for flow_key, flow in packets.groupby("flow_key"):
        flow = flow.sort_values("timestamp")
        start_time = float(flow["timestamp"].iloc[0])
        end_time = float(flow["timestamp"].iloc[-1])
        duration = max(end_time - start_time, 1e-3)
        packet_count = float(len(flow))
        total_bytes = float(flow["length"].fillna(0).sum())
        iats = np.diff(flow["timestamp"].to_numpy(dtype=float))
        iat_mean = float(np.mean(iats)) if len(iats) else 0.0
        iat_std = float(np.std(iats)) if len(iats) else 0.0
        tcp, udp, icmp = _protocol_one_hot(str(flow["protocol"].iloc[0]))
        syn_count = float(flow.get("syn", 0).fillna(0).sum())
        ack_count = float(flow.get("ack", 0).fillna(0).sum())
        fin_count = float(flow.get("fin", 0).fillna(0).sum())
        packet_length_variance = float(flow["length"].fillna(0).var(ddof=0) if len(flow) > 1 else 0.0)

        src_ip = str(flow["src_ip"].iloc[0])
        dst_ip = str(flow["dst_ip"].iloc[0])
        src_ip_count = float((packets["src_ip"] == src_ip).sum())
        dst_ip_count = float((packets["dst_ip"] == dst_ip).sum())
        dst_port = int(flow["dst_port"].fillna(0).mode().iloc[0]) if "dst_port" in flow and not flow["dst_port"].dropna().empty else 0
        dst_port_count = float((flow["dst_port"].fillna(-1).astype(int) == dst_port).sum())
        unique_ports_per_src = float(packets.loc[packets["src_ip"] == src_ip, "dst_port"].nunique())
        unique_srcs_per_dst = float(packets.loc[packets["dst_ip"] == dst_ip, "src_ip"].nunique())
        unique_dsts_per_src = float(packets.loc[packets["src_ip"] == src_ip, "dst_ip"].nunique())

        rows.append(
            {
                "flow_duration": duration,
                "packets_per_sec": packet_count / duration,
                "bytes_per_sec": total_bytes / duration,
                "iat_mean": iat_mean,
                "iat_std": iat_std,
                "protocol_tcp": tcp,
                "protocol_udp": udp,
                "protocol_icmp": icmp,
                "syn_count": syn_count,
                "ack_count": ack_count,
                "fin_count": fin_count,
                "packet_length_variance": packet_length_variance,
                "src_ip_count": src_ip_count,
                "dst_ip_count": dst_ip_count,
                "dst_port_count": dst_port_count,
                "unique_ports_per_src": unique_ports_per_src,
                "unique_srcs_per_dst": unique_srcs_per_dst,
                "unique_dsts_per_src": unique_dsts_per_src,
            }
        )

    return pd.DataFrame(rows, columns=FEATURE_COLUMNS).fillna(0.0)


def fit_scaler(features: pd.DataFrame) -> MinMaxScaler:
    scaler = MinMaxScaler()
    scaler.fit(features[FEATURE_COLUMNS].astype(float))
    return scaler


def scale_features(features: pd.DataFrame, scaler: MinMaxScaler) -> pd.DataFrame:
    scaled = scaler.transform(features[FEATURE_COLUMNS].astype(float))
    return pd.DataFrame(scaled, columns=FEATURE_COLUMNS, index=features.index)


def make_feature_frame(packet_records: Iterable[Dict[str, object]], scaler: MinMaxScaler | None = None) -> pd.DataFrame:
    """Aggregate and optionally scale a packet batch."""

    flows = aggregate_flows(packet_records)
    if flows.empty:
        return flows
    if scaler is not None:
        flows = scale_features(flows, scaler)
    return flows
