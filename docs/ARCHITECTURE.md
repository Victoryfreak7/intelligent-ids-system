# Architecture

## SOC-oriented design

The system follows the exact layered pipeline requested:

1. Data Acquisition Layer
   - Live packet capture with Scapy in promiscuous mode.
   - PCAP replay and simulation fallback for labs and demos.
2. Feature Engineering Layer
   - Packets are aggregated into source-destination-protocol flows.
   - Features: flow duration, packets/sec, bytes/sec, inter-arrival time, protocol, SYN/ACK/FIN ratios, packet length variance, and source/destination behavior.
   - `MinMaxScaler` normalizes values before inference.
3. Machine Learning Layer
   - K-Means builds behavioral profiles of normal traffic.
   - Isolation Forest produces anomaly scores without needing attack labels.
4. Detection and Decision Engine
   - Combined score = `0.65 * normalized Isolation Forest score + 0.35 * normalized cluster distance`.
   - Severity mapping reduces alert fatigue.
5. SOC Dashboard
   - Real-time metrics, trend graphs, clustering view, and triage-ready alert table.

## Real-world reasoning

- Unsupervised learning is used because zero-day attacks are unknown by definition and cannot be exhaustively labeled beforehand.
- K-Means provides analyst-friendly behavior grouping. Clusters represent regular usage patterns instead of attack types.
- Isolation Forest is effective because unusual observations are easier to isolate with fewer random splits.
- Severity scoring combines ML output with heuristic evidence such as multi-port access, SSH concentration, and SYN-heavy spikes.
