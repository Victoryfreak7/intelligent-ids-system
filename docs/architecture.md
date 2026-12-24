# IDS Architecture

## Flow

1. **Data Acquisition Layer**
   - Captures packets using Scapy in promiscuous mode.
   - Falls back to synthetic PCAP-like streams for demo and testing.

2. **Feature Engineering Layer**
   - Aggregates packets into flows.
   - Extracts duration, packets/sec, bytes/sec, inter-arrival time, protocol flags, packet variance, and host behavior.
   - Normalizes values with `MinMaxScaler`.

3. **Machine Learning Layer**
   - `KMeans` clusters traffic into behavior groups.
   - `IsolationForest` scores how isolated a sample is from normal behavior.
   - Both models are trained on normal traffic only.

4. **Detection Engine**
   - Combines cluster distance and isolation score.
   - Produces a single anomaly score.

5. **Alert Engine**
   - Converts anomaly score into `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`.
   - Attaches source, destination, protocol, timestamp, and triage hints.

6. **SOC Dashboard**
   - Shows live traffic volume.
   - Highlights critical alerts.
   - Supports severity filtering and anomaly trend visualization.

## Zero-day perspective

This design does not depend on signatures. It watches for behavioral drift, which is the key requirement for unknown attacks.

