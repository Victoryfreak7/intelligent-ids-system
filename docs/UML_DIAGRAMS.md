# UML Diagrams

## Architecture Diagram

```mermaid
graph TD
    A[Packet Sniffer / PCAP Replay / Simulator] --> B[Feature Extractor]
    B --> C[MinMaxScaler]
    C --> D[K-Means Behavioral Profiler]
    C --> E[Isolation Forest Anomaly Scorer]
    D --> F[Detection Decision Engine]
    E --> F
    F --> G[Alert Engine]
    G --> H[SOC Dashboard]
    F --> I[Flow Store / Metrics Store]
    I --> H
```

## Flowchart

```mermaid
flowchart TD
    S[Start Stream] --> P[Capture or Simulate Packets]
    P --> F[Aggregate into Flows]
    F --> N[Normalize Features]
    N --> K[Assign K-Means Cluster]
    N --> I[Compute Isolation Score]
    K --> D[Blend Scores]
    I --> D
    D --> Q{Severity?}
    Q -->|Low| L[Log Low Alert]
    Q -->|Medium| M[Queue Analyst Review]
    Q -->|High| H[Escalate Recon / Intrusion]
    Q -->|Critical| C[Trigger SOC Priority Response]
    L --> X[Update Dashboard]
    M --> X
    H --> X
    C --> X
```

## Class Diagram

```mermaid
classDiagram
    class PacketSniffer {
      +stream_live()
      +stream_pcap()
      +stream_simulated()
    }
    class FlowFeatureExtractor {
      +packets_to_flows()
      +fit_scaler()
      +transform()
    }
    class ModelTrainer {
      +build_baseline_dataset()
      +train()
      +save()
    }
    class AnomalyDetector {
      +score_flows()
    }
    class AlertEngine {
      +build_alerts()
    }
    class IdsPipeline {
      +start()
      +stop()
      +process_batch()
    }
    PacketSniffer --> IdsPipeline
    FlowFeatureExtractor --> ModelTrainer
    FlowFeatureExtractor --> AnomalyDetector
    AnomalyDetector --> IdsPipeline
    AlertEngine --> IdsPipeline
```
