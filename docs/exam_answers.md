# Exam Answers

## 10-Mark Answer

An Intelligent Intrusion Detection System for zero-day threat detection learns normal network behavior instead of relying on static signatures. The system begins with a data acquisition layer that captures live packets using Scapy or simulates traffic when live capture is unavailable. In the feature engineering stage, packets are aggregated into flows and converted into behavioral attributes such as flow duration, packets per second, bytes per second, inter-arrival time, protocol flags, packet length variance, and source or destination behavior. These features are normalized using MinMaxScaler.

The machine learning layer uses two unsupervised models. KMeans groups flows into behavior clusters, helping define patterns of normal activity. Isolation Forest then scores anomalies by identifying samples that require fewer splits to isolate. Since zero-day attacks are unknown and may not match any signature, unsupervised learning is appropriate because the model can learn baseline behavior without labeled attack data.

The detection engine combines cluster distance and anomaly score into a unified risk value. Alerts are categorized into LOW, MEDIUM, HIGH, and CRITICAL severities. The system also includes a real-time SOC dashboard that displays traffic volume, anomaly trends, and intrusion logs, enabling practical analyst triage. This design reduces false positives, supports zero-day detection, and improves operational usability.

## 15-Mark Answer

Traditional IDS solutions depend on known attack signatures and therefore fail when adversaries use new exploits, polymorphic payloads, or stealthy behavioral changes. To overcome this limitation, the proposed Intelligent Intrusion Detection System uses behavior analysis and unsupervised machine learning to detect zero-day threats in real time.

The architecture starts with the data acquisition layer. It captures live packets through Scapy in promiscuous mode. If live capture is not possible, the system can simulate PCAP-like traffic streams for testing and demonstration. The captured packets are then sent to the feature engineering layer, where raw packets are aggregated into flows. This layer extracts meaningful behavioral attributes such as flow duration, packets per second, bytes per second, inter-arrival time, TCP/UDP/ICMP protocol indicators, SYN/ACK/FIN flags, packet length variance, and source-destination communication patterns. The features are normalized using MinMaxScaler so that the machine learning models can process them consistently.

The machine learning layer uses a dual unsupervised design. KMeans performs behavioral profiling by discovering clusters of normal traffic. Each cluster represents a communication pattern, such as web browsing, DNS queries, or internal service traffic. Isolation Forest complements this by measuring how easily a sample can be isolated from the rest of the data. The fewer splits required, the more abnormal the sample is considered. This is especially suitable for zero-day detection because the model does not need predefined attack labels.

The detection and decision engine combines the outputs of both models. A weighted anomaly score is computed using cluster distance and Isolation Forest score. The score is then mapped to severity levels. LOW indicates a minor deviation, MEDIUM indicates suspicious but not critical behavior, HIGH indicates patterns such as port scanning or repeated probing, and CRITICAL indicates extreme anomalies such as DDoS spikes or brute-force attempts. This severity logic helps reduce alert fatigue by preventing all deviations from being treated equally.

For operational visibility, the system includes a SOC dashboard built with Flask and Chart.js. The dashboard presents real-time traffic graphs, anomaly trends, a severity-filtered alert table, and visually highlighted critical events. This gives analysts immediate situational awareness and supports rapid triage. The dashboard can be extended with WebSockets, authentication, and zero-trust integration for enterprise deployment.

Overall, the system addresses three major research gaps: zero-day detection through behavioral learning, alert fatigue reduction through intelligent severity scoring, and SOC usability through real-time visualization. It is therefore a practical and enterprise-oriented intrusion detection solution.

