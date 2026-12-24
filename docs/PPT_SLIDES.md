# PPT Slides Content

## Slide 1: Title
- Intelligent Intrusion Detection System for Detecting Zero-Day Threats using Behavior Analysis
- A Machine Learning Approach to Continuous Network Anomaly Profiling with SOC Dashboard Integration

## Slide 2: Problem Statement
- Traditional IDS relies on static signatures
- Zero-day threats bypass rule-based engines
- High false positives create alert fatigue
- SOC analysts need real-time, usable visibility

## Slide 3: Objectives
- Learn normal traffic behavior dynamically
- Detect unknown deviations using unsupervised ML
- Prioritize alerts using severity scoring
- Deliver a SOC-ready real-time dashboard

## Slide 4: Proposed Architecture
- Data acquisition with Scapy / PCAP replay / simulation
- Flow-based feature engineering and normalization
- K-Means + Isolation Forest dual-model design
- Detection engine, alert engine, Flask dashboard

## Slide 5: Data Acquisition Layer
- Promiscuous packet capture using Scapy
- Alternative PCAP streaming for reproducibility
- Lab-safe traffic simulator for demonstrations

## Slide 6: Feature Engineering Layer
- Flow duration
- Packets/sec and bytes/sec
- IAT mean and variance
- TCP flag ratios
- Packet length variance
- Source/destination behavior

## Slide 7: Why Unsupervised Learning
- Zero-day traffic is unlabeled
- Normal traffic can be learned continuously
- K-Means finds baseline behavior groups
- Isolation Forest isolates rare observations quickly

## Slide 8: Dual Model Design
- K-Means builds behavior clusters
- Isolation Forest calculates anomaly likelihood
- Combined scoring improves robustness and reduces false positives

## Slide 9: Detection and Severity Logic
- Low: minor deviation
- Medium: suspicious repeated access
- High: port scanning style activity
- Critical: DDoS or brute-force spike

## Slide 10: SOC Dashboard
- Live packets/sec and bytes/sec
- Anomaly trend over time
- Cluster transition visualization
- Severity-filtered alert triage table

## Slide 11: Attack Simulations
- Port scan
- Brute-force SSH attempts
- SYN-heavy DDoS traffic spike
- Unknown pattern detection through behavior deviation

## Slide 12: Evaluation
- High detection rate for simulated unknown attacks
- Reduced analyst noise via severity thresholds
- Better adaptability than signature IDS

## Slide 13: Research Gaps Addressed
- Zero-day detection
- Alert fatigue reduction
- SOC usability and operational visualization

## Slide 14: Future Enhancements
- Autoencoder deep anomaly detector
- Zero Trust enforcement integration
- Dashboard authentication and RBAC

## Slide 15: Conclusion
- Behavioral IDS improves resilience to novel threats
- SOC-friendly interface supports operational response
- Project is deployment-ready for lab and demo environments
