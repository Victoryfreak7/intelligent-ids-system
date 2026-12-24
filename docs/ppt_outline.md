# Presentation Outline

## Slide 1: Title

- Intelligent Intrusion Detection System for Zero-Day Threats

## Slide 2: Problem Statement

- Traditional IDS depends on signatures
- Zero-day attacks evade signature-based detection
- Alert fatigue makes SOC operations harder

## Slide 3: Proposed Solution

- Behavioral profiling using unsupervised learning
- Real-time anomaly scoring
- SOC dashboard for triage

## Slide 4: Architecture

- Data acquisition
- Feature engineering
- ML layer
- Detection engine
- Alert engine
- Dashboard

## Slide 5: Feature Engineering

- Flow duration
- Packets/sec and bytes/sec
- IAT
- TCP/UDP/ICMP
- SYN/ACK/FIN
- Packet variance
- Source/destination behavior

## Slide 6: ML Layer

- KMeans groups normal behavior
- Isolation Forest detects outliers
- Training on normal traffic

## Slide 7: Alert Logic

- LOW: minor deviations
- MEDIUM: suspicious behavior
- HIGH: scans and repeated probes
- CRITICAL: DDoS and brute-force spikes

## Slide 8: SOC Dashboard

- Live traffic graphs
- Anomaly trend line
- Severity filter
- Alert table

## Slide 9: Attack Simulation

- Port scan
- Brute-force
- DDoS spike

## Slide 10: Conclusion

- Unknown threats can be detected behaviorally
- Real-time SOC usability reduces response time

