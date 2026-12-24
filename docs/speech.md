# Presentation Speech

Good morning everyone.

Today I am presenting an Intelligent Intrusion Detection System designed from a Security Operations Center perspective.

Traditional IDS solutions depend heavily on signatures. That means they are effective against known threats, but they struggle with zero-day attacks, new payloads, and attack variations that have never been seen before.

Our system solves this by learning normal network behavior dynamically. It captures packets, engineers flow-based behavior features, and uses unsupervised machine learning to identify deviations.

The detection pipeline has two core models. First, KMeans groups traffic into behavioral clusters so we can understand what normal communication patterns look like. Second, Isolation Forest scores how unusual each flow is by checking how easily it can be isolated from the rest of the data.

These outputs are combined into a single anomaly score. That score is then mapped to four severity levels: LOW, MEDIUM, HIGH, and CRITICAL. This helps reduce alert fatigue by focusing analysts on the most meaningful events.

For SOC usability, we built a real-time Flask dashboard. It shows packets per second, bytes per second, anomaly trends, and an alert table with severity-based triage. Critical alerts are visually emphasized so that an analyst can immediately spot urgent incidents.

We also simulate practical attack scenarios such as port scanning, brute-force attempts, and DDoS spikes. This demonstrates that the system can detect unknown threats based on behavior rather than signatures.

In conclusion, this IDS is designed for enterprise-style monitoring, zero-day resilience, and analyst-friendly response.

Thank you.

