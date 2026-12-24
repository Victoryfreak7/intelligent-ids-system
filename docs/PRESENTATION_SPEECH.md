# Presentation Speech

Good morning. Our project is an Intelligent Intrusion Detection System designed to detect zero-day threats using behavior analysis from a Security Operations Center perspective.

The core problem is that traditional IDS tools rely heavily on static signatures. They work well for known threats, but they struggle with unknown attacks, create too many false positives, and often do not present information in a way that helps SOC analysts act quickly.

To solve this, we built a layered anomaly detection pipeline. In the data acquisition layer, the system captures packets using Scapy in promiscuous mode. If live capture is not feasible, the project can replay PCAP files or run a realistic traffic simulator.

Next, raw packets are transformed into behavioral flows. We extract features such as flow duration, packets per second, bytes per second, inter-arrival time, TCP flag ratios, packet length variance, and source-destination behavior. These features are then normalized using MinMax scaling.

In the machine learning layer, we use a dual unsupervised design. K-Means clusters represent normal traffic behavior patterns. Isolation Forest scores how anomalous a flow is. Isolation Forest works well here because abnormal observations are fewer and more isolated, so they can be separated with fewer random splits.

The detection engine combines both model outputs into a single anomaly score. Then the alert engine maps that score into four SOC-friendly severity levels: low, medium, high, and critical. We also use heuristics to recognize behavioral patterns such as port scanning, brute-force attempts, and DDoS spikes.

To improve usability, we built a real-time Flask dashboard. It shows packets per second, bytes per second, anomaly trends, behavior cluster output, and a severity-filtered alert table. Critical alerts are highlighted so analysts can triage faster.

For evaluation, we simulated normal traffic along with unknown attack-like behaviors. The system successfully detected deviations without relying on signatures, which demonstrates its suitability for zero-day detection. Compared with signature-based IDS, it is more adaptive and better aligned with modern SOC operations.

In future work, we can add an autoencoder for deep anomaly detection, integrate Zero Trust response policies, and add authentication and role-based access control to the dashboard.

Thank you.
