# Privacy-Preserving Edge NIDS via Encrypted Traffic Analysis (ETA)

An open-source, hardware-agnostic Edge Network Intrusion Detection System (NIDS) deployed on a Raspberry Pi 4. This system utilizes Zeek and an ensemble Machine Learning model (XGBoost & Random Forest) to detect advanced threats in fully encrypted network traffic without ever decrypting the payload.

## The "Going Dark" Problem
With over 95% of modern web traffic encrypted via TLS/HTTPS, traditional Deep Packet Inspection (DPI) is functionally blind. This project introduces an **Active Edge IPS** that infers malicious behavior (DoS, Port Scanning, Botnet C2) purely from flow statistics and TLS handshake metadata.

## Core Architecture
This system is designed to operate out-of-band via a Cisco Switch SPAN port, ensuring zero latency impact on production traffic.

* **Ingestion:** Raspberry Pi 4 (`eth0` in promiscuous mode) capturing mirrored SPAN traffic.
* **Metadata Extraction:** Zeek generates real-time `conn.log` and `ssl.log` flow summaries.
* **Feature Engineering:** Extracts 31 statistical features per flow, leveraging **JA3/JA4 Fingerprinting** to profile client TLS stacks blindly.
* **Inference:** An XGBoost/Random Forest ensemble classifier running at ~40ms latency.
* **Mitigation:** Automated root-level `iptables` injection to sever malicious physical connections.

![System Workflow Architecture](system_workflow.png)
## Deployment (Hardware Node)
This system is fully containerized and designed for edge deployment on ARM64 architecture.

```bash
# 1. Clone the repository
git clone https://github.com/Azzam-Dev1/edge-nids-fyp.git
cd edge-eta-nids

# 2. Deploy the privileged edge container
sudo docker compose up --build 
```

## 📊 Performance Metrics
Trained against CICIDS-2017 and custom isolated malware lab captures:
* **Accuracy:** 94.2% Ensemble Confidence
* **Inference Latency:** 38ms (Optimized for ARM64)
* **Memory Footprint:** < 100MB

> 📘 *For a detailed breakdown of our 22 extracted features, training scripts, and ML performance metrics, please see our [Machine Learning Pipeline Documentation](docs/MODEL_TRAINING-GUIDE.md).*

## 💻 Tech Stack
* **Networking:** Zeek, Cisco IOS, `iptables`, SPAN/Promiscuous Mode
* **Machine Learning:** Scikit-Learn, XGBoost, Pandas
* **Backend & UI:** Python 3.10, Streamlit, Docker
