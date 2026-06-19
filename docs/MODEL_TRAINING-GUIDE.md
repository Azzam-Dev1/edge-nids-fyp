# Comprehensive Zeek-based Machine Learning Intrusion Detection System

## Project Overview

This is a complete, production-ready Network Intrusion Detection System (IDS) that uses machine learning to classify encrypted network traffic as benign or malicious based solely on metadata features (no packet payloads). This system is deployable on a Raspberry Pi and capable of real-time traffic analysis.

## Architecture Overview

### Core Components

1. **Zeek Network Security Monitor** - Traffic capture and metadata extraction
2. **Feature Engineering Pipeline** - Convert Zeek logs to ML-ready features
3. **Machine Learning Models** - Random Forest and XGBoost classifiers
4. **Real-time Processing Engine** - Live traffic analysis and alerting
5. **Alert Management System** - Notification and response handling
6. **Performance Monitoring** - Model comparison and system metrics

## Installation

### Prerequisites

- Python 3.7+
- Zeek Network Security Monitor
- Required Python packages (see [requirements.txt](requirements.txt))

### Setup Instructions

1. Clone this repository
2. Install Zeek following the official documentation: https://docs.zeek.org/en/master/install.html
3. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Configure Zeek with the custom scripts in the [zeek-scripts](zeek-scripts/) directory

## Usage

### Training Models

To train the models with your dataset:

```bash
python train_models.py
```

### Evaluating Models

To evaluate model performance:

```bash
python evaluate_models.py
```

### Running Real-time Detection

To run the real-time intrusion detection system:

```bash
python detect_intrusions.py
```

## Project Structure

```
├── README.md
├── requirements.txt
├── train_models.py
├── evaluate_models.py
├── enhanced_live_detection.py
├── auto_run.py
├── feature_extractor/
│   ├── __init__.py
│   └── traffic_features.py
├── models/
│   ├── __init__.py
│   └── ml_models.py
├── utils/
│   ├── __init__.py
│   └── helpers.py
├── zeek-scripts/
│   └── (Custom Zeek scripts for enhanced feature extraction)
└── data/
    └── (Training and testing datasets)
```

## Features

Our system extracts the following 22 features from network traffic:

1. Flow duration
2. Number of packets sent
3. Number of packets received
4. Average packet size (upload)
5. Average packet size (download)
6. Packet size variance (upload)
7. Packet size variance (download)
8. Total bytes uploaded
9. Total bytes downloaded
10. Upload/download ratio
11. TLS/QUIC handshake version
12. Cipher suite count
13. JA3 fingerprint hash
14. JA4 fingerprint hash
15. Certificate chain length
16. Certificate validity period (days)
17. SNI length
18. Certificate signature algorithm
19. Inter-arrival time statistics
20. Flow start time (hour of day)
21. Flow duration percentiles
22. Packet burst patterns

## Models

We implement two machine learning models for comparison:

1. **Random Forest Classifier**
2. **XGBoost Classifier**

Both models are optimized for performance and accuracy in detecting network intrusions.

## Performance Requirements

- Maximum 100ms prediction latency
- Handle minimum 1000 flows per second
- Memory usage under 2GB total
- CPU usage under 80% on Raspberry Pi 4

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
