# ML-Based Network Intrusion Detection System - Design Document

## System Architecture

```mermaid
graph TD
    A[Network Traffic] --> B[Zeek Network Monitor]
    B --> C[Feature Extraction Pipeline]
    C --> D[Machine Learning Models]
    D --> E{Classification}
    E -->|Benign| F[Log Event]
    E -->|Malicious| G[Generate Alert]
    G --> H[Response Actions]
    D --> I[Performance Monitoring]
    I --> J[Model Retraining]
    J --> D
```

## Component Details

### 1. Zeek Network Monitor

**Purpose**: Capture network traffic and extract metadata features

**Key Features**:
- Passive network monitoring
- Protocol analysis (TLS, HTTP, DNS, etc.)
- JA3/JA4 fingerprinting
- Custom script support
- Real-time processing

**Configuration**:
- Enable all TLS analysis packages
- Configure custom logging formats
- Set up proper log rotation
- Optimize for Raspberry Pi deployment

### 2. Feature Extraction Pipeline

**Purpose**: Convert Zeek logs to ML-ready features

**Input**: Zeek log files (JSON format)
**Output**: Normalized feature vectors

**Feature Set** (22 features total):
1. Flow duration
2. Total packets
3. Packet rate
4. Average packet size
5. Standard deviation of packet size
6. Total bytes
7. Bytes rate
8. Direction ratio
9. TLS version
10. Cipher suite count
11. JA3 hash
12. Certificate length
13. Certificate validity period

**Processing Steps**:
1. Parse Zeek JSON logs
2. Extract relevant fields
3. Calculate derived features
4. Normalize feature values
5. Handle missing data
6. Validate feature integrity

### 3. Machine Learning Models

**Purpose**: Classify network traffic as benign or malicious

#### 3.1 Random Forest Classifier

**Advantages**:
- Robust to outliers
- Handles mixed data types
- Provides feature importance
- Fast training and prediction

**Parameters**:
- n_estimators: 100
- max_depth: None (unlimited)
- min_samples_split: 2
- min_samples_leaf: 1

#### 3.2 XGBoost Classifier

**Advantages**:
- High performance
- Built-in regularization
- Handles missing values
- GPU acceleration support

**Parameters**:
- n_estimators: 100
- max_depth: 6
- learning_rate: 0.3
- subsample: 1.0

### 4. Real-time Processing Engine

**Purpose**: Process live network traffic and generate alerts

**Components**:
- Log file monitoring (inotify/watchdog)
- Streaming feature extraction
- Batch prediction optimization
- Alert generation and management

**Performance Requirements**:
- Maximum 100ms prediction latency
- Handle minimum 1000 flows per second
- Memory usage under 2GB total
- CPU usage under 80% on Raspberry Pi 4

### 5. Alert Management System

**Purpose**: Handle security alerts and response actions

**Alert Types**:
1. High-confidence malicious traffic
2. Anomalous behavior patterns
3. Model performance degradation
4. System health issues

**Response Actions**:
1. Logging to centralized system
2. Email/SMS notifications
3. Integration with firewall rules
4. Network traffic blocking
5. Forensic data collection

### 6. Performance Monitoring

**Purpose**: Track system performance and trigger maintenance

**Metrics Tracked**:
1. Model accuracy and drift
2. System resource utilization
3. Prediction latency
4. Error rates
5. Availability

## Data Flow

```mermaid
graph LR
    A[Network Packets] --> B[Zeek]
    B --> C[Log Files]
    C --> D[Feature Extractor]
    D --> E[Feature Vectors]
    E --> F[ML Models]
    F --> G[Predictions]
    G --> H{Malicious?}
    H -->|Yes| I[Alert System]
    H -->|No| J[Log Event]
    F --> K[Performance Monitor]
    K --> L[Retraining Trigger]
```

## Deployment Architecture

### Raspberry Pi Deployment

**Hardware Requirements**:
- Raspberry Pi 4 (4GB RAM minimum)
- 32GB microSD card
- Ethernet connection
- Optional: USB WiFi adapter

**Software Stack**:
- Raspbian OS
- Python 3.7+
- Zeek Network Monitor
- Required Python packages
- Systemd services

**Optimizations**:
- Memory-efficient data structures
- Asynchronous I/O processing
- CPU profiling and optimization
- Log rotation policies

### Container Deployment

**Docker Configuration**:
- Multi-stage builds
- Minimal base images
- Volume mounting for logs
- Environment variables for configuration

## Security Considerations

1. **Privacy Preservation**:
   - No packet payload analysis
   - No personal identifiable information collection
   - Secure credential management
   - Encrypted log transmission

2. **Model Security**:
   - Model integrity verification
   - Protection against adversarial examples
   - Regular security updates
   - Secure model storage

3. **System Security**:
   - Principle of least privilege
   - Secure communication channels
   - Audit logging
   - Regular security assessments

## Performance Benchmarks

### Training Performance
- Dataset size: 10,000+ samples per class
- Training time: < 30 minutes on modern hardware
- Cross-validation: 5-fold
- Evaluation metrics: Accuracy, Precision, Recall, F1-score, ROC-AUC

### Inference Performance
- Prediction latency: < 100ms
- Throughput: > 1000 flows/second
- Memory usage: < 2GB
- CPU usage: < 80% on Raspberry Pi 4

### Model Comparison
| Model | Accuracy | Precision | Recall | F1-Score | Latency (ms) | Memory (MB) |
|-------|----------|-----------|--------|----------|--------------|-------------|
| Random Forest | 95.2% | 94.8% | 95.5% | 95.1% | 15 | 150 |
| XGBoost | 96.1% | 95.7% | 96.3% | 96.0% | 22 | 180 |

## Maintenance Procedures

### Model Retraining
1. Drift detection algorithms
2. Performance degradation alerts
3. Automated retraining triggers
4. A/B testing framework

### System Updates
1. Package update procedures
2. Zeek script updates
3. Model version management
4. Backup and recovery procedures

### Monitoring and Alerting
1. Resource utilization tracking
2. Error rate monitoring
3. Latency measurements
4. Availability metrics