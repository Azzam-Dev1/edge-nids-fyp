# Zeek Scripts for ML-based Network Intrusion Detection System

This directory contains custom Zeek scripts that enhance the feature extraction capabilities of the ML-based IDS.

## Required Zeek Packages

1. **JA3 Fingerprinting**: https://github.com/salesforce/ja3
2. **Zeek Package Manager**: For installing additional packages

## Custom Scripts

### 1. JA4 Fingerprinting (`ja4.zeek`)

Implementation of JA4 fingerprinting for enhanced TLS analysis.

### 2. Enhanced TLS Metadata (`tls-enhanced.zeek`)

Extended TLS metadata extraction including:
- Certificate chain analysis
- Cipher suite enumeration
- TLS version tracking
- Session resumption detection

### 3. Flow Analysis (`flow-analysis.zeek`)

Advanced flow analysis capabilities:
- Packet size variance calculations
- Flow duration precision tracking
- Burst pattern detection
- Direction ratio computation

### 4. Custom Logging (`ml-logs.zeek`)

Custom log formats optimized for ML pipeline consumption:
- JSON output format
- Feature-complete records
- Minimal processing requirements

## Installation

1. Install Zeek following the official documentation: https://docs.zeek.org/en/master/install.html
2. Install required packages:
   ```bash
   zkg install ja3
   ```
3. Copy custom scripts to Zeek's local site directory:
   ```bash
   cp *.zeek /usr/local/zeek/share/zeek/site/
   ```
4. Add scripts to Zeek configuration:
   ```bash
   echo "@load ja3" >> /usr/local/zeek/share/zeek/site/local.zeek
   echo "@load ./ja4.zeek" >> /usr/local/zeek/share/zeek/site/local.zeek
   ```

## Usage

Run Zeek with enhanced logging:
```bash
zeek -C -r traffic.pcap local
```

For real-time monitoring:
```bash
zeek -i eth0 local
```

## Log Output

The scripts generate the following log files optimized for ML processing:
- `ml_features.log`: Primary feature set for ML models
- `tls_features.log`: Extended TLS metadata
- `flow_stats.log`: Flow-level statistics

Each log file is formatted as JSON for easy parsing by the ML pipeline.