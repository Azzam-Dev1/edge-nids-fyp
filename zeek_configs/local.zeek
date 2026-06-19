# Main Zeek configuration for ML-based Network Intrusion Detection System

# Load base frameworks
@load base/frameworks/notice
@load base/frameworks/logging
@load base/frameworks/cluster

# Load JA3 package for TLS fingerprinting
@load packages/ja3

# Load community ID for flow correlation
@load packages/zeek-community-id

# Load custom scripts
@load ./ja3_fingerprinting.zeek
@load ./enhanced_logging.zeek
@load ./tls_analysis.zeek
@load ./custom_features.zeek

# Logging configuration
redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_EPOCH;
redef Log::default_writer = Log::WRITER_ASCII;

# Enable all protocols
@load base/protocols

# Network monitoring configuration
redef PacketFilter::enable_auto_protocol_detection = T;

# Performance tuning
redef LogBuffer::flush_interval = 5sec;
redef LogBuffer::flush_threshold = 500;

# Cluster configuration (for distributed setups)
redef Cluster::node = "standalone";
redef Cluster::manager_topic = "zeek-manager";
redef Cluster::proxy_topic = "zeek-proxy";
redef Cluster::worker_topic = "zeek-worker";

# Site-specific configuration
@load ./site/local.zeek