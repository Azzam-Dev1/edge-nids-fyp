#!/bin/bash

# Zeek Installation Script for ML-Based Network Intrusion Detection System
# Supports Ubuntu/Debian, CentOS/RHEL, and Raspberry Pi OS

set -e  # Exit on any error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Logging function
log() {
    echo -e "${GREEN}[$(date +'%Y-%m-%d %H:%M:%S')]${NC} $1"
}

error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

warn() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

# Detect OS
detect_os() {
    if [[ -f /etc/debian_version ]]; then
        OS_FAMILY="debian"
        if [[ -f /etc/os-release ]]; then
            . /etc/os-release
            OS_NAME=$NAME
            OS_VERSION=$VERSION_ID
        fi
    elif [[ -f /etc/redhat-release ]]; then
        OS_FAMILY="redhat"
        OS_NAME=$(cat /etc/redhat-release | cut -d' ' -f1)
        OS_VERSION=$(cat /etc/redhat-release | grep -oE '[0-9]+\.[0-9]+' | head -1)
    else
        error "Unsupported operating system"
        exit 1
    fi
    
    log "Detected OS: $OS_NAME $OS_VERSION ($OS_FAMILY)"
}

# Install dependencies
install_dependencies() {
    log "Installing system dependencies..."
    
    if [[ $OS_FAMILY == "debian" ]]; then
        # Update package list
        sudo apt-get update
        
        # Install build dependencies
        sudo apt-get install -y cmake make gcc g++ flex bison libpcap-dev libssl-dev \
            python3 python3-dev swig zlib1g-dev libcurl4-openssl-dev libjansson-dev \
            wget git curl jq
        
        # Install additional packages for Raspberry Pi
        if [[ $(uname -m) == "armv7l" ]] || [[ $(uname -m) == "aarch64" ]]; then
            log "Raspberry Pi detected, installing ARM-specific packages..."
            sudo apt-get install -y build-essential libsystemd-dev
        fi
        
    elif [[ $OS_FAMILY == "redhat" ]]; then
        # Install EPEL repository if needed
        if [[ $OS_NAME == "CentOS" ]] || [[ $OS_NAME == "Red Hat" ]]; then
            sudo yum install -y epel-release
        fi
        
        # Install build dependencies
        sudo yum groupinstall -y "Development Tools"
        sudo yum install -y cmake make gcc gcc-c++ flex bison libpcap-devel openssl-devel \
            python3 python3-devel swig zlib-devel libcurl-devel jansson-devel \
            wget git curl jq
    fi
    
    log "System dependencies installed successfully"
}

# Download and compile Zeek
install_zeek() {
    log "Downloading and compiling Zeek..."
    
    # Create working directory
    WORK_DIR="/tmp/zeek-install"
    mkdir -p $WORK_DIR
    cd $WORK_DIR
    
    # Download Zeek source
    ZEEK_VERSION="5.0.8"  # Latest stable version
    ZEEK_URL="https://github.com/zeek/zeek/releases/download/v${ZEEK_VERSION}/zeek-${ZEEK_VERSION}.tar.gz"
    
    log "Downloading Zeek ${ZEEK_VERSION}..."
    if ! wget $ZEEK_URL; then
        error "Failed to download Zeek"
        exit 1
    fi
    
    # Extract archive
    tar -xzf zeek-${ZEEK_VERSION}.tar.gz
    cd zeek-${ZEEK_VERSION}
    
    # Configure build
    log "Configuring Zeek build..."
    ./configure --prefix=/opt/zeek
    
    # Compile (using all available cores)
    log "Compiling Zeek (this may take 30+ minutes)..."
    make -j$(nproc)
    
    # Install
    log "Installing Zeek..."
    sudo make install
    
    # Add to PATH
    echo 'export PATH="/opt/zeek/bin:$PATH"' | sudo tee -a /etc/profile.d/zeek.sh
    export PATH="/opt/zeek/bin:$PATH"
    
    # Verify installation
    if command -v zeek &> /dev/null; then
        log "Zeek installed successfully"
        zeek --version
    else
        error "Zeek installation failed"
        exit 1
    fi
    
    # Clean up
    cd /
    rm -rf $WORK_DIR
}

# Install Zeek packages
install_zeek_packages() {
    log "Installing Zeek packages..."
    
    # Initialize package manager
    log "Initializing Zeek package manager..."
    sudo /opt/zeek/bin/zkg autoconfig
    
    # Install JA3 package for TLS fingerprinting
    log "Installing JA3 package..."
    sudo /opt/zeek/bin/zkg install zeek-community-packages/ja3
    
    # Install other useful packages
    log "Installing additional packages..."
    sudo /opt/zeek/bin/zkg install zeek-community-packages/zeek-community-id
    
    log "Zeek packages installed successfully"
}

# Configure Zeek
configure_zeek() {
    log "Configuring Zeek..."
    
    # Create log directory with proper permissions
    sudo mkdir -p /opt/zeek/logs
    sudo chown -R $(whoami) /opt/zeek/logs
    
    # Create custom scripts directory
    mkdir -p /opt/zeek/share/zeek/site/custom
    
    # Configure local.zeek
    cat > /opt/zeek/share/zeek/site/local.zeek << 'EOF'
# Custom local site policy for ML-based IDS
@load base/frameworks/notice
@load base/frameworks/logging

# Load JA3 package for TLS fingerprinting
@load packages/ja3

# Load community ID for flow correlation
@load packages/zeek-community-id

# Custom logging configuration
redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_EPOCH;
redef Log::default_writer = Log::WRITER_ASCII;

# Enable all protocols
@load base/protocols

# Custom feature extraction scripts
@load ./custom/tls_features
@load ./custom/flow_features
@load ./custom/alert_features

# Network monitoring configuration
redef PacketFilter::enable_auto_protocol_detection = T;
EOF

    log "Zeek configured successfully"
}

# Create custom Zeek scripts
create_custom_scripts() {
    log "Creating custom Zeek scripts..."
    
    # Create custom scripts directory
    CUSTOM_DIR="/opt/zeek/share/zeek/site/custom"
    mkdir -p $CUSTOM_DIR
    
    # Create TLS features script
    cat > $CUSTOM_DIR/tls_features.zeek << 'EOF'
# TLS feature extraction for ML-based IDS
module TLSFeatures;

export {
    redef enum Log::ID += { LOG };
    
    type Info: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        version: string &log &optional;
        cipher: string &log &optional;
        ja3: string &log &optional;
        ja3s: string &log &optional;
        server_name: string &log &optional;
        validity_period: interval &log &optional;
        cert_chain_length: count &log &optional;
    };
}

event ssl_established(c: connection, version: string, cipher: string) {
    local info: TLSFeatures::Info;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    info$version = version;
    info$cipher = cipher;
    
    # Add JA3 fingerprint if available
    if ( c$ssl?$ja3 ) {
        info$ja3 = c$ssl$ja3;
    }
    
    # Add JA3S fingerprint if available
    if ( c$ssl?$ja3s ) {
        info$ja3s = c$ssl$ja3s;
    }
    
    # Add server name if available
    if ( c$ssl?$server_name ) {
        info$server_name = c$ssl$server_name;
    }
    
    Log::write(TLSFeatures::LOG, info);
}

event x509_certificate(c: connection, is_orig: bool, cert: X509::Certificate, chain_idx: count) {
    # Extract certificate features
    local info: TLSFeatures::Info;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    
    # Certificate validity period
    if ( cert?$not_valid_before && cert?$not_valid_after ) {
        info$validity_period = cert$not_valid_after - cert$not_valid_before;
    }
    
    # Certificate chain length
    info$cert_chain_length = chain_idx + 1;
    
    Log::write(TLSFeatures::LOG, info);
}
EOF
    
    # Create flow features script
    cat > $CUSTOM_DIR/flow_features.zeek << 'EOF'
# Flow feature extraction for ML-based IDS
module FlowFeatures;

export {
    redef enum Log::ID += { LOG };
    
    type Info: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        proto: string &log;
        service: string &log &optional;
        duration: interval &log;
        orig_bytes: count &log;
        resp_bytes: count &log;
        orig_pkts: count &log;
        resp_pkts: count &log;
        conn_state: string &log;
        local_orig: bool &log;
        local_resp: bool &log;
        missed_bytes: count &log;
        history: string &log &optional;
        orig_cc: string &log &optional;
        resp_cc: string &log &optional;
    };
}

event connection_state_remove(c: connection) {
    local info: FlowFeatures::Info;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    info$proto = c$proto;
    info$duration = c$duration;
    info$orig_bytes = c$orig_size;
    info$resp_bytes = c$resp_size;
    info$orig_pkts = c$orig_pkts;
    info$resp_pkts = c$resp_pkts;
    info$conn_state = c$conn_state;
    info$local_orig = c$local_orig;
    info$local_resp = c$local_resp;
    info$missed_bytes = c$missed_bytes;
    
    # Add service if available
    if ( c?$service ) {
        info$service = c$service;
    }
    
    # Add history if available
    if ( c?$history ) {
        info$history = c$history;
    }
    
    # Add country codes if available
    if ( c?$orig_cc ) {
        info$orig_cc = c$orig_cc;
    }
    if ( c?$resp_cc ) {
        info$resp_cc = c$resp_cc;
    }
    
    Log::write(FlowFeatures::LOG, info);
}
EOF
    
    # Create alert features script
    cat > $CUSTOM_DIR/alert_features.zeek << 'EOF'
# Alert feature extraction for ML-based IDS
module AlertFeatures;

export {
    redef enum Log::ID += { LOG };
    
    type Info: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        alert_type: string &log;
        confidence: double &log;
        severity: string &log;
        msg: string &log;
        sub_msg: string &log &optional;
        src_addr: addr &log;
        dst_addr: addr &log;
        src_port: port &log;
        dst_port: port &log;
    };
}

event zeek_init() {
    Log::create_stream(AlertFeatures::LOG, [$columns=Info, $path="ml_alerts"]);
}

# Function to log ML-based alerts
function log_ml_alert(c: connection, alert_type: string, confidence: double, 
                     severity: string, msg: string, sub_msg: string) {
    local info: AlertFeatures::Info;
    info$ts = c$start_time;
    info$uid = c$uid;
    info$id = c$id;
    info$alert_type = alert_type;
    info$confidence = confidence;
    info$severity = severity;
    info$msg = msg;
    info$sub_msg = sub_msg;
    info$src_addr = c$id$orig_h;
    info$dst_addr = c$id$resp_h;
    info$src_port = c$id$orig_p;
    info$dst_port = c$id$resp_p;
    
    Log::write(AlertFeatures::LOG, info);
}
EOF
    
    log "Custom Zeek scripts created successfully"
}

# Setup systemd service
setup_systemd_service() {
    log "Setting up systemd service..."
    
    # Create systemd service file
    cat > /tmp/zeek.service << 'EOF'
[Unit]
Description=Zeek Network Security Monitor
After=network.target

[Service]
Type=forking
User=zeek
Group=zeek
ExecStart=/opt/zeek/bin/zeekctl deploy
ExecReload=/opt/zeek/bin/zeekctl reload
ExecStop=/opt/zeek/bin/zeekctl stop
Restart=on-failure
WorkingDirectory=/opt/zeek

[Install]
WantedBy=multi-user.target
EOF

    # Create zeek user and group
    sudo useradd -r -s /bin/false zeek 2>/dev/null || true
    
    # Set proper ownership
    sudo chown -R zeek:zeek /opt/zeek
    
    # Install service
    sudo mv /tmp/zeek.service /etc/systemd/system/zeek.service
    sudo systemctl daemon-reload
    
    log "Systemd service configured"
}

# Setup network interface monitoring
setup_network_monitoring() {
    log "Setting up network interface monitoring..."
    
    # Initialize ZeekControl
    sudo -u zeek /opt/zeek/bin/zeekctl install
    
    # Configure network interface (default to eth0, can be changed)
    INTERFACE=${1:-eth0}
    
    # Update node configuration
    cat > /opt/zeek/etc/node.cfg << EOF
[zeek]
type=standalone
host=localhost
interface=$INTERFACE
EOF
    
    # Update network configuration
    cat > /opt/zeek/etc/networks.cfg << 'EOF'
# List of local networks
10.0.0.0/8          Private IP space
172.16.0.0/12       Private IP space
192.168.0.0/16      Private IP space
EOF
    
    # Test configuration
    sudo -u zeek /opt/zeek/bin/zeekctl check
    
    log "Network interface monitoring configured for $INTERFACE"
}

# Main installation function
main() {
    log "Starting Zeek installation for ML-based IDS..."
    
    # Check if running as root
    if [[ $EUID -eq 0 ]]; then
        error "This script should not be run as root"
        exit 1
    fi
    
    # Detect OS
    detect_os
    
    # Install dependencies
    install_dependencies
    
    # Install Zeek
    install_zeek
    
    # Install Zeek packages
    install_zeek_packages
    
    # Configure Zeek
    configure_zeek
    
    # Create custom scripts
    create_custom_scripts
    
    # Setup systemd service
    setup_systemd_service
    
    # Setup network monitoring
    setup_network_monitoring "$1"
    
    log "Zeek installation completed successfully!"
    log "To start Zeek: sudo systemctl start zeek"
    log "To enable Zeek at boot: sudo systemctl enable zeek"
    log "Logs will be available in: /opt/zeek/logs/"
}

# Run main function with interface parameter
main "$1"