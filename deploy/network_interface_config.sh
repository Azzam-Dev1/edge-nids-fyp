#!/bin/bash

# Network Interface Configuration for ML-Based IDS on Raspberry Pi
# This script configures network interfaces for optimal monitoring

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

# Detect network interfaces
detect_interfaces() {
    log "Detecting network interfaces..."
    
    # List all interfaces
    INTERFACES=$(ip link show | awk -F': ' '/^[0-9]+: [a-zA-Z]/ {print $2}' | grep -v lo)
    
    echo "Available network interfaces:"
    for iface in $INTERFACES; do
        echo "  - $iface"
    done
    
    # Detect primary interface (default route)
    PRIMARY_INTERFACE=$(ip route | grep default | awk '{print $5}' | head -1)
    if [ -n "$PRIMARY_INTERFACE" ]; then
        log "Primary network interface: $PRIMARY_INTERFACE"
    else
        PRIMARY_INTERFACE="eth0"  # Default fallback
        warn "No primary interface detected, using default: $PRIMARY_INTERFACE"
    fi
    
    echo "$PRIMARY_INTERFACE"
}

# Configure interface for monitoring
configure_monitoring_interface() {
    local interface=$1
    
    log "Configuring interface $interface for monitoring..."
    
    # Check if interface exists
    if ! ip link show $interface >/dev/null 2>&1; then
        error "Interface $interface does not exist"
        return 1
    fi
    
    # Bring interface up if it's down
    if ! ip link show $interface | grep -q "state UP"; then
        log "Bringing interface $interface up..."
        sudo ip link set $interface up
    fi
    
    # Enable promiscuous mode for packet capture
    log "Enabling promiscuous mode on $interface..."
    sudo ip link set $interface promisc on
    
    # Verify promiscuous mode
    if ip link show $interface | grep -q "PROMISC"; then
        log "Promiscuous mode enabled successfully"
    else
        warn "Failed to enable promiscuous mode"
    fi
    
    # Configure MTU for optimal performance
    CURRENT_MTU=$(ip link show $interface | grep -o "mtu [0-9]*" | cut -d' ' -f2)
    if [ "$CURRENT_MTU" != "9000" ]; then
        log "Setting MTU to 9000 (jumbo frames) for $interface..."
        sudo ip link set $interface mtu 9000
    fi
    
    # Configure interface speed and duplex (if supported)
    if ethtool $interface >/dev/null 2>&1; then
        log "Configuring interface speed and duplex..."
        # Attempt to set to maximum speed (this may fail on some interfaces)
        sudo ethtool -s $interface speed 1000 duplex full autoneg on 2>/dev/null || true
    fi
}

# Configure Zeek to monitor interface
configure_zeek_monitoring() {
    local interface=$1
    
    log "Configuring Zeek to monitor interface $interface..."
    
    # Check if Zeek is installed
    if ! command -v zeek >/dev/null 2>&1; then
        error "Zeek is not installed"
        return 1
    fi
    
    # Update Zeek node configuration
    if [ -f "/usr/local/zeek/etc/node.cfg" ]; then
        log "Updating Zeek node configuration..."
        sudo sed -i "s/interface=.*/interface=$interface/" /usr/local/zeek/etc/node.cfg
    elif [ -f "/opt/zeek/etc/node.cfg" ]; then
        log "Updating Zeek node configuration..."
        sudo sed -i "s/interface=.*/interface=$interface/" /opt/zeek/etc/node.cfg
    else
        warn "Zeek node configuration file not found"
        return 1
    fi
    
    # Restart Zeek to apply changes
    log "Restarting Zeek to apply interface changes..."
    sudo systemctl restart zeek 2>/dev/null || sudo /usr/local/zeek/bin/zeekctl restart 2>/dev/null || true
    
    log "Zeek configured to monitor $interface"
}

# Setup bridge interface for transparent monitoring (optional)
setup_bridge_interface() {
    local interface=$1
    
    log "Setting up bridge interface for transparent monitoring..."
    
    # Install bridge utilities if not present
    if ! command -v brctl >/dev/null 2>&1; then
        sudo apt-get install -y bridge-utils
    fi
    
    # Create bridge interface
    BRIDGE_NAME="br0"
    sudo brctl addbr $BRIDGE_NAME
    
    # Add physical interface to bridge
    sudo brctl addif $BRIDGE_NAME $interface
    
    # Bring up bridge interface
    sudo ip link set $BRIDGE_NAME up
    
    log "Bridge interface $BRIDGE_NAME created with $interface"
}

# Configure network bonding (for multiple interfaces)
configure_bonding() {
    local interfaces=("$@")
    
    log "Configuring network bonding for interfaces: ${interfaces[*]}"
    
    # Install bonding module
    sudo modprobe bonding
    
    # Create bond interface
    BOND_NAME="bond0"
    sudo ip link add $BOND_NAME type bond
    
    # Add interfaces to bond
    for iface in "${interfaces[@]}"; do
        if ip link show $iface >/dev/null 2>&1; then
            sudo ip link set $iface master $BOND_NAME
        else
            warn "Interface $iface not found, skipping"
        fi
    done
    
    # Configure bonding mode (active-backup)
    echo "active-backup" | sudo tee /sys/class/net/$BOND_NAME/bonding/mode
    
    # Bring up bond interface
    sudo ip link set $BOND_NAME up
    
    log "Bonding interface $BOND_NAME configured"
}

# Optimize network stack for monitoring
optimize_network_stack() {
    log "Optimizing network stack for monitoring..."
    
    # Increase network buffer sizes
    echo 'net.core.rmem_max = 134217728' | sudo tee -a /etc/sysctl.conf
    echo 'net.core.wmem_max = 134217728' | sudo tee -a /etc/sysctl.conf
    echo 'net.core.netdev_max_backlog = 5000' | sudo tee -a /etc/sysctl.conf
    
    # Apply sysctl settings
    sudo sysctl -p
    
    # Disable NIC offloading features that can interfere with monitoring
    PRIMARY_INTERFACE=$(detect_interfaces)
    if ethtool -k $PRIMARY_INTERFACE >/dev/null 2>&1; then
        sudo ethtool -K $PRIMARY_INTERFACE gro off 2>/dev/null || true
        sudo ethtool -K $PRIMARY_INTERFACE lro off 2>/dev/null || true
        sudo ethtool -K $PRIMARY_INTERFACE tso off 2>/dev/null || true
        sudo ethtool -K $PRIMARY_INTERFACE gso off 2>/dev/null || true
    fi
    
    log "Network stack optimized"
}

# Test interface configuration
test_interface() {
    local interface=$1
    
    log "Testing interface $interface configuration..."
    
    # Check interface status
    if ip link show $interface | grep -q "state UP"; then
        log "Interface $interface is UP"
    else
        warn "Interface $interface is DOWN"
    fi
    
    # Check promiscuous mode
    if ip link show $interface | grep -q "PROMISC"; then
        log "Interface $interface is in promiscuous mode"
    else
        warn "Interface $interface is NOT in promiscuous mode"
    fi
    
    # Test packet capture (brief)
    if command -v tcpdump >/dev/null 2>&1; then
        log "Testing packet capture on $interface (5 seconds)..."
        sudo timeout 5 tcpdump -i $interface -c 5 -n 2>/dev/null && log "Packet capture test successful" || warn "Packet capture test failed"
    fi
    
    log "Interface test completed"
}

# Main function
main() {
    log "Starting network interface configuration for ML-based IDS..."
    
    # Detect interfaces
    PRIMARY_INTERFACE=$(detect_interfaces)
    
    # Configure primary interface for monitoring
    configure_monitoring_interface $PRIMARY_INTERFACE
    
    # Configure Zeek monitoring
    configure_zeek_monitoring $PRIMARY_INTERFACE
    
    # Optimize network stack
    optimize_network_stack
    
    # Test configuration
    test_interface $PRIMARY_INTERFACE
    
    log "Network interface configuration completed!"
    log "Zeek is now monitoring interface: $PRIMARY_INTERFACE"
    log "To verify Zeek is running: sudo systemctl status zeek"
}

# Run main function with provided arguments
if [ $# -eq 0 ]; then
    main
else
    case $1 in
        monitor)
            if [ -n "$2" ]; then
                configure_monitoring_interface $2
                configure_zeek_monitoring $2
            else
                error "Interface name required for monitor command"
                exit 1
            fi
            ;;
        bridge)
            if [ -n "$2" ]; then
                setup_bridge_interface $2
            else
                error "Interface name required for bridge command"
                exit 1
            fi
            ;;
        bond)
            if [ $# -gt 1 ]; then
                shift
                configure_bonding "$@"
            else
                error "At least one interface name required for bond command"
                exit 1
            fi
            ;;
        test)
            if [ -n "$2" ]; then
                test_interface $2
            else
                PRIMARY_INTERFACE=$(detect_interfaces)
                test_interface $PRIMARY_INTERFACE
            fi
            ;;
        optimize)
            optimize_network_stack
            ;;
        *)
            main
            ;;
    esac
fi