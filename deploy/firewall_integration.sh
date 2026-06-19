#!/bin/bash

# Firewall Integration for ML-Based IDS on Raspberry Pi
# This script integrates the IDS with iptables/netfilter for automated response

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

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "This script must be run as root"
        exit 1
    fi
}

# Install required packages
install_packages() {
    log "Installing required firewall packages..."
    
    # Install iptables and related tools
    apt-get update
    apt-get install -y iptables iptables-persistent fail2ban
    
    log "Firewall packages installed"
}

# Setup basic firewall rules
setup_basic_firewall() {
    log "Setting up basic firewall rules..."
    
    # Flush existing rules
    iptables -F
    iptables -X
    
    # Set default policies
    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT ACCEPT
    
    # Allow loopback traffic
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT
    
    # Allow established and related connections
    iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
    
    # Allow SSH (adjust port as needed)
    iptables -A INPUT -p tcp --dport 22 -j ACCEPT
    
    # Allow HTTP and HTTPS
    iptables -A INPUT -p tcp --dport 80 -j ACCEPT
    iptables -A INPUT -p tcp --dport 443 -j ACCEPT
    
    # Allow ICMP (ping)
    iptables -A INPUT -p icmp -j ACCEPT
    
    log "Basic firewall rules configured"
}

# Setup IDS-specific chains
setup_ids_chains() {
    log "Setting up IDS-specific firewall chains..."
    
    # Create custom chains for IDS
    iptables -N IDS-LOG
    iptables -N IDS-BLOCK
    iptables -N IDS-ALERT
    
    # IDS-LOG chain - log suspicious traffic
    iptables -A IDS-LOG -j LOG --log-prefix "IDS-ALERT: " --log-level warning
    iptables -A IDS-LOG -j RETURN
    
    # IDS-BLOCK chain - block malicious traffic
    iptables -A IDS-BLOCK -j LOG --log-prefix "IDS-BLOCK: " --log-level alert
    iptables -A IDS-BLOCK -j DROP
    
    # IDS-ALERT chain - alert only (for monitoring)
    iptables -A IDS-ALERT -j LOG --log-prefix "IDS-NOTICE: " --log-level notice
    iptables -A IDS-ALERT -j RETURN
    
    log "IDS-specific chains created"
}

# Integrate with Zeek/IDS alerts
integrate_with_ids() {
    log "Integrating firewall with IDS alerts..."
    
    # This would typically involve:
    # 1. Monitoring Zeek logs for alerts
    # 2. Automatically adding malicious IPs to block lists
    # 3. Coordinating with the ML-IDS system
    
    # Create a script to process IDS alerts and update firewall
    cat > /opt/ml-ids/process_alerts.sh << 'EOF'
#!/bin/bash
# Script to process IDS alerts and update firewall rules

ALERT_LOG="/usr/local/zeek/logs/current/ml_alerts.log"
BLOCK_LIST="/opt/ml-ids/blocklist.txt"
IPTABLES_CHAIN="IDS-BLOCK"

# Function to block an IP
block_ip() {
    local ip=$1
    local confidence=$2
    
    # Only block high-confidence alerts
    if (( $(echo "$confidence > 0.8" | bc -l) )); then
        # Check if IP is already blocked
        if ! iptables -C $IPTABLES_CHAIN -s $ip -j DROP 2>/dev/null; then
            # Add rule to block IP
            iptables -A $IPTABLES_CHAIN -s $ip -j DROP
            echo "$(date): Blocked $ip (confidence: $confidence)" >> /var/log/ids-blocks.log
        fi
    fi
}

# Monitor alert log
tail -F $ALERT_LOG | while read line; do
    # Parse alert line (this is simplified - real implementation would parse JSON)
    # Example format: timestamp uid src_addr dst_addr alert_type confidence
    if echo "$line" | grep -q "malicious"; then
        # Extract IP and confidence (simplified)
        src_ip=$(echo "$line" | awk '{print $3}')
        confidence=$(echo "$line" | awk '{print $NF}' | sed 's/%//')
        
        # Convert percentage to decimal
        confidence=$(echo "scale=2; $confidence/100" | bc)
        
        # Block the IP
        block_ip $src_ip $confidence
    fi
done
EOF
    
    chmod +x /opt/ml-ids/process_alerts.sh
    
    log "IDS integration script created"
}

# Setup automatic block list management
setup_blocklist_management() {
    log "Setting up automatic block list management..."
    
    # Create block list file
    touch /opt/ml-ids/blocklist.txt
    
    # Create script to periodically clean old blocks
    cat > /opt/ml-ids/clean_blocks.sh << 'EOF'
#!/bin/bash
# Script to clean old firewall blocks

# Remove blocks older than 1 hour
awk -v cutoff=$(date -d '1 hour ago' +%s) '$1 > cutoff {print $2}' /var/log/ids-blocks.log | while read ip; do
    iptables -D IDS-BLOCK -s $ip -j DROP 2>/dev/null || true
done

# Clean log file
grep -v "$(date -d '1 hour ago' +%Y-%m-%d)" /var/log/ids-blocks.log > /tmp/ids-blocks.log
mv /tmp/ids-blocks.log /var/log/ids-blocks.log
EOF
    
    chmod +x /opt/ml-ids/clean_blocks.sh
    
    # Add to crontab for hourly execution
    (crontab -l 2>/dev/null; echo "0 * * * * /opt/ml-ids/clean_blocks.sh") | crontab -
    
    log "Block list management configured"
}

# Setup fail2ban integration
setup_fail2ban() {
    log "Setting up fail2ban integration..."
    
    # Create fail2ban filter for IDS alerts
    cat > /etc/fail2ban/filter.d/ml-ids.conf << 'EOF'
[Definition]
failregex = IDS-BLOCK: .* SRC=<HOST> .*
            IDS-ALERT: .* SRC=<HOST> .*
ignoreregex =
EOF
    
    # Create fail2ban jail configuration
    cat > /etc/fail2ban/jail.d/ml-ids.conf << 'EOF'
[ml-ids]
enabled = true
filter = ml-ids
logpath = /var/log/kern.log
maxretry = 1
bantime = 3600
findtime = 600
action = iptables-multiport[name=ml-ids, port="0:65535", protocol=tcp]
EOF
    
    # Restart fail2ban
    systemctl restart fail2ban
    
    log "fail2ban integration configured"
}

# Setup logging and monitoring
setup_logging() {
    log "Setting up IDS logging and monitoring..."
    
    # Configure rsyslog to handle IDS logs
    cat > /etc/rsyslog.d/10-ids.conf << 'EOF'
# IDS alert logging
:msg, contains, "IDS-ALERT" /var/log/ids-alerts.log
:msg, contains, "IDS-BLOCK" /var/log/ids-blocks.log
:msg, contains, "IDS-NOTICE" /var/log/ids-notices.log
& stop
EOF
    
    # Restart rsyslog
    systemctl restart rsyslog
    
    # Setup log rotation
    cat > /etc/logrotate.d/ids-logs << 'EOF'
/var/log/ids-*.log {
    daily
    missingok
    rotate 30
    compress
    delaycompress
    notifempty
    create 640 root adm
}
EOF
    
    log "Logging configured"
}

# Test firewall integration
test_integration() {
    log "Testing firewall integration..."
    
    # Check if custom chains exist
    if iptables -L IDS-LOG >/dev/null 2>&1; then
        log "IDS-LOG chain exists"
    else
        warn "IDS-LOG chain not found"
    fi
    
    if iptables -L IDS-BLOCK >/dev/null 2>&1; then
        log "IDS-BLOCK chain exists"
    else
        warn "IDS-BLOCK chain not found"
    fi
    
    # Test adding a test rule
    TEST_IP="192.0.2.1"  # Documentation IP for testing
    iptables -A IDS-LOG -s $TEST_IP -j RETURN
    if iptables -C IDS-LOG -s $TEST_IP -j RETURN 2>/dev/null; then
        log "Test rule added successfully"
        # Remove test rule
        iptables -D IDS-LOG -s $TEST_IP -j RETURN
    else
        warn "Failed to add test rule"
    fi
    
    log "Firewall integration test completed"
}

# Save firewall rules
save_firewall_rules() {
    log "Saving firewall rules..."
    
    # Save rules for persistence across reboots
    iptables-save > /etc/iptables/rules.v4
    
    log "Firewall rules saved"
}

# Main function
main() {
    log "Starting firewall integration for ML-based IDS..."
    
    # Check if running as root
    check_root
    
    # Install required packages
    install_packages
    
    # Setup basic firewall
    setup_basic_firewall
    
    # Setup IDS chains
    setup_ids_chains
    
    # Integrate with IDS
    integrate_with_ids
    
    # Setup block list management
    setup_blocklist_management
    
    # Setup fail2ban integration
    setup_fail2ban
    
    # Setup logging
    setup_logging
    
    # Test integration
    test_integration
    
    # Save firewall rules
    save_firewall_rules
    
    log "Firewall integration completed successfully!"
    log "IDS chains created: IDS-LOG, IDS-BLOCK, IDS-ALERT"
    log "To view current rules: sudo iptables -L"
    log "To monitor IDS logs: tail -f /var/log/ids-*.log"
}

# Run main function
main "$@"