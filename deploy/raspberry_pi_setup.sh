#!/bin/bash

# Raspberry Pi Setup Script for ML-Based Network Intrusion Detection System
# This script installs and configures all components on a Raspberry Pi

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

# Check if running on Raspberry Pi
check_raspberry_pi() {
    if ! grep -q "Raspberry Pi" /proc/device-tree/model 2>/dev/null; then
        error "This script is designed for Raspberry Pi only"
        exit 1
    fi
    
    PI_MODEL=$(tr -d '\0' < /proc/device-tree/model)
    log "Detected Raspberry Pi model: $PI_MODEL"
}

# Update system
update_system() {
    log "Updating system packages..."
    sudo apt-get update
    sudo apt-get upgrade -y
}

# Install system dependencies
install_dependencies() {
    log "Installing system dependencies..."
    
    # Install build dependencies
    sudo apt-get install -y cmake make gcc g++ flex bison libpcap-dev libssl-dev \
        python3 python3-dev python3-pip swig zlib1g-dev libcurl4-openssl-dev \
        libjansson-dev wget git curl jq build-essential libsystemd-dev \
        python3-venv python3-wheel
    
    # Install additional packages for Raspberry Pi
    sudo apt-get install -y raspi-config
}

# Install Python packages
install_python_packages() {
    log "Installing Python packages..."
    
    # Upgrade pip
    python3 -m pip install --upgrade pip
    
    # Install required Python packages
    python3 -m pip install numpy pandas scikit-learn xgboost joblib scipy \
        matplotlib seaborn pyarrow psutil python-json-logger
    
    # Install system monitoring packages
    python3 -m pip install psutil
    
    # Install file monitoring packages
    python3 -m pip install watchdog
    
    log "Python packages installed successfully"
}

# Setup swap space (Raspberry Pi optimization)
setup_swap_space() {
    log "Setting up swap space for Raspberry Pi..."
    
    # Check current swap
    if ! swapon --show | grep -q swap; then
        log "Creating 2GB swap space..."
        sudo dphys-swapfile swapoff
        echo "CONF_SWAPSIZE=2048" | sudo tee /etc/dphys-swapfile
        sudo dphys-swapfile setup
        sudo dphys-swapfile swapon
    else
        log "Swap space already configured"
    fi
}

# Optimize memory settings
optimize_memory() {
    log "Optimizing memory settings..."
    
    # Reduce GPU memory allocation
    if ! grep -q "gpu_mem=" /boot/config.txt; then
        echo "gpu_mem=16" | sudo tee -a /boot/config.txt
    fi
    
    # Enable zram for better memory management
    if ! command -v zramctl &> /dev/null; then
        sudo apt-get install -y zram-tools
    fi
}

# Install Zeek
install_zeek() {
    log "Installing Zeek..."
    
    # Change to home directory
    cd $HOME
    
    # Download Zeek installation script
    if [ ! -f "install_zeek.sh" ]; then
        log "Downloading Zeek installation script..."
        wget https://raw.githubusercontent.com/zeek/zeek/master/scripts/install-zeek.sh
        chmod +x install_zeek.sh
    fi
    
    # Run Zeek installation
    sudo ./install_zeek.sh
    
    # Add Zeek to PATH
    echo 'export PATH="/usr/local/zeek/bin:$PATH"' >> ~/.bashrc
    export PATH="/usr/local/zeek/bin:$PATH"
    
    log "Zeek installed successfully"
}

# Configure Zeek for Raspberry Pi
configure_zeek() {
    log "Configuring Zeek for Raspberry Pi..."
    
    # Create Zeek directories
    sudo mkdir -p /usr/local/zeek/logs
    sudo chown -R pi:pi /usr/local/zeek/logs
    
    # Configure ZeekControl
    sudo -u pi /usr/local/zeek/bin/zeekctl install
    
    # Update node configuration for Raspberry Pi
    cat > /usr/local/zeek/etc/node.cfg << 'EOF'
[zeek]
type=standalone
host=localhost
interface=eth0
EOF
    
    # Test configuration
    sudo -u pi /usr/local/zeek/bin/zeekctl check
    
    log "Zeek configured successfully"
}

# Install ML-based IDS system
install_ids_system() {
    log "Installing ML-based IDS system..."
    
    # Create application directory
    sudo mkdir -p /opt/ml-ids
    sudo chown pi:pi /opt/ml-ids
    
    # Copy system files (assuming this script is run from the project directory)
    if [ -d "ml_ids_system.py" ]; then
        cp -r *.py /opt/ml-ids/
        cp -r feature_extractor /opt/ml-ids/
        cp -r models /opt/ml-ids/
        cp -r utils /opt/ml-ids/
        cp -r zeek_integration /opt/ml-ids/
    else
        log "Project files not found in current directory, skipping copy"
    fi
    
    # Install as Python package
    if [ -f "setup.py" ]; then
        python3 -m pip install -e .
    fi
    
    log "IDS system installed successfully"
}

# Setup systemd services
setup_systemd_services() {
    log "Setting up systemd services..."
    
    # Copy service files
    sudo cp deploy/systemd_services/*.service /etc/systemd/system/
    
    # Reload systemd
    sudo systemctl daemon-reload
    
    # Enable services
    sudo systemctl enable ml-ids.service
    sudo systemctl enable zeek.service
    
    log "Systemd services configured"
}

# Configure network interface
configure_network_interface() {
    log "Configuring network interface..."
    
    # Detect primary network interface
    PRIMARY_INTERFACE=$(ip route | grep default | awk '{print $5}' | head -1)
    if [ -z "$PRIMARY_INTERFACE" ]; then
        PRIMARY_INTERFACE="eth0"
    fi
    
    log "Primary network interface: $PRIMARY_INTERFACE"
    
    # Update Zeek configuration
    sudo sed -i "s/interface=.*/interface=$PRIMARY_INTERFACE/" /usr/local/zeek/etc/node.cfg
    
    # Configure interface for monitoring (if not already configured)
    if ! grep -q "promisc" /etc/network/interfaces; then
        log "Configuring interface for promiscuous mode..."
        # Note: This requires manual configuration based on the specific setup
    fi
}

# Setup firewall integration
setup_firewall() {
    log "Setting up firewall integration..."
    
    # Install iptables if not present
    sudo apt-get install -y iptables
    
    # Create basic firewall rules for IDS
    sudo iptables -N IDS-LOG
    sudo iptables -A IDS-LOG -j LOG --log-prefix "IDS-BLOCK: "
    sudo iptables -A IDS-LOG -j DROP
    
    # Save iptables rules
    sudo iptables-save | sudo tee /etc/iptables/rules.v4
    
    log "Firewall integration configured"
}

# Performance tuning for Raspberry Pi
performance_tuning() {
    log "Applying Raspberry Pi performance tuning..."
    
    # Optimize CPU governor
    if command -v cpupower &> /dev/null; then
        sudo cpupower frequency-set -g performance
    fi
    
    # Reduce unnecessary services
    sudo systemctl disable bluetooth.service
    sudo systemctl disable triggerhappy.service
    sudo systemctl disable avahi-daemon.service
    
    # Optimize file system
    if ! grep -q "noatime" /etc/fstab; then
        sudo sed -i 's/defaults/defaults,noatime/' /etc/fstab
    fi
    
    log "Performance tuning completed"
}

# Create log rotation configuration
setup_log_rotation() {
    log "Setting up log rotation..."
    
    # Create logrotate configuration for Zeek logs
    cat > /tmp/zeek-logrotate << 'EOF'
/usr/local/zeek/logs/*/*.log {
    daily
    missingok
    rotate 30
    compress
    delaycompress
    notifempty
    create 644 zeek zeek
    postrotate
        /usr/local/zeek/bin/zeekctl reload >/dev/null 2>&1 || true
    endscript
}
EOF
    
    sudo mv /tmp/zeek-logrotate /etc/logrotate.d/zeek
    
    log "Log rotation configured"
}

# Setup backup procedures
setup_backup() {
    log "Setting up backup procedures..."
    
    # Create backup script
    cat > /opt/ml-ids/backup.sh << 'EOF'
#!/bin/bash
# Backup script for ML-IDS system

BACKUP_DIR="/opt/ml-ids/backups"
DATE=$(date +%Y%m%d_%H%M%S)

# Create backup directory
mkdir -p $BACKUP_DIR

# Backup trained models
if [ -d "/opt/ml-ids/models/saved" ]; then
    tar -czf $BACKUP_DIR/models_$DATE.tar.gz -C /opt/ml-ids/models saved
fi

# Backup configuration
tar -czf $BACKUP_DIR/config_$DATE.tar.gz /usr/local/zeek/etc/

# Cleanup old backups (keep last 7)
find $BACKUP_DIR -name "*.tar.gz" -mtime +7 -delete

echo "Backup completed: $BACKUP_DIR/*_$DATE.tar.gz"
EOF
    
    chmod +x /opt/ml-ids/backup.sh
    
    # Setup cron job for daily backups
    (crontab -l 2>/dev/null; echo "0 2 * * * /opt/ml-ids/backup.sh") | crontab -
    
    log "Backup procedures configured"
}

# Main installation function
main() {
    log "Starting Raspberry Pi setup for ML-based IDS..."
    
    # Check if running on Raspberry Pi
    check_raspberry_pi
    
    # Update system
    update_system
    
    # Install dependencies
    install_dependencies
    
    # Install Python packages
    install_python_packages
    
    # Setup swap space
    setup_swap_space
    
    # Optimize memory
    optimize_memory
    
    # Install Zeek
    install_zeek
    
    # Configure Zeek
    configure_zeek
    
    # Install IDS system
    install_ids_system
    
    # Setup systemd services
    setup_systemd_services
    
    # Configure network interface
    configure_network_interface
    
    # Setup firewall
    setup_firewall
    
    # Performance tuning
    performance_tuning
    
    # Setup log rotation
    setup_log_rotation
    
    # Setup backup
    setup_backup
    
    log "Raspberry Pi setup completed successfully!"
    log "To start the system, run: sudo systemctl start ml-ids"
    log "To enable auto-start on boot: sudo systemctl enable ml-ids"
}

# Run main function
main "$@"