#!/bin/bash
################################################################################
# VPS Setup Script for VT-d Bypass Proxy Server
# Automated installation and configuration
################################################################################

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}"
echo "================================================================"
echo "VT-d Bypass Proxy Server - Automated Setup"
echo "Record-and-Replay Architecture"
echo "================================================================"
echo -e "${NC}"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: Please run as root (use 'sudo' or login as root)${NC}"
    exit 1
fi

echo -e "${YELLOW}[1/7]${NC} Updating system packages..."
apt update
apt upgrade -y

echo -e "${YELLOW}[2/7]${NC} Installing dependencies..."
apt install -y python3 python3-pip ufw nano curl

echo -e "${YELLOW}[3/7]${NC} Creating application directory..."
# Store the directory where the script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p /opt/vtd-proxy
mkdir -p /opt/vtd-proxy/vtd_captures
# Initialize empty database if not exists
if [ ! -f /opt/vtd-proxy/replay_database.json ]; then
    echo "{}" > /opt/vtd-proxy/replay_database.json
fi
# Create log file if not exists (for permissions)
touch /var/log/vtd-proxy.log
chmod 644 /var/log/vtd-proxy.log

echo -e "${YELLOW}[4/7]${NC} Installing proxy server..."
# Check for proxy_relay_server.py (record/replay mode)
PROXY_FILE="proxy_relay_server.py"
if [ -f "$SCRIPT_DIR/proxy_relay_server.py" ]; then
    echo "Found proxy_relay_server.py in script directory (record/replay mode with VT-d packet capture)"
    cp "$SCRIPT_DIR/proxy_relay_server.py" /opt/vtd-proxy/
elif [ -f "/root/proxy_relay_server.py" ]; then
    echo "Found proxy_relay_server.py in /root"
    cp /root/proxy_relay_server.py /opt/vtd-proxy/
elif [ -f "./proxy_relay_server.py" ]; then
    echo "Found proxy_relay_server.py in current directory"
    cp ./proxy_relay_server.py /opt/vtd-proxy/
else
    echo -e "${RED}Error: proxy_relay_server.py not found!${NC}"
    echo "Searched in:"
    echo "  - Script directory: $SCRIPT_DIR"
    echo "  - /root/"
    echo "  - Current directory: $(pwd)"
    echo "Please upload proxy_relay_server.py to one of these locations and run again."
    exit 1
fi

cd /opt/vtd-proxy

echo "Using: $PROXY_FILE"

echo -e "${YELLOW}[5/7]${NC} Configuring firewall..."
# Allow SSH (important - don't lock yourself out!)
ufw allow 22/tcp

# Allow proxy ports
ufw allow 8578/tcp   # Cloud PC port
ufw allow 8889/tcp   # Real PC port

# Enable firewall
ufw --force enable

echo -e "${YELLOW}[6/7]${NC} Creating systemd service..."
cat > /etc/systemd/system/vtd-proxy.service <<EOF
[Unit]
Description=VT-d Bypass Proxy Server (Record-Replay Mode)
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/vtd-proxy
ExecStart=/usr/bin/python3 /opt/vtd-proxy/$PROXY_FILE
Restart=always
RestartSec=10
StandardOutput=append:/var/log/vtd-proxy.log
StandardError=append:/var/log/vtd-proxy.log

[Install]
WantedBy=multi-user.target
EOF

# Reload systemd
systemctl daemon-reload

# Enable service (start on boot)
systemctl enable vtd-proxy

# Start service
systemctl start vtd-proxy

echo -e "${YELLOW}[7/7]${NC} Verifying installation..."
sleep 2

# Check service status
if systemctl is-active --quiet vtd-proxy; then
    echo -e "${GREEN}✓ Service is running!${NC}"
else
    echo -e "${RED}✗ Service failed to start!${NC}"
    echo "Check logs with: journalctl -u vtd-proxy -n 50"
    exit 1
fi

# Check ports using ss (works on all modern Ubuntu)
if ss -tlnp | grep -q ":8578" && ss -tlnp | grep -q ":8889"; then
    echo -e "${GREEN}✓ Ports 8578 and 8889 are listening!${NC}"
else
    echo -e "${RED}✗ Ports not listening!${NC}"
    echo "Check with: ss -tlnp | grep python3"
fi

# Get server IP
SERVER_IP=$(curl -s ifconfig.me || echo "Unable to detect")

echo ""
echo -e "${GREEN}================================================================"
echo "Setup Complete!"
echo "================================================================${NC}"
echo ""
echo "Proxy Server Information:"
echo "  - Server IP: $SERVER_IP"
echo "  - Cloud PC Port: 8578 (RECORD mode)"
echo "  - Real PC Port: 8889 (REPLAY mode)"
echo "  - Username: 1"
echo "  - Password: 1"
echo "  - Using: $PROXY_FILE"
echo ""
echo "Service Management:"
echo "  - Start:   systemctl start vtd-proxy"
echo "  - Stop:    systemctl stop vtd-proxy"
echo "  - Restart: systemctl restart vtd-proxy"
echo "  - Status:  systemctl status vtd-proxy"
echo "  - Logs:    tail -f /var/log/vtd-proxy.log"
echo ""
echo "Record-Replay Database:"
echo "  - Location: /opt/vtd-proxy/replay_database.json"
echo "  - View:  cat /opt/vtd-proxy/replay_database.json"
echo "  - Count: python3 -c \"import json; print(len(json.load(open('/opt/vtd-proxy/replay_database.json'))))\""
echo ""
echo "Firewall Status:"
ufw status | grep -E "8578|8889|22"
echo ""
echo -e "${YELLOW}Security Recommendations:${NC}"
echo "  1. Change root password: passwd"
echo "  2. Edit /opt/vtd-proxy/$PROXY_FILE to change credentials (lines 27-28)"
echo "  3. Then restart: systemctl restart vtd-proxy"
echo ""
echo -e "${GREEN}Test Connectivity:${NC}"
echo "  curl --socks5 $SERVER_IP:8578 --proxy-user 1:1 http://ifconfig.me"
echo "  curl --socks5 $SERVER_IP:8889 --proxy-user 1:1 http://ifconfig.me"
echo ""
echo -e "${GREEN}Next Steps (Record-Replay Workflow):${NC}"
echo "  1. Cloud PC: Import cloud_pc.ppx (port 8578)"
echo "  2. Cloud PC: Play game to RECORD VT-d responses"
echo "  3. Verify: cat /opt/vtd-proxy/replay_database.json (should have data)"
echo "  4. Real PC: Import real_pc.ppx (port 8889)"
echo "  5. Real PC: Play game using REPLAYED responses!"
echo ""
echo -e "${YELLOW}Pro Tip:${NC} After recording, you can cancel Cloud PC rental!"
echo "           Real PC will use saved responses forever."
echo ""
echo -e "${GREEN}================================================================${NC}"
