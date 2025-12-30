#!/bin/bash

# Deploy proxy_relay_server.py v2.0.0 to VPS
# Run this script on your local machine after SSHing to VPS

VPS_IP="1.13.161.62"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROXY_FILE="$SCRIPT_DIR/server/proxy_relay_server.py"

echo "=========================================="
echo "VT-d Proxy Server v2.0.0 Deployment"
echo "=========================================="
echo ""

# Check if proxy file exists
if [ ! -f "$PROXY_FILE" ]; then
    echo "ERROR: Cannot find proxy_relay_server.py at: $PROXY_FILE"
    exit 1
fi

echo "Found proxy_relay_server.py"
echo "Local path: $PROXY_FILE"
echo ""

# Step 1: Upload proxy server
echo "Step 1: Uploading proxy_relay_server.py to VPS..."
echo "Running: scp \"$PROXY_FILE\" root@$VPS_IP:/opt/vtd-proxy/proxy_relay_server.py"
echo ""

scp "$PROXY_FILE" root@$VPS_IP:/opt/vtd-proxy/proxy_relay_server.py

if [ $? -ne 0 ]; then
    echo ""
    echo "ERROR: Upload failed. Please check:"
    echo "  1. SSH authentication is configured"
    echo "  2. VPS is accessible at $VPS_IP"
    echo "  3. /opt/vtd-proxy/ directory exists on VPS"
    exit 1
fi

echo ""
echo "✅ Upload successful"
echo ""

# Step 2: Restart service
echo "Step 2: Restarting vtd-proxy service..."
echo "Running: ssh root@$VPS_IP 'systemctl restart vtd-proxy'"
echo ""

ssh root@$VPS_IP 'systemctl restart vtd-proxy'

if [ $? -ne 0 ]; then
    echo ""
    echo "ERROR: Service restart failed"
    exit 1
fi

echo ""
echo "✅ Service restarted"
echo ""

# Step 3: Verify service is running
echo "Step 3: Verifying service status..."
echo ""

ssh root@$VPS_IP 'systemctl status vtd-proxy --no-pager'

if [ $? -ne 0 ]; then
    echo ""
    echo "⚠️  WARNING: Service may not be running properly"
    echo "Check logs with: ssh root@$VPS_IP 'tail -f /var/log/vtd-proxy.log'"
    exit 1
fi

echo ""
echo "=========================================="
echo "✅ Deployment Complete!"
echo "=========================================="
echo ""
echo "What changed in v2.0.0:"
echo "  ✅ Type-aware packet detection (Type A vs Type B)"
echo "  ✅ Smart request normalization (excludes timestamps, device IDs)"
echo "  ✅ Dynamic response patching (updates device IDs to match Real PC)"
echo "  ✅ Real PC packet logging added"
echo ""
echo "Next steps:"
echo "  1. Monitor logs: ssh root@$VPS_IP 'tail -f /var/log/vtd-proxy.log | grep VT-D'"
echo "  2. Test with Real PC to verify smart matching works"
echo "  3. Check captured packets: ssh root@$VPS_IP 'ls -lah /opt/vtd-proxy/vtd_captures/'"
echo ""