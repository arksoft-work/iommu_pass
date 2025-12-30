# Deploy Proxy Server v2.0.0 - Step by Step Guide

**Target VPS:** 1.13.161.62
**Updated File:** [proxy_relay_server.py](server/proxy_relay_server.py) v2.0.0
**Purpose:** Deploy smart matching algorithm with type-aware normalization and response patching

---

## What's New in v2.0.0

### Critical Improvements
1. **Type-Aware Packet Detection**
   - Detects Type A (99.7%, standard VT-d attestation) vs Type B (0.3%, heartbeat)
   - Different packet types have device IDs at different offsets

2. **Smart Request Normalization**
   - Zeros out timestamps before hashing (solves hash mismatch issue)
   - Zeros out device IDs before hashing (allows cross-device matching)
   - Type-aware field exclusion (handles both Type A and Type B packets)

3. **Dynamic Response Patching**
   - Updates response to echo Real PC's device IDs (not Cloud PC's)
   - Solves the critical "response echoing" issue discovered in protocol analysis

4. **Real PC Packet Logging**
   - Now logs packets from REPLAY mode (Real PC)
   - Enables debugging and verification of replay functionality

---

## Deployment Methods

### Method 1: Automated Script (Recommended)

**On Windows (Git Bash, WSL, or PowerShell with SSH):**
```bash
cd /c/Users/1/Documents/Projects/DeltaForce/Work/DeltaForce/VTD_Bypass_System
./deploy_v2.sh
```

**The script will:**
1. Upload `server/proxy_relay_server.py` to `/opt/vtd-proxy/`
2. Restart `vtd-proxy` service
3. Verify service is running
4. Show what changed and next steps

---

### Method 2: Manual Deployment

#### Step 1: Upload New Proxy Server

**Option A - Using SCP:**
```bash
scp server/proxy_relay_server.py root@1.13.161.62:/opt/vtd-proxy/proxy_relay_server.py
```

**Option B - Using WinSCP/FileZilla (GUI):**
1. Connect to: 1.13.161.62 (SSH/SFTP)
2. Navigate to: `/opt/vtd-proxy/`
3. Upload: `server/proxy_relay_server.py`
4. Overwrite existing file

**Option C - Copy-Paste via SSH:**
```bash
# SSH into VPS
ssh root@1.13.161.62

# Backup old version
cp /opt/vtd-proxy/proxy_relay_server.py /opt/vtd-proxy/proxy_relay_server.py.v1.1.0.backup

# Open editor
nano /opt/vtd-proxy/proxy_relay_server.py

# Delete all content (Ctrl+K repeatedly)
# Copy new proxy_relay_server.py content from local file
# Paste into nano
# Save (Ctrl+O, Enter, Ctrl+X)
```

#### Step 2: Restart Service

```bash
# SSH into VPS (if not already connected)
ssh root@1.13.161.62

# Restart the service
sudo systemctl restart vtd-proxy

# Wait 3 seconds for service to start
sleep 3
```

#### Step 3: Verify Service is Running

```bash
# Check service status
sudo systemctl status vtd-proxy

# Expected output:
# ● vtd-proxy.service - VT-d Bypass Proxy Server
#    Loaded: loaded (/etc/systemd/system/vtd-proxy.service; enabled; vendor preset: enabled)
#    Active: active (running) since ...
```

**If service failed to start:**
```bash
# Check error logs
sudo journalctl -u vtd-proxy -n 50 --no-pager

# Common issues:
# - Syntax error in Python code
# - Missing dependencies
# - Port already in use
```

#### Step 4: Verify Version and Features

```bash
# Check if new logging is present
sudo tail -20 /var/log/vtd-proxy.log

# Expected to see version number:
# [YYYY-MM-DD HH:MM:SS] INFO: CloudPC started on port 8578 (Mode: RECORD)
# [YYYY-MM-DD HH:MM:SS] INFO: RealPC started on port 8889 (Mode: REPLAY)

# Check if detect_packet_type function is loaded (quick validation)
grep -n "def detect_packet_type" /opt/vtd-proxy/proxy_relay_server.py

# Expected output:
# 58:def detect_packet_type(request_bytes):
```

---

## Verification and Testing

### 1. Monitor Logs for Smart Matching

**Watch for VT-d traffic:**
```bash
# On VPS
sudo tail -f /var/log/vtd-proxy.log | grep VT-D
```

**What to look for when Real PC connects:**
```
[2025-12-22 XX:XX:XX] INFO: RealPC: [VT-D CHECK] Request to 203.205.254.10:10012
[2025-12-22 XX:XX:XX] INFO: 🎬 REPLAY MODE | VT-d port 10012 | Looking up saved response...
[2025-12-22 XX:XX:XX] INFO: ▶️ REPLAYING VT-d Check | Type: TYPE_A | Hash: XXXXXXXXXXXXXXXX
[2025-12-22 XX:XX:XX] INFO: [VT-D CAPTURE] Saved to vtd_captures/YYYYMMDD_HHMMSS_microseconds_replay_REQUEST_hash.bin
[2025-12-22 XX:XX:XX] INFO: ✅ Sent saved response (512 bytes)
```

**SUCCESS indicators:**
- `▶️ REPLAYING VT-d Check` - Replay triggered
- `Type: TYPE_A` or `Type: TYPE_B` - Packet type detected
- `✅ Sent saved response` - Patched response sent successfully

**FAILURE indicators:**
- `⚠️ NO SAVED RESPONSE` - No matching request in database
  - This means normalization didn't work OR request pattern changed
  - Check hash and compare with recorded hashes

### 2. Check Real PC Packet Captures

```bash
# List replay mode captures
ls -lah /opt/vtd-proxy/vtd_captures/*replay*

# Expected files:
# YYYYMMDD_HHMMSS_microseconds_replay_REQUEST_hash.bin
# YYYYMMDD_HHMMSS_microseconds_replay_REQUEST_hash.hex
# YYYYMMDD_HHMMSS_microseconds_replay_RESPONSE_hash.bin
# YYYYMMDD_HHMMSS_microseconds_replay_RESPONSE_hash.hex
```

### 3. Compare Normalized Hashes

**Check if normalization is working:**
```bash
# Get unique hashes from record mode
sudo grep "RECORDING VT-d Check" /var/log/vtd-proxy.log | grep -oP 'Hash: \K[a-f0-9]+' | sort | uniq > /tmp/record_hashes.txt

# Get unique hashes from replay mode
sudo grep "REPLAYING VT-d Check" /var/log/vtd-proxy.log | grep -oP 'Hash: \K[a-f0-9]+' | sort | uniq > /tmp/replay_hashes.txt

# Compare
echo "Record mode hashes: $(wc -l < /tmp/record_hashes.txt)"
echo "Replay mode hashes: $(wc -l < /tmp/replay_hashes.txt)"

# Check if replay hashes exist in record database
comm -12 /tmp/record_hashes.txt /tmp/replay_hashes.txt
```

**Expected result:**
- Most replay hashes should match record hashes
- If NO matches: Normalization is not working correctly
- If SOME matches: Some packet patterns not captured yet

### 4. Test with Real PC

**Prerequisites:**
1. Real PC has Proxifier configured with [real_pc.ppx](configs/real_pc.ppx)
2. Proxifier points to VPS:8889 (REPLAY mode port)
3. VT-d is DISABLED on Real PC

**Test procedure:**
1. Start monitoring logs on VPS:
   ```bash
   sudo tail -f /var/log/vtd-proxy.log | grep -E "VT-D|REPLAYING"
   ```

2. Launch Delta Force on Real PC

3. Watch for VT-d check:
   ```
   [VT-D CHECK] Request to 203.205.254.10:10012
   ▶️ REPLAYING VT-d Check | Type: TYPE_A | Hash: XXXXXXXXXXXXXXXX
   ✅ Sent saved response (512 bytes)
   ```

4. **Success criteria:**
   - Game launches without anti-cheat kick
   - Log shows "REPLAYING VT-d Check"
   - Log shows "Sent saved response"
   - No "NO SAVED RESPONSE" warnings

5. **If detection still occurs:**
   - Check logs for "NO SAVED RESPONSE"
   - Download replay captures and compare with record captures
   - Protocol may have changed (need fresh Cloud PC recording)

---

## Troubleshooting

### Issue 1: Service Won't Start

**Check logs:**
```bash
sudo journalctl -u vtd-proxy -n 50 --no-pager
```

**Common causes:**
- **Syntax error in Python code**
  - Fix: Validate Python syntax locally before uploading
  - Command: `python3 -m py_compile server/proxy_relay_server.py`

- **Port already in use**
  - Check: `sudo netstat -tulpn | grep -E "8578|8889"`
  - Fix: Kill conflicting process or change ports

- **Missing Python modules**
  - Check: `python3 -c "import socket, threading, hashlib, json, struct, base64"`
  - Fix: Install missing modules (all are standard library, no install needed)

### Issue 2: "NO SAVED RESPONSE" During Replay

**Diagnosis:**
```bash
# Check if database has entries
sudo cat /opt/vtd-proxy/replay_database.json | python3 -m json.tool | head -20

# Compare incoming request hash with database
sudo grep "NO SAVED RESPONSE" /var/log/vtd-proxy.log
```

**Possible causes:**

1. **Request pattern changed (anti-cheat update)**
   - Solution: Re-record from Cloud PC

2. **Normalization not working**
   - Check: Download both record and replay REQUEST files
   - Compare hex dumps manually
   - Verify timestamp fields are at expected offsets

3. **Type B packet (different offsets)**
   - Check log for "Type: TYPE_B"
   - Type B normalization may need adjustment

### Issue 3: Game Still Detects VT-d is OFF

**Possible causes:**

1. **Response patching not working**
   - Check: Compare replay RESPONSE with record RESPONSE
   - Verify device IDs are updated at offsets 0x13 and 0x1B

2. **VT-d status byte different than expected**
   - Current hypothesis: Response offset 0x09 = 0x01 (VT-d enabled)
   - May need to patch this byte as well

3. **Anti-cheat checking additional signals**
   - VT-d check on port 10012 is not the only method
   - May also check via driver, registry, CPUID, etc.

4. **Response expired or has replay counter**
   - Try fresh Cloud PC recording
   - Check if responses have sequence numbers

### Issue 4: Cannot Connect to VPS

**Check VPS accessibility:**
```bash
# Test connection
ping 1.13.161.62

# Test SSH port
telnet 1.13.161.62 22

# Test proxy ports
telnet 1.13.161.62 8578
telnet 1.13.161.62 8889
```

**If VPS is down:**
- Check cloud provider console
- Verify VPS is running
- Check firewall rules (ports 8578, 8889 must be open)

---

## Rollback Procedure

If v2.0.0 causes issues, rollback to v1.1.0:

```bash
# SSH to VPS
ssh root@1.13.161.62

# Restore backup (if you created one)
cp /opt/vtd-proxy/proxy_relay_server.py.v1.1.0.backup /opt/vtd-proxy/proxy_relay_server.py

# Or download v1.1.0 from backup location
# (You should have this in proxy_server_output/ folder)

# Restart service
sudo systemctl restart vtd-proxy

# Verify
sudo systemctl status vtd-proxy
```

---

## Next Steps After Successful Deployment

1. **Monitor for a full game session**
   - Check if replay works consistently
   - Look for any "NO SAVED RESPONSE" warnings

2. **Capture Real PC packets for comparison**
   - Download `/opt/vtd-proxy/vtd_captures/*replay*`
   - Compare with record mode captures
   - Verify normalization and patching are correct

3. **Test with VT-d OFF capture (if available)**
   - User plans to capture with VT-d OFF on Real PC
   - Compare to identify VT-d status byte location
   - May need to patch additional fields

4. **Validate DMA hardware usage**
   - Connect actual DMA hardware (PCILeech, Enigma, etc.)
   - Test if anti-cheat still allows gameplay
   - This is the ultimate success test

---

## Command Reference

### Quick Commands

```bash
# Upload new version
scp server/proxy_relay_server.py root@1.13.161.62:/opt/vtd-proxy/proxy_relay_server.py

# Restart service
ssh root@1.13.161.62 'systemctl restart vtd-proxy'

# Check status
ssh root@1.13.161.62 'systemctl status vtd-proxy --no-pager'

# Watch logs
ssh root@1.13.161.62 'tail -f /var/log/vtd-proxy.log | grep VT-D'

# Download captures
scp -r root@1.13.161.62:/opt/vtd-proxy/vtd_captures/*replay* ./replay_captures/

# Check database size
ssh root@1.13.161.62 'cat /opt/vtd-proxy/replay_database.json | python3 -c "import sys, json; print(len(json.load(sys.stdin)))"'
```

---

## Summary

**What we're deploying:**
- proxy_relay_server.py v2.0.0 with smart matching algorithm

**What it fixes:**
- Timestamp-based hash mismatch (normalization)
- Device ID echoing issue (response patching)
- Type A vs Type B packet handling

**How to verify it works:**
- Monitor logs for "REPLAYING VT-d Check" with correct packet types
- Check for Real PC captures being created
- Test with Real PC and verify no anti-cheat kick

**If something goes wrong:**
- Check service status and logs
- Compare replay vs record packet hashes
- Rollback to v1.1.0 if needed

---

**Ready to deploy!** Follow the steps above and monitor the results carefully.