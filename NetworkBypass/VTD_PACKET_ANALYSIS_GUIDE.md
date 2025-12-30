# VT-d Packet Analysis Guide

## 📝 Enhanced Logging System

The proxy server now includes **detailed VT-d packet capture** for analysis.

---

## 🗂️ Log Files Created

### 1. **Main Logs** (same content, two locations)

**Option A - Application log:**
- **Location:** `/opt/vtd-proxy/replay_proxy.log`
- Written directly by Python script

**Option B - Systemd log:**
- **Location:** `/var/log/vtd-proxy.log`
- Captured by systemd service
- **Recommended** - persists across service restarts

Both contain the same timestamped events:
```
[2025-01-15 10:23:45] INFO: CloudPC started on port 8578 (Mode: RECORD)
[2025-01-15 10:23:45] INFO: RealPC started on port 8889 (Mode: REPLAY)
[2025-01-15 10:24:12] INFO: CloudPC: [VT-D CHECK] Request to 203.205.254.10:10012
[2025-01-15 10:24:12] INFO: CloudPC: 📝 RECORD MODE | VT-d port 10012 | Recording session...
[2025-01-15 10:24:13] INFO: 📝 RECORDING VT-d Check | Hash: a3f2c1d4e5b6789a | Request: 256B | Response: 512B
[2025-01-15 10:24:13] INFO: [VT-D RECORD] REQUEST | Hash: a3f2c1d4e5b6789a | Size: 256 bytes | Preview: 05000100...
[2025-01-15 10:24:13] INFO: [VT-D CAPTURE] Saved to vtd_captures/20250115_102413_123456_record_REQUEST_a3f2c1d4e5b6789a.bin
[2025-01-15 10:24:13] INFO: [VT-D RECORD] RESPONSE | Hash: a3f2c1d4e5b6789a | Size: 512 bytes | Preview: 06010200...
[2025-01-15 10:24:13] INFO: [VT-D CAPTURE] Saved to vtd_captures/20250115_102413_234567_record_RESPONSE_a3f2c1d4e5b6789a.bin
```

### 2. **VT-d Packet Captures: `vtd_captures/` directory**
**Location:** `/opt/vtd-proxy/vtd_captures/`

Contains individual packet files for each VT-d check:

**Binary Files (`.bin`):**
- Raw binary data for programmatic analysis
- Example: `20250115_102413_123456_record_REQUEST_a3f2c1d4e5b6789a.bin`

**Hex Dumps (`.hex`):**
- Human-readable hex dumps with ASCII representation
- Example: `20250115_102413_123456_record_REQUEST_a3f2c1d4e5b6789a.hex`

---

## 📊 Hex Dump Format

Each `.hex` file contains:

```
VT-d Packet Capture
Timestamp: 2025-01-15T10:24:13.123456
Type: REQUEST
Mode: record
Hash: a3f2c1d4e5b6789a
Size: 256 bytes

============================================================
HEX DUMP:
============================================================

00000000  05 00 01 00 a3 f2 c1 d4 e5 b6 78 9a 01 02 03 04  ..........x.....
00000010  11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00  ."3DUfw.........
00000020  56 54 2d 64 20 43 68 65 63 6b 20 52 65 71 75 65  VT-d Check Reque
00000030  73 74 00 00 00 00 00 00 00 00 00 00 00 00 00 00  st..............
...
```

**Format explanation:**
- **Column 1**: Offset (hex)
- **Column 2**: 16 bytes in hex
- **Column 3**: ASCII representation (`.` for non-printable)

---

## 🔍 How to Monitor VT-d Traffic

### Real-Time Monitoring (On VPS)

**Option 1 - Using systemd log (recommended):**
```bash
# Watch main log for VT-d events
sudo tail -f /var/log/vtd-proxy.log | grep VT-D

# Watch for RECORD events
sudo tail -f /var/log/vtd-proxy.log | grep "RECORDING"

# Watch for REPLAY events
sudo tail -f /var/log/vtd-proxy.log | grep "REPLAYING"

# Watch for failed replays
sudo tail -f /var/log/vtd-proxy.log | grep "NO SAVED RESPONSE"
```

**Option 2 - Using application log:**
```bash
# If you prefer the application log file
tail -f /opt/vtd-proxy/replay_proxy.log | grep VT-D
```

**Option 3 - Using journalctl (systemd native):**
```bash
# Follow service logs in real-time
sudo journalctl -u vtd-proxy -f

# Filter for VT-d events
sudo journalctl -u vtd-proxy -f | grep -E "VT-D|RECORDING|REPLAYING"
```

### List Captured Packets

```bash
# List all captures
ls -lah /opt/vtd-proxy/vtd_captures/

# List only RECORD mode captures
ls -lah /opt/vtd-proxy/vtd_captures/ | grep record

# List only REPLAY mode captures
ls -lah /opt/vtd-proxy/vtd_captures/ | grep replay

# Count captures by type
echo "Requests recorded: $(ls /opt/vtd-proxy/vtd_captures/*record_REQUEST*.bin 2>/dev/null | wc -l)"
echo "Responses recorded: $(ls /opt/vtd-proxy/vtd_captures/*record_RESPONSE*.bin 2>/dev/null | wc -l)"
echo "Requests replayed: $(ls /opt/vtd-proxy/vtd_captures/*replay_REQUEST*.bin 2>/dev/null | wc -l)"
```

### Download Captures for Analysis

```bash
# From your PC, download all captures
scp -r root@1.13.161.62:/opt/vtd-proxy/vtd_captures/ ./local_analysis/

# Download just the hex dumps
scp root@1.13.161.62:/opt/vtd-proxy/vtd_captures/*.hex ./local_analysis/

# Download specific hash
scp root@1.13.161.62:/opt/vtd-proxy/vtd_captures/*a3f2c1d4e5b6789a* ./local_analysis/
```

---

## 🔬 Analyzing Captured Data

### 1. View Hex Dump

```bash
# View a hex dump file
cat vtd_captures/20250115_102413_123456_record_REQUEST_a3f2c1d4e5b6789a.hex

# Search for specific bytes
grep "VT-d" vtd_captures/*.hex

# Compare request and response
diff vtd_captures/*REQUEST*a3f2c1d4e5b6789a.hex \
     vtd_captures/*RESPONSE*a3f2c1d4e5b6789a.hex
```

### 2. Extract Binary Data

```bash
# View binary as hex
xxd vtd_captures/20250115_102413_123456_record_REQUEST_a3f2c1d4e5b6789a.bin

# Extract specific bytes (example: bytes 10-20)
dd if=vtd_captures/20250115_102413_123456_record_REQUEST_a3f2c1d4e5b6789a.bin \
   bs=1 skip=10 count=10 2>/dev/null | xxd

# Search for ASCII strings
strings vtd_captures/*.bin | grep -i "vt-d\|iommu\|check"
```

### 3. Python Analysis Script

```python
#!/usr/bin/env python3
import sys

# Analyze VT-d packet
with open(sys.argv[1], 'rb') as f:
    data = f.read()

print(f"Packet size: {len(data)} bytes")
print(f"First 16 bytes (hex): {data[:16].hex()}")
print(f"SHA256 hash: {hashlib.sha256(data).hexdigest()[:16]}")

# Look for patterns
if b"VT-d" in data:
    print("Contains 'VT-d' string")
if b"IOMMU" in data:
    print("Contains 'IOMMU' string")

# Show structure (example)
print("\nPossible structure:")
print(f"  Byte 0-3: {data[0:4].hex()} (Header?)")
print(f"  Byte 4-7: {data[4:8].hex()} (Command?)")
print(f"  Rest: {data[8:].hex()[:32]}... (Payload)")
```

---

## 🎯 What to Look For

### During RECORD Phase (Cloud PC):

**Log indicators:**
- `[VT-D CHECK] Request to xxx.xxx.xxx.xxx:10012` - VT-d check initiated
- `📝 RECORDING VT-d Check` - Request/response being saved
- `[VT-D CAPTURE] Saved to vtd_captures/` - Packet saved successfully

**Files created:**
- `*_record_REQUEST_*.bin` - The VT-d check request from game
- `*_record_RESPONSE_*.bin` - The response from anti-cheat server
- `*_record_REQUEST_*.hex` - Human-readable hex dump of request
- `*_record_RESPONSE_*.hex` - Human-readable hex dump of response

### During REPLAY Phase (Real PC):

**Log indicators:**
- `🎬 REPLAY MODE | VT-d port 10012` - Entering replay mode
- `▶️ REPLAYING VT-d Check` - Sending saved response
- `✅ Sent saved response (512 bytes)` - Response sent successfully
- `⚠️ NO SAVED RESPONSE` - **WARNING:** Missing response (will cause detection!)

**Files created:**
- `*_replay_REQUEST_*.bin` - The VT-d check request from game
- `*_replay_RESPONSE_*.bin` - The saved response being sent back
- `*_replay_REQUEST_FAILED_*.bin` - Request with no matching response (problem!)

---

## ⚠️ Troubleshooting with Logs

### Issue: No responses being recorded

**Check:**
```bash
# Verify Cloud PC is connecting
sudo grep "CloudPC.*10012" /var/log/vtd-proxy.log

# Check if recording is triggered
sudo grep "📝 RECORDING" /var/log/vtd-proxy.log

# Verify files are created
ls -lah /opt/vtd-proxy/vtd_captures/*record*
```

**If empty:** Cloud PC Proxifier may not be routing port 10012 correctly.

### Issue: Replay not working

**Check:**
```bash
# Verify Real PC is connecting
sudo grep "RealPC.*10012" /var/log/vtd-proxy.log

# Check for replay attempts
sudo grep "▶️ REPLAYING" /var/log/vtd-proxy.log

# Look for missing responses
sudo grep "⚠️ NO SAVED RESPONSE" /var/log/vtd-proxy.log
```

**If "NO SAVED RESPONSE":**
1. Cloud PC didn't record this request pattern
2. Request has changed (anti-cheat updated)
3. Need to record again

### Issue: Detection still happening

**Check:**
```bash
# Compare RECORD vs REPLAY requests
ls -lh /opt/vtd-proxy/vtd_captures/*REQUEST*.bin

# Look for differences in hash
sudo grep "Hash:" /var/log/vtd-proxy.log | sort | uniq

# Verify same requests are being replayed
diff <(sudo grep "record_REQUEST" /var/log/vtd-proxy.log | cut -d'|' -f2) \
     <(sudo grep "replay_REQUEST" /var/log/vtd-proxy.log | cut -d'|' -f2)
```

---

## 📤 Sharing Data for Analysis

To share captured data with me for analysis:

### Step 1: Collect the data

```bash
# Create analysis package (on VPS)
cd /opt/vtd-proxy
sudo tar -czf vtd_analysis_$(date +%Y%m%d_%H%M%S).tar.gz \
    replay_proxy.log \
    replay_database.json \
    vtd_captures/*.hex \
    /var/log/vtd-proxy.log

# Make it downloadable
sudo chown $(whoami):$(whoami) vtd_analysis_*.tar.gz

# Download to your PC
scp ubuntu@YOUR_VPS_IP:/opt/vtd-proxy/vtd_analysis_*.tar.gz ./
```

### Step 2: Extract and review

```bash
# Extract package
tar -xzf vtd_analysis_*.tar.gz

# View summary (using systemd log)
echo "=== Log Summary ==="
grep -E "RECORDING|REPLAYING|NO SAVED" var/log/vtd-proxy.log | tail -20

echo -e "\n=== Captured Packets ==="
ls -lh vtd_captures/

echo -e "\n=== Database Entries ==="
python3 -m json.tool replay_database.json | head -20
```

### Step 3: Share specific data

**Share with me:**
1. The `.hex` files (human-readable)
2. Relevant log excerpts showing RECORD/REPLAY
3. The request hash that's failing
4. Any "NO SAVED RESPONSE" warnings

**Example:**
```
I captured these packets:

REQUEST (recording):
00000000  05 00 01 00 a3 f2 c1 d4 e5 b6 78 9a 01 02 03 04  ..........x.....
00000010  56 54 2d 64 20 43 68 65 63 6b 00 00 00 00 00 00  VT-d Check......

RESPONSE (recording):
00000000  06 01 02 00 45 6e 61 62 6c 65 64 00 00 00 00 00  ....Enabled.....

But when replaying, I get: "⚠️ NO SAVED RESPONSE | Hash: a3f2c1d4e5b6789a"
```

---

## 🎯 Quick Reference

| File Type | Location | Purpose |
|-----------|----------|---------|
| `vtd-proxy.log` | `/var/log/` | Systemd log (recommended) |
| `replay_proxy.log` | `/opt/vtd-proxy/` | Application log (same content) |
| `replay_database.json` | `/opt/vtd-proxy/` | Stored request→response mappings |
| `*.bin` | `/opt/vtd-proxy/vtd_captures/` | Raw binary packets |
| `*.hex` | `/opt/vtd-proxy/vtd_captures/` | Human-readable hex dumps |

**Log Patterns:**
- `📝 RECORDING` - Cloud PC saving VT-d check
- `▶️ REPLAYING` - Real PC using saved response
- `⚠️ NO SAVED RESPONSE` - Problem: missing response
- `[VT-D CHECK]` - VT-d traffic detected
- `[Normal]` - Regular game traffic (not VT-d)

---

**Ready to analyze VT-d packets!** 🔬

Run the proxy server and monitor the logs in real-time to see VT-d checks being recorded and replayed.
