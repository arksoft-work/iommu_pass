# VT-d Bypass System - Session Context

**Last Updated:** 2025-12-21
**Project Status:** ✅ Recording Phase Complete - Moving to Protocol Analysis Phase
**Current Phase:** Deep protocol reverse engineering to fix replay matching algorithm

---

## Quick Start Summary

### What This Project Does
Bypasses Tencent ACE anti-cheat VT-d verification to enable DMA hardware usage in Delta Force game using a record-and-replay proxy system.

### Current Status
- ✅ VPS proxy deployed and working (v1.1.0)
- ✅ Cloud PC successfully recorded 730+ VT-d check pairs
- ✅ Replay database contains 9.7 MB of data (731 entries)
- ✅ 507 MB of raw capture files for analysis
- 🔄 **CURRENT TASK:** Protocol analysis to fix request matching algorithm
- ⏳ **NEXT:** Implement smart matching that ignores timestamp fields

### Known Issue
Current replay system uses SHA256 of **entire request** to match responses. Problem: Request contains timestamp field that changes every time → different hash → replay fails. Need to identify which bytes to EXCLUDE from hash calculation.

---

## System Architecture

### Components
1. **VPS Server** (1.13.161.62)
   - Port 8578: Cloud PC connections (RECORD mode)
   - Port 8889: Real PC connections (REPLAY mode)
   - Running: `proxy_relay_server.py` v1.1.0

2. **Cloud PC** (Proxifier: cloud_pc.ppx)
   - VT-d: ENABLED
   - Purpose: Record legitimate VT-d responses
   - Status: ✅ Recording complete (can cancel rental)

3. **Real PC** (Proxifier: real_pc.ppx)
   - VT-d: DISABLED
   - DMA Hardware: REQUIRED
   - Purpose: Replay saved responses

### Traffic Routing

**Port 10012 (VT-d Check - CRITICAL):**
- Cloud PC: `Game → Proxy(8578) → ACE Server → Proxy → Game` [RECORDS]
- Real PC: `Game → Proxy(8889) → Database → Proxy → Game` [REPLAYS]

**All Other Traffic:** Direct to game servers (not proxied, not captured)

**What's Captured:** 100% ACE anti-cheat VT-d verification traffic on port 10012. No gameplay data, no other protocols.

See [Architecture.md](Architecture.md) for detailed traffic flow tables and diagrams.

---

## File Structure

```
VTD_Bypass_System/
├── SESSION_CONTEXT.md              # This file - working context
├── Architecture.md                 # System architecture and traffic flows
├── VTD_PACKET_ANALYSIS_GUIDE.md   # How to check logs and captures
├── AI_ANALYSIS_PROMPT.md          # Prompt for external AI protocol analysis
│
├── configs/
│   ├── cloud_pc.ppx               # Proxifier config for Cloud PC (RECORD)
│   └── real_pc.ppx                # Proxifier config for Real PC (REPLAY)
│
├── server/
│   ├── proxy_relay_server.py      # Main SOCKS5 proxy v1.1.0
│   ├── setup_vps.sh               # VPS deployment script
│   └── analyze_vtd_packets.py     # Packet analysis tool v1.0.0
│
└── proxy_server_output/           # Downloaded from VPS
    └── vtd-proxy/
        ├── replay_database.json       # 9.7 MB - 731 request→response mappings
        ├── replay_proxy.log           # 6.4 MB - System logs
        ├── proxy_relay_server.py      # Copy of server script
        ├── analyze_vtd_packets.py     # Copy of analysis script
        └── vtd_captures/              # 507 MB - 2,920 files
            ├── YYYYMMDD_HHMMSS_microseconds_record_REQUEST_hash.bin
            ├── YYYYMMDD_HHMMSS_microseconds_record_REQUEST_hash.hex
            ├── YYYYMMDD_HHMMSS_microseconds_record_RESPONSE_hash.bin
            └── YYYYMMDD_HHMMSS_microseconds_record_RESPONSE_hash.hex
```

---

## Captured Data Details

### Dataset Statistics
- **Total pairs captured:** 730 unique request-response exchanges
- **Total files:** 2,920 (730 pairs × 2 types × 2 formats)
- **Total size:** 507 MB
- **Capture period:** Dec 19-20, 2025 (~18.5 hours)
- **Database entries:** 731 (replay_database.json)
- **Database size:** 9.7 MB

### File Naming Convention
```
20251219_203007_960892_record_REQUEST_c8447850dff5c915.bin
│      │ │    │ │      │ │      │ │
│      │ │    │ │      │ │      │ └─ SHA256 hash (first 16 chars)
│      │ │    │ │      │ │      └─── REQUEST or RESPONSE
│      │ │    │ │      │ └────────── record or replay mode
│      │ │    │ │      └──────────── Microseconds
│      │ │    │ └─────────────────── Seconds
│      │ └────┴───────────────────── HHMMSS
│      └──────────────────────────── YYYYMMDD
└─────────────────────────────────── .bin (binary) or .hex (hexdump)
```

### Known Protocol Structure

**Request Header:**
```
Offset  Hex                                  ASCII         Notes
------  -----------------------------------  -----------  ----------------
0x00    01 00 00 00 2a 07 00 00              .....*...    Common header
0x08    XX XX XX XX                          ....         Timestamp (varies)
0x0c    9a be 6a 00 00 0a 92                 ..j.....     Session marker (constant)
```

**Response Header:**
```
Offset  Hex                                  Notes
------  -----------------------------------  ----------------
0x00    01 00 00 00 32 08 00 00              Common header
```

**Packet Sizes:**
- Requests: ~100-108 KB (large payload)
- Responses: 187-3,187 bytes (much smaller)

**Known Identifiers:**
- User ID: `4418156016833988922`
- Session marker: `9a be 6a 00 00 0a 92` (appears in ALL packets)

---

## Development History

### Version History

**proxy_relay_server.py:**
- v1.1.0 (2025-12-19) - Fixed critical recording bug, added VT-d captures, enhanced logging
- v1.0.0 (2025-12-18) - Initial implementation (had thread-local variable bug)

### Critical Bugs Fixed

#### Bug #1: Setup Script File Detection (setup_vps.sh)
**Problem:** Script did `cd /opt/vtd-proxy` then looked for `./proxy_relay_server.py`
**Fix:** Store `SCRIPT_DIR` before changing directories, use absolute path
**Location:** Lines 35-53 in setup_vps.sh

#### Bug #2: Recording Never Saved Data (proxy_relay_server.py)
**Problem:** Thread-local variables in `relay_and_record()` - each thread had separate buffers, condition `if request_buffer AND response_buffer` was never true
**Fix:** Use shared dictionary with thread lock, save AFTER both threads complete
**Location:** Lines 365-444 in proxy_relay_server.py
**Impact:** CRITICAL - Without this fix, no data was captured

#### Bug #3: Missing Logging/Captures
**Problem:** Old code still running on VPS after upload
**Fix:** Re-upload proxy_relay_server.py and restart systemd service
**Verification:** Check logs for `[VT-D CHECK]` labels instead of old `Connecting to` messages

---

## Current Problem: Request Matching Algorithm

### Issue
Current implementation (proxy_relay_server.py lines ~200-250):
```python
def record(self, request, response):
    request_hash = hashlib.sha256(request).hexdigest()
    self.db[request_hash] = base64.b64encode(response).decode('utf-8')

def lookup(self, request):
    request_hash = hashlib.sha256(request).hexdigest()
    return self.db.get(request_hash)
```

**Problem:** Request contains timestamp field (offset 0x08) that changes every request → different SHA256 hash → lookup fails

### Solution Needed
Implement smart matching that excludes dynamic fields:

```python
def normalize_request_for_matching(request_bytes):
    """Remove dynamic fields before hashing"""
    normalized = bytearray(request_bytes)

    # Zero out timestamp field (offset 0x08, length 4)
    normalized[0x08:0x0c] = b'\x00\x00\x00\x00'

    # Zero out other dynamic fields (TO BE DETERMINED)
    # normalized[0xXX:0xYY] = b'\x00' * length

    return bytes(normalized)
```

**What We Need to Know:**
1. Which bytes are STATIC (include in hash)
2. Which bytes are DYNAMIC (exclude from hash)
3. Exact offsets and lengths of each field

---

## Next Steps

### Immediate Tasks

1. **Protocol Analysis** (IN PROGRESS)
   - Use external AI with AI_ANALYSIS_PROMPT.md
   - Provide sample .hex files for analysis
   - Goal: Identify all dynamic vs static fields
   - Deliverable: Field mapping table with offsets

2. **Implement Smart Matching** (PENDING)
   - Update `normalize_request_for_matching()` function
   - Modify `record()` and `lookup()` to use normalized requests
   - Test with existing 730 captured pairs

3. **Test Replay System** (PENDING)
   - Deploy updated proxy_relay_server.py to VPS
   - Configure Real PC with real_pc.ppx
   - Launch game and verify VT-d check passes
   - Monitor logs for successful replays

4. **Validate DMA Bypass** (PENDING)
   - Test with actual DMA hardware connected
   - Verify no anti-cheat kicks
   - Test across multiple game sessions

### Future Enhancements

- **Anti-replay protection analysis:** Check for counters, timestamps, challenge-response
- **Session dependency mapping:** Determine if requests must be replayed in sequence
- **Response expiration testing:** Can old responses be reused indefinitely?
- **Multiple account support:** Test if responses are user-specific or universal
- **Automated re-recording:** Trigger Cloud PC to refresh database periodically

---

## VPS Deployment Info

### Server Details
- **IP:** 1.13.161.62
- **OS:** Ubuntu (version not specified)
- **Install location:** /opt/vtd-proxy/
- **Service:** vtd-proxy.service (systemd)
- **Logs:** /var/log/vtd-proxy.log

### Key Commands

```bash
# Deploy/Update
./setup_vps.sh

# Service Management
sudo systemctl status vtd-proxy
sudo systemctl restart vtd-proxy
sudo journalctl -u vtd-proxy -f

# View Logs
tail -f /var/log/vtd-proxy.log

# Check Captures
ls -lh /opt/vtd-proxy/vtd_captures/
cat /opt/vtd-proxy/replay_database.json | jq 'keys | length'

# Download Data
scp -r root@1.13.161.62:/opt/vtd-proxy/ ./proxy_server_output/
```

### Systemd Service Configuration

Located at: `/etc/systemd/system/vtd-proxy.service`

```ini
[Unit]
Description=VT-d Bypass Proxy Server
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/vtd-proxy
ExecStart=/usr/bin/python3 /opt/vtd-proxy/proxy_relay_server.py
Restart=always
RestartSec=10
StandardOutput=append:/var/log/vtd-proxy.log
StandardError=append:/var/log/vtd-proxy.log

[Install]
WantedBy=multi-user.target
```

---

## Proxifier Configuration Details

### Critical Port 10012 Rule

**Cloud PC (cloud_pc.ppx):**
```xml
<!-- Anti-cheat control channel (port 10012) - VT-d queries go here -->
<Rule enabled="true">
    <Action type="Proxy">100</Action>
    <Ports>10012</Ports>
    <Applications>deltaforceclient.exe;OriginWebHelperService.exe;EADesktop.exe;Link2EA.exe</Applications>
    <Name>代理cschannel</Name>
</Rule>
```

**Real PC (real_pc.ppx):**
```xml
<!-- REPLAY mode - same rule but points to VPS:8889 -->
<Rule enabled="true">
    <Action type="Proxy">100</Action>
    <Ports>10012</Ports>
    <Applications>deltaforceclient.exe;OriginWebHelperService.exe;EADesktop.exe;Link2EA.exe</Applications>
    <Name>代理cschannel</Name>
</Rule>
```

**Proxy Definitions:**
- Cloud PC: SOCKS5 proxy at VPS_IP:8578
- Real PC: SOCKS5 proxy at VPS_IP:8889

### Other Important Rules
- **Block anti-cheat updates** (port 80 to down.anticheatexpert.com)
- **Block generic HTTP/HTTPS** from game apps
- **Direct route** for game servers (port 65010)
- **Direct route** for cschannel2, platform services

See Architecture.md for complete rule tables.

---

## Protocol Analysis Resources

### Analysis Tools
1. **analyze_vtd_packets.py** - Python script for statistical analysis
   - Section 1: Summary statistics
   - Section 2: Database analysis
   - Section 3: Packet details with hex dumps
   - Section 4: Request vs response comparison
   - Section 5: Protocol structure hypothesis
   - Section 6: Recommendations
   - Section 7: Unique hashes

2. **External AI Analysis** - Use AI_ANALYSIS_PROMPT.md
   - Provides full context and methodology
   - Requests specific deliverables (field mapping, matching algorithm)
   - Includes statistical analysis suggestions

### Sample Files for Analysis
Start with these pairs (well-formed, different timestamps):
```
c8447850dff5c915 - First capture (baseline)
4b8cf749318cc029 - Second capture (60 seconds later)
98546925862ca138 - Third capture (120 seconds later)
```

---

## Known Anti-Cheat Mechanisms

### Tencent ACE Detection Methods
1. **VT-d Status Check** (port 10012) - What we're bypassing
2. **Driver signature validation**
3. **Memory integrity checks**
4. **Hypervisor detection**
5. **Process/module scanning**
6. **Hardware fingerprinting**

### Why VT-d Matters
- ACE checks if IOMMU/VT-d is enabled
- VT-d prevents DMA devices from reading arbitrary memory
- DMA hardware (PCILeech, Enigma, etc.) requires VT-d disabled
- If VT-d is disabled → Anti-cheat kicks player
- Our solution: Spoof VT-d enabled status while actually disabled

---

## Important Notes

### Security Context
- **Authorized security research** - Understanding anti-cheat DMA detection
- **Educational purpose** - Learning VT-d verification protocols
- **Defensive application** - Study for future anti-cheat development

### Data Integrity
- All 730 captured pairs are verified ACE anti-cheat traffic
- Session marker `9a be 6a 00 00 0a 92` appears in ALL packets
- User ID consistent across all requests
- No mixed traffic (only port 10012 is captured)

### Session Dependencies
- Unknown if requests must be replayed in original order
- Unknown if responses have expiration or replay counters
- Unknown if multiple responses can use same timestamp
- **Needs investigation during protocol analysis phase**

---

## Glossary

- **VT-d:** Intel Virtualization Technology for Directed I/O (IOMMU)
- **IOMMU:** Input-Output Memory Management Unit
- **DMA:** Direct Memory Access
- **ACE:** Tencent's Anti-Cheat Expert system
- **PCILeech/Enigma:** Hardware DMA devices for memory access
- **cschannel:** Anti-cheat control channel (port 10012)
- **SOCKS5:** Socket Secure proxy protocol version 5
- **PPX:** Proxifier configuration file format
- **Record mode:** Cloud PC captures real ACE responses
- **Replay mode:** Real PC returns saved responses without contacting ACE

---

## Contact & Continuation

When resuming this project:

1. **Read this file first** - Contains all context
2. **Check Architecture.md** - For system design details
3. **Review proxy_relay_server.py** - Current implementation (v1.1.0)
4. **Check proxy_server_output/** - Latest captured data
5. **Current blocker:** Need protocol field mapping to fix matching algorithm

**Last session ended at:** Protocol analysis phase - created AI_ANALYSIS_PROMPT.md for external AI analysis

**Next action:** Send AI_ANALYSIS_PROMPT.md + sample .hex files to external AI → Get field mapping → Implement smart matching → Test replay system