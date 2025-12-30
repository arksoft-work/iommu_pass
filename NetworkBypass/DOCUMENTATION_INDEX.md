# VT-d Bypass System - Documentation Index

**Last Updated:** 2025-12-22

---

## 📚 Core Documentation (5 Files)

### 1. **README.md** - Project Overview
**Purpose:** High-level introduction and quick start
**Read this first if:** You're new to the project
**Contains:**
- How record-replay architecture works
- Quick start guide
- Project structure overview

---

### 2. **SETUP_GUIDE.md** - Complete Setup Instructions
**Purpose:** Step-by-step deployment guide
**Read this when:** Setting up VPS and configuring Proxifier
**Contains:**
- VPS server setup (Ubuntu)
- Proxifier configuration (Cloud PC & Real PC)
- Service deployment commands
- Troubleshooting common issues

---

### 3. **SESSION_CONTEXT.md** - Working Context
**Purpose:** Session resumption and project state
**Read this when:** Resuming work or onboarding new AI session
**Contains:**
- Complete project history
- All bugs fixed and their locations
- Current implementation status
- Known issues and next steps
- VPS deployment details
- File structure and locations

---

### 4. **PROTOCOL_ANALYSIS_COMPLETE.md** - Protocol Reverse Engineering
**Purpose:** Complete analysis of ACE anti-cheat protocol
**Read this when:** Understanding packet structure or implementing replay matching
**Contains:**
- **Packet Types:** Type A (99.7%) vs Type B (0.3%)
- **Device Identifiers:** Device ID, hardware hash, user ID
- **Timestamp Fields:** Primary and sub-header timestamps
- **VT-d Status Location:** Hypothesis and comparison guide
- **Replay Matching Algorithm:** Type-aware normalization and patching
- **VT-d OFF Comparison Guide:** How to analyze Real PC captures

**Key Sections:**
1. Executive Summary - Quick overview
2. Packet Types - Size distribution and characteristics
3. Protocol Structure - Magic numbers, session markers
4. Device Identifiers - Hardware fingerprints and echoing issue
5. Timestamp Fields - Dynamic fields to exclude from matching
6. VT-d Status Location - Where to find VT-d enabled/disabled flag
7. Replay Algorithm - Complete implementation with code
8. Comparison Guide - How to compare VT-d ON vs OFF captures

---

### 5. **VTD_PACKET_ANALYSIS_GUIDE.md** - Logging & Monitoring
**Purpose:** How to monitor, analyze, and debug captured packets
**Read this when:** Checking if recording/replay is working
**Contains:**
- Log file locations (`/var/log/vtd-proxy.log`)
- Capture file format (`.bin` and `.hex`)
- Real-time monitoring commands
- How to download and analyze captures
- Troubleshooting guide for common issues
- Log pattern meanings (📝 RECORDING, ▶️ REPLAYING, ⚠️ NO SAVED RESPONSE)

---

## 🗂️ Additional Files

### Code & Scripts
- `server/proxy_relay_server.py` - Main SOCKS5 proxy v1.1.0
- `server/setup_vps.sh` - Automated VPS deployment
- `server/analyze_vtd_packets.py` - Packet analysis tool

### Configuration
- `configs/cloud_pc.ppx` - Proxifier config for recording
- `configs/real_pc.ppx` - Proxifier config for replay

### Protocol Definitions
- `vtd_protocol_real.h` - C header with packet structures
- `AI_ANALYSIS_PROMPT.md` - Prompt for external AI analysis

---

## 📖 Reading Order by Task

### For Initial Setup
1. README.md (overview)
2. SETUP_GUIDE.md (deployment)
3. VTD_PACKET_ANALYSIS_GUIDE.md (verification)

### For Development
1. SESSION_CONTEXT.md (catch up on project state)
2. PROTOCOL_ANALYSIS_COMPLETE.md (understand protocol)
3. vtd_protocol_real.h (see data structures)

### For Debugging
1. VTD_PACKET_ANALYSIS_GUIDE.md (check logs)
2. PROTOCOL_ANALYSIS_COMPLETE.md (understand what should happen)
3. SESSION_CONTEXT.md (check known issues)

### For Protocol Analysis
1. PROTOCOL_ANALYSIS_COMPLETE.md (start here)
2. AI_ANALYSIS_PROMPT.md (use external AI for deep analysis)
3. server/analyze_vtd_packets.py (automated analysis tool)

---

## 🔍 Quick Reference

### Log Locations
```
/var/log/vtd-proxy.log          - Main system log (recommended)
/opt/vtd-proxy/replay_proxy.log - Application log
/opt/vtd-proxy/vtd_captures/    - Captured packets (binary + hex)
/opt/vtd-proxy/replay_database.json - Stored responses
```

### Key Commands
```bash
# Monitor logs
sudo tail -f /var/log/vtd-proxy.log | grep VT-D

# Check service status
sudo systemctl status vtd-proxy

# List captures
ls -lah /opt/vtd-proxy/vtd_captures/

# Download captures
scp -r root@VPS:/opt/vtd-proxy/vtd_captures/ ./
```

### Important Offsets (Type A Packets)
```
0x00: Magic (01 00 00 00)
0x04: Request marker (2a 07 00 00)
0x0C: Session marker (9a be 6a 00 00 0a 92)
0x26: Timestamp (69 45 XX XX) - EXCLUDE from hash
0x74: Device ID (8 bytes) - EXCLUDE from hash
0x7C: Secondary hash (8 bytes) - EXCLUDE from hash
0xA8: User ID (20 bytes) - "4418156016833988922"
```

### Response Analysis
```
0x00: Magic (01 00 00 00)
0x04: Response marker (32 08 00 00)
0x09: VT-d status? (01 = enabled?)
0x13: Device ID echo (from request 0x74)
0x1B: Secondary hash echo (from request 0x7C)
```

---

## 🚀 Current Status

**✅ Completed:**
- VPS proxy deployment (v1.1.0)
- Cloud PC recording (730 request-response pairs)
- Protocol analysis (2 packet types identified)
- Device identifier mapping
- Session context documentation

**🔄 In Progress:**
- Real PC capture (VT-d OFF) for comparison
- VT-d status field confirmation

**⏳ Next Steps:**
1. Capture from Real PC (VT-d OFF)
2. Compare VT-d ON vs OFF responses
3. Confirm VT-d status field location
4. Implement type-aware replay matching
5. Deploy and test on Real PC

---

## 📝 Notes

### Packet Type Summary
| Type | % | Size | Session Marker | User ID |
|------|---|------|----------------|---------|
| A | 99.7% | 64-255KB | `9A BE 6A 00...` | Decimal (20B) |
| B | 0.3% | 11-15KB | `17 7D 06 99...` | Hex (23B) |

### Critical Discovery
**Response Echoing Issue:** Responses contain device IDs echoed from requests. Replay system MUST patch responses dynamically with Real PC's device IDs.

### Known Issues
1. Current SHA256 matching fails due to timestamps
2. Device ID echoing requires response patching
3. Type B packets need special handling (different offsets)
4. VT-d status location not confirmed (needs VT-d OFF sample)

---

## 🔗 Cross-References

- **Architecture diagrams** → README.md
- **Setup commands** → SETUP_GUIDE.md
- **Packet structure** → PROTOCOL_ANALYSIS_COMPLETE.md + vtd_protocol_real.h
- **Log interpretation** → VTD_PACKET_ANALYSIS_GUIDE.md
- **Project state** → SESSION_CONTEXT.md
- **Version history** → SESSION_CONTEXT.md (Development History section)

---

**Documentation clean and organized!** 🎯