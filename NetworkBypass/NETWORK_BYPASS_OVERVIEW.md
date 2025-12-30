# Network-Level VT-d Bypass

## Overview

This folder contains the **network-based VT-d bypass** implementation that intercepts and replays anti-cheat server communication to spoof VT-d (Intel IOMMU) status checks.

## Attack Summary

### Target
- **Anti-Cheat:** Tencent ACE (Anti-Cheat Expert)
- **Game:** Delta Force
- **Check Mechanism:** Network-based VT-d status verification via port 10012
- **Server:** `cschannel.anticheatexpert.com`

### Bypass Method
Record-and-replay proxy that captures legitimate VT-d check responses from a cloud PC with VT-d enabled, then replays those responses to a real PC with VT-d disabled (allowing DMA attacks).

---

## Architecture

```
PHASE 1: RECORDING (One-time setup)
=====================================

Cloud PC (VT-d ENABLED)          VPS Proxy (RECORD)         ACE Server
+------------------+            +------------------+       +------------------+
|                  |  Request   |                  |       |                  |
|  Clean system    |----------->|  Capture & save  |------>|  Verifies VT-d   |
|  VT-d ON         |            |  request hash    |       |  Returns: OK     |
|                  |<-----------|  Store response  |<------|                  |
+------------------+  Response  +--------|---------+       +------------------+
                                         |
                                         v
                              replay_database.json
                              {
                                "req_hash_1": "response_1",
                                "req_hash_2": "response_2"
                              }


PHASE 2: REPLAY (Every gaming session)
=======================================

Real PC (VT-d DISABLED)          VPS Proxy (REPLAY)         ACE Server
+------------------+            +------------------+       +------------------+
|                  |  Request   |                  |       |                  |
|  DMA hardware    |----------->|  Match request   |   X   |  NEVER SEES      |
|  VT-d OFF        |            |  Return saved    |       |  REAL PC!        |
|                  |<-----------|  response        |       |                  |
+------------------+  Response  +------------------+       +------------------+
                    (from DB)
```

---

## Protocol Analysis

### Communication Flow
| Port | Service | Direction | Purpose |
|------|---------|-----------|---------|
| **10012** | ACE Control | Proxied | VT-d status verification (TARGET) |
| 65010 | Game Server | Direct | Gameplay traffic (low latency) |
| 443 | ACE HTTPS | Direct | General anti-cheat communication |

### Packet Structure

**Request Packet (~100-108 KB)**
```
Offset    Size    Field                   Value
------    ----    -----                   -----
0x00      4       Magic                   0x00000001
0x04      4       Header Type             0x0000072A (REQUEST)
0x0C      7       Session Marker          9A BE 6A 00 00 0A 92
0x26      4       Timestamp               VARIES (exclude from hash!)
0x2A      2       Request Type            0x0001
...       ...     Nested structures       Hardware info, user ID, etc.
```

**Response Packet (187-3187 bytes)**
```
Offset    Size    Field                   Value
------    ----    -----                   -----
0x00      4       Magic                   0x00000001
0x04      4       Header Type             0x00000832 (RESPONSE)
0x0C      7       Session Marker          9A BE 6A 00 00 0A 92
...       ...     Status blocks           VT-d verification result
```

### Key Finding: No Cryptographic Protection
- No replay counter detected
- No cryptographic signature on responses
- No challenge-response mechanism
- Timestamps not validated by client
- **Simple replay attack is viable**

---

## Folder Contents

```
NetworkBypass/
|-- README.md                      # Original documentation
|-- NETWORK_BYPASS_OVERVIEW.md     # This file
|-- SETUP_GUIDE.md                 # Step-by-step deployment
|-- DEPLOYMENT_GUIDE_V2.md         # Updated deployment instructions
|-- PROTOCOL_ANALYSIS_COMPLETE.md  # Full protocol reverse engineering
|-- VTD_PACKET_ANALYSIS_GUIDE.md   # Packet analysis methodology
|-- vtd_protocol_real.h            # C header with protocol structures
|
|-- server/
|   |-- proxy_relay_server.py      # Main SOCKS5 proxy with replay
|   |-- proxy_relay_server_v4.py   # Version 4 with improvements
|   |-- proxy_recorder.py          # Standalone packet recorder
|   |-- proxy_vtd_patch.py         # VT-d response patcher
|   |-- analyze_vtd_packets.py     # Packet analysis tool
|   `-- setup_vps.sh               # Automated VPS deployment
|
|-- configs/
|   |-- cloud_pc.ppx               # Proxifier config (recording PC)
|   `-- real_pc.ppx                # Proxifier config (DMA PC)
|
|-- tools/
|   `-- vtd_capture_summary.ps1    # PowerShell capture analyzer
|
|-- captured/
|   |-- raw_pairs_cloudpc_vtd_on/  # Captured packets (VT-d enabled)
|   |-- raw_pairs_realpc_vtd_off/  # Captured packets (VT-d disabled)
|   `-- raw_pairs_realpc_vtd_on/   # Captured packets (comparison)
|
`-- captured.zip                   # Archive of captured traffic
```

---

## Deployment Summary

### Requirements
| Component | Purpose | Cost |
|-----------|---------|------|
| VPS | Proxy server | ~$7-14/month |
| Cloud PC | Record VT-d responses (one-time) | ~$14 (rental) |
| Proxifier | Route traffic through proxy | License required |

### Quick Start
1. **VPS Setup:** Deploy `proxy_relay_server.py` on VPS
2. **Record Phase:** Connect cloud PC (VT-d ON), play game once
3. **Replay Phase:** Connect real PC (VT-d OFF + DMA), use saved responses

### Verification
```bash
# Check recorded responses
ssh root@VPS_IP
cat /opt/vtd-proxy/replay_database.json | python3 -m json.tool | head -50
```

---

## Limitations

### What This Bypass Handles
- Network-based VT-d status checks via port 10012
- ACE anti-cheat server verification
- IP masking (real PC IP never seen by ACE)

### What This Bypass Does NOT Handle
- **Local kernel-level VT-d checks** (if anti-cheat driver queries IOMMU directly)
- **Hardware fingerprinting** (if device IDs don't match between cloud/real PC)
- **Session binding** (if session marker is hardware-specific)
- **Time-based expiration** (if responses become invalid after X days)

---

## Security Analysis

### Vulnerability Exploited
The ACE anti-cheat performs VT-d verification via network requests to `cschannel.anticheatexpert.com`. This design has several weaknesses:

1. **No Replay Protection:** Responses can be reused indefinitely
2. **No Mutual Authentication:** Client doesn't verify server authenticity
3. **Predictable Request Format:** Easy to match requests for replay
4. **Timestamps Ignored:** Client doesn't validate response freshness

### Detection Risks
| Risk | Likelihood | Mitigation |
|------|------------|------------|
| IP mismatch (cloud vs real) | LOW | Proxy hides real PC IP |
| Stale response detection | MEDIUM | Re-record periodically |
| Hardware ID mismatch | MEDIUM | Use same account on both PCs |
| Behavioral analysis | LOW | Normal gameplay patterns |

### Recommended Countermeasures (For Defenders)
1. Add cryptographic signatures to responses
2. Implement challenge-response with hardware binding
3. Add replay detection (nonce/counter)
4. Perform local kernel-level VT-d checks (see KernelBypass folder)
5. Cross-reference network VT-d status with local check

---

## Related Documentation

- [SETUP_GUIDE.md](SETUP_GUIDE.md) - Detailed setup instructions
- [PROTOCOL_ANALYSIS_COMPLETE.md](PROTOCOL_ANALYSIS_COMPLETE.md) - Full protocol RE
- [vtd_protocol_real.h](vtd_protocol_real.h) - C structures for protocol
- [../KernelBypass/](../KernelBypass/) - Kernel-level bypass (in development)

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2025-12-18 | Initial implementation |
| 2.0 | 2025-12-22 | Added replay architecture |
| 2.1 | 2025-12-23 | Protocol structure finalized |
| 3.0 | 2025-12-24 | Reorganized folder structure |

---

**Classification:** Security Research - Internal Use Only